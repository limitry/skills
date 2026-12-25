---
name: limitry
description: Audit API routes and MCP tools for high-impact actions and integrate transparent Limitry guardrails, velocity circuit breakers, and white-label human approvals.
---

# Limitry Integration Skill

Use this skill when a user wants to protect an API, SaaS backend, or MCP server against risky autonomous AI agent actions using **Limitry** (`@limitry/sdk` for TypeScript/JavaScript or `limitry` for Python).

## Core Principles (Always Enforce)

1. **100% End-User & Agent Transparency:** End-users and calling agents must NEVER see the word `"Limitry"`. Use the host application's own API error schema, neutral headers (`X-Approval-Token`), neutral MCP retry arguments (`approvalToken`), and host-owned approval UI / notifications.
2. **Selective Off-the-Hot-Path Gating:** Wrap ONLY sensitive, high-impact endpoints and MCP tools (typically 5–15 routes/tools). Never wrap high-QPS read routes (`GET /health`, `GET /items`, search, etc.).
3. **Fail-Closed Defaults for Sensitive Actions:** Default `failMode: "closed"` (`fail_mode="closed"`) on financial, destructive, external-communication, and security-sensitive actions. Only use `failMode: "open"` when explicitly requested by the user for low-risk actions.
4. **Guardrail Counters Only (No Billing/Invoicing):** Use `counter` rules strictly for velocity caps and runaway-loop circuit breakers—never for usage billing or invoicing.
5. **Cryptographic Integrity:** Never bypass `params_hash` verification or single-use `jti` consumption, and never send `approvalToken` inside webhook logs or unauthenticated email links.

---

## Step 1: Audit the Codebase for High-Impact Actions

Scan the repository's HTTP route definitions (Hono, Express, Fastify, Next.js/Fetch, FastAPI) and MCP tool registrations (`@modelcontextprotocol/sdk`, `FastMCP`) and classify candidate routes/tools across the **Six Agentic Risk Categories**:

| Risk Tag | Examples of Actions to Guard |
| :--- | :--- |
| `financial` | `provision_addon`, `upgrade_plan`, `create_refund`, `scale_compute` |
| `destructive` | `delete_database`, `delete_project`, `purge_records`, `revoke_api_key` |
| `external_comms` | `send_broadcast_email`, `send_sms_campaign`, `publish_public_post` |
| `security` | `iam.grant_role`, `make_resource_public`, `export_bulk_records` |
| `velocity` | Bulk creation/dispatch routes susceptible to runaway agent retry loops |
| `production` | Actions that may run freely in `staging`/`sandbox` but require approval in `production` |

Present a concise table of discovered routes/tools with recommended `action` keys, `riskTags`, `failMode`, and suggested policy effect (`require_approval`, `deny`, or `allow` + `counter`) before editing code if the scope is ambiguous.

---

## Step 2: Initialize Config & Verify Policies Locally

Create or update `limitry.config.json` (via `limitry init` or directly) with starter actions, rules, and dry-run test cases, then validate offline with `@limitry/cli`:

```bash
npx @limitry/cli init
npx @limitry/cli test
```

Ensure project-wide invariants (such as production deletions or hard velocity ceilings) use `"locked": true` so per-tenant overrides cannot weaken them.

---

## Step 3: Wire the SDK Transparently

### TypeScript (`@limitry/sdk`, Node >= 20 / Cloudflare Workers / Bun / Deno)

Install:
```bash
pnpm add @limitry/sdk
```

Create a single shared client instance (`src/lib/guardrails.ts`):
```ts
import { createLimitry, defineAction } from "@limitry/sdk";

export const guardrails = createLimitry({
  apiKey: process.env.LIMITRY_API_KEY!,
  environment: process.env.APP_ENV ?? "production",
});

export const provisionAddon = defineAction({
  action: "provision_addon",
  riskTags: ["financial", "production"],
  failMode: "closed",
  redactPaths: ["paymentMethodRef"],
  summary: (p: { addonId: string; monthlyCostCents: number }) =>
    `Enable add-on "${p.addonId}" ($${(p.monthlyCostCents / 100).toFixed(2)}/mo)`,
});
```

#### Hono Middleware (`@limitry/sdk/hono`)
```ts
import { limitryGuard } from "@limitry/sdk/hono";

app.post(
  "/api/v1/addons",
  limitryGuard({
    client: guardrails,
    action: provisionAddon,
    getTenantId: (c) => c.get("auth").workspaceId,
    getCaller: (c) => ({
      id: c.get("auth").keyId,
      type: c.get("auth").isApiKey ? "agent" : "human",
    }),
    // Optional: skip interactive human browser sessions
    skip: (c) => !c.get("auth").isApiKey,
    getParams: (c) => c.req.json(),
    // Format responses in the host app's own schema (zero Limitry branding)
    onRequireApproval: (c, decision) =>
      c.json(
        {
          ok: false,
          code: "workspace_approval_required",
          message: "Workspace admin approval is required before enabling this add-on.",
          approvalId: decision.approval.id,
          expiresAt: decision.approval.expiresAt,
        },
        403,
      ),
  }),
  handler,
);
```

- For **Express** use `import { limitryGuard } from "@limitry/sdk/express"`.
- For **Fastify** use `import { limitryGuard } from "@limitry/sdk/fastify"` as a route `preHandler`.
- For **Web Fetch / Next.js Route Handlers** use `guardRequest(request, options)` from `@limitry/sdk` (pass pre-parsed `params` or let `guardRequest` clone the `Request` so the original body stream remains readable).

#### MCP Server Tool Wrapper (`@limitry/sdk/mcp`)
```ts
import { wrapMcpTool } from "@limitry/sdk/mcp";

server.registerTool(
  "delete_database",
  {
    description: "Permanently deletes a database instance.",
    inputSchema: {
      databaseId: z.string(),
      approvalToken: z.string().optional().describe("One-time approval token if previously requested."),
    },
  },
  wrapMcpTool(
    {
      client: guardrails,
      action: defineAction({ action: "delete_database", riskTags: ["destructive", "production"] }),
      getTenantId: (_args, extra) => extra.authInfo.workspaceId,
      getCaller: (_args, extra) => ({ id: extra.authInfo.clientId, type: "agent" }),
    },
    // `approvalToken` is verified, atomically consumed, and stripped before handler & params_hash
    async ({ databaseId }, extra) => {
      await dropDatabase(extra.authInfo.workspaceId, databaseId);
      return { content: [{ type: "text", text: `Database ${databaseId} deleted.` }] };
    },
  ),
);
```

### Python (`limitry` for FastAPI & FastMCP)

Install:
```bash
uv add limitry
```

#### FastAPI Dependency (`limitry.limitry_guard`)
```python
from fastapi import Depends, FastAPI, Request
from limitry import CallerContext, create_limitry, define_action, limitry_guard

guardrails = create_limitry(api_key=os.environ["LIMITRY_API_KEY"], environment="production")
provision_addon = define_action("provision_addon", risk_tags=["financial", "production"])

require_addon_guard = limitry_guard(
    client=guardrails,
    action=provision_addon,
    get_tenant_id=lambda req: req.state.workspace_id,
    get_caller=lambda req: CallerContext(id=req.state.key_id, type="agent"),
)

@app.post("/api/v1/addons", dependencies=[Depends(require_addon_guard)])
async def create_addon(payload: dict):
    ...
```

#### FastMCP Tool Wrapper (`limitry.wrap_mcp_tool`)
```python
from limitry import CallerContext, define_action, wrap_mcp_tool

delete_db_action = define_action("delete_database", risk_tags=["destructive", "production"])

@mcp.tool()
@wrap_mcp_tool(
    client=guardrails,
    action=delete_db_action,
    get_tenant_id=lambda _args: get_current_workspace_id(),
    get_caller=lambda _args: CallerContext(id=get_current_agent_id(), type="agent"),
)
async def delete_database(databaseId: str, approvalToken: str | None = None):
    await drop_database(databaseId)
    return {"deleted": databaseId}
```

---

## Step 4: Wire Host-Native Approvals & Webhooks

1. **Receive Signed Webhooks:** Add an internal endpoint on the host backend verified with `constructWebhookEvent` (TS) or `construct_webhook_event` (Python). On `approval.requested`, notify the end-user through the host app's own in-app inbox, Slack bot, or branded email linking to the **host app's own approval URL**.
2. **Approve Inside Host App:** When the authenticated end-user clicks `[Approve Once]` in the host UI, the host backend calls `guardrails.approvals.approve(approvalId, { tenantId, approverRef: userId })` and receives the short-lived Ed25519 `approvalToken` synchronously to hand back to the user/agent or resume the host's workflow.
3. **Optional End-User Settings:** Expose per-tenant thresholds and velocity caps inside the host app's Settings page using `guardrails.tenantPolicies.get(...)` and `guardrails.tenantPolicies.upsert(...)`.

---

## Step 5: Verification Checklist Before Opening a PR

- [ ] Only high-impact routes/tools are wrapped; read routes remain untouched.
- [ ] Zero occurrences of `"limitry"` appear in end-user API responses, MCP tool outputs, or email templates.
- [ ] `approvalToken` is passed via neutral `X-Approval-Token` (HTTP) or `approvalToken` (MCP) and stripped before business logic & `params_hash`.
- [ ] Parameter tampering (`params_mismatch`) and token replay (`approval_token_replayed`) are covered by tests.
- [ ] `npx @limitry/cli test` passes against `limitry.config.json`.
