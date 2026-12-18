---
id: api-reference
title: API reference
description: Public exports in @grantbound/core (TypeScript) and grantbound (Python).
---

# API reference

The TypeScript declarations in `src/index.ts` and the Python exports in `python/src/grantbound/__init__.py` are the source of truth. This page groups the public exports by responsibility.

## Main runtime

### `Grantbound`

- `new Grantbound(receipts | options)` or `denyByDefault(options)` creates a runtime. Options include `receipts`, `persistence`, `confirmationKey`, `writeDeniedReceipts`, `summarizeResult`, `approverPolicy`, `strictDelegation`, `denyOverrides` (default `true`), `hashChainReceipts` (default `true`), `signReceipt`, `maxCustomPolicyPriority`, and `persistPolicies` (default `true` when `persistence` is configured).
- `register(resource)` / `unregister(resourceId)` registers or removes a `Resource` or `Capability` and notifies `subscribeView` listeners.
- `registerAdapter(adapter)` attaches a `ResourceAdapter` or `ExecutionAdapter` to a registered resource.
- `policy.allow(...)`, `policy.deny(...)`, `policy.guardrail(...)`, `policy.replace(...)`, and `policy.remove(id)` manage rules with deduplicated IDs. `policy.guardrail()` creates an obligation-only `effect: 'escalate'` policy that never grants access on its own and never overrides `deny`.
- `authorize(request)`, `authorizeSync(request)`, and `authorizeBatch(requests)` evaluate policy decisions. Unmatched unauthenticated requests return `NO_ACCOUNT`; unmatched authenticated requests return `NO_MATCHING_ALLOW`.
- `simulate(request)` performs a dry-run evaluation (including active delegations) without writing receipts.
- `discover(request)` returns resources allowed for `discover`.
- `project(request)` returns an `AuthorizedView` with resources, executable capabilities, and single-use action tokens.
- `read(request)` reads through a resource adapter, enforces `fieldsWithin`, `redact`, `rate_limit`, `budget_cap`, and confirmation obligations, and records a receipt.
- `prepare(request)` validates, authorizes, persists the prepared binding, and returns `{ request, inputHash, preview, obligations, requiresConfirmation }`.
- `execute(request)` and `executeWithResult(request)` validate, re-authorize, verify single-use confirmation or multi-hop delegation, enforce quotas, redact outputs, invoke the handler, and record a hash-chained receipt.
- `issueApprovalToken(...)` and `verifyApprovalToken(...)` create and verify HMAC-signed approval tokens bound to `inputHash`, `subjectId`, `approverId`, and `policyVersion`.
- `delegate(request)` and `revokeGrant(grantId)` manage attenuated multi-hop `DelegationGrant` chains with durable persistence and cascading revocation.
- `reverse(receiptId, request)` executes a registered `reverseCapability` once per receipt and persists `reversedAt` to prevent cross-restart reversal replay.
- `verifyReceiptChain()` verifies SHA-256 hash-chain integrity across recorded receipts; `flushPersistence()` awaits pending background persistence writes.
- `subscribe(request)` / `subscribeView(listener)` / `publish(event)` manage authorized resource and view-invalidation subscriptions.

## Constructors and helpers

```ts
import {
  bindWebMcpContext,
  capability,
  conditions,
  defineCapability,
  denyByDefault,
  inMemoryReceipts,
  isSafeRegexPattern,
  projectToWebMcpTools,
  resource,
  subject,
} from '@grantbound/core';
```

- `subject(id, attributes?, authenticated?)` creates the example subject shape (`user`, `agent`, `service`, `group`). Use verified identity data in production.
- `resource(id, version?)` creates a `ResourceRef`.
- `capability(id)` creates a capability `ResourceRef`.
- `defineCapability(config)` adds `type: 'capability'` and safe delete defaults to a capability definition.
- `inMemoryReceipts()` creates a bounded, hash-chained `MemoryReceiptSink`. When `options.persistence` is configured without custom `options.receipts`, `Grantbound` auto-wires `PersistentReceiptSink`.
- `createGrantbound(options)` / `denyByDefault(options)` creates a closed-by-default runtime.
- `canonicalConfirmationHash({ capability, operation, input, policyVersion, subjectId?, scope?, purpose? }, confirmationKey?)` computes the subject-, scope-, and purpose-bound HMAC confirmation digest. `canonicalInputHash` remains for non-confirmation hashing.
- `stripReceiptContent(receipt)`, `scrubReceiptsForResource(receipts, resourceId)`, and `grantbound.scrubForResource(resourceId)` drop summaries and confirmation material after a hard delete. SQLite and PostgreSQL persistence stores execute single-statement SQL scrubs.
- `verifyActionToken(view, token)` finds a token in an authorized view for client-side routing.
- `isSafeRegexPattern(pattern)` validates regex patterns statically against ReDoS backtracking constructs.
- `conditions`: `subjectIs`, `roleIs`, `ownerIsSubject`, `resourceInWorkspace`, `fieldsWithin`, `purposeIs`, `approvalPresent`, `timeBetween` (including overnight UTC windows), `deviceTrustAtLeast`, `mfaRecent`, `recipientCountAtMost`, `amountAtMost`, `domainIs`, `queryContainsNoSecrets`, `inputFieldEquals`, plus serializable declarative helpers `inputPrefix`, `inputEq`, `provenanceAbsent`, and `provenancePresent`.

## Core types

- `Subject`: `id`, `type`, `authenticated`, and arbitrary `attributes`.
- `Resource`: identity, type, version, sensitivity, schema, owner, metadata, and optional `read` function.
- `Capability`: a resource with operation, input and output schemas, side effects, risk, confirmation, idempotency, reversibility, and handler.
- `Policy`: principal, operation, resource, effect (`allow`, `deny`, or `escalate`), optional `system`, scope, conditions, obligations, priority, `validDuring`, and expiry.
- `Decision`: effect, reason code, matched policies, obligations, policy version, and request ID.
- `AuthorizedView`: subject-specific resources, capabilities, and policy version.
- `Receipt`: status, actor, capability, optional `operation`, optional input hash, decision, result summary, `reversibleBy`, `reversedAt`, hash-chain metadata (`seq`, `prevHash`, `eventHash`), optional `signature`, and timestamp. Never includes the raw input payload.
- `ReceiptQuery`: optional `requestId`, `actorId`, `capability`, `status`, `limit`, and `offset` filters for receipt lookup.
- `DelegationGrant`: source, recipient, capability, allowed operations, scope, purpose, optional `obligations`, `parentGrantId`, `maxDepth`, and expiration.

## MCP 2025 and WebMCP

- `createMCPServer({ grantbound, name, authenticate?, resolveContext?, resolveConfirmation?, exposePolicyMetadata?, listDiscoverableTools? })` returns an object with `handle(request)` and `closeAllSubscriptions()`.
- Supported methods: `initialize`, `ping`, `notifications/initialized`, `resources/list`, `resources/read`, `resources/templates/list`, `tools/list` (with MCP `annotations`), `tools/prepare`, `tools/call` (with `structuredContent` and redacted policy metadata by default), `prompts/list`, `prompts/get`, `resources/subscribe`, and `resources/unsubscribe`.
- `mountMCP(grantbound, remote, options)` and `mountMCPAsync(...)` mount remote MCP servers under a namespace with schema sanitization, caps, stale tool/resource unregister on `sync()`, and `unmount()`.
- `projectToWebMcpTools(view, options)` and `bindWebMcpContext(modelContext, options)` project authorized capabilities to browser WebMCP (`navigator.modelContext` / `document.modelContext`) with automatic `AbortController` revocation sync on policy or delegation changes.

## CLI profile

- `runGrantboundCli({ grantbound, argv })` maps `grantbound resources list`, `grantbound tools prepare`, and `grantbound tools call` onto MCP methods, binding `--subject` and `--purpose` into `--confirm`.
- `createGrantboundCli({ grantbound })` binds a host runtime for scripts and tests.
- The `grantbound` binary loads `--host <module>` and prints the JSON-RPC response.

## Persistence and adapter contracts

- `openNodeSqlite(location?)` + `GRANTBOUND_SQLITE_SCHEMA` + `SqliteGrantboundPersistence` + `migrateSqliteGrantboundSchema(handle)` provide embedded WAL-mode SQLite persistence with prepared-statement caching and serialized transactions.
- `GRANTBOUND_POSTGRES_SCHEMA` + `PostgresPersistence` + `sql/001_grantbound_initial.sql` provide full PostgreSQL persistence parity with `pg.Pool.connect()` transaction support.
- `IdentityAdapter`, `ResourceAdapter`, `ExecutionAdapter`, `PolicyAdapter`, and `RendererAdapter<T>` describe host integration boundaries.

## TypeScript and Python parity

Every runtime method, helper, persistence class, MCP/WebMCP bridge, and CLI entry point listed above has a 1:1 counterpart in the zero-dependency Python 3.11+ package (`grantbound`):

- **Naming convention:** TypeScript `camelCase` methods and fields map directly to Python `snake_case` (for example, `denyByDefault` -> `deny_by_default`, `defineCapability` -> `define_capability`, `openNodeSqlite` -> `open_sqlite`, `createMCPServer` -> `create_mcp_server`, `verifyReceiptChain` -> `verify_receipt_chain`, `from` -> `from_subject`, `to` -> `to_subject`).
- **Wire compatibility:** Python dataclasses expose `.to_dict()` and `.from_dict()` using the exact camelCase wire format of `@grantbound/core`, and dicts with camelCase keys are accepted wherever typed inputs are expected.
- **Sync and async callbacks:** Resource `read` functions, capability `handler` callbacks, conditions, and MCP auth hooks can be either synchronous functions or `async def` coroutines in Python.
- **Full guide:** See the [Python SDK guide](./build/python-sdk) for installation, persistence, MCP, CLI, and cross-language interoperability details.

## TypeScript imports

The npm package is ESM. Use `.js` extensions for relative imports in compiled TypeScript and import public types with `type` when your compiler settings require it.
