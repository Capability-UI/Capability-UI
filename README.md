# Grantbound Core

**The future of software is a permissions table.**

## Goal

The future of software is a permissions table, because agents, not humans, will control data reads, writes, and delegations. Software has to be built from the ground up around a permission structure that assumes agents are the ones operating the system.

As your product evolves, your background data structures will grow and change on your terms, while the permissions governing that data must expand across every permutation of roles, delegations, business rules, and regulations like HIPAA. Grantbound scopes that permission structure into your software and database in one consistent, expansible way. You focus on the goal of the system, the business rules, the business logic, and the database structures. Then you hand the permission structure to Grantbound so traditional UIs, generative UIs, APIs, MCP servers, and agentic surfaces can all be built off it simply, consistently, and with full control over every surface.

Grantbound Core (`@grantbound/core`) does not create, host, schedule, or manage agents, and it does not replace authentication. It registers your data resources, capabilities, and agent runtimes, then enforces deterministic policy evaluation across every human and agent surface.

## Implementation status

Version `0.5.0` ships with **zero-dependency reference runtimes in both TypeScript (`@grantbound/core`, Node.js 22.5+) and Python (`grantbound`, Python 3.11+)** with full API, cryptographic, MCP 2025, and SQLite/PostgreSQL interoperability. Both runtimes include an in-memory reference engine, SQLite/PostgreSQL persistence primitives, tamper-evident hash-chained receipts, obligation-only `policy.guardrail()` escalation rules, and a zero-dependency WebMCP bridge. SQLite is the recommended embedded backend (`openNodeSqlite()` in TypeScript over `node:sqlite`, `open_sqlite()` in Python over stdlib `sqlite3`, sharing the exact same `GRANTBOUND_SQLITE_SCHEMA`); `PostgresPersistence` provides full read/write parity for server deployments. Both SDKs produce byte-for-byte identical canonical JSON hashes, HMAC confirmation and approval tokens, and SHA-256 receipt hash chains so TypeScript and Python services can share the same database and verify each other's audit logs.

When `persistence` is configured, Grantbound auto-wires `PersistentReceiptSink`, persists declarative policy mutations (`persistPolicies` / `persist_policies`), and provides `hydrate()` and `flushPersistence()` / `flush_persistence()`. Authentication, identity proofing, transport hosting, and provider handlers remain host integrations. See [Grantbound data model](docs/docs/architecture/data-model.md) for the SQL schema and repository design, and [Python SDK](docs/docs/build/python-sdk.md) for the Python guide.

## Implemented features

- Typed resource and capability contracts (TypeScript and Python `0.5.0` full parity)
- Separate `discover`, `inspect`, `read`, `create`, `update`, `delete`, `move`, `execute`, `share`, and `delegate` operations
- Deny-by-default policy evaluation (`denyByDefault()` / `deny_by_default()` alias makes intent explicit)
- Fail-closed global `denyOverrides` (explicit `deny` overrides `allow` at any priority by default)
- Obligation-only `policy.guardrail()` (`effect: 'escalate'`) and `maxCustomPolicyPriority` to enforce system guardrails without widening access
- Subject matching by ID, role, type, or wildcard
- Authorized projections for agents, WebMCP (`bindWebMcpContext` / `bind_web_mcp_context`), and renderers
- Schema and side-effect metadata on capabilities with static ReDoS regex validation
- `prepare()`, `prepareRead()` / `prepare_read()`, `execute()`, and `executeWithResult()` / `execute_with_result()` for guarded reads and actions with output redaction and quota enforcement
- Single-use confirmation binding to `{ capability, operation, input, policyVersion, subjectId, scope, purpose, requestId }` plus single-use `jti` HMAC approval tokens (`issueApprovalToken` / `verifyApprovalToken`)
- Field-level `writable` permissions on authorized views
- `Projector.redact()` and `redactValue()` / `redact_value()` to apply DAG-safe field obligations outside the read path
- Hash-chained, signable receipts (`MemoryReceiptSink`, `PersistentReceiptSink`, `verifyReceiptChain()`) with atomic cross-restart reversal tracking and tombstone scrubbing
- Multi-hop attenuated delegation grants with purpose, expiration, operation, scope, obligation limits, audit receipts, and live `resolveSubject` / `resolve_subject` re-evaluation
- `revokeGrant()` / `revoke_grant()` to cascade-revoke descendant grants before expiry (in-memory, SQLite, and PostgreSQL)
- MCP 2025 JSON-RPC profile (`initialize`, `ping`, `resources/prepare`, `resources/read`, `resources/templates/list`, `resources/subscribe`, `resources/unsubscribe`, `tools/prepare`, `tools/call` with `structuredContent`, `prompts/get` with receipts)
- MCP-shaped `grantbound-core` CLI (`runGrantboundCli` / `run_grantbound_cli`) for the same methods from a terminal
- Full SQLite and PostgreSQL persistence parity (`saveResource`, `deleteResource`, `savePolicy`, `deletePolicy`, `validDuring`, delegation subject attributes, single-statement SQL receipt scrubbing)
- Cross-language parity verified in CI between Node.js and Python over shared hashes, tokens, and SQLite databases
- No dependency on an agent framework, UI framework, database, or MCP implementation

## Learn by example

The [from zero to production](docs/docs/build/from-zero-to-production.md) walkthrough starts with one owner, one resource, and full authority. Path A grows that system through MCP conversations. Path B hardcodes the same contracts in host TypeScript. Path C repeats Path A with the `grantbound-core` CLI. [Generative UI](docs/docs/build/generative-ui.md) shows how to render an authorized view.

Runnable hosts live in [`examples/`](examples/README.md): Meridian (CRM), Clearline (service desk), and Keel (warehouse with a copilot that generates the floor). Each process serves a product UI, a SQLite data explorer, and MCP.

## Install

### TypeScript / Node.js (`@grantbound/core`)

Install from public npm:

```bash
npm i @grantbound/core
```

Or install `0.5.0` directly from the public GitHub Release tarball (no token or `.npmrc` required; pass `--allow-remote=all` on npm 12+):

```bash
npm i --allow-remote=all https://github.com/Grantbound/grantbound/releases/download/v0.5.0/grantbound-core-0.5.0.tgz
```

Or install from the public GitHub tag (pass `--allow-git=all` on npm 12+):

```bash
npm i --allow-git=all github:Grantbound/grantbound#v0.5.0
```

### Python (`grantbound`)

Install the zero-dependency Python 3.11+ package from PyPI:

```bash
pip install grantbound
```

Or install directly from the `python/` subdirectory on GitHub:

```bash
pip install "git+https://github.com/Grantbound/grantbound.git#subdirectory=python"
```

See [python/README.md](python/README.md) and the [Python SDK guide](docs/docs/build/python-sdk.md) for quickstart examples and API conventions.

Maintainer publish steps: [docs/developer/publishing.md](docs/developer/publishing.md).

## Read data

```ts
import { Grantbound, type Resource, type Subject } from '@grantbound/core';

const grantbound = new Grantbound();
const john: Subject = {
  id: 'user:john', type: 'user', authenticated: true,
  attributes: { workspaceId: 'acme' }
};

const contacts: Resource = {
  id: 'crm.contacts', type: 'data', version: '1.0',
  sensitivity: 'confidential',
  schema: { type: 'object' },
  read: async ({ scope }) => db.contacts.findMany({
    where: { workspaceId: scope?.workspaceId }
  })
};
grantbound.register(contacts);

// Discovery and reading are separate policy decisions.
grantbound.policy.allow({
  id: 'john-discover-contacts', principal: { id: john.id },
  operation: 'discover', resource: { id: contacts.id }, priority: 10
});
grantbound.policy.allow({
  id: 'john-read-contacts', principal: { id: john.id },
  operation: 'read', resource: { id: contacts.id },
  scope: { workspaceId: 'acme' }, priority: 10
});

const result = await grantbound.read({
  subject: john, resource: contacts.id,
  scope: { workspaceId: 'acme' }, fields: ['id', 'name'],
  purpose: 'contact_lookup', context: { channel: 'web' }
});
```

## Execute a tool

```ts
import { Grantbound, defineCapability, subject } from '@grantbound/core';

const grantbound = new Grantbound({ confirmationKey: process.env.GB_CONFIRM_KEY });
const john = subject('user:john');
let sent = false;

grantbound.register(defineCapability({
  id: 'mail.send', version: '1.0', operation: 'execute',
  schema: { type: 'object' },
  inputSchema: { type: 'object', required: ['to', 'body'] },
  outputSchema: { type: 'object' },
  sensitivity: 'confidential', sideEffects: ['external_message'],
  risk: 'high', confirmation: 'explicit', idempotency: 'required',
  reversibility: 'irreversible',
  handler: async input => { sent = true; return { sent, input }; }
}));
grantbound.policy.allow({
  id: 'john-send-mail', principal: { id: john.id },
  operation: 'execute', resource: { id: 'mail.send' }, priority: 10
});

const input = { to: ['person@example.com'], body: 'Hello' };
const prepared = await grantbound.prepare({
  subject: john, capability: 'mail.send', input,
  purpose: 'personal_message', context: { channel: 'web' }
});
const receipt = await grantbound.execute({
  ...prepared.request,
  idempotencyKey: 'mail-1',
  confirmation: { inputHash: prepared.inputHash, confirmedBy: john.id }
});
```

## Use an external agent runtime

Grantbound supplies the policy boundary, not the agent loop:

```ts
import { Grantbound, subject, type Resource } from '@grantbound/core';

const grantbound = new Grantbound();
const agentResource: Resource = {
  id: 'agent:research', type: 'agent', version: '1.0',
  sensitivity: 'confidential', schema: {
    type: 'object', properties: { task: { type: 'string' } }
  }, metadata: {
    runtime: 'external-framework', endpoint: 'https://agent.example/mcp',
    supportedTasks: ['research'], risk: 'medium'
  }
};
grantbound.register(agentResource);

// The host supplies LangGraph, AutoGen, CrewAI, an SDK, or a custom runtime.
// Grantbound authorizes the call around that runtime.
const result = await grantbound.execute({
  subject: subject('user:john'), capability: 'agent.research.invoke',
  input: { task: 'summarize public sources' }, context: {
    purpose: 'market_scan'
  }
});
```

## CLI

The `grantbound-core` binary is an MCP client. Point it at a host module that exports `{ grantbound }`:

```bash
npx grantbound-core --host ./dist/setup.js --subject user:admin tools list
npx grantbound-core --host ./dist/setup.js --subject user:bob resources read grantbound://crm.contacts
```

See [Grantbound CLI](docs/docs/runtimes/cli.md) and Path C in the walkthrough.

## Specification

The complete specification is versioned with the repository in [`SPECIFICATION.md`](SPECIFICATION.md) and [`specification/index.html`](specification/index.html). The Docusaurus site serves it at `/specification/`.


The comprehensive developer documentation lives in `docs/` and builds with Docusaurus 3.

```bash
cd docs
npm install
npm run start       # local development server
npm run typecheck
npm run build       # production static site
npm run serve       # serve the production build locally
```

The docs cover the complete runtime flow, resource and capability modeling, authorization, scopes, redaction, confirmations, delegation, external agent runtimes, MCP, the CLI, generative UI, receipts, subscriptions, testing, and production hardening.

## Development

```bash
# TypeScript (@grantbound/core)
npm install
npm test       # build and run the Node test suite
npm run check  # TypeScript type check without emitting files
npm run build  # emit dist/ and declaration files

# Python (grantbound)
pip install -e "./python[dev]"
pytest -v python/tests  # runs unit, hardening, and Node<->Python cross-language parity tests
```

Requirements: Node.js 22.5 or newer (see `.nvmrc`) for TypeScript, and Python 3.11 or newer for Python. Authentication and identity proofing remain host responsibilities. Persistent policy and receipt stores, production transport deployment, and framework-specific renderers or agent-runtime adapters can be supplied through the exported interfaces.

Set `confirmationKey` / `confirmation_key` on `Grantbound` so confirmation hashes are HMAC-SHA256. Plain SHA-256 is only a fallback when no key is configured and is weak for short inputs. See [CHANGELOG](CHANGELOG.md) for migration notes.
