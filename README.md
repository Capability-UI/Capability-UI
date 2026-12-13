# Grantbound Core

**The future of software is a permissions table.**

## Goal

The future of software is a permissions table, because agents, not humans, will control data reads, writes, and delegations. Software has to be built from the ground up around a permission structure that assumes agents are the ones operating the system.

As your product evolves, your background data structures will grow and change on your terms, while the permissions governing that data must expand across every permutation of roles, delegations, business rules, and regulations like HIPAA. Grantbound scopes that permission structure into your software and database in one consistent, expansible way. You focus on the goal of the system, the business rules, the business logic, and the database structures. Then you hand the permission structure to Grantbound so traditional UIs, generative UIs, APIs, MCP servers, and agentic surfaces can all be built off it simply, consistently, and with full control over every surface.

Grantbound Core (`@grantbound/core`) does not create, host, schedule, or manage agents, and it does not replace authentication. It registers your data resources, capabilities, and agent runtimes, then enforces deterministic policy evaluation across every human and agent surface.

## Implementation status

Version `0.4.0` is a dependency-free protocol runtime with an in-memory reference engine and SQLite/PostgreSQL persistence primitives. It requires Node.js 22.5 or newer. SQLite is the recommended embedded backend: `openNodeSqlite()` (over Node's built-in `node:sqlite`, no extra dependency), `GRANTBOUND_SQLITE_SCHEMA`, and `SqliteGrantboundPersistence` implement the `GrantboundPersistence` interface; `PostgresPersistence` remains available for server deployments. It implements the Grantbound semantic core: resource and capability registration, deterministic policy evaluation, authorized views, field redaction, guarded execution, keyed confirmation hashes, subject-bound action tokens, delegation, subscriptions, MCP JSON-RPC mapping, adapter contracts, and receipts.

Grantbound does not currently persist resources or policies to SQL by itself. The host application owns database schemas, migrations, policy loading, transaction boundaries, durable receipt storage, authentication, and provider handlers. The Docusaurus site includes a PostgreSQL schema and repository design in [Grantbound data model](docs/docs/architecture/data-model.md).

## Implemented features

- Typed resource and capability contracts
- Separate `discover`, `inspect`, `read`, `create`, `update`, `delete`, `move`, `execute`, `share`, and `delegate` operations
- Deny-by-default policy evaluation (`denyByDefault()` alias makes intent explicit)
- Explicit deny precedence at equal priority
- Subject matching by ID, role, type, or wildcard
- Authorized projections for agents and renderers
- Schema and side-effect metadata on capabilities
- `prepare()` and `execute()` for guarded actions
- Confirmation binding to an input hash
- Field-level `writable` permissions on authorized views
- `Projector.redact()` to apply field obligations outside the read path
- Receipt generation through an in-memory or injected receipt sink
- Delegation grants with purpose, expiration, operation, and scope limits
- `revokeGrant()` to invalidate a grant before it expires (in-memory and PostgreSQL)
- `resources/templates/list` MCP method for inspectable resource schemas
- MCP-shaped `grantbound` CLI (`runGrantboundCli`, `createGrantboundCli`) for the same methods from a terminal
- `validDuring` time-window support in PostgreSQL persistence
- No dependency on an agent framework, UI framework, database, or MCP implementation

## Learn by example

The [from zero to production](docs/docs/build/from-zero-to-production.md) walkthrough starts with one owner, one resource, and full authority. Path A grows that system through MCP conversations. Path B hardcodes the same contracts in host TypeScript. Path C repeats Path A with the `grantbound` CLI. [Generative UI](docs/docs/build/generative-ui.md) shows how to render an authorized view.

Runnable hosts live in [`examples/`](examples/README.md): Meridian (CRM), Clearline (service desk), and Keel (warehouse with a copilot that generates the floor). Each process serves a product UI, a SQLite data explorer, and MCP.

## Install

Install `0.4.0` directly from the public GitHub Release tarball (no token or `.npmrc` required; pass `--allow-remote=all` on npm 12+):

```bash
npm i --allow-remote=all https://github.com/Grantbound/grantbound/releases/download/v0.4.0/grantbound-core-0.4.0.tgz
```

Or install directly from the public GitHub tag (pass `--allow-git=all` on npm 12+):

```bash
npm i --allow-git=all github:Grantbound/grantbound#v0.4.0
```

Alternatively, `@grantbound/core` is mirrored on GitHub Packages (`npm.pkg.github.com`). Because GitHub Packages' npm registry requires authentication even for public packages, installing from GitHub Packages requires a personal access token (classic) with `read:packages` (do not commit the token):

```ini
# .npmrc
@grantbound:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=TOKEN
```

```bash
npm i @grantbound/core@0.4.0
```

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

const grantbound = new Grantbound();
const john = subject('user:john');
let sent = false;

grantbound.register(defineCapability({
  id: 'mail.send', operation: 'execute',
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

The `grantbound` binary is an MCP client. Point it at a host module that exports `{ grantbound }`:

```bash
npx grantbound --host ./dist/setup.js --subject user:admin tools list
npx grantbound --host ./dist/setup.js --subject user:bob resources read grantbound://crm.contacts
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
npm install
npm test       # build and run the Node test suite
npm run check  # TypeScript type check without emitting files
npm run build  # emit dist/ and declaration files
```

Requirements: Node.js 22.5 or newer (see `.nvmrc`). Authentication and identity proofing remain host responsibilities. Persistent policy and receipt stores, production transport deployment, and framework-specific renderers or agent-runtime adapters can be supplied through the exported interfaces.

Set `confirmationKey` on `Grantbound` so confirmation hashes are HMAC-SHA256. Plain SHA-256 is only a fallback when no key is configured and is weak for short inputs. See [CHANGELOG](CHANGELOG.md) for 0.3.0 host migration notes.
