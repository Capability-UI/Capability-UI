---
id: delegation
title: Delegation to an external assistant
sidebar_label: Delegation
description: Issue and enforce short-lived, purpose-bound grants to external agents.
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Delegation to an external assistant

Delegation lets one subject give another subject a bounded ability to execute a capability. The recipient still has its own identity. The grant contains the recipient, capability, allowed operations, scope, purpose, and expiration.

## Issue a grant

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
import { Grantbound, defineCapability, subject } from '@grantbound/core';

const grantbound = new Grantbound();
const owner = subject('user:john', { role: 'owner', workspace: 'acme' });
const worker = subject('agent:research-worker', { role: 'worker', workspace: 'acme' });

const searchPublicSources = defineCapability({
  id: 'research.search-public', operation: 'execute', version: '1.0', sensitivity: 'public', schema: { type: 'object' },
  inputSchema: { type: 'object', required: ['query'] }, outputSchema: { type: 'array' },
  sideEffects: [], risk: 'low', confirmation: 'none', idempotency: 'supported',
  reversibility: 'reversible', handler: async input => ({ input, sources: [] }),
});
grantbound.register(searchPublicSources);

grantbound.policy.allow({
  id: 'owner-may-delegate-search', principal: { id: owner.id }, operation: ['execute', 'delegate'],
  resource: { id: searchPublicSources.id }, priority: 20,
});

const grant = await grantbound.delegate({
  from: owner,
  to: worker,
  capability: searchPublicSources.id,
  operations: ['execute'],
  purpose: 'research',
  expiresInMs: 15 * 60 * 1000,
});
console.log(grant.id, grant.expiresAt);
```

</TabItem>
<TabItem value="python" label="Python">

```python
from grantbound import Grantbound, define_capability, subject

grantbound = Grantbound()
owner = subject("user:john", {"role": "owner", "workspace": "acme"})
worker = subject("agent:research-worker", {"role": "worker", "workspace": "acme"})

search_public_sources = define_capability(
    id="research.search-public",
    operation="execute",
    version="1.0",
    sensitivity="public",
    schema={"type": "object"},
    input_schema={"type": "object", "required": ["query"]},
    output_schema={"type": "array"},
    side_effects=[],
    risk="low",
    confirmation="none",
    idempotency="supported",
    reversibility="reversible",
    handler=lambda inp, _ctx: {"input": inp, "sources": []},
)
grantbound.register(search_public_sources)

grantbound.policy.allow(
    id="owner-may-delegate-search",
    principal={"id": owner.id},
    operation=["execute", "delegate"],
    resource={"id": search_public_sources.id},
    priority=20,
)

grant = await grantbound.delegate(
    from_subject=owner,
    to_subject=worker,
    capability=search_public_sources.id,
    operations=["execute"],
    purpose="research",
    expires_in_ms=15 * 60 * 1000,
)
print(grant.id, grant.expires_at)
```

</TabItem>
<TabItem value="mcp" label="MCP">

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "subjectId": "user:john",
    "name": "workspace.delegate",
    "arguments": {
      "to": "agent:research-worker",
      "capability": "research.search-public",
      "operations": ["execute"],
      "purpose": "research",
      "expiresInMs": 900000
    },
    "confirmation": { "confirmedBy": "user:john" }
  }
}
```

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound-core --host ./dist/setup.js --subject user:john \
  tools call workspace.delegate \
  --args '{"to":"agent:research-worker","capability":"research.search-public","operations":["execute"],"purpose":"research","expiresInMs":900000}' \
  --confirm
```

</TabItem>
</Tabs>

The grant is stored by Grantbound (persisted automatically when a SQLite or PostgreSQL persistence store is configured) and emits an audit receipt with `operation: 'delegate'`. Note that the delegator must hold both `delegate` and the delegated operation(s) (such as `execute`), because Grantbound re-evaluates the root delegator's live authority when the grant is used.

## Execute with the grant

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
const receipt = await grantbound.execute({
  subject: worker,
  capability: searchPublicSources.id,
  input: { query: 'contract renewal practices' },
  delegation: grant,
  purpose: 'research',
  context: { purpose: 'research' },
});

console.log(receipt.status, receipt.decision.reasonCode);
```

</TabItem>
<TabItem value="python" label="Python">

```python
receipt = await grantbound.execute(
    subject=worker,
    capability=search_public_sources.id,
    input={"query": "contract renewal practices"},
    delegation=grant,
    purpose="research",
    context={"purpose": "research"},
)

print(receipt.status, receipt.decision.reason_code)
```

</TabItem>
<TabItem value="mcp" label="MCP">

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "subjectId": "agent:research-worker",
    "name": "research.search-public",
    "arguments": { "query": "contract renewal practices" },
    "context": { "purpose": "research" },
    "delegation": {
      "id": "grant-id",
      "from": { "id": "user:john" },
      "to": { "id": "agent:research-worker" },
      "capability": "research.search-public",
      "operations": ["execute"],
      "purpose": "research",
      "expiresAt": "2030-01-01T00:00:00Z"
    }
  }
}
```

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound-core --host ./dist/setup.js --subject agent:research-worker \
  --purpose research \
  tools call research.search-public \
  --args '{"query":"contract renewal practices"}' \
  --delegation '{"id":"grant-id","from":{"id":"user:john"},"to":{"id":"agent:research-worker"},"capability":"research.search-public","operations":["execute"],"purpose":"research","expiresAt":"2030-01-01T00:00:00Z"}'
```

</TabItem>
</Tabs>

The recipient and capability must match the grant. The grant must be stored in the current Grantbound instance, unexpired, purpose-matching, and limited to `execute`. Grantbound re-evaluates the root delegator (using `resolveSubject` / `resolve_subject` if configured), merges grant obligations, and checks that any explicit current `deny` still wins.

## Attenuate grants for a team

A coordinator can issue separate grants to separate workers:

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
const publicSearchGrant = await grantbound.delegate({
  from: owner, to: worker, capability: searchPublicSources.id,
  operations: ['execute'], scope: { domain: 'public' },
  purpose: 'research', expiresInMs: 10 * 60 * 1000,
});
```

</TabItem>
<TabItem value="python" label="Python">

```python
public_search_grant = await grantbound.delegate(
    from_subject=owner,
    to_subject=worker,
    capability=search_public_sources.id,
    operations=["execute"],
    scope={"domain": "public"},
    purpose="research",
    expires_in_ms=10 * 60 * 1000,
)
```

</TabItem>
<TabItem value="mcp" label="MCP">

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "tools/call",
  "params": {
    "subjectId": "user:john",
    "name": "workspace.delegate",
    "arguments": {
      "to": "agent:research-worker",
      "capability": "research.search-public",
      "operations": ["execute"],
      "purpose": "research",
      "expiresInMs": 600000,
      "scope": { "domain": "public" }
    },
    "confirmation": { "confirmedBy": "user:john" }
  }
}
```

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound-core --host ./dist/setup.js --subject user:john \
  tools call workspace.delegate \
  --args '{"to":"agent:research-worker","capability":"research.search-public","operations":["execute"],"purpose":"research","expiresInMs":600000,"scope":{"domain":"public"}}' \
  --confirm
```

</TabItem>
</Tabs>

Do not pass the owner’s subject to the worker’s downstream calls. The worker calls Grantbound as `agent:research-worker`, which makes the boundary visible in policies and receipts.

## Revocation

Revoke a grant at any time with `await grantbound.revokeGrant(grant.id)` in TypeScript or `await grantbound.revoke_grant(grant.id)` in Python. Revoking a parent grant cascades to all child grants in the delegation chain, persists the revocation and increments the durable policy revision when a store is configured, and triggers view invalidation listeners. Send an `access_removed` event to subscribers when a source permission is revoked.
