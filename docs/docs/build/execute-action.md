---
id: execute-action
title: Execute a capability
sidebar_label: Execute an action
description: Prepare, confirm, re-authorize, execute, and receipt a side-effecting action.
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Execute a capability

A capability is a typed action with metadata that tells clients what it accepts and what it may do. The handler is the host application service. Grantbound wraps the handler with validation and authorization. After registration, clients invoke it with `tools/call`.

## Define the action

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
import { Grantbound, defineCapability, subject } from '@grantbound/core';

const grantbound = new Grantbound();
const owner = subject('user:john', { role: 'owner', workspace: 'acme' });

const createTask = defineCapability({
  id: 'tasks.create',
  operation: 'create',
  version: '1.0.0',
  sensitivity: 'personal',
  schema: { type: 'object', description: 'Create one task in a workspace' },
  inputSchema: {
    type: 'object',
    properties: {
      title: { type: 'string' },
      workspace: { type: 'string' },
      dueDate: { type: 'string' },
    },
    required: ['title', 'workspace'],
  },
  outputSchema: { type: 'object', required: ['id'] },
  sideEffects: ['Creates a task visible to the workspace'],
  risk: 'medium',
  confirmation: 'explicit',
  idempotency: 'required',
  reversibility: 'reversible',
  handler: async (input, context) => {
    return { id: 'task-123', createdFrom: context.requestId, input };
  },
});

grantbound.register(createTask);
grantbound.policy.allow({
  id: 'owner-create-task',
  principal: { id: owner.id },
  operation: 'create',
  resource: { id: createTask.id },
  scope: { workspace: 'acme' },
  obligations: [{ type: 'write_receipt' }],
  priority: 10,
});
```

</TabItem>
<TabItem value="python" label="Python">

```python
from grantbound import Grantbound, define_capability, subject, write_receipt

grantbound = Grantbound()
owner = subject("user:john", {"role": "owner", "workspace": "acme"})

create_task = define_capability(
    id="tasks.create",
    operation="create",
    version="1.0.0",
    sensitivity="personal",
    schema={"type": "object", "description": "Create one task in a workspace"},
    input_schema={
        "type": "object",
        "properties": {
            "title": {"type": "string"},
            "workspace": {"type": "string"},
            "dueDate": {"type": "string"},
        },
        "required": ["title", "workspace"],
    },
    output_schema={"type": "object", "required": ["id"]},
    side_effects=["Creates a task visible to the workspace"],
    risk="medium",
    confirmation="explicit",
    idempotency="required",
    reversibility="reversible",
    handler=lambda inp, ctx: {"id": "task-123", "createdFrom": ctx.request_id, "input": inp},
)

grantbound.register(create_task)
grantbound.policy.allow(
    id="owner-create-task",
    principal={"id": owner.id},
    operation="create",
    resource={"id": create_task.id},
    scope={"workspace": "acme"},
    obligations=[write_receipt()],
    priority=10,
)
```

</TabItem>
<TabItem value="mcp" label="MCP">

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/list",
  "params": {
    "subjectId": "user:john",
    "goal": "create a task",
    "context": { "workspace": "acme" }
  }
}
```

`tasks.create` appears only when `create` is allowed. The handler itself is never sent over MCP.

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound --host ./dist/setup.js --subject user:john \
  --goal "create a task" --context '{"workspace":"acme"}' \
  tools list
```

</TabItem>
</Tabs>

## Prepare and show a preview

Grantbound `prepare()` is the host preview. MCP `tools/call` without confirmation is the same check: schema, policy, then `CONFIRMATION_REQUIRED` instead of a side effect.

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
const input = { title: 'Review renewal terms', workspace: 'acme' };
const prepared = await grantbound.prepare({
  subject: owner,
  capability: createTask.id,
  input,
  scope: { workspace: 'acme' },
  purpose: 'task-capture',
  context: { workspace: 'acme', purpose: 'task-capture' },
});

console.log(prepared.preview.capability);
console.log(prepared.preview.input);
console.log(prepared.preview.sideEffects);
console.log(prepared.inputHash);
```

</TabItem>
<TabItem value="python" label="Python">

```python
payload = {"title": "Review renewal terms", "workspace": "acme"}
prepared = await grantbound.prepare(
    subject=owner,
    capability=create_task.id,
    input=payload,
    scope={"workspace": "acme"},
    purpose="task-capture",
    context={"workspace": "acme", "purpose": "task-capture"},
)

print(prepared.preview.capability)
print(prepared.preview.input)
print(prepared.preview.side_effects)
print(prepared.input_hash)
```

</TabItem>
<TabItem value="mcp" label="MCP">

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "subjectId": "user:john",
    "name": "tasks.create",
    "arguments": { "title": "Review renewal terms", "workspace": "acme" },
    "context": { "workspace": "acme", "purpose": "task-capture" }
  }
}
```

Expected receipt: `status: denied`, `reasonCode: CONFIRMATION_REQUIRED`.

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound --host ./dist/setup.js --subject user:john \
  --purpose task-capture --context '{"workspace":"acme"}' \
  tools call tasks.create \
  --args '{"title":"Review renewal terms","workspace":"acme"}'
```

</TabItem>
</Tabs>

`prepare()` validates the input, evaluates the current policy, creates a request ID, records the policy version, and returns a preview. It does not invoke the handler.

## Confirm and execute

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
const receipt = await grantbound.execute({
  subject: owner,
  capability: createTask.id,
  input,
  requestId: prepared.request.requestId,
  confirmation: {
    inputHash: prepared.inputHash,
    confirmedBy: owner.id,
  },
  idempotencyKey: 'client-generated-task-2026-09-02-001',
  scope: { workspace: 'acme' },
  purpose: 'task-capture',
  context: { workspace: 'acme', purpose: 'task-capture' },
});

if (receipt.status === 'succeeded') console.log(receipt.resultSummary);
else console.error(receipt.decision.reasonCode);
```

</TabItem>
<TabItem value="python" label="Python">

```python
from grantbound import Confirmation

receipt = await grantbound.execute(
    prepared.request,
    confirmation=Confirmation(
        input_hash=prepared.input_hash,
        confirmed_by=owner.id,
    ),
    idempotency_key="client-generated-task-2026-09-02-001",
)

if receipt.status == "succeeded":
    print(receipt.result_summary)
else:
    print(receipt.decision.reason_code)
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
    "name": "tasks.create",
    "arguments": { "title": "Review renewal terms", "workspace": "acme" },
    "confirmation": { "confirmedBy": "user:john" },
    "idempotencyKey": "client-generated-task-2026-09-02-001",
    "context": { "workspace": "acme", "purpose": "task-capture" }
  }
}
```

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound --host ./dist/setup.js --subject user:john \
  --purpose task-capture --context '{"workspace":"acme"}' \
  tools call tasks.create \
  --args '{"title":"Review renewal terms","workspace":"acme"}' \
  --confirm --idempotency-key client-generated-task-2026-09-02-001
```

</TabItem>
</Tabs>

`execute()` validates again, checks the prepared policy version, re-authorizes the proposed input, verifies confirmation, invokes the handler, and writes a receipt. A changed input, changed policy, missing confirmation, or denied operation never reaches the handler.

## Risk and confirmation modes

Use `none` for reads or harmless local operations. Use `preview` when the client should show changes but the product does not require a human confirmation. Use `explicit` for sending, publishing, deleting, or other consequential actions. Use `human_review` when a second person or approval workflow must participate.

## Idempotency and reversibility

`idempotency: 'required'` tells clients that retries must carry a stable idempotency key. The handler or host service must enforce uniqueness. `reversibility` describes what the product can undo. It is metadata for policy and UI decisions, not an automatic rollback mechanism.

To turn the same capability schema into a generated form, see [Generative UI](generative-ui).
