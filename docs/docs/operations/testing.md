---
id: testing
title: Test Grantbound integrations
sidebar_label: Testing
description: Build conformance tests around authorization, execution, delegation, and adapters.
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Test Grantbound integrations

A Grantbound test suite should test what a caller can learn, what it can propose, what it can execute, and what happens when policy changes. Success-only tests miss the security boundary.

## Test a denied request first

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Grantbound, subject } from '@grantbound/core';

test('denies an unconfigured read', async () => {
  const grantbound = new Grantbound();
  const user = subject('user:test');
  grantbound.register({ id: 'private.data', type: 'data', version: '1', sensitivity: 'restricted', schema: { type: 'array' }, async read() { return [{ secret: true }]; } });

  await assert.rejects(
    grantbound.read({ subject: user, resource: 'private.data', context: { purpose: 'test' } }),
    /GB_NOT_AUTHORIZED:NO_MATCHING_ALLOW/,
  );
});
```

</TabItem>
<TabItem value="python" label="Python">

```python
import pytest
from grantbound import Grantbound, Resource, subject

@pytest.mark.asyncio
async def test_denies_an_unconfigured_read():
    grantbound = Grantbound()
    user = subject("user:test")
    grantbound.register(
        Resource(
            id="private.data",
            type="data",
            version="1",
            sensitivity="restricted",
            schema={"type": "array"},
            read=lambda _req: [{"secret": True}],
        )
    )

    with pytest.raises(PermissionError, match=r"GB_NOT_AUTHORIZED:NO_MATCHING_ALLOW"):
        await grantbound.read(
            subject=user,
            resource="private.data",
            context={"purpose": "test"},
        )
```

</TabItem>
<TabItem value="mcp" label="MCP">

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "resources/read",
  "params": {
    "subjectId": "user:test",
    "uri": "grantbound://private.data",
    "context": { "purpose": "test" }
  }
}
```

Expected JSON-RPC error: `GB_NOT_AUTHORIZED:NO_MATCHING_ALLOW`.

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound --host ./dist/setup.js --subject user:test \
  --purpose test resources read grantbound://private.data
# exit 1
```

</TabItem>
</Tabs>

## Test the handler boundary

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
test('does not invoke a handler when confirmation is missing', async () => {
  const grantbound = new Grantbound();
  const user = subject('user:test');
  let calls = 0;
  grantbound.register({
    id: 'dangerous.action', type: 'capability', version: '1', sensitivity: 'restricted', schema: { type: 'object' },
    inputSchema: { type: 'object', required: ['value'] }, outputSchema: { type: 'object' },
    sideEffects: ['Changes production'], risk: 'critical', confirmation: 'explicit', idempotency: 'required', reversibility: 'irreversible',
    handler: async () => { calls += 1; return {}; },
  });
  grantbound.policy.allow({ id: 'allow', principal: { id: user.id }, operation: 'execute', resource: { id: 'dangerous.action' }, priority: 10 });

  const receipt = await grantbound.execute({ subject: user, capability: 'dangerous.action', input: { value: 1 }, context: { purpose: 'test' } });
  assert.equal(receipt.status, 'denied');
  assert.equal(receipt.decision.reasonCode, 'CONFIRMATION_REQUIRED');
  assert.equal(calls, 0);
});
```

</TabItem>
<TabItem value="python" label="Python">

```python
import pytest
from grantbound import Grantbound, define_capability, subject

@pytest.mark.asyncio
async def test_does_not_invoke_handler_when_confirmation_is_missing():
    grantbound = Grantbound()
    user = subject("user:test")
    calls = 0

    async def handler(_inp, _ctx):
        nonlocal calls
        calls += 1
        return {}

    grantbound.register(
        define_capability(
            id="dangerous.action",
            operation="execute",
            version="1",
            sensitivity="restricted",
            schema={"type": "object"},
            input_schema={"type": "object", "required": ["value"]},
            output_schema={"type": "object"},
            side_effects=["Changes production"],
            risk="critical",
            confirmation="explicit",
            idempotency="required",
            reversibility="irreversible",
            handler=handler,
        )
    )
    grantbound.policy.allow(
        id="allow",
        principal={"id": user.id},
        operation="execute",
        resource={"id": "dangerous.action"},
        priority=10,
    )

    receipt = await grantbound.execute(
        subject=user,
        capability="dangerous.action",
        input={"value": 1},
        context={"purpose": "test"},
    )
    assert receipt.status == "denied"
    assert receipt.decision.reason_code == "CONFIRMATION_REQUIRED"
    assert calls == 0
```

</TabItem>
<TabItem value="mcp" label="MCP">

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "subjectId": "user:test",
    "name": "dangerous.action",
    "arguments": { "value": 1 },
    "context": { "purpose": "test" }
  }
}
```

`isError: true`, `reasonCode: CONFIRMATION_REQUIRED`. The handler is not called.

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound --host ./dist/setup.js --subject user:test \
  --purpose test tools call dangerous.action --args '{"value":1}'
# exit 1, CONFIRMATION_REQUIRED
```

</TabItem>
</Tabs>

## Required conformance cases

Test at least these cases:

- no matching allow denies authenticated callers with `NO_MATCHING_ALLOW`
- unauthenticated protected read/execute (including discover-gated subscribe/read) denies with `NO_ACCOUNT`
- public guest allows still succeed
- discovery does not imply read
- lower-priority allow cannot override a higher-priority deny
- missing or mismatched scope denies
- redaction removes nested fields
- invalid input never reaches the handler
- changed input fails confirmation binding
- changed policy rejects a prepared request
- expired delegation denies
- delegation cannot invoke a different capability
- handler errors produce failed receipts
- subscriptions close and stop receiving callbacks
- MCP `tools/list` and `tools/call` use Grantbound decisions

## Property-style and cross-language checks

For canonical hashes, generate equivalent objects with different nested key insertion order and assert the hash matches through `prepare()`. Generate changed leaves and assert the hash differs. For policy precedence, generate a high-priority deny alongside lower-priority allows and assert deny wins.

If your architecture spans both Node.js and Python services, run cross-language conformance checks (see `python/tests/test_cross_language_parity.py` in the repository) to verify that canonical JSON hashes, HMAC confirmation digests, approval tokens, and shared SQLite receipt chains match byte-for-byte across both runtimes.
