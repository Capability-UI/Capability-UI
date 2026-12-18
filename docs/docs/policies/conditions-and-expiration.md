---
id: conditions-and-expiration
title: Conditions, expiration, and obligations
sidebar_label: Conditions and expiry
description: Add purpose checks, time limits, and runtime obligations to policies.
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Conditions, expiration, and obligations

Policies can express more than a role. They can limit why a request is made, when a rule stops applying, and what the client or executor must do after a match.

## Purpose-bound access

Use `purpose` on the authorization request and a condition on the policy:

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
import { Grantbound, conditions, subject } from '@grantbound/core';

const grantbound = new Grantbound();
const support = subject('user:lee', { role: 'support' });
grantbound.policy.allow({
  id: 'support-case-review', principal: { id: support.id }, operation: 'read',
  resource: { id: 'crm.customer' },
  conditions: [conditions.purposeIs('case-review')], priority: 10,
});

const decision = await grantbound.authorize({
  subject: support, operation: 'read', resource: { id: 'crm.customer' },
  purpose: 'case-review', context: { purpose: 'case-review' },
});
```

</TabItem>
<TabItem value="python" label="Python">

```python
from grantbound import Grantbound, conditions, subject

grantbound = Grantbound()
support = subject("user:lee", {"role": "support"})
grantbound.policy.allow(
    id="support-case-review",
    principal={"id": support.id},
    operation="read",
    resource={"id": "crm.customer"},
    conditions=[conditions.purpose_is("case-review")],
    priority=10,
)

decision = await grantbound.authorize(
    subject=support,
    operation="read",
    resource={"id": "crm.customer"},
    purpose="case-review",
    context={"purpose": "case-review"},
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
    "subjectId": "user:lee",
    "uri": "grantbound://crm.customer",
    "context": { "purpose": "case-review" }
  }
}
```

A different purpose is denied.

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound --host ./dist/setup.js --subject user:lee \
  --purpose case-review resources read grantbound://crm.customer
```

</TabItem>
</Tabs>

A request for a different purpose receives `NO_MATCHING_ALLOW`.

## Expire a policy

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
grantbound.policy.allow({
  id: 'incident-access', principal: { id: support.id }, operation: 'read',
  resource: { id: 'incident.logs' },
  expiresAt: '2026-12-31T23:59:59.000Z', priority: 50,
});

const decision = await grantbound.authorize({
  subject: support, operation: 'read', resource: { id: 'incident.logs' },
  context: { now: new Date('2027-01-01T00:00:00Z') },
});
```

</TabItem>
<TabItem value="python" label="Python">

```python
from datetime import datetime, timezone

grantbound.policy.allow(
    id="incident-access",
    principal={"id": support.id},
    operation="read",
    resource={"id": "incident.logs"},
    expires_at="2026-12-31T23:59:59.000Z",
    priority=50,
)

decision = await grantbound.authorize(
    subject=support,
    operation="read",
    resource={"id": "incident.logs"},
    context={"now": datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc)},
)
```

</TabItem>
</Tabs>

Grantbound compares `expiresAt` (`expires_at` in Python) to `context.now` when provided, which makes time-dependent tests deterministic.

## Obligations

A matched policy can return obligations:

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
obligations: [
  { type: 'redact', fields: ['internalNotes'] },
  { type: 'write_receipt' },
  { type: 'preview_changes' },
  { type: 'require_confirmation', mode: 'explicit' },
  { type: 'human_review' },
]
```

</TabItem>
<TabItem value="python" label="Python">

```python
from grantbound import (
    preview_changes,
    redact,
    require_confirmation,
    require_human_review,
    write_receipt,
)

obligations = [
    redact(["internalNotes"]),
    write_receipt(),
    preview_changes(),
    require_confirmation("explicit"),
    require_human_review(),
]
```

</TabItem>
</Tabs>

The runtime enforces redaction, confirmation, human review, rate limit, and budget cap obligations directly. The other obligation types are returned for the host renderer or workflow system to enforce. Treat an obligation as a requirement, not as a hint.

## Custom conditions

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
const duringBusinessHours = request => {
  const hour = (request.context.now ?? new Date()).getUTCHours();
  return hour >= 8 && hour < 18;
};

grantbound.policy.allow({
  id: 'business-hours-export', principal: { role: 'analyst' }, operation: 'execute',
  resource: { id: 'reports.export' }, conditions: [duringBusinessHours], priority: 10,
});
```

</TabItem>
<TabItem value="python" label="Python">

```python
from datetime import datetime, timezone

def during_business_hours(request):
    now = request.context.get("now") or datetime.now(timezone.utc)
    return 8 <= now.astimezone(timezone.utc).hour < 18

grantbound.policy.allow(
    id="business-hours-export",
    principal={"role": "analyst"},
    operation="execute",
    resource={"id": "reports.export"},
    conditions=[during_business_hours],
    priority=10,
)
```

</TabItem>
</Tabs>

Keep conditions pure and fast. If a rule needs a database lookup, fetch the relevant fact in the host and place it in `context` before calling Grantbound.
