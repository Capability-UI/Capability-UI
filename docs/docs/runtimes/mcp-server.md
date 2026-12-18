---
id: mcp-server
title: Expose Grantbound through MCP
sidebar_label: MCP server
description: Map Grantbound-controlled resources and capabilities to MCP JSON-RPC methods.
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Expose Grantbound through MCP

The reference package includes a dependency-free JSON-RPC MCP server profile. It maps MCP methods to Grantbound operations. MCP carries the request. Grantbound remains responsible for the authorization decision.

## Create a server

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
import { Grantbound, createMCPServer, subject } from '@grantbound/core';

const grantbound = new Grantbound();

const mcp = createMCPServer({
  grantbound,
  name: 'acme-grantbound-server',
  authenticate: async request => {
    // Replace this with token verification in the transport host.
    const token = request.params?.token;
    if (token !== process.env.MCP_SESSION_TOKEN) throw new Error('MCP_AUTH_FAILED');
    return subject('service:mcp-client', { workspace: 'acme' }, true);
  },
});
```

</TabItem>
<TabItem value="python" label="Python">

```python
import os
from grantbound import Grantbound, create_mcp_server, subject

grantbound = Grantbound()

async def authenticate(request):
    # Replace this with token verification in the transport host.
    token = (request.get("params") or {}).get("token")
    if token != os.environ.get("MCP_SESSION_TOKEN"):
        raise PermissionError("MCP_AUTH_FAILED")
    return subject("service:mcp-client", {"workspace": "acme"}, authenticated=True)

mcp = create_mcp_server(
    grantbound=grantbound,
    name="acme-grantbound-server",
    authenticate=authenticate,
)
```

</TabItem>
</Tabs>

The authentication callback returns a Grantbound subject. It should verify the transport credential, bind the session to a tenant, and reject invalid sessions before the request reaches data or tools.

## Initialize

<Tabs groupId="surface">
<TabItem value="mcp" label="MCP">

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": { "token": "<session-token>" }
}
```

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound --host ./dist/setup.js --subject user:admin init
```

</TabItem>
<TabItem value="grantbound" label="TypeScript">

```ts
const response = await mcp.handle({
  jsonrpc: '2.0', id: 1, method: 'initialize',
  params: { token: process.env.MCP_SESSION_TOKEN },
});
```

</TabItem>
<TabItem value="python" label="Python">

```python
response = await mcp.handle({
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"token": os.environ.get("MCP_SESSION_TOKEN")},
})
```

</TabItem>
</Tabs>

The server advertises resources and tools. It also advertises subscriptions in the reference profile. A production HTTP or WebSocket host must implement framing, authentication transport, rate limits, and session lifecycle around `handle()`.

## List authorized resources

<Tabs groupId="surface">
<TabItem value="mcp" label="MCP">

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "resources/list",
  "params": {
    "subjectId": "user:maya",
    "context": { "workspace": "acme", "purpose": "support-review" }
  }
}
```

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound --host ./dist/setup.js --subject user:maya \
  --purpose support-review --context '{"workspace":"acme"}' \
  resources list
```

</TabItem>
<TabItem value="grantbound" label="TypeScript">

```ts
await grantbound.discover({
  subject: maya,
  purpose: 'support-review',
  context: { workspace: 'acme', purpose: 'support-review' },
});
```

</TabItem>
<TabItem value="python" label="Python">

```python
await grantbound.discover(
    subject=maya,
    purpose="support-review",
    context={"workspace": "acme", "purpose": "support-review"},
)
```

</TabItem>
</Tabs>

`resources/list` calls Grantbound discovery. It does not return records. The client must call `resources/read` and pass a resource URI.

## Read through MCP

<Tabs groupId="surface">
<TabItem value="mcp" label="MCP">

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "resources/read",
  "params": {
    "subjectId": "user:maya",
    "uri": "grantbound://support.tickets",
    "context": { "workspace": "acme", "purpose": "support-review" }
  }
}
```

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound --host ./dist/setup.js --subject user:maya \
  --purpose support-review --context '{"workspace":"acme"}' \
  resources read grantbound://support.tickets
```

</TabItem>
<TabItem value="grantbound" label="TypeScript">

```ts
await grantbound.read({
  subject: maya,
  resource: 'support.tickets',
  purpose: 'support-review',
  context: { workspace: 'acme', purpose: 'support-review' },
});
```

</TabItem>
<TabItem value="python" label="Python">

```python
await grantbound.read(
    subject=maya,
    resource="support.tickets",
    purpose="support-review",
    context={"workspace": "acme", "purpose": "support-review"},
)
```

</TabItem>
</Tabs>

The reference profile maps the URI to a Grantbound resource ID and returns the Grantbound read result, including its receipt ID.

## List and call tools

<Tabs groupId="surface">
<TabItem value="mcp" label="MCP">

```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "method": "tools/list",
  "params": {
    "subjectId": "user:maya",
    "goal": "review support tickets",
    "context": { "workspace": "acme", "purpose": "support-review" }
  }
}
```

```json
{
  "jsonrpc": "2.0",
  "id": 5,
  "method": "tools/call",
  "params": {
    "subjectId": "user:maya",
    "name": "tickets.create",
    "arguments": { "title": "Follow up" },
    "context": { "workspace": "acme", "purpose": "support-review" }
  }
}
```

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound --host ./dist/setup.js --subject user:maya \
  --goal "review support tickets" --purpose support-review \
  --context '{"workspace":"acme"}' tools list

grantbound --host ./dist/setup.js --subject user:maya \
  --purpose support-review --context '{"workspace":"acme"}' \
  tools call tickets.create --args '{"title":"Follow up"}' --confirm
```

</TabItem>
<TabItem value="grantbound" label="TypeScript">

```ts
await grantbound.project({
  subject: maya,
  goal: 'review support tickets',
  context: { workspace: 'acme', purpose: 'support-review' },
});

await grantbound.execute({
  subject: maya,
  capability: 'tickets.create',
  input: { title: 'Follow up' },
  purpose: 'support-review',
  context: { workspace: 'acme', purpose: 'support-review' },
});
```

</TabItem>
<TabItem value="python" label="Python">

```python
await grantbound.project(
    subject=maya,
    goal="review support tickets",
    context={"workspace": "acme", "purpose": "support-review"},
)

await grantbound.execute(
    subject=maya,
    capability="tickets.create",
    input={"title": "Follow up"},
    purpose="support-review",
    context={"workspace": "acme", "purpose": "support-review"},
)
```

</TabItem>
</Tabs>

`tools/list` uses an authorized Grantbound view. `tools/call` still calls Grantbound execution directly. A tool that is absent from the list can still be denied if a caller sends its name manually.

## MCP errors

Unknown methods return JSON-RPC `-32601`. Authentication, policy, validation, and handler failures return a JSON-RPC `-32000` response with the Grantbound reason embedded in the message. A production profile may map reason codes into a stable public error schema.

The same methods are available from the [Grantbound CLI](cli). Use that when a person or script should issue Path A operations without an MCP agent.
