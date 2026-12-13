---
id: installation
title: Install Grantbound
sidebar_label: Installation
description: Install the TypeScript package and verify the toolchain.
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Install Grantbound

Grantbound is distributed as a TypeScript package with no runtime dependency on a UI library, database, MCP SDK, or agent framework.

Install `0.4.0` directly from the public GitHub Release tarball (no token or `.npmrc` required; pass `--allow-remote=all` on npm 12+):

```bash
npm i --allow-remote=all https://github.com/Grantbound/grantbound/releases/download/v0.4.0/grantbound-core-0.4.0.tgz
```

Or install from the public GitHub tag (pass `--allow-git=all` on npm 12+):

```bash
npm i --allow-git=all github:Grantbound/grantbound#v0.4.0
```

If you prefer GitHub Packages (`npm.pkg.github.com`), GitHub's npm registry requires a classic PAT with `read:packages` even for public packages (do not commit the token):

```ini
# .npmrc
@grantbound:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=TOKEN
```

```bash
npm i @grantbound/core@0.4.0
```

## Requirements

- Node.js 22.5 or newer
- TypeScript 5.6 or newer for TypeScript projects
- A host authentication system
- A resource adapter for data-backed resources

For a project that compiles ESM TypeScript:

```json
{
  "type": "module",
  "scripts": {
    "build": "tsc",
    "test": "node --test"
  },
  "dependencies": {
    "@grantbound/core": "https://github.com/Grantbound/grantbound/releases/download/v0.4.0/grantbound-core-0.4.0.tgz"
  }
}
```

## First verification

Host setup (Grantbound tab) registers policy. After that, discovery is the same request over MCP or the CLI.

<Tabs groupId="surface">
<TabItem value="grantbound" label="Grantbound">

```ts
// first-grantbound.ts
import { Grantbound, subject } from '@grantbound/core';

const grantbound = new Grantbound();
const user = subject('user:john', { role: 'owner' });

grantbound.policy.allow({
  id: 'john-can-discover',
  principal: { id: user.id },
  operation: 'discover',
  resource: { id: 'workspace.project' },
  priority: 10,
});

const decision = await grantbound.authorize({
  subject: user,
  operation: 'discover',
  resource: { id: 'workspace.project' },
  context: { purpose: 'open-dashboard' },
});

console.log(decision.effect, decision.reasonCode);
// allow ALLOWED
```

</TabItem>
<TabItem value="mcp" label="MCP">

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "resources/list",
  "params": {
    "subjectId": "user:john",
    "context": { "purpose": "open-dashboard" }
  }
}
```

</TabItem>
<TabItem value="cli" label="CLI">

```bash
grantbound --host ./dist/first-grantbound.js --subject user:john \
  --purpose open-dashboard resources list
```

</TabItem>
</Tabs>

`resources/list` is Grantbound `discover`. A missing allow still returns an empty list rather than leaking the resource id.

## Host responsibilities

Grantbound needs a verified subject, resources, policy inputs, and handlers. The host supplies these pieces:

- Authentication turns a verified session into a `Subject`.
- Resource adapters read from your database or service.
- Execution handlers call your application services.
- A durable `ReceiptSink` stores evidence in production.
- Transport adapters connect HTTP, WebSocket, MCP, native mobile, or voice clients.

## Development checklist

Before adding a feature, write down the resource ID, version, sensitivity, supported operations, schema, side effects, risk, confirmation mode, idempotency behavior, and reversibility. Then write at least one allow test and one denial test for each protected operation.
