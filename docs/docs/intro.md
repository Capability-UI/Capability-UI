---
id: intro
title: Developer guide
sidebar_label: Start here
description: Build permission-aware applications with the Grantbound.
---

# Grantbound

Grantbound is a zero-dependency library and protocol (available in **TypeScript** and **Python**) for describing application data and actions, deciding who may use them, producing a filtered view for a client, and enforcing the exact request before it causes a side effect.

Grantbound is deliberately **agent-neutral**. It does not create an agent loop, choose a model, manage memory, schedule work, or host an assistant. You can put it around a graph runtime, a hosted assistant, a vendor SDK, a custom workflow, or an ordinary web and mobile application.

## The shortest useful description

An application registers resources and capabilities. Policies describe which people, assistants, services, or teams may use them. A client asks Grantbound for an authorized view. For a read, Grantbound checks access before the adapter returns data. For a write or external action, Grantbound prepares a concrete request, obtains confirmation when required, checks the request again, invokes the handler, and records a receipt.

```mermaid
sequenceDiagram
  participant Client
  participant Grantbound
  participant Policy as Policy store
  participant Data as Resource or action
  Client->>Grantbound: Request authorized view
  Grantbound->>Policy: Evaluate subject, operation, scope, purpose
  Policy-->>Grantbound: Allow, deny, obligations
  Grantbound-->>Client: Filtered resources and actions
  Client->>Grantbound: Read or prepare action
  Grantbound->>Policy: Re-check exact request
  Grantbound->>Data: Read or invoke adapter
  Data-->>Grantbound: Result
  Grantbound-->>Client: Result and receipt
```

## What this guide covers

- [The mental model](foundations/mental-model): resources, capabilities, subjects, policies, views, and receipts.
- [Agent neutrality](foundations/agent-neutrality): how to govern an existing assistant without putting an agent framework in Grantbound.
- [Installation](build/installation): add the TypeScript (`@grantbound/core`) or Python (`grantbound`) package and verify your setup.
- [Python SDK](build/python-sdk): zero-dependency Python 3.11+ overview, idiomatic API conventions, and TypeScript/Python interoperability.
- [From zero to production](build/from-zero-to-production): one owner and one resource, then MCP conversations, hardcoded host contracts, or the CLI.
- [Generative UI](build/generative-ui): render an `AuthorizedView` into forms and tables without treating the screen as authorization.
- [Example applications](build/examples): clone-and-run CRM, support desk, and PydanticAI studio hosts, each exposing MCP.
- [Reading data](build/read-data): discovery, scopes, field selection, redaction, adapters, and read receipts.
- [Executing actions](build/execute-action): schemas, previews, confirmation, re-authorization, idempotency, and failure receipts.
- [Policies](policies/authorization): default deny, precedence, conditions, expiry, and reason codes.
- [Delegation](policies/delegation): issue a bounded grant to an external assistant or service.
- [MCP](runtimes/mcp-server): expose Grantbound-controlled resources and tools through JSON-RPC.
- [CLI](runtimes/cli): call those same methods from a terminal.
- [Testing](operations/testing): test successful paths and denial paths as one security boundary.

## Version and status

This documentation targets the `0.5.0` **TypeScript** (`@grantbound/core`, Node.js 22.5+) and **Python** (`grantbound`, Python 3.11+) reference implementations. Both semantic cores are dependency-free, interoperate byte-for-byte on canonical hashes, approval tokens, and SHA-256 receipt chains, and run in memory or backed by built-in SQLite (`openNodeSqlite` / `open_sqlite` + `SqliteGrantboundPersistence`) and PostgreSQL (`PostgresPersistence`). Authentication, identity proofing, transport hosting, and external agent runtimes remain host integrations. The [Grantbound data model](architecture/data-model) page shows how to persist protocol objects in SQL.

## A complete runtime shape

Every example in this guide follows the same sequence:

1. Define a subject with a verified identity.
2. Register a data resource or capability.
3. Add explicit policies.
4. Ask Grantbound for discovery or an authorized view.
5. Read through a resource adapter or prepare a capability call.
6. Re-check policy at the operation boundary.
7. Require confirmation for consequential actions.
8. Invoke the external handler.
9. Store and inspect the receipt.

The code examples are complete snippets. They repeat imports and definitions so you can copy one into a separate file without relying on an earlier page.

## How examples are shown

Runtime examples use tabs that share one Grantbound decision:

- **Grantbound (TypeScript)** is host TypeScript against `@grantbound/core`.
- **Python** is the equivalent host Python against `grantbound`.
- **MCP** is the same request as JSON-RPC (`resources/list`, `resources/read`, `tools/list`, `tools/call`).
- **CLI** is the same request as `grantbound` commands.

MCP and CLI never skip the policy engine. They call `createMCPServer().handle()` (`create_mcp_server().handle()` in Python). Host-only setup (handlers, adapters, SQL migrations) stays in the TypeScript and Python tabs. The MCP and CLI tabs show the client call after that setup exists.
