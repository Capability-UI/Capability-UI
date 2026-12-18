---
id: data-model
title: Grantbound data model
sidebar_label: Data model
description: Map Grantbound subjects, resources, capabilities, policies, grants, decisions, and receipts to relational tables.
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Grantbound data model

Both the TypeScript (`@grantbound/core`) and Python (`grantbound`) SDKs ship with built-in SQLite (`SqliteGrantboundPersistence`) and PostgreSQL (`PostgresPersistence`) persistence stores using the exact same relational schema and JSON serialization format. A SQLite database or PostgreSQL schema populated by Node.js can be hydrated and verified directly by Python, and vice versa.

## Built-in persistence (SQLite and PostgreSQL)

<Tabs groupId="surface">
<TabItem value="grantbound" label="TypeScript">

```ts
import {
  GRANTBOUND_SQLITE_SCHEMA,
  Grantbound,
  SqliteGrantboundPersistence,
  openNodeSqlite,
} from '@grantbound/core';

const handle = openNodeSqlite('./grantbound.sqlite');
handle.exec(GRANTBOUND_SQLITE_SCHEMA);
const persistence = new SqliteGrantboundPersistence(handle.client);

const grantbound = new Grantbound({ persistence, confirmationKey: process.env.GB_CONFIRM_KEY });
await grantbound.hydrate();
```

</TabItem>
<TabItem value="python" label="Python">

```python
import os
from grantbound import (
    GRANTBOUND_SQLITE_SCHEMA,
    Grantbound,
    SqliteGrantboundPersistence,
    open_sqlite,
)

handle = open_sqlite("./grantbound.sqlite")
handle.exec(GRANTBOUND_SQLITE_SCHEMA)
persistence = SqliteGrantboundPersistence(handle.client)

grantbound = Grantbound(persistence=persistence, confirmation_key=os.environ.get("GB_CONFIRM_KEY"))
await grantbound.hydrate()
```

</TabItem>
</Tabs>

For custom repositories or bespoke database schemas, the sections below explain the domain model, PostgreSQL schema, versioning, and transaction boundaries in detail.

## Domain objects and relationships

Grantbound has two kinds of objects that are easy to confuse:

- A **resource** is something a subject may discover, inspect, or read. It can represent application data, an agent, a workflow, a generated view, or a capability.
- A **capability** is an executable resource. It adds an operation, input and output schemas, side-effect descriptions, risk, confirmation, idempotency, reversibility, and a host handler.
- A **subject** is the actor making a request. It can be a user, agent, service, or group.
- A **policy** matches a subject selector to an operation and resource, with optional scope, conditions, obligations, priority, and expiration.
- A **delegation grant** records a bounded permission issued by one subject to another.
- A **receipt** records the decision and outcome of a read or action.

```mermaid
erDiagram
  subjects ||--o{ policies : "selected by"
  resources ||--o{ policies : protects
  resources ||--o| capabilities : "may be"
  subjects ||--o{ delegation_grants : issues
  subjects ||--o{ delegation_grants : receives
  resources ||--o{ delegation_grants : limits
  subjects ||--o{ receipts : acts
  resources ||--o{ receipts : records
  policies ||--o{ receipts : matched
```

## What belongs in SQL

Persist definitions and decisions that must survive a process restart:

- Resource identity, version, type, sensitivity, schema, owner, and metadata.
- Capability metadata and a stable handler key. The executable function itself stays in application code.
- Subject identities or references to an external identity provider.
- Policies and their structured selectors, scopes, conditions, and obligations.
- Delegation grants, including revocation and expiration state.
- Receipts and their immutable decision snapshots.
- Optional prepared-action records if a confirmation can remain open across requests or processes.

Do not persist a JavaScript function in a table. Store `handler_key: 'mail.send'`, then resolve that key through an allowlisted handler registry inside the execution service.

## PostgreSQL schema

This schema uses JSONB for policy selectors, schemas, scopes, obligations, and receipt snapshots. Those values need flexible evolution, while the columns used for lookup and audit remain typed and indexed.

```sql
create extension if not exists pgcrypto;

create table if not exists gb_subjects (
  id text primary key,
  subject_type text not null check (subject_type in ('user', 'agent', 'service', 'group')),
  authenticated boolean not null default true,
  attributes jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists gb_resources (
  id text primary key,
  resource_type text not null check (resource_type in ('data', 'capability', 'workflow', 'view', 'agent')),
  version text not null,
  sensitivity text not null check (sensitivity in ('public', 'personal', 'confidential', 'restricted')),
  description text,
  schema_json jsonb not null,
  owner_subject_id text references gb_subjects(id),
  metadata jsonb not null default '{}'::jsonb,
  provenance_tags jsonb,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (id, version)
);

create table if not exists gb_capabilities (
  resource_id text primary key references gb_resources(id) on delete cascade,
  operation text not null,
  input_schema jsonb not null,
  output_schema jsonb not null,
  side_effects jsonb not null default '[]'::jsonb,
  risk text not null,
  confirmation text not null,
  idempotency text not null,
  reversibility text not null,
  handler_key text not null
);

create table if not exists gb_policies (
  id uuid primary key default gen_random_uuid(),
  policy_key text not null unique,
  effect text not null check (effect in ('allow', 'deny', 'escalate')),
  principal jsonb not null,
  operation jsonb not null,
  resource_id text not null,
  scope jsonb,
  conditions jsonb not null default '[]'::jsonb,
  obligations jsonb not null default '[]'::jsonb,
  priority integer not null,
  system boolean not null default false,
  version text not null default '1',
  expires_at timestamptz,
  valid_during_starts_at timestamptz,
  valid_during_ends_at timestamptz,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists gb_policies_resource_priority
  on gb_policies (resource_id, priority desc)
  where active = true;

create table if not exists gb_delegation_grants (
  id text primary key,
  from_subject_id text not null references gb_subjects(id),
  to_subject_id text not null references gb_subjects(id),
  from_subject_json jsonb,
  to_subject_json jsonb,
  capability_id text not null,
  operations jsonb not null,
  scope jsonb,
  purpose text,
  obligations jsonb,
  issued_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz,
  parent_grant_id text,
  max_depth integer not null default 0,
  metadata jsonb not null default '{}'::jsonb
);

create index if not exists gb_grants_recipient_expiry
  on gb_delegation_grants (to_subject_id, expires_at)
  where revoked_at is null;

create table if not exists gb_prepared_actions (
  request_id text primary key,
  subject_id text not null references gb_subjects(id),
  capability_id text not null,
  input_hash text not null,
  input_json jsonb not null,
  decision jsonb not null,
  policy_version text not null,
  prepared_at timestamptz not null default now(),
  expires_at timestamptz,
  consumed_at timestamptz
);

create index if not exists gb_prepared_expires
  on gb_prepared_actions (expires_at)
  where consumed_at is null;
create index if not exists gb_prepared_input_hash
  on gb_prepared_actions (input_hash);

create table if not exists gb_receipts (
  id text primary key,
  request_id text not null,
  status text not null check (status in ('succeeded', 'failed', 'denied', 'pending')),
  actor_id text not null references gb_subjects(id),
  actor_type text not null,
  on_behalf_of jsonb,
  delegation_chain jsonb,
  approved_by text,
  provenance jsonb,
  capability_id text not null,
  operation text,
  resource_refs jsonb,
  input_hash text,
  decision jsonb not null,
  confirmation jsonb,
  result_summary jsonb,
  reversible_by text,
  reversed_at timestamptz,
  scrubbed boolean not null default false,
  seq integer,
  prev_hash text,
  event_hash text,
  signature text,
  created_at timestamptz not null
);

create index if not exists gb_receipts_actor_time on gb_receipts (actor_id, created_at desc);
create index if not exists gb_receipts_capability_time on gb_receipts (capability_id, created_at desc);
create index if not exists gb_receipts_request on gb_receipts (request_id);
```

## Why the schema uses JSONB

Grantbound schemas and scopes are intentionally extensible JSON values. JSONB avoids a migration for every new schema property or condition. The columns that control joins and audit queries remain relational: IDs, types, priority, expiration, status, hashes, and timestamps.

Use generated columns or separate relational tables when you need frequent queries inside JSON values. For example, if every policy is tenant-scoped, store `tenant_id` as a required typed column and keep the full scope JSONB as a snapshot. Do not depend on a JSONB filter alone for tenant isolation.

## Policy versioning

The in-memory implementation increments a process-local policy revision. A database-backed service should use a durable version:

```sql
create table gb_policy_revisions (
  singleton boolean primary key default true check (singleton),
  version bigint not null default 0,
  updated_at timestamptz not null default now()
);
insert into gb_policy_revisions (singleton, version) values (true, 0)
on conflict (singleton) do nothing;
```

When a policy changes, update the policy row and revision in one transaction. A preparation reads the revision and stores it in `gb_prepared_actions`. Execution compares the stored value to the current value before invoking the handler.

## Repository boundary

The repository translates rows into Grantbound values. It does not contain the handler or UI logic.

```ts
import type { Policy, Resource, Subject } from '@grantbound/core';

export interface GrantboundStore {
  getPolicyVersion(): Promise<string>;
  listActiveResources(): Promise<Resource[]>;
  listMatchingPolicies(input: {
    subject: Subject;
    operation: string;
    resourceId: string;
    scope?: Record<string, unknown>;
    now: Date;
  }): Promise<Policy[]>;
  appendReceipt(receipt: unknown): Promise<void>;
  savePreparedAction(action: unknown): Promise<void>;
  getPreparedAction(requestId: string): Promise<unknown | null>;
}

export class PostgresGrantboundStore implements GrantboundStore {
  constructor(private readonly db: { query<T>(sql: string, values?: unknown[]): Promise<{ rows: T[] }> }) {}

  async getPolicyVersion(): Promise<string> {
    const result = await this.db.query<{ version: string }>(
      'select version::text from gb_policy_revisions where singleton = true',
    );
    return `policy-${result.rows[0]?.version ?? '0'}`;
  }

  async appendReceipt(receipt: any): Promise<void> {
    await this.db.query('begin');
    await this.db.query(
      `insert into gb_subjects (id, subject_type, authenticated, attributes)
       values ($1, $2, true, '{}'::jsonb) on conflict (id) do nothing`,
      [receipt.actor.id, receipt.actor.type],
    );
    await this.db.query(
      `insert into gb_receipts
        (id, request_id, status, actor_id, actor_type, capability_id,
         input_hash, decision, result_summary, created_at)
       values ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, $10)`,
      [
        receipt.id, receipt.decision.requestId, receipt.status,
        receipt.actor.id, receipt.actor.type, receipt.capability,
        receipt.inputHash, JSON.stringify(receipt.decision),
        JSON.stringify(receipt.resultSummary ?? null), receipt.createdAt,
      ],
    );
    await this.db.query('commit');
  }

  async listActiveResources(): Promise<Resource[]> {
    // Map rows to Resource values and attach a host read adapter.
    // The adapter should enforce tenant predicates in its own SQL query.
    const result = await this.db.query<any>(
      `select id, resource_type, version, sensitivity, schema_json, owner_subject_id, metadata
       from gb_resources where active = true order by id`,
    );
    return result.rows.map(row => ({
      id: row.id,
      type: row.resource_type,
      version: row.version,
      sensitivity: row.sensitivity,
      schema: row.schema_json,
      owner: row.owner_subject_id ?? undefined,
      metadata: row.metadata,
    }));
  }

  async listMatchingPolicies(): Promise<Policy[]> {
    throw new Error('Implement selector and condition decoding in the policy repository');
  }
  async savePreparedAction(): Promise<void> { throw new Error('Implement transaction-backed preparation'); }
  async getPreparedAction(): Promise<unknown | null> { throw new Error('Implement transaction-backed preparation'); }
}
```

The example intentionally leaves policy decoding and prepared-action persistence explicit. Those operations need a decision about how your application evaluates JSON selectors, conditions, tenant boundaries, and revocation. Hiding that work behind a fake “SQL adapter” would make the security behavior harder to review.

## Loading SQL state into the runtime

When using `SqliteGrantboundPersistence` or `PostgresPersistence`, call `await grantbound.hydrate()` to load persisted resources, policies, active delegations, and receipt hash-chain state into the runtime (and reconcile deletions when re-hydrating). For custom repositories, `PolicyStore` supports atomic bulk updates via `loadSnapshot()`, `replace()`, and `batch()`:

```ts
import { Grantbound, type Policy } from '@grantbound/core';

async function createGrantbound(store: GrantboundStore): Promise<Grantbound> {
  const grantbound = new Grantbound();
  for (const resource of await store.listActiveResources()) grantbound.register(resource);

  const policies = await loadPolicies(store);
  grantbound.policy.loadSnapshot(policies);
  return grantbound;
}

async function loadPolicies(store: GrantboundStore): Promise<Policy[]> {
  // Query active, unexpired policies and decode JSON selectors here.
  return [];
}
```

For high-throughput services, do not rebuild an in-memory runtime on every request. Use `loadSnapshot()` or `hydrate()` to refresh the versioned policy snapshot on a notification or bounded interval, and reject prepared actions when the snapshot version is stale. The receipt contains the durable policy version used for the decision.

## Transaction boundaries

Use separate transactions for separate guarantees:

1. **Policy update:** write the policy change and increment the policy revision atomically.
2. **Preparation:** validate the input, read the current revision, save the prepared request and hash.
3. **Execution:** read the current revision, lock or consume the prepared request, re-authorize, and write the receipt. The external provider call may not share the database transaction, so use an idempotency key and reconcile provider status.
4. **Receipt:** append the final result. If the provider succeeds but receipt storage fails, send the request to a reconciliation queue rather than claiming the action is fully audited.

## Migration strategy

Start with the tables above in a migration tool such as Prisma Migrate, Drizzle Kit, Knex, Flyway, or plain SQL migrations. Seed a small resource and policy set. Run the Grantbound conformance tests against both the in-memory runtime and the SQL repository. Compare decisions and reason codes before moving traffic.

The important distinction is this: Grantbound defines the authorization semantics. PostgreSQL stores the durable facts. Your application still needs the repository, migration, transaction, cache invalidation, and handler registry that connect those two layers.
