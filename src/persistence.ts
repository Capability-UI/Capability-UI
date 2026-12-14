import { DatabaseSync } from 'node:sqlite';
import { operationFromCapabilityId, receiptReferencesResource, subject, type DelegationGrant, type Policy, type Receipt, type Resource, type Subject } from './runtime.js';

export interface SqlClient {
  query<T = unknown>(sql: string, values?: readonly unknown[]): Promise<{ rows: T[] }>;
}

async function inSqlTransaction(db: SqlClient, work: () => Promise<void>): Promise<void> {
  await db.query('begin');
  try {
    await work();
    await db.query('commit');
  } catch (error) {
    try { await db.query('rollback'); } catch { /* keep the original failure */ }
    throw error;
  }
}

function subjectRowFromActor(actor: Receipt['actor']): { id: string; type: string; authenticated: boolean } {
  if (actor.type === 'anonymous' || actor.id === 'anonymous') {
    return { id: actor.id, type: 'service', authenticated: false };
  }
  return { id: actor.id, type: actor.type, authenticated: true };
}

function toIsoTimestamp(value: string, field: string): string {
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) throw new Error(`GB_INVALID_TIMESTAMP:${field}`);
  return new Date(ms).toISOString();
}

export interface GrantboundPersistence {
  policyVersion(): Promise<string>;
  resources(): Promise<Resource[]>;
  saveResource?(resource: Resource): Promise<void>;
  policies(): Promise<Policy[]>;
  savePolicy?(policy: Policy): Promise<void>;
  deletePolicy?(policyId: string): Promise<void>;
  appendReceipt(receipt: Receipt): Promise<void>;
  receipts(query?: { actorId?: string; capability?: string; status?: Receipt['status'] }): Promise<Receipt[]>;
  scrubReceiptsForResource(resourceId: string): Promise<number>;
  appendDelegation(grant: DelegationGrant): Promise<void>;
  delegations(subjectId?: string): Promise<DelegationGrant[]>;
  revokeGrant(grantId: string): Promise<void>;
  savePreparedAction(action: { requestId: string; subjectId: string; capabilityId: string; inputHash: string; input: unknown; decision: unknown; policyVersion: string; expiresAt?: string }): Promise<void>;
  preparedAction(requestId: string): Promise<{ requestId: string; subjectId: string; capabilityId: string; inputHash: string; input: unknown; decision: unknown; policyVersion: string; expiresAt?: string; consumedAt?: string } | undefined>;
  consumePreparedAction?(requestId: string): Promise<boolean | void>;
}

export const GRANTBOUND_POSTGRES_SCHEMA = /* sql */ `
create extension if not exists pgcrypto;
create table if not exists gb_subjects (
  id text primary key,
  subject_type text not null,
  authenticated boolean not null default true,
  attributes jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create table if not exists gb_resources (
  id text primary key,
  resource_type text not null,
  version text not null,
  sensitivity text not null,
  schema_json jsonb not null,
  owner_subject_id text references gb_subjects(id),
  metadata jsonb not null default '{}'::jsonb,
  active boolean not null default true,
  updated_at timestamptz not null default now()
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
  effect text not null,
  principal jsonb not null,
  operation jsonb not null,
  resource_id text not null references gb_resources(id),
  scope jsonb,
  conditions jsonb not null default '[]'::jsonb,
  obligations jsonb not null default '[]'::jsonb,
  priority integer not null,
  expires_at timestamptz,
  valid_during_starts_at timestamptz,
  valid_during_ends_at timestamptz,
  active boolean not null default true,
  updated_at timestamptz not null default now()
);
create table if not exists gb_prepared_actions (
  request_id uuid primary key,
  subject_id text not null references gb_subjects(id),
  capability_id text not null references gb_capabilities(resource_id),
  input_hash text not null,
  input_json jsonb not null,
  decision jsonb not null,
  policy_version text not null,
  prepared_at timestamptz not null default now(),
  expires_at timestamptz,
  consumed_at timestamptz
);
create table if not exists gb_delegation_grants (
  id text primary key,
  from_subject_id text not null references gb_subjects(id),
  to_subject_id text not null references gb_subjects(id),
  capability_id text not null references gb_capabilities(resource_id),
  operations jsonb not null,
  scope jsonb,
  purpose text,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  parent_grant_id text,
  max_depth integer not null default 0
);
create table if not exists gb_receipts (
  id uuid primary key,
  request_id uuid not null,
  status text not null,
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
  result_summary jsonb,
  reversible_by text,
  created_at timestamptz not null
);
create index if not exists gb_receipts_actor_time on gb_receipts(actor_id, created_at desc);
create index if not exists gb_policies_resource_priority on gb_policies(resource_id, priority desc) where active = true;
create table if not exists gb_policy_revisions (
  singleton boolean primary key default true check (singleton),
  version bigint not null default 0,
  updated_at timestamptz not null default now()
);
insert into gb_policy_revisions(singleton, version) values(true, 0) on conflict(singleton) do nothing;
insert into gb_subjects (id, subject_type, authenticated, attributes) values ('anonymous', 'service', false, '{}'::jsonb) on conflict (id) do nothing;
`;

/** PostgreSQL read/write repository. Handler functions remain in application code. */
export class PostgresPersistence implements GrantboundPersistence {
  constructor(private readonly db: SqlClient) {}

  async policyVersion(): Promise<string> {
    const result = await this.db.query<{ version: string }>('select version::text from gb_policy_revisions where singleton = true');
    return `policy-${result.rows[0]?.version ?? '0'}`;
  }

  async resources(): Promise<Resource[]> {
    const result = await this.db.query<any>('select id, resource_type, version, sensitivity, schema_json, owner_subject_id, metadata from gb_resources where active = true order by id');
    return result.rows.map(row => ({ id: row.id, type: row.resource_type, version: row.version, sensitivity: row.sensitivity, schema: row.schema_json, owner: row.owner_subject_id ?? undefined, metadata: row.metadata }));
  }

  async policies(): Promise<Policy[]> {
    const result = await this.db.query<any>('select policy_key, effect, principal, operation, resource_id, scope, conditions, obligations, priority, expires_at, valid_during_starts_at, valid_during_ends_at from gb_policies where active = true and (expires_at is null or expires_at > now()) order by priority desc');
    return result.rows.map(row => ({ id: row.policy_key, effect: row.effect, principal: row.principal, operation: row.operation, resource: { id: row.resource_id }, scope: row.scope ?? undefined, conditions: row.conditions ?? [], obligations: row.obligations ?? [], priority: row.priority, expiresAt: row.expires_at?.toISOString?.() ?? row.expires_at ?? undefined, validDuring: (row.valid_during_starts_at || row.valid_during_ends_at) ? { startsAt: row.valid_during_starts_at ? new Date(row.valid_during_starts_at).toISOString() : undefined, endsAt: row.valid_during_ends_at ? new Date(row.valid_during_ends_at).toISOString() : undefined } : undefined }));
  }

  async appendReceipt(receipt: Receipt): Promise<void> {
    const actor = subjectRowFromActor(receipt.actor);
    await inSqlTransaction(this.db, async () => {
      await this.db.query(
        'insert into gb_subjects (id, subject_type, authenticated, attributes) values ($1,$2,$3,$4::jsonb) on conflict (id) do nothing',
        [actor.id, actor.type, actor.authenticated, '{}'],
      );
      await this.db.query(
        'insert into gb_receipts (id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, result_summary, reversible_by, created_at) values ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8,$9::jsonb,$10,$11,$12::jsonb,$13,$14::jsonb,$15::jsonb,$16,$17)',
        [
          receipt.id,
          receipt.decision.requestId,
          receipt.status,
          receipt.actor.id,
          receipt.actor.type,
          JSON.stringify(receipt.onBehalfOf ?? null),
          JSON.stringify(receipt.delegationChain ?? null),
          receipt.approvedBy ?? null,
          JSON.stringify(receipt.provenance ?? null),
          receipt.capability,
          receipt.operation ?? null,
          JSON.stringify(receipt.resourceRefs ?? null),
          receipt.inputHash ?? null,
          JSON.stringify(receipt.decision),
          JSON.stringify(receipt.resultSummary ?? null),
          receipt.reversibleBy ?? null,
          receipt.createdAt,
        ],
      );
    });
  }

  async receipts(query: { actorId?: string; capability?: string; status?: Receipt['status'] } = {}): Promise<Receipt[]> {
    const result = await this.db.query<any>('select id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, result_summary, reversible_by, created_at from gb_receipts where ($1::text is null or actor_id = $1) and ($2::text is null or capability_id = $2) and ($3::text is null or status = $3) order by created_at desc', [query.actorId ?? null, query.capability ?? null, query.status ?? null]);
    return result.rows.map(row => ({
      id: row.id,
      status: row.status,
      actor: { id: row.actor_id, type: row.actor_type },
      onBehalfOf: row.on_behalf_of ?? undefined,
      delegationChain: row.delegation_chain ?? undefined,
      approvedBy: row.approved_by ?? undefined,
      provenance: row.provenance ?? undefined,
      capability: row.capability_id,
      operation: row.operation ?? undefined,
      resourceRefs: row.resource_refs ?? undefined,
      inputHash: row.input_hash ?? undefined,
      decision: row.decision,
      resultSummary: row.result_summary ?? undefined,
      reversibleBy: row.reversible_by ?? undefined,
      createdAt: new Date(row.created_at).toISOString(),
    }));
  }

  async appendDelegation(grant: DelegationGrant): Promise<void> {
    await this.db.query(
      'insert into gb_delegation_grants (id, from_subject_id, to_subject_id, capability_id, operations, scope, purpose, expires_at, parent_grant_id, max_depth) values ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9,$10)',
      [grant.id, grant.from.id, grant.to.id, grant.capability, JSON.stringify(grant.operations), JSON.stringify(grant.scope ?? null), grant.purpose ?? null, toIsoTimestamp(grant.expiresAt, 'grant.expiresAt'), grant.parentGrantId ?? null, grant.maxDepth ?? 0],
    );
  }
  async delegations(subjectId?: string): Promise<DelegationGrant[]> {
    const result = await this.db.query<any>('select id, from_subject_id, to_subject_id, capability_id, operations, scope, purpose, expires_at, parent_grant_id, max_depth from gb_delegation_grants where revoked_at is null and expires_at > now() and ($1::text is null or to_subject_id = $1)', [subjectId ?? null]);
    return result.rows.map(row => ({
      id: row.id,
      from: subject(row.from_subject_id),
      to: subject(row.to_subject_id),
      capability: row.capability_id,
      operations: row.operations,
      scope: row.scope ?? undefined,
      purpose: row.purpose ?? undefined,
      expiresAt: new Date(row.expires_at).toISOString(),
      parentGrantId: row.parent_grant_id ?? undefined,
      maxDepth: row.max_depth !== undefined && row.max_depth !== null ? Number(row.max_depth) : 0,
    }));
  }
  async revokeGrant(grantId: string): Promise<void> { await this.db.query('update gb_delegation_grants set revoked_at = now() where id = $1 and revoked_at is null', [grantId]); }
  async savePreparedAction(action: { requestId: string; subjectId: string; capabilityId: string; inputHash: string; input: unknown; decision: unknown; policyVersion: string; expiresAt?: string }): Promise<void> {
    const expiresAt = action.expiresAt ? toIsoTimestamp(action.expiresAt, 'preparedAction.expiresAt') : null;
    await this.db.query('insert into gb_prepared_actions (request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at) values ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8) on conflict (request_id) do update set input_hash=$4,input_json=$5::jsonb,decision=$6::jsonb,policy_version=$7,expires_at=$8', [action.requestId, action.subjectId, action.capabilityId, action.inputHash, JSON.stringify(action.input), JSON.stringify(action.decision), action.policyVersion, expiresAt]);
  }
  async preparedAction(requestId: string) {
    const result = await this.db.query<any>('select request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at, consumed_at from gb_prepared_actions where request_id = $1 and (expires_at is null or expires_at > now())', [requestId]);
    const row = result.rows[0];
    return row ? { requestId: row.request_id, subjectId: row.subject_id, capabilityId: row.capability_id, inputHash: row.input_hash, input: row.input_json, decision: row.decision, policyVersion: row.policy_version, expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : undefined, consumedAt: row.consumed_at ? new Date(row.consumed_at).toISOString() : undefined } : undefined;
  }
  async consumePreparedAction(requestId: string): Promise<boolean> {
    const result = await this.db.query<{ request_id: string }>(
      'update gb_prepared_actions set consumed_at = now() where request_id = $1 and consumed_at is null returning request_id',
      [requestId],
    );
    return result.rows.length > 0;
  }

  async scrubReceiptsForResource(resourceId: string): Promise<number> {
    const rows = await this.receipts();
    let count = 0;
    for (const receipt of rows) {
      if (!receiptReferencesResource(receipt, resourceId)) continue;
      await this.db.query(
        'update gb_receipts set result_summary = null, input_hash = null, approved_by = null, on_behalf_of = null, delegation_chain = null, provenance = null, reversible_by = null where id = $1',
        [receipt.id],
      );
      count++;
    }
    return count;
  }
}

export function subjectFromRow(row: { id: string; subject_type: Subject['type']; authenticated: boolean; attributes: Record<string, unknown> }): Subject {
  return { id: row.id, type: row.subject_type, authenticated: row.authenticated, attributes: row.attributes };
}

/**
 * SQLite schema for Grantbound persistence. Mirrors GRANTBOUND_POSTGRES_SCHEMA but uses SQLite
 * types: TEXT/INTEGER, JSON stored as TEXT, ISO-8601 timestamps as TEXT. Apply it
 * once at open (statements are `create ... if not exists`, so it is idempotent).
 */
export const GRANTBOUND_SQLITE_SCHEMA = /* sql */ `
create table if not exists gb_subjects (
  id text primary key,
  subject_type text not null,
  authenticated integer not null default 1,
  attributes text not null default '{}',
  created_at text not null default (datetime('now'))
);
create table if not exists gb_resources (
  id text primary key,
  resource_type text not null,
  version text not null,
  sensitivity text not null,
  schema_json text not null,
  owner_subject_id text,
  metadata text not null default '{}',
  active integer not null default 1,
  updated_at text not null default (datetime('now'))
);
create table if not exists gb_capabilities (
  resource_id text primary key,
  operation text not null,
  input_schema text not null,
  output_schema text not null,
  side_effects text not null default '[]',
  risk text not null,
  confirmation text not null,
  idempotency text not null,
  reversibility text not null,
  handler_key text not null
);
create table if not exists gb_policies (
  id text primary key,
  policy_key text not null unique,
  effect text not null,
  principal text not null,
  operation text not null,
  resource_id text not null,
  scope text,
  conditions text not null default '[]',
  obligations text not null default '[]',
  priority integer not null,
  expires_at text,
  valid_during_starts_at text,
  valid_during_ends_at text,
  active integer not null default 1,
  updated_at text not null default (datetime('now'))
);
create table if not exists gb_prepared_actions (
  request_id text primary key,
  subject_id text not null,
  capability_id text not null,
  input_hash text not null,
  input_json text not null,
  decision text not null,
  policy_version text not null,
  prepared_at text not null default (datetime('now')),
  expires_at text,
  consumed_at text
);
create table if not exists gb_delegation_grants (
  id text primary key,
  from_subject_id text not null,
  to_subject_id text not null,
  capability_id text not null,
  operations text not null,
  scope text,
  purpose text,
  expires_at text not null,
  revoked_at text,
  parent_grant_id text,
  max_depth integer not null default 0
);
create table if not exists gb_receipts (
  id text primary key,
  request_id text not null,
  status text not null,
  actor_id text not null references gb_subjects(id),
  actor_type text not null,
  on_behalf_of text,
  delegation_chain text,
  approved_by text,
  provenance text,
  capability_id text not null,
  operation text,
  resource_refs text,
  input_hash text,
  decision text not null,
  result_summary text,
  reversible_by text,
  created_at text not null
);
create index if not exists gb_receipts_actor_time on gb_receipts(actor_id, created_at desc);
create index if not exists gb_policies_resource_priority on gb_policies(resource_id, priority desc);
create table if not exists gb_policy_revisions (
  singleton integer primary key default 1 check (singleton = 1),
  version integer not null default 0,
  updated_at text not null default (datetime('now'))
);
insert or ignore into gb_policy_revisions(singleton, version) values(1, 0);
insert or ignore into gb_subjects (id, subject_type, authenticated, attributes) values ('anonymous', 'service', 0, '{}');
`;

function parseJson(text: unknown): unknown {
  if (typeof text !== 'string') return text ?? undefined;
  try { return JSON.parse(text); } catch { return undefined; }
}

function parseJsonStrict(text: unknown, field: string): unknown {
  if (typeof text !== 'string') {
    if (text === null || text === undefined) throw new Error(`GB_CORRUPT_PERSISTENCE_JSON:${field}`);
    return text;
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`GB_CORRUPT_PERSISTENCE_JSON:${field}`);
  }
}

function parseNullableJson(text: unknown): unknown {
  const value = parseJson(text);
  return value === null ? undefined : value;
}

/** A `SqlClient` plus schema/lifecycle helpers, backed by Node's built-in `node:sqlite`. */
export interface NodeSqliteHandle {
  client: SqlClient;
  exec(sql: string): void;
  close(): void;
}

/**
 * Open a SQLite database via Node's built-in `node:sqlite` and adapt it to the
 * `SqlClient` interface (positional `?` parameters). Pass a file path for durable
 * storage (e.g. `.harness/grantbound.db`) or omit for an in-memory database.
 */
export function openNodeSqlite(location = ':memory:'): NodeSqliteHandle {
  const db = new DatabaseSync(location);
  db.exec('pragma journal_mode = WAL;');
  db.exec('pragma foreign_keys = ON;');
  const client: SqlClient = {
    async query<T = unknown>(sql: string, values: readonly unknown[] = []): Promise<{ rows: T[] }> {
      const params = values.map(value => {
        if (value === undefined) return null;
        if (typeof value === 'boolean') return value ? 1 : 0;
        return value;
      }) as Array<null | number | bigint | string | Uint8Array>;
      const statement = db.prepare(sql);
      if (/^\s*(select|pragma|with)\b|\breturning\b/i.test(sql)) {
        return { rows: statement.all(...params) as T[] };
      }
      statement.run(...params);
      return { rows: [] as T[] };
    },
  };
  return { client, exec: (sql: string) => db.exec(sql), close: () => db.close() };
}

/** 0.2.0 SQLite receipts table. Used to seed upgrade tests; hosts should call migrateSqliteGrantboundSchema. */
export const GRANTBOUND_SQLITE_V0_2_RECEIPTS_SCHEMA = /* sql */ `
create table if not exists gb_receipts (
  id text primary key,
  request_id text not null,
  status text not null,
  actor_id text not null,
  actor_type text not null,
  capability_id text not null,
  input_hash text not null,
  decision text not null,
  result_summary text,
  created_at text not null
);
create index if not exists gb_receipts_actor_time on gb_receipts(actor_id, created_at desc);
`;

/**
 * Upgrade an existing 0.2.0/0.3.0 SQLite Grantbound database in place with no receipt loss.
 * Idempotent. Runs in one transaction: adds operation/resource_refs and v0.4 provenance columns,
 * rebuilds the receipts table when input_hash is NOT NULL, copies every row, then backfills
 * operation from the capability suffix.
 */
export async function migrateSqliteGrantboundSchema(handle: NodeSqliteHandle): Promise<void> {
  const tables = await handle.client.query<{ name: string }>("select name from sqlite_master where type = 'table' and name = 'gb_receipts'");
  if (!tables.rows.length) return;
  const info = await handle.client.query<{ name: string; notnull: number | bigint }>('pragma table_info(gb_receipts)');
  const columns = new Map(info.rows.map(row => [row.name, row]));
  const hasOperation = columns.has('operation');
  const hasRefs = columns.has('resource_refs');
  const inputHash = columns.get('input_hash');
  const rebuild = !!inputHash && Number(inputHash.notnull) === 1;
  handle.exec('BEGIN');
  try {
    handle.exec(`
      create table if not exists gb_subjects (
        id text primary key,
        subject_type text not null,
        authenticated integer not null default 1,
        attributes text not null default '{}',
        created_at text not null default (datetime('now'))
      );
      insert or ignore into gb_subjects (id, subject_type, authenticated, attributes) values ('anonymous', 'service', 0, '{}');
    `);
    if (rebuild) {
      handle.exec(`
        create table cup_receipts__v3 (
          id text primary key,
          request_id text not null,
          status text not null,
          actor_id text not null,
          actor_type text not null,
          on_behalf_of text,
          delegation_chain text,
          approved_by text,
          provenance text,
          capability_id text not null,
          operation text,
          resource_refs text,
          input_hash text,
          decision text not null,
          result_summary text,
          reversible_by text,
          created_at text not null
        );
        insert into cup_receipts__v3 (id, request_id, status, actor_id, actor_type, capability_id, operation, resource_refs, input_hash, decision, result_summary, created_at)
        select id, request_id, status, actor_id, actor_type, capability_id,
          ${hasOperation ? 'operation' : 'null'},
          ${hasRefs ? 'resource_refs' : 'null'},
          input_hash, decision, result_summary, created_at
        from gb_receipts;
        drop table gb_receipts;
        alter table cup_receipts__v3 rename to gb_receipts;
        create index if not exists gb_receipts_actor_time on gb_receipts(actor_id, created_at desc);
      `);
    } else {
      if (!hasOperation) handle.exec('alter table gb_receipts add column operation text');
      if (!hasRefs) handle.exec('alter table gb_receipts add column resource_refs text');
      if (!columns.has('on_behalf_of')) handle.exec('alter table gb_receipts add column on_behalf_of text');
      if (!columns.has('delegation_chain')) handle.exec('alter table gb_receipts add column delegation_chain text');
      if (!columns.has('approved_by')) handle.exec('alter table gb_receipts add column approved_by text');
      if (!columns.has('provenance')) handle.exec('alter table gb_receipts add column provenance text');
      if (!columns.has('reversible_by')) handle.exec('alter table gb_receipts add column reversible_by text');
    }
    const delTables = await handle.client.query<{ name: string }>("select name from sqlite_master where type = 'table' and name = 'gb_delegation_grants'");
    if (delTables.rows.length) {
      const delInfo = await handle.client.query<{ name: string }>('pragma table_info(gb_delegation_grants)');
      const delCols = new Set(delInfo.rows.map(r => r.name));
      if (!delCols.has('parent_grant_id')) handle.exec('alter table gb_delegation_grants add column parent_grant_id text');
      if (!delCols.has('max_depth')) handle.exec('alter table gb_delegation_grants add column max_depth integer not null default 0');
    }
    const rows = await handle.client.query<{ id: string; capability_id: string }>('select id, capability_id from gb_receipts where operation is null or operation = \'\'');
    for (const row of rows.rows) {
      await handle.client.query('update gb_receipts set operation = ? where id = ?', [operationFromCapabilityId(row.capability_id), row.id]);
    }
    handle.exec('COMMIT');
  } catch (error) {
    handle.exec('ROLLBACK');
    throw error;
  }
}

/** SQLite read/write repository. Handler functions remain in application code. */
export class SqliteGrantboundPersistence implements GrantboundPersistence {
  constructor(private readonly db: SqlClient) {}

  async policyVersion(): Promise<string> {
    const result = await this.db.query<{ version: number | bigint }>('select version from gb_policy_revisions where singleton = 1');
    return `policy-${result.rows[0]?.version ?? 0}`;
  }

  async resources(): Promise<Resource[]> {
    const result = await this.db.query<any>('select id, resource_type, version, sensitivity, schema_json, owner_subject_id, metadata from gb_resources where active = 1 order by id');
    return result.rows.map(row => ({ id: row.id, type: row.resource_type, version: row.version, sensitivity: row.sensitivity, schema: parseJsonStrict(row.schema_json, 'resource.schema_json') as Resource['schema'], owner: row.owner_subject_id ?? undefined, metadata: row.metadata ? (parseJsonStrict(row.metadata, 'resource.metadata') as Resource['metadata']) : undefined }));
  }

  async saveResource(resource: Resource): Promise<void> {
    await this.db.query(
      `insert into gb_resources (id, resource_type, version, sensitivity, schema_json, owner_subject_id, metadata, active, updated_at)
       values (?,?,?,?,?,?,?,1,datetime('now'))
       on conflict(id) do update set
         resource_type = excluded.resource_type,
         version = excluded.version,
         sensitivity = excluded.sensitivity,
         schema_json = excluded.schema_json,
         owner_subject_id = excluded.owner_subject_id,
         metadata = excluded.metadata,
         active = 1,
         updated_at = datetime('now')`,
      [resource.id, resource.type, resource.version, resource.sensitivity, JSON.stringify(resource.schema ?? {}), resource.owner ?? null, JSON.stringify(resource.metadata ?? {})],
    );
  }

  async policies(): Promise<Policy[]> {
    const now = new Date().toISOString();
    const result = await this.db.query<any>('select policy_key, effect, principal, operation, resource_id, scope, conditions, obligations, priority, expires_at, valid_during_starts_at, valid_during_ends_at from gb_policies where active = 1 and (expires_at is null or expires_at > ?) order by priority desc', [now]);
    return result.rows.map(row => ({
      id: row.policy_key,
      effect: row.effect,
      principal: parseJsonStrict(row.principal, 'policy.principal') as Policy['principal'],
      operation: parseJsonStrict(row.operation, 'policy.operation') as Policy['operation'],
      resource: { id: row.resource_id },
      scope: row.scope !== null && row.scope !== undefined ? (parseJsonStrict(row.scope, 'policy.scope') as Policy['scope']) : undefined,
      conditions: (row.conditions !== null && row.conditions !== undefined ? parseJsonStrict(row.conditions, 'policy.conditions') : []) as Policy['conditions'],
      obligations: (row.obligations !== null && row.obligations !== undefined ? parseJsonStrict(row.obligations, 'policy.obligations') : []) as Policy['obligations'],
      priority: Number(row.priority),
      expiresAt: row.expires_at ? toIsoTimestamp(row.expires_at, 'policy.expires_at') : undefined,
      validDuring: (row.valid_during_starts_at || row.valid_during_ends_at)
        ? {
            startsAt: row.valid_during_starts_at ? toIsoTimestamp(row.valid_during_starts_at, 'policy.valid_during_starts_at') : undefined,
            endsAt: row.valid_during_ends_at ? toIsoTimestamp(row.valid_during_ends_at, 'policy.valid_during_ends_at') : undefined,
          }
        : undefined,
    }));
  }

  async savePolicy(policy: Policy): Promise<void> {
    if ((policy.conditions ?? []).some(c => typeof c === 'function')) {
      throw new Error('GB_UNSERIALIZABLE_POLICY_CONDITION: Function conditions cannot be persisted; use declarative conditions');
    }
    const expiresAt = policy.expiresAt ? toIsoTimestamp(policy.expiresAt, 'policy.expiresAt') : null;
    const startsAt = policy.validDuring?.startsAt ? toIsoTimestamp(policy.validDuring.startsAt, 'policy.validDuring.startsAt') : null;
    const endsAt = policy.validDuring?.endsAt ? toIsoTimestamp(policy.validDuring.endsAt, 'policy.validDuring.endsAt') : null;
    await this.db.query(
      `insert into gb_policies (id, policy_key, effect, principal, operation, resource_id, scope, conditions, obligations, priority, expires_at, valid_during_starts_at, valid_during_ends_at, active, updated_at)
       values (?,?,?,?,?,?,?,?,?,?,?,?,?,1,datetime('now'))
       on conflict(policy_key) do update set
         effect = excluded.effect,
         principal = excluded.principal,
         operation = excluded.operation,
         resource_id = excluded.resource_id,
         scope = excluded.scope,
         conditions = excluded.conditions,
         obligations = excluded.obligations,
         priority = excluded.priority,
         expires_at = excluded.expires_at,
         valid_during_starts_at = excluded.valid_during_starts_at,
         valid_during_ends_at = excluded.valid_during_ends_at,
         active = 1,
         updated_at = datetime('now')`,
      [
        policy.id,
        policy.id,
        policy.effect,
        JSON.stringify(policy.principal),
        JSON.stringify(policy.operation),
        policy.resource.id,
        policy.scope ? JSON.stringify(policy.scope) : null,
        JSON.stringify(policy.conditions ?? []),
        JSON.stringify(policy.obligations ?? []),
        policy.priority,
        expiresAt,
        startsAt,
        endsAt,
      ],
    );
    await this.db.query('update gb_policy_revisions set version = version + 1, updated_at = datetime(\'now\') where singleton = 1');
  }

  async deletePolicy(policyId: string): Promise<void> {
    await this.db.query('update gb_policies set active = 0, updated_at = datetime(\'now\') where policy_key = ?', [policyId]);
    await this.db.query('update gb_policy_revisions set version = version + 1, updated_at = datetime(\'now\') where singleton = 1');
  }

  async appendReceipt(receipt: Receipt): Promise<void> {
    const actor = subjectRowFromActor(receipt.actor);
    const createdAt = toIsoTimestamp(receipt.createdAt, 'receipt.createdAt');
    await inSqlTransaction(this.db, async () => {
      await this.db.query(
        'insert into gb_subjects (id, subject_type, authenticated, attributes) values (?,?,?,?) on conflict(id) do nothing',
        [actor.id, actor.type, actor.authenticated, '{}'],
      );
      await this.db.query(
        'insert into gb_receipts (id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, result_summary, reversible_by, created_at) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        [
          receipt.id,
          receipt.decision.requestId,
          receipt.status,
          receipt.actor.id,
          receipt.actor.type,
          JSON.stringify(receipt.onBehalfOf ?? null),
          JSON.stringify(receipt.delegationChain ?? null),
          receipt.approvedBy ?? null,
          JSON.stringify(receipt.provenance ?? null),
          receipt.capability,
          receipt.operation ?? null,
          JSON.stringify(receipt.resourceRefs ?? null),
          receipt.inputHash ?? null,
          JSON.stringify(receipt.decision),
          JSON.stringify(receipt.resultSummary ?? null),
          receipt.reversibleBy ?? null,
          createdAt,
        ],
      );
    });
  }

  async receipts(query: { actorId?: string; capability?: string; status?: Receipt['status'] } = {}): Promise<Receipt[]> {
    const clauses: string[] = [];
    const params: unknown[] = [];
    if (query.actorId) { clauses.push('actor_id = ?'); params.push(query.actorId); }
    if (query.capability) { clauses.push('capability_id = ?'); params.push(query.capability); }
    if (query.status) { clauses.push('status = ?'); params.push(query.status); }
    const where = clauses.length ? `where ${clauses.join(' and ')}` : '';
    const result = await this.db.query<any>(`select id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, result_summary, reversible_by, created_at from gb_receipts ${where} order by created_at desc`, params);
    return result.rows.map(row => ({
      id: row.id,
      status: row.status,
      actor: { id: row.actor_id, type: row.actor_type },
      onBehalfOf: parseNullableJson(row.on_behalf_of) as Receipt['onBehalfOf'],
      delegationChain: parseNullableJson(row.delegation_chain) as Receipt['delegationChain'],
      approvedBy: row.approved_by ?? undefined,
      provenance: parseNullableJson(row.provenance) as Receipt['provenance'],
      capability: row.capability_id,
      operation: row.operation ?? undefined,
      resourceRefs: parseNullableJson(row.resource_refs) as Receipt['resourceRefs'],
      inputHash: row.input_hash ?? undefined,
      decision: parseJsonStrict(row.decision, 'receipt.decision') as Receipt['decision'],
      resultSummary: parseNullableJson(row.result_summary),
      reversibleBy: row.reversible_by ?? undefined,
      createdAt: row.created_at,
    }));
  }

  async appendDelegation(grant: DelegationGrant): Promise<void> {
    await this.db.query(
      'insert into gb_delegation_grants (id, from_subject_id, to_subject_id, capability_id, operations, scope, purpose, expires_at, parent_grant_id, max_depth) values (?,?,?,?,?,?,?,?,?,?)',
      [grant.id, grant.from.id, grant.to.id, grant.capability, JSON.stringify(grant.operations), JSON.stringify(grant.scope ?? null), grant.purpose ?? null, toIsoTimestamp(grant.expiresAt, 'grant.expiresAt'), grant.parentGrantId ?? null, grant.maxDepth ?? 0],
    );
  }

  async delegations(subjectId?: string): Promise<DelegationGrant[]> {
    const now = new Date().toISOString();
    const clauses = ['revoked_at is null', 'expires_at > ?'];
    const params: unknown[] = [now];
    if (subjectId) { clauses.push('to_subject_id = ?'); params.push(subjectId); }
    const result = await this.db.query<any>(`select id, from_subject_id, to_subject_id, capability_id, operations, scope, purpose, expires_at, parent_grant_id, max_depth from gb_delegation_grants where ${clauses.join(' and ')}`, params);
    return result.rows.map(row => ({
      id: row.id,
      from: subject(row.from_subject_id),
      to: subject(row.to_subject_id),
      capability: row.capability_id,
      operations: parseJsonStrict(row.operations, 'delegation.operations') as DelegationGrant['operations'],
      scope: row.scope !== null && row.scope !== undefined ? (parseJsonStrict(row.scope, 'delegation.scope') as DelegationGrant['scope']) : undefined,
      purpose: row.purpose ?? undefined,
      expiresAt: toIsoTimestamp(row.expires_at, 'delegation.expires_at'),
      parentGrantId: row.parent_grant_id ?? undefined,
      maxDepth: row.max_depth !== undefined && row.max_depth !== null ? Number(row.max_depth) : 0,
    }));
  }

  async revokeGrant(grantId: string): Promise<void> {
    await this.db.query('update gb_delegation_grants set revoked_at = ? where id = ? and revoked_at is null', [new Date().toISOString(), grantId]);
  }

  async savePreparedAction(action: { requestId: string; subjectId: string; capabilityId: string; inputHash: string; input: unknown; decision: unknown; policyVersion: string; expiresAt?: string }): Promise<void> {
    const expiresAt = action.expiresAt ? toIsoTimestamp(action.expiresAt, 'preparedAction.expiresAt') : null;
    await this.db.query(
      'insert into gb_prepared_actions (request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at) values (?,?,?,?,?,?,?,?) on conflict(request_id) do update set input_hash=excluded.input_hash, input_json=excluded.input_json, decision=excluded.decision, policy_version=excluded.policy_version, expires_at=excluded.expires_at',
      [action.requestId, action.subjectId, action.capabilityId, action.inputHash, JSON.stringify(action.input), JSON.stringify(action.decision), action.policyVersion, expiresAt],
    );
  }

  async preparedAction(requestId: string) {
    const result = await this.db.query<any>(
      'select request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at, consumed_at from gb_prepared_actions where request_id = ? and (expires_at is null or expires_at > ?)',
      [requestId, new Date().toISOString()],
    );
    const row = result.rows[0];
    return row ? { requestId: row.request_id, subjectId: row.subject_id, capabilityId: row.capability_id, inputHash: row.input_hash, input: parseJson(row.input_json), decision: parseJson(row.decision), policyVersion: row.policy_version, expiresAt: row.expires_at ?? undefined, consumedAt: row.consumed_at ?? undefined } : undefined;
  }

  async consumePreparedAction(requestId: string): Promise<boolean> {
    const result = await this.db.query<{ request_id: string }>(
      'update gb_prepared_actions set consumed_at = ? where request_id = ? and consumed_at is null returning request_id',
      [new Date().toISOString(), requestId],
    );
    return result.rows.length > 0;
  }

  async scrubReceiptsForResource(resourceId: string): Promise<number> {
    const rows = await this.receipts();
    let count = 0;
    for (const receipt of rows) {
      if (!receiptReferencesResource(receipt, resourceId)) continue;
      await this.db.query(
        'update gb_receipts set result_summary = null, input_hash = null, approved_by = null, on_behalf_of = null, delegation_chain = null, provenance = null, reversible_by = null where id = ?',
        [receipt.id],
      );
      count++;
    }
    return count;
  }
}
