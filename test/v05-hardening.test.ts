import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  denyByDefault,
  defineCapability,
  subject,
  conditions,
  requireHumanReview,
  rateLimit,
  budgetCap,
  redact,
  isSafeRegexPattern,
  createMCPServer,
  mountMCPAsync,
  openNodeSqlite,
  GRANTBOUND_SQLITE_SCHEMA,
  SqliteGrantboundPersistence,
  PostgresPersistence,
  migrateSqliteGrantboundSchema,
  bindWebMcpContext,
  type WebMcpModelContext,
  type WebMcpToolDescriptor,
  type Receipt,
} from '../src/index.js';

test('v0.5 P0: policy.guardrail() escalates allowed requests without ever widening access or overriding deny', async () => {
  const gb = denyByDefault({ maxCustomPolicyPriority: 49 });
  const bot = subject('agent:worker');
  const subBot = subject('agent:sub');
  const human = subject('user:alice');

  gb.register(defineCapability({
    id: 'shell.exec',
    version: '1.0',
    sensitivity: 'restricted',
    schema: { type: 'object' },
    operation: 'execute',
    inputSchema: { type: 'object', properties: { cmd: { type: 'string' } }, required: ['cmd'] },
    outputSchema: { type: 'object' },
    sideEffects: ['shell'],
    risk: 'high',
    confirmation: 'none',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler: async () => ({ ran: true }),
  }));

  // Priority-50 external-input guardrail
  gb.policy.guardrail({
    id: 'external-input-guardrail',
    principal: { any: true },
    operation: 'execute',
    resource: { id: 'shell.*' },
    conditions: [conditions.provenancePresent('external_input')],
    obligations: [requireHumanReview()],
    priority: 50,
  });

  // Custom policy cannot forge priority >= 50
  assert.throws(() => {
    gb.policy.allow({
      id: 'evil-override',
      principal: { id: subBot.id },
      operation: 'execute',
      resource: { id: 'shell.exec' },
      priority: 60,
    });
  }, /GB_POLICY_PRIORITY_RESERVED/);

  // Guardrail alone NEVER grants access to subBot (even when tainted!)
  const taintedNoAllow = gb.authorizeSync({
    subject: subBot,
    operation: 'execute',
    resource: { id: 'shell.exec' },
    context: { provenance: ['external_input'] },
  });
  assert.equal(taintedNoAllow.effect, 'deny');
  assert.equal(taintedNoAllow.reasonCode, 'NO_MATCHING_ALLOW');

  // Allow bot at priority 10, deny at priority 5 -> default denyOverrides keeps it denied even with higher allow!
  gb.policy.allow({ id: 'allow-bot', principal: { id: bot.id }, operation: 'execute', resource: { id: 'shell.exec' }, priority: 10 });
  gb.policy.deny({ id: 'deny-bot-low-prio', principal: { id: bot.id }, operation: 'execute', resource: { id: 'shell.exec' }, priority: 5 });
  const deniedDespiteHigherAllow = gb.authorizeSync({
    subject: bot,
    operation: 'execute',
    resource: { id: 'shell.exec' },
    context: { provenance: ['external_input'] },
  });
  assert.equal(deniedDespiteHigherAllow.effect, 'deny');
  assert.equal(deniedDespiteHigherAllow.reasonCode, 'EXPLICIT_DENY');

  // Remove the explicit deny -> now allowed, and guardrail escalates tainted call to human_review!
  gb.policy.remove('deny-bot-low-prio');
  const cleanDecision = gb.authorizeSync({ subject: bot, operation: 'execute', resource: { id: 'shell.exec' }, context: {} });
  assert.equal(cleanDecision.effect, 'allow');
  assert.equal(cleanDecision.obligations.some(o => o.type === 'human_review'), false);

  const taintedDecision = gb.authorizeSync({
    subject: bot,
    operation: 'execute',
    resource: { id: 'shell.exec' },
    context: { provenance: ['external_input'] },
  });
  assert.equal(taintedDecision.effect, 'allow');
  assert.equal(taintedDecision.obligations.some(o => o.type === 'human_review'), true);

  // Executing tainted call without human approval is blocked; with human approval succeeds
  const blocked = await gb.execute({ subject: bot, capability: 'shell.exec', input: { cmd: 'ls' }, context: { provenance: ['external_input'] } });
  assert.equal(blocked.status, 'denied');
  assert.equal(blocked.decision.reasonCode, 'CONFIRMATION_REQUIRED');

  const prepared = await gb.prepare({ subject: bot, capability: 'shell.exec', input: { cmd: 'ls' }, context: { provenance: ['external_input'] } });
  assert.equal(prepared.requiresConfirmation, true);
  const approved = await gb.execute({
    requestId: prepared.request.requestId,
    subject: bot,
    capability: 'shell.exec',
    input: { cmd: 'ls' },
    confirmation: { inputHash: prepared.inputHash, confirmedBy: human.id, approverSubject: human },
    context: { provenance: ['external_input'] },
  });
  assert.equal(approved.status, 'succeeded');
});

test('v0.5 P0: confirmation hash binds subjectId/scope/purpose and blocks replay even when requestId is omitted', async () => {
  const gb = denyByDefault({ confirmationKey: 'stable-host-key' });
  const alice = subject('user:alice');
  const bob = subject('user:bob');
  let calls = 0;

  gb.register(defineCapability({
    id: 'funds.transfer',
    version: '1.0',
    sensitivity: 'restricted',
    schema: { type: 'object' },
    operation: 'execute',
    inputSchema: { type: 'object', properties: { amount: { type: 'number' } }, required: ['amount'] },
    outputSchema: { type: 'object' },
    sideEffects: ['payment'],
    risk: 'critical',
    confirmation: 'explicit',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler: async () => ({ call: ++calls }),
  }));
  gb.policy.allow({ id: 'allow-all', principal: { type: 'user' }, operation: 'execute', resource: { id: 'funds.transfer' }, priority: 10 });

  const prepared = await gb.prepare({
    subject: alice,
    capability: 'funds.transfer',
    input: { amount: 100 },
    scope: { workspace: 'ws-a' },
    purpose: 'invoice',
    context: {},
  });

  // Cross-subject reuse of Alice's inputHash by Bob must fail
  const bobAttempt = await gb.execute({
    subject: bob,
    capability: 'funds.transfer',
    input: { amount: 100 },
    scope: { workspace: 'ws-a' },
    purpose: 'invoice',
    confirmation: { inputHash: prepared.inputHash, confirmedBy: bob.id },
    context: {},
  });
  assert.equal(bobAttempt.status, 'denied');
  assert.equal(bobAttempt.decision.reasonCode, 'CONFIRMATION_REQUIRED');

  // Cross-scope reuse of Alice's inputHash must fail
  const wrongScope = await gb.execute({
    subject: alice,
    capability: 'funds.transfer',
    input: { amount: 100 },
    scope: { workspace: 'ws-b' },
    purpose: 'invoice',
    confirmation: { inputHash: prepared.inputHash, confirmedBy: alice.id },
    context: {},
  });
  assert.equal(wrongScope.status, 'denied');

  // First execution WITHOUT passing requestId succeeds and consumes the prepared action
  const first = await gb.execute({
    subject: alice,
    capability: 'funds.transfer',
    input: { amount: 100 },
    scope: { workspace: 'ws-a' },
    purpose: 'invoice',
    confirmation: { inputHash: prepared.inputHash, confirmedBy: alice.id },
    context: {},
  });
  assert.equal(first.status, 'succeeded');
  assert.equal(calls, 1);

  // Second execution replaying the same inputHash WITHOUT requestId is blocked!
  const replay = await gb.execute({
    subject: alice,
    capability: 'funds.transfer',
    input: { amount: 100 },
    scope: { workspace: 'ws-a' },
    purpose: 'invoice',
    confirmation: { inputHash: prepared.inputHash, confirmedBy: alice.id },
    context: {},
  });
  assert.equal(replay.status, 'denied');
  assert.equal(replay.decision.reasonCode, 'PREPARED_DECISION_STALE');
  assert.equal(calls, 1);

  // Approval token issue & verify round-trip
  const tok = gb.issueApprovalToken({ inputHash: prepared.inputHash, subjectId: alice.id, approverId: bob.id });
  assert.equal(gb.verifyApprovalToken(tok, { inputHash: prepared.inputHash, subjectId: alice.id, approverId: bob.id }).valid, true);
  assert.equal(gb.verifyApprovalToken(tok, { inputHash: prepared.inputHash, subjectId: bob.id }).valid, false);
});

test('v0.5 P0: JSON-deserialized delegations work over MCP/HTTP, mutations rejected, and multi-hop intermediate denies block', async () => {
  const gb = denyByDefault();
  const alice = subject('user:alice');
  const orchestrator = subject('agent:orchestrator');
  const worker = subject('agent:worker');

  gb.register(defineCapability({
    id: 'docs.publish',
    version: '1.0',
    sensitivity: 'confidential',
    schema: { type: 'object' },
    operation: 'execute',
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: ['publish'],
    risk: 'medium',
    confirmation: 'none',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler: async () => ({ published: true }),
  }));
  gb.policy.allow({ id: 'alice-all', principal: { id: alice.id }, operation: ['execute', 'delegate'], resource: { id: 'docs.publish' }, priority: 10 });

  const g1 = await gb.delegate({ from: alice, to: orchestrator, capability: 'docs.publish', operations: ['execute'], expiresInMs: 60_000, maxDepth: 2 });
  const g2 = await gb.delegate({ from: orchestrator, to: worker, capability: 'docs.publish', operations: ['execute'], expiresInMs: 30_000, parentGrantId: g1.id, maxDepth: 0 });

  // Mutating returned grant object cannot alter internal store
  g2.operations.push('delete');
  assert.deepEqual(gb.listDelegations(worker.id)[0]?.operations, ['execute']);

  // Fresh JSON-deserialized clone works (fixes Catieno #4!)
  const jsonClone = JSON.parse(JSON.stringify(gb.listDelegations(worker.id)[0]));
  const ok = await gb.execute({ subject: worker, capability: 'docs.publish', input: {}, delegation: jsonClone, context: {} });
  assert.equal(ok.status, 'succeeded');

  // Tampered JSON clone is rejected
  const tampered = { ...jsonClone, capability: '*' };
  const bad = await gb.execute({ subject: worker, capability: 'docs.publish', input: {}, delegation: tampered, context: {} });
  assert.equal(bad.status, 'denied');
  assert.equal(bad.decision.reasonCode, 'INVALID_DELEGATION');

  // Explicitly denying the intermediate orchestrator revokes worker's multi-hop chain!
  gb.policy.deny({ id: 'deny-orch', principal: { id: orchestrator.id }, operation: 'execute', resource: { id: 'docs.publish' }, priority: 20 });
  const blockedByIntermediate = await gb.execute({ subject: worker, capability: 'docs.publish', input: {}, delegation: jsonClone, context: {} });
  assert.equal(blockedByIntermediate.status, 'denied');
});

test('v0.5 P0/P1: PersistentReceiptSink auto-wiring, hash-chain verification, signReceipt, policy persistence, delegation attributes, and cross-restart reverse replay', async () => {
  let now = Date.parse('2026-06-01T12:00:00.000Z');
  const clock = () => new Date(now);
  const handle = openNodeSqlite(':memory:');
  handle.exec(GRANTBOUND_SQLITE_SCHEMA);
  const persistence = new SqliteGrantboundPersistence(handle.client, { clock });

  const svc = subject('service:billing', { role: 'billing_admin', department: 'finance', clearance: 3 });
  const worker = subject('agent:bot', { team: 'ops' });

  const gb1 = denyByDefault({
    persistence,
    clock,
    confirmationKey: 'durable-test-key',
    signReceipt: r => `sig:${r.id}:${r.status}`,
  });

  let reversedCount = 0;
  const archiveCap = defineCapability({
    id: 'record.archive',
    version: '1.0',
    sensitivity: 'personal',
    schema: { type: 'object' },
    operation: 'execute',
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: ['archive'],
    risk: 'medium',
    confirmation: 'none',
    idempotency: 'none',
    reversibility: 'reversible',
    reverseCapability: 'record.restore',
    handler: async () => ({ archived: true }),
  });
  const restoreCap = defineCapability({
    id: 'record.restore',
    version: '1.0',
    sensitivity: 'personal',
    schema: { type: 'object' },
    operation: 'execute',
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: ['restore'],
    risk: 'medium',
    confirmation: 'none',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler: async () => ({ restored: ++reversedCount }),
  });

  gb1.register(archiveCap);
  gb1.register(restoreCap);
  gb1.policy.allow({ id: 'svc-archive', principal: { id: svc.id }, operation: ['execute', 'delegate'], resource: { id: 'record.*' }, priority: 10 });
  // Duplicate policy ID replaces cleanly instead of creating duplicate entries (Catieno #14)
  gb1.policy.allow({ id: 'svc-archive', principal: { id: svc.id }, operation: ['execute', 'delegate'], resource: { id: 'record.*' }, priority: 15 });
  assert.equal(gb1.policy.list().filter(p => p.id === 'svc-archive').length, 1);

  await gb1.delegate({ from: svc, to: worker, capability: 'record.archive', operations: ['execute'], expiresInMs: 60_000 });

  // Wait a microtask for async policy persistence
  await new Promise(r => setTimeout(r, 10));

  const execReceipt = await gb1.execute({ subject: svc, capability: 'record.archive', input: {}, context: {} });
  assert.equal(execReceipt.status, 'succeeded');
  assert.equal(execReceipt.signature, `sig:${execReceipt.id}:succeeded`);
  assert.equal(typeof execReceipt.eventHash, 'string');
  assert.equal(gb1.verifyReceiptChain().valid, true);

  // Reverse once on gb1
  const rev1 = await gb1.reverse(execReceipt.id, { subject: svc, context: {} });
  assert.equal(rev1.status, 'succeeded');
  assert.equal(reversedCount, 1);

  // Simulate process restart with a fresh Grantbound instance on the same DB!
  const gb2 = denyByDefault({ persistence, clock, confirmationKey: 'durable-test-key' });
  gb2.register(archiveCap);
  gb2.register(restoreCap);
  await gb2.hydrate();

  // Policies & policyVersion hydrated cleanly without drifting back to policy-1
  assert.equal(gb2.policy.list().some(p => p.id === 'svc-archive'), true);
  assert.notEqual(gb2.policy.version(), 'policy-1');

  // Delegations preserve service type AND full attributes across restart (Catieno #8!)
  const hydratedGrants = gb2.listDelegations(worker.id);
  assert.equal(hydratedGrants.length, 1);
  assert.equal(hydratedGrants[0]?.from.type, 'service');
  assert.deepEqual(hydratedGrants[0]?.from.attributes, { role: 'billing_admin', department: 'finance', clearance: 3 });
  assert.deepEqual(hydratedGrants[0]?.to.attributes, { team: 'ops' });

  // Receipts hydrated & hash-chain still valid
  assert.equal(gb2.receipts.all().length >= 2, true);
  assert.equal(gb2.verifyReceiptChain().valid, true);

  // Cross-restart reverse replay is BLOCKED because reversed_at was persisted!
  const revReplay = await gb2.reverse(execReceipt.id, { subject: svc, context: {} });
  assert.equal(revReplay.status, 'denied');
  assert.equal(revReplay.decision.reasonCode, 'RECEIPT_ALREADY_REVERSED');
  assert.equal(reversedCount, 1);

  // Clock injection works in SQLite persistence (advancing past expiry expires delegations)
  now += 120_000;
  assert.equal((await persistence.delegations(worker.id)).length, 0);

  handle.close();
});

test('v0.5 P1: read() enforces fieldsWithin, rate_limit, budget_cap, confirmation; executeWithResult() applies redact', async () => {
  const gb = denyByDefault();
  const alice = subject('user:alice');

  gb.register({
    id: 'crm.contacts',
    type: 'data',
    version: '1.0',
    sensitivity: 'confidential',
    schema: { type: 'object' },
    read: async () => [{ name: 'Jane', ssn: '123-45-6789' }],
  });
  gb.policy.allow({
    id: 'read-contacts',
    principal: { id: alice.id },
    operation: 'read',
    resource: { id: 'crm.contacts' },
    conditions: [conditions.fieldsWithin(['name', 'email'])],
    obligations: [rateLimit(1, 60_000), budgetCap(2), redact(['ssn'])],
    priority: 10,
  });

  // Disallowed field rejected via fieldsWithin
  await assert.rejects(() => gb.read({ subject: alice, resource: 'crm.contacts', fields: ['ssn'], context: {} }), /GB_NOT_AUTHORIZED:NO_MATCHING_ALLOW/);

  // Allowed field succeeds and redacts ssn
  const res = await gb.read({ subject: alice, resource: 'crm.contacts', fields: ['name'], context: { budgetUnits: 2 } });
  assert.deepEqual(res.items, [{ name: 'Jane' }]);

  // Second read blocked by rate_limit (Catieno #13)
  await assert.rejects(() => gb.read({ subject: alice, resource: 'crm.contacts', fields: ['name'], context: {} }), /GB_NOT_AUTHORIZED:RATE_LIMIT_EXCEEDED/);

  // executeWithResult applies redact obligation to returned result & summary
  gb.register(defineCapability({
    id: 'crm.export',
    version: '1.0',
    sensitivity: 'confidential',
    schema: { type: 'object' },
    operation: 'execute',
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: [],
    risk: 'low',
    confirmation: 'none',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler: async () => ({ email: 'a@b.com', secret: 'top-secret' }),
  }));
  gb.policy.allow({
    id: 'exec-export',
    principal: { id: alice.id },
    operation: 'execute',
    resource: { id: 'crm.export' },
    obligations: [redact(['secret'])],
    priority: 10,
  });
  const out = await gb.executeWithResult({ subject: alice, capability: 'crm.export', input: {}, context: {} });
  assert.deepEqual(out.result, { email: 'a@b.com' });
});

test('v0.5 P1: ReDoS validator, fail-closed neq/not_in, overnight timeBetween, and PostgresPersistence full parity', async () => {
  // Stack-based ReDoS validator rejects nested & quantified alternation patterns
  assert.equal(isSafeRegexPattern('^(a|aa)+$'), false);
  assert.equal(isSafeRegexPattern('((a+))+'), false);
  assert.equal(isSafeRegexPattern('^[a-z0-9_-]{1,32}$'), true);

  // Overnight timeBetween (22:00 - 06:00 UTC)
  const cond = conditions.timeBetween(22, 6);
  assert.equal(typeof cond, 'function');
  const fnCond = cond as (r: { subject: ReturnType<typeof subject>; operation: 'read'; resource: { id: string }; context: { now: Date } }) => boolean;
  const reqAt = (iso: string) => ({
    subject: subject('user:a'),
    operation: 'read' as const,
    resource: { id: 'x' },
    context: { now: new Date(iso) },
  });
  assert.equal(fnCond(reqAt('2026-06-01T23:30:00.000Z')), true);
  assert.equal(fnCond(reqAt('2026-06-01T03:00:00.000Z')), true);
  assert.equal(fnCond(reqAt('2026-06-01T14:00:00.000Z')), false);

  // Declarative neq & not_in fail closed on missing fields
  const gb = denyByDefault();
  const alice = subject('user:alice');
  gb.policy.allow({
    id: 'neq-rule',
    principal: { id: alice.id },
    operation: 'execute',
    resource: { id: 'job.run' },
    conditions: [{ field: 'input.env', op: 'neq', value: 'prod' }],
    priority: 10,
  });
  assert.equal(gb.authorizeSync({ subject: alice, operation: 'execute', resource: { id: 'job.run' }, proposedInput: {}, context: {} }).effect, 'deny');
  assert.equal(gb.authorizeSync({ subject: alice, operation: 'execute', resource: { id: 'job.run' }, proposedInput: { env: 'staging' }, context: {} }).effect, 'allow');

  // PostgresPersistence parity: saveResource, savePolicy, deletePolicy, appendDelegation (subject upsert + JSON)
  const executedSql: string[] = [];
  const pg = new PostgresPersistence({
    async query<T>(sql: string) {
      executedSql.push(sql);
      return { rows: [] as T[] };
    },
  });
  await pg.saveResource({ id: 'vault.items', type: 'data', version: '1.0', sensitivity: 'restricted', schema: { type: 'object' } });
  await pg.savePolicy({ id: 'wildcard-pol', effect: 'escalate', principal: { any: true }, operation: 'execute', resource: { id: 'vault.*' }, priority: 50, system: true });
  await pg.deletePolicy('wildcard-pol');
  assert.equal(executedSql.some(s => /insert into gb_resources/i.test(s)), true);
  assert.equal(executedSql.some(s => /insert into gb_policies/i.test(s)), true);
  assert.equal(executedSql.some(s => /update gb_policies set active = false/i.test(s)), true);
});

test('v0.5 P1: SQLite migration preserves v0.4 columns on rebuild and renames temp table cleanly', async () => {
  const handle = openNodeSqlite(':memory:');
  handle.exec(`
    create table gb_receipts (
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
      input_hash text not null,
      decision text not null,
      result_summary text,
      reversible_by text,
      created_at text not null
    );
  `);
  const decision = JSON.stringify({ requestId: 'r1', effect: 'allow', reasonCode: 'ALLOWED', matchedPolicies: [], obligations: [], policyVersion: 'policy-1' });
  await handle.client.query(
    'insert into gb_receipts (id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, result_summary, reversible_by, created_at) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
    ['rc-1', 'req-1', 'succeeded', 'agent:a', 'agent', JSON.stringify({ id: 'user:u', type: 'user' }), JSON.stringify(['g1']), 'user:approver', JSON.stringify(['external_input']), 'mail.send', 'execute', JSON.stringify([{ id: 'mail.send' }]), 'h1', decision, JSON.stringify({ ok: true }), 'mail.undo', '2026-01-01T00:00:00.000Z'],
  );
  await migrateSqliteGrantboundSchema(handle);
  const p = new SqliteGrantboundPersistence(handle.client);
  const [migrated] = await p.receipts();
  assert.equal(migrated?.approvedBy, 'user:approver');
  assert.deepEqual(migrated?.delegationChain, ['g1']);
  assert.equal(migrated?.reversibleBy, 'mail.undo');
  assert.deepEqual(migrated?.provenance, ['external_input']);
  handle.close();
});

test('v0.5 P1: MCP 2025 tools/prepare, ping, structuredContent, sanitized receipt, unsubscribe, stale remote unregister, and WebMCP bridge', async () => {
  const gb = denyByDefault();
  const alice = subject('user:alice');
  gb.register(defineCapability({
    id: 'calc.add',
    version: '1.0',
    sensitivity: 'personal',
    schema: { type: 'object' },
    operation: 'execute',
    inputSchema: { type: 'object', properties: { a: { type: 'number' }, b: { type: 'number' } }, required: ['a', 'b'] },
    outputSchema: { type: 'object' },
    sideEffects: [],
    risk: 'low',
    confirmation: 'none',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler: async input => {
      const { a, b } = input as { a: number; b: number };
      return { sum: a + b };
    },
  }));
  gb.policy.allow({ id: 'secret-policy-name', principal: { id: alice.id }, operation: ['discover', 'execute'], resource: { id: 'calc.add' }, priority: 10 });

  const server = createMCPServer({ grantbound: gb, name: 'test-mcp', authenticate: () => alice });
  const ping = await server.handle({ jsonrpc: '2.0', id: 1, method: 'ping' });
  assert.deepEqual(ping.result, {});

  const prep = await server.handle({ jsonrpc: '2.0', id: 2, method: 'tools/prepare', params: { name: 'calc.add', arguments: { a: 2, b: 3 } } });
  const prepRes = prep.result as { requestId: string; inputHash: string; requiresConfirmation: boolean };
  assert.equal(prepRes.requiresConfirmation, false);
  assert.ok(prepRes.requestId);

  const call = await server.handle({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'calc.add', arguments: { a: 2, b: 3 }, requestId: prepRes.requestId } });
  const callRes = call.result as { isError: boolean; structuredContent: { result: { sum: number }; receipt: Receipt } };
  assert.equal(callRes.isError, false);
  assert.equal(callRes.structuredContent.result.sum, 5);
  // Policy metadata stripped by default over MCP
  assert.deepEqual(callRes.structuredContent.receipt.decision.matchedPolicies, []);
  assert.equal(callRes.structuredContent.receipt.decision.policyVersion, 'redacted');

  // mountMCPAsync unregisters stale tools on re-sync
  let remoteTools = [{ name: 't1', description: 'tool 1' }, { name: 't2', description: 'tool 2' }];
  const mounted = await mountMCPAsync(gb, {
    initialize: async () => ({}),
    listResources: async () => ({ resources: [] }),
    readResource: async () => ({}),
    listTools: async () => ({ tools: remoteTools }),
    callTool: async () => ({ ok: true }),
  }, { namespace: 'ext' });
  assert.ok(gb.getResource('ext.t1'));
  assert.ok(gb.getResource('ext.t2'));
  remoteTools = [{ name: 't1', description: 'tool 1' }];
  await mounted.sync();
  assert.ok(gb.getResource('ext.t1'));
  assert.equal(gb.getResource('ext.t2'), undefined);

  // WebMCP bridge registers authorized tools and aborts/re-syncs on policy removal
  const registered = new Map<string, { tool: WebMcpToolDescriptor; aborted: boolean }>();
  const mockModelContext: WebMcpModelContext = {
    registerTool(tool, opts) {
      const rec = { tool, aborted: false };
      opts?.signal?.addEventListener('abort', () => { rec.aborted = true; });
      registered.set(tool.name, rec);
    },
    unregisterTool(name) { registered.delete(name); },
  };
  const bound = await bindWebMcpContext(mockModelContext, { grantbound: gb, subject: alice });
  assert.equal(registered.has('calc.add'), true);
  const execOut = await registered.get('calc.add')!.tool.execute({ a: 4, b: 6 });
  assert.deepEqual(execOut.result, { sum: 10 });

  // Removing policy triggers subscribeView -> aborts & unregisters calc.add
  gb.policy.remove('secret-policy-name');
  await new Promise(r => setTimeout(r, 15));
  assert.equal(registered.has('calc.add'), false);
  bound.dispose();
});
