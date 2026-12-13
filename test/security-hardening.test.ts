import test from 'node:test';
import assert from 'node:assert/strict';
import {
  budgetCap,
  defineCapability,
  denyByDefault,
  GRANTBOUND_SQLITE_SCHEMA,
  isPatternSubsetOf,
  openNodeSqlite,
  rateLimit,
  requireHumanReview,
  SqliteGrantboundPersistence,
  subject,
} from '../src/index.js';

test('agents cannot self-confirm human_review or explicit capabilities without an authenticated human approver', async () => {
  const gb = denyByDefault({ confirmationKey: 'test-key' });
  const agent = subject('agent:coder', { role: 'coder' }, true);
  const human = subject('user:alice', { role: 'owner' }, true);
  let calls = 0;

  gb.register(defineCapability({
    id: 'danger.deploy',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'restricted',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: ['deploy'],
    risk: 'critical',
    confirmation: 'human_review',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler: async () => { calls++; return { deployed: true }; },
  }));
  gb.policy.allow({
    id: 'allow-deploy',
    principal: { id: agent.id },
    operation: ['discover', 'inspect', 'execute'],
    resource: { id: 'danger.deploy' },
    obligations: [requireHumanReview()],
    priority: 10,
  });

  const prep = await gb.prepare({ subject: agent, capability: 'danger.deploy', input: {}, context: {} });

  // Agent self-confirmation fails
  const selfAttempt = await gb.executeWithResult({
    requestId: prep.request.requestId,
    subject: agent,
    capability: 'danger.deploy',
    input: {},
    confirmation: { inputHash: prep.inputHash, confirmedBy: agent.id },
    context: {},
  });
  assert.equal(selfAttempt.receipt.status, 'denied');
  assert.equal(selfAttempt.receipt.decision.reasonCode, 'CONFIRMATION_REQUIRED');
  assert.equal(calls, 0);

  // Another agent cannot approve human_review either
  const otherAgent = subject('agent:reviewer', {}, true);
  const peerAttempt = await gb.executeWithResult({
    requestId: prep.request.requestId,
    subject: agent,
    capability: 'danger.deploy',
    input: {},
    confirmation: { inputHash: prep.inputHash, confirmedBy: otherAgent.id, approverSubject: otherAgent },
    context: {},
  });
  assert.equal(peerAttempt.receipt.status, 'denied');
  assert.equal(calls, 0);

  // Authenticated human approver succeeds
  const humanApproved = await gb.executeWithResult({
    requestId: prep.request.requestId,
    subject: agent,
    capability: 'danger.deploy',
    input: {},
    onBehalfOf: { id: human.id, type: 'user' },
    confirmation: { inputHash: prep.inputHash, confirmedBy: human.id, approverSubject: human },
    context: {},
  });
  assert.equal(humanApproved.receipt.status, 'succeeded');
  assert.equal(humanApproved.receipt.approvedBy, human.id);
  assert.equal(calls, 1);
});

test('parent grant revocation cascades to all child grants and rejects revoked chains', async () => {
  const gb = denyByDefault({ strictDelegation: true });
  const owner = subject('user:alice', {}, true);
  const sub1 = subject('agent:lead', {}, true);
  const sub2 = subject('agent:worker', {}, true);

  gb.register(defineCapability({
    id: 'repo.read',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'public',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: [],
    risk: 'low',
    confirmation: 'none',
    idempotency: 'none',
    reversibility: 'reversible',
    handler: async () => ({ ok: true }),
  }));
  gb.policy.allow({
    id: 'owner-all',
    principal: { id: owner.id },
    operation: ['execute', 'delegate'],
    resource: { id: 'repo.read' },
    priority: 10,
  });

  const g1 = await gb.delegate({ from: owner, to: sub1, capability: 'repo.read', operations: ['execute'], expiresInMs: 60_000, maxDepth: 2 });
  const g2 = await gb.delegate({ from: sub1, to: sub2, capability: 'repo.read', operations: ['execute'], expiresInMs: 30_000, parentGrantId: g1.id, maxDepth: 0 });
  assert.equal(gb.listDelegations(sub2.id).length, 1);

  gb.revokeGrant(g1.id);
  assert.equal(gb.listDelegations(sub2.id).length, 0);

  const denied = await gb.execute({ subject: sub2, capability: 'repo.read', input: {}, delegation: g2, context: {} });
  assert.equal(denied.status, 'denied');
  assert.equal(denied.decision.reasonCode, 'INVALID_DELEGATION');
});

test('sub-delegation enforces wildcard subset, scope superset, and purpose preservation', async () => {
  assert.equal(isPatternSubsetOf('workspace.*', 'workspace.read'), true);
  assert.equal(isPatternSubsetOf('workspace.*', 'workspace.**'), false);
  assert.equal(isPatternSubsetOf('workspace.read', 'workspace.*'), false);
  assert.equal(isPatternSubsetOf('artifact:file:**', 'artifact:file:src/*'), true);

  const gb = denyByDefault({ strictDelegation: true });
  const owner = subject('user:alice', {}, true);
  const sub1 = subject('agent:lead', {}, true);
  const sub2 = subject('agent:worker', {}, true);

  gb.policy.allow({
    id: 'owner-star',
    principal: { id: owner.id },
    operation: ['execute', 'delegate'],
    resource: { id: 'workspace.*' },
    priority: 10,
  });
  const g1 = await gb.delegate({
    from: owner,
    to: sub1,
    capability: 'workspace.*',
    operations: ['execute'],
    scope: { env: 'staging' },
    purpose: 'audit',
    expiresInMs: 60_000,
    maxDepth: 2,
  });

  // Wildcard escalation rejected
  await assert.rejects(
    () => gb.delegate({
      from: sub1, to: sub2, capability: 'workspace.**', operations: ['execute'],
      scope: { env: 'staging' }, purpose: 'audit', expiresInMs: 30_000, parentGrantId: g1.id, maxDepth: 0,
    }),
    /ATTENUATION_VIOLATION/,
  );

  // Dropped scope rejected
  await assert.rejects(
    () => gb.delegate({
      from: sub1, to: sub2, capability: 'workspace.*', operations: ['execute'],
      purpose: 'audit', expiresInMs: 30_000, parentGrantId: g1.id, maxDepth: 0,
    }),
    /ATTENUATION_VIOLATION/,
  );

  // Altered/dropped purpose rejected
  await assert.rejects(
    () => gb.delegate({
      from: sub1, to: sub2, capability: 'workspace.*', operations: ['execute'],
      scope: { env: 'staging' }, expiresInMs: 30_000, parentGrantId: g1.id, maxDepth: 0,
    }),
    /ATTENUATION_VIOLATION/,
  );

  // Narrowed scope + matching purpose succeeds
  const g2 = await gb.delegate({
    from: sub1, to: sub2, capability: 'workspace.*', operations: ['execute'],
    scope: { env: 'staging', region: 'us' }, purpose: 'audit', expiresInMs: 30_000, parentGrantId: g1.id, maxDepth: 0,
  });
  assert.equal(g2.parentGrantId, g1.id);
});

test('omitting purpose cannot bypass purpose-restricted delegations on read()', async () => {
  const gb = denyByDefault();
  const owner = subject('user:alice', {}, true);
  const sub = subject('agent:reader', {}, true);

  gb.register({
    id: 'secret:doc',
    type: 'data',
    version: '1.0',
    sensitivity: 'confidential',
    schema: { type: 'object' },
    read: async () => [{ secret: 'top-secret' }],
  });
  gb.policy.allow({ id: 'o', principal: { id: owner.id }, operation: ['read', 'delegate'], resource: { id: 'secret:doc' }, priority: 10 });
  await gb.delegate({ from: owner, to: sub, capability: 'secret:doc', operations: ['read'], purpose: 'compliance_only', expiresInMs: 60_000 });

  await assert.rejects(() => gb.read({ subject: sub, resource: 'secret:doc', context: {} }), /GB_NOT_AUTHORIZED/);
  const ok = await gb.read({ subject: sub, resource: 'secret:doc', purpose: 'compliance_only', context: {} });
  assert.equal(ok.items.length, 1);
});

test('negative budgetUnits is rejected and CONFIRMATION_REQUIRED does not burn rate_limit slots', async () => {
  const gb = denyByDefault();
  const user = subject('user:alice', {}, true);
  gb.register(defineCapability({
    id: 'api.call',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'public',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: [],
    risk: 'low',
    confirmation: 'explicit',
    idempotency: 'none',
    reversibility: 'reversible',
    handler: async () => ({ ok: true }),
  }));
  gb.policy.allow({
    id: 'capped',
    principal: { id: user.id },
    operation: 'execute',
    resource: { id: 'api.call' },
    obligations: [rateLimit(1, 60_000), budgetCap(5)],
    priority: 10,
  });

  // Missing confirmation is denied without burning rate_limit
  const rUnconfirmed = await gb.execute({ subject: user, capability: 'api.call', input: {}, context: {} });
  assert.equal(rUnconfirmed.decision.reasonCode, 'CONFIRMATION_REQUIRED');

  const hash = gb.confirmationHash('api.call', {});
  // Negative budgetUnits denied
  const rNeg = await gb.execute({
    subject: user, capability: 'api.call', input: {},
    confirmation: { inputHash: hash, confirmedBy: user.id },
    context: { budgetUnits: -10 },
  });
  assert.equal(rNeg.decision.reasonCode, 'INVALID_BUDGET_UNITS');

  // Valid confirmed call still succeeds because earlier denials did not consume rate_limit
  const rOk = await gb.execute({
    subject: user, capability: 'api.call', input: {},
    confirmation: { inputHash: hash, confirmedBy: user.id },
    context: { budgetUnits: 3 },
  });
  assert.equal(rOk.status, 'succeeded');
});

test('idempotency respects policy revocation, invalid regex fails closed, and subject() infers service/group', async () => {
  assert.equal(subject('service:mcp').type, 'service');
  assert.equal(subject('group:admins').type, 'group');
  assert.equal(subject('agent:coder').type, 'agent');
  assert.equal(subject('user:alice').type, 'user');

  const gb = denyByDefault();
  const agent = subject('agent:coder', {}, true);
  gb.register(defineCapability({
    id: 'pay.send',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'restricted',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: ['payment'],
    risk: 'high',
    confirmation: 'none',
    idempotency: 'supported',
    reversibility: 'irreversible',
    handler: async () => ({ tx: 'tx-1' }),
  }));
  gb.policy.allow({ id: 'a', principal: { id: agent.id }, operation: 'execute', resource: { id: 'pay.send' }, priority: 10 });
  const r1 = await gb.execute({ subject: agent, capability: 'pay.send', input: {}, idempotencyKey: 'k1', context: {} });
  assert.equal(r1.status, 'succeeded');

  gb.policy.deny({ id: 'd', principal: { id: agent.id }, operation: 'execute', resource: { id: 'pay.send' }, priority: 100 });
  const r2 = await gb.execute({ subject: agent, capability: 'pay.send', input: {}, idempotencyKey: 'k1', context: {} });
  assert.equal(r2.status, 'denied');
  assert.equal(r2.decision.reasonCode, 'EXPLICIT_DENY');

  // Invalid regex fails closed without throwing
  gb.policy.allow({
    id: 'bad-regex',
    principal: { id: agent.id },
    operation: 'execute',
    resource: { id: 'other.cap' },
    conditions: [{ field: 'input.x', op: 'regex', value: '[unclosed' }],
    priority: 10,
  });
  const dec = await gb.authorize({ subject: agent, operation: 'execute', resource: { id: 'other.cap' }, proposedInput: { x: 'hi' }, context: {} });
  assert.equal(dec.effect, 'deny');
});

test('SQLite persistence round-trips reversibleBy, OBO provenance, delegationChain, approvedBy, provenance, and delegation parentGrantId/maxDepth', async () => {
  const handle = openNodeSqlite(':memory:');
  handle.exec(GRANTBOUND_SQLITE_SCHEMA);
  const p = new SqliteGrantboundPersistence(handle.client);
  const now = new Date().toISOString();

  await p.appendReceipt({
    id: 'rc-v04',
    status: 'succeeded',
    actor: { id: 'agent:sub:worker', type: 'agent' },
    onBehalfOf: { id: 'user:alice', type: 'user' },
    delegationChain: ['g1', 'g2'],
    approvedBy: 'user:alice',
    provenance: ['untrusted_external'],
    capability: 'workspace.write',
    operation: 'execute',
    resourceRefs: [{ id: 'workspace.write' }],
    inputHash: 'abc',
    decision: { requestId: 'req-1', effect: 'allow', reasonCode: 'DELEGATED_ALLOW', matchedPolicies: ['delegation:g2'], obligations: [], policyVersion: 'policy-1' },
    reversibleBy: 'workspace.revert',
    createdAt: now,
  });

  const [loaded] = await p.receipts();
  assert.equal(loaded?.reversibleBy, 'workspace.revert');
  assert.deepEqual(loaded?.onBehalfOf, { id: 'user:alice', type: 'user' });
  assert.deepEqual(loaded?.delegationChain, ['g1', 'g2']);
  assert.equal(loaded?.approvedBy, 'user:alice');
  assert.deepEqual(loaded?.provenance, ['untrusted_external']);

  await p.appendDelegation({
    id: 'g2',
    from: subject('agent:coder'),
    to: subject('agent:sub:worker'),
    capability: 'workspace.read',
    operations: ['execute'],
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    parentGrantId: 'g1',
    maxDepth: 1,
  });
  const [grant] = await p.delegations('agent:sub:worker');
  assert.equal(grant?.parentGrantId, 'g1');
  assert.equal(grant?.maxDepth, 1);
  assert.equal(grant?.from.type, 'agent');
  handle.close();
});
