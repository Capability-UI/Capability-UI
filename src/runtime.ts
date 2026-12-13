import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import type { GrantboundPersistence } from './persistence.js';

export const OPERATIONS = ['discover', 'inspect', 'read', 'create', 'update', 'delete', 'move', 'execute', 'share', 'delegate'] as const;
export type Operation = (typeof OPERATIONS)[number];
export type ResourceType = 'data' | 'capability' | 'workflow' | 'view' | 'agent';
export type Sensitivity = 'public' | 'personal' | 'confidential' | 'restricted';
export type Risk = 'low' | 'medium' | 'high' | 'critical';
export type Effect = 'allow' | 'deny';
export type Visibility = 'hidden' | 'listed' | 'inspectable' | 'readable' | 'usable';
export type JsonSchema = Record<string, unknown>;
export type SideEffect = string;
export type ResourceRef = { id: string; version?: string };
export type Scope = Record<string, unknown>;
export type ActorType = Subject['type'] | 'anonymous';
export const ANONYMOUS_ACTOR = { id: 'anonymous', type: 'anonymous' } as const;
export type RequestContext = Scope & {
  purpose?: string;
  channel?: string;
  now?: Date;
  provenance?: string[];
  sensitivityCeiling?: Sensitivity;
  onBehalfOf?: { id: string; type: ActorType };
  budgetUnits?: number;
};

export interface Subject { id: string; type: 'user' | 'agent' | 'service' | 'group'; authenticated: boolean; attributes: Record<string, unknown>; }
export type PrincipalSelector = { id: string } | { role: string } | { type: Subject['type'] } | { any: true };
export interface DeclarativeCondition {
  field: string;
  op: 'eq' | 'neq' | 'prefix' | 'in' | 'not_in' | 'regex' | 'lte' | 'gte' | 'contains' | 'absent' | 'present';
  value?: unknown;
}
export type Condition = ((request: AuthorizationRequest) => boolean) | DeclarativeCondition;
export type TimeWindow = { startsAt?: string; endsAt?: string };
export type ResourceSelector = ResourceRef | { ids: string[] };
export type ScopeExpression = Scope;
export type FieldFilter = FieldPermission[];
export type Obligation =
  | { type: 'redact'; fields: string[] }
  | { type: 'require_confirmation'; mode: ConfirmationMode }
  | { type: 'preview_changes' }
  | { type: 'write_receipt' }
  | { type: 'human_review' }
  | { type: 'rate_limit'; maxCalls: number; windowMs: number }
  | { type: 'budget_cap'; maxUnits: number };
export type ConfirmationMode = 'none' | 'preview' | 'explicit' | 'human_review';
export type Clock = () => Date;
export type NonceProvider = () => string;
export interface UiHints {
  label?: string;
  group?: string;
  previewFormat?: 'diff' | 'command' | 'markdown' | 'table' | 'json';
  destructive?: boolean;
  maskedFields?: string[];
}
export interface ProgressChunk {
  stream?: 'stdout' | 'stderr' | 'status';
  text?: string;
  percent?: number;
  data?: unknown;
}
export interface ViewInvalidationEvent {
  type: 'policy_changed' | 'grant_revoked' | 'grant_added' | 'resource_changed';
  policyVersion: string;
  resourceId?: string;
  grantId?: string;
  subjectId?: string;
  at: string;
}

export interface Resource {
  id: string; type: ResourceType; version: string;
  sensitivity: Sensitivity;
  description?: string;
  schema: JsonSchema; owner?: string; metadata?: Record<string, unknown>;
  provenanceTags?: string[];
  read?: (request: { subject: Subject; query?: Record<string, unknown>; fields?: string[]; scope?: Scope; context: RequestContext }) => Promise<unknown[]>;
}
export interface Capability extends Resource {
  type: 'capability'; operation: Operation; inputSchema: JsonSchema; outputSchema: JsonSchema;
  sideEffects: string[]; risk: Risk; confirmation: ConfirmationMode;
  idempotency: 'none' | 'supported' | 'required'; reversibility: 'reversible' | 'partially_reversible' | 'irreversible';
  reverseCapability?: string;
  uiHints?: UiHints;
  handler: (input: unknown, context: ExecutionContext) => Promise<unknown>;
}
export interface Policy {
  id: string; effect: Effect; principal: PrincipalSelector; operation: Operation | Operation[]; resource: ResourceRef;
  scope?: Scope; conditions?: Condition[]; obligations?: Obligation[]; priority: number; expiresAt?: string; validDuring?: TimeWindow; version?: string;
}
export type PolicyInput = Omit<Policy, 'effect'>;
export interface AuthorizationRequest { requestId?: string; subject: Subject; operation: Operation; resource: ResourceRef; scope?: Scope; proposedInput?: unknown; purpose?: string; context: RequestContext; }
export interface Decision { requestId: string; effect: Effect; reasonCode: string; matchedPolicies: string[]; obligations: Obligation[]; policyVersion: string; expiresAt?: string; fieldFilter?: FieldFilter; }
export interface FieldPermission { path: string; readable: boolean; writable?: boolean; }
export interface AuthorizedCapability { id: string; operation: Operation; description?: string; inputSchema: JsonSchema; outputSchema: JsonSchema; risk: Risk; sideEffects: string[]; confirmation: ConfirmationMode; reversibility?: Capability['reversibility']; uiHints?: UiHints; obligations: Obligation[]; actionToken?: string; }
export interface AuthorizedResource { ref: ResourceRef; type?: ResourceType; visibility: Visibility; sensitivity?: Sensitivity; description?: string; schema?: JsonSchema; data?: unknown; metadata?: Record<string, unknown>; fields?: FieldPermission[]; capabilities: AuthorizedCapability[]; }
export interface AuthorizedView { viewId: string; subjectId: string; goal?: string; purpose?: string; generatedAt: string; policyVersion: string; resources: AuthorizedResource[]; capabilities: AuthorizedCapability[]; globalObligations: Obligation[]; }
export interface Confirmation { inputHash: string; confirmedBy: string; approverSubject?: Subject; }
export interface ExecutionContext extends RequestContext { requestId: string; idempotencyKey?: string; actorId?: string; signal?: AbortSignal; onProgress?: (chunk: ProgressChunk) => void; }
export interface ExecutionRequest extends Omit<AuthorizationRequest, 'operation' | 'resource'> { operation?: Operation; resource?: ResourceRef; capability: string; input: unknown; actionToken?: string; confirmation?: Confirmation; idempotencyKey?: string; delegation?: DelegationGrant; signal?: AbortSignal; onProgress?: (chunk: ProgressChunk) => void; onBehalfOf?: { id: string; type: ActorType }; }
export interface Receipt {
  id: string;
  status: 'succeeded' | 'failed' | 'denied' | 'pending';
  actor: { id: string; type: ActorType };
  onBehalfOf?: { id: string; type: ActorType };
  delegationChain?: string[];
  approvedBy?: string;
  provenance?: string[];
  capability: string;
  /** Present on every newly written receipt. Optional so stored 0.2.x rows still type-check. */
  operation?: Operation;
  resourceRefs?: ResourceRef[];
  /** Omitted on some denied receipts when the input was never hashed. Never a raw payload. */
  inputHash?: string;
  decision: Decision;
  confirmation?: Confirmation;
  resultSummary?: unknown;
  reversibleBy?: string;
  createdAt: string;
}
export interface DelegationGrant { id: string; from: Subject; to: Subject; capability: string; operations: Operation[]; scope?: Scope; purpose?: string; expiresAt: string; parentGrantId?: string; maxDepth?: number; }
export interface ExecutionAdapter { capabilityId: string; invoke(input: unknown, context: ExecutionContext): Promise<unknown>; }
export interface ResourceAdapter { resourceId: string; read(request: { subject: Subject; query?: Record<string, unknown>; fields?: string[]; scope?: Scope; context: RequestContext }): Promise<unknown[]>; }
export interface ReceiptQuery { requestId?: string; actorId?: string; capability?: string; status?: Receipt['status']; }
export interface ReceiptSink { append(receipt: Receipt): Promise<void>; all(): Receipt[]; find?(query: ReceiptQuery): Receipt[]; scrubForResource?(resourceId: string): Receipt[]; }
export interface DeniedReceiptContext { operation: Operation; capability: string; actor: Receipt['actor']; reasonCode: string; subject?: Subject; }
export interface ResultSummaryContext { operation: Operation; capability: string; status: Receipt['status']; result: unknown; }
export type WriteDeniedReceipts = boolean | ((context: DeniedReceiptContext) => boolean);
export type ApproverPolicy = (context: { subject: Subject; approver: Subject; capability: Capability; input: unknown }) => boolean | Promise<boolean>;

export class MemoryReceiptSink implements ReceiptSink {
  private readonly entries: Receipt[] = [];
  async append(receipt: Receipt) { this.entries.push(receipt); }
  all() { return [...this.entries]; }
  find(query: ReceiptQuery) {
    return this.entries.filter(r =>
      (!query.requestId || r.decision.requestId === query.requestId)
      && (!query.actorId || r.actor.id === query.actorId)
      && (!query.capability || r.capability === query.capability)
      && (!query.status || r.status === query.status));
  }
  /** Drop summaries and confirmation material from receipts that reference a resource id. */
  scrubForResource(resourceId: string): Receipt[] {
    for (let i = 0; i < this.entries.length; i++) {
      const receipt = this.entries[i]!;
      if (receiptReferencesResource(receipt, resourceId)) this.entries[i] = stripReceiptContent(receipt);
    }
    return this.all();
  }
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => [k, canonicalize(v)]));
  if (typeof value === 'bigint') return `${value}n`;
  if (value === undefined) return '__undefined__';
  if (value instanceof Date) return value.toISOString();
  return value;
}
function digest(payload: string, confirmationKey?: string): string {
  if (confirmationKey) return createHmac('sha256', confirmationKey).update(payload).digest('hex');
  return createHash('sha256').update(payload).digest('hex');
}
function hash(value: unknown, confirmationKey?: string): string {
  return digest(JSON.stringify(canonicalize(value)), confirmationKey);
}
function matchesScope(required: Scope | undefined, actual: Scope | undefined): boolean { return !required || (!!actual && Object.entries(required).every(([key, value]) => actual[key] === value)); }
function matchesPrincipal(selector: PrincipalSelector, subject: Subject): boolean {
  if ('any' in selector) return selector.any;
  if ('id' in selector) return selector.id === subject.id;
  if ('type' in selector) return selector.type === subject.type;
  return selector.role === subject.attributes.role;
}
function redactValue(value: unknown, paths: string[]): unknown {
  if (!value || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(item => redactValue(item, paths));
  const root = value as Record<string, unknown>;
  const output: Record<string, unknown> = { ...root };
  for (const path of paths) {
    const [head, ...tail] = path.split('.');
    if (!head) continue;
    if (tail.length === 0) delete output[head];
    else if (head in output) output[head] = redactPath(output[head], tail);
  }
  return output;
}
function redactPath(value: unknown, path: string[]): unknown {
  if (!value || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(item => redactPath(item, path));
  const output: Record<string, unknown> = { ...(value as Record<string, unknown>) };
  const [head, ...tail] = path;
  if (head && head in output) { if (!tail.length) delete output[head]; else output[head] = redactPath(output[head], tail); }
  return output;
}
const SENSITIVITY_RANK: Record<Sensitivity, number> = {
  public: 0,
  personal: 1,
  confidential: 2,
  restricted: 3,
};

export function matchesResourcePattern(pattern: string, resourceId: string): boolean {
  if (pattern === resourceId || pattern === '*' || pattern === '**') return true;
  if (!pattern.includes('*')) return false;
  const escaped = pattern
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '___DOUBLE_STAR___')
    .replace(/\*/g, '[^/]*')
    .replace(/___DOUBLE_STAR___/g, '.*');
  return new RegExp(`^${escaped}$`).test(resourceId);
}

/**
 * Returns true iff every resource id matched by `childPattern` is also matched by `parentPattern`.
 * Prevents wildcard escalation (e.g. `workspace.*` -> `workspace.**` or `workspace.read` -> `workspace.*`).
 */
export function isPatternSubsetOf(parentPattern: string, childPattern: string): boolean {
  if (parentPattern === childPattern || parentPattern === '**' || parentPattern === '*') return true;
  if (childPattern === '**' || childPattern === '*') return false;
  if (!parentPattern.includes('*')) return childPattern === parentPattern;
  if (childPattern.includes('**') && !parentPattern.includes('**')) return false;
  // Concrete resource id (no wildcards)
  if (!childPattern.includes('*')) return matchesResourcePattern(parentPattern, childPattern);
  // Both have wildcards: test concrete witnesses where `*` -> single segment and `**` -> multi-segment with `/`
  const witnessSingle = childPattern.replace(/\*\*/g, 'seg').replace(/\*/g, 'seg');
  const witnessMulti = childPattern.replace(/\*\*/g, 'a/b/c').replace(/\*/g, 'seg');
  const witnessEmpty = childPattern.replace(/\*\*/g, '').replace(/\*/g, '');
  return (
    matchesResourcePattern(parentPattern, witnessSingle)
    && matchesResourcePattern(parentPattern, witnessMulti)
    && matchesResourcePattern(parentPattern, witnessEmpty)
  );
}

function getByPath(root: unknown, path: string): unknown {
  const parts = path.split('.');
  let current: unknown = root;
  for (const part of parts) {
    if (current == null || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

export function evaluateDeclarativeCondition(condition: DeclarativeCondition, request: AuthorizationRequest): boolean {
  const root: Record<string, unknown> = {
    input: request.proposedInput,
    proposedInput: request.proposedInput,
    context: request.context,
    scope: request.scope,
    subject: request.subject,
    resource: request.resource,
    purpose: request.purpose,
    operation: request.operation,
  };
  const actual = getByPath(root, condition.field);
  switch (condition.op) {
    case 'eq': return actual === condition.value;
    case 'neq': return actual !== condition.value;
    case 'prefix': return typeof actual === 'string' && typeof condition.value === 'string' && actual.startsWith(condition.value);
    case 'in': return Array.isArray(condition.value) && condition.value.includes(actual);
    case 'not_in': return Array.isArray(condition.value) && !condition.value.includes(actual);
    case 'regex': {
      if (typeof actual !== 'string' || typeof condition.value !== 'string') return false;
      try {
        return new RegExp(condition.value).test(actual);
      } catch {
        return false;
      }
    }
    case 'lte': return typeof actual === 'number' && typeof condition.value === 'number' && actual <= condition.value;
    case 'gte': return typeof actual === 'number' && typeof condition.value === 'number' && actual >= condition.value;
    case 'contains':
      if (Array.isArray(actual)) return actual.includes(condition.value);
      if (typeof actual === 'string' && typeof condition.value === 'string') return actual.includes(condition.value);
      return false;
    case 'absent':
      if (Array.isArray(actual) && condition.value !== undefined) return !actual.includes(condition.value);
      return actual === undefined || actual === null;
    case 'present':
      if (Array.isArray(actual) && condition.value !== undefined) return actual.includes(condition.value);
      return actual !== undefined && actual !== null;
    default: return false;
  }
}

function evaluateCondition(condition: Condition, request: AuthorizationRequest): boolean {
  if (typeof condition === 'function') return condition(request);
  return evaluateDeclarativeCondition(condition, request);
}

function validateSchema(value: unknown, schema: JsonSchema, path = '$'): string[] {
  const errors: string[] = [];
  if (Array.isArray(schema.oneOf)) {
    const matches = (schema.oneOf as JsonSchema[]).filter(sub => validateSchema(value, sub, path).length === 0).length;
    if (matches !== 1) errors.push(`${path}: must match exactly one schema in oneOf`);
  }
  if (Array.isArray(schema.anyOf)) {
    const matches = (schema.anyOf as JsonSchema[]).some(sub => validateSchema(value, sub, path).length === 0);
    if (!matches) errors.push(`${path}: must match at least one schema in anyOf`);
  }
  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    errors.push(`${path}: value not in enum`);
  }
  const type = schema.type as string | undefined;
  const actual = Array.isArray(value) ? 'array' : value === null ? 'null' : typeof value;
  if (type && type !== actual && !(type === 'integer' && actual === 'number' && Number.isInteger(value))) {
    errors.push(`${path}: expected ${type}, got ${actual}`);
  }
  if (typeof value === 'string') {
    if (typeof schema.minLength === 'number' && value.length < schema.minLength) errors.push(`${path}: minLength ${schema.minLength}`);
    if (typeof schema.maxLength === 'number' && value.length > schema.maxLength) errors.push(`${path}: maxLength ${schema.maxLength}`);
    if (typeof schema.pattern === 'string' && !new RegExp(schema.pattern).test(value)) errors.push(`${path}: pattern mismatch`);
  }
  if (typeof value === 'number') {
    if (typeof schema.minimum === 'number' && value < schema.minimum) errors.push(`${path}: minimum ${schema.minimum}`);
    if (typeof schema.maximum === 'number' && value > schema.maximum) errors.push(`${path}: maximum ${schema.maximum}`);
  }
  if (Array.isArray(schema.required) && value && typeof value === 'object' && !Array.isArray(value)) {
    for (const key of schema.required as string[]) if (!(key in (value as object))) errors.push(`${path}.${key}: required`);
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const props = (schema.properties && typeof schema.properties === 'object' ? schema.properties : {}) as Record<string, JsonSchema>;
    for (const [key, child] of Object.entries(props)) {
      if (key in (value as object)) errors.push(...validateSchema((value as Record<string, unknown>)[key], child, `${path}.${key}`));
    }
    if (schema.additionalProperties === false) {
      for (const key of Object.keys(value as Record<string, unknown>)) {
        if (!(key in props)) errors.push(`${path}.${key}: additional property not allowed`);
      }
    }
  }
  if (schema.items && Array.isArray(value)) {
    value.forEach((item, i) => errors.push(...validateSchema(item, schema.items as JsonSchema, `${path}[${i}]`)));
  }
  return errors;
}
function obligationsOf(policies: Policy[]): Obligation[] { return policies.flatMap(policy => policy.obligations ?? []); }
function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}
function receiptActor(subject: Subject | undefined): Receipt['actor'] {
  if (!subject || !subject.authenticated) return { ...ANONYMOUS_ACTOR };
  return { id: subject.id, type: subject.type };
}
function isKnownOperation(value: string): value is Operation {
  return (OPERATIONS as readonly string[]).includes(value);
}

export function pickIdsAndCounts(result: unknown): unknown | undefined {
  if (result == null) return undefined;
  if (Array.isArray(result)) {
    const ids = result.flatMap(item => {
      if (typeof item === 'string' || typeof item === 'number') return [item];
      const record = asRecord(item);
      if (typeof record?.id === 'string' || typeof record?.id === 'number') return [record.id];
      return [];
    });
    return ids.length ? { count: result.length, ids } : { count: result.length };
  }
  const record = asRecord(result);
  if (!record) return undefined;
  const output: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    if (key === 'id' || key.endsWith('Id')) {
      if (typeof value === 'string' || typeof value === 'number') output[key] = value;
    } else if (key === 'ids' || key.endsWith('Ids')) {
      if (Array.isArray(value)) {
        const ids = value.filter((item): item is string | number => typeof item === 'string' || typeof item === 'number');
        if (ids.length) output[key] = ids;
      }
    } else if (key === 'count' || key === 'length' || key.endsWith('Count')) {
      if (typeof value === 'number') output[key] = value;
    }
  }
  return Object.keys(output).length ? output : undefined;
}

export function defaultSummarizeResult(context: ResultSummaryContext): unknown | undefined {
  if (context.operation === 'delete') return undefined;
  return pickIdsAndCounts(context.result);
}

export function receiptReferencesResource(receipt: Receipt, resourceId: string): boolean {
  if (receipt.capability === resourceId) return true;
  return (receipt.resourceRefs ?? []).some(ref => ref.id === resourceId);
}

/** Keep audit identity; drop summaries and confirmation material after a hard delete. */
export function stripReceiptContent(receipt: Receipt): Receipt {
  return {
    id: receipt.id,
    status: receipt.status,
    actor: receipt.actor,
    capability: receipt.capability,
    operation: receipt.operation,
    resourceRefs: receipt.resourceRefs,
    decision: receipt.decision,
    createdAt: receipt.createdAt,
  };
}

export function scrubReceiptsForResource(receipts: Receipt[], resourceId: string): Receipt[] {
  return receipts.map(receipt => receiptReferencesResource(receipt, resourceId) ? stripReceiptContent(receipt) : receipt);
}

function resourceRefsFor(operation: Operation, capabilityId: string, input: unknown): ResourceRef[] {
  switch (operation) {
    case 'move': {
      const body = asRecord(input);
      if (typeof body?.id === 'string' && typeof body.toType === 'string') return [{ id: body.id }, { id: body.toType }];
      return [{ id: capabilityId }];
    }
    case 'update':
    case 'delete': {
      const body = asRecord(input);
      if (typeof body?.id === 'string') return [{ id: body.id }];
      return [{ id: capabilityId }];
    }
    case 'discover':
    case 'inspect':
    case 'read':
    case 'create':
    case 'execute':
    case 'share':
    case 'delegate':
      return [{ id: capabilityId }];
    default: {
      const _exhaustive: never = operation;
      return _exhaustive;
    }
  }
}

export class PolicyStore {
  private readonly rules: Policy[] = []; private revision = 0;
  private readonly changeListeners = new Set<() => void>();
  private notify(): void { for (const listener of this.changeListeners) listener(); }
  onChange(listener: () => void): () => void {
    this.changeListeners.add(listener);
    return () => { this.changeListeners.delete(listener); };
  }
  allow(input: PolicyInput): void { this.rules.push({ ...input, effect: 'allow' }); this.revision++; this.notify(); }
  deny(input: PolicyInput): void { this.rules.push({ ...input, effect: 'deny' }); this.revision++; this.notify(); }
  remove(id: string): boolean {
    const idx = this.rules.findIndex(rule => rule.id === id);
    if (idx === -1) return false;
    this.rules.splice(idx, 1);
    this.revision++;
    this.notify();
    return true;
  }
  replace(policy: Policy): void {
    const idx = this.rules.findIndex(rule => rule.id === policy.id);
    if (idx === -1) this.rules.push(policy);
    else this.rules[idx] = policy;
    this.revision++;
    this.notify();
  }
  list(): Policy[] { return [...this.rules]; }
  version(): string { return `policy-${this.revision}`; }
  matching(request: AuthorizationRequest): Policy[] {
    const now = request.context.now ?? new Date();
    return this.rules.filter(rule => {
      const ops = Array.isArray(rule.operation) ? rule.operation : [rule.operation];
      const windowOpen = !rule.validDuring || (!rule.validDuring.startsAt || new Date(rule.validDuring.startsAt) <= now) && (!rule.validDuring.endsAt || new Date(rule.validDuring.endsAt) > now);
      return ops.includes(request.operation) && matchesResourcePattern(rule.resource.id, request.resource.id) && matchesPrincipal(rule.principal, request.subject) && matchesScope(rule.scope, request.scope) && (!rule.expiresAt || new Date(rule.expiresAt) > now) && windowOpen && (!rule.conditions || rule.conditions.every(condition => evaluateCondition(condition, request)));
    }).sort((a, b) => b.priority - a.priority);
  }
}

const defaultApproverPolicy: ApproverPolicy = ({ subject, approver }) =>
  approver.authenticated && ((approver.id === subject.id && approver.type === 'user') || (subject.type === 'agent' && approver.type === 'user'));

export class Grantbound {
  readonly policy = new PolicyStore(); readonly receipts: ReceiptSink;
  private readonly clock: Clock; private readonly nonce: NonceProvider;
  private readonly confirmationKey?: string;
  private readonly writeDeniedReceipts: WriteDeniedReceipts;
  private readonly summarizeResult: (context: ResultSummaryContext) => unknown | undefined;
  private readonly persistence?: GrantboundPersistence;
  private readonly approverPolicy: ApproverPolicy;
  private readonly strictDelegation: boolean;
  private readonly resources = new Map<string, Resource>(); private readonly capabilities = new Map<string, Capability>();
  private readonly delegations = new Map<string, DelegationGrant>(); private readonly prepared = new Map<string, Decision>();
  private readonly listeners = new Map<string, Set<(event: ResourceEvent) => void>>();
  private readonly viewListeners = new Set<(event: ViewInvalidationEvent) => void>();
  private readonly actionTokens = new Map<string, { capability: string; subjectId: string; policyVersion: string; audience: string; expiresAt: number }>();
  private readonly idempotency = new Map<string, { receipt: Receipt; result?: unknown }>();
  private readonly rateLimitWindows = new Map<string, number[]>();
  private readonly budgetSpent = new Map<string, number>();

  constructor(options: ReceiptSink | GrantboundOptions = {}) {
    if ('append' in options) {
      this.receipts = options;
      this.clock = () => new Date();
      this.nonce = randomUUID;
      this.writeDeniedReceipts = true;
      this.summarizeResult = defaultSummarizeResult;
      this.approverPolicy = defaultApproverPolicy;
      this.strictDelegation = false;
    } else {
      this.receipts = options.receipts ?? new MemoryReceiptSink();
      this.clock = options.clock ?? (() => new Date());
      this.nonce = options.nonce ?? randomUUID;
      this.confirmationKey = options.confirmationKey;
      this.writeDeniedReceipts = options.writeDeniedReceipts ?? true;
      this.summarizeResult = options.summarizeResult ?? defaultSummarizeResult;
      this.persistence = options.persistence;
      this.approverPolicy = options.approverPolicy ?? defaultApproverPolicy;
      this.strictDelegation = options.strictDelegation ?? false;
    }
    this.policy.onChange(() => {
      this.emitViewInvalidation({ type: 'policy_changed', policyVersion: this.policy.version(), at: this.clock().toISOString() });
    });
  }

  private emitViewInvalidation(event: ViewInvalidationEvent): void {
    for (const listener of this.viewListeners) listener(event);
  }

  private pruneExpiredActionTokens(): void {
    if (this.actionTokens.size <= 512) return;
    const nowMs = this.clock().getTime();
    for (const [token, entry] of this.actionTokens) {
      if (entry.expiresAt <= nowMs) this.actionTokens.delete(token);
    }
  }

  /** Subscribe to policy, delegation, and resource changes that invalidate cached AuthorizedViews. */
  subscribeView(callback: (event: ViewInvalidationEvent) => void): () => void {
    this.viewListeners.add(callback);
    return () => { this.viewListeners.delete(callback); };
  }

  /** Hydrate persisted resources, policies, and active delegations from GrantboundPersistence into memory. */
  async hydrate(): Promise<void> {
    if (!this.persistence) return;
    const [resources, policies, delegations] = await Promise.all([
      this.persistence.resources(),
      this.persistence.policies(),
      this.persistence.delegations(),
    ]);
    for (const res of resources) {
      if (!this.resources.has(res.id)) this.resources.set(res.id, res);
    }
    for (const pol of policies) {
      this.policy.replace(pol);
    }
    for (const grant of delegations) {
      this.delegations.set(grant.id, grant);
    }
  }

  register(resource: Resource | Capability): void {
    const registered = applyDeleteDefaults(resource);
    this.resources.set(registered.id, registered);
    if (registered.type === 'capability' && 'handler' in registered) this.capabilities.set(registered.id, registered);
    if (this.persistence?.saveResource) void this.persistence.saveResource(registered).catch(() => {});
    this.emitViewInvalidation({ type: 'resource_changed', policyVersion: this.policy.version(), resourceId: registered.id, at: this.clock().toISOString() });
  }

  getResource(id: string): Resource | undefined { return this.resources.get(id); }
  listResources(): Resource[] { return [...this.resources.values()]; }
  listCapabilities(): Capability[] { return [...this.capabilities.values()]; }
  listDelegations(subjectId?: string): DelegationGrant[] {
    return [...this.delegations.values()].filter(g => this.isDelegationChainValid(g) && (!subjectId || g.to.id === subjectId));
  }

  /** Scrub stored receipts and cached idempotent results that reference a resource id. */
  scrubForResource(resourceId: string): Receipt[] {
    for (const [key, entry] of this.idempotency) {
      if (receiptReferencesResource(entry.receipt, resourceId)) this.idempotency.set(key, { receipt: stripReceiptContent(entry.receipt) });
    }
    if ('scrubForResource' in this.receipts && typeof this.receipts.scrubForResource === 'function') {
      return this.receipts.scrubForResource(resourceId);
    }
    return scrubReceiptsForResource(this.receipts.all(), resourceId);
  }
  confirmationHash(capabilityId: string, input: unknown, operation?: Operation): string {
    const capability = this.capabilities.get(capabilityId);
    return canonicalConfirmationHash({
      capability: capabilityId,
      operation: operation ?? capability?.operation ?? 'execute',
      input,
      policyVersion: this.policy.version(),
    }, this.confirmationKey);
  }
  registerAdapter(adapter: ResourceAdapter | ExecutionAdapter): void {
    const id = 'resourceId' in adapter ? adapter.resourceId : adapter.capabilityId;
    const resource = this.resources.get(id); if (!resource) throw new Error('GB_RESOURCE_NOT_FOUND');
    if ('read' in adapter) resource.read = adapter.read.bind(adapter);
    else if ('invoke' in adapter && resource.type === 'capability' && 'handler' in resource) resource.handler = adapter.invoke.bind(adapter);
  }
  async authorize(request: AuthorizationRequest): Promise<Decision> {
    const requestId = request.requestId ?? this.nonce();
    if (!isKnownOperation(request.operation)) return { requestId, effect: 'deny', reasonCode: 'UNKNOWN_OPERATION', matchedPolicies: [], obligations: [], policyVersion: this.policy.version() };
    const resourceObj = this.resources.get(request.resource.id);
    if (resourceObj && request.context.sensitivityCeiling) {
      if (SENSITIVITY_RANK[resourceObj.sensitivity] > SENSITIVITY_RANK[request.context.sensitivityCeiling]) {
        return { requestId, effect: 'deny', reasonCode: 'SENSITIVITY_CEILING_EXCEEDED', matchedPolicies: [], obligations: [], policyVersion: this.policy.version() };
      }
    }
    const matched = this.policy.matching(request); const priority = matched[0]?.priority;
    const effective = priority === undefined ? [] : matched.filter(rule => rule.priority === priority);
    const denied = effective.some(rule => rule.effect === 'deny'); const allowed = effective.some(rule => rule.effect === 'allow');
    const reasonCode = denied ? 'EXPLICIT_DENY' : allowed ? 'ALLOWED' : request.subject.authenticated ? 'NO_MATCHING_ALLOW' : 'NO_ACCOUNT';
    return { requestId, effect: denied ? 'deny' : allowed ? 'allow' : 'deny', reasonCode, matchedPolicies: effective.map(rule => rule.id), obligations: obligationsOf(effective), policyVersion: this.policy.version(), expiresAt: effective.find(rule => rule.expiresAt)?.expiresAt };
  }

  /** Dry-run authorization explanation without writing any receipts. */
  async simulate(request: AuthorizationRequest): Promise<{ decision: Decision; matchedPolicies: Policy[]; matchingDelegations: DelegationGrant[] }> {
    const decision = await this.authorize(request);
    const matchedPolicies = this.policy.matching(request);
    const matchingDelegations = this.activeDelegationsFor(request.subject.id, request.resource.id, request.operation, request.purpose ?? request.context.purpose, request.scope);
    return { decision, matchedPolicies, matchingDelegations };
  }

  /** Verify a grant and every ancestor in its parentGrantId chain are active (present & unexpired, acyclic). */
  private isDelegationChainValid(grant: DelegationGrant): boolean {
    const now = this.clock();
    const seen = new Set<string>();
    let current: DelegationGrant | undefined = grant;
    while (current) {
      if (seen.has(current.id)) return false;
      seen.add(current.id);
      const stored = this.delegations.get(current.id);
      if (!stored || stored !== current) return false;
      if (new Date(current.expiresAt) <= now) return false;
      if (!current.parentGrantId) break;
      const parent = this.delegations.get(current.parentGrantId);
      if (!parent || parent.to.id !== current.from.id) return false;
      current = parent;
    }
    return true;
  }

  private activeDelegationsFor(subjectId: string, resourceId: string, operation: Operation, purpose?: string, scope?: Scope): DelegationGrant[] {
    return [...this.delegations.values()].filter(grant =>
      grant.to.id === subjectId
      && this.isDelegationChainValid(grant)
      && matchesResourcePattern(grant.capability, resourceId)
      && grant.operations.includes(operation)
      && (!grant.purpose || grant.purpose === purpose)
      && matchesScope(grant.scope, scope)
    );
  }

  private delegationChainFor(grant: DelegationGrant): string[] {
    const chain: string[] = [grant.id];
    let current = grant;
    const seen = new Set<string>([grant.id]);
    while (current.parentGrantId && !seen.has(current.parentGrantId)) {
      seen.add(current.parentGrantId);
      const parent = this.delegations.get(current.parentGrantId);
      if (!parent) break;
      chain.unshift(parent.id);
      current = parent;
    }
    return chain;
  }

  async discover(request: { subject: Subject; purpose?: string; context: RequestContext }): Promise<AuthorizedResource[]> {
    const output: AuthorizedResource[] = [];
    const purpose = request.purpose ?? request.context.purpose;
    for (const resource of this.resources.values()) {
      const d = await this.authorize({ subject: request.subject, operation: 'discover', resource, purpose, context: request.context });
      const delegated = d.effect !== 'allow' && d.reasonCode === 'NO_MATCHING_ALLOW'
        && this.activeDelegationsFor(request.subject.id, resource.id, 'discover', purpose).length > 0;
      if (d.effect === 'allow' || delegated) output.push({ ref: { id: resource.id, version: resource.version }, type: resource.type, visibility: 'listed', sensitivity: resource.sensitivity, description: resource.description, capabilities: [] });
    }
    return output;
  }

  async project(request: { subject: Subject; goal?: string; context: RequestContext }): Promise<AuthorizedView> {
    this.pruneExpiredActionTokens();
    const resources: AuthorizedResource[] = []; const capabilities: AuthorizedCapability[] = [];
    for (const resource of this.resources.values()) {
      const discover = await this.authorize({ subject: request.subject, operation: 'discover', resource, purpose: request.context.purpose, context: request.context });
      const delegatedAny = this.activeDelegationsFor(request.subject.id, resource.id, 'discover', request.context.purpose).length > 0
        || this.activeDelegationsFor(request.subject.id, resource.id, 'read', request.context.purpose).length > 0;
      if (discover.effect !== 'allow' && !(discover.reasonCode === 'NO_MATCHING_ALLOW' && delegatedAny)) continue;
      let visibility: Visibility = 'listed'; let schema: JsonSchema | undefined;
      const inspect = await this.authorize({ subject: request.subject, operation: 'inspect', resource, purpose: request.context.purpose, context: request.context });
      if (inspect.effect === 'allow' || (inspect.reasonCode === 'NO_MATCHING_ALLOW' && this.activeDelegationsFor(request.subject.id, resource.id, 'inspect', request.context.purpose).length > 0)) {
        visibility = 'inspectable'; schema = resource.schema;
      }
      const read = await this.authorize({ subject: request.subject, operation: 'read', resource, purpose: request.context.purpose, context: request.context });
      const readDelegated = read.effect !== 'allow' && read.reasonCode === 'NO_MATCHING_ALLOW'
        && this.activeDelegationsFor(request.subject.id, resource.id, 'read', request.context.purpose).length > 0;
      const fields = read.effect === 'allow' ? read.obligations.filter(obligation => obligation.type === 'redact').flatMap(obligation => obligation.fields).map(path => ({ path, readable: false, writable: false })) : undefined;
      if (read.effect === 'allow' || readDelegated) { visibility = 'readable'; schema = resource.schema; }
      resources.push({ ref: { id: resource.id, version: resource.version }, type: resource.type, visibility, sensitivity: resource.sensitivity, description: resource.description, schema, metadata: resource.metadata, fields, capabilities: [] });
    }
    for (const capability of this.capabilities.values()) {
      const operation = capability.operation;
      let d = await this.authorize({ subject: request.subject, operation, resource: capability, purpose: request.context.purpose, context: request.context });
      if (d.effect !== 'allow' && d.reasonCode === 'NO_MATCHING_ALLOW') {
        const grants = this.activeDelegationsFor(request.subject.id, capability.id, operation, request.context.purpose);
        if (grants.length > 0) {
          d = { ...d, effect: 'allow', reasonCode: 'DELEGATED_ALLOW', matchedPolicies: grants.map(g => `delegation:${g.id}`) };
        }
      }
      if (d.effect === 'allow') {
        const actionToken = this.nonce(); const audience = request.context.channel ?? 'default';
        this.actionTokens.set(actionToken, { capability: capability.id, subjectId: request.subject.id, policyVersion: d.policyVersion, audience, expiresAt: this.clock().getTime() + 5 * 60_000 });
        const authorized: AuthorizedCapability = { id: capability.id, operation: capability.operation, description: capability.description, inputSchema: capability.inputSchema, outputSchema: capability.outputSchema, risk: capability.risk, sideEffects: capability.sideEffects, confirmation: capability.confirmation, reversibility: capability.reversibility, uiHints: capability.uiHints, obligations: d.obligations, actionToken };
        capabilities.push(authorized);
        const parent = resources.find(resource => resource.ref.id === capability.id); if (parent) parent.capabilities.push(authorized);
      }
    }
    return { viewId: this.nonce(), subjectId: request.subject.id, goal: request.goal, purpose: request.context.purpose, generatedAt: this.clock().toISOString(), policyVersion: this.policy.version(), resources, capabilities, globalObligations: [] };
  }

  async read(request: { subject: Subject; resource: string; query?: Record<string, unknown>; fields?: string[]; scope?: Scope; purpose?: string; delegation?: DelegationGrant; context: RequestContext }): Promise<{ items: unknown[]; receiptId: string; provenanceTags: string[] }> {
    const resource = this.resources.get(request.resource); if (!resource?.read) throw new Error('GB_RESOURCE_NOT_READABLE');
    const purpose = request.purpose ?? request.context.purpose;
    let decision = await this.authorize({ subject: request.subject, operation: 'read', resource, scope: request.scope, purpose, context: request.context });
    let usedGrant: DelegationGrant | undefined;
    if (decision.effect !== 'allow' && decision.reasonCode === 'NO_MATCHING_ALLOW') {
      if (request.delegation) {
        const g = request.delegation;
        if (this.isDelegationChainValid(g) && g.to.id === request.subject.id && matchesResourcePattern(g.capability, resource.id) && g.operations.includes('read') && (!g.purpose || g.purpose === purpose) && matchesScope(g.scope, request.scope)) {
          usedGrant = g;
        }
      } else {
        usedGrant = this.activeDelegationsFor(request.subject.id, resource.id, 'read', purpose, request.scope)[0];
      }
      if (usedGrant) {
        decision = { ...decision, effect: 'allow', reasonCode: 'DELEGATED_ALLOW', matchedPolicies: [`delegation:${usedGrant.id}`] };
      }
    }
    if (decision.effect !== 'allow') {
      await this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), onBehalfOf: request.context.onBehalfOf, capability: resource.id, operation: 'read', resourceRefs: [{ id: resource.id }], provenance: request.context.provenance, decision });
      throw new Error(`GB_NOT_AUTHORIZED:${decision.reasonCode}`);
    }
    const raw = await resource.read({ subject: request.subject, query: request.query, fields: request.fields, scope: request.scope, context: request.context });
    const fields = decision.obligations.filter(o => o.type === 'redact').flatMap(o => o.fields); const items = raw.map(item => redactValue(item, fields));
    const provenanceTags = [...new Set([...(resource.provenanceTags ?? []), ...(resource.sensitivity === 'restricted' ? ['restricted_data'] : [])])];
    const receipt = await this.record({
      status: 'succeeded',
      actor: receiptActor(request.subject),
      onBehalfOf: request.context.onBehalfOf,
      delegationChain: usedGrant ? this.delegationChainFor(usedGrant) : undefined,
      provenance: provenanceTags.length ? provenanceTags : request.context.provenance,
      capability: resource.id,
      operation: 'read',
      resourceRefs: [{ id: resource.id }],
      inputHash: hash({ query: request.query, fields: request.fields, scope: request.scope }, this.confirmationKey),
      decision,
    });
    return { items, receiptId: receipt.id, provenanceTags };
  }

  async prepare(request: { subject: Subject; capability: string; input: unknown; scope?: Scope; purpose?: string; context: RequestContext }): Promise<{ request: ExecutionRequest; inputHash: string; preview: { capability: string; input: unknown; sideEffects: string[]; risk: Risk; uiHints?: UiHints }; obligations: Obligation[] }> {
    const capability = this.capabilities.get(request.capability); if (!capability) throw new Error('GB_CAPABILITY_NOT_FOUND');
    const errors = validateSchema(request.input, capability.inputSchema); if (errors.length) throw new Error(`GB_INVALID_INPUT:${errors.join(';')}`);
    const operation = capability.operation;
    const purpose = request.purpose ?? request.context.purpose;
    let decision = await this.authorize({ ...request, purpose, operation, resource: capability, proposedInput: request.input });
    if (decision.effect !== 'allow' && decision.reasonCode === 'NO_MATCHING_ALLOW') {
      const grant = this.activeDelegationsFor(request.subject.id, capability.id, operation, purpose, request.scope)[0];
      if (grant) decision = { ...decision, effect: 'allow', reasonCode: 'DELEGATED_ALLOW', matchedPolicies: [`delegation:${grant.id}`] };
    }
    if (decision.effect !== 'allow') throw new Error(`GB_NOT_AUTHORIZED:${decision.reasonCode}`);
    const inputHash = canonicalConfirmationHash({ capability: capability.id, operation, input: request.input, policyVersion: decision.policyVersion }, this.confirmationKey);
    this.prepared.set(decision.requestId, decision);
    if (this.persistence) {
      void this.persistence.savePreparedAction({ requestId: decision.requestId, subjectId: request.subject.id, capabilityId: capability.id, inputHash, input: request.input, decision, policyVersion: decision.policyVersion }).catch(() => {});
    }
    return {
      request: { ...request, purpose, requestId: decision.requestId, operation, resource: capability },
      inputHash,
      preview: { capability: capability.id, input: request.input, sideEffects: capability.sideEffects, risk: capability.risk, uiHints: capability.uiHints },
      obligations: decision.obligations,
    };
  }

  private async verifyConfirmation(
    confirmation: Confirmation | undefined,
    inputHash: string,
    request: ExecutionRequest,
    capability: Capability,
    decision: Decision,
  ): Promise<boolean> {
    if (!confirmation || !hashesMatch(confirmation.inputHash, inputHash)) return false;
    const requiresHumanReview =
      capability.confirmation === 'human_review'
      || decision.obligations.some(
        obligation => obligation.type === 'human_review' || (obligation.type === 'require_confirmation' && obligation.mode === 'human_review'),
      );

    if (requiresHumanReview) {
      if (request.subject.type === 'user' && request.subject.authenticated && confirmation.confirmedBy === request.subject.id) {
        return true;
      }
      if (
        confirmation.approverSubject
        && confirmation.approverSubject.id === confirmation.confirmedBy
        && confirmation.approverSubject.authenticated
        && confirmation.approverSubject.type === 'user'
      ) {
        return await this.approverPolicy({ subject: request.subject, approver: confirmation.approverSubject, capability, input: request.input });
      }
      return false;
    }

    // For preview/explicit confirmation: authenticated human users may confirm their own actions;
    // agents/services must be approved through approverPolicy (by default requiring an authenticated user).
    if (confirmation.confirmedBy === request.subject.id) {
      if (request.subject.authenticated && request.subject.type === 'user') return true;
      return await this.approverPolicy({ subject: request.subject, approver: request.subject, capability, input: request.input });
    }
    if (confirmation.approverSubject && confirmation.approverSubject.id === confirmation.confirmedBy) {
      return await this.approverPolicy({ subject: request.subject, approver: confirmation.approverSubject, capability, input: request.input });
    }
    return false;
  }

  async executeWithResult(request: ExecutionRequest): Promise<{ receipt: Receipt; result?: unknown }> {
    const capability = this.capabilities.get(request.capability);
    const actor = receiptActor(request.subject);
    const onBehalfOf = request.onBehalfOf ?? request.context.onBehalfOf;
    const provenance = request.context.provenance;
    const purpose = request.purpose ?? request.context.purpose;
    const inputHash = capability
      ? canonicalConfirmationHash({ capability: capability.id, operation: capability.operation, input: request.input, policyVersion: this.policy.version() }, this.confirmationKey)
      : canonicalConfirmationHash({ capability: request.capability, operation: request.operation ?? 'execute', input: request.input, policyVersion: this.policy.version() }, this.confirmationKey);
    if (!capability) {
      return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: request.capability, operation: request.operation ?? 'execute', inputHash, decision: await this.authorize({ ...request, purpose, operation: request.operation ?? 'execute', resource: { id: request.capability } }) }) };
    }
    const operation = capability.operation;
    const refs = resourceRefsFor(operation, capability.id, request.input);
    if (operation === 'move') {
      const body = asRecord(request.input);
      if (typeof body?.id !== 'string' || typeof body.toType !== 'string') {
        return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'INVALID_INPUT') }) };
      }
    }
    if (capability.idempotency === 'required' && !request.idempotencyKey) return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'IDEMPOTENCY_KEY_REQUIRED') }) };
    if (request.actionToken) {
      const token = this.actionTokens.get(request.actionToken);
      if (!token || token.capability !== capability.id || token.subjectId !== request.subject.id || token.audience !== (request.context.channel ?? 'default') || token.policyVersion !== this.policy.version() || token.expiresAt <= this.clock().getTime()) {
        return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'INVALID_ACTION_TOKEN') }) };
      }
    }
    const delegated = !!request.delegation;
    if (delegated && !this.validDelegation(request.delegation!, request, capability)) {
      return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'INVALID_DELEGATION') }) };
    }
    if (request.requestId) {
      const memPrepared = this.prepared.get(request.requestId);
      if (memPrepared && memPrepared.policyVersion !== this.policy.version()) {
        return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }) };
      }
      if (!memPrepared && this.persistence) {
        const persistedPrepared = await this.persistence.preparedAction(request.requestId).catch(() => undefined);
        if (persistedPrepared && (persistedPrepared.policyVersion !== this.policy.version() || persistedPrepared.consumedAt)) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }) };
        }
      }
    }
    const errors = validateSchema(request.input, capability.inputSchema);
    if (errors.length) {
      return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'INVALID_INPUT') }) };
    }
    let decision = await this.authorize({ ...request, purpose, operation, resource: capability, proposedInput: request.input });
    let usedGrant = request.delegation;
    if (decision.effect !== 'allow' && decision.reasonCode === 'NO_MATCHING_ALLOW') {
      if (!usedGrant) {
        usedGrant = this.activeDelegationsFor(request.subject.id, capability.id, operation, purpose, request.scope)[0];
      }
      if (usedGrant && this.validDelegation(usedGrant, request, capability)) {
        decision = { ...decision, effect: 'allow', reasonCode: 'DELEGATED_ALLOW', matchedPolicies: [`delegation:${usedGrant.id}`] };
      }
    }
    if (decision.effect !== 'allow') {
      return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision }) };
    }
    // Check confirmation BEFORE consuming rate_limit or budget_cap slots, and before returning cached idempotency
    const requiresConfirmation = capability.confirmation !== 'none' || decision.obligations.some(obligation => obligation.type === 'preview_changes' || obligation.type === 'human_review' || obligation.type === 'require_confirmation');
    if (requiresConfirmation && !(await this.verifyConfirmation(request.confirmation, inputHash, request, capability, decision))) {
      return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: { ...decision, effect: 'deny', reasonCode: 'CONFIRMATION_REQUIRED' } }) };
    }
    // Return cached idempotent response only AFTER current policy/confirmation authorization succeeds
    if (request.idempotencyKey) {
      const key = `${request.subject.id}:${capability.id}:${request.idempotencyKey}`;
      const prior = this.idempotency.get(key);
      if (prior) return prior;
    }
    // Validate ALL rate_limit and budget_cap obligations atomically before committing any counters
    const pendingRateLimits: Array<{ key: string; next: number[] }> = [];
    const pendingBudgets: Array<{ key: string; next: number }> = [];
    const nowMs = this.clock().getTime();
    for (const obligation of decision.obligations) {
      if (obligation.type === 'rate_limit') {
        const key = `${request.subject.id}:${capability.id}`;
        const recent = (this.rateLimitWindows.get(key) ?? []).filter(ts => nowMs - ts < obligation.windowMs);
        if (recent.length >= obligation.maxCalls) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: { ...decision, effect: 'deny', reasonCode: 'RATE_LIMIT_EXCEEDED' } }) };
        }
        pendingRateLimits.push({ key, next: [...recent, nowMs] });
      } else if (obligation.type === 'budget_cap') {
        const key = `${request.subject.id}:${capability.id}`;
        const units = request.context.budgetUnits ?? 1;
        if (typeof units !== 'number' || !Number.isFinite(units) || units <= 0) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: { ...decision, effect: 'deny', reasonCode: 'INVALID_BUDGET_UNITS' } }) };
        }
        const spent = this.budgetSpent.get(key) ?? 0;
        if (spent + units > obligation.maxUnits) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: { ...decision, effect: 'deny', reasonCode: 'BUDGET_EXCEEDED' } }) };
        }
        pendingBudgets.push({ key, next: spent + units });
      }
    }
    for (const entry of pendingRateLimits) this.rateLimitWindows.set(entry.key, entry.next);
    for (const entry of pendingBudgets) this.budgetSpent.set(entry.key, entry.next);

    const delegationChain = usedGrant ? this.delegationChainFor(usedGrant) : undefined;
    const approvedBy = request.confirmation?.confirmedBy;
    try {
      const result = await capability.handler(request.input, { ...request.context, requestId: decision.requestId, idempotencyKey: request.idempotencyKey, actorId: request.subject.id, signal: request.signal, onProgress: request.onProgress });
      const resultSummary = this.summarizeResult({ operation, capability: capability.id, status: 'succeeded', result });
      const receipt = await this.record({ status: 'succeeded', actor, onBehalfOf, delegationChain, approvedBy, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision, reversibleBy: capability.reversibility !== 'irreversible' ? capability.reverseCapability : undefined, resultSummary });
      if (request.requestId) {
        this.prepared.delete(request.requestId);
        if (this.persistence?.consumePreparedAction) {
          void this.persistence.consumePreparedAction(request.requestId).catch(() => {});
        }
      }
      if (request.idempotencyKey) this.idempotency.set(`${request.subject.id}:${capability.id}:${request.idempotencyKey}`, { receipt, result });
      return { receipt, result };
    } catch (error) {
      const result = { error: error instanceof Error ? error.message : 'unknown error' };
      const receipt = await this.record({ status: 'failed', actor, onBehalfOf, delegationChain, approvedBy, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: { ...decision, reasonCode: 'HANDLER_FAILED' }, resultSummary: this.summarizeResult({ operation, capability: capability.id, status: 'failed', result }) });
      return { receipt, result };
    }
  }

  async execute(request: ExecutionRequest): Promise<Receipt> {
    const { receipt } = await this.executeWithResult(request);
    return receipt;
  }

  async delegate(request: { from: Subject; to: Subject; capability: string; operations: Operation[]; scope?: Scope; purpose?: string; expiresInMs: number; parentGrantId?: string; maxDepth?: number; enforceAttenuation?: boolean }): Promise<DelegationGrant> {
    const resource = this.resources.get(request.capability);
    if (!resource && !request.capability.includes('*')) throw new Error('GB_RESOURCE_NOT_FOUND');
    const targetRef: ResourceRef = resource ?? { id: request.capability };
    const expiresAt = new Date(this.clock().getTime() + request.expiresInMs);
    const requestedMaxDepth = request.maxDepth ?? 0;

    if (request.parentGrantId) {
      const parent = this.delegations.get(request.parentGrantId);
      if (!parent || parent.to.id !== request.from.id || !this.isDelegationChainValid(parent)) {
        throw new Error('GB_NOT_AUTHORIZED:INVALID_PARENT_GRANT');
      }
      const parentDepth = parent.maxDepth ?? 0;
      if (parentDepth <= 0 || requestedMaxDepth >= parentDepth || requestedMaxDepth < 0) {
        throw new Error('GB_NOT_AUTHORIZED:DELEGATION_DEPTH_EXCEEDED');
      }
      if (!isPatternSubsetOf(parent.capability, request.capability)) {
        throw new Error('GB_NOT_AUTHORIZED:ATTENUATION_VIOLATION');
      }
      if (!request.operations.every(op => parent.operations.includes(op))) {
        throw new Error('GB_NOT_AUTHORIZED:ATTENUATION_VIOLATION');
      }
      if (expiresAt.getTime() > new Date(parent.expiresAt).getTime()) {
        throw new Error('GB_NOT_AUTHORIZED:ATTENUATION_VIOLATION');
      }
      if (parent.purpose && request.purpose !== parent.purpose) {
        throw new Error('GB_NOT_AUTHORIZED:ATTENUATION_VIOLATION');
      }
      if (parent.scope && !matchesScope(parent.scope, request.scope)) {
        throw new Error('GB_NOT_AUTHORIZED:ATTENUATION_VIOLATION');
      }
    } else {
      const d = await this.authorize({ subject: request.from, operation: 'delegate', resource: targetRef, purpose: request.purpose, scope: request.scope, context: { purpose: request.purpose } });
      if (d.effect !== 'allow') throw new Error(`GB_NOT_AUTHORIZED:${d.reasonCode}`);
      if (this.strictDelegation || request.enforceAttenuation) {
        for (const op of request.operations) {
          const check = await this.authorize({ subject: request.from, operation: op, resource: targetRef, purpose: request.purpose, scope: request.scope, context: { purpose: request.purpose } });
          if (check.effect !== 'allow') throw new Error(`GB_NOT_AUTHORIZED:ATTENUATION_VIOLATION:${op}`);
        }
      }
    }

    const grant: DelegationGrant = {
      id: this.nonce(),
      from: request.from,
      to: request.to,
      capability: request.capability,
      operations: request.operations,
      scope: request.scope,
      purpose: request.purpose,
      expiresAt: expiresAt.toISOString(),
      parentGrantId: request.parentGrantId,
      maxDepth: requestedMaxDepth,
    };
    this.delegations.set(grant.id, grant);
    if (this.persistence) void this.persistence.appendDelegation(grant).catch(() => {});
    this.emitViewInvalidation({ type: 'grant_added', policyVersion: this.policy.version(), grantId: grant.id, subjectId: grant.to.id, resourceId: grant.capability, at: this.clock().toISOString() });
    return grant;
  }

  /** Revoke a delegation grant and cascade-revoke all descendant grants derived from it. */
  revokeGrant(grantId: string): void {
    const toRevoke = new Set<string>([grantId]);
    let added = true;
    while (added) {
      added = false;
      for (const g of this.delegations.values()) {
        if (g.parentGrantId && toRevoke.has(g.parentGrantId) && !toRevoke.has(g.id)) {
          toRevoke.add(g.id);
          added = true;
        }
      }
    }
    for (const id of toRevoke) {
      const existing = this.delegations.get(id);
      this.delegations.delete(id);
      if (this.persistence) void this.persistence.revokeGrant(id).catch(() => {});
      this.emitViewInvalidation({ type: 'grant_revoked', policyVersion: this.policy.version(), grantId: id, subjectId: existing?.to.id, resourceId: existing?.capability, at: this.clock().toISOString() });
    }
  }

  async reverse(receiptId: string, request: Omit<ExecutionRequest, 'capability' | 'input'> & { capability?: string }): Promise<Receipt> {
    const original = this.receipts.all().find(receipt => receipt.id === receiptId);
    if (!original?.reversibleBy) return this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), capability: request.capability ?? 'unknown', operation: 'execute', inputHash: hash({ receiptId }, this.confirmationKey), decision: this.denial({ ...request, capability: request.capability ?? 'unknown', input: { receiptId } }, 'RECEIPT_NOT_REVERSIBLE') });
    return this.execute({ ...request, capability: request.capability ?? original.reversibleBy, input: { receiptId, original: original.resultSummary }, context: { ...request.context, purpose: request.purpose ?? 'reverse' } });
  }

  confirm(token: string, input: unknown, subjectId: string, approverSubject?: Subject): Confirmation {
    const action = this.actionTokens.get(token);
    if (!action || action.expiresAt <= this.clock().getTime()) throw new Error('INVALID_ACTION_TOKEN');
    if (action.subjectId !== subjectId && (!approverSubject || approverSubject.id !== subjectId)) throw new Error('INVALID_ACTION_TOKEN');
    const capability = this.capabilities.get(action.capability);
    return {
      inputHash: canonicalConfirmationHash({
        capability: action.capability,
        operation: capability?.operation ?? 'execute',
        input,
        policyVersion: action.policyVersion,
      }, this.confirmationKey),
      confirmedBy: subjectId,
      approverSubject,
    };
  }

  async subscribe(request: { subject: Subject; resource: string; events: string[]; context: RequestContext }): Promise<Subscription> {
    const resource = this.resources.get(request.resource); if (!resource) throw new Error('GB_RESOURCE_NOT_FOUND');
    const decision = await this.authorize({ subject: request.subject, operation: 'read', resource, context: request.context });
    if (decision.effect !== 'allow') throw new Error(`GB_NOT_AUTHORIZED:${decision.reasonCode}`);
    const set = this.listeners.get(request.resource) ?? new Set<(event: ResourceEvent) => void>(); this.listeners.set(request.resource, set);
    const callbacks = new Set<(event: ResourceEvent) => void>();
    return {
      on: (event, callback) => { if (event === 'event' || event === 'access_removed') { callbacks.add(callback); set.add(callback); } },
      close: () => { for (const callback of callbacks) set.delete(callback); if (set.size === 0) this.listeners.delete(request.resource); }
    };
  }
  publish(event: ResourceEvent): void { for (const listener of this.listeners.get(event.resource.id) ?? []) listener(event); }
  private validDelegation(grant: DelegationGrant, request: ExecutionRequest, capability: Capability): boolean {
    const purpose = request.purpose ?? request.context.purpose;
    return this.isDelegationChainValid(grant) && grant.to.id === request.subject.id && matchesResourcePattern(grant.capability, capability.id) && grant.operations.includes(capability.operation) && (!grant.purpose || grant.purpose === purpose) && matchesScope(grant.scope, request.scope);
  }
  private denial(request: ExecutionRequest, reasonCode: string): Decision { return { requestId: request.requestId ?? this.nonce(), effect: 'deny', reasonCode, matchedPolicies: [], obligations: [], policyVersion: this.policy.version() }; }
  private shouldWriteDenied(context: DeniedReceiptContext): boolean {
    const setting = this.writeDeniedReceipts;
    if (setting === false) return false;
    if (typeof setting === 'function') return setting(context);
    return true;
  }
  private async recordDenied(input: Omit<Receipt, 'id' | 'createdAt'>): Promise<Receipt> {
    const receipt = { ...input, status: 'denied' as const, resultSummary: undefined, confirmation: undefined, id: this.nonce(), createdAt: this.clock().toISOString() };
    delete receipt.resultSummary;
    if (this.shouldWriteDenied({ operation: receipt.operation ?? 'execute', capability: receipt.capability, actor: receipt.actor, reasonCode: receipt.decision.reasonCode, subject: undefined })) {
      try { await this.receipts.append(receipt); }
      catch (error) {
        console.error('Grantbound denied-receipt write failed', error);
      }
    }
    return receipt;
  }
  private async record(input: Omit<Receipt, 'id' | 'createdAt'>): Promise<Receipt> {
    const receipt = { ...input, id: this.nonce(), createdAt: this.clock().toISOString() };
    await this.receipts.append(receipt);
    return receipt;
  }
}

export interface ResourceEvent { resource: ResourceRef; type: string; data?: unknown; }
export interface Subscription { on(event: 'event' | 'access_removed', callback: (event: ResourceEvent) => void): void; close(): void; }
export interface IdentityAdapter { resolve(request: unknown): Promise<Subject> | Subject; }
export interface PolicyAdapter { authorize(request: AuthorizationRequest): Promise<Decision> | Decision; policyVersion(): string; }
export interface CapabilityAdapter { capabilityId: string; invoke(input: unknown, context: ExecutionContext): Promise<unknown>; }
export interface RendererAdapter<T> { render(view: AuthorizedView, target: T): unknown; }
export interface GrantboundOptions {
  registry?: Array<Resource | Capability>;
  receipts?: ReceiptSink;
  persistence?: GrantboundPersistence;
  clock?: Clock;
  nonce?: NonceProvider;
  /** HMAC key for confirmation hashes. When omitted, Grantbound falls back to plain SHA-256 (brute-forceable for short inputs). */
  confirmationKey?: string;
  /** When false or when the function returns false, denied receipts are not persisted. Default true. */
  writeDeniedReceipts?: WriteDeniedReceipts;
  /** Host hook for receipt result summaries. Default drops delete bodies and keeps ids/counts only. */
  summarizeResult?: (context: ResultSummaryContext) => unknown | undefined;
  /** Custom policy deciding whether an approverSubject may confirm a prepared action for another subject (e.g. human approving agent). */
  approverPolicy?: ApproverPolicy;
  /** When true, delegate() requires `from` to hold every delegated operation, not just `delegate`. */
  strictDelegation?: boolean;
}
export function createGrantbound(options: GrantboundOptions = {}): Grantbound { const grantbound = new Grantbound(options); for (const item of options.registry ?? []) grantbound.register(item); return grantbound; }
/** Convenience: creates a Grantbound and documents that the policy starts closed. Use this at the top of host setup to make the deny-by-default guarantee explicit. */
export function denyByDefault(options: GrantboundOptions = {}): Grantbound { return createGrantbound(options); }
export function verifyActionToken(view: AuthorizedView, token: string): AuthorizedCapability | undefined { return view.capabilities.find(capability => capability.actionToken === token); }
export function canonicalInputHash(input: unknown, confirmationKey?: string): string { return hash(input, confirmationKey); }
export function canonicalConfirmationHash(binding: { capability: string; operation: Operation; input: unknown; policyVersion?: string }, confirmationKey?: string): string {
  return hash(binding, confirmationKey);
}
export function hashesMatch(left: string, right: string): boolean {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}
export function operationFromCapabilityId(capabilityId: string): Operation {
  const suffix = capabilityId.split('.').pop() ?? '';
  return isKnownOperation(suffix) ? suffix : 'read';
}
function applyDeleteDefaults(resource: Resource | Capability): Resource | Capability {
  if (resource.type !== 'capability' || !('handler' in resource) || resource.operation !== 'delete') return resource;
  return { ...resource, risk: resource.risk ?? 'high', confirmation: resource.confirmation ?? 'explicit' };
}
export function subject(id: string, attributes: Record<string, unknown> = {}, authenticated = true): Subject {
  const type: Subject['type'] = id.startsWith('agent:')
    ? 'agent'
    : id.startsWith('service:')
      ? 'service'
      : id.startsWith('group:')
        ? 'group'
        : 'user';
  return { id, type, authenticated, attributes };
}
export function resource(id: string, version = '1.0'): ResourceRef { return { id, version }; }
export function capability(id: string): ResourceRef { return { id }; }
export type DefineCapabilityInput = Omit<Capability, 'type' | 'risk' | 'confirmation'> & { risk?: Risk; confirmation?: ConfirmationMode };
export function defineCapability(config: DefineCapabilityInput): Capability {
  const isDelete = config.operation === 'delete';
  return { ...config, type: 'capability', risk: config.risk ?? (isDelete ? 'high' : 'medium'), confirmation: config.confirmation ?? (isDelete ? 'explicit' : 'none') };
}
export function inMemoryReceipts(): MemoryReceiptSink { return new MemoryReceiptSink(); }
export const conditions = {
  subjectIs: (id: string): Condition => request => request.subject.id === id,
  roleIs: (role: string): Condition => request => request.subject.attributes.role === role,
  ownerIsSubject: (owner: string): Condition => request => owner === request.subject.id,
  resourceInWorkspace: (workspace: string): Condition => request => request.scope?.workspace === workspace || request.context.workspace === workspace || request.context.workspaceId === workspace,
  fieldsWithin: (fields: string[]): Condition => request => { const requested = (request.context.fields ?? request.scope?.fields) as unknown; return Array.isArray(requested) && requested.every(field => fields.includes(String(field))); },
  purposeIs: (purpose: string): Condition => request => request.purpose === purpose,
  approvalPresent: (approval: string): Condition => request => request.context.approval === approval || request.context.approvalId === approval,
  timeBetween: (startHour: number, endHour: number): Condition => request => { const hour = (request.context.now ?? new Date()).getUTCHours(); return hour >= startHour && hour < endHour; },
  deviceTrustAtLeast: (level: number): Condition => request => Number(request.context.deviceTrust ?? 0) >= level,
  mfaRecent: (maxAgeMs: number): Condition => request => Number(request.context.mfaAgeMs ?? Number.POSITIVE_INFINITY) <= maxAgeMs,
  recipientCountAtMost: (max: number): Condition => request => Array.isArray((request.proposedInput as Record<string, unknown> | undefined)?.recipients) && ((request.proposedInput as Record<string, unknown>).recipients as unknown[]).length <= max,
  amountAtMost: (max: number): Condition => request => Number((request.proposedInput as Record<string, unknown> | undefined)?.amount ?? Number.POSITIVE_INFINITY) <= max,
  domainIs: (domain: string): Condition => request => (request.proposedInput as Record<string, unknown> | undefined)?.domain === domain,
  queryContainsNoSecrets: (patterns: string[] = ['password', 'token', 'secret']): Condition => request => { const value = JSON.stringify(request.proposedInput ?? request.context).toLowerCase(); return patterns.every(pattern => !value.includes(pattern.toLowerCase())); },
  inputFieldEquals: (field: string, expected: unknown): Condition => request => (request.proposedInput as Record<string, unknown> | undefined)?.[field] === expected,
  /** Declarative (serializable) condition helpers */
  inputPrefix: (field: string, prefix: string): DeclarativeCondition => ({ field: `input.${field}`, op: 'prefix', value: prefix }),
  inputEq: (field: string, value: unknown): DeclarativeCondition => ({ field: `input.${field}`, op: 'eq', value }),
  provenanceAbsent: (tag: string): DeclarativeCondition => ({ field: 'context.provenance', op: 'absent', value: tag }),
  provenancePresent: (tag: string): DeclarativeCondition => ({ field: 'context.provenance', op: 'present', value: tag }),
};

export const requireConfirmation = (mode: ConfirmationMode = 'explicit'): Obligation => ({ type: 'require_confirmation', mode });
export const writeReceipt = (): Obligation => ({ type: 'write_receipt' });
export const redact = (fields: string[]): Obligation => ({ type: 'redact', fields });
export const previewChanges = (): Obligation => ({ type: 'preview_changes' });
export const requireHumanReview = (): Obligation => ({ type: 'human_review' });
export const rateLimit = (maxCalls: number, windowMs: number): Obligation => ({ type: 'rate_limit', maxCalls, windowMs });
export const budgetCap = (maxUnits: number): Obligation => ({ type: 'budget_cap', maxUnits });

export interface MCPRequest { jsonrpc: '2.0'; id?: string | number; method: string; params?: Record<string, unknown>; }
export interface MCPResponse { jsonrpc: '2.0'; id?: string | number; result?: unknown; error?: { code: number; message: string }; }
export interface MCPPrompt { name: string; description?: string; arguments?: Array<{ name: string; required?: boolean }>; get: (args: Record<string, unknown>, subject: Subject) => Promise<unknown> | unknown; }
export interface MCPSession { id: string; subject: Subject; purpose?: string; transport: 'stdio' | 'streamable_http'; policyVersion: string; createdAt: string; expiresAt: string; }
export function createMCPServer(options: { grantbound: Grantbound; name: string; authenticate?: (request: MCPRequest) => Promise<Subject> | Subject; prompts?: MCPPrompt[] }) {
  const { grantbound } = options;
  return { async handle(request: MCPRequest): Promise<MCPResponse> {
    try {
      const params = request.params ?? {}; const subjectValue = options.authenticate ? await options.authenticate(request) : subject('service:mcp'); const context = (params.context as RequestContext | undefined) ?? {};
      const session: MCPSession = { id: randomUUID(), subject: subjectValue, purpose: context.purpose, transport: context.channel === 'stdio' ? 'stdio' : 'streamable_http', policyVersion: grantbound.policy.version(), createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 24 * 60 * 60_000).toISOString() };
      if (request.method === 'initialize') return { jsonrpc: '2.0', id: request.id, result: { protocolVersion: '2025-06-18', serverInfo: { name: options.name, version: '0.4.0' }, capabilities: { resources: { subscribe: true }, tools: {}, prompts: { listChanged: false } }, _grantbound: { session, operations: OPERATIONS } } };
      if (request.method === 'resources/list') return { jsonrpc: '2.0', id: request.id, result: { resources: await grantbound.discover({ subject: subjectValue, purpose: context.purpose, context }) } };
      if (request.method === 'resources/read') { const uri = String(params.uri ?? ''); const id = uri.replace(/^grantbound:\/\//, ''); return { jsonrpc: '2.0', id: request.id, result: await grantbound.read({ subject: subjectValue, resource: id, purpose: context.purpose, context }) }; }
      if (request.method === 'resources/templates/list') {
        const view = await grantbound.project({ subject: subjectValue, context });
        const templates = view.resources.filter(r => r.visibility === 'inspectable' || r.visibility === 'readable' || r.visibility === 'usable').map(r => ({ uriTemplate: `grantbound://${r.ref.id}`, name: r.ref.id, schema: r.schema }));
        return { jsonrpc: '2.0', id: request.id, result: { resourceTemplates: templates } };
      }
      if (request.method === 'tools/list') { const view = await grantbound.project({ subject: subjectValue, goal: String(params.goal ?? ''), context }); return { jsonrpc: '2.0', id: request.id, result: { tools: view.capabilities.map(c => ({ name: c.id, description: c.description ?? `${c.id} (${c.risk} risk)`, inputSchema: c.inputSchema, _grantbound: c })) } }; }
      if (request.method === 'tools/call') {
        const name = String(params.name ?? '');
        const args = params.arguments ?? {};
        const confirmation = (params.confirmation ?? context.confirmation) as Confirmation | undefined;
        const idempotencyKey = String(params.idempotencyKey ?? context.idempotencyKey ?? '') || undefined;
        const actionToken = typeof params.actionToken === 'string' ? params.actionToken : undefined;
        const receipt = await grantbound.execute({ subject: subjectValue, capability: name, input: args, purpose: context.purpose, context, confirmation, idempotencyKey, actionToken, delegation: params.delegation as DelegationGrant | undefined });
        return { jsonrpc: '2.0', id: request.id, result: { isError: receipt.status !== 'succeeded', content: [{ type: 'text', text: JSON.stringify(receipt) }] } };
      }
      if (request.method === 'prompts/list') return { jsonrpc: '2.0', id: request.id, result: { prompts: (options.prompts ?? []).map(prompt => ({ name: prompt.name, description: prompt.description, arguments: prompt.arguments })) } };
      if (request.method === 'prompts/get') { const prompt = (options.prompts ?? []).find(item => item.name === String(params.name ?? '')); if (!prompt) return { jsonrpc: '2.0', id: request.id, error: { code: -32602, message: 'Prompt not found' } }; return { jsonrpc: '2.0', id: request.id, result: await prompt.get((params.arguments as Record<string, unknown>) ?? {}, subjectValue) }; }
      if (request.method === 'resources/subscribe') { const uri = String(params.uri ?? ''); const subscription = await grantbound.subscribe({ subject: subjectValue, resource: uri.replace(/^grantbound:\/\//, ''), events: (params.events as string[]) ?? ['updated'], context }); return { jsonrpc: '2.0', id: request.id, result: { subscribed: true, close: typeof subscription.close === 'function' } }; }
      return { jsonrpc: '2.0', id: request.id, error: { code: -32601, message: 'Method not found' } };
    } catch (error) { return { jsonrpc: '2.0', id: request.id, error: { code: -32000, message: error instanceof Error ? error.message : 'Request failed' } }; }
  } };
}
