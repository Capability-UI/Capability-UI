import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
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

const FORBIDDEN_PATH_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_SCHEMA_DEPTH = 32;
const MAX_SUBSET_STATES = 4096;
const GB_TAG_KEY = '__gb_tag__';

function codePointCompare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function canonicalize(value: unknown, seen = new Set<object>()): unknown {
  if (value === null) return null;
  if (value === undefined) return { [GB_TAG_KEY]: 'Undefined' };
  if (typeof value === 'bigint') return { [GB_TAG_KEY]: 'BigInt', v: value.toString() };
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return { [GB_TAG_KEY]: 'Number', v: Object.is(value, -0) ? '-0' : String(value) };
    return value;
  }
  if (typeof value !== 'object') return value;

  if (seen.has(value)) throw new Error('GB_CIRCULAR_INPUT');
  seen.add(value);
  try {
    if (value instanceof Date) {
      return { [GB_TAG_KEY]: 'Date', v: Number.isNaN(value.getTime()) ? 'Invalid Date' : value.toISOString() };
    }
    if (value instanceof RegExp) {
      return { [GB_TAG_KEY]: 'RegExp', s: value.source, f: value.flags };
    }
    if (value instanceof Uint8Array) {
      return { [GB_TAG_KEY]: 'Uint8Array', v: Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString('base64') };
    }
    if (value instanceof Map) {
      return {
        [GB_TAG_KEY]: 'Map',
        v: Array.from(value.entries(), ([k, v]) => [canonicalize(k, seen), canonicalize(v, seen)]),
      };
    }
    if (value instanceof Set) {
      return {
        [GB_TAG_KEY]: 'Set',
        v: Array.from(value.values(), item => canonicalize(item, seen)),
      };
    }
    if (Array.isArray(value)) return value.map(item => canonicalize(item, seen));

    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort(codePointCompare);
    const entries: Array<[string, unknown]> = keys.map(k => [k, canonicalize(record[k], seen)]);
    if (Object.hasOwn(record, GB_TAG_KEY)) {
      return { [GB_TAG_KEY]: 'Object', v: entries };
    }
    return Object.fromEntries(entries);
  } finally {
    seen.delete(value);
  }
}
function digest(payload: string, confirmationKey?: string): string {
  if (confirmationKey) return createHmac('sha256', confirmationKey).update(payload).digest('hex');
  return createHash('sha256').update(payload).digest('hex');
}
function hash(value: unknown, confirmationKey?: string): string {
  return digest(JSON.stringify(canonicalize(value)), confirmationKey);
}
function matchesScope(required: Scope | undefined, actual: Scope | undefined): boolean { return !required || (!!actual && Object.entries(required).every(([key, value]) => Object.hasOwn(actual, key) && actual[key] === value)); }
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
    if (!head || FORBIDDEN_PATH_KEYS.has(head)) continue;
    if (!Object.hasOwn(output, head)) continue;
    if (tail.length === 0) delete output[head];
    else output[head] = redactPath(output[head], tail);
  }
  return output;
}
function redactPath(value: unknown, path: string[]): unknown {
  if (!value || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(item => redactPath(item, path));
  const output: Record<string, unknown> = { ...(value as Record<string, unknown>) };
  const [head, ...tail] = path;
  if (head && !FORBIDDEN_PATH_KEYS.has(head) && Object.hasOwn(output, head)) {
    if (!tail.length) delete output[head];
    else output[head] = redactPath(output[head], tail);
  }
  return output;
}
const SENSITIVITY_RANK: Record<Sensitivity, number> = {
  public: 0,
  personal: 1,
  confidential: 2,
  restricted: 3,
};

type GlobToken = { kind: 'dstar' } | { kind: 'star' } | { kind: 'lit'; ch: string };

function tokenizeGlob(pattern: string): GlobToken[] {
  const tokens: GlobToken[] = [];
  for (let i = 0; i < pattern.length; i++) {
    if (pattern[i] === '*') {
      let stars = 1;
      while (i + 1 < pattern.length && pattern[i + 1] === '*') {
        stars++;
        i++;
      }
      const next: GlobToken = stars >= 2 ? { kind: 'dstar' } : { kind: 'star' };
      const prev = tokens[tokens.length - 1];
      if (prev?.kind === 'dstar') continue;
      if (prev?.kind === 'star' && next.kind === 'dstar') {
        tokens[tokens.length - 1] = next;
        continue;
      }
      if (prev?.kind === 'star' && next.kind === 'star') continue;
      tokens.push(next);
    } else {
      tokens.push({ kind: 'lit', ch: pattern[i]! });
    }
  }
  return tokens;
}

export function matchesResourcePattern(pattern: string, resourceId: string): boolean {
  if (pattern === resourceId || pattern === '**') return true;
  if (!pattern.includes('*')) return false;
  if (pattern === '*') return !resourceId.includes('/');
  const tokens = tokenizeGlob(pattern);
  const rLen = resourceId.length;
  let prev = new Uint8Array(rLen + 1);
  let curr = new Uint8Array(rLen + 1);
  prev[0] = 1;

  for (const token of tokens) {
    curr.fill(0);
    if (token.kind === 'dstar') {
      let seen = 0;
      for (let j = 0; j <= rLen; j++) {
        if (prev[j]) seen = 1;
        curr[j] = seen;
      }
    } else if (token.kind === 'star') {
      let seen = 0;
      for (let j = 0; j <= rLen; j++) {
        if (prev[j]) seen = 1;
        curr[j] = seen;
        if (j < rLen && resourceId[j] === '/') seen = 0;
      }
    } else {
      for (let j = 0; j < rLen; j++) {
        if (prev[j] && resourceId[j] === token.ch) curr[j + 1] = 1;
      }
    }
    const tmp = prev;
    prev = curr;
    curr = tmp;
  }
  return prev[rLen] === 1;
}

/**
 * Returns true iff every resource id matched by `childPattern` is also matched by `parentPattern`.
 * Uses exact NFA bitmask inclusion over glob tokens to prevent wildcard escalation (including `*` -> `**`).
 */
export function isPatternSubsetOf(parentPattern: string, childPattern: string): boolean {
  if (parentPattern === childPattern || parentPattern === '**') return true;
  if (childPattern === '**') return false;
  if (!parentPattern.includes('*')) return childPattern === parentPattern;
  if (!childPattern.includes('*')) return matchesResourcePattern(parentPattern, childPattern);

  const pTokens = tokenizeGlob(parentPattern);
  const cTokens = tokenizeGlob(childPattern);
  const pLen = pTokens.length;
  const acceptBit = 1n << BigInt(pLen);

  // Build representative alphabet: every literal char in parent + '/' + a fresh non-'/' sentinel char
  const parentChars = new Set<string>();
  for (const t of pTokens) if (t.kind === 'lit') parentChars.add(t.ch);
  let otherChar = '\u0000';
  while (parentChars.has(otherChar) || otherChar === '/') {
    otherChar = String.fromCharCode(otherChar.charCodeAt(0) + 1);
  }
  const nonSlashAlphabet: string[] = [otherChar];
  for (const ch of parentChars) if (ch !== '/') nonSlashAlphabet.push(ch);
  const fullAlphabet: string[] = [...nonSlashAlphabet, '/'];

  const epsClosure = (mask: bigint): bigint => {
    let cur = mask;
    for (let i = 0; i < pLen; i++) {
      const bit = 1n << BigInt(i);
      if ((cur & bit) !== 0n) {
        const tok = pTokens[i]!;
        if (tok.kind === 'star' || tok.kind === 'dstar') {
          cur |= 1n << BigInt(i + 1);
        }
      }
    }
    return cur;
  };

  const stepParent = (mask: bigint, ch: string): bigint => {
    let next = 0n;
    for (let i = 0; i < pLen; i++) {
      const bit = 1n << BigInt(i);
      if ((mask & bit) === 0n) continue;
      const tok = pTokens[i]!;
      if (tok.kind === 'dstar') {
        next |= bit;
      } else if (tok.kind === 'star') {
        if (ch !== '/') next |= bit;
      } else if (tok.ch === ch) {
        next |= 1n << BigInt(i + 1);
      }
    }
    return epsClosure(next);
  };

  const startMask = epsClosure(1n);
  const visited = new Set<string>();
  const queue: Array<[number, bigint]> = [[0, startMask]];
  visited.add(`0:${startMask.toString(16)}`);

  let head = 0;
  while (head < queue.length) {
    if (visited.size > MAX_SUBSET_STATES) return false; // fail closed on adversarial patterns
    const [cIdx, mask] = queue[head++]!;
    if (cIdx === cTokens.length) {
      if ((mask & acceptBit) === 0n) return false;
      continue;
    }
    const cTok = cTokens[cIdx]!;
    const enqueue = (nextIdx: number, nextMask: bigint) => {
      const key = `${nextIdx}:${nextMask.toString(16)}`;
      if (!visited.has(key)) {
        visited.add(key);
        queue.push([nextIdx, nextMask]);
      }
    };
    if (cTok.kind === 'lit') {
      enqueue(cIdx + 1, stepParent(mask, cTok.ch));
    } else if (cTok.kind === 'star') {
      enqueue(cIdx + 1, mask);
      for (const ch of nonSlashAlphabet) enqueue(cIdx, stepParent(mask, ch));
    } else {
      enqueue(cIdx + 1, mask);
      for (const ch of fullAlphabet) enqueue(cIdx, stepParent(mask, ch));
    }
  }
  return true;
}

function getByPath(root: unknown, path: string): unknown {
  const parts = path.split('.');
  let current: unknown = root;
  for (const part of parts) {
    if (!part || FORBIDDEN_PATH_KEYS.has(part)) return undefined;
    if (current == null || typeof current !== 'object') return undefined;
    if (!Object.hasOwn(current, part)) return undefined;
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
    case 'lte': return typeof actual === 'number' && Number.isFinite(actual) && typeof condition.value === 'number' && Number.isFinite(condition.value) && actual <= condition.value;
    case 'gte': return typeof actual === 'number' && Number.isFinite(actual) && typeof condition.value === 'number' && Number.isFinite(condition.value) && actual >= condition.value;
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

function validateSchema(value: unknown, schema: JsonSchema, path = '$', depth = 0): string[] {
  if (depth > MAX_SCHEMA_DEPTH) return [`${path}: max schema depth exceeded`];
  const errors: string[] = [];
  if (Array.isArray(schema.oneOf)) {
    const matches = (schema.oneOf as JsonSchema[]).filter(sub => validateSchema(value, sub, path, depth + 1).length === 0).length;
    if (matches !== 1) errors.push(`${path}: must match exactly one schema in oneOf`);
  }
  if (Array.isArray(schema.anyOf)) {
    const matches = (schema.anyOf as JsonSchema[]).some(sub => validateSchema(value, sub, path, depth + 1).length === 0);
    if (!matches) errors.push(`${path}: must match at least one schema in anyOf`);
  }
  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    errors.push(`${path}: value not in enum`);
  }
  const type = schema.type as string | undefined;
  const actual = Array.isArray(value) ? 'array' : value === null ? 'null' : typeof value;
  if (type === 'number') {
    if (actual !== 'number' || !Number.isFinite(value as number)) {
      errors.push(`${path}: expected finite number, got ${actual === 'number' ? String(value) : actual}`);
    }
  } else if (type === 'integer') {
    if (actual !== 'number' || !Number.isInteger(value)) {
      errors.push(`${path}: expected integer, got ${actual}`);
    }
  } else if (type && type !== actual) {
    errors.push(`${path}: expected ${type}, got ${actual}`);
  }
  if (typeof value === 'string') {
    if (typeof schema.minLength === 'number' && value.length < schema.minLength) errors.push(`${path}: minLength ${schema.minLength}`);
    if (typeof schema.maxLength === 'number' && value.length > schema.maxLength) errors.push(`${path}: maxLength ${schema.maxLength}`);
    if (typeof schema.pattern === 'string') {
      try {
        if (!new RegExp(schema.pattern).test(value)) errors.push(`${path}: pattern mismatch`);
      } catch {
        errors.push(`${path}: invalid pattern`);
      }
    }
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (typeof schema.minimum === 'number' && value < schema.minimum) errors.push(`${path}: minimum ${schema.minimum}`);
    if (typeof schema.maximum === 'number' && value > schema.maximum) errors.push(`${path}: maximum ${schema.maximum}`);
  }
  if (Array.isArray(schema.required) && value && typeof value === 'object' && !Array.isArray(value)) {
    for (const key of schema.required as string[]) {
      if (!Object.hasOwn(value as object, key)) errors.push(`${path}.${key}: required`);
    }
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const props = (schema.properties && typeof schema.properties === 'object' ? schema.properties : {}) as Record<string, JsonSchema>;
    for (const [key, child] of Object.entries(props)) {
      if (Object.hasOwn(value as object, key)) errors.push(...validateSchema((value as Record<string, unknown>)[key], child, `${path}.${key}`, depth + 1));
    }
    if (schema.additionalProperties === false) {
      for (const key of Object.keys(value as Record<string, unknown>)) {
        if (!Object.hasOwn(props, key)) errors.push(`${path}.${key}: additional property not allowed`);
      }
    }
  }
  if (schema.items && Array.isArray(value)) {
    value.forEach((item, i) => errors.push(...validateSchema(item, schema.items as JsonSchema, `${path}[${i}]`, depth + 1)));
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

const MAX_PREPARED_ENTRIES = 2048;
const MAX_CONSUMED_PREPARED = 4096;
const MAX_IDEMPOTENCY_ENTRIES = 4096;
const MAX_RATE_LIMIT_KEYS = 4096;
const MAX_BUDGET_KEYS = 4096;
const DEFAULT_PREPARED_TTL_MS = 15 * 60_000;

interface PreparedEntry {
  decision: Decision;
  subjectId: string;
  capabilityId: string;
  inputHash: string;
  expiresAt: number;
}

interface ActiveSubscription {
  request: { subject: Subject; resource: string; events: string[]; context: RequestContext };
  decision: Decision;
  eventCallbacks: Set<(event: ResourceEvent) => void>;
  accessRemovedCallbacks: Set<(event: ResourceEvent) => void>;
  closed: boolean;
}

function parseTimestampMs(value: string): number {
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : Number.NaN;
}

function setBounded<K, V>(map: Map<K, V>, key: K, value: V, maxSize: number): void {
  if (map.has(key)) map.delete(key);
  map.set(key, value);
  while (map.size > maxSize) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

function addBounded<T>(set: Set<T>, value: T, maxSize: number): void {
  if (set.has(value)) set.delete(value);
  set.add(value);
  while (set.size > maxSize) {
    const oldest = set.values().next().value;
    if (oldest === undefined) break;
    set.delete(oldest);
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
  matching(request: AuthorizationRequest, clockNow?: Date): Policy[] {
    const contextNow = request.context.now instanceof Date && Number.isFinite(request.context.now.getTime())
      ? request.context.now
      : undefined;
    const now = clockNow ?? contextNow ?? new Date();
    const nowMs = now.getTime();
    return this.rules.filter(rule => {
      const ops = Array.isArray(rule.operation) ? rule.operation : [rule.operation];
      if (!ops.includes(request.operation)) return false;
      if (!matchesResourcePattern(rule.resource.id, request.resource.id)) return false;
      if (!matchesPrincipal(rule.principal, request.subject)) return false;
      if (!matchesScope(rule.scope, request.scope)) return false;
      if (rule.expiresAt) {
        const expMs = parseTimestampMs(rule.expiresAt);
        if (!Number.isFinite(expMs) || expMs <= nowMs) return false;
      }
      if (rule.validDuring) {
        if (rule.validDuring.startsAt) {
          const startMs = parseTimestampMs(rule.validDuring.startsAt);
          if (!Number.isFinite(startMs) || startMs > nowMs) return false;
        }
        if (rule.validDuring.endsAt) {
          const endMs = parseTimestampMs(rule.validDuring.endsAt);
          if (!Number.isFinite(endMs) || endMs <= nowMs) return false;
        }
      }
      return !rule.conditions || rule.conditions.every(condition => evaluateCondition(condition, request));
    }).sort((a, b) => b.priority - a.priority);
  }
}

const defaultApproverPolicy: ApproverPolicy = ({ subject, approver }) =>
  approver.authenticated && ((approver.id === subject.id && approver.type === 'user') || (subject.type === 'agent' && approver.type === 'user'));

export class Grantbound {
  readonly policy = new PolicyStore(); readonly receipts: ReceiptSink;
  private readonly clock: Clock; private readonly nonce: NonceProvider;
  private readonly confirmationKey: string;
  private readonly writeDeniedReceipts: WriteDeniedReceipts;
  private readonly summarizeResult: (context: ResultSummaryContext) => unknown | undefined;
  private readonly persistence?: GrantboundPersistence;
  private readonly approverPolicy: ApproverPolicy;
  private readonly strictDelegation: boolean;
  private readonly resources = new Map<string, Resource>(); private readonly capabilities = new Map<string, Capability>();
  private readonly delegations = new Map<string, DelegationGrant>();
  private readonly prepared = new Map<string, PreparedEntry>();
  private readonly consumedPreparedIds = new Set<string>();
  private readonly subscriptions = new Map<string, Set<ActiveSubscription>>();
  private readonly viewListeners = new Set<(event: ViewInvalidationEvent) => void>();
  private readonly actionTokens = new Map<string, { capability: string; subjectId: string; policyVersion: string; audience: string; expiresAt: number }>();
  private readonly idempotency = new Map<string, { inputHash?: string; receipt: Receipt; result?: unknown }>();
  private readonly inFlightIdempotency = new Map<string, { inputHash: string; promise: Promise<{ receipt: Receipt; result?: unknown }> }>();
  private readonly rateLimitWindows = new Map<string, number[]>();
  private readonly budgetSpent = new Map<string, number>();
  private readonly reversedReceipts = new Set<string>();

  constructor(options: ReceiptSink | GrantboundOptions = {}) {
    if ('append' in options) {
      this.receipts = options;
      this.clock = () => new Date();
      this.nonce = randomUUID;
      this.confirmationKey = randomBytes(32).toString('hex');
      this.writeDeniedReceipts = true;
      this.summarizeResult = defaultSummarizeResult;
      this.approverPolicy = defaultApproverPolicy;
      this.strictDelegation = true;
    } else {
      this.receipts = options.receipts ?? new MemoryReceiptSink();
      this.clock = options.clock ?? (() => new Date());
      this.nonce = options.nonce ?? randomUUID;
      this.confirmationKey = options.confirmationKey ?? randomBytes(32).toString('hex');
      this.writeDeniedReceipts = options.writeDeniedReceipts ?? true;
      this.summarizeResult = options.summarizeResult ?? defaultSummarizeResult;
      this.persistence = options.persistence;
      this.approverPolicy = options.approverPolicy ?? defaultApproverPolicy;
      this.strictDelegation = options.strictDelegation ?? true;
    }
    this.policy.onChange(() => {
      this.emitViewInvalidation({ type: 'policy_changed', policyVersion: this.policy.version(), at: this.clock().toISOString() });
    });
  }

  private emitViewInvalidation(event: ViewInvalidationEvent): void {
    this.reauthorizeSubscriptions();
    for (const listener of this.viewListeners) listener(event);
  }

  private reauthorizeSubscriptions(): void {
    for (const [resourceId, subs] of [...this.subscriptions.entries()]) {
      const resource = this.resources.get(resourceId);
      for (const sub of [...subs]) {
        if (sub.closed) {
          subs.delete(sub);
          continue;
        }
        const nextDecision = resource ? this.authorizeReadOrDelegatedSync(sub.request.subject, resource, sub.request.context) : undefined;
        if (!nextDecision || nextDecision.effect !== 'allow') {
          this.revokeSubscription(sub, subs, resourceId);
        } else {
          sub.decision = nextDecision;
        }
      }
      if (subs.size === 0) this.subscriptions.delete(resourceId);
    }
  }

  private revokeSubscription(sub: ActiveSubscription, subs: Set<ActiveSubscription>, resourceId: string): void {
    if (sub.closed) return;
    sub.closed = true;
    subs.delete(sub);
    if (subs.size === 0) this.subscriptions.delete(resourceId);
    const removedEvent: ResourceEvent = { resource: { id: resourceId }, type: 'access_removed' };
    const callbacks = [...sub.accessRemovedCallbacks];
    sub.eventCallbacks.clear();
    sub.accessRemovedCallbacks.clear();
    for (const callback of callbacks) callback(removedEvent);
  }

  private pruneExpiredActionTokens(): void {
    if (this.actionTokens.size <= 512) return;
    const nowMs = this.clock().getTime();
    for (const [token, entry] of this.actionTokens) {
      if (entry.expiresAt <= nowMs) this.actionTokens.delete(token);
    }
  }

  private pruneExpiredPrepared(): void {
    if (this.prepared.size < MAX_PREPARED_ENTRIES) return;
    const nowMs = this.clock().getTime();
    for (const [id, entry] of this.prepared) {
      if (entry.expiresAt <= nowMs) this.prepared.delete(id);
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
    if (this.persistence?.saveResource) {
      void this.persistence.saveResource(registered).catch(error => {
        console.error('Grantbound persistence saveResource failed', error);
      });
    }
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

  private authorizeSync(request: AuthorizationRequest): Decision {
    const requestId = request.requestId ?? this.nonce();
    if (!isKnownOperation(request.operation)) return { requestId, effect: 'deny', reasonCode: 'UNKNOWN_OPERATION', matchedPolicies: [], obligations: [], policyVersion: this.policy.version() };
    const resourceObj = this.resources.get(request.resource.id);
    if (resourceObj && request.context.sensitivityCeiling) {
      if (SENSITIVITY_RANK[resourceObj.sensitivity] > SENSITIVITY_RANK[request.context.sensitivityCeiling]) {
        return { requestId, effect: 'deny', reasonCode: 'SENSITIVITY_CEILING_EXCEEDED', matchedPolicies: [], obligations: [], policyVersion: this.policy.version() };
      }
    }
    const rawMatched = this.policy.matching(request, this.clock());
    const matched = request.subject.authenticated
      ? rawMatched
      : rawMatched.filter(rule => {
          if (rule.effect === 'deny') return true;
          return 'any' in rule.principal && rule.principal.any === true && resourceObj?.sensitivity === 'public';
        });
    const priority = matched[0]?.priority;
    const effective = priority === undefined ? [] : matched.filter(rule => rule.priority === priority);
    const denied = effective.some(rule => rule.effect === 'deny'); const allowed = effective.some(rule => rule.effect === 'allow');
    const reasonCode = denied ? 'EXPLICIT_DENY' : allowed ? 'ALLOWED' : request.subject.authenticated ? 'NO_MATCHING_ALLOW' : 'NO_ACCOUNT';
    return { requestId, effect: denied ? 'deny' : allowed ? 'allow' : 'deny', reasonCode, matchedPolicies: effective.map(rule => rule.id), obligations: obligationsOf(effective), policyVersion: this.policy.version(), expiresAt: effective.find(rule => rule.expiresAt)?.expiresAt };
  }

  /** Synchronous discoverability check used by CapabilityRegistry.listDiscoverable. */
  isDiscoverableSync(resource: Resource, subjectValue: Subject, context: RequestContext = {}): boolean {
    const req: AuthorizationRequest = { subject: subjectValue, operation: 'discover', resource, purpose: context.purpose, context };
    const d = this.authorizeSync(req);
    if (d.effect === 'allow') return true;
    if (d.reasonCode === 'NO_MATCHING_ALLOW') {
      const grants = this.activeDelegationsFor(subjectValue.id, resource.id, 'discover', context.purpose);
      return grants.some(grant => this.resolveDelegatedDecisionSync(grant, req, d) !== undefined);
    }
    return false;
  }

  async authorize(request: AuthorizationRequest): Promise<Decision> {
    return this.authorizeSync(request);
  }

  /** Dry-run authorization explanation without writing any receipts. */
  async simulate(request: AuthorizationRequest): Promise<{ decision: Decision; matchedPolicies: Policy[]; matchingDelegations: DelegationGrant[] }> {
    const decision = await this.authorize(request);
    const matchedPolicies = this.policy.matching(request, this.clock());
    const matchingDelegations = this.activeDelegationsFor(request.subject.id, request.resource.id, request.operation, request.purpose ?? request.context.purpose, request.scope);
    return { decision, matchedPolicies, matchingDelegations };
  }

  /** Verify a grant and every ancestor in its parentGrantId chain are active (present & unexpired, acyclic). */
  private isDelegationChainValid(grant: DelegationGrant): boolean {
    const nowMs = this.clock().getTime();
    const seen = new Set<string>();
    let current: DelegationGrant | undefined = grant;
    while (current) {
      if (seen.has(current.id)) return false;
      seen.add(current.id);
      const stored = this.delegations.get(current.id);
      if (!stored || stored !== current) return false;
      const expMs = parseTimestampMs(current.expiresAt);
      if (!Number.isFinite(expMs) || expMs <= nowMs) return false;
      if (!current.parentGrantId) break;
      const parent = this.delegations.get(current.parentGrantId);
      if (!parent || parent.to.id !== current.from.id) return false;
      current = parent;
    }
    return true;
  }

  private rootDelegatorFor(grant: DelegationGrant): Subject | undefined {
    const seen = new Set<string>();
    let current: DelegationGrant | undefined = grant;
    while (current) {
      if (seen.has(current.id)) return undefined;
      seen.add(current.id);
      if (!current.parentGrantId) return current.from;
      const parent = this.delegations.get(current.parentGrantId);
      if (!parent || parent.to.id !== current.from.id) return undefined;
      current = parent;
    }
    return undefined;
  }

  private resolveDelegatedDecisionSync(grant: DelegationGrant, request: AuthorizationRequest, baseDecision: Decision): Decision | undefined {
    if (!request.subject.authenticated) return undefined;
    const rootFrom = this.rootDelegatorFor(grant);
    if (!rootFrom || !rootFrom.authenticated) return undefined;
    const rootDecision = this.authorizeSync({ ...request, subject: rootFrom });
    if (rootDecision.effect === 'deny') {
      if (rootDecision.reasonCode === 'EXPLICIT_DENY' || this.strictDelegation) {
        return undefined;
      }
      const delDecision = this.authorizeSync({ ...request, subject: rootFrom, operation: 'delegate' });
      if (delDecision.effect !== 'allow') return undefined;
      return {
        ...baseDecision,
        effect: 'allow',
        reasonCode: 'DELEGATED_ALLOW',
        matchedPolicies: [`delegation:${grant.id}`],
        obligations: [...delDecision.obligations, ...rootDecision.obligations],
      };
    }
    return {
      ...baseDecision,
      effect: 'allow',
      reasonCode: 'DELEGATED_ALLOW',
      matchedPolicies: [`delegation:${grant.id}`],
      obligations: [...rootDecision.obligations],
    };
  }

  private authorizeReadOrDelegatedSync(subjectValue: Subject, resource: Resource, context: RequestContext): Decision {
    const req: AuthorizationRequest = { subject: subjectValue, operation: 'read', resource, purpose: context.purpose, context };
    const decision = this.authorizeSync(req);
    if (decision.effect === 'allow') return decision;
    if (decision.reasonCode === 'NO_MATCHING_ALLOW' && subjectValue.authenticated) {
      for (const grant of this.activeDelegationsFor(subjectValue.id, resource.id, 'read', context.purpose)) {
        const delegated = this.resolveDelegatedDecisionSync(grant, req, decision);
        if (delegated) return delegated;
      }
    }
    return decision;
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
      const authReq: AuthorizationRequest = { subject: request.subject, operation: 'discover', resource, purpose, context: request.context };
      const d = await this.authorize(authReq);
      let allowed = d.effect === 'allow';
      if (!allowed && d.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
        const grants = this.activeDelegationsFor(request.subject.id, resource.id, 'discover', purpose);
        allowed = grants.some(grant => this.resolveDelegatedDecisionSync(grant, authReq, d) !== undefined);
      }
      if (allowed) output.push({ ref: { id: resource.id, version: resource.version }, type: resource.type, visibility: 'listed', sensitivity: resource.sensitivity, description: resource.description, capabilities: [] });
    }
    return output;
  }

  async project(request: { subject: Subject; goal?: string; context: RequestContext }): Promise<AuthorizedView> {
    this.pruneExpiredActionTokens();
    const resources: AuthorizedResource[] = []; const capabilities: AuthorizedCapability[] = [];
    const purpose = request.context.purpose;
    for (const resource of this.resources.values()) {
      const discoverReq: AuthorizationRequest = { subject: request.subject, operation: 'discover', resource, purpose, context: request.context };
      const discover = await this.authorize(discoverReq);
      let discoverAllowed = discover.effect === 'allow';
      if (!discoverAllowed && discover.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
        const discoverGrants = this.activeDelegationsFor(request.subject.id, resource.id, 'discover', purpose);
        const readGrants = this.activeDelegationsFor(request.subject.id, resource.id, 'read', purpose);
        const readBaseReq: AuthorizationRequest = { subject: request.subject, operation: 'read', resource, purpose, context: request.context };
        discoverAllowed = discoverGrants.some(g => this.resolveDelegatedDecisionSync(g, discoverReq, discover) !== undefined)
          || readGrants.some(g => this.resolveDelegatedDecisionSync(g, readBaseReq, discover) !== undefined);
      }
      if (!discoverAllowed) continue;

      let visibility: Visibility = 'listed'; let schema: JsonSchema | undefined;
      const inspectReq: AuthorizationRequest = { subject: request.subject, operation: 'inspect', resource, purpose, context: request.context };
      const inspect = await this.authorize(inspectReq);
      const inspectAllowed = inspect.effect === 'allow' || (
        inspect.reasonCode === 'NO_MATCHING_ALLOW'
        && request.subject.authenticated
        && this.activeDelegationsFor(request.subject.id, resource.id, 'inspect', purpose)
          .some(g => this.resolveDelegatedDecisionSync(g, inspectReq, inspect) !== undefined)
      );
      if (inspectAllowed) {
        visibility = 'inspectable'; schema = resource.schema;
      }

      const readReq: AuthorizationRequest = { subject: request.subject, operation: 'read', resource, purpose, context: request.context };
      let read = await this.authorize(readReq);
      if (read.effect !== 'allow' && read.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
        for (const grant of this.activeDelegationsFor(request.subject.id, resource.id, 'read', purpose)) {
          const delegatedRead = this.resolveDelegatedDecisionSync(grant, readReq, read);
          if (delegatedRead) { read = delegatedRead; break; }
        }
      }
      const fields = read.effect === 'allow' ? read.obligations.filter(obligation => obligation.type === 'redact').flatMap(obligation => obligation.fields).map(path => ({ path, readable: false, writable: false })) : undefined;
      if (read.effect === 'allow') { visibility = 'readable'; schema = resource.schema; }
      resources.push({ ref: { id: resource.id, version: resource.version }, type: resource.type, visibility, sensitivity: resource.sensitivity, description: resource.description, schema, metadata: resource.metadata, fields, capabilities: [] });
    }
    for (const capability of this.capabilities.values()) {
      const operation = capability.operation;
      const capReq: AuthorizationRequest = { subject: request.subject, operation, resource: capability, purpose, context: request.context };
      let d = await this.authorize(capReq);
      if (d.effect !== 'allow' && d.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
        for (const grant of this.activeDelegationsFor(request.subject.id, capability.id, operation, purpose)) {
          const delegatedCap = this.resolveDelegatedDecisionSync(grant, capReq, d);
          if (delegatedCap) { d = delegatedCap; break; }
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
    const authReq: AuthorizationRequest = { subject: request.subject, operation: 'read', resource, scope: request.scope, purpose, context: request.context };
    let decision = await this.authorize(authReq);
    let usedGrant: DelegationGrant | undefined;
    if (decision.effect !== 'allow' && decision.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
      const candidates: DelegationGrant[] = [];
      if (request.delegation) {
        const g = request.delegation;
        if (this.isDelegationChainValid(g) && g.to.id === request.subject.id && matchesResourcePattern(g.capability, resource.id) && g.operations.includes('read') && (!g.purpose || g.purpose === purpose) && matchesScope(g.scope, request.scope)) {
          candidates.push(g);
        }
      } else {
        candidates.push(...this.activeDelegationsFor(request.subject.id, resource.id, 'read', purpose, request.scope));
      }
      for (const candidate of candidates) {
        const delegatedDecision = this.resolveDelegatedDecisionSync(candidate, authReq, decision);
        if (delegatedDecision) {
          usedGrant = candidate;
          decision = delegatedDecision;
          break;
        }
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
    const authReq: AuthorizationRequest = { ...request, purpose, operation, resource: capability, proposedInput: request.input };
    let decision = await this.authorize(authReq);
    if (decision.effect !== 'allow' && decision.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
      for (const grant of this.activeDelegationsFor(request.subject.id, capability.id, operation, purpose, request.scope)) {
        const delegatedDecision = this.resolveDelegatedDecisionSync(grant, authReq, decision);
        if (delegatedDecision) { decision = delegatedDecision; break; }
      }
    }
    if (decision.effect !== 'allow') throw new Error(`GB_NOT_AUTHORIZED:${decision.reasonCode}`);
    const inputHash = canonicalConfirmationHash({ capability: capability.id, operation, input: request.input, policyVersion: decision.policyVersion }, this.confirmationKey);
    const expiresAt = this.clock().getTime() + DEFAULT_PREPARED_TTL_MS;
    this.pruneExpiredPrepared();
    setBounded(this.prepared, decision.requestId, {
      decision,
      subjectId: request.subject.id,
      capabilityId: capability.id,
      inputHash,
      expiresAt,
    }, MAX_PREPARED_ENTRIES);
    if (this.persistence) {
      void this.persistence.savePreparedAction({
        requestId: decision.requestId,
        subjectId: request.subject.id,
        capabilityId: capability.id,
        inputHash,
        input: request.input,
        decision,
        policyVersion: decision.policyVersion,
        expiresAt: new Date(expiresAt).toISOString(),
      }).catch(error => {
        console.error('Grantbound persistence savePreparedAction failed', error);
      });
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
        return await this.approverPolicy({ subject: request.subject, approver: request.subject, capability, input: request.input });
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

    // All confirmations route through approverPolicy so host policies (e.g. dual-control / four-eyes) apply consistently.
    if (confirmation.confirmedBy === request.subject.id) {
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
    let inputHash: string;
    try {
      inputHash = capability
        ? canonicalConfirmationHash({ capability: capability.id, operation: capability.operation, input: request.input, policyVersion: this.policy.version() }, this.confirmationKey)
        : canonicalConfirmationHash({ capability: request.capability, operation: request.operation ?? 'execute', input: request.input, policyVersion: this.policy.version() }, this.confirmationKey);
    } catch {
      return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: request.capability, operation: capability?.operation ?? request.operation ?? 'execute', decision: this.denial(request, 'INVALID_INPUT') }) };
    }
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

    let hasPreparedBinding = false;
    if (request.requestId) {
      if (this.consumedPreparedIds.has(request.requestId)) {
        return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }) };
      }
      const memPrepared = this.prepared.get(request.requestId);
      if (memPrepared) {
        hasPreparedBinding = true;
        if (
          memPrepared.decision.policyVersion !== this.policy.version()
          || memPrepared.subjectId !== request.subject.id
          || memPrepared.capabilityId !== capability.id
          || !hashesMatch(memPrepared.inputHash, inputHash)
          || memPrepared.expiresAt <= this.clock().getTime()
        ) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }) };
        }
      } else if (this.persistence) {
        let persistedPrepared: Awaited<ReturnType<GrantboundPersistence['preparedAction']>>;
        try {
          persistedPrepared = await this.persistence.preparedAction(request.requestId);
        } catch (error) {
          console.error('Grantbound persistence preparedAction lookup failed', error);
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }) };
        }
        if (persistedPrepared) {
          hasPreparedBinding = true;
          const expMs = persistedPrepared.expiresAt ? parseTimestampMs(persistedPrepared.expiresAt) : Number.POSITIVE_INFINITY;
          if (
            persistedPrepared.policyVersion !== this.policy.version()
            || Boolean(persistedPrepared.consumedAt)
            || persistedPrepared.subjectId !== request.subject.id
            || persistedPrepared.capabilityId !== capability.id
            || !hashesMatch(persistedPrepared.inputHash, inputHash)
            || !Number.isFinite(expMs) && persistedPrepared.expiresAt !== undefined
            || expMs <= this.clock().getTime()
          ) {
            return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }) };
          }
        }
      }
    }

    const errors = validateSchema(request.input, capability.inputSchema);
    if (errors.length) {
      return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'INVALID_INPUT') }) };
    }

    const authReq: AuthorizationRequest = { ...request, purpose, operation, resource: capability, proposedInput: request.input };
    let decision = await this.authorize(authReq);
    let usedGrant = request.delegation;
    if (decision.effect !== 'allow' && decision.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
      const candidates: DelegationGrant[] = [];
      if (usedGrant) {
        if (this.validDelegation(usedGrant, request, capability)) candidates.push(usedGrant);
      } else {
        candidates.push(...this.activeDelegationsFor(request.subject.id, capability.id, operation, purpose, request.scope));
      }
      usedGrant = undefined;
      for (const candidate of candidates) {
        const delegatedDecision = this.resolveDelegatedDecisionSync(candidate, authReq, decision);
        if (delegatedDecision) {
          usedGrant = candidate;
          decision = delegatedDecision;
          break;
        }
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
    // Return cached or in-flight idempotent response only AFTER current policy/confirmation authorization succeeds
    const idempKey = request.idempotencyKey ? `${request.subject.id}:${capability.id}:${request.idempotencyKey}` : undefined;
    if (idempKey) {
      const prior = this.idempotency.get(idempKey);
      if (prior) {
        if (prior.inputHash !== undefined && !hashesMatch(prior.inputHash, inputHash)) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: { ...decision, effect: 'deny', reasonCode: 'IDEMPOTENCY_KEY_CONFLICT' } }) };
        }
        return { receipt: prior.receipt, result: prior.result };
      }
      const inFlight = this.inFlightIdempotency.get(idempKey);
      if (inFlight) {
        if (!hashesMatch(inFlight.inputHash, inputHash)) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: { ...decision, effect: 'deny', reasonCode: 'IDEMPOTENCY_KEY_CONFLICT' } }) };
        }
        return await inFlight.promise;
      }
    }
    // Validate ALL rate_limit and budget_cap obligations atomically before committing any counters
    const pendingRateLimits: Array<{ key: string; next: number[] }> = [];
    const pendingBudgets: Array<{ key: string; next: number }> = [];
    const nowMs = this.clock().getTime();
    for (const obligation of decision.obligations) {
      if (obligation.type === 'rate_limit') {
        const key = `${request.subject.id}:${capability.id}:${obligation.windowMs}:${obligation.maxCalls}`;
        const recent = (this.rateLimitWindows.get(key) ?? []).filter(ts => nowMs - ts < obligation.windowMs);
        if (recent.length >= obligation.maxCalls) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: { ...decision, effect: 'deny', reasonCode: 'RATE_LIMIT_EXCEEDED' } }) };
        }
        pendingRateLimits.push({ key, next: [...recent, nowMs] });
      } else if (obligation.type === 'budget_cap') {
        const key = `${request.subject.id}:${capability.id}:${obligation.maxUnits}`;
        const units = request.context.budgetUnits ?? 1;
        if (typeof units !== 'number' || !Number.isFinite(units) || !Number.isInteger(units) || units < 1) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: { ...decision, effect: 'deny', reasonCode: 'INVALID_BUDGET_UNITS' } }) };
        }
        const spent = this.budgetSpent.get(key) ?? 0;
        if (spent + units > obligation.maxUnits) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: { ...decision, effect: 'deny', reasonCode: 'BUDGET_EXCEEDED' } }) };
        }
        pendingBudgets.push({ key, next: spent + units });
      }
    }

    // Consume prepared requestId BEFORE dispatching handler to prevent TOCTOU concurrent replay
    if (request.requestId && hasPreparedBinding) {
      if (this.consumedPreparedIds.has(request.requestId)) {
        return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }) };
      }
      this.prepared.delete(request.requestId);
      addBounded(this.consumedPreparedIds, request.requestId, MAX_CONSUMED_PREPARED);
      if (this.persistence?.consumePreparedAction) {
        try {
          const consumed = await this.persistence.consumePreparedAction(request.requestId);
          if (consumed === false) {
            return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }) };
          }
        } catch (error) {
          console.error('Grantbound persistence consumePreparedAction failed', error);
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }) };
        }
      }
    }

    for (const entry of pendingRateLimits) setBounded(this.rateLimitWindows, entry.key, entry.next, MAX_RATE_LIMIT_KEYS);
    for (const entry of pendingBudgets) setBounded(this.budgetSpent, entry.key, entry.next, MAX_BUDGET_KEYS);

    const delegationChain = usedGrant ? this.delegationChainFor(usedGrant) : undefined;
    const approvedBy = request.confirmation?.confirmedBy;

    const runExecution = async (): Promise<{ receipt: Receipt; result?: unknown }> => {
      try {
        const result = await capability.handler(request.input, { ...request.context, requestId: decision.requestId, idempotencyKey: request.idempotencyKey, actorId: request.subject.id, signal: request.signal, onProgress: request.onProgress });
        const resultSummary = this.summarizeResult({ operation, capability: capability.id, status: 'succeeded', result });
        const receipt = await this.record({ status: 'succeeded', actor, onBehalfOf, delegationChain, approvedBy, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision, reversibleBy: capability.reversibility !== 'irreversible' ? capability.reverseCapability : undefined, resultSummary });
        if (idempKey) setBounded(this.idempotency, idempKey, { inputHash, receipt, result }, MAX_IDEMPOTENCY_ENTRIES);
        return { receipt, result };
      } catch (error) {
        const result = { error: error instanceof Error ? error.message : 'unknown error' };
        const receipt = await this.record({ status: 'failed', actor, onBehalfOf, delegationChain, approvedBy, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash, decision: { ...decision, reasonCode: 'HANDLER_FAILED' }, resultSummary: this.summarizeResult({ operation, capability: capability.id, status: 'failed', result }) });
        return { receipt, result };
      } finally {
        if (idempKey) this.inFlightIdempotency.delete(idempKey);
      }
    };

    const executionPromise = runExecution();
    if (idempKey) this.inFlightIdempotency.set(idempKey, { inputHash, promise: executionPromise });
    return await executionPromise;
  }

  async execute(request: ExecutionRequest): Promise<Receipt> {
    const { receipt } = await this.executeWithResult(request);
    return receipt;
  }

  async delegate(request: { from: Subject; to: Subject; capability: string; operations: Operation[]; scope?: Scope; purpose?: string; expiresInMs: number; parentGrantId?: string; maxDepth?: number; enforceAttenuation?: boolean }): Promise<DelegationGrant> {
    if (!request.from.authenticated) throw new Error('GB_NOT_AUTHORIZED:NO_ACCOUNT');
    if (!Number.isFinite(request.expiresInMs) || request.expiresInMs <= 0) throw new Error('GB_INVALID_INPUT:INVALID_EXPIRES_IN_MS');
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
      const parentExpMs = parseTimestampMs(parent.expiresAt);
      if (!Number.isFinite(parentExpMs) || expiresAt.getTime() > parentExpMs) {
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
    if (this.persistence) {
      void this.persistence.appendDelegation(grant).catch(error => {
        console.error('Grantbound persistence appendDelegation failed', error);
      });
    }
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
      if (this.persistence) {
        void this.persistence.revokeGrant(id).catch(error => {
          console.error('Grantbound persistence revokeGrant failed', error);
        });
      }
      this.emitViewInvalidation({ type: 'grant_revoked', policyVersion: this.policy.version(), grantId: id, subjectId: existing?.to.id, resourceId: existing?.capability, at: this.clock().toISOString() });
    }
  }

  async reverse(receiptId: string, request: Omit<ExecutionRequest, 'capability' | 'input'> & { capability?: string }): Promise<Receipt> {
    const original = this.receipts.all().find(receipt => receipt.id === receiptId);
    if (!original?.reversibleBy) {
      return this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), capability: request.capability ?? 'unknown', operation: 'execute', inputHash: hash({ receiptId }, this.confirmationKey), decision: this.denial({ ...request, capability: request.capability ?? 'unknown', input: { receiptId } }, 'RECEIPT_NOT_REVERSIBLE') });
    }
    if (request.capability && request.capability !== original.reversibleBy) {
      return this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), capability: request.capability, operation: 'execute', inputHash: hash({ receiptId }, this.confirmationKey), decision: this.denial({ ...request, capability: request.capability, input: { receiptId } }, 'REVERSAL_CAPABILITY_MISMATCH') });
    }
    if (this.reversedReceipts.has(receiptId)) {
      return this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), capability: original.reversibleBy, operation: 'execute', inputHash: hash({ receiptId }, this.confirmationKey), decision: this.denial({ ...request, capability: original.reversibleBy, input: { receiptId } }, 'RECEIPT_ALREADY_REVERSED') });
    }
    if (!request.subject.authenticated) {
      return this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), capability: original.reversibleBy, operation: 'execute', inputHash: hash({ receiptId }, this.confirmationKey), decision: this.denial({ ...request, capability: original.reversibleBy, input: { receiptId } }, 'NO_ACCOUNT') });
    }
    const isOriginalActor = original.actor.id === request.subject.id;
    if (!isOriginalActor) {
      const canInspectOriginal = await this.authorize({ subject: request.subject, operation: 'read', resource: { id: original.capability }, context: request.context });
      if (canInspectOriginal.effect !== 'allow') {
        return this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), capability: original.reversibleBy, operation: 'execute', inputHash: hash({ receiptId }, this.confirmationKey), decision: this.denial({ ...request, capability: original.reversibleBy, input: { receiptId } }, 'NOT_AUTHORIZED_TO_REVERSE') });
      }
    }
    this.reversedReceipts.add(receiptId);
    const result = await this.execute({ ...request, capability: original.reversibleBy, input: { receiptId, original: original.resultSummary }, context: { ...request.context, purpose: request.purpose ?? 'reverse' } });
    if (result.status !== 'succeeded') this.reversedReceipts.delete(receiptId);
    return result;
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
    const decision = this.authorizeReadOrDelegatedSync(request.subject, resource, request.context);
    if (decision.effect !== 'allow') throw new Error(`GB_NOT_AUTHORIZED:${decision.reasonCode}`);
    const subs = this.subscriptions.get(request.resource) ?? new Set<ActiveSubscription>();
    this.subscriptions.set(request.resource, subs);
    const active: ActiveSubscription = {
      request,
      decision,
      eventCallbacks: new Set(),
      accessRemovedCallbacks: new Set(),
      closed: false,
    };
    subs.add(active);
    return {
      on: (event, callback) => {
        if (active.closed) return;
        if (event === 'event') active.eventCallbacks.add(callback);
        else if (event === 'access_removed') active.accessRemovedCallbacks.add(callback);
      },
      close: () => {
        active.closed = true;
        active.eventCallbacks.clear();
        active.accessRemovedCallbacks.clear();
        subs.delete(active);
        if (subs.size === 0) this.subscriptions.delete(request.resource);
      },
    };
  }

  publish(event: ResourceEvent): void {
    const subs = this.subscriptions.get(event.resource.id);
    if (!subs) return;
    const resource = this.resources.get(event.resource.id);
    for (const sub of [...subs]) {
      if (sub.closed) {
        subs.delete(sub);
        continue;
      }
      const nextDecision = resource ? this.authorizeReadOrDelegatedSync(sub.request.subject, resource, sub.request.context) : undefined;
      if (!nextDecision || nextDecision.effect !== 'allow') {
        this.revokeSubscription(sub, subs, event.resource.id);
        continue;
      }
      sub.decision = nextDecision;
      if (sub.request.events.length > 0 && !sub.request.events.includes('*') && !sub.request.events.includes(event.type)) {
        continue;
      }
      const redactFields = sub.decision.obligations.filter(o => o.type === 'redact').flatMap(o => o.fields);
      const delivered: ResourceEvent = redactFields.length > 0 && event.data !== undefined
        ? { ...event, data: redactValue(event.data, redactFields) }
        : event;
      for (const callback of [...sub.eventCallbacks]) callback(delivered);
    }
    if (subs.size === 0) this.subscriptions.delete(event.resource.id);
  }

  private validDelegation(grant: DelegationGrant, request: ExecutionRequest, capability: Capability): boolean {
    const purpose = request.purpose ?? request.context.purpose;
    return request.subject.authenticated && this.isDelegationChainValid(grant) && grant.to.id === request.subject.id && matchesResourcePattern(grant.capability, capability.id) && grant.operations.includes(capability.operation) && (!grant.purpose || grant.purpose === purpose) && matchesScope(grant.scope, request.scope);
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
  /** HMAC key for confirmation hashes. Defaults to a per-instance 256-bit CSPRNG key when omitted. */
  confirmationKey?: string;
  /** When false or when the function returns false, denied receipts are not persisted. Default true. */
  writeDeniedReceipts?: WriteDeniedReceipts;
  /** Host hook for receipt result summaries. Default drops delete bodies and keeps ids/counts only. */
  summarizeResult?: (context: ResultSummaryContext) => unknown | undefined;
  /** Custom policy deciding whether an approverSubject may confirm a prepared action for another subject (e.g. human approving agent). */
  approverPolicy?: ApproverPolicy;
  /** When true (default), delegate() requires `from` to hold every delegated operation and re-validates the root delegator at execution time. */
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
  timeBetween: (startHour: number, endHour: number): Condition => request => {
    const now = request.context.now instanceof Date && Number.isFinite(request.context.now.getTime()) ? request.context.now : new Date();
    const hour = now.getUTCHours();
    return hour >= startHour && hour < endHour;
  },
  deviceTrustAtLeast: (level: number): Condition => request => {
    const v = request.context.deviceTrust;
    return typeof v === 'number' && Number.isFinite(v) && v >= 0 && v >= level;
  },
  mfaRecent: (maxAgeMs: number): Condition => request => {
    const v = request.context.mfaAgeMs;
    return typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= maxAgeMs;
  },
  recipientCountAtMost: (max: number): Condition => request => Array.isArray((request.proposedInput as Record<string, unknown> | undefined)?.recipients) && ((request.proposedInput as Record<string, unknown>).recipients as unknown[]).length <= max,
  amountAtMost: (max: number): Condition => request => {
    const v = (request.proposedInput as Record<string, unknown> | undefined)?.amount;
    return typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= max;
  },
  domainIs: (domain: string): Condition => request => (request.proposedInput as Record<string, unknown> | undefined)?.domain === domain,
  queryContainsNoSecrets: (patterns: string[] = ['password', 'token', 'secret']): Condition => request => {
    try {
      const value = JSON.stringify(
        { proposedInput: request.proposedInput, context: request.context },
        (_k, v) => (typeof v === 'bigint' ? v.toString() : v),
      ).toLowerCase();
      return patterns.every(pattern => !value.includes(pattern.toLowerCase()));
    } catch {
      return false;
    }
  },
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

function sanitizeMcpContext(raw: unknown): RequestContext {
  const record = asRecord(raw);
  const out: RequestContext = {};
  if (typeof record?.purpose === 'string') out.purpose = record.purpose;
  if (typeof record?.channel === 'string') out.channel = record.channel;
  return out;
}

function sanitizeMcpConfirmation(raw: unknown): Confirmation | undefined {
  const record = asRecord(raw);
  if (!record || typeof record.inputHash !== 'string' || typeof record.confirmedBy !== 'string') return undefined;
  // Never trust wire-supplied approverSubject; hosts must verify approvals via resolveConfirmation.
  return { inputHash: record.inputHash, confirmedBy: record.confirmedBy };
}

function sanitizeMcpError(error: unknown): string {
  if (error instanceof Error && /^GB_[A-Z0-9_]+(?::[^\r\n]*)?$/.test(error.message)) {
    return error.message.slice(0, 200);
  }
  return 'Request failed';
}

export interface CreateMCPServerOptions {
  grantbound: Grantbound;
  name: string;
  authenticate?: (request: MCPRequest) => Promise<Subject> | Subject;
  resolveContext?: (request: MCPRequest, subject: Subject, clientContext: RequestContext) => Promise<RequestContext> | RequestContext;
  resolveConfirmation?: (request: MCPRequest, subject: Subject, rawConfirmation: Confirmation | undefined) => Promise<Confirmation | undefined> | Confirmation | undefined;
  prompts?: MCPPrompt[];
}

export function createMCPServer(options: CreateMCPServerOptions) {
  const { grantbound } = options;
  const ANONYMOUS_MCP_SUBJECT: Subject = { id: 'anonymous', type: 'service', authenticated: false, attributes: {} };
  const promptResourceId = (promptName: string): string | undefined => {
    if (grantbound.getResource(`prompt:${promptName}`)) return `prompt:${promptName}`;
    if (grantbound.getResource(promptName)) return promptName;
    return undefined;
  };
  return { async handle(request: MCPRequest): Promise<MCPResponse> {
    try {
      const params = request.params ?? {};
      const subjectValue = options.authenticate ? await options.authenticate(request) : { ...ANONYMOUS_MCP_SUBJECT, attributes: {} };
      const clientContext = sanitizeMcpContext(params.context);
      const context = options.resolveContext ? await options.resolveContext(request, subjectValue, clientContext) : clientContext;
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
        const wireConfirmation = sanitizeMcpConfirmation(params.confirmation);
        const confirmation = options.resolveConfirmation
          ? await options.resolveConfirmation(request, subjectValue, wireConfirmation)
          : wireConfirmation;
        const idempotencyKey = typeof params.idempotencyKey === 'string' && params.idempotencyKey ? params.idempotencyKey : undefined;
        const actionToken = typeof params.actionToken === 'string' ? params.actionToken : undefined;
        const receipt = await grantbound.execute({ subject: subjectValue, capability: name, input: args, purpose: context.purpose, context, confirmation, idempotencyKey, actionToken, delegation: params.delegation as DelegationGrant | undefined });
        return { jsonrpc: '2.0', id: request.id, result: { isError: receipt.status !== 'succeeded', content: [{ type: 'text', text: JSON.stringify(receipt) }] } };
      }
      if (request.method === 'prompts/list') {
        const visible: Array<{ name: string; description?: string; arguments?: MCPPrompt['arguments'] }> = [];
        for (const prompt of options.prompts ?? []) {
          const resId = promptResourceId(prompt.name);
          if (resId) {
            const d = await grantbound.authorize({ subject: subjectValue, operation: 'discover', resource: { id: resId }, purpose: context.purpose, context });
            if (d.effect !== 'allow') continue;
          } else if (!subjectValue.authenticated) {
            continue;
          }
          visible.push({ name: prompt.name, description: prompt.description, arguments: prompt.arguments });
        }
        return { jsonrpc: '2.0', id: request.id, result: { prompts: visible } };
      }
      if (request.method === 'prompts/get') {
        const promptName = String(params.name ?? '');
        const prompt = (options.prompts ?? []).find(item => item.name === promptName);
        if (!prompt) return { jsonrpc: '2.0', id: request.id, error: { code: -32602, message: 'Prompt not found' } };
        const resId = promptResourceId(prompt.name);
        if (resId) {
          const d = await grantbound.authorize({ subject: subjectValue, operation: 'read', resource: { id: resId }, purpose: context.purpose, context });
          if (d.effect !== 'allow') return { jsonrpc: '2.0', id: request.id, error: { code: -32000, message: `GB_NOT_AUTHORIZED:${d.reasonCode}` } };
        } else if (!subjectValue.authenticated) {
          return { jsonrpc: '2.0', id: request.id, error: { code: -32000, message: 'GB_NOT_AUTHORIZED:NO_ACCOUNT' } };
        }
        return { jsonrpc: '2.0', id: request.id, result: await prompt.get((params.arguments as Record<string, unknown>) ?? {}, subjectValue) };
      }
      if (request.method === 'resources/subscribe') { const uri = String(params.uri ?? ''); const subscription = await grantbound.subscribe({ subject: subjectValue, resource: uri.replace(/^grantbound:\/\//, ''), events: (params.events as string[]) ?? ['updated'], context }); return { jsonrpc: '2.0', id: request.id, result: { subscribed: true, close: typeof subscription.close === 'function' } }; }
      return { jsonrpc: '2.0', id: request.id, error: { code: -32601, message: 'Method not found' } };
    } catch (error) { return { jsonrpc: '2.0', id: request.id, error: { code: -32000, message: sanitizeMcpError(error) } }; }
  } };
}
