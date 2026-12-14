import type {
  AuthorizationRequest,
  AuthorizedView,
  Capability,
  Decision,
  ExecutionRequest,
  Policy,
  PolicyInput,
  Resource,
  ResourceRef,
  Subject,
} from './runtime.js';
import { Grantbound, PolicyStore } from './runtime.js';
import type { ResourceRegistry } from './adapters.js';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export class CapabilityRegistry implements ResourceRegistry {
  private readonly resources = new Map<string, Resource>();

  constructor(private readonly grantbound?: Grantbound) {}

  register(resource: Resource | Capability): void {
    this.resources.set(resource.id, resource);
    this.grantbound?.register(resource);
  }
  get(id: string, version?: string): Resource | undefined {
    const resource = this.grantbound?.getResource(id) ?? this.resources.get(id);
    return !resource || (version && resource.version !== version) ? undefined : resource;
  }
  list(): Resource[] {
    if (this.grantbound) return this.grantbound.listResources();
    return [...this.resources.values()];
  }
  getVersion(id: string): string | undefined { return this.get(id)?.version; }
  ref(id: string): ResourceRef { const resource = this.get(id); return { id, version: resource?.version }; }
  /** Returns resources discoverable by the given subject when bound to Grantbound; fails closed when a subject is provided without a policy engine. */
  listDiscoverable(request?: { subject?: Subject; context?: Record<string, unknown> }): Resource[] {
    const all = this.list();
    if (!request?.subject) return this.grantbound ? [] : all;
    if (!this.grantbound) return [];
    return all.filter(resource => this.grantbound!.isDiscoverableSync(resource, request.subject!, request.context ?? {}));
  }
  validate(id: string, input: unknown): string[] { const resource = this.get(id); if (!resource) return ['RESOURCE_NOT_FOUND']; return validateShape(input, resource.schema); }
}

export class PolicyEngine {
  constructor(private readonly store = new PolicyStore()) {}
  allow(policy: PolicyInput): void { this.store.allow(policy); }
  deny(policy: PolicyInput): void { this.store.deny(policy); }
  authorize(request: AuthorizationRequest, evaluator: (request: AuthorizationRequest) => Promise<Decision> | Decision): Promise<Decision> | Decision { return evaluator(request); }
  policyVersion(): string { return this.store.version(); }
  matching(request: AuthorizationRequest): Policy[] { return this.store.matching(request); }
  explain(request: AuthorizationRequest, evaluator: (request: AuthorizationRequest) => Promise<Decision> | Decision): Promise<{ decision: Decision; matchedPolicies: Policy[] }> | { decision: Decision; matchedPolicies: Policy[] } { const decision = evaluator(request); return decision instanceof Promise ? decision.then(value => ({ decision: value, matchedPolicies: this.matching(request) })) : { decision, matchedPolicies: this.matching(request) }; }
  invalidate(_cacheKey?: string): void { /* PolicyStore is uncached; this is the invalidation boundary for external caches. */ }
}

export class Projector {
  constructor(private readonly grantbound: Grantbound) {}
  project(request: { subject: Subject; goal?: string; context: Record<string, unknown> }): Promise<AuthorizedView> { return this.grantbound.project(request); }
  buildActionSchema(capability: Capability): Record<string, unknown> { return { id: capability.id, operation: capability.operation, inputSchema: capability.inputSchema, outputSchema: capability.outputSchema, risk: capability.risk, sideEffects: capability.sideEffects, confirmation: capability.confirmation, reversibility: capability.reversibility }; }
  /** Applies field-level redaction from a decision's redact obligations to a data payload. */
  redact(data: unknown, decision: Decision): unknown {
    const fields = decision.obligations.filter(o => o.type === 'redact').flatMap(o => (o as { type: 'redact'; fields: string[] }).fields);
    return redactFields(data, fields);
  }
}

function redactFields(value: unknown, paths: string[]): unknown {
  if (!paths.length || !value || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(item => redactFields(item, paths));
  const output: Record<string, unknown> = { ...(value as Record<string, unknown>) };
  for (const path of paths) {
    const dotIndex = path.indexOf('.');
    if (dotIndex === -1) {
      if (!FORBIDDEN_KEYS.has(path) && Object.hasOwn(output, path)) delete output[path];
    } else {
      const head = path.slice(0, dotIndex);
      const rest = path.slice(dotIndex + 1);
      if (head && !FORBIDDEN_KEYS.has(head) && Object.hasOwn(output, head)) {
        output[head] = redactFields(output[head], [rest]);
      }
    }
  }
  return output;
}

export class Executor {
  constructor(private readonly grantbound: Grantbound) {}
  prepare(request: { subject: Subject; capability: string; input: unknown; scope?: Record<string, unknown>; purpose?: string; context: Record<string, unknown> }) { return this.grantbound.prepare(request); }
  execute(request: ExecutionRequest) { return this.grantbound.execute(request); }
  async executePrepared(prepared: Awaited<ReturnType<Grantbound['prepare']>>, confirmation?: { inputHash: string; confirmedBy: string }) {
    return this.grantbound.execute({ ...prepared.request, confirmation });
  }
}

export function createComponents(grantbound: Grantbound) {
  return { registry: new CapabilityRegistry(grantbound), policy: new PolicyEngine(grantbound.policy), projector: new Projector(grantbound), executor: new Executor(grantbound) };
}

function validateShape(value: unknown, schema: Record<string, unknown>, path = '$'): string[] {
  const errors: string[] = [];
  if (schema.type === 'object' && (!value || typeof value !== 'object' || Array.isArray(value))) return [`${path}: expected object`];
  if (Array.isArray(schema.required) && value && typeof value === 'object' && !Array.isArray(value)) {
    for (const key of schema.required as string[]) {
      if (!Object.hasOwn(value as object, key)) errors.push(`${path}.${key}: required`);
    }
  }
  return errors;
}
