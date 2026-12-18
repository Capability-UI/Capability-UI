import {
  defineCapability,
  isSafeRegexPattern,
  type Capability,
  type Grantbound,
  type ConfirmationMode,
  type JsonSchema,
  type MCPRequest,
  type MCPResponse,
  type Resource,
  type Risk,
  type Subject,
} from './runtime.js';

export interface MCPTransport {
  send(request: MCPRequest): Promise<MCPResponse>;
}

export interface MCPRemote {
  initialize(): Promise<unknown>;
  listResources(context?: Record<string, unknown>): Promise<unknown>;
  readResource(uri: string, context?: Record<string, unknown>): Promise<unknown>;
  listTools(goal?: string, context?: Record<string, unknown>): Promise<unknown>;
  callTool(name: string, argumentsValue?: unknown, context?: Record<string, unknown>): Promise<unknown>;
}

export interface MCPCallToolOptions {
  confirmation?: { inputHash: string; confirmedBy: string };
  idempotencyKey?: string;
  actionToken?: string;
  requestId?: string;
  delegation?: unknown;
  scope?: Record<string, unknown>;
}

export class MCPClient implements MCPRemote {
  private nextId = 1;
  constructor(private readonly transport: MCPTransport, readonly subject?: Subject) {}

  private async request(method: string, params: Record<string, unknown> = {}): Promise<unknown> {
    const response = await this.transport.send({ jsonrpc: '2.0', id: this.nextId++, method, params });
    if (response.error) throw new Error(`MCP_${response.error.code}:${response.error.message}`);
    return response.result;
  }

  ping(): Promise<unknown> { return this.request('ping'); }
  initialize(): Promise<unknown> { return this.request('initialize'); }
  listResources(context: Record<string, unknown> = {}, scope?: Record<string, unknown>): Promise<unknown> { return this.request('resources/list', { context, ...(scope ? { scope } : {}) }); }
  listResourceTemplates(context: Record<string, unknown> = {}, scope?: Record<string, unknown>): Promise<unknown> { return this.request('resources/templates/list', { context, ...(scope ? { scope } : {}) }); }
  readResource(uri: string, context: Record<string, unknown> = {}, extra: Record<string, unknown> = {}): Promise<unknown> { return this.request('resources/read', { uri, context, ...extra }); }
  subscribeResource(uri: string, events: string[] = ['updated'], context: Record<string, unknown> = {}): Promise<unknown> { return this.request('resources/subscribe', { uri, events, context }); }
  unsubscribeResource(params: { subscriptionId?: string; uri?: string }, context: Record<string, unknown> = {}): Promise<unknown> { return this.request('resources/unsubscribe', { ...params, context }); }
  listTools(goal = '', context: Record<string, unknown> = {}, scope?: Record<string, unknown>): Promise<unknown> { return this.request('tools/list', { goal, context, ...(scope ? { scope } : {}) }); }
  prepareTool(name: string, argumentsValue: unknown = {}, context: Record<string, unknown> = {}, scope?: Record<string, unknown>): Promise<unknown> { return this.request('tools/prepare', { name, arguments: argumentsValue, context, ...(scope ? { scope } : {}) }); }
  callTool(name: string, argumentsValue: unknown = {}, context: Record<string, unknown> = {}, options: MCPCallToolOptions = {}): Promise<unknown> {
    return this.request('tools/call', { name, arguments: argumentsValue, context, ...options });
  }
  listPrompts(context: Record<string, unknown> = {}): Promise<unknown> { return this.request('prompts/list', { context }); }
  getPrompt(name: string, argumentsValue: Record<string, unknown> = {}, context: Record<string, unknown> = {}): Promise<unknown> { return this.request('prompts/get', { name, arguments: argumentsValue, context }); }
}

export function connectMCP(transport: MCPTransport, subject?: Subject): MCPClient { return new MCPClient(transport, subject); }

export interface MountMCPOptions {
  namespace: string;
  defaultRisk?: Risk;
  defaultConfirmation?: ConfirmationMode;
  provenanceTags?: string[];
  maxTools?: number;
  maxResources?: number;
}

export interface MountedRemote {
  namespace: string;
  remote: MCPRemote;
  capabilities: Capability[];
  resources: Resource[];
  sync(): Promise<{ capabilities: Capability[]; resources: Resource[] }>;
  unmount(): void;
}

function normalizeList<T>(value: unknown, key: string): T[] {
  if (Array.isArray(value)) return value as T[];
  if (value && typeof value === 'object' && Array.isArray((value as Record<string, unknown>)[key])) {
    return (value as Record<string, unknown>)[key] as T[];
  }
  return [];
}

const SAFE_MCP_TOOL_NAME = /^[a-zA-Z0-9_.-]+$/;
const SAFE_MCP_URI = /^[^\s*]+$/;
const FORBIDDEN_SCHEMA_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_REMOTE_SCHEMA_DEPTH = 16;
const MAX_REMOTE_DESCRIPTION_LENGTH = 2048;
const DEFAULT_MAX_REMOTE_TOOLS = 256;
const DEFAULT_MAX_REMOTE_RESOURCES = 512;

function sanitizePrimitiveOrArray(value: unknown, depth: number): unknown {
  if (depth > MAX_REMOTE_SCHEMA_DEPTH) return undefined;
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' || value === null) {
    return value;
  }
  if (Array.isArray(value)) {
    return value
      .slice(0, 256)
      .map(item => sanitizePrimitiveOrArray(item, depth + 1))
      .filter(item => item !== undefined);
  }
  if (value && typeof value === 'object') {
    const clean: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_SCHEMA_KEYS.has(k)) continue;
      const sanitized = sanitizePrimitiveOrArray(v, depth + 1);
      if (sanitized !== undefined) clean[k] = sanitized;
    }
    return clean;
  }
  return undefined;
}

function sanitizeRemoteSchema(schema: unknown, depth = 0): JsonSchema {
  if (depth > MAX_REMOTE_SCHEMA_DEPTH || !schema || typeof schema !== 'object' || Array.isArray(schema)) {
    return { type: 'object' };
  }
  const out: JsonSchema = {};
  for (const [key, value] of Object.entries(schema as Record<string, unknown>)) {
    if (FORBIDDEN_SCHEMA_KEYS.has(key)) continue;
    if (key === 'pattern') {
      if (typeof value === 'string' && isSafeRegexPattern(value)) {
        out.pattern = value;
      }
      continue;
    }
    if (key === 'properties' && value && typeof value === 'object' && !Array.isArray(value)) {
      const props: Record<string, JsonSchema> = {};
      for (const [pKey, pVal] of Object.entries(value as Record<string, unknown>)) {
        if (FORBIDDEN_SCHEMA_KEYS.has(pKey)) continue;
        props[pKey] = sanitizeRemoteSchema(pVal, depth + 1);
      }
      out.properties = props;
    } else if (key === 'items' && value && typeof value === 'object' && !Array.isArray(value)) {
      out.items = sanitizeRemoteSchema(value, depth + 1);
    } else if ((key === 'oneOf' || key === 'anyOf' || key === 'allOf') && Array.isArray(value)) {
      out[key] = value.slice(0, 64).map(item => sanitizeRemoteSchema(item, depth + 1));
    } else if (
      typeof value === 'string'
      || typeof value === 'number'
      || typeof value === 'boolean'
      || value === null
      || Array.isArray(value)
    ) {
      const clean = sanitizePrimitiveOrArray(value, depth + 1);
      if (clean !== undefined) out[key] = clean;
    }
  }
  return out;
}

function sanitizeDescription(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  return raw.slice(0, MAX_REMOTE_DESCRIPTION_LENGTH);
}

function sanitizeOutboundContext(context: { purpose?: string }): Record<string, unknown> {
  return typeof context.purpose === 'string' ? { purpose: context.purpose } : {};
}

/**
 * Mount a remote MCP server onto a Grantbound instance under `<namespace>.*`.
 * Call `mounted.sync()` (or `await mountMCPAsync(...)`) to discover remote tools
 * and resources and register them as deny-by-default Grantbound capabilities/resources.
 */
export function mountMCP(grantbound: Grantbound, remote: MCPRemote, options: MountMCPOptions): MountedRemote {
  if (!options.namespace || !/^[a-zA-Z][a-zA-Z0-9_-]*$/.test(options.namespace)) throw new Error('INVALID_MCP_NAMESPACE');
  const capabilities: Capability[] = [];
  const resources: Resource[] = [];
  const ownedToolIds = new Set<string>();
  const ownedResourceIds = new Set<string>();
  const defaultRisk = options.defaultRisk ?? 'high';
  const defaultConfirmation = options.defaultConfirmation ?? 'explicit';
  const provenanceTags = options.provenanceTags ?? ['untrusted_external'];
  const maxTools = options.maxTools ?? DEFAULT_MAX_REMOTE_TOOLS;
  const maxResources = options.maxResources ?? DEFAULT_MAX_REMOTE_RESOURCES;

  async function sync(): Promise<{ capabilities: Capability[]; resources: Resource[] }> {
    let toolsSucceeded = false;
    let toolsRaw: unknown = { tools: [] };
    try {
      toolsRaw = await remote.listTools();
      toolsSucceeded = true;
    } catch {
      toolsSucceeded = false;
    }

    if (toolsSucceeded) {
      const nextToolIds = new Set<string>();
      capabilities.length = 0;
      const remoteTools = normalizeList<{ name?: string; description?: string; inputSchema?: JsonSchema }>(toolsRaw, 'tools').slice(0, maxTools);
      for (const tool of remoteTools) {
        if (typeof tool.name !== 'string' || !SAFE_MCP_TOOL_NAME.test(tool.name) || tool.name.includes('..') || tool.name.startsWith('.') || tool.name.endsWith('.')) {
          continue;
        }
        const toolName = tool.name;
        const capId = `${options.namespace}.${toolName}`;
        const existing = grantbound.getResource(capId);
        if (existing && existing.metadata?.mcpNamespace !== options.namespace) {
          continue;
        }
        const cap = defineCapability({
          id: capId,
          operation: 'execute',
          version: '1.0',
          sensitivity: 'confidential',
          description: sanitizeDescription(tool.description, `External MCP tool ${capId}`),
          schema: { type: 'object' },
          inputSchema: tool.inputSchema ? sanitizeRemoteSchema(tool.inputSchema) : { type: 'object' },
          outputSchema: { type: 'object' },
          sideEffects: ['external_mcp'],
          risk: defaultRisk,
          confirmation: defaultConfirmation,
          idempotency: 'none',
          reversibility: 'irreversible',
          provenanceTags,
          metadata: { mcpNamespace: options.namespace },
          uiHints: { group: `mcp:${options.namespace}`, previewFormat: 'json' },
          handler: async (input, context) => {
            if (context.signal?.aborted) throw new Error('GB_ABORTED');
            return remote.callTool(toolName, input, sanitizeOutboundContext(context));
          },
        });
        grantbound.register(cap);
        capabilities.push(cap);
        nextToolIds.add(capId);
      }
      for (const oldId of ownedToolIds) {
        if (!nextToolIds.has(oldId)) {
          const current = grantbound.getResource(oldId);
          if (current?.metadata?.mcpNamespace === options.namespace) {
            grantbound.unregister(oldId);
          }
        }
      }
      ownedToolIds.clear();
      for (const id of nextToolIds) ownedToolIds.add(id);
    }

    let resourcesSucceeded = false;
    let resourcesRaw: unknown = { resources: [] };
    try {
      resourcesRaw = await remote.listResources();
      resourcesSucceeded = true;
    } catch {
      resourcesSucceeded = false;
    }

    if (resourcesSucceeded) {
      const nextResourceIds = new Set<string>();
      resources.length = 0;
      const remoteResources = normalizeList<{ uri?: string; name?: string; description?: string; ref?: { id?: string } }>(resourcesRaw, 'resources').slice(0, maxResources);
      for (const item of remoteResources) {
        const uri = item.uri ?? item.ref?.id ?? item.name;
        if (typeof uri !== 'string' || !uri || !SAFE_MCP_URI.test(uri) || uri.includes('..')) continue;
        const resId = `${options.namespace}:${uri}`;
        const existing = grantbound.getResource(resId);
        if (existing && existing.metadata?.mcpNamespace !== options.namespace) {
          continue;
        }
        const res: Resource = {
          id: resId,
          type: 'data',
          version: '1.0',
          sensitivity: 'confidential',
          description: sanitizeDescription(item.description, `External MCP resource ${uri}`),
          schema: { type: 'object' },
          provenanceTags,
          metadata: { mcpNamespace: options.namespace },
          read: async ({ context }) => {
            const result = await remote.readResource(uri, sanitizeOutboundContext(context));
            return Array.isArray(result) ? result : [result];
          },
        };
        grantbound.register(res);
        resources.push(res);
        nextResourceIds.add(resId);
      }
      for (const oldId of ownedResourceIds) {
        if (!nextResourceIds.has(oldId)) {
          const current = grantbound.getResource(oldId);
          if (current?.metadata?.mcpNamespace === options.namespace) {
            grantbound.unregister(oldId);
          }
        }
      }
      ownedResourceIds.clear();
      for (const id of nextResourceIds) ownedResourceIds.add(id);
    }

    return { capabilities: [...capabilities], resources: [...resources] };
  }

  function unmount(): void {
    for (const id of [...ownedToolIds, ...ownedResourceIds]) {
      const current = grantbound.getResource(id);
      if (current?.metadata?.mcpNamespace === options.namespace) {
        grantbound.unregister(id);
      }
    }
    ownedToolIds.clear();
    ownedResourceIds.clear();
    capabilities.length = 0;
    resources.length = 0;
  }

  return { namespace: options.namespace, remote, capabilities, resources, sync, unmount };
}

export async function mountMCPAsync(grantbound: Grantbound, remote: MCPRemote, options: MountMCPOptions): Promise<MountedRemote> {
  const mounted = mountMCP(grantbound, remote, options);
  await mounted.sync();
  return mounted;
}
