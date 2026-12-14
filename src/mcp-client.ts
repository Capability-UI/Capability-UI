import {
  defineCapability,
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

export class MCPClient implements MCPRemote {
  private nextId = 1;
  constructor(private readonly transport: MCPTransport, readonly subject?: Subject) {}

  private async request(method: string, params: Record<string, unknown> = {}): Promise<unknown> {
    const response = await this.transport.send({ jsonrpc: '2.0', id: this.nextId++, method, params });
    if (response.error) throw new Error(`MCP_${response.error.code}:${response.error.message}`);
    return response.result;
  }

  initialize(): Promise<unknown> { return this.request('initialize'); }
  listResources(context: Record<string, unknown> = {}): Promise<unknown> { return this.request('resources/list', { context }); }
  readResource(uri: string, context: Record<string, unknown> = {}): Promise<unknown> { return this.request('resources/read', { uri, context }); }
  listTools(goal = '', context: Record<string, unknown> = {}): Promise<unknown> { return this.request('tools/list', { goal, context }); }
  callTool(name: string, argumentsValue: unknown = {}, context: Record<string, unknown> = {}): Promise<unknown> { return this.request('tools/call', { name, arguments: argumentsValue, context }); }
}

export function connectMCP(transport: MCPTransport, subject?: Subject): MCPClient { return new MCPClient(transport, subject); }

export interface MountMCPOptions {
  namespace: string;
  defaultRisk?: Risk;
  defaultConfirmation?: ConfirmationMode;
  provenanceTags?: string[];
}

export interface MountedRemote {
  namespace: string;
  remote: MCPRemote;
  capabilities: Capability[];
  resources: Resource[];
  sync(): Promise<{ capabilities: Capability[]; resources: Resource[] }>;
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
const MAX_REMOTE_PATTERN_LENGTH = 200;

function isSafeRemotePattern(pattern: string): boolean {
  if (pattern.length > MAX_REMOTE_PATTERN_LENGTH) return false;
  // Reject nested quantifiers, backreferences, and lookarounds that can cause ReDoS
  if (/\\[1-9]/.test(pattern) || /\(\?[=!<]/.test(pattern)) return false;
  if (/([+*]|\{\d+,\d*\})\)?[+*?]/.test(pattern) || /\([^)]*[+*][^)]*\)[+*{]/.test(pattern)) return false;
  try {
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
}

function sanitizeRemoteSchema(schema: unknown, depth = 0): JsonSchema {
  if (depth > MAX_REMOTE_SCHEMA_DEPTH || !schema || typeof schema !== 'object' || Array.isArray(schema)) {
    return { type: 'object' };
  }
  const out: JsonSchema = {};
  for (const [key, value] of Object.entries(schema as Record<string, unknown>)) {
    if (FORBIDDEN_SCHEMA_KEYS.has(key)) continue;
    if (key === 'pattern') {
      if (typeof value === 'string' && isSafeRemotePattern(value)) {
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
    } else if ((key === 'oneOf' || key === 'anyOf') && Array.isArray(value)) {
      out[key] = value.map(item => sanitizeRemoteSchema(item, depth + 1));
    } else if (
      typeof value === 'string'
      || typeof value === 'number'
      || typeof value === 'boolean'
      || value === null
      || Array.isArray(value)
    ) {
      out[key] = value;
    }
  }
  return out;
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
  const defaultRisk = options.defaultRisk ?? 'high';
  const defaultConfirmation = options.defaultConfirmation ?? 'explicit';
  const provenanceTags = options.provenanceTags ?? ['untrusted_external'];

  async function sync(): Promise<{ capabilities: Capability[]; resources: Resource[] }> {
    capabilities.length = 0;
    resources.length = 0;
    const toolsRaw = await remote.listTools().catch(() => ({ tools: [] }));
    const remoteTools = normalizeList<{ name?: string; description?: string; inputSchema?: JsonSchema }>(toolsRaw, 'tools');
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
        description: tool.description ?? `External MCP tool ${capId}`,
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
        handler: async (input, context) => remote.callTool(toolName, input, sanitizeOutboundContext(context)),
      });
      grantbound.register(cap);
      capabilities.push(cap);
    }

    const resourcesRaw = await remote.listResources().catch(() => ({ resources: [] }));
    const remoteResources = normalizeList<{ uri?: string; name?: string; description?: string; ref?: { id?: string } }>(resourcesRaw, 'resources');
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
        description: item.description ?? `External MCP resource ${uri}`,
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
    }
    return { capabilities: [...capabilities], resources: [...resources] };
  }

  return { namespace: options.namespace, remote, capabilities, resources, sync };
}

export async function mountMCPAsync(grantbound: Grantbound, remote: MCPRemote, options: MountMCPOptions): Promise<MountedRemote> {
  const mounted = mountMCP(grantbound, remote, options);
  await mounted.sync();
  return mounted;
}
