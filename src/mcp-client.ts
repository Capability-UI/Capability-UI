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
      if (!tool.name) continue;
      const toolName = tool.name;
      const cap = defineCapability({
        id: `${options.namespace}.${toolName}`,
        operation: 'execute',
        version: '1.0',
        sensitivity: 'confidential',
        description: tool.description ?? `External MCP tool ${options.namespace}.${toolName}`,
        schema: { type: 'object' },
        inputSchema: tool.inputSchema ?? { type: 'object' },
        outputSchema: { type: 'object' },
        sideEffects: ['external_mcp'],
        risk: defaultRisk,
        confirmation: defaultConfirmation,
        idempotency: 'none',
        reversibility: 'irreversible',
        provenanceTags,
        uiHints: { group: `mcp:${options.namespace}`, previewFormat: 'json' },
        handler: async (input, context) => remote.callTool(toolName, input, context as Record<string, unknown>),
      });
      grantbound.register(cap);
      capabilities.push(cap);
    }

    const resourcesRaw = await remote.listResources().catch(() => ({ resources: [] }));
    const remoteResources = normalizeList<{ uri?: string; name?: string; description?: string; ref?: { id?: string } }>(resourcesRaw, 'resources');
    for (const item of remoteResources) {
      const uri = item.uri ?? item.ref?.id ?? item.name;
      if (!uri) continue;
      const res: Resource = {
        id: `${options.namespace}:${uri}`,
        type: 'data',
        version: '1.0',
        sensitivity: 'confidential',
        description: item.description ?? `External MCP resource ${uri}`,
        schema: { type: 'object' },
        provenanceTags,
        read: async ({ context }) => {
          const result = await remote.readResource(uri, context as Record<string, unknown>);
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
