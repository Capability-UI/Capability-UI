import { createMCPServer, subject, type Grantbound, type MCPRequest, type Subject } from '@grantbound/core';
import { stdin, stdout } from 'node:process';

const MAX_MESSAGE_BYTES = 1_000_000;
const MAX_BUFFER_BYTES = 2_000_000;

function parseMessages(buffer: Buffer): { messages: MCPRequest[]; rest: Buffer } {
  const messages: MCPRequest[] = [];
  let rest: Buffer = buffer;
  while (true) {
    const headerEnd = rest.indexOf('\r\n\r\n');
    if (headerEnd === -1) break;
    const header = rest.subarray(0, headerEnd).toString('utf8');
    const match = /Content-Length:\s*(\d+)/i.exec(header);
    if (!match?.[1]) {
      rest = rest.subarray(headerEnd + 4) as Buffer;
      continue;
    }
    const length = Number(match[1]);
    if (!Number.isSafeInteger(length) || length < 0 || length > MAX_MESSAGE_BYTES) {
      rest = Buffer.alloc(0);
      break;
    }
    const bodyStart = headerEnd + 4;
    if (rest.length < bodyStart + length) break;
    const body = rest.subarray(bodyStart, bodyStart + length).toString('utf8');
    rest = rest.subarray(bodyStart + length) as Buffer;
    try {
      const parsed = JSON.parse(body) as MCPRequest;
      if (parsed && typeof parsed === 'object') messages.push(parsed);
    } catch {
      // Ignore malformed JSON-RPC frame instead of crashing stdio server
    }
  }
  return { messages, rest };
}

function writeMessage(message: unknown): void {
  const body = Buffer.from(JSON.stringify(message), 'utf8');
  stdout.write(`Content-Length: ${body.length}\r\n\r\n`);
  stdout.write(body);
}

export function runMcpStdio(options: {
  grantbound: Grantbound;
  name: string;
  resolveSubject: (request: MCPRequest) => Subject;
}): void {
  const server = createMCPServer({
    grantbound: options.grantbound,
    name: options.name,
    authenticate: request => options.resolveSubject(request),
  });
  let buffer: Buffer = Buffer.alloc(0);
  stdin.on('data', chunk => {
    const incoming = chunk as Buffer;
    if (buffer.length + incoming.length > MAX_BUFFER_BYTES) {
      buffer = Buffer.alloc(0);
      return;
    }
    buffer = Buffer.concat([buffer, incoming]) as Buffer;
    const parsed = parseMessages(buffer);
    buffer = parsed.rest;
    for (const request of parsed.messages) {
      void server.handle(request).then(response => {
        if (request.id !== undefined) writeMessage(response);
      });
    }
  });
}

export function subjectFromRequest(request: MCPRequest, fallback: Subject, allowed: Map<string, Subject>): Subject {
  const params = request.params ?? {};
  if (typeof params.subjectId !== 'string' || !params.subjectId.trim()) return fallback;
  const id = params.subjectId.trim();
  // Never inherit fallback attributes or authenticated status for an unknown subjectId.
  return allowed.get(id) ?? subject(id, {}, false);
}
