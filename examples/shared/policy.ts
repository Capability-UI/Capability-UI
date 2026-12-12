import type { Grantbound, Operation, Obligation, PrincipalSelector } from '@grantbound/core';

const DATA_OPS: Operation[] = ['discover', 'inspect', 'read'];
const ACTION_OPS: Operation[] = ['execute'];

export function allowPrincipal(
  grantbound: Grantbound,
  options: {
    id: string;
    principal: PrincipalSelector;
    resourceId: string;
    operations: Operation[];
    priority?: number;
    obligations?: Obligation[];
    scope?: Record<string, unknown>;
  },
): void {
  for (const operation of options.operations) {
    grantbound.policy.allow({
      id: `${options.id}:${operation}`,
      principal: options.principal,
      operation,
      resource: { id: options.resourceId },
      priority: options.priority ?? 10,
      obligations: options.obligations,
      scope: options.scope,
    });
  }
}

export function allowDataRead(
  grantbound: Grantbound,
  options: {
    id: string;
    principal: PrincipalSelector;
    resourceId: string;
    priority?: number;
    obligations?: Obligation[];
  },
): void {
  allowPrincipal(grantbound, { ...options, operations: DATA_OPS });
}

export function allowExecute(
  grantbound: Grantbound,
  options: {
    id: string;
    principal: PrincipalSelector;
    resourceId: string;
    operation?: Operation;
    priority?: number;
    obligations?: Obligation[];
  },
): void {
  allowPrincipal(grantbound, { ...options, operations: [options.operation ?? ACTION_OPS[0]!] });
}

export function allowDelegate(
  grantbound: Grantbound,
  options: { id: string; principal: PrincipalSelector; resourceId: string; priority?: number },
): void {
  allowPrincipal(grantbound, { ...options, operations: ['delegate'] });
}
