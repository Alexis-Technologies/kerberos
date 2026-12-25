import type { AttributeValidationError, Effect, KerberosDecisionReason, KerberosLoggerPart, KerberosResolutionTraceEntry } from './index.js';

export type KerberosAuditLogEntry = {
  callId?: string;
  reqId?: string;
  timestamp: string;
  reqKind: string;
  principalId: string;
  principalScope?: string;
  principalPolicyVersion?: string;
  resourceKind: string;
  resourceId: string;
  resourceScope?: string;
  resourcePolicyVersion?: string;
  action: string;
  effect: Effect | boolean | string;
  outputs: unknown[];
  meta?: {
    actions: Record<string, {
      matchedPolicy?: string;
      matchedRule?: string;
      matchedScope?: string;
      reason?: KerberosDecisionReason;
      /** Error class name for `'evaluation-error'` fail-closed denials. */
      errorName?: string;
      /** The `ALX_ERR_*` code of that error — what alerts should match. */
      errorCode?: string;
    }>;
    /**
     * Every active imported derived role. Relation-backed roles are listed
     * only when a rule of the requested actions references them (only those
     * are resolved).
     */
    effectiveDerivedRoles: string[];
    resolution?: KerberosResolutionTraceEntry[];
  } | Record<string, unknown>;
};

export type KerberosMethodLogEntry = {
  event: string;
  reqKind: string;
  callId?: string;
  reqId?: string;
  duration?: number;
  errorName?: string;
  errorCode?: string;
  errorMessage?: string;
  stack?: string;
};
export type KerberosConsoleLogger = {
  group?(label?: string): void;
  log?(message?: unknown, ...args: unknown[]): void;
  table?(tabularData?: unknown, properties?: ReadonlyArray<string>): void;
  debug?(message?: unknown, ...args: unknown[]): void;
  error?(message?: unknown, ...args: unknown[]): void;
  groupEnd?(): void;
};
export type KerberosStructuredLogger = {
  child?(bindings: Record<string, unknown>): KerberosStructuredLogger;
  info?(entry: KerberosAuditLogEntry | KerberosMethodLogEntry, message?: string, ...args: unknown[]): void;
  debug?(entry: KerberosAuditLogEntry | KerberosMethodLogEntry, message?: string, ...args: unknown[]): void;
  error?(entry: KerberosAuditLogEntry | KerberosMethodLogEntry, message?: string, ...args: unknown[]): void;
};
export type KerberosLogger = KerberosConsoleLogger | KerberosStructuredLogger;

/**
 * The audit log and the diagnostics of an engine or a relation resolver, as its
 * `logger` option. A structured logger (Pino, winston, anything with `info()`
 * or `debug()`) gets one entry per evaluated action; a console-like one gets a
 * table. Without an argument it writes to `console`.
 *
 * ```ts
 * import pino from 'pino';
 * import { createLogger } from '@alexify/kerberos/logging';
 *
 * const kerberos = new Kerberos(policies, derivedRoles, { logger: createLogger(pino()) });
 * ```
 */
export function createLogger(logger?: KerberosLogger): KerberosLoggerPart;
