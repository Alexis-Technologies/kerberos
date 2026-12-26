import { expectAssignable, expectType } from 'tsd';
import {
  Effect,
  Kerberos,
  type KerberosDerivedRoles,
  type KerberosPolicy,
  type PlanExpressionOperand,
  type PlanFilter,
  type PlanResourcesResponse,
} from '../../index.js';
import { createCacheReader, createPolicyCache } from '../../caching.js';
import { createSafeExprCodec } from '../../codec.js';
import { createLogger } from '../../logging.js';
import { PlanKind, expandRelationOperands, planner } from '../../planning.js';
import { createTelemetry, type KerberosTelemetryApi, type KerberosTelemetryOptions } from '../../telemetry.js';

const policy = {
  resourcePolicy: {
    version: 'default',
    resource: 'report_manager_global_settings',
    importDerivedRoles: ['report_manager_roles'],
    rules: [
      {
        actions: ['read', 'update'],
        effect: Effect.Allow,
        derivedRoles: ['SYSTEM_TENANT_ADMIN'],
      },
    ],
  },
} as const;

// Must compile without assertion:
const _policyCheck: KerberosPolicy = policy;

const derivedRoles = {
  name: 'report_manager_roles',
  definitions: [
    {
      name: 'ADMIN',
      parentRoles: ['admin'],
      condition: { match: () => true },
    },
  ],
} as const;

// Must compile without `as unknown as`:
const _derivedCheck: KerberosDerivedRoles = derivedRoles;

new Kerberos([policy], [derivedRoles]);

// Backward compatibility: mutable policy objects without `as const`
const mutablePolicy: KerberosPolicy = {
  resourcePolicy: {
    version: 'default',
    resource: 'expense',
    rules: [
      {
        actions: ['view'],
        effect: Effect.Allow,
        roles: ['USER'],
      },
    ],
  },
};

const mutableDerivedRoles: KerberosDerivedRoles = {
  name: 'common_roles',
  definitions: [
    {
      name: 'ADMIN',
      parentRoles: ['admin'],
      condition: { match: () => true },
    },
  ],
};

new Kerberos([mutablePolicy], [mutableDerivedRoles]);

// telemetry option accepts the api-module shape and the instances shape
declare const otelApi: KerberosTelemetryApi;
const telemetryApiMode: KerberosTelemetryOptions = { api: otelApi, includeIdentity: false };
const telemetryInstancesMode: KerberosTelemetryOptions = {
  tracer: { startSpan: (name: string) => ({ end: () => {} }) },
  meter: {
    createCounter: () => ({ add: () => {} }),
    createHistogram: () => ({ record: () => {} }),
  },
};
new Kerberos([mutablePolicy], [mutableDerivedRoles], { telemetry: createTelemetry(telemetryApiMode) });
new Kerberos([mutablePolicy], [mutableDerivedRoles], { telemetry: createTelemetry(telemetryInstancesMode) });

// The parts are opaque: only what a subpath made fits its option.
declare const jsep: (expr: string) => unknown;
declare const store: Map<string, unknown>;
const codec = createSafeExprCodec({ jsep });
new Kerberos([mutablePolicy], [mutableDerivedRoles], {
  planner,
  logger: createLogger(),
  cache: createPolicyCache(store, {
    codec,
    keyPrefix: 'authz:',
    onCorruptPolicy: 'last-valid',
    retry: { timeoutMs: 200, onExhausted: 'miss', breaker: { threshold: 3, resetMs: 1000 } },
  }),
});
new Kerberos([], [], { logger: createLogger(console) });
new Kerberos([], [], { logger: false });
// @ts-expect-error — a raw logger.
new Kerberos([], [], { logger: console });
// @ts-expect-error — `logger: true` of 4.x.
new Kerberos([], [], { logger: true });
// @ts-expect-error — the raw api module.
new Kerberos([], [], { telemetry: telemetryApiMode });
// @ts-expect-error — a raw store.
new Kerberos([], [], { cache: store });
// @ts-expect-error — the cache part of a relation resolver.
new Kerberos([], [], { cache: createCacheReader(store) });
// @ts-expect-error — the modes are a closed set.
createPolicyCache(store, { onCorruptPolicy: 'ignore' });
// @ts-expect-error — unknown breaker options are rejected.
createPolicyCache(store, { retry: { breaker: { limit: 3 } } });
// @ts-expect-error — a codec is an object with deserialize(), not jsep itself.
createPolicyCache(store, { codec: { jsep } });
// @ts-expect-error — tuples have no degraded mode.
createCacheReader(store, { onExhausted: 'miss' });

// isAllowed accepts optional reqId
declare const kerberos: Kerberos;
kerberos.isAllowed({
  reqId: 'correlation-id',
  principal: { id: 'user1', roles: ['USER'] },
  action: 'read',
  resource: { id: 'doc1', kind: 'document' },
});

// planResources: kind-level resource (no id), single action or actions[]
expectType<Promise<PlanResourcesResponse>>(
  kerberos.planResources({
    principal: { id: 'user1', roles: ['USER'] },
    resource: { kind: 'document', attr: { status: 'OPEN' } },
    action: 'read',
    includeMeta: true,
  }),
);
kerberos.planResources({
  principal: { id: 'user1', roles: ['USER'] },
  resource: { kind: 'document' },
  actions: ['read', 'edit'],
});

declare const planResponse: PlanResourcesResponse;
expectType<PlanFilter>(planResponse.filter);
expectType<PlanKind>(planResponse.filter.kind);
expectAssignable<PlanKind>(PlanKind.AlwaysAllowed);
expectType<'KIND_CONDITIONAL'>(PlanKind.Conditional);
// PlanKind/Effect are const objects, not `enum`s — the raw wire strings that a
// serialized plan or a JSON policy actually carries stay assignable.
expectAssignable<PlanKind>('KIND_ALWAYS_DENIED');
expectAssignable<Effect>('EFFECT_ALLOW');
// The operand union accepts nested expressions, variables and literals.
const conditionalOperand: PlanExpressionOperand = {
  expression: {
    operator: 'eq',
    operands: [{ variable: 'request.resource.attr.status' }, { value: 'OPEN' }],
  },
};
void conditionalOperand;

expectType<Promise<PlanResourcesResponse>>(expandRelationOperands(planResponse, async () => ['id1']));
expectType<Promise<PlanResourcesResponse>>(expandRelationOperands(planResponse, () => new Set(['id1'])));

// Lifecycle hooks: typed, discriminated context; events: typed, chainable.
import {
  KerberosHookError,
  type KerberosDecisionEvent,
  type KerberosHookContext,
  type KerberosHooks,
  type KerberosRequestSummary,
  type KerberosResourceHookInfo,
  type KerberosResourceHookResult,
} from '../../index.js';

const hooks: KerberosHooks = {
  beforeRequest(ctx) {
    expectType<KerberosHookContext>(ctx);
    expectType<string>(ctx.callId);
    expectType<boolean>(ctx.enriched);
    if (ctx.reqKind === 'IsAllowed') expectType<string>(ctx.args.action);
    if (ctx.reqKind === 'CheckResources') expectType<number>(ctx.args.resources.length);
    if (ctx.reqKind === 'PlanResources') expectType<'PlanResources'>(ctx.reqKind);
    // Enrichment: a replacement arguments object may be returned (sync or async).
    if (ctx.reqKind === 'IsAllowed') return { ...ctx.args, principal: { id: 'x', roles: ['USER'] } };
    return undefined;
  },
  async afterRequest(ctx, summary, { signal }) {
    expectType<AbortSignal>(signal);
    expectType<KerberosRequestSummary>(summary);
    expectType<boolean>(summary.success);
    expectType<true | undefined>(summary.failClosed);
    expectType<true | undefined>(summary.enriched);
  },
  beforeResource(ctx, info) {
    expectType<KerberosResourceHookInfo>(info);
    expectType<number>(info.index);
  },
  afterResource(ctx, info, result) {
    expectType<KerberosResourceHookResult>(result);
    expectType<Effect>(result.actions.view);
    expectType<'evaluation-error' | undefined>(result.reason);
  },
  onError(error, ctx) {
    expectType<unknown>(error);
    expectType<string>(ctx.callId);
  },
};
const hookedEngine = new Kerberos([mutablePolicy], [mutableDerivedRoles], {
  hooks,
  hooksTimeoutMs: 500,
  maxListeners: 0,
  relations: {
    check: async (args, opts) => {
      expectType<AbortSignal | undefined>(opts?.signal);
      return false;
    },
  },
});
// @ts-expect-error — unknown hook names are rejected.
new Kerberos([mutablePolicy], [mutableDerivedRoles], { hooks: { beforeAll() {} } });
// @ts-expect-error — ctx is frozen: args is read-only.
new Kerberos([mutablePolicy], [mutableDerivedRoles], { hooks: { beforeRequest: (ctx) => void (ctx.args = ctx.args) } });

expectType<Kerberos>(
  hookedEngine
    .on('decision', (event) => {
      expectType<KerberosDecisionEvent>(event);
      expectType<string>(event.callId);
      expectType<Record<string, Effect>>(event.actions);
    })
    .once('request:end', (event) => {
      expectType<boolean>(event.success);
      expectType<true | undefined>(event.enriched);
    })
    .off('plan', () => {})
    .removeAllListeners('cache:hit')
    .removeAllListeners(),
);
expectType<number>(hookedEngine.listenerCount('decision'));
// @ts-expect-error — a typo'd event name is a type error, not an untyped listener.
hookedEngine.on('decisions', () => {});
// @ts-expect-error — listeners must be functions.
hookedEngine.on('decision', 'nope');

const hookError = new KerberosHookError('x');
expectType<'ALX_ERR_HOOK_FAILED' | 'ALX_ERR_HOOK_TIMEOUT'>(hookError.code);
expectType<'KerberosHookError'>(hookError.name);
expectType<'beforeRequest' | 'afterRequest' | 'beforeResource' | 'afterResource' | 'onError' | null>(hookError.hook);
expectType<boolean>(hookError.timedOut);
