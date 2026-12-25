const { describe, it } = require('node:test');
const assert = require('node:assert').strict;

const { Kerberos, Effect, KerberosHookError, KerberosValidationError } = require('../../src/index.js');
const { RelationResolver } = require('../../relations.js');
const { ENGINE_HOOKS, RESOLVER_HOOKS, createHookRunner } = require('../../src/hooks.js');
const { createLogger } = require('../../logging.js');
const { createCacheReader, createPolicyCache } = require('../../caching.js');
const { planner } = require('../../planning.js');

const policies = [
  {
    resourcePolicy: {
      version: 'default',
      resource: 'expense',
      rules: [{ name: 'user-view', actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
    },
  },
  {
    resourcePolicy: {
      version: 'default',
      resource: 'broken',
      rules: [
        {
          actions: ['view'],
          effect: Effect.Allow,
          roles: ['USER'],
          condition: {
            match: () => {
              throw new Error('condition boom');
            },
          },
        },
      ],
    },
  },
];

const principal = { id: 'sally', roles: ['USER'] };
const resource = { id: 'expense1', kind: 'expense' };
const brokenResource = { id: 'b1', kind: 'broken' };

const recorder = (overrides = {}) => {
  const calls = [];
  const hooks = {};
  for (const name of ENGINE_HOOKS) {
    hooks[name] = (...args) => {
      calls.push([name, ...args]);
      if (overrides[name]) return overrides[name](...args);
      return undefined;
    };
  }
  return { calls, hooks, names: () => calls.map((call) => call[0]) };
};

const engine = (hooks, options = {}) => {
  return new Kerberos(policies, [], { planner, hooks, getCallId: () => 'call-hooks', ...options });
};

const withPatchedWarn = async (callback) => {
  const warnings = [];
  const originalWarn = console.warn;
  console.warn = (message) => warnings.push(message);
  try {
    await callback(warnings);
  } finally {
    console.warn = originalWarn;
  }
  return warnings;
};

describe('createHookRunner', () => {
  it('should return the disabled runner for null/undefined/empty/all-null hooks', async () => {
    for (const hooks of [undefined, null, {}, { beforeRequest: null, onError: undefined }]) {
      const runner = createHookRunner(hooks);
      assert.equal(runner.enabled, false);
      assert.equal(runner.hasResourceHooks, false);
      for (const name of ENGINE_HOOKS) assert.equal(runner[name](), undefined);
    }
  });

  it('should reject malformed options with a TypeError', () => {
    assert.throws(() => createHookRunner('nope'), { code: 'ALX_ERR_INVALID_OPTION', name: 'KerberosConfigError' });
    assert.throws(() => createHookRunner([]), { code: 'ALX_ERR_INVALID_OPTION', name: 'KerberosConfigError' });
    assert.throws(() => createHookRunner({ beforeAll() {} }), {
      code: 'ALX_ERR_INVALID_OPTION',
      message: /unknown hook "beforeAll"/,
    });
    assert.throws(() => createHookRunner({ beforeRequest: 42 }), {
      code: 'ALX_ERR_INVALID_OPTION',
      message: /"beforeRequest" must be a function/,
    });
    assert.throws(() => createHookRunner({ beforeResource() {} }, { allowed: RESOLVER_HOOKS }), {
      code: 'ALX_ERR_INVALID_OPTION',
      message: /unknown hook/,
    });
    assert.throws(() => new Kerberos(policies, [], { hooks: { afterEach() {} } }), {
      code: 'ALX_ERR_INVALID_OPTION',
      name: 'KerberosConfigError',
    });
  });

  it('should expose hasResourceHooks only for per-resource hooks', () => {
    assert.equal(createHookRunner({ beforeRequest() {} }).hasResourceHooks, false);
    assert.equal(createHookRunner({ afterResource() {} }).hasResourceHooks, true);
    assert.equal(createHookRunner({ beforeResource() {} }).enabled, true);
  });

  it('should wrap throwing hooks in KerberosHookError and swallow the failure-path ones', async () => {
    const swallowed = [];
    const boom = new Error('boom');
    const plainReason = 'not-an-error';
    const runner = createHookRunner(
      {
        beforeRequest() {
          throw boom;
        },
        afterRequest() {
          throw boom;
        },
        // A rejecting (non-Error) reason exercises the same swallow path.
        onError: async () => {
          // oxlint-disable-next-line no-throw-literal -- a non-Error reason exercises the String(error) branch
          throw plainReason;
        },
      },
      { onSwallowed: (error, name) => swallowed.push([name, error]) },
    );
    await assert.rejects(
      () => runner.beforeRequest({}),
      (error) =>
        error.code === 'ALX_ERR_HOOK_FAILED' &&
        error instanceof KerberosHookError &&
        error.hook === 'beforeRequest' &&
        error.cause === boom &&
        /The beforeRequest hook failed: boom/.test(error.message),
    );
    await assert.rejects(() => runner.afterRequest({}, { success: true }), {
      code: 'ALX_ERR_HOOK_FAILED',
      hook: 'afterRequest',
    });
    await runner.afterRequest({}, { success: false });
    await runner.onError(boom, {});
    // Unconfigured hooks resolve without calling anything.
    await runner.beforeResource({}, {});
    await runner.afterResource({}, {}, {});
    assert.deepEqual(swallowed, [
      ['afterRequest', boom],
      ['onError', 'not-an-error'],
    ]);
  });

  it('should keep swallowing when onSwallowed itself throws, and format non-Error causes', async () => {
    const plainReason = 'plain string';
    const runner = createHookRunner(
      {
        onError() {
          throw new Error('x');
        },
        beforeRequest: async () => {
          // oxlint-disable-next-line no-throw-literal -- a non-Error reason exercises the String(error) branch
          throw plainReason;
        },
      },
      {
        onSwallowed() {
          throw new Error('reporter down');
        },
      },
    );
    await runner.onError(new Error('original'), {});
    await assert.rejects(() => runner.beforeRequest({}), {
      code: 'ALX_ERR_HOOK_FAILED',
      message: /The beforeRequest hook failed: plain string/,
    });
    // No onSwallowed at all is fine too.
    await createHookRunner({
      onError() {
        throw new Error('x');
      },
    }).onError(new Error('original'), {});
  });
});

describe('engine hooks — order and context', () => {
  it('should run beforeRequest → beforeResource → afterResource → afterRequest with a shared ctx in isAllowed', async () => {
    const { calls, hooks, names } = recorder();
    const kerberos = engine(hooks);

    assert.equal(await kerberos.isAllowed({ principal, action: 'view', resource, reqId: 'r1' }), true);
    assert.deepEqual(names(), ['beforeRequest', 'beforeResource', 'afterResource', 'afterRequest']);

    const [, ctx] = calls[0];
    assert.equal(ctx.reqKind, 'IsAllowed');
    assert.equal(ctx.callId, 'call-hooks');
    assert.equal(ctx.reqId, 'r1');
    assert.equal(ctx.args.principal.id, 'sally');
    assert.equal(ctx.args.action, 'view');
    for (const call of calls) assert.equal(call[1] === ctx || call[2] === ctx, true, 'ctx object is shared');

    const [, , info] = calls[1];
    assert.deepEqual(info, { index: 0, total: 1, resource: ctx.args.resource, actions: ['view'] });
    const [, , , result] = calls[2];
    assert.deepEqual(result.actions, { view: Effect.Allow });
    assert.deepEqual(result.outputs, []);
    assert.ok(result.meta);
    const [, , summary] = calls[3];
    assert.equal(summary.success, true);
    assert.equal(typeof summary.durationMs, 'number');
    assert.equal('error' in summary, false);
  });

  it('should run one beforeResource/afterResource pair per resource, with canonical EFFECT_* results, in checkResources', async () => {
    const { calls, hooks, names } = recorder();
    const kerberos = engine(hooks);

    const response = await kerberos.checkResources(
      {
        principal,
        resources: [
          { resource, actions: ['view'] },
          { resource: { id: 'expense2', kind: 'expense' }, actions: ['view', 'delete'] },
        ],
      },
      true,
    );
    assert.deepEqual(response.results[1].actions, { view: true, delete: false });
    assert.deepEqual(names(), [
      'beforeRequest',
      'beforeResource',
      'beforeResource',
      'afterResource',
      'afterResource',
      'afterRequest',
    ]);
    const infos = calls.filter((call) => call[0] === 'beforeResource').map((call) => call[2]);
    assert.deepEqual(
      infos.map((info) => [info.index, info.total, info.resource.id, info.actions]),
      [
        [0, 2, 'expense1', ['view']],
        [1, 2, 'expense2', ['view', 'delete']],
      ],
    );
    const results = calls.filter((call) => call[0] === 'afterResource').map((call) => call[3].actions);
    assert.deepEqual(results, [{ view: Effect.Allow }, { view: Effect.Allow, delete: Effect.Deny }]);
    assert.equal(calls.filter((call) => call[0] === 'afterRequest').length, 1);
  });

  it('should run request-level hooks only in planResources', async () => {
    const { calls, hooks, names } = recorder();
    const kerberos = engine(hooks);
    const plan = await kerberos.planResources({ principal, resource: { kind: 'expense' }, action: 'view' });
    assert.equal(plan.filter.kind, 'KIND_ALWAYS_ALLOWED');
    assert.deepEqual(names(), ['beforeRequest', 'afterRequest']);
    assert.equal(calls[0][1].reqKind, 'PlanResources');
    assert.equal(calls[0][1].args.action, 'view');
  });

  it('should hand hooks the arguments of the caller', async () => {
    const { calls, hooks } = recorder();
    const args = { principal, action: 'view', resource };
    await engine(hooks).isAllowed(args);
    assert.equal(calls[0][1].args, args);
  });

  it('should fire no hook at all for malformed arguments (KerberosValidationError)', async () => {
    const { calls, hooks } = recorder();
    const kerberos = engine(hooks, { onError: 'deny' });
    await assert.rejects(() => kerberos.isAllowed({ principal }), {
      code: 'ALX_ERR_VALIDATION',
      name: 'KerberosValidationError',
    });
    await assert.rejects(() => kerberos.checkResources({ principal }), {
      code: 'ALX_ERR_VALIDATION',
      name: 'KerberosValidationError',
    });
    await assert.rejects(() => kerberos.planResources({ principal, resource: { kind: 'expense' }, actions: [] }), {
      code: 'ALX_ERR_VALIDATION',
      name: 'KerberosValidationError',
    });
    assert.deepEqual(calls, []);
  });

  it('should be inert with hooks: {} (disabled runner) and keep the request-level hooks off the resource path', async () => {
    const kerberos = engine({});
    assert.equal(await kerberos.isAllowed({ principal, action: 'view', resource }), true);
    const seen = [];
    const requestOnly = engine({ beforeRequest: () => seen.push('before') });
    assert.equal(await requestOnly.isAllowed({ principal, action: 'view', resource }), true);
    assert.deepEqual(seen, ['before']);
  });
});

describe('engine hooks — error contract', () => {
  it('should run onError, then afterRequest({ success: false, error }), on an evaluation error in throw mode', async () => {
    const { calls, hooks, names } = recorder();
    const kerberos = engine(hooks);
    await assert.rejects(() => kerberos.isAllowed({ principal, action: 'view', resource: brokenResource }), {
      code: 'ALX_ERR_CONDITION_FAILED',
      message: 'Condition failed: condition boom',
    });
    // The failed resource still reaches afterResource — with its fail-closed
    // view, marked like the decision event and the audit entry.
    assert.deepEqual(names(), ['beforeRequest', 'beforeResource', 'afterResource', 'onError', 'afterRequest']);
    const [, , , failedResult] = calls[2];
    assert.deepEqual(failedResult, {
      actions: { view: Effect.Deny },
      outputs: [],
      reason: 'evaluation-error',
      errorName: 'KerberosPolicyError',
      errorCode: 'ALX_ERR_CONDITION_FAILED',
    });
    assert.ok(Object.isFrozen(failedResult));
    const [, error, ctx] = calls[3];
    assert.equal(error.code, 'ALX_ERR_CONDITION_FAILED');
    assert.equal(error.cause.message, 'condition boom');
    assert.equal(ctx.reqKind, 'IsAllowed');
    const [, , summary] = calls[4];
    assert.equal(summary.success, false);
    assert.equal(summary.error, error);
    assert.equal('failClosed' in summary, false);
  });

  it("should give a fail-closed result and summary.failClosed on an evaluation error under onError: 'deny'", async () => {
    const { calls, hooks, names } = recorder();
    const kerberos = engine(hooks, { onError: 'deny' });
    assert.equal(await kerberos.isAllowed({ principal, action: 'view', resource: brokenResource }), false);
    assert.deepEqual(names(), ['beforeRequest', 'beforeResource', 'afterResource', 'onError', 'afterRequest']);
    const [, , summary] = calls[4];
    assert.deepEqual(
      [summary.success, summary.failClosed, summary.error.code],
      [false, true, 'ALX_ERR_CONDITION_FAILED'],
    );
  });

  it('should let a throwing beforeRequest veto the request as KerberosHookError (throw) or a fail-closed result (deny)', async () => {
    const boom = new Error('veto');
    const { calls, hooks, names } = recorder({
      beforeRequest() {
        throw boom;
      },
    });
    const throwing = engine(hooks);
    await assert.rejects(
      () => throwing.isAllowed({ principal, action: 'view', resource }),
      (error) =>
        error.code === 'ALX_ERR_HOOK_FAILED' &&
        error instanceof KerberosHookError &&
        error.hook === 'beforeRequest' &&
        error.cause === boom,
    );
    assert.deepEqual(names(), ['beforeRequest', 'onError', 'afterRequest']);
    assert.equal(calls[1][1].hook, 'beforeRequest');
    assert.equal(calls[2][2].success, false);

    calls.length = 0;
    const denying = engine(hooks, { onError: 'deny' });
    assert.equal(await denying.isAllowed({ principal, action: 'view', resource }), false);
    const batch = await denying.checkResources({ principal, resources: [{ resource, actions: ['view'] }] });
    assert.deepEqual(batch.results[0].actions, { view: Effect.Deny });
    const plan = await denying.planResources({ principal, resource: { kind: 'expense' }, action: 'view' });
    assert.equal(plan.filter.kind, 'KIND_ALWAYS_DENIED');
    assert.deepEqual(names(), [
      'beforeRequest',
      'onError',
      'afterRequest',
      'beforeRequest',
      'onError',
      'afterRequest',
      'beforeRequest',
      'onError',
      'afterRequest',
    ]);
    for (const call of calls.filter((entry) => entry[0] === 'afterRequest')) assert.equal(call[2].failClosed, true);
  });

  it('should follow onError for a throwing success-path afterRequest, without the onError hook and with one afterRequest', async () => {
    const { calls, hooks, names } = recorder({
      afterRequest() {
        throw new Error('after boom');
      },
    });
    await assert.rejects(
      () => engine(hooks).isAllowed({ principal, action: 'view', resource }),
      (error) =>
        error.code === 'ALX_ERR_HOOK_FAILED' && error instanceof KerberosHookError && error.hook === 'afterRequest',
    );
    assert.deepEqual(names(), ['beforeRequest', 'beforeResource', 'afterResource', 'afterRequest']);

    calls.length = 0;
    assert.equal(await engine(hooks, { onError: 'deny' }).isAllowed({ principal, action: 'view', resource }), false);
    assert.deepEqual(names(), ['beforeRequest', 'beforeResource', 'afterResource', 'afterRequest']);
  });

  it('should swallow a throwing afterRequest after a failed request (warned once) and never mask the cause', async () => {
    const { hooks } = recorder({
      afterRequest(ctx, summary) {
        if (!summary.success) throw new Error('cleanup boom');
      },
    });
    const kerberos = engine(hooks);
    const warnings = await withPatchedWarn(async () => {
      for (let i = 0; i < 2; i++) {
        await assert.rejects(() => kerberos.isAllowed({ principal, action: 'view', resource: brokenResource }), {
          code: 'ALX_ERR_CONDITION_FAILED',
          message: 'Condition failed: condition boom',
        });
      }
    });
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /lifecycle hook threw and was swallowed/);
  });

  it('should swallow a throwing onError hook and still surface the original error', async () => {
    const { hooks, names } = recorder({
      onError() {
        throw new Error('handler boom');
      },
    });
    await withPatchedWarn(async () => {
      await assert.rejects(() => engine(hooks).isAllowed({ principal, action: 'view', resource: brokenResource }), {
        code: 'ALX_ERR_CONDITION_FAILED',
        message: 'Condition failed: condition boom',
      });
    });
    assert.deepEqual(names(), ['beforeRequest', 'beforeResource', 'afterResource', 'onError', 'afterRequest']);
  });

  it('should isolate a throwing per-resource hook to its resource in checkResources', async () => {
    const { calls, hooks } = recorder({
      beforeResource(ctx, info) {
        if (info.index === 0) throw new Error('resource veto');
      },
      afterResource(ctx, info) {
        if (info.index === 2) throw new Error('after veto');
      },
    });
    const kerberos = engine(hooks);
    const response = await kerberos.checkResources({
      principal,
      includeMeta: true,
      resources: [
        { resource, actions: ['view'] },
        { resource: { id: 'expense2', kind: 'expense' }, actions: ['view'] },
        { resource: { id: 'expense3', kind: 'expense' }, actions: ['view'] },
      ],
    });
    assert.deepEqual(
      response.results.map((result) => result.actions.view),
      [Effect.Deny, Effect.Allow, Effect.Deny],
    );
    assert.deepEqual(response.results[0].meta.actions.view, {
      reason: 'evaluation-error',
      errorName: 'KerberosHookError',
      errorCode: 'ALX_ERR_HOOK_FAILED',
    });
    assert.deepEqual(response.results[2].meta.actions.view, {
      reason: 'evaluation-error',
      errorName: 'KerberosHookError',
      errorCode: 'ALX_ERR_HOOK_FAILED',
    });
    // The batch itself succeeded: no onError, afterRequest sees success.
    const names = calls.map((call) => call[0]);
    assert.equal(names.includes('onError'), false);
    assert.equal(calls.at(-1)[0], 'afterRequest');
    assert.equal(calls.at(-1)[2].success, true);
  });

  it('should route a throwing per-resource hook through onError semantics in isAllowed', async () => {
    const { hooks } = recorder({
      afterResource() {
        throw new Error('after veto');
      },
    });
    await assert.rejects(
      () => engine(hooks).isAllowed({ principal, action: 'view', resource }),
      (error) =>
        error.code === 'ALX_ERR_HOOK_FAILED' && error instanceof KerberosHookError && error.hook === 'afterResource',
    );
    assert.equal(await engine(hooks, { onError: 'deny' }).isAllowed({ principal, action: 'view', resource }), false);
  });

  it('should behave the same with per-resource hooks over the async driver (cache configured)', async () => {
    const { hooks, names } = recorder();
    const kerberos = engine(hooks, { cache: createPolicyCache({ async get() {} }, { retry: { attempts: 1 } }) });
    const response = await kerberos.checkResources({
      principal,
      resources: [
        { resource, actions: ['view'] },
        { resource: brokenResource, actions: ['view'] },
      ],
    });
    assert.deepEqual(
      response.results.map((result) => result.actions.view),
      [Effect.Allow, Effect.Deny],
    );
    assert.deepEqual(names(), [
      'beforeRequest',
      'beforeResource',
      'beforeResource',
      'afterResource',
      'afterResource',
      'afterRequest',
    ]);
  });
});

describe('RelationResolver hooks', () => {
  const schema = {
    relationSchema: {
      definitions: {
        user: {},
        doc: { relations: { viewer: ['user'] }, permissions: { view: 'viewer' } },
      },
    },
  };
  const tuples = [{ resource: 'doc:d1', relation: 'viewer', subject: 'user:sally' }];

  const resolverRecorder = (overrides = {}) => {
    const calls = [];
    const hooks = {};
    for (const name of RESOLVER_HOOKS) {
      hooks[name] = (...args) => {
        calls.push([name, ...args]);
        if (overrides[name]) return overrides[name](...args);
        return undefined;
      };
    }
    return { calls, hooks, names: () => calls.map((call) => call[0]) };
  };

  it('should run beforeRequest/afterRequest around every public method with kind + callId', async () => {
    const { calls, hooks, names } = resolverRecorder();
    const resolver = new RelationResolver({ schema, tuples, hooks });

    assert.equal(await resolver.check({ resource: 'doc:d1', permission: 'view', subject: 'user:sally' }), true);
    assert.deepEqual(names(), ['beforeRequest', 'afterRequest']);
    const ctx = calls[0][1];
    assert.equal(ctx.kind, 'check');
    assert.equal(typeof ctx.callId, 'string');
    assert.equal(ctx.args.permission, 'view');
    assert.equal(calls[1][1], ctx);
    assert.equal(calls[1][2].success, true);

    calls.length = 0;
    await resolver.list({ resource: 'doc:d1', relations: ['view'], subject: 'user:sally' }, { callId: 'engine-call' });
    await resolver.lookupSubjects({ resource: 'doc:d1', permission: 'view' });
    await resolver.lookupResources({ subject: 'user:sally', permission: 'view', resourceType: 'doc' });
    assert.deepEqual(
      calls.filter((call) => call[0] === 'beforeRequest').map((call) => call[1].kind),
      ['list', 'lookupSubjects', 'lookupResources'],
    );
    assert.equal(calls[0][1].callId, 'engine-call');
  });

  it('should reject unknown resolver hooks (only beforeRequest/afterRequest/onError)', () => {
    assert.throws(() => new RelationResolver({ schema, tuples, hooks: { beforeResource() {} } }), {
      code: 'ALX_ERR_INVALID_OPTION',
      name: 'KerberosConfigError',
    });
  });

  it('should always propagate KerberosHookError (no onError option); the engine converts it under deny', async () => {
    const { calls, hooks, names } = resolverRecorder({
      beforeRequest() {
        throw new Error('resolver veto');
      },
    });
    const resolver = new RelationResolver({ schema, tuples, hooks });
    await assert.rejects(
      () => resolver.check({ resource: 'doc:d1', permission: 'view', subject: 'user:sally' }),
      (error) =>
        error.code === 'ALX_ERR_HOOK_FAILED' && error instanceof KerberosHookError && error.hook === 'beforeRequest',
    );
    assert.deepEqual(names(), ['beforeRequest', 'onError', 'afterRequest']);
    assert.equal(calls[2][2].success, false);

    const relationPolicies = [
      {
        resourcePolicy: {
          version: 'default',
          resource: 'doc',
          importDerivedRoles: ['rel_roles'],
          rules: [{ actions: ['view'], effect: Effect.Allow, derivedRoles: ['VIEWER'] }],
        },
      },
    ];
    const derived = [{ name: 'rel_roles', definitions: [{ name: 'VIEWER', relation: 'view' }] }];
    const denying = new Kerberos(relationPolicies, derived, { relations: resolver, onError: 'deny' });
    assert.equal(await denying.isAllowed({ principal, action: 'view', resource: { id: 'd1', kind: 'doc' } }), false);
    const throwing = new Kerberos(relationPolicies, derived, { relations: resolver });
    await assert.rejects(() => throwing.isAllowed({ principal, action: 'view', resource: { id: 'd1', kind: 'doc' } }), {
      code: 'ALX_ERR_HOOK_FAILED',
      name: 'KerberosHookError',
    });
  });

  it('should swallow a failing afterRequest after a failed call and warn once', async () => {
    const { hooks } = resolverRecorder({
      afterRequest(ctx, summary) {
        if (!summary.success) throw new Error('cleanup boom');
      },
      onError() {
        throw new Error('handler boom');
      },
    });
    // The failure must happen AFTER beforeRequest (validation errors fire no
    // hooks): a cache-backed read of a tuple document that is not static.
    const resolver = new RelationResolver({
      schema,
      tuples,
      hooks,
      cache: createCacheReader(
        {
          async get() {
            throw new Error('cache down');
          },
        },
        { attempts: 1 },
      ),
    });
    const warnings = await withPatchedWarn(async () => {
      for (let i = 0; i < 2; i++) {
        await assert.rejects(() => resolver.check({ resource: 'doc:d2', permission: 'view', subject: 'user:sally' }), {
          code: 'ALX_ERR_CACHE_READ',
          name: 'KerberosCacheError',
        });
      }
    });
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /relations: the lifecycle hook threw/);
  });

  it('should surface a throwing success-path afterRequest as KerberosHookError', async () => {
    const resolver = new RelationResolver({
      schema,
      tuples,
      hooks: {
        afterRequest() {
          throw new Error('after boom');
        },
      },
    });
    await assert.rejects(
      () => resolver.check({ resource: 'doc:d1', permission: 'view', subject: 'user:sally' }),
      (error) =>
        error.code === 'ALX_ERR_HOOK_FAILED' && error instanceof KerberosHookError && error.hook === 'afterRequest',
    );
  });
});

describe('engine hooks — enrichment (a returned replacement)', () => {
  const guest = { id: 'guest', roles: ['GUEST'] };
  const promote = (ctx) => ({ ...ctx.args, principal: { ...ctx.args.principal, roles: ['USER'] } });

  it('should replace the arguments in every method with a plain object returned by beforeRequest', async () => {
    const { calls, hooks } = recorder({ beforeRequest: promote });
    const kerberos = engine(hooks);

    assert.equal(await kerberos.isAllowed({ principal: guest, action: 'view', resource }), true);
    const ctx = calls[0][1];
    assert.ok(Object.isFrozen(ctx));
    // The SAME frozen ctx reflects the replacement to the later hooks.
    assert.deepEqual(ctx.args.principal.roles, ['USER']);
    assert.equal(ctx.enriched, true);
    assert.equal(calls.at(-1)[1], ctx);
    assert.equal(calls.at(-1)[2].enriched, true);
    assert.deepEqual(calls[1][2].resource, resource);

    const response = await kerberos.checkResources({ principal: guest, resources: [{ resource, actions: ['view'] }] });
    assert.equal(response.results[0].actions.view, Effect.Allow);

    const plan = await kerberos.planResources({ principal: guest, resource: { kind: 'expense' }, action: 'view' });
    assert.equal(plan.filter.kind, 'KIND_ALWAYS_ALLOWED');
  });

  it('should leave ctx.enriched false, the summary unmarked and ctx.args the validated input without a replacement', async () => {
    const { calls, hooks } = recorder();
    const kerberos = engine(hooks);
    await kerberos.isAllowed({ principal, action: 'view', resource });
    assert.equal(calls[0][1].enriched, false);
    assert.equal(calls[0][1].args.principal, principal);
    assert.equal('enriched' in calls.at(-1)[2], false);
  });

  it('should never touch the caller’s objects (without a validation backend ctx.args IS the caller’s object)', async () => {
    const caller = { id: 'guest', roles: ['GUEST'] };
    const hooks = {
      beforeRequest: (ctx) => ({
        ...ctx.args,
        principal: { ...ctx.args.principal, roles: [...ctx.args.principal.roles, 'USER'] },
      }),
    };
    assert.equal(await engine(hooks).isAllowed({ principal: caller, action: 'view', resource }), true);
    assert.deepEqual(caller.roles, ['GUEST']);
  });

  it('should ignore non-object return values, so expression-bodied arrows stay safe as hooks', async () => {
    for (const value of [1, 'x', true, null, [1, 2]]) {
      const kerberos = engine({ beforeRequest: () => value });
      assert.equal(await kerberos.isAllowed({ principal, action: 'view', resource }), true);
    }
    const seen = [];
    assert.equal(
      await engine({ beforeRequest: () => seen.push('before') }).isAllowed({ principal, action: 'view', resource }),
      true,
    );
    assert.deepEqual(seen, ['before']);
  });

  it('should freeze ctx: assigning ctx.args is a no-op (sloppy mode) or a TypeError (strict mode) — never a contract', async () => {
    const sloppy = engine({
      beforeRequest(ctx) {
        ctx.args = { principal: guest, action: 'view', resource };
        assert.equal(ctx.args.principal, principal);
      },
    });
    assert.equal(await sloppy.isAllowed({ principal, action: 'view', resource }), true);
    const strict = engine({
      beforeRequest(ctx) {
        'use strict';
        ctx.args = { principal: guest, action: 'view', resource };
      },
    });
    await assert.rejects(
      () => strict.isAllowed({ principal, action: 'view', resource }),
      (error) =>
        error.code === 'ALX_ERR_HOOK_FAILED' &&
        error instanceof KerberosHookError &&
        error.hook === 'beforeRequest' &&
        error.cause instanceof TypeError,
    );
  });

  it('should treat an invalid replacement as the hook’s failure: KerberosHookError with the validation error as cause', async () => {
    const { calls, hooks, names } = recorder({ beforeRequest: () => ({ principal: { id: 'x' } }) });
    const kerberos = engine(hooks);
    await assert.rejects(
      () => kerberos.isAllowed({ principal, action: 'view', resource }),
      (error) =>
        error.code === 'ALX_ERR_HOOK_FAILED' &&
        error instanceof KerberosHookError &&
        error.hook === 'beforeRequest' &&
        error.cause instanceof KerberosValidationError &&
        /returned invalid arguments/.test(error.message),
    );
    // The pairing invariant holds: beforeRequest ran, so onError + afterRequest do.
    assert.deepEqual(names(), ['beforeRequest', 'onError', 'afterRequest']);
    assert.equal(calls[2][2].success, false);
    assert.equal(calls[2][2].error.hook, 'beforeRequest');
    // Under onError: 'deny' it fails closed like any evaluation error.
    assert.equal(await engine(hooks, { onError: 'deny' }).isAllowed({ principal, action: 'view', resource }), false);
  });

  it('should require a checkResources replacement to keep the batch shape, and re-check the action invariants of planResources', async () => {
    const reshape = engine({
      beforeRequest: (ctx) => ({ ...ctx.args, resources: [...ctx.args.resources, ...ctx.args.resources] }),
    });
    await assert.rejects(() => reshape.checkResources({ principal, resources: [{ resource, actions: ['view'] }] }), {
      code: 'ALX_ERR_HOOK_FAILED',
      name: 'KerberosHookError',
      message: /must keep the request's 1 entries/,
    });
    const wildcard = engine({ beforeRequest: (ctx) => ({ ...ctx.args, action: '*' }) });
    await assert.rejects(
      () => wildcard.planResources({ principal, resource: { kind: 'expense' }, action: 'view' }),
      (error) =>
        error.code === 'ALX_ERR_HOOK_FAILED' &&
        error instanceof KerberosHookError &&
        error.cause instanceof KerberosValidationError &&
        /wildcard action/.test(error.cause.message),
    );
    // The original invariants still fire as plain validation errors (no hook).
    const { calls, hooks } = recorder({ beforeRequest: promote });
    await assert.rejects(() => engine(hooks).planResources({ principal, resource: { kind: 'expense' }, actions: [] }), {
      code: 'ALX_ERR_VALIDATION',
      name: 'KerberosValidationError',
    });
    assert.deepEqual(calls, []);
  });

  it('should mark enriched decisions in the audit log, the decision/plan/request:end events and the deny fallback', async () => {
    const entries = [];
    const logger = { info: (entry) => entries.push(entry), debug() {}, error() {} };
    const events = [];
    const kerberos = engine({ beforeRequest: promote }, { logger: createLogger(logger) });
    kerberos
      .on('decision', (event) => events.push(event))
      .on('plan', (event) => events.push(event))
      .on('request:end', (event) => events.push(event));

    await kerberos.isAllowed({ principal: guest, action: 'view', resource });
    await kerberos.planResources({ principal: guest, resource: { kind: 'expense' }, action: 'view' });
    assert.equal(entries[0].enriched, true);
    assert.deepEqual(entries[0].principalRoles, ['USER']);
    assert.deepEqual(
      events.map((event) => event.enriched),
      [true, true, true, true],
    );

    // A plain request carries no marker key at all.
    events.length = 0;
    entries.length = 0;
    const plain = engine({ afterRequest() {} }, { logger: createLogger(logger) });
    plain.on('decision', (event) => events.push(event));
    await plain.isAllowed({ principal, action: 'view', resource });
    assert.equal('enriched' in entries[0], false);
    assert.equal('enriched' in events[0], false);

    // Fail-closed audit entry after a veto still describes the enriched request.
    entries.length = 0;
    const vetoing = engine(
      {
        beforeRequest(ctx) {
          if (ctx.args.principal.id === 'guest') return promote(ctx);
          throw new Error('veto');
        },
      },
      { logger: createLogger(logger), onError: 'deny' },
    );
    assert.equal(await vetoing.isAllowed({ principal, action: 'view', resource }), false);
    assert.equal(entries[0].effect, Effect.Deny);
    assert.equal(entries[0].meta.actions.view.errorName, 'KerberosHookError');
  });
});

describe('engine hooks — afterResource on a failed resource', () => {
  it('should show the failed resource to afterResource with its fail-closed result and leave the others unaffected', async () => {
    const { calls, hooks } = recorder();
    const response = await engine(hooks).checkResources({
      principal,
      resources: [
        { resource, actions: ['view'] },
        { resource: brokenResource, actions: ['view', 'edit'] },
      ],
    });
    assert.deepEqual(
      response.results.map((result) => result.actions),
      [{ view: Effect.Allow }, { view: Effect.Deny, edit: Effect.Deny }],
    );
    const afters = calls.filter((call) => call[0] === 'afterResource');
    assert.equal(afters.length, 2);
    const failed = afters.find((call) => call[2].index === 1)[3];
    assert.deepEqual(failed, {
      actions: { view: Effect.Deny, edit: Effect.Deny },
      outputs: [],
      reason: 'evaluation-error',
      errorName: 'KerberosPolicyError',
      errorCode: 'ALX_ERR_CONDITION_FAILED',
    });
    assert.equal('reason' in afters.find((call) => call[2].index === 0)[3], false);
  });

  it('should still reach afterResource from a vetoing beforeResource (errorName: KerberosHookError)', async () => {
    const { calls, hooks } = recorder({
      beforeResource() {
        throw new Error('resource veto');
      },
    });
    assert.equal(await engine(hooks, { onError: 'deny' }).isAllowed({ principal, action: 'view', resource }), false);
    const after = calls.find((call) => call[0] === 'afterResource');
    assert.equal(after[3].errorName, 'KerberosHookError');
  });

  it('should swallow an afterResource that throws on the failure path (warned once) and surface the resource’s own error', async () => {
    const { hooks } = recorder({
      afterResource(ctx, info, result) {
        if (result.reason) throw new Error('after boom');
      },
    });
    const warnings = await withPatchedWarn(async () => {
      for (let i = 0; i < 2; i++) {
        await assert.rejects(() => engine(hooks).isAllowed({ principal, action: 'view', resource: brokenResource }), {
          code: 'ALX_ERR_CONDITION_FAILED',
          message: 'Condition failed: condition boom',
        });
      }
    });
    // Two engines → the warning is per instance; each warned once.
    assert.equal(warnings.length, 2);
    assert.match(warnings[0], /the lifecycle hook threw/);
  });

  it('should hand frozen views to the per-resource hooks', async () => {
    const { calls, hooks } = recorder();
    await engine(hooks).isAllowed({ principal, action: 'view', resource });
    const [, , info] = calls.find((call) => call[0] === 'beforeResource');
    const [, , , result] = calls.find((call) => call[0] === 'afterResource');
    assert.ok(Object.isFrozen(info));
    assert.ok(Object.isFrozen(result));
    assert.ok(Object.isFrozen(result.actions));
  });
});

describe('engine hooks — hooksTimeoutMs', () => {
  const hang = () => new Promise(() => {});

  it('should reject malformed values', () => {
    for (const value of [-1, Number.NaN, Number.POSITIVE_INFINITY, '20']) {
      assert.throws(() => new Kerberos(policies, [], { hooksTimeoutMs: value }), {
        code: 'ALX_ERR_INVALID_OPTION',
        name: 'KerberosConfigError',
      });
    }
    // 0 / null keep the timeout off.
    assert.ok(new Kerberos(policies, [], { hooksTimeoutMs: 0, hooks: { beforeRequest() {} } }));
    assert.ok(new Kerberos(policies, [], { hooksTimeoutMs: null }));
  });

  it('should fail a hanging beforeRequest as KerberosHookError { timedOut: true } and follow onError', async () => {
    const { calls, hooks, names } = recorder({ beforeRequest: hang });
    await assert.rejects(
      () => engine(hooks, { hooksTimeoutMs: 20 }).isAllowed({ principal, action: 'view', resource }),
      (error) =>
        error.code === 'ALX_ERR_HOOK_TIMEOUT' &&
        error instanceof KerberosHookError &&
        error.hook === 'beforeRequest' &&
        error.timedOut === true &&
        /timed out after 20ms/.test(error.message),
    );
    assert.deepEqual(names(), ['beforeRequest', 'onError', 'afterRequest']);
    assert.equal(calls[1][1].timedOut, true);
    calls.length = 0;
    assert.equal(
      await engine(hooks, { hooksTimeoutMs: 20, onError: 'deny' }).isAllowed({ principal, action: 'view', resource }),
      false,
    );
    assert.equal(calls.at(-1)[2].failClosed, true);
  });

  it('should fail only its resource on a hanging per-resource hook, and swallow a hanging failure-path hook', async () => {
    const { hooks } = recorder({
      afterResource(ctx, info) {
        if (info.index === 1) return hang();
        return undefined;
      },
      onError: hang,
    });
    const kerberos = engine(hooks, { hooksTimeoutMs: 20 });
    const response = await kerberos.checkResources({
      principal,
      includeMeta: true,
      resources: [
        { resource, actions: ['view'] },
        { resource: { id: 'expense2', kind: 'expense' }, actions: ['view'] },
      ],
    });
    assert.deepEqual(
      response.results.map((result) => result.actions.view),
      [Effect.Allow, Effect.Deny],
    );
    assert.equal(response.results[1].meta.actions.view.errorName, 'KerberosHookError');

    // onError hangs on a failed request: swallowed after the timeout, counted, warned.
    const warnings = await withPatchedWarn(async () => {
      await assert.rejects(() => kerberos.isAllowed({ principal, action: 'view', resource: brokenResource }), {
        code: 'ALX_ERR_CONDITION_FAILED',
        message: 'Condition failed: condition boom',
      });
    });
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /timed out after 20ms/);
  });

  it('should not affect synchronous hooks and hooks that resolve in time', async () => {
    const { hooks, names } = recorder({
      beforeRequest: async () => {
        await new Promise((resolve) => setTimeout(resolve, 1));
      },
    });
    assert.equal(await engine(hooks, { hooksTimeoutMs: 200 }).isAllowed({ principal, action: 'view', resource }), true);
    assert.deepEqual(names(), ['beforeRequest', 'beforeResource', 'afterResource', 'afterRequest']);
  });
});

describe('RelationResolver hooks — enrichment and timeout', () => {
  const schema = {
    relationSchema: {
      definitions: {
        user: {},
        doc: { relations: { viewer: ['user'] }, permissions: { view: 'viewer' } },
      },
    },
  };
  const tuples = [{ resource: 'doc:d1', relation: 'viewer', subject: 'user:sally' }];

  it('should resolve a returned replacement and reflect it in the frozen ctx', async () => {
    const calls = [];
    const resolver = new RelationResolver({
      schema,
      tuples,
      hooks: {
        beforeRequest(ctx) {
          calls.push(ctx);
          return { ...ctx.args, subject: 'user:sally' };
        },
        afterRequest(ctx, summary) {
          calls.push(summary);
        },
      },
    });
    assert.equal(await resolver.check({ resource: 'doc:d1', permission: 'view', subject: 'user:nobody' }), true);
    assert.ok(Object.isFrozen(calls[0]));
    assert.equal(calls[0].args.subject, 'user:sally');
    assert.equal(calls[0].enriched, true);
    assert.equal(calls[1].enriched, true);
    assert.deepEqual(
      await resolver.list({ resource: 'doc:d1', relations: ['view'], subject: 'user:nobody' }),
      new Set(['view']),
    );
    assert.deepEqual(await resolver.lookupSubjects({ resource: 'doc:d1', permission: 'view' }), ['user:sally']);
    assert.deepEqual(
      await resolver.lookupResources({ subject: 'user:nobody', permission: 'view', resourceType: 'doc' }),
      ['doc:d1'],
    );
  });

  it('should always propagate an invalid replacement as KerberosHookError (cause: the validation error)', async () => {
    const resolver = new RelationResolver({
      schema,
      tuples,
      hooks: { beforeRequest: () => ({ resource: 42, permission: 'view', subject: 'user:sally' }) },
    });
    await assert.rejects(
      () => resolver.check({ resource: 'doc:d1', permission: 'view', subject: 'user:sally' }),
      (error) =>
        error.code === 'ALX_ERR_HOOK_FAILED' &&
        error instanceof KerberosHookError &&
        error.hook === 'beforeRequest' &&
        /returned invalid arguments/.test(error.message),
    );
  });

  it('should bound resolver hooks by hooksTimeoutMs too', async () => {
    assert.throws(() => new RelationResolver({ schema, tuples, hooksTimeoutMs: -1 }), {
      code: 'ALX_ERR_INVALID_OPTION',
      name: 'KerberosConfigError',
    });
    const resolver = new RelationResolver({
      schema,
      tuples,
      hooksTimeoutMs: 20,
      hooks: { beforeRequest: () => new Promise(() => {}) },
    });
    await assert.rejects(
      () => resolver.check({ resource: 'doc:d1', permission: 'view', subject: 'user:sally' }),
      (error) => error.code === 'ALX_ERR_HOOK_TIMEOUT' && error instanceof KerberosHookError && error.timedOut === true,
    );
  });
});
