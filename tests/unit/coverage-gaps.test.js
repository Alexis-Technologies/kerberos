const { describe, it } = require('node:test');
const { strict: assert } = require('node:assert');

const {
  Kerberos,
  ResourcePolicy,
  PrincipalPolicy,
  RolePolicy,
  DerivedRoles,
  Conditions,
  Outputs,
  Variables,
  createSafeExprCodec,
  createCacheReader,
} = require('../../src/index.js');
const { buildAuditEntries, createLogger } = require('../../src/logging.js');
const { createTelemetry } = require('../../telemetry.js');

const {
  expensePolicy,
  sallyPrincipalPolicy,
  userRolePolicy,
  commonRolesPolicy,
  principalsPolicy,
  resourcesPolicy,
} = require('../mocks/index.js');

// ---------------------------------------------------------------------------
// Shared jsep instance for codec-related tests.
// ---------------------------------------------------------------------------
const jsepModule = require('jsep');
const jsep = jsepModule.default || jsepModule;
jsep.plugins.register(require('@jsep-plugin/object'), require('@jsep-plugin/ternary'), require('@jsep-plugin/new'));
jsep.addUnaryOp('typeof');
const codec = createSafeExprCodec({ jsep });

describe('Coverage: Kerberos static parse methods', () => {
  it('should return instances as they are', () => {
    for (const policy of [
      new ResourcePolicy(expensePolicy),
      new PrincipalPolicy(sallyPrincipalPolicy),
      new RolePolicy(userRolePolicy),
    ]) {
      assert.equal(Kerberos.parsePolicy(policy), policy);
    }
    const derivedRoles = new DerivedRoles(commonRolesPolicy);
    assert.equal(Kerberos.parseDerivedRoles(derivedRoles), derivedRoles);
    assert.ok(Kerberos.parseDerivedRoles(commonRolesPolicy) instanceof DerivedRoles);
  });

  it('should classify raw policy shapes by own property (role/principal/resource) via parsePolicy', () => {
    assert.ok(Kerberos.parsePolicy(userRolePolicy) instanceof RolePolicy);
    assert.ok(Kerberos.parsePolicy(sallyPrincipalPolicy) instanceof PrincipalPolicy);
    assert.ok(Kerberos.parsePolicy(expensePolicy) instanceof ResourcePolicy);
  });

  it('should check arguments and return them', () => {
    const principal = principalsPolicy.sally;
    const resource = resourcesPolicy.expense1;
    const single = { principal, action: 'view', resource };
    const batch = { principal, resources: [{ resource, actions: ['view'] }] };
    const plan = { principal, resource: { kind: 'expense' }, action: 'view' };
    assert.equal(Kerberos.parseIsAllowedArgs(single), single);
    assert.equal(Kerberos.parseCheckResourcesArgs(batch), batch);
    assert.equal(Kerberos.parsePlanResourcesArgs(plan), plan);
    for (const parse of ['parseIsAllowedArgs', 'parseCheckResourcesArgs', 'parsePlanResourcesArgs', 'parseRequest']) {
      assert.throws(() => Kerberos[parse]({ principal }), { code: 'ALX_ERR_VALIDATION' });
    }
  });

  it('should make the request that conditions see', () => {
    const principal = principalsPolicy.sally;
    const resource = resourcesPolicy.expense1;
    const request = Kerberos.parseRequest({ principal, resource, actions: ['view'], callId: 'c1' });
    assert.equal(request.P, principal);
    assert.equal(request.R, resource);
    assert.equal(request.callId, 'c1');
    assert.throws(() => Kerberos.parseRequest({ principal, resource, actions: ['view'], callId: 1 }), {
      code: 'ALX_ERR_VALIDATION',
    });
  });

  it('should normalize scopes ("." alias, undefined, plain string)', () => {
    assert.equal(Kerberos.normalizeScope('.'), '');
    assert.equal(Kerberos.normalizeScope(undefined), '');
    assert.equal(Kerberos.normalizeScope('acme.corp'), 'acme.corp');
  });
});

describe('Coverage: Conditions/Outputs/Variables/DerivedRoles branch edges', () => {
  it('should expose the shape getter of Conditions', () => {
    const match = () => true;
    assert.equal(new Conditions({ match }).shape.match, match);
  });

  it('should expose the Outputs shape getter, handle the function shape, and report build failures', () => {
    const fnOutputs = new Outputs(() => ({ a: 1 }));
    assert.ok(fnOutputs.shape);
    assert.deepEqual(fnOutputs.build({}, true, 'src'), { src: 'src', val: { a: 1 } });

    const nullReturning = new Outputs({ when: { ruleActivated: () => undefined } });
    assert.deepEqual(nullReturning.build({}, true, 'src'), { src: 'src', val: null });

    const throwing = new Outputs({
      when: {
        ruleActivated: () => {
          throw new Error('boom');
        },
      },
    });
    const result = throwing.build({}, true, 'src');
    assert.equal(result.val.error, 'Output function evaluation failed');
  });

  it('should expose the Variables shape getter and store a __proto__-named variable as an own property', () => {
    const shape = {};
    Object.defineProperty(shape, '__proto__', {
      value: () => 'value',
      enumerable: true,
      writable: true,
      configurable: true,
    });
    const variables = new Variables(shape);
    assert.ok(variables.shape);
    const result = variables.get({});
    assert.equal(Object.prototype.hasOwnProperty.call(result, '__proto__'), true);
    assert.equal(Object.getOwnPropertyDescriptor(result, '__proto__').value, 'value');
  });

  it('should skip relation-backed definitions in get() and empty-parentRoles definitions in getRelationCandidates()', () => {
    const derivedRoles = new DerivedRoles({
      name: 'mixed_roles',
      definitions: [
        { name: 'OWNER', parentRoles: ['USER'], condition: { match: ({ P, R }) => R.attr.ownerId === P.id } },
        { name: 'REL_BACKED', relation: 'view' },
      ],
    });

    const roles = derivedRoles.get({ P: { id: 'sally', roles: ['USER'] }, R: { attr: { ownerId: 'someone-else' } } });
    assert.equal(roles.size, 0);

    const candidates = derivedRoles.getRelationCandidates({ P: { id: 'sally', roles: ['OTHER'] }, R: {} });
    // `parentRoles` is null for an ungated relation-backed definition: conflict
    // resolution reads it as standing for every principal role.
    assert.deepEqual(candidates, [{ name: 'REL_BACKED', relation: 'view', parentRoles: null }]);
  });

  it('should refuse a DerivedRoles set without definitions, as Cerbos does', () => {
    for (const definitions of [undefined, null, [], {}]) {
      assert.throws(() => new DerivedRoles({ name: 'empty_roles', definitions }), { code: 'ALX_ERR_INVALID_POLICY' });
    }
  });
});

describe('Coverage: PrincipalPolicy/ResourcePolicy/RolePolicy branch edges', () => {
  it('should expose the shape getter and return empty results for an empty actions request', () => {
    const principalPolicy = new PrincipalPolicy(sallyPrincipalPolicy);
    assert.ok(principalPolicy.shape);
    const result = principalPolicy.check({ actions: [], P: principalsPolicy.sally, R: resourcesPolicy.expense1 });
    assert.equal(result.effects.size, 0);
  });

  it('should expose the shape getter and return empty results for an empty actions request (ResourcePolicy)', () => {
    const resourcePolicy = new ResourcePolicy(expensePolicy);
    assert.ok(resourcePolicy.shape);
    const result = resourcePolicy.check(
      { actions: [], P: principalsPolicy.sally, R: resourcesPolicy.expense1 },
      new Set(),
    );
    assert.equal(result.effects.size, 0);
  });

  it('should match a resource-policy rule via ALL_ACTIONS exercised through the ADMIN rule', () => {
    const resourcePolicy = new ResourcePolicy(expensePolicy);
    const result = resourcePolicy.check(
      { actions: ['anything'], P: { id: 'ian', roles: ['ADMIN'] }, R: resourcesPolicy.expense1 },
      new Set(),
    );
    assert.equal(result.effects.get('anything'), 'EFFECT_ALLOW');
  });

  it('should expose the shape getter and return empty results for an empty actions request (RolePolicy)', () => {
    const rolePolicy = new RolePolicy(userRolePolicy);
    assert.ok(rolePolicy.shape);
    const result = rolePolicy.check({ actions: [], P: principalsPolicy.sally, R: resourcesPolicy.expense1 });
    assert.equal(result.effects.size, 0);
  });

  it('should match a role-policy rule via the ALL_RESOURCES wildcard', () => {
    const rolePolicy = new RolePolicy({
      rolePolicy: {
        role: 'GLOBAL_VIEWER',
        version: 'default',
        scope: 'acme.corp',
        rules: [{ name: 'allow_all_resources_view', resource: '*', allowActions: ['view'] }],
      },
    });
    const result = rolePolicy.check({
      actions: ['view'],
      P: { id: 'anyone', roles: ['GLOBAL_VIEWER'] },
      R: { id: 'r1', kind: 'anything' },
    });
    assert.equal(result.effects.get('view'), 'EFFECT_ALLOW');
    assert.equal(result.meta.actions.view.matchedScope, 'acme.corp');
  });

  it('should record rule-miss (not condition-not-met) when no role-policy rule targets the resource at all', () => {
    const rolePolicy = new RolePolicy(userRolePolicy);
    const result = rolePolicy.check({
      actions: ['view'],
      P: principalsPolicy.sally,
      R: { id: 'r1', kind: 'unrelated-kind', attr: {} },
    });
    assert.equal(result.effects.has('view'), false);
    assert.equal(result.meta.actions.view, undefined);
  });
});

describe('Coverage: logging.js writer direct unit tests', () => {
  it('should treat a logger with only "table" as legacy and only "debug" as structured', () => {
    const tableOnly = createLogger({ table() {} }).connect();
    assert.equal(tableOnly.enabled, true);
    const debugOnly = createLogger({ debug() {} }).connect();
    assert.equal(debugOnly.enabled, true);
  });

  it('should refuse an object it cannot log with', () => {
    assert.throws(() => createLogger({ foo() {} }), { code: 'ALX_ERR_INVALID_OPTION' });
  });

  it('should run without a logger and without telemetry', async () => {
    const kerberos = new Kerberos([expensePolicy], [commonRolesPolicy], { logger: null, telemetry: null });
    const request = { principal: principalsPolicy.sally, resource: resourcesPolicy.expense1 };
    assert.equal(await kerberos.isAllowed({ ...request, action: 'view' }), true);
    await assert.rejects(kerberos.isAllowed(request), { code: 'ALX_ERR_VALIDATION' });
  });

  it('should fall back to logger.debug when a legacy logger has no error method', () => {
    const debugCalls = [];
    const legacy = createLogger({ log() {}, debug: (entry, message) => debugCalls.push({ entry, message }) }).connect();
    legacy.error({ some: 'entry' }, 'error message');
    assert.equal(debugCalls.length, 1);
  });

  it('should use logger.error when a legacy logger provides one', () => {
    const errorCalls = [];
    const legacy = createLogger({ log() {}, error: (entry, message) => errorCalls.push({ entry, message }) }).connect();
    legacy.error({ some: 'entry' }, 'error message');
    assert.equal(errorCalls.length, 1);
  });

  it('should write the isAllowed summary line through the legacy console-like writer', () => {
    const calls = { log: [], table: [], group: 0, groupEnd: 0, debug: [] };
    const legacy = createLogger({
      log: (msg) => calls.log.push(msg),
      table: (rows) => calls.table.push(rows),
      group: () => (calls.group += 1),
      groupEnd: () => (calls.groupEnd += 1),
      debug: (entry, message) => calls.debug.push({ entry, message }),
    }).connect();

    const req = {
      reqId: 'req-1',
      actions: ['view'],
      P: { id: 'sally', scope: 'acme.corp', policyVersion: '2021' },
      R: { kind: 'expense', id: 'e1', scope: 'acme.corp', policyVersion: '2021' },
    };
    const result = { effects: new Map([['view', 'EFFECT_ALLOW']]), outputs: new Map(), meta: { actions: {} } };
    legacy.write([{ req, result }], 'IsAllowed', 'call-1');

    assert.equal(calls.group, 1);
    assert.equal(calls.groupEnd, 1);
    assert.equal(calls.log.length, 1);
    assert.match(calls.log[0], /ALLOWED/);
    assert.equal(calls.table.length, 1);
    assert.equal(calls.debug.length, 1);
  });

  it('should build structured audit entries directly, dropping falsy optional fields', () => {
    const req = {
      reqId: undefined,
      actions: ['view'],
      P: { id: 'sally', scope: undefined, policyVersion: undefined },
      R: { kind: 'expense', id: 'e1', scope: undefined, policyVersion: undefined },
    };
    const result = { effects: new Map([['view', 'EFFECT_ALLOW']]), outputs: undefined, meta: undefined };
    const entries = buildAuditEntries([{ req, result }], 'CheckResources', undefined);
    assert.equal(entries.length, 1);
    assert.equal('reqId' in entries[0], false);
    assert.equal('callId' in entries[0], false);
    assert.equal('meta' in entries[0], false);
    assert.deepEqual(entries[0].outputs, []);
  });

  it('should use the info method when both info and debug are present on a structured logger, and prefer a child logger', () => {
    const calls = { info: [], debug: [], childCreated: false };
    const child = {
      info: (entry, message) => calls.info.push({ entry, message }),
      debug: (entry, message) => calls.debug.push({ entry, message }),
    };
    const parent = {
      info() {},
      debug() {},
      child: () => {
        calls.childCreated = true;
        return child;
      },
    };
    const writer = createLogger(parent).connect();
    const req = {
      actions: ['view'],
      P: { id: 'sally' },
      R: { kind: 'expense', id: 'e1' },
    };
    const result = { effects: new Map([['view', 'EFFECT_ALLOW']]), outputs: new Map(), meta: {} };
    writer.write([{ req, result }], 'CheckResources', 'call-1');
    assert.equal(calls.childCreated, true);
    assert.equal(calls.info.length, 1);
  });
});

describe('Coverage: telemetry.js writer direct unit tests', () => {
  it('should disable telemetry when resolveTracerAndMeter throws', () => {
    const writer = createTelemetry({
      get tracer() {
        throw new Error('boom');
      },
    }).connect();
    assert.equal(writer.enabled, false);
  });

  it('should resolve tracer/meter from the api mode when getTracer/getMeter are missing', () => {
    const writer = createTelemetry({ api: { trace: {}, metrics: {} } }).connect();
    assert.equal(writer.enabled, false);
  });

  it('should rethrow an error from fn() after startActiveSpan has invoked the callback', () => {
    const writer = createTelemetry({
      tracer: {
        startActiveSpan(name, options, fn) {
          return fn({ setAttribute() {}, addEvent() {} });
        },
      },
    }).connect();
    assert.throws(() => {
      writer.withRequestSpan('IsAllowed', 'call-1', undefined, () => {
        throw new Error('handler failed');
      });
    }, /handler failed/);
  });

  it('should fall back to fn(handle) with a null span when the tracer has neither startActiveSpan nor startSpan', () => {
    const writer = createTelemetry({ tracer: {} }).connect();
    let sawHandle;
    writer.withRequestSpan('IsAllowed', 'call-1', undefined, (handle) => {
      sawHandle = handle;
    });
    assert.equal(sawHandle.span, null);
  });

  it('should use the Kerberos.<reqKind> fallback span name for an unknown reqKind', () => {
    const names = [];
    const writer = createTelemetry({
      tracer: {
        startSpan(name) {
          names.push(name);
          return { setAttribute() {}, end() {} };
        },
      },
    }).connect();
    writer.withRequestSpan('SomethingCustom', 'call-1', undefined, () => {});
    assert.deepEqual(names, ['Kerberos.SomethingCustom']);
  });

  it('should swallow recordDecisions failures caused by malformed input', () => {
    const writer = createTelemetry({
      meter: {
        createCounter: () => ({ add() {} }),
        createHistogram: () => ({ record() {} }),
      },
    }).connect();
    assert.doesNotThrow(() => writer.recordDecisions({ span: null }, null, 'IsAllowed'));
  });

  it('should no-op recordError when handle is null/undefined', () => {
    const writer = createTelemetry({
      tracer: { startSpan: () => ({ setAttribute() {}, end() {} }) },
    }).connect();
    assert.doesNotThrow(() => writer.recordError(null, new Error('boom')));
  });

  it('should swallow a throwing span in recordError', () => {
    const writer = createTelemetry({
      tracer: { startSpan: () => ({ setAttribute() {}, end() {} }) },
    }).connect();
    const handle = {
      span: {
        recordException() {
          throw new Error('broken span');
        },
      },
    };
    assert.doesNotThrow(() => writer.recordError(handle, new Error('boom')));
  });

  it('should swallow a throwing cache-requests counter', () => {
    const writer = createTelemetry({
      meter: {
        createCounter: () => ({
          add() {
            throw new Error('broken counter');
          },
        }),
        createHistogram: () => ({ record() {} }),
      },
    }).connect();
    assert.doesNotThrow(() => writer.recordCacheRequest('hit'));
  });

  it('should swallow a throwing duration histogram in endRequest', () => {
    const writer = createTelemetry({
      meter: {
        createCounter: () => ({ add() {} }),
        createHistogram: () => ({
          record() {
            throw new Error('broken histogram');
          },
        }),
      },
    }).connect();
    assert.doesNotThrow(() => writer.endRequest({ span: null }, 'IsAllowed', 10));
  });
});

describe('Coverage: caching/codec.js operator + descriptor handlers', () => {
  const evalExpr = (expr, ctx = {}) => codec.compileExpr(expr)(ctx);

  it('should evaluate every comparison/arithmetic/bitwise binary operator', () => {
    assert.equal(evalExpr('1 !== 2'), true);
    assert.equal(evalExpr('1 != 2'), true);
    assert.equal(evalExpr('2 > 1'), true);
    assert.equal(evalExpr('1 <= 1'), true);
    assert.equal(evalExpr('2 >= 1'), true);
    assert.equal(evalExpr('1 + 1'), 2);
    assert.equal(evalExpr('3 * 2'), 6);
    assert.equal(evalExpr('6 / 2'), 3);
    assert.equal(evalExpr('5 % 2'), 1);
    assert.equal(evalExpr('2 ** 3'), 8);
    assert.equal(evalExpr('6 & 3'), 2);
    assert.equal(evalExpr('6 | 1'), 7);
    assert.equal(evalExpr('6 ^ 3'), 5);
    assert.equal(evalExpr('1 << 2'), 4);
    assert.equal(evalExpr('8 >> 2'), 2);
    assert.equal(evalExpr('-8 >>> 28'), 15);
  });

  it('should evaluate every unary operator', () => {
    assert.equal(evalExpr('-5'), -5);
    assert.equal(evalExpr('+"5"'), 5);
    assert.equal(evalExpr('~0'), -1);
    assert.equal(evalExpr('typeof 5'), 'number');
  });

  it('should evaluate conditional (ternary) and array-literal expressions', () => {
    assert.equal(evalExpr('1 > 0 ? "yes" : "no"'), 'yes');
    assert.deepEqual(evalExpr('[1, 2, 3]'), [1, 2, 3]);
  });

  it('should expose isExprDescriptor directly for descriptor and non-descriptor values', () => {
    assert.equal(codec.isExprDescriptor({ $expr: 'P.id' }), true);
    assert.equal(codec.isExprDescriptor({ $expr: 42 }), false);
    assert.equal(codec.isExprDescriptor('P.id'), false);
    assert.equal(codec.isExprDescriptor(null), false);
    assert.equal(codec.isExprDescriptor([1, 2]), false);
  });

  it('should serialize an already-validated $expr descriptor and round-trip through deserialize', () => {
    const serialized = codec.serialize({ match: { $expr: 'P.id === "sally"' } });
    assert.deepEqual(serialized, { match: { $expr: 'P.id === "sally"' } });
    const deserialized = codec.deserialize(serialized);
    assert.equal(typeof deserialized.match, 'function');
    assert.equal(deserialized.match({ P: { id: 'sally' } }), true);
  });
});

describe('Coverage: caching/cache.js', () => {
  it('should refuse a cache without a get() method instead of running without it', () => {
    assert.equal(createCacheReader(false).enabled, false);
    assert.throws(() => createCacheReader('not-an-object'), { code: 'ALX_ERR_INVALID_OPTION' });
    assert.throws(() => createCacheReader({}), { code: 'ALX_ERR_INVALID_OPTION' });
  });
});
