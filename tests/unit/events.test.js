const { describe, it } = require('node:test');
const assert = require('node:assert').strict;

const { Kerberos, Effect } = require('../../src/index.js');
const { RelationResolver } = require('../../relations.js');
const { createLogger } = require('../../logging.js');
const { createCacheReader, createPolicyCache } = require('../../caching.js');
const { planner } = require('../../planning.js');

const tick = () => new Promise((resolve) => setImmediate(resolve));

const expensePolicy = {
  resourcePolicy: {
    version: 'default',
    resource: 'expense',
    rules: [{ name: 'user-view', actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
  },
};
const brokenPolicy = {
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
};
const policies = [expensePolicy, brokenPolicy];

const principal = { id: 'sally', roles: ['USER'], attr: { secret: 'do-not-leak' } };
const resource = { id: 'expense1', kind: 'expense', attr: { owner: 'sally' } };
const brokenResource = { id: 'b1', kind: 'broken' };

const ENGINE_EVENTS = [
  'request:start',
  'request:end',
  'request:error',
  'decision',
  'plan',
  'relations:resolved',
  'cache:hit',
  'cache:miss',
  'cache:error',
];

const subscribeAll = (target, names) => {
  const events = [];
  for (const name of names) target.on(name, (payload) => events.push({ name, payload }));
  return { events, names: () => events.map((event) => event.name) };
};

const engine = (options = {}) => new Kerberos(policies, [], { planner, getCallId: () => 'call-events', ...options });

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

describe('engine events — order and payloads', () => {
  it('should emit request:start → decision → request:end for isAllowed', async () => {
    const kerberos = engine();
    const { events, names } = subscribeAll(kerberos, ENGINE_EVENTS);
    assert.equal(await kerberos.isAllowed({ principal, action: 'view', resource, reqId: 'r1' }), true);
    assert.deepEqual(names(), ['request:start', 'decision', 'request:end']);

    const [start, decision, end] = events.map((event) => event.payload);
    assert.deepEqual(start, { callId: 'call-events', reqKind: 'IsAllowed', reqId: 'r1' });
    assert.deepEqual(decision, {
      callId: 'call-events',
      reqKind: 'IsAllowed',
      reqId: 'r1',
      index: 0,
      principal: { id: 'sally', roles: ['USER'] },
      resource: { kind: 'expense', id: 'expense1' },
      actions: { view: Effect.Allow },
    });
    assert.equal(end.success, true);
    assert.equal(typeof end.durationMs, 'number');
    assert.equal('error' in end, false);
  });

  it('should emit one decision per resource for checkResources and a plan for planResources', async () => {
    const kerberos = engine();
    const { events, names } = subscribeAll(kerberos, ENGINE_EVENTS);
    await kerberos.checkResources({
      principal,
      resources: [
        { resource, actions: ['view'] },
        {
          resource: { id: 'expense2', kind: 'expense', scope: 'acme', policyVersion: 'default' },
          actions: ['view', 'delete'],
        },
      ],
    });
    assert.deepEqual(names(), ['request:start', 'decision', 'decision', 'request:end']);
    assert.deepEqual(events[2].payload.resource, {
      kind: 'expense',
      id: 'expense2',
      scope: 'acme',
      policyVersion: 'default',
    });
    assert.deepEqual(events[2].payload.actions, { view: Effect.Allow, delete: Effect.Deny });
    assert.equal(events[2].payload.index, 1);
    // No reqId given → no reqId key (fresh, minimal objects).
    assert.equal('reqId' in events[0].payload, false);

    events.length = 0;
    const plan = await kerberos.planResources({ principal, resource: { kind: 'expense' }, actions: ['view'] });
    assert.equal(plan.filter.kind, 'KIND_ALWAYS_ALLOWED');
    assert.deepEqual(names(), ['request:start', 'plan', 'request:end']);
    assert.deepEqual(events[1].payload, {
      callId: 'call-events',
      reqKind: 'PlanResources',
      principal: { id: 'sally', roles: ['USER'] },
      resource: { kind: 'expense' },
      actions: ['view'],
      filterKind: 'KIND_ALWAYS_ALLOWED',
      opaqueCount: 0,
      relationCount: 0,
    });
  });

  it('should emit request:start → request:error → request:end on a validation error (success: false, string error)', async () => {
    const kerberos = engine();
    const { events, names } = subscribeAll(kerberos, ENGINE_EVENTS);
    await assert.rejects(() => kerberos.isAllowed({ principal }), {
      code: 'ALX_ERR_VALIDATION',
      name: 'KerberosValidationError',
    });
    assert.deepEqual(names(), ['request:start', 'request:error', 'request:end']);
    const [, error, end] = events.map((event) => event.payload);
    assert.equal(typeof error.error, 'string');
    assert.equal(error.errorName, 'KerberosValidationError');
    assert.equal(end.success, false);
    assert.equal(end.errorName, 'KerberosValidationError');
    assert.equal(end.error, error.error);
  });

  it("should emit request:error, then the fail-closed decision, on an evaluation error under onError: 'deny'", async () => {
    const throwing = engine();
    const throwingSeen = subscribeAll(throwing, ENGINE_EVENTS);
    await assert.rejects(() => throwing.isAllowed({ principal, action: 'view', resource: brokenResource }), {
      code: 'ALX_ERR_CONDITION_FAILED',
    });
    assert.deepEqual(throwingSeen.names(), ['request:start', 'request:error', 'request:end']);

    const denying = engine({ onError: 'deny' });
    const { events, names } = subscribeAll(denying, ENGINE_EVENTS);
    assert.equal(await denying.isAllowed({ principal, action: 'view', resource: brokenResource }), false);
    assert.deepEqual(names(), ['request:start', 'request:error', 'decision', 'request:end']);
    const decision = events[2].payload;
    assert.deepEqual(decision.actions, { view: Effect.Deny });
    assert.equal(decision.reason, 'evaluation-error');
    assert.equal(decision.errorName, 'KerberosPolicyError');
    assert.equal(events[3].payload.success, false);

    // Per-resource fail-closed decisions inside a batch carry the marker too.
    events.length = 0;
    const response = await denying.checkResources({
      principal,
      resources: [
        { resource: brokenResource, actions: ['view'] },
        { resource, actions: ['view'] },
      ],
    });
    assert.deepEqual(
      response.results.map((result) => result.actions.view),
      [Effect.Deny, Effect.Allow],
    );
    assert.deepEqual(names(), ['request:start', 'decision', 'decision', 'request:end']);
    assert.equal(events[1].payload.reason, 'evaluation-error');
    assert.equal('reason' in events[2].payload, false);
    assert.equal(events[3].payload.success, true);
  });

  it('should never leak attribute bags or Error objects, and hand out fresh objects', async () => {
    const kerberos = engine({ onError: 'deny' });
    const { events } = subscribeAll(kerberos, ENGINE_EVENTS);
    await kerberos.isAllowed({ principal, action: 'view', resource });
    await kerberos.isAllowed({ principal, action: 'view', resource: brokenResource });
    for (const { payload } of events) {
      assert.equal(JSON.stringify(payload).includes('do-not-leak'), false);
      assert.equal(JSON.stringify(payload).includes('owner'), false);
      if ('error' in payload) assert.equal(typeof payload.error, 'string');
    }
    const first = events.find((event) => event.name === 'decision').payload;
    first.principal.roles.push('MUTATED');
    assert.deepEqual(principal.roles, ['USER']);
    events.length = 0;
    await kerberos.isAllowed({ principal, action: 'view', resource });
    assert.deepEqual(events.find((event) => event.name === 'decision').payload.principal.roles, ['USER']);
  });
});

describe('engine events — cache and relations', () => {
  const key = 'resource:expense:default:';

  it('should emit cache:miss / cache:hit / cache:error (no callId on the policy-cache path)', async () => {
    const missing = new Kerberos([], [], { cache: createPolicyCache({ async get() {} }, { retry: { attempts: 1 } }) });
    const miss = subscribeAll(missing, ENGINE_EVENTS);
    assert.equal(await missing.isAllowed({ principal, action: 'view', resource }), false);
    assert.ok(miss.events.some((event) => event.name === 'cache:miss' && event.payload.key === key));
    assert.equal('callId' in miss.events.find((event) => event.name === 'cache:miss').payload, false);

    const hitting = new Kerberos([], [], {
      cache: createPolicyCache(
        {
          async get(k) {
            return k === key ? expensePolicy : undefined;
          },
        },
        { retry: { attempts: 1 } },
      ),
    });
    const hit = subscribeAll(hitting, ENGINE_EVENTS);
    assert.equal(await hitting.isAllowed({ principal, action: 'view', resource }), true);
    assert.deepEqual(
      hit.events.filter((event) => event.name === 'cache:hit').map((event) => event.payload),
      [{ key }],
    );

    const failing = new Kerberos([], [], {
      cache: createPolicyCache(
        {
          async get() {
            throw new Error('backend down');
          },
        },
        { retry: { attempts: 1, onExhausted: 'miss' } },
      ),
    });
    const failed = subscribeAll(failing, ENGINE_EVENTS);
    assert.equal(await failing.isAllowed({ principal, action: 'view', resource }), false);
    // Every chain read (principal policy first, then the resource policy)
    // fails and degrades to a miss, so one cache:error per key.
    const cacheError = failed.events.find((event) => event.name === 'cache:error' && event.payload.key === key).payload;
    assert.equal(cacheError.errorName, 'KerberosCacheError');
    assert.match(cacheError.error, /backend down/);

    const corrupt = new Kerberos([], [], {
      cache: createPolicyCache(
        {
          async get(k) {
            return k === key ? { not: 'a policy' } : undefined;
          },
        },
        { retry: { attempts: 1 } },
      ),
    });
    const corrupted = subscribeAll(corrupt, ENGINE_EVENTS);
    await assert.rejects(corrupt.isAllowed({ principal, action: 'view', resource }), {
      code: 'ALX_ERR_CORRUPT_DOCUMENT',
    });
    assert.equal(
      corrupted.events.find((event) => event.name === 'cache:error').payload.errorName,
      'KerberosCodecError',
    );
  });

  const relationPolicies = [
    {
      resourcePolicy: {
        version: 'default',
        resource: 'expense',
        importDerivedRoles: ['rel_roles'],
        rules: [{ actions: ['view'], effect: Effect.Allow, derivedRoles: ['REL'] }],
      },
    },
  ];
  const relationDerivedRoles = [{ name: 'rel_roles', definitions: [{ name: 'REL', relation: 'viewer' }] }];

  it('should emit relations:resolved for list-first and check-fallback resolvers', async () => {
    const listing = new Kerberos(relationPolicies, relationDerivedRoles, {
      getCallId: () => 'call-rel',
      relations: {
        check: async () => true,
        list: async () => new Set(['viewer']),
      },
    });
    const listed = subscribeAll(listing, ENGINE_EVENTS);
    assert.equal(await listing.isAllowed({ principal, action: 'view', resource }), true);
    const resolved = listed.events.find((event) => event.name === 'relations:resolved').payload;
    assert.deepEqual(resolved, {
      callId: 'call-rel',
      principal: { id: 'sally', roles: ['USER'] },
      resource: { kind: 'expense', id: 'expense1' },
      relations: ['viewer'],
      granted: ['viewer'],
      mode: 'list',
      durationMs: resolved.durationMs,
    });
    assert.equal(typeof resolved.durationMs, 'number');

    const checking = new Kerberos(relationPolicies, relationDerivedRoles, {
      relations: { check: async () => false },
    });
    const checked = subscribeAll(checking, ENGINE_EVENTS);
    assert.equal(await checking.isAllowed({ principal, action: 'view', resource }), false);
    const viaCheck = checked.events.find((event) => event.name === 'relations:resolved').payload;
    assert.equal(viaCheck.mode, 'check');
    assert.deepEqual(viaCheck.granted, []);
  });
});

describe('RelationResolver events', () => {
  const schema = {
    relationSchema: {
      definitions: {
        user: {},
        doc: { relations: { viewer: ['user'] }, permissions: { view: 'viewer' } },
      },
    },
  };
  const tuples = [{ resource: 'doc:d1', relation: 'viewer', subject: 'user:sally' }];
  const RESOLVER_EVENTS = [
    'request:start',
    'request:end',
    'request:error',
    'relation:checked',
    'cache:hit',
    'cache:miss',
    'cache:error',
  ];

  it('should emit request:start → relation:checked → request:end for a check, correlated by callId', async () => {
    const resolver = new RelationResolver({ schema, tuples });
    const { events, names } = subscribeAll(resolver, RESOLVER_EVENTS);
    assert.equal(await resolver.check({ resource: 'doc:d1', permission: 'view', subject: 'user:sally' }), true);
    assert.deepEqual(names(), ['request:start', 'relation:checked', 'request:end']);
    const [start, checked, end] = events.map((event) => event.payload);
    assert.equal(typeof start.callId, 'string');
    assert.deepEqual(start, { callId: start.callId, kind: 'check' });
    assert.deepEqual(checked, {
      callId: start.callId,
      kind: 'check',
      resource: { kind: 'doc', id: 'd1' },
      relation: 'view',
      subject: 'user:sally',
      allowed: true,
    });
    assert.equal(end.success, true);

    events.length = 0;
    await resolver.list(
      { resource: 'doc:d1', relations: ['view', 'viewer'], subject: 'user:sally' },
      { callId: 'engine-1' },
    );
    assert.deepEqual(names(), ['request:start', 'relation:checked', 'relation:checked', 'request:end']);
    for (const { payload } of events) assert.equal(payload.callId, 'engine-1');
    assert.deepEqual(
      events.filter((event) => event.name === 'relation:checked').map((event) => event.payload.relation),
      ['view', 'viewer'],
    );
  });

  it('should carry kind "relation" and the call id in cache:* events, and raise request:error on failures', async () => {
    const resolver = new RelationResolver({
      schema,
      tuples,
      cache: createCacheReader(
        {
          async get(key) {
            if (key.includes('bad')) throw new Error('down');
            if (key.includes('corrupt')) return { not: 'an array' };
            if (key.includes('hit')) return ['user:sally'];
            return undefined;
          },
        },
        { attempts: 1 },
      ),
    });
    const { events, names } = subscribeAll(resolver, RESOLVER_EVENTS);

    assert.equal(
      await resolver.check({ resource: 'doc:d2', permission: 'view', subject: 'user:sally' }, { callId: 'c1' }),
      false,
    );
    assert.deepEqual(names(), ['request:start', 'cache:miss', 'relation:checked', 'request:end']);
    assert.deepEqual(events[1].payload, { key: 'rel:doc:d2:viewer', kind: 'relation', callId: 'c1' });

    events.length = 0;
    assert.equal(await resolver.check({ resource: 'doc:hit', permission: 'view', subject: 'user:sally' }), true);
    assert.equal(events[1].name, 'cache:hit');

    events.length = 0;
    await assert.rejects(() => resolver.check({ resource: 'doc:bad', permission: 'view', subject: 'user:sally' }), {
      code: 'ALX_ERR_CACHE_READ',
    });
    assert.deepEqual(names(), ['request:start', 'cache:error', 'request:error', 'request:end']);
    assert.equal(events[1].payload.errorName, 'KerberosCacheError');
    assert.equal(events[2].payload.errorName, 'KerberosCacheError');
    assert.equal(events[3].payload.success, false);

    events.length = 0;
    await assert.rejects(() => resolver.check({ resource: 'doc:corrupt', permission: 'view', subject: 'user:sally' }), {
      code: 'ALX_ERR_CORRUPT_DOCUMENT',
    });
    assert.equal(events[1].name, 'cache:error');
    assert.equal(events[1].payload.errorName, 'KerberosCodecError');
  });

  it('should swallow a throwing listener, count it once per sink, and never affect resolution', async () => {
    const resolver = new RelationResolver({ schema, tuples });
    resolver.on('relation:checked', () => {
      throw new Error('listener boom');
    });
    const warnings = await withPatchedWarn(async () => {
      for (let i = 0; i < 2; i++) {
        assert.equal(await resolver.check({ resource: 'doc:d1', permission: 'view', subject: 'user:sally' }), true);
        await tick();
      }
    });
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /relations: the event listener threw/);
  });

  it('should count diagnostics logger failures under the logger sink (warned once)', async () => {
    const resolver = new RelationResolver({
      schema,
      tuples,
      cache: createCacheReader(
        {
          async get() {
            return { not: 'an array' };
          },
        },
        { attempts: 1 },
      ),
      logger: createLogger({
        info() {},
        debug() {},
        error() {
          throw new Error('sink down');
        },
      }),
    });
    const warnings = await withPatchedWarn(async () => {
      for (let i = 0; i < 2; i++) {
        await assert.rejects(() => resolver.check({ resource: 'doc:d2', permission: 'view', subject: 'user:sally' }), {
          code: 'ALX_ERR_CORRUPT_DOCUMENT',
        });
      }
    });
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /diagnostics logger threw/);
  });
});

describe('engine events — listener safety and subscription API', () => {
  it('should never let a throwing listener affect the decision, and warn once per sink', async () => {
    const kerberos = engine();
    kerberos.on('decision', () => {
      throw new Error('listener boom');
    });
    const warnings = await withPatchedWarn(async () => {
      for (let i = 0; i < 3; i++) {
        assert.equal(await kerberos.isAllowed({ principal, action: 'view', resource }), true);
        await tick();
      }
    });
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /event listener threw and was swallowed/);
  });

  it('should contain a rejecting async listener (no unhandled rejection)', async () => {
    const unhandled = [];
    const onUnhandled = (reason) => unhandled.push(reason);
    process.on('unhandledRejection', onUnhandled);
    try {
      const kerberos = engine();
      kerberos.on('request:end', async () => {
        await tick();
        throw new Error('async listener boom');
      });
      await withPatchedWarn(async () => {
        assert.equal(await kerberos.isAllowed({ principal, action: 'view', resource }), true);
        await tick();
        await tick();
      });
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
    assert.deepEqual(unhandled, []);
  });

  it('should make on/once/off/removeAllListeners chainable and reflect subscriptions in listenerCount', async () => {
    const kerberos = engine();
    const seen = [];
    const listener = () => seen.push('on');
    const chained = kerberos
      .on('decision', listener)
      .once('decision', () => seen.push('once'))
      .on('plan', listener);
    assert.equal(chained, kerberos);
    assert.equal(kerberos.listenerCount('decision'), 2);
    await kerberos.isAllowed({ principal, action: 'view', resource });
    await kerberos.isAllowed({ principal, action: 'view', resource });
    assert.deepEqual(seen, ['on', 'once', 'on']);

    assert.equal(kerberos.off('decision', listener), kerberos);
    assert.equal(kerberos.listenerCount('decision'), 0);
    assert.equal(kerberos.removeAllListeners('plan'), kerberos);
    assert.equal(kerberos.listenerCount('plan'), 0);
    kerberos.on('plan', listener).on('decision', listener);
    assert.equal(kerberos.removeAllListeners(), kerberos);
    assert.equal(kerberos.listenerCount('plan') + kerberos.listenerCount('decision'), 0);

    assert.throws(() => kerberos.on('decision', 'nope'), {
      code: 'ALX_ERR_INVALID_LISTENER',
      name: 'KerberosConfigError',
    });
    assert.throws(() => kerberos.off('decision'), { code: 'ALX_ERR_INVALID_LISTENER', name: 'KerberosConfigError' });
  });
});

describe('engine events — subscription guards', () => {
  it('should reject unknown event names with a TypeError on on/once/off/listenerCount/removeAllListeners', () => {
    const kerberos = engine();
    const listener = () => {};
    for (const method of ['on', 'once', 'off']) {
      assert.throws(() => kerberos[method]('decison', listener), {
        code: 'ALX_ERR_INVALID_LISTENER',
        message: /unknown event "decison" \(expected one of/,
      });
    }
    assert.throws(() => kerberos.listenerCount('nope'), {
      code: 'ALX_ERR_INVALID_LISTENER',
      name: 'KerberosConfigError',
    });
    assert.throws(() => kerberos.removeAllListeners('nope'), {
      code: 'ALX_ERR_INVALID_LISTENER',
      name: 'KerberosConfigError',
    });
    kerberos.removeAllListeners();
    for (const name of ENGINE_EVENTS) kerberos.on(name, listener);
    const resolver = new RelationResolver({ schema: { relationSchema: { definitions: { user: {} } } } });
    assert.throws(() => resolver.on('decision', listener), {
      code: 'ALX_ERR_INVALID_LISTENER',
      name: 'KerberosConfigError',
    });
    resolver.on('relation:checked', listener);
  });

  it('should warn once per event name past maxListeners (default 10); 0 disables; malformed values throw', async () => {
    assert.throws(() => engine({ maxListeners: -1 }), { code: 'ALX_ERR_INVALID_OPTION', name: 'KerberosConfigError' });
    assert.throws(() => engine({ maxListeners: 1.5 }), { code: 'ALX_ERR_INVALID_OPTION', name: 'KerberosConfigError' });
    const warnings = await withPatchedWarn(async () => {
      const kerberos = engine();
      for (let i = 0; i < 12; i++) kerberos.on('decision', () => {});
      for (let i = 0; i < 12; i++) kerberos.on('plan', () => {});
      assert.equal(kerberos.listenerCount('decision'), 12);
      const quiet = engine({ maxListeners: 0 });
      for (let i = 0; i < 30; i++) quiet.on('decision', () => {});
      const custom = engine({ maxListeners: 2 });
      custom.on('decision', () => {}).on('decision', () => {});
      custom.on('decision', () => {});
      const resolver = new RelationResolver({ schema: { relationSchema: { definitions: { user: {} } } } });
      for (let i = 0; i < 11; i++) resolver.on('cache:hit', () => {});
    });
    assert.equal(warnings.length, 4);
    assert.match(
      warnings[0],
      /^Kerberos\.js: possible listener leak — 11 listeners on "decision" \(maxListeners: 10\)/,
    );
    assert.match(warnings[1], /"plan"/);
    assert.match(warnings[2], /3 listeners on "decision" \(maxListeners: 2\)/);
    assert.match(warnings[3], /^Kerberos\.js relations: possible listener leak/);
  });

  it('should restore the no-listener state after unsubscribing (wants() false, nothing emitted)', async () => {
    const kerberos = engine();
    const seen = [];
    const listener = (event) => seen.push(event);
    kerberos.on('decision', listener);
    await kerberos.isAllowed({ principal, action: 'view', resource });
    kerberos.off('decision', listener);
    await kerberos.isAllowed({ principal, action: 'view', resource });
    assert.equal(seen.length, 1);
    assert.equal(kerberos.listenerCount('decision'), 0);
  });
});

describe('RelationResolver events — enrichment marker', () => {
  it('should carry enriched: true in relation:checked and request:end when beforeRequest replaced the arguments', async () => {
    const resolver = new RelationResolver({
      schema: {
        relationSchema: {
          definitions: { user: {}, doc: { relations: { viewer: ['user'] }, permissions: { view: 'viewer' } } },
        },
      },
      tuples: [{ resource: 'doc:d1', relation: 'viewer', subject: 'user:sally' }],
      hooks: { beforeRequest: (ctx) => ({ ...ctx.args, subject: 'user:sally' }) },
    });
    const { events } = subscribeAll(resolver, ['relation:checked', 'request:end']);
    await resolver.check({ resource: 'doc:d1', permission: 'view', subject: 'user:nobody' });
    assert.deepEqual(
      events.map((event) => [event.name, event.payload.enriched, event.payload.subject ?? event.payload.success]),
      [
        ['relation:checked', true, 'user:sally'],
        ['request:end', true, true],
      ],
    );
  });
});
