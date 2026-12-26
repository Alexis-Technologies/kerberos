const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const jsep = require('jsep');

const { Effect, Kerberos } = require('../../index.js');
const { RelationResolver } = require('../../relations.js');
const { settleAll } = require('../../src/async.js');
const { createLogger } = require('../../logging.js');
const { createTelemetry } = require('../../telemetry.js');
const { createCacheReader, createPolicyCache } = require('../../caching.js');
const { createSafeExprCodec, deserializePolicy } = require('../../codec.js');
const { PlanKind, expandRelationOperands, planner } = require('../../planning.js');

// Every case here allowed on 4.3.0 where it had to refuse: a DENY that did not
// fire, an ALLOW without its condition, a check that was switched off without
// a word. A policy, an option or a lookup that is wrong is refused or denied,
// never skipped.

const codec = createSafeExprCodec({ jsep });

const principal = { id: 'sally', roles: ['USER'] };
const resource = { id: 'd1', kind: 'doc', attr: {} };
const ALLOW_ALL = { actions: ['*'], effect: Effect.Allow, roles: ['*'] };
const DENY_BANNED = { actions: ['delete'], effect: Effect.Deny, derivedRoles: ['banned'] };

const docPolicy = (rules, extra = {}) => ({
  resourcePolicy: { resource: 'doc', version: 'default', rules, ...extra },
});

const banned = (condition = { match: () => true }) => ({
  name: 'common',
  definitions: [{ name: 'banned', parentRoles: ['*'], condition }],
});

const check = (kerberos, action = 'delete', overrides = {}) =>
  kerberos.isAllowed({ principal, resource: { ...resource, ...overrides }, action });

const plan = (kerberos, action = 'delete', overrides = {}) =>
  kerberos.planResources({ principal, resource: { kind: 'doc', ...overrides }, action });

/** The three methods refuse in their own way: a rejection, a denied batch item, a rejection. */
const assertRefused = async (kerberos, code, overrides) => {
  await assert.rejects(check(kerberos, 'delete', overrides), { code });
  const request = {
    principal,
    includeMeta: true,
    resources: [{ resource: { ...resource, ...overrides }, actions: ['delete'] }],
  };
  const { results } = await kerberos.checkResources(request);
  assert.equal(results[0].actions.delete, Effect.Deny);
  assert.equal(results[0].meta.actions.delete.reason, 'evaluation-error');
};

describe('conditions must answer with a boolean', () => {
  const gated = (match, effect = Effect.Allow) =>
    docPolicy([{ actions: ['delete'], effect, roles: ['*'], condition: { match } }]);
  const refuse = async () => false;

  it('should refuse a condition that returns a promise', async () => {
    await assertRefused(new Kerberos([gated(refuse)], []), 'ALX_ERR_ASYNC_CONDITION');
  });

  it('should refuse a promise nested in all, any and none', async () => {
    for (const match of [{ all: [refuse] }, { any: [refuse] }, { none: [refuse] }]) {
      await assertRefused(new Kerberos([gated(match)], []), 'ALX_ERR_ASYNC_CONDITION');
    }
  });

  it('should leave no unhandled rejection behind when the promise rejects', async () => {
    const seen = [];
    const onRejection = (reason) => seen.push(reason);
    process.on('unhandledRejection', onRejection);
    try {
      const kerberos = new Kerberos([gated(async () => Promise.reject(new Error('late')))], [], { onError: 'deny' });
      assert.equal(await check(kerberos), false);
      await new Promise((resolve) => setImmediate(resolve));
      assert.deepEqual(seen, []);
    } finally {
      process.off('unhandledRejection', onRejection);
    }
  });

  it('should refuse a variable that is a promise', async () => {
    const policy = docPolicy(
      [{ actions: ['delete'], effect: Effect.Allow, roles: ['*'], condition: { match: ({ V }) => V.isOwner } }],
      {
        variables: { isOwner: refuse },
      },
    );
    await assertRefused(new Kerberos([policy], []), 'ALX_ERR_ASYNC_CONDITION');
  });

  it('should refuse an expression with a truthy value that is not a boolean', async () => {
    for (const locked of [1, 'yes', {}, []]) {
      const kerberos = new Kerberos([deserializePolicy(gated({ $expr: 'R.attr.locked' }), codec)], []);
      await assertRefused(kerberos, 'ALX_ERR_EXPR_TYPE', { attr: { locked } });
    }
  });

  it('should read a falsy expression value as not satisfied', async () => {
    const kerberos = new Kerberos([deserializePolicy(gated({ $expr: 'R.attr.isPublic' }), codec)], []);
    for (const isPublic of [undefined, null, 0, '', false]) {
      assert.equal(await check(kerberos, 'delete', { attr: { isPublic } }), false);
    }
    assert.equal(await check(kerberos, 'delete', { attr: { isPublic: true } }), true);
  });

  it('should refuse the same constant expression in a plan', async () => {
    const kerberos = new Kerberos([deserializePolicy(gated({ $expr: 'P.id' }), codec)], [], { planner });
    await assert.rejects(plan(kerberos), { code: 'ALX_ERR_EXPR_TYPE' });
    await assert.rejects(check(kerberos), { code: 'ALX_ERR_EXPR_TYPE' });
  });
});

describe('a malformed policy is refused without a validation backend', () => {
  const rule = { actions: ['delete'], effect: Effect.Deny, roles: ['*'] };
  const { roles, ...ruleForNobody } = rule;
  const cases = {
    'an unknown effect': [{ ...rule, effect: 'DENY' }],
    'a missing effect': [{ actions: ['delete'], roles }],
    'role instead of roles': [{ ...ruleForNobody, role: ['*'] }],
    'neither roles nor derivedRoles': [ruleForNobody],
    'an empty roles list': [{ ...rule, roles: [] }],
    'roles as a string': [{ ...rule, roles: '*' }],
    'no actions': [{ effect: Effect.Deny, roles }],
    'an unknown key': [{ ...rule, condtion: { match: () => true } }],
    'a condition without match': [{ ...rule, condition: { macth: () => true } }],
    'an unknown condition operator': [{ ...rule, condition: { match: { al: [() => true] } } }],
    'an unknown condition operator next to a known one': [
      { ...rule, condition: { match: { all: [() => true], nome: [() => true] } } },
    ],
    'an unknown condition operator inside a known one': [
      { ...rule, condition: { match: { all: [{ any: [() => true], nome: [() => true] }] } } },
    ],
    'an empty condition list': [{ ...rule, condition: { match: { all: [] } } }],
    'an expression that was not compiled': [{ ...rule, condition: { match: { $expr: 'true' } } }],
  };
  for (const [name, rules] of Object.entries(cases)) {
    it(`should refuse ${name}`, () => {
      assert.throws(() => new Kerberos([docPolicy([ALLOW_ALL, ...rules])], []), { code: 'ALX_ERR_INVALID_POLICY' });
    });
  }

  it('should name the policy and the rule in the message', () => {
    const policy = docPolicy([ALLOW_ALL, { ...rule, effect: 'DENY' }]);
    assert.throws(() => new Kerberos([policy], []), { message: /resource\.doc\.vdefault.*rules\[1\].*effect/ });
  });

  it('should refuse a policy without a version, which no request could reach', () => {
    const { version, ...body } = docPolicy([rule]).resourcePolicy;
    assert.equal(version, 'default');
    assert.throws(() => new Kerberos([{ resourcePolicy: body }], []), { code: 'ALX_ERR_INVALID_POLICY' });
  });

  it('should hold principal policies to the same rules', () => {
    const principalPolicy = (action) => ({
      principalPolicy: { principal: 'sally', version: 'default', rules: [{ resource: 'doc', actions: [action] }] },
    });
    for (const action of [
      { action: 'delete', effect: 'DENY' },
      { actions: 'delete', effect: Effect.Deny },
    ]) {
      assert.throws(() => new Kerberos([principalPolicy(action)], []), { code: 'ALX_ERR_INVALID_POLICY' });
    }
  });

  it('should hold role policies to the same rules', () => {
    const rolePolicy = (body) => ({ rolePolicy: { role: 'USER', version: 'default', ...body } });
    for (const body of [
      { rules: [{ resource: 'doc', allowedActions: ['view'] }] },
      { rules: [{ allowActions: ['view'] }] },
      { rule: [] },
    ]) {
      assert.throws(() => new Kerberos([rolePolicy(body)], []), { code: 'ALX_ERR_INVALID_POLICY' });
    }
  });
});

describe('derived roles must resolve', () => {
  it('should refuse an import that no set answers', () => {
    const policy = docPolicy([ALLOW_ALL, DENY_BANNED], { importDerivedRoles: ['typo'] });
    assert.throws(() => new Kerberos([policy], [banned()]), {
      code: 'ALX_ERR_UNRESOLVED_DERIVED_ROLE',
      message: /typo/,
    });
  });

  it('should refuse a rule that names a role no imported set defines', () => {
    const rule = { ...DENY_BANNED, derivedRoles: ['baned'] };
    const policy = docPolicy([ALLOW_ALL, rule], { importDerivedRoles: ['common'] });
    assert.throws(() => new Kerberos([policy], [banned()]), {
      code: 'ALX_ERR_UNRESOLVED_DERIVED_ROLE',
      message: /baned/,
    });
  });

  it('should refuse at the request when the set is missing from the cache', async () => {
    const policy = docPolicy([ALLOW_ALL, DENY_BANNED], { importDerivedRoles: ['common'] });
    const kerberos = new Kerberos([policy], [], { planner, cache: createPolicyCache(new Map()) });
    await assertRefused(kerberos, 'ALX_ERR_UNRESOLVED_DERIVED_ROLE');
    await assert.rejects(plan(kerberos), { code: 'ALX_ERR_UNRESOLVED_DERIVED_ROLE' });
    assert.equal(await check(kerberos, 'view'), true, 'an action that does not need the role is unaffected');
  });

  it('should refuse a name defined twice in one set', () => {
    const [definition] = banned().definitions;
    const twice = { name: 'common', definitions: [definition, { ...definition }] };
    assert.throws(() => new Kerberos([], [twice]), { code: 'ALX_ERR_DUPLICATE_DERIVED_ROLE', message: /banned/ });
  });

  it('should refuse a name that two imports of one policy define', () => {
    const other = { ...banned(), name: 'other' };
    const policy = docPolicy([ALLOW_ALL, DENY_BANNED], { importDerivedRoles: ['common', 'other'] });
    assert.throws(() => new Kerberos([policy], [banned(), other]), { code: 'ALX_ERR_DUPLICATE_DERIVED_ROLE' });
  });
});

describe('a corrupt cached policy is not a miss', () => {
  const scoped = (rules) => docPolicy(rules, { scope: 'acme' });
  const DENY = { actions: ['delete'], effect: Effect.Deny, roles: ['*'] };
  const corrupt = scoped([{ ...DENY, condition: { match: { $expr: 'evil(R)' } } }]);
  const store = (document) =>
    new Map([
      ['resource:doc:default:acme', document],
      ['resource:doc:default:', docPolicy([ALLOW_ALL])],
    ]);
  const engine = (documents, onCorruptPolicy, options = {}) => {
    const cache = createPolicyCache(documents, { codec: createSafeExprCodec({ jsep }), onCorruptPolicy });
    return new Kerberos([], [], { planner, cache, ...options });
  };
  const acme = { scope: 'acme' };

  it('should refuse by default instead of falling through to the parent scope', async () => {
    const kerberos = engine(store(corrupt));
    await assertRefused(kerberos, 'ALX_ERR_CORRUPT_DOCUMENT', acme);
    await assert.rejects(plan(kerberos, 'delete', acme), { code: 'ALX_ERR_CORRUPT_DOCUMENT' });
  });

  it("should deny under onError: 'deny'", async () => {
    const kerberos = engine(store(corrupt), 'throw', { onError: 'deny' });
    assert.equal(await check(kerberos, 'delete', acme), false);
    assert.equal((await plan(kerberos, 'delete', acme)).filter.kind, PlanKind.AlwaysDenied);
  });

  it("should keep the last valid document under onCorruptPolicy: 'last-valid'", async () => {
    const cache = store(scoped([DENY]));
    const kerberos = engine(cache, 'last-valid');
    assert.equal(await check(kerberos, 'delete', acme), false);
    cache.set('resource:doc:default:acme', corrupt);
    assert.equal(await check(kerberos, 'delete', acme), false);
    assert.equal(await check(kerberos, 'view', acme), true);
  });

  it("should refuse under 'last-valid' when there was no valid document", async () => {
    const kerberos = engine(store(corrupt), 'last-valid');
    await assertRefused(kerberos, 'ALX_ERR_CORRUPT_DOCUMENT', acme);
  });

  it("should fall through only when asked to, with onCorruptPolicy: 'miss'", async () => {
    assert.equal(await check(engine(store(corrupt), 'miss'), 'delete', acme), true);
  });
});

describe('a relations lookup that did not answer is not an empty answer', () => {
  const relationRole = { name: 'common', definitions: [{ name: 'banned', relation: 'banned' }] };
  const policy = docPolicy([ALLOW_ALL, DENY_BANNED], { importDerivedRoles: ['common'] });
  const schema = { relationSchema: { definitions: { user: {}, doc: { relations: { banned: ['user'] } } } } };
  const tuples = ['doc:a#banned@user:sally', 'doc:b#banned@user:sally', 'doc:c#banned@user:sally'];
  const conditionalPlan = async (relations) => plan(new Kerberos([policy], [relationRole], { planner, relations }));

  it('should refuse when check or list rejects with a value that is not an error', async () => {
    for (const reason of [undefined, null, '', 0, false]) {
      const fail = async () => {
        throw reason;
      };
      await assertRefused(
        new Kerberos([policy], [relationRole], { planner, relations: { check: fail } }),
        'ALX_ERR_RELATION_LOOKUP',
      );
      const relations = { check: fail, list: fail };
      await assertRefused(new Kerberos([policy], [relationRole], { relations }), 'ALX_ERR_RELATION_LOOKUP');
    }
  });

  it('should rethrow a falsy rejection from settleAll', async () => {
    const rejected = (async () => {
      // oxlint-disable-next-line no-throw-literal
      throw undefined;
    })();
    const outcome = await settleAll([rejected, Promise.resolve(1)]).then(
      () => 'resolved',
      (reason) => ['rejected', reason],
    );
    assert.deepEqual(outcome, ['rejected', undefined]);
  });

  it('should throw when a lookup is cut at maxResults', async () => {
    const resolver = new RelationResolver({ schema, tuples, maxResults: 2 });
    const args = { principal, resourceType: 'doc', relation: 'banned' };
    await assert.rejects(resolver.lookupResources(args), { code: 'ALX_ERR_RELATION_TRUNCATED' });
    const lenient = new RelationResolver({ schema, tuples, maxResults: 2, onTruncated: 'ignore' });
    assert.equal((await lenient.lookupResources(args)).length, 2);
  });

  it('should refuse a plan lookup that returns no list', async () => {
    const response = await conditionalPlan(new RelationResolver({ schema, tuples }));
    for (const answer of [undefined, null, 'doc:a', 42, {}, { ids: null }]) {
      await assert.rejects(
        expandRelationOperands(response, async () => answer),
        { code: 'ALX_ERR_RELATION_LOOKUP' },
      );
    }
    const expanded = await expandRelationOperands(response, async () => []);
    assert.equal(expanded.filter.kind, PlanKind.AlwaysAllowed);
  });

  it('should wrap what a plan lookup throws', async () => {
    const response = await conditionalPlan(new RelationResolver({ schema, tuples }));
    const lookup = async () => {
      throw new Error('db down');
    };
    await assert.rejects(expandRelationOperands(response, lookup), {
      code: 'ALX_ERR_RELATION_LOOKUP',
      message: /db down/,
    });
  });
});

describe('an option nobody reads is refused', () => {
  const refused = [
    ['an unknown engine option', { onerror: 'deny' }],
    ['an unknown schemas option', { schemas: { enforcment: 'reject' } }],
    ['an unknown audit option', { audit: { includemeta: true } }],
    ['telemetry that is not a part', { telemetry: { api: {} } }],
    ['a part in the wrong place', { telemetry: createLogger() }],
    ['a store that is not wrapped', { cache: new Map() }],
    ['a store that has a connect() of its own', { cache: { get() {}, connect() {} } }],
    ['the cache part of a resolver', { cache: createCacheReader(new Map()) }],
    ['a logger that is not a part', { logger: console }],
    ['logger: true of 4.x', { logger: true }],
    ['a getCallId that is not a function', { getCallId: 'uuid' }],
    ['options that are not an object', 'deny'],
  ];
  for (const [name, options] of refused) {
    it(`should refuse ${name}`, () => {
      assert.throws(() => new Kerberos([], [], options), {
        code: 'ALX_ERR_INVALID_OPTION',
        name: 'KerberosConfigError',
      });
    });
  }

  it('should refuse a part that cannot work where it is made', () => {
    const refusal = { code: 'ALX_ERR_INVALID_OPTION', name: 'KerberosConfigError' };
    for (const logger of [{}, 'pino', true, null]) assert.throws(() => createLogger(logger), refusal);
    for (const options of [undefined, null, true, { trace: {} }]) {
      assert.throws(() => createTelemetry(options), refusal);
    }
    for (const store of [undefined, null, false, 'redis', {}, { fetch() {} }]) {
      assert.throws(() => createPolicyCache(store), refusal);
      assert.throws(() => createCacheReader(store), refusal);
    }
    for (const options of [
      null,
      { codec: {} },
      { codec: { jsep } },
      { keyPrefix: 42 },
      { onCorruptPolicy: 'ignore' },
      { retry: { atempts: 1 } },
      { retry: { onExhausted: 'ignore' } },
      { prefix: 'a:' },
    ]) {
      assert.throws(() => createPolicyCache(new Map(), options), refusal);
    }
    // Tuples have no degraded mode: a missing document would widen an exclusion.
    assert.throws(() => createCacheReader(new Map(), { onExhausted: 'miss' }), refusal);
  });

  it('should say what took the place of an option of 4.x', () => {
    for (const [options, advice] of [
      [{ z: {} }, /"z" was removed in 5\.0.*Standard Schema/],
      [{ ajv: {} }, /"ajv" was removed in 5\.0.*schemas\.compile/],
      [{ typebox: {} }, /"typebox" was removed in 5\.0/],
      [{ cacheRetry: {} }, /createPolicyCache.*createCacheReader/],
      [{ cacheKeyPrefix: 'a:' }, /createPolicyCache\(store, \{ keyPrefix \}\)/],
      [{ logger: console }, /createLogger.*kerberos\/logging/],
      [{ telemetry: { api: {} } }, /createTelemetry.*kerberos\/telemetry/],
    ]) {
      assert.throws(() => new Kerberos([], [], options), { code: 'ALX_ERR_INVALID_OPTION', message: advice });
      const schema = { relationSchema: { definitions: { user: {} } } };
      assert.throws(() => new RelationResolver({ schema, ...options }), {
        code: 'ALX_ERR_INVALID_OPTION',
        message: advice,
      });
    }
  });

  it('should hold the relations resolver to the same rule', () => {
    const schema = { relationSchema: { definitions: { user: {} } } };
    for (const options of [
      { maxDeph: 3 },
      { maxDepth: Number.NaN },
      { maxDepth: 0 },
      { maxResults: -1 },
      { cache: new Map() },
      { cache: createPolicyCache(new Map()) },
      { reverseIndex: 'yes' },
    ]) {
      assert.throws(() => new RelationResolver({ schema, ...options }), { code: 'ALX_ERR_INVALID_OPTION' });
    }
  });

  it('should pass maxBuiltStringLength on to the built-in codec', async () => {
    const policy = docPolicy([
      {
        actions: ['delete'],
        effect: Effect.Allow,
        roles: ['*'],
        condition: { match: { $expr: '"a".repeat(20).length > 1' } },
      },
    ]);
    const cache = new Map([['resource:doc:default:', policy]]);
    const kerberos = new Kerberos([], [], {
      cache: createPolicyCache(cache, { codec: createSafeExprCodec({ jsep, maxBuiltStringLength: 5 }) }),
    });
    await assert.rejects(check(kerberos), { code: 'ALX_ERR_EXPR_LIMIT' });
  });
});

describe('action names from the request', () => {
  it('should answer for __proto__ like for any other action', async () => {
    const kerberos = new Kerberos([docPolicy([{ actions: ['view'], effect: Effect.Allow, roles: ['*'] }])], []);
    const actions = ['__proto__', 'constructor', 'view'];
    const request = { principal, includeMeta: true, resources: [{ resource, actions }] };
    const [asEffect] = (await kerberos.checkResources(request)).results;
    assert.deepEqual(Object.keys(asEffect.actions).sort(), [...actions].sort());
    assert.equal(Object.getOwnPropertyDescriptor(asEffect.actions, '__proto__').value, Effect.Deny);
    assert.equal(Object.getOwnPropertyDescriptor(asEffect.meta.actions, '__proto__').value.reason, 'rule-miss');
    const [asBoolean] = (await kerberos.checkResources(request, true)).results;
    assert.equal(Object.getOwnPropertyDescriptor(asBoolean.actions, '__proto__').value, false);
    assert.equal(asBoolean.actions.constructor, false);
    assert.equal(asBoolean.actions.view, true);
  });
});

describe('glob patterns', () => {
  it('should match a line break with ** and with *', async () => {
    const rules = [ALLOW_ALL, { actions: ['admin:**', 'user:*'], effect: Effect.Deny, roles: ['*'] }];
    const kerberos = new Kerberos([docPolicy(rules)], []);
    for (const action of ['admin:x\ny', 'admin:a:b\u2028c', 'user:x\ny']) {
      assert.equal(await check(kerberos, action), false);
    }
  });

  it('should match a pattern of many stars without backtracking', async () => {
    for (const pattern of [`${'**a'.repeat(20)}x`, `${'a*'.repeat(20)}x`]) {
      const kerberos = new Kerberos([docPolicy([{ actions: [pattern], effect: Effect.Allow, roles: ['*'] }])], []);
      const startedAt = process.hrtime.bigint();
      assert.equal(await check(kerberos, 'a'.repeat(1000)), false);
      assert.ok(Number(process.hrtime.bigint() - startedAt) / 1e6 < 500, pattern);
    }
  });
});

describe('malformed arguments without a validation backend', () => {
  const kerberos = new Kerberos([docPolicy([ALLOW_ALL])], [], { planner, onError: 'deny' });
  const base = { principal, resource, action: 'view' };

  it('should reject isAllowed arguments of the wrong shape', async () => {
    const wrong = [undefined, null, 'view', {}, { ...base, principal: undefined }, { ...base, resource: { id: 'd1' } }];
    wrong.push({ ...base, action: undefined }, { ...base, principal: { id: 'sally', roles: 'USER' } });
    for (const args of wrong) await assert.rejects(kerberos.isAllowed(args), { code: 'ALX_ERR_VALIDATION' });
  });

  it('should reject checkResources arguments of the wrong shape', async () => {
    const wrong = [undefined, { principal }, { principal, resources: {} }, { principal, resources: [{ resource }] }];
    wrong.push({ principal, resources: [{ resource, actions: 'view' }] }, { principal, resources: [null] });
    for (const args of wrong) await assert.rejects(kerberos.checkResources(args), { code: 'ALX_ERR_VALIDATION' });
  });

  it('should reject planResources arguments of the wrong shape', async () => {
    for (const args of [undefined, { principal, action: 'view' }, { resource, action: 'view' }]) {
      await assert.rejects(kerberos.planResources(args), { code: 'ALX_ERR_VALIDATION' });
    }
  });
});

describe('getCallId', () => {
  it('should not fail a request when it throws', async () => {
    const warnings = [];
    const { warn } = console;
    console.warn = (message) => warnings.push(message);
    try {
      const getCallId = () => {
        throw new Error('no ids today');
      };
      const kerberos = new Kerberos([docPolicy([ALLOW_ALL])], [], { getCallId });
      const { results, kerberosCallId } = await kerberos.checkResources({
        principal,
        resources: [{ resource, actions: ['view'] }],
      });
      assert.equal(results[0].actions.view, Effect.Allow);
      assert.match(kerberosCallId, /^[0-9a-f-]{36}$/);
      assert.equal(warnings.length, 1);
    } finally {
      console.warn = warn;
    }
  });
});

describe('role policies that inherit from each other', () => {
  const rolePolicy = (role, parent, allowActions) => ({
    rolePolicy: { role, version: 'default', parentRoles: [parent], rules: [{ resource: 'doc', allowActions }] },
  });
  const policies = [
    docPolicy([ALLOW_ALL]),
    rolePolicy('A', 'B', ['view', 'edit']),
    rolePolicy('B', 'A', ['view', 'drop']),
  ];

  it('should apply both policies of a cycle, as Cerbos does', async () => {
    for (const options of [{}, { cache: createPolicyCache(new Map()) }]) {
      const kerberos = new Kerberos(policies, [], options);
      const actions = ['view', 'edit', 'drop'];
      const request = { principal: { id: 'u', roles: ['A'] }, resources: [{ resource, actions }] };
      const { results } = await kerberos.checkResources(request, true);
      assert.deepEqual(results[0].actions, { view: true, edit: false, drop: false });
    }
  });
});
