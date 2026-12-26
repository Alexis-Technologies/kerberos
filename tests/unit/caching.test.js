const { describe, it, beforeEach } = require('node:test');
const { strict: assert } = require('node:assert');
const { Keyv } = require('keyv');

const { Effect, Kerberos, KerberosExprError } = require('../../src/index.js');

// ---------------------------------------------------------------------------
// Shared jsep instance — configured once with all plugins for the test suite.
// In production code this is the caller's responsibility (analogous to ajv).
// ---------------------------------------------------------------------------
const jsepModule = require('jsep');
const { createPolicyCache } = require('../../caching.js');
const { createSafeExprCodec, deserializePolicy, serializePolicy } = require('../../codec.js');
const jsep = jsepModule.default || jsepModule;
jsep.plugins.register(require('@jsep-plugin/object'), require('@jsep-plugin/ternary'), require('@jsep-plugin/new'));
jsep.addUnaryOp('typeof');

// A codec instance shared across tests.
const codec = createSafeExprCodec({ jsep });

// ---------------------------------------------------------------------------
// Dynamic policies expressed as JSON-safe { $expr } documents.
// ---------------------------------------------------------------------------
const dynamicDerivedRoles = {
  name: 'doc_roles',
  definitions: [
    {
      name: 'OWNER',
      parentRoles: ['USER'],
      condition: { match: { $expr: 'R.attr.ownerId == P.id' } },
    },
  ],
};

const dynamicResourcePolicy = {
  resourcePolicy: {
    version: 'default',
    resource: 'document',
    importDerivedRoles: ['doc_roles'],
    variables: {
      isOpen: { $expr: "R.attr.status == 'OPEN'" },
    },
    rules: [
      { actions: ['*'], effect: Effect.Allow, roles: ['ADMIN'] },
      { actions: ['view'], effect: Effect.Allow, derivedRoles: ['OWNER'] },
      {
        name: 'edit-when-open',
        actions: ['edit'],
        effect: Effect.Allow,
        derivedRoles: ['OWNER'],
        condition: { match: { $expr: 'V.isOpen' } },
        output: {
          when: {
            ruleActivated: { $expr: '({ owner: R.attr.ownerId, by: P.id })' },
          },
        },
      },
    ],
  },
};

const owner = { id: 'u1', roles: ['USER'] };
const stranger = { id: 'u2', roles: ['USER'] };
const admin = { id: 'root', roles: ['ADMIN'] };
const openDoc = { id: 'doc1', kind: 'document', attr: { ownerId: 'u1', status: 'OPEN' } };
const closedDoc = { id: 'doc2', kind: 'document', attr: { ownerId: 'u1', status: 'CLOSED' } };

// Serialize with AST validation (jsep provided).
const buildCache = async () => {
  const keyv = new Keyv();
  await keyv.set('resource:document:default:', serializePolicy(dynamicResourcePolicy, { jsep }));
  await keyv.set('derivedRoles:doc_roles', serializePolicy(dynamicDerivedRoles, { jsep }));
  return keyv;
};

describe('Caching / Storing policies', () => {
  describe('resolving dynamic policies from cache (fallback layer)', () => {
    let kerberos;

    beforeEach(async () => {
      // No in-memory policies: everything must be resolved from the cache.
      // Pass codec.jsep so Kerberos uses the built-in AST evaluator.
      kerberos = new Kerberos([], [], {
        cache: createPolicyCache(await buildCache(), { codec: createSafeExprCodec({ jsep }) }),
      });
    });

    it('should resolve a resource policy + derived roles from the cache', async () => {
      assert.strictEqual(await kerberos.isAllowed({ principal: owner, action: 'view', resource: openDoc }), true);
    });

    it('should deny when the dynamic derived role does not match', async () => {
      assert.strictEqual(await kerberos.isAllowed({ principal: stranger, action: 'view', resource: openDoc }), false);
    });

    it('should evaluate a cached condition backed by a cached variable', async () => {
      assert.strictEqual(await kerberos.isAllowed({ principal: owner, action: 'edit', resource: openDoc }), true);
      assert.strictEqual(await kerberos.isAllowed({ principal: owner, action: 'edit', resource: closedDoc }), false);
    });

    it('should honor role rules from the cached policy', async () => {
      assert.strictEqual(await kerberos.isAllowed({ principal: admin, action: 'view', resource: closedDoc }), true);
    });

    it('should return effects and cached outputs through checkResources', async () => {
      const response = await kerberos.checkResources({
        principal: owner,
        resources: [{ resource: openDoc, actions: ['view', 'edit'] }],
      });

      assert.deepStrictEqual(response.results[0].actions, {
        view: Effect.Allow,
        edit: Effect.Allow,
      });
      const output = response.results[0].outputs.find((o) => o.src.endsWith('#edit-when-open'));
      assert.ok(output);
      assert.deepStrictEqual(output.val, { owner: 'u1', by: 'u1' });
    });

    it('should reuse built policy instances across requests while the cached document is unchanged', async () => {
      // Stable-reference backend (plain Map): the same raw object must be
      // deserialized + constructed exactly once across requests.
      let deserializeCalls = 0;
      const store = new Map([
        [
          'resource:report:default:',
          {
            resourcePolicy: {
              version: 'default',
              resource: 'report',
              rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
            },
          },
        ],
      ]);
      const countingCodec = {
        deserialize(value) {
          deserializeCalls += 1;
          return value;
        },
      };
      const counting = new Kerberos([], [], { cache: createPolicyCache(store, { codec: countingCodec }) });
      const request = { principal: owner, action: 'view', resource: { id: 'r1', kind: 'report' } };

      assert.strictEqual(await counting.isAllowed(request), true);
      assert.strictEqual(await counting.isAllowed(request), true);
      assert.strictEqual(await counting.isAllowed(request), true);
      assert.strictEqual(deserializeCalls, 1);

      // Backend invalidation is inherited: a REPLACED document (new object
      // reference) rebuilds and the new rules apply immediately.
      store.set('resource:report:default:', {
        resourcePolicy: {
          version: 'default',
          resource: 'report',
          rules: [{ actions: ['view'], effect: Effect.Deny, roles: ['USER'] }],
        },
      });
      assert.strictEqual(await counting.isAllowed(request), false);
      assert.strictEqual(deserializeCalls, 2);
    });

    it('should memoize string-valued cache entries by raw-string equality', async () => {
      let builds = 0;
      const doc = JSON.stringify({
        resourcePolicy: {
          version: 'default',
          resource: 'report',
          rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
        },
      });
      // Returns a fresh string VALUE each get (same content) — the bounded
      // string memo must still skip the rebuild.
      const stringCache = {
        async get(key) {
          if (key !== 'resource:report:default:') return undefined;
          return `${doc}`;
        },
      };
      const countingCodec = {
        deserialize(value) {
          builds += 1;
          return JSON.parse(value);
        },
      };
      const counting = new Kerberos([], [], { cache: createPolicyCache(stringCache, { codec: countingCodec }) });
      const request = { principal: owner, action: 'view', resource: { id: 'r1', kind: 'report' } };

      assert.strictEqual(await counting.isAllowed(request), true);
      assert.strictEqual(await counting.isAllowed(request), true);
      assert.strictEqual(builds, 1);
    });

    it('should resolve each distinct policy once per checkResources batch (singleflight memo)', async () => {
      const reads = [];
      const backing = await buildCache();
      const countingCache = {
        async get(key) {
          reads.push(key);
          return backing.get(key);
        },
      };
      const counted = new Kerberos([], [], {
        cache: createPolicyCache(countingCache, { codec: createSafeExprCodec({ jsep }) }),
      });

      const resources = Array.from({ length: 20 }, (_, i) => ({
        resource: { ...openDoc, id: `doc${i}` },
        actions: ['view'],
      }));
      const response = await counted.checkResources({ principal: owner, resources, includeMeta: true });

      // 20 same-kind resources share one principal / role / resource /
      // derived-roles resolution each — no per-resource re-reads.
      assert.equal(reads.length, new Set(reads).size, `duplicate cache reads: ${reads.join(', ')}`);

      // The memoized trace entry is replayed into EVERY resource's resolution.
      for (const result of response.results) {
        assert.equal(result.actions.view, Effect.Allow);
        const resourceEntry = result.meta.resolution.find((entry) => entry.source === 'resource');
        assert.equal(resourceEntry.matchedScope, '');
        assert.equal(resourceEntry.origin, 'cache');
        // Derived-roles imports are traced too — previously the one
        // cache-backed resolution step invisible to meta.resolution.
        const derivedEntry = result.meta.resolution.find((entry) => entry.source === 'derivedRoles');
        assert.deepEqual(derivedEntry, { source: 'derivedRoles', name: 'doc_roles', matched: true, origin: 'cache' });
      }
    });
  });

  describe('codec round-trip', () => {
    it('should serialize a { $expr } shape into a JSON-safe document', () => {
      const json = serializePolicy(dynamicResourcePolicy, { jsep });
      assert.strictEqual(JSON.parse(JSON.stringify(json)).resourcePolicy.resource, 'document');
      assert.deepStrictEqual(json.resourcePolicy.rules[1].derivedRoles, ['OWNER']);
    });

    it('should serialize without jsep (structural check only, no AST validation)', () => {
      const json = serializePolicy(dynamicResourcePolicy);
      assert.strictEqual(json.resourcePolicy.resource, 'document');
    });

    it('should deserialize { $expr } descriptors into callable evaluators', () => {
      const evaluate = codec.compileExpr('R.attr.ownerId == P.id');
      assert.strictEqual(evaluate({ R: { attr: { ownerId: 'u1' } }, P: { id: 'u1' } }), true);
      assert.strictEqual(evaluate({ R: { attr: { ownerId: 'u1' } }, P: { id: 'u2' } }), false);

      const shape = deserializePolicy(serializePolicy(dynamicDerivedRoles), codec);
      assert.strictEqual(typeof shape.definitions[0].condition.match, 'function');
    });

    it('should throw when asked to serialize a raw JavaScript function', () => {
      assert.throws(() => serializePolicy({ condition: { match: ({ P }) => P.id === 'x' } }), {
        code: 'ALX_ERR_EXPR_FORBIDDEN',
        name: 'KerberosExprError',
      });
    });

    it('should throw when a descriptor has a non-string $expr', () => {
      assert.throws(() => serializePolicy({ condition: { match: { $expr: 42 } } }), {
        code: 'ALX_ERR_EXPR_SYNTAX',
        name: 'KerberosExprError',
      });
      assert.throws(() => codec.deserialize({ condition: { match: { $expr: null } } }), {
        code: 'ALX_ERR_EXPR_SYNTAX',
        name: 'KerberosExprError',
      });
    });

    it('should accept a full codec object (createSafeExprCodec result) as codec option', async () => {
      // createSafeExprCodec returns an object with deserialize — Kerberos treats it
      // as codec.deserialize (custom path), which produces the same result.
      const fullCodec = createSafeExprCodec({ jsep });
      const kerberos = new Kerberos([], [], { cache: createPolicyCache(await buildCache(), { codec: fullCodec }) });
      assert.strictEqual(await kerberos.isAllowed({ principal: owner, action: 'view', resource: openDoc }), true);
    });
  });

  describe('safe language builtins (Date, Math, parseInt, ...)', () => {
    it('should support new Date() and Date.now()', () => {
      const before = Date.now();
      const now = codec.compileExpr('Date.now()')({});
      const after = Date.now();
      assert.ok(now >= before && now <= after);
      assert.ok(codec.compileExpr('new Date()')({}) instanceof Date);
    });

    it('should support new Date(value) and Date instance methods', () => {
      const iso = '2024-06-01T12:00:00.000Z';
      const ctx = { R: { attr: { createdAt: iso } }, P: {}, V: {}, C: {} };
      const getTime = codec.compileExpr('new Date(R.attr.createdAt).getTime()')(ctx);
      assert.strictEqual(getTime, new Date(iso).getTime());
      assert.strictEqual(codec.compileExpr('new Date(R.attr.createdAt).toISOString()')(ctx), iso);
    });

    it('should support Date.parse and Date.UTC', () => {
      assert.strictEqual(codec.compileExpr('Date.parse("2024-01-01")')({}), Date.parse('2024-01-01'));
      assert.strictEqual(codec.compileExpr('Date.UTC(2024, 0, 1)')({}), Date.UTC(2024, 0, 1));
    });

    it('should support parseInt, parseFloat, Number, String and Boolean', () => {
      assert.strictEqual(codec.compileExpr('parseInt("42", 10)')({}), 42);
      assert.strictEqual(codec.compileExpr('parseFloat("3.14")')({}), 3.14);
      assert.strictEqual(codec.compileExpr('Number("7")')({}), 7);
      assert.strictEqual(codec.compileExpr('String(123)')({}), '123');
      assert.strictEqual(codec.compileExpr('Boolean(0)')({}), false);
      assert.strictEqual(codec.compileExpr('isNaN("x")')({}), true);
      assert.strictEqual(codec.compileExpr('isFinite(100)')({}), true);
    });

    it('should evaluate a time-window condition equivalent to the expense delete rule', () => {
      const thirtyMinutesAgo = new Date(Date.now() - 30 * 60 * 1000).toISOString();
      const twoHoursAgo = new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString();
      const expr = '(Date.now() - new Date(R.attr.createdAt).getTime()) < 3600000';
      const evaluate = codec.compileExpr(expr);

      assert.strictEqual(evaluate({ R: { attr: { createdAt: thirtyMinutesAgo } } }), true);
      assert.strictEqual(evaluate({ R: { attr: { createdAt: twoHoursAgo } } }), false);
    });

    it('should resolve a cached policy that uses Date expressions', async () => {
      const recentCreatedAt = new Date(Date.now() - 30 * 60 * 1000).toISOString();
      const policy = {
        resourcePolicy: {
          version: 'default',
          resource: 'expense',
          rules: [
            {
              name: 'delete-within-hour',
              actions: ['delete'],
              effect: Effect.Allow,
              roles: ['USER'],
              condition: {
                match: {
                  $expr: "(Date.now() - new Date(R.attr.createdAt).getTime()) < 3600000 && R.attr.status == 'OPEN'",
                },
              },
            },
          ],
        },
      };

      const keyv = new Keyv();
      await keyv.set('resource:expense:default:', serializePolicy(policy, { jsep }));
      const kerberos = new Kerberos([], [], {
        cache: createPolicyCache(keyv, { codec: createSafeExprCodec({ jsep }) }),
      });

      const resource = { id: 'e1', kind: 'expense', attr: { createdAt: recentCreatedAt, status: 'OPEN' } };
      assert.strictEqual(await kerberos.isAllowed({ principal: owner, action: 'delete', resource }), true);
    });

    it('should reject disallowed constructors and functions', () => {
      const ctx = { P: {}, R: { attr: {} }, V: {}, C: {} };
      assert.throws(() => codec.compileExpr('new Function("return process")()')(ctx), {
        code: 'ALX_ERR_EXPR_FORBIDDEN',
        name: 'KerberosExprError',
      });
      assert.throws(() => codec.compileExpr('new Object()')(ctx), {
        code: 'ALX_ERR_EXPR_FORBIDDEN',
        name: 'KerberosExprError',
      });
      assert.throws(() => codec.compileExpr('eval("1")')(ctx), {
        code: 'ALX_ERR_EXPR_FORBIDDEN',
        name: 'KerberosExprError',
      });
      assert.throws(() => codec.compileExpr('Date.constructor("return 1")()')(ctx), {
        code: 'ALX_ERR_EXPR_FORBIDDEN',
        name: 'KerberosExprError',
      });
    });
  });

  describe('security: AST allowlist rejects dangerous expressions', () => {
    const ctx = { P: { id: 'u1', roles: ['USER'] }, R: { attr: {} }, V: {}, C: {} };

    const vectors = [
      "P['constructor']['constructor']('return process')()",
      "P['cons' + 'tructor']['cons' + 'tructor']('return process')()",
      'Reflect.apply(P.constructor.constructor, null, [])',
      'P.__proto__',
      'P.constructor',
      'R.attr.x = 1',
      'a in b',
      'process.exit(1)',
      'globalThis.process',
      'require("fs")',
      'new Function("return process")()',
      'new Object()',
      'eval("1")',
    ];

    for (const expr of vectors) {
      it(`should reject: ${expr}`, () => {
        assert.throws(() => codec.compileExpr(expr)(ctx), KerberosExprError);
      });
    }

    it('should resolve unicode-escaped constructor access to undefined, never the constructor', () => {
      // jsep does not decode \u escapes, so the property is a literal miss.
      const value = codec.compileExpr(String.raw`P['\u0063onstructor']`)(ctx);
      assert.strictEqual(typeof value, 'undefined');
    });

    it('should reject a malicious policy document during deserialization', () => {
      const malicious = {
        resourcePolicy: {
          version: 'default',
          resource: 'document',
          rules: [
            {
              actions: ['view'],
              effect: Effect.Allow,
              roles: ['USER'],
              condition: { match: { $expr: "P['constructor']['constructor']('return process')()" } },
            },
          ],
        },
      };
      assert.throws(() => deserializePolicy(malicious, codec), {
        code: 'ALX_ERR_EXPR_FORBIDDEN',
        name: 'KerberosExprError',
      });
    });
  });

  describe('compatibility: behavior is unchanged without a cache', () => {
    it('should fall back to EFFECT_DENY without throwing when no policy is found', async () => {
      const kerberos = new Kerberos([], []);
      assert.strictEqual(await kerberos.isAllowed({ principal: owner, action: 'view', resource: openDoc }), false);
    });

    it('should ignore cache for policies that exist in memory', async () => {
      const keyv = new Keyv();
      // A poisoned cache entry must never be consulted when the in-memory policy hits.
      await keyv.set('resource:document:default:', { not: 'a policy' });

      const inMemory = {
        resourcePolicy: {
          version: 'default',
          resource: 'document',
          rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
        },
      };
      const kerberos = new Kerberos([inMemory], [], { cache: createPolicyCache(keyv) });
      assert.strictEqual(await kerberos.isAllowed({ principal: owner, action: 'view', resource: openDoc }), true);
    });

    it('should use cached values as-is when no codec is provided (no $expr deserialization)', async () => {
      // Plain JSON policies without $expr descriptors can be cached and restored
      // without any codec — Kerberos passes the raw value to the policy constructor.
      const policy = {
        resourcePolicy: {
          version: 'default',
          resource: 'plain',
          rules: [{ actions: ['read'], effect: Effect.Allow, roles: ['USER'] }],
        },
      };
      const keyv = new Keyv();
      await keyv.set('resource:plain:default:', policy);
      const kerberos = new Kerberos([], [], { cache: createPolicyCache(keyv) }); // no codec
      const resource = { id: 'p1', kind: 'plain', attr: {} };
      assert.strictEqual(await kerberos.isAllowed({ principal: owner, action: 'read', resource }), true);
    });
  });

  describe('AST caching', () => {
    it('should reuse the cached AST for repeated identical expressions', () => {
      const a = codec.compileExpr('R.attr.ownerId == P.id');
      const b = codec.compileExpr('R.attr.ownerId == P.id');
      const ctx = { R: { attr: { ownerId: 'u1' } }, P: { id: 'u1' } };
      assert.strictEqual(a(ctx), true);
      assert.strictEqual(b(ctx), true);
    });
  });

  describe('resource limits (configurable, safe defaults)', () => {
    it('should reject expressions longer than maxExprLength', () => {
      const limited = createSafeExprCodec({ jsep, maxExprLength: 32 });
      assert.throws(() => limited.compileExpr(`P.id == '${'x'.repeat(64)}'`), {
        code: 'ALX_ERR_EXPR_LIMIT',
        name: 'KerberosExprError',
      });
      // Under the limit still works.
      assert.strictEqual(limited.compileExpr("P.id == 'u1'")({ P: { id: 'u1' } }), true);
    });

    it('should reject expressions nested deeper than maxDepth', () => {
      const limited = createSafeExprCodec({ jsep, maxDepth: 4 });
      assert.throws(() => limited.compileExpr(`${'!'.repeat(20)}P.flag`), {
        code: 'ALX_ERR_EXPR_LIMIT',
        name: 'KerberosExprError',
      });
    });

    it('should cap strings BUILT by expressions (repeat/padStart/padEnd) at maxBuiltStringLength', () => {
      // The length/depth limits bound the expression itself; without this cap
      // a tiny expression could allocate a ~0.5GB string per evaluation —
      // memory exhaustion from exactly the compromised-store threat the
      // limits exist for.
      const evalOne = (expr) => codec.compileExpr(expr)({ P: {}, R: {} });
      assert.throws(() => evalOne("'x'.repeat(2000000)"), { code: 'ALX_ERR_EXPR_LIMIT', name: 'KerberosExprError' });
      assert.throws(() => evalOne("'ab'.padStart(1000001)"), { code: 'ALX_ERR_EXPR_LIMIT', name: 'KerberosExprError' });
      assert.throws(() => evalOne("'ab'.padEnd(1000001)"), { code: 'ALX_ERR_EXPR_LIMIT', name: 'KerberosExprError' });
      // Under the cap the methods behave natively.
      assert.strictEqual(evalOne("'ab'.repeat(3)"), 'ababab');
      assert.strictEqual(evalOne("'7'.padStart(3, '0')"), '007');

      // Configurable, like the other limits; Infinity disables the cap.
      const tight = createSafeExprCodec({ jsep, maxBuiltStringLength: 8 });
      assert.throws(() => tight.compileExpr("'abc'.repeat(3)")({}), {
        code: 'ALX_ERR_EXPR_LIMIT',
        name: 'KerberosExprError',
      });
      const unbounded = createSafeExprCodec({ jsep, maxBuiltStringLength: Infinity });
      assert.strictEqual(unbounded.compileExpr("'x'.repeat(20)")({}).length, 20);
    });

    it('should accept deeper nesting when maxDepth is raised', () => {
      const relaxed = createSafeExprCodec({ jsep, maxDepth: 128 });
      // 40 negations (even count) of a falsy value evaluate back to false.
      const fn = relaxed.compileExpr(`${'!'.repeat(40)}P.flag`);
      assert.strictEqual(fn({ P: { flag: false } }), false);
      assert.strictEqual(fn({ P: { flag: true } }), true);
    });

    it('should bound the AST cache size with FIFO eviction (no unbounded growth)', () => {
      const bounded = createSafeExprCodec({ jsep, maxCachedExprs: 5 });
      for (let i = 0; i < 50; i++) {
        bounded.compileExpr(`P.id == 'user-${i}'`);
      }
      // No assertion on internals possible (cache is module-private); the
      // behavioral guarantee is that evaluation still works after churn.
      assert.strictEqual(bounded.compileExpr("P.id == 'user-49'")({ P: { id: 'user-49' } }), true);
    });

    it('should apply the default limits without configuration', () => {
      const fresh = createSafeExprCodec({ jsep });
      assert.throws(() => fresh.compileExpr(`P.id == '${'x'.repeat(5000)}'`), {
        code: 'ALX_ERR_EXPR_LIMIT',
        name: 'KerberosExprError',
      });
    });
  });
});
