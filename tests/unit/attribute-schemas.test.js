const { describe, it } = require('node:test');
const { strict: assert } = require('node:assert');
const metaschema = require('@alexify/metaschema');
const { fromJSONSchema } = require('@alexify/metaschema/generators');
const Ajv = require('ajv');
const { z } = require('zod');
const mini = require('zod/mini');

const { Kerberos, Effect } = require('../../index.js');
const { createLogger } = require('../../logging.js');
const { createPolicyCache } = require('../../caching.js');

// Attribute schema enforcement — Cerbos `schemas` parity: policies declare
// principalSchema/resourceSchema refs, the engine's `schemas` option maps the
// refs to validators and picks reject/warn/none. Semantics mirrored from
// Cerbos: reject denies every action with `validationErrors` on the result;
// warn reports the errors but leaves decisions alone; ignoreWhen skips
// validation only when EVERY requested action matches.

const EXPENSE_SCHEMA = {
  type: 'object',
  properties: {
    amount: { type: 'number' },
    ownerId: { type: 'string' },
  },
  required: ['amount'],
  additionalProperties: true,
};

const PRINCIPAL_SCHEMA = {
  type: 'object',
  properties: { department: { type: 'string' } },
  required: ['department'],
};

const ajv = new Ajv({ allErrors: true });
const compile = (schema) => ajv.compile(schema);

const buildEngine = ({ enforcement = 'reject', schemas, policies, options = {} } = {}) => {
  return new Kerberos(
    policies ?? [
      {
        resourcePolicy: {
          version: 'default',
          resource: 'expense',
          schemas: schemas ?? {
            principalSchema: { ref: 'principal.json' },
            resourceSchema: { ref: 'expense.json' },
          },
          rules: [{ actions: ['view', 'approve'], effect: Effect.Allow, roles: ['USER'] }],
        },
      },
    ],
    [],
    {
      schemas: {
        enforcement,
        compile,
        definitions: { 'expense.json': EXPENSE_SCHEMA, 'principal.json': PRINCIPAL_SCHEMA },
      },
      ...options,
    },
  );
};

const goodPrincipal = { id: 'u1', roles: ['USER'], attr: { department: 'finance' } };
const goodResource = { kind: 'expense', id: 'e1', attr: { amount: 100 } };

describe('attribute schemas — reject enforcement', () => {
  const kerberos = buildEngine();

  it('should decide normally, with no validationErrors, on valid attributes', async () => {
    assert.equal(await kerberos.isAllowed({ principal: goodPrincipal, resource: goodResource, action: 'view' }), true);
    const { results } = await kerberos.checkResources({
      principal: goodPrincipal,
      resources: [{ resource: goodResource, actions: ['view'] }],
    });
    assert.equal('validationErrors' in results[0], false);
  });

  it('should deny every action with SOURCE_RESOURCE errors on invalid resource attributes', async () => {
    const badResource = { kind: 'expense', id: 'e1', attr: { amount: 'lots' } };
    const { results } = await kerberos.checkResources({
      principal: goodPrincipal,
      resources: [{ resource: badResource, actions: ['view', 'approve'] }],
      includeMeta: true,
    });
    assert.deepEqual(results[0].actions, { view: Effect.Deny, approve: Effect.Deny });
    assert.equal(results[0].validationErrors.length, 1);
    assert.deepEqual(results[0].validationErrors[0], {
      path: '/amount',
      message: 'must be number',
      source: 'SOURCE_RESOURCE',
    });
    assert.equal(results[0].meta.actions.view.reason, 'invalid-attributes');
  });

  it('should deny with SOURCE_PRINCIPAL errors on invalid principal attributes', async () => {
    const badPrincipal = { id: 'u1', roles: ['USER'], attr: {} };
    const { results } = await kerberos.checkResources({
      principal: badPrincipal,
      resources: [{ resource: goodResource, actions: ['view'] }],
    });
    assert.equal(results[0].actions.view, Effect.Deny);
    assert.equal(results[0].validationErrors[0].source, 'SOURCE_PRINCIPAL');
  });

  it('should validate missing attr bags as empty objects', async () => {
    const bareResource = { kind: 'expense', id: 'e1' };
    const { results } = await kerberos.checkResources({
      principal: goodPrincipal,
      resources: [{ resource: bareResource, actions: ['view'] }],
    });
    assert.equal(results[0].actions.view, Effect.Deny);
    assert.equal(results[0].validationErrors.length, 1); // required: amount
  });

  it('should fail closed in isAllowed on invalid attributes', async () => {
    const badResource = { kind: 'expense', id: 'e1', attr: {} };
    assert.equal(await kerberos.isAllowed({ principal: goodPrincipal, resource: badResource, action: 'view' }), false);
  });

  it('should not let a principal policy rescue a rejected request', async () => {
    const engine = new Kerberos(
      [
        {
          resourcePolicy: {
            version: 'default',
            resource: 'expense',
            schemas: { resourceSchema: { ref: 'expense.json' } },
            rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
          },
        },
        {
          principalPolicy: {
            principal: 'u1',
            version: 'default',
            rules: [{ resource: 'expense', actions: [{ action: 'view', effect: Effect.Allow }] }],
          },
        },
      ],
      [],
      {
        schemas: { enforcement: 'reject', compile, definitions: { 'expense.json': EXPENSE_SCHEMA } },
      },
    );
    const badResource = { kind: 'expense', id: 'e1', attr: {} };
    assert.equal(await engine.isAllowed({ principal: goodPrincipal, resource: badResource, action: 'view' }), false);
  });

  it('should collect every error when the validator reports them all', async () => {
    const badBoth = await kerberos.checkResources({
      principal: { id: 'u1', roles: ['USER'], attr: {} },
      resources: [{ resource: { kind: 'expense', id: 'e1', attr: {} }, actions: ['view'] }],
    });
    const sources = badBoth.results[0].validationErrors.map((error) => error.source);
    assert.deepEqual(sources.sort(), ['SOURCE_PRINCIPAL', 'SOURCE_RESOURCE']);
  });
});

describe('attribute schemas — warn enforcement', () => {
  const kerberos = buildEngine({ enforcement: 'warn' });

  it('should report validationErrors but leave the decision alone', async () => {
    const badResource = { kind: 'expense', id: 'e1', attr: {} };
    const { results } = await kerberos.checkResources({
      principal: goodPrincipal,
      resources: [{ resource: badResource, actions: ['view'] }],
    });
    assert.equal(results[0].actions.view, Effect.Allow);
    assert.equal(results[0].validationErrors.length, 1);
  });

  it('should carry the validation errors in audit entries', async () => {
    const entries = [];
    const logger = { info: (entry) => entries.push(entry), debug: () => {} };
    const engine = buildEngine({ enforcement: 'warn', options: { logger: createLogger(logger) } });
    await engine.checkResources({
      principal: goodPrincipal,
      resources: [{ resource: { kind: 'expense', id: 'e1', attr: {} }, actions: ['view'] }],
    });
    const withErrors = entries.filter((entry) => entry.validationErrors);
    assert.equal(withErrors.length, 1);
    assert.equal(withErrors[0].validationErrors[0].source, 'SOURCE_RESOURCE');
  });
});

describe('attribute schemas — disabled', () => {
  it('should leave policies with schemas inert without the engine option (Cerbos default)', async () => {
    const engine = new Kerberos(
      [
        {
          resourcePolicy: {
            version: 'default',
            resource: 'expense',
            schemas: { resourceSchema: { ref: 'expense.json' } },
            rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
          },
        },
      ],
      [],
    );
    const badResource = { kind: 'expense', id: 'e1', attr: {} };
    assert.equal(await engine.isAllowed({ principal: goodPrincipal, resource: badResource, action: 'view' }), true);
  });

  it("should disable validation explicitly with enforcement: 'none'", async () => {
    const engine = buildEngine({ enforcement: 'none' });
    const badResource = { kind: 'expense', id: 'e1', attr: {} };
    assert.equal(await engine.isAllowed({ principal: goodPrincipal, resource: badResource, action: 'view' }), true);
  });
});

describe('attribute schemas — ignoreWhen', () => {
  const kerberos = buildEngine({
    schemas: { resourceSchema: { ref: 'expense.json', ignoreWhen: { actions: ['create', 'draft:*'] } } },
  });
  const badResource = { kind: 'expense', id: 'e1', attr: {} };

  it('should skip validation when EVERY action matches the globs', async () => {
    const { results } = await kerberos.checkResources({
      principal: goodPrincipal,
      resources: [{ resource: badResource, actions: ['create', 'draft:save'] }],
    });
    assert.equal('validationErrors' in results[0], false);
    assert.equal(results[0].actions.create, Effect.Deny); // rule-miss, not schema
  });

  it('should validate when any action falls outside the globs', async () => {
    const { results } = await kerberos.checkResources({
      principal: goodPrincipal,
      resources: [{ resource: badResource, actions: ['create', 'view'] }],
    });
    assert.equal(results[0].validationErrors.length, 1);
    assert.equal(results[0].actions.view, Effect.Deny);
  });
});

describe('attribute schemas — scope chains', () => {
  it('should use the most specific policy in the chain that declares schemas', async () => {
    const engine = new Kerberos(
      [
        {
          resourcePolicy: {
            version: 'default',
            resource: 'expense',
            schemas: { resourceSchema: { ref: 'strict.json' } },
            rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
          },
        },
        {
          resourcePolicy: {
            version: 'default',
            resource: 'expense',
            scope: 'acme',
            schemas: { resourceSchema: { ref: 'lenient.json' } },
            rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
          },
        },
      ],
      [],
      {
        schemas: {
          enforcement: 'reject',
          compile,
          definitions: {
            'strict.json': { type: 'object', required: ['amount'] },
            'lenient.json': { type: 'object' },
          },
        },
      },
    );
    const bare = { kind: 'expense', id: 'e1', attr: {} };
    // Scoped request → the acme policy's lenient schema applies.
    assert.equal(
      await engine.isAllowed({ principal: goodPrincipal, resource: { ...bare, scope: 'acme' }, action: 'view' }),
      true,
    );
    // Unscoped request → the base policy's strict schema applies.
    assert.equal(await engine.isAllowed({ principal: goodPrincipal, resource: bare, action: 'view' }), false);
  });
});

describe('attribute schemas — definition kinds and configuration errors', () => {
  const engineFor = (definition, rest) =>
    buildEngine({
      schemas: { resourceSchema: { ref: 'expense' } },
      options: { schemas: { definitions: { expense: definition }, ...rest } },
    });

  const resourceWith = (attr) => ({ kind: 'expense', id: 'e1', attr });

  const check = async (engine, attr) => {
    const resources = [{ resource: resourceWith(attr), actions: ['view'] }];
    const { results } = await engine.checkResources({ principal: goodPrincipal, resources });
    return results[0];
  };

  // An amount that is a number and a list of tags that are strings.
  const callable = Object.assign(() => assert.fail('a callable Standard Schema is not a validator function'), {
    '~standard': {
      version: 1,
      vendor: 'test',
      validate: ({ amount, tags = [] }) => {
        const issues = [];
        if (typeof amount !== 'number') issues.push({ message: 'not a number', path: ['amount'] });
        for (let i = 0; i < tags.length; i++) {
          if (typeof tags[i] !== 'string') {
            issues.push({ message: 'not a string', path: [{ key: 'tags' }, { key: i }] });
          }
        }
        return issues.length > 0 ? { issues } : { value: {} };
      },
    },
  });

  const TAGS_JSON_SCHEMA = {
    type: 'object',
    required: ['amount'],
    properties: { amount: { type: 'number' }, tags: { type: 'array', items: { type: 'string' } } },
  };

  const definitions = {
    metaschema: [
      metaschema.Schema.from({
        Struct: { unknown: 'ignore' },
        amount: 'number',
        tags: { array: 'string', required: false },
      }),
    ],
    Zod: [z.object({ amount: z.number(), tags: z.array(z.string()).optional() })],
    'zod/mini': [mini.object({ amount: mini.number(), tags: mini.optional(mini.array(mini.string())) })],
    'a callable Standard Schema': [callable],
    'a compiled Ajv schema': [ajv.compile(TAGS_JSON_SCHEMA)],
    'a JSON Schema compiled by Ajv': [TAGS_JSON_SCHEMA, { compile }],
    'a JSON Schema compiled by metaschema': [
      TAGS_JSON_SCHEMA,
      { compile: (schema) => fromJSONSchema(schema, { as: 'schema' }) },
    ],
  };
  for (const [name, [definition, rest]] of Object.entries(definitions)) {
    it(`should validate with ${name}`, async () => {
      const engine = engineFor(definition, rest);
      const valid = await check(engine, { amount: 1, tags: ['a'], unknown: true });
      assert.equal(valid.actions.view, Effect.Allow);
      assert.equal('validationErrors' in valid, false);
      const invalid = await check(engine, { amount: 'x', tags: ['a', 2] });
      assert.equal(invalid.actions.view, Effect.Deny);
      const paths = invalid.validationErrors.map(({ path }) => path);
      assert.deepEqual(paths, ['/amount', '/tags/1']);
      for (const { message, source } of invalid.validationErrors) {
        assert.equal(typeof message, 'string');
        assert.equal(source, 'SOURCE_RESOURCE');
      }
    });
  }

  it('should show conditions the attributes of the request, not the output of the schema', async () => {
    const seen = [];
    const condition = {
      match: ({ R }) => {
        seen.push(R.attr);
        return true;
      },
    };
    const engine = buildEngine({
      policies: [
        {
          resourcePolicy: {
            version: 'default',
            resource: 'expense',
            schemas: { resourceSchema: { ref: 'expense' } },
            rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'], condition }],
          },
        },
      ],
      options: { schemas: { definitions: { expense: z.object({ amount: z.string().transform(Number) }) } } },
    });
    const attr = { amount: '5', extra: true };
    await check(engine, attr);
    assert.deepEqual(seen, [{ amount: '5', extra: true }]);
  });

  it('should read what a validator function returns', async () => {
    const answers = [
      [undefined, null],
      [true, null],
      [[], null],
      [false, [{ path: '', message: 'does not match schema "expense"' }]],
      [['too much'], [{ path: '', message: 'too much' }]],
      [[{ path: '/amount', message: 'too much' }], [{ path: '/amount', message: 'too much' }]],
    ];
    for (const [answer, expected] of answers) {
      const { validationErrors = null } = await check(
        engineFor(() => answer),
        {},
      );
      const withSource = expected === null ? null : expected.map((error) => ({ ...error, source: 'SOURCE_RESOURCE' }));
      assert.deepEqual(validationErrors, withSource);
    }
  });

  it('should refuse a Standard Schema that fails without an issue', async () => {
    const silent = { '~standard': { version: 1, vendor: 'test', validate: () => ({ issues: [] }) } };
    const { actions, validationErrors } = await check(engineFor(silent), {});
    assert.equal(actions.view, Effect.Deny);
    assert.equal(validationErrors.length, 1);
  });

  it('should never read a promise or a wrong answer as valid, whatever onError says', async () => {
    const seen = [];
    const onRejection = (reason) => seen.push(reason);
    process.on('unhandledRejection', onRejection);
    const standard = (validate) => ({ '~standard': { version: 1, vendor: 'test', validate } });
    try {
      for (const definition of [
        z.object({ amount: z.number().refine(async () => true) }),
        async () => [],
        async () => Promise.reject(new Error('late')),
        () => 'fine',
        standard(() => undefined),
        standard(() => true),
      ]) {
        const engine = buildEngine({
          schemas: { resourceSchema: { ref: 'expense' } },
          options: { onError: 'deny', schemas: { definitions: { expense: definition } } },
        });
        const request = { principal: goodPrincipal, resource: resourceWith({ amount: 1 }), action: 'view' };
        await assert.rejects(engine.isAllowed(request), {
          name: 'KerberosValidationError',
          code: 'ALX_ERR_INVALID_OPTION',
        });
      }
      await new Promise((resolve) => setImmediate(resolve));
      assert.deepEqual(seen, []);
    } finally {
      process.off('unhandledRejection', onRejection);
    }
  });

  it('should refuse at construction what cannot validate', () => {
    const cases = [
      [{ type: 'object' }, {}, /schemas\.compile/],
      [{ type: 'object' }, { compile: () => ({}) }, /must return a Standard Schema/],
      [{ type: 'object' }, { compile: () => undefined }, /must return a Standard Schema/],
      [{ type: 'object' }, { compile: ajv }, /compile/],
      [{ safeParse() {} }, { compile }, /3\.24/],
      ['expense.json', { compile }, /expected a Standard Schema/],
      [null, { compile }, /expected a Standard Schema/],
      [[], { compile }, /expected a Standard Schema/],
    ];
    for (const [definition, rest, message] of cases) {
      assert.throws(() => engineFor(definition, rest), {
        name: 'KerberosConfigError',
        code: 'ALX_ERR_INVALID_OPTION',
        message,
      });
    }
  });

  it('should pass the ref to compile', () => {
    const refs = [];
    engineFor(
      { type: 'object' },
      {
        compile: (schema, ref) => {
          refs.push(ref);
          return ajv.compile(schema);
        },
      },
    );
    assert.deepEqual(refs, ['expense']);
  });

  it('should throw on a policy referencing an undefined schema (always, regardless of onError)', async () => {
    const engine = new Kerberos(
      [
        {
          resourcePolicy: {
            version: 'default',
            resource: 'expense',
            schemas: { resourceSchema: { ref: 'missing.json' } },
            rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
          },
        },
      ],
      [],
      { onError: 'deny', schemas: { definitions: {} } },
    );
    await assert.rejects(engine.isAllowed({ principal: goodPrincipal, resource: goodResource, action: 'view' }), {
      code: 'ALX_ERR_SCHEMA_NOT_FOUND',
      name: 'KerberosValidationError',
    });
  });

  it('should reject invalid enforcement levels', () => {
    assert.throws(() => new Kerberos([], [], { schemas: { enforcement: 'maybe', definitions: {} } }), {
      code: 'ALX_ERR_INVALID_OPTION',
      name: 'KerberosConfigError',
    });
  });

  it('should reject malformed schemas blocks in policies', () => {
    assert.throws(
      () =>
        new Kerberos(
          [
            {
              resourcePolicy: {
                version: 'default',
                resource: 'expense',
                schemas: { resourceSchema: { ref: '' } },
                rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
              },
            },
          ],
          [],
        ),
      { code: 'ALX_ERR_INVALID_POLICY', message: /ref/ },
    );
  });
});

describe('attribute schemas — driver parity', () => {
  it('should agree with the sync driver in the async driver (cache-backed)', async () => {
    const policies = [
      {
        resourcePolicy: {
          version: 'default',
          resource: 'expense',
          schemas: { resourceSchema: { ref: 'expense.json' } },
          rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
        },
      },
    ];
    const schemas = { enforcement: 'reject', compile, definitions: { 'expense.json': EXPENSE_SCHEMA } };
    const syncEngine = new Kerberos(policies, [], { schemas });
    const asyncEngine = new Kerberos(policies, [], { schemas, cache: createPolicyCache(new Map()) });

    for (const attr of [{ amount: 1 }, {}, { amount: 'x' }]) {
      const args = {
        principal: goodPrincipal,
        resources: [{ resource: { kind: 'expense', id: 'e1', attr }, actions: ['view'] }],
      };
      const [syncResult, asyncResult] = await Promise.all([
        syncEngine.checkResources(args),
        asyncEngine.checkResources(args),
      ]);
      assert.deepEqual(syncResult.results[0].actions, asyncResult.results[0].actions);
      assert.deepEqual(syncResult.results[0].validationErrors, asyncResult.results[0].validationErrors);
    }
  });
});

describe('attribute schemas — batches', () => {
  const kindPolicy = (resource, principalSchema) => ({
    resourcePolicy: {
      version: 'default',
      resource,
      schemas: { principalSchema, resourceSchema: { ref: 'resource' } },
      rules: [{ actions: ['view', 'create'], effect: Effect.Allow, roles: ['USER'] }],
    },
  });

  // Counts what each schema was asked about.
  const buildCounting = (options = {}) => {
    const seen = { principal: [], strict: [], resource: [] };
    const requires =
      (name, key) =>
      ({ ...attr }) => {
        seen[name].push(attr);
        return attr[key] === undefined ? [{ path: `/${key}`, message: 'is required' }] : [];
      };
    const definitions = {
      principal: requires('principal', 'department'),
      strict: requires('strict', 'clearance'),
      resource: requires('resource', 'amount'),
    };
    const policies = [
      kindPolicy('expense', { ref: 'principal' }),
      kindPolicy('report', { ref: 'principal', ignoreWhen: { actions: ['create'] } }),
      kindPolicy('secret', { ref: 'strict' }),
    ];
    return { seen, engine: new Kerberos(policies, [], { schemas: { definitions }, ...options }) };
  };

  const entry = (id, kind = 'expense', actions = ['view']) => ({
    resource: { id, kind, attr: { amount: 1 } },
    actions,
  });
  const user = (attr) => ({ id: 'u1', roles: ['USER'], attr });
  const effectsOf = ({ results }) => results.map(({ actions }) => Object.values(actions)[0]);

  const drivers = {
    sync: () => ({}),
    async: () => ({ cache: createPolicyCache(new Map()) }),
  };

  for (const driver of Object.keys(drivers)) {
    it(`should validate the principal once and every resource (${driver} driver)`, async () => {
      const { engine, seen } = buildCounting(drivers[driver]());
      const resources = [entry('1'), entry('2'), entry('3', 'report'), entry('4', 'secret'), entry('5', 'secret')];
      const principal = user({ department: 'IT', clearance: 1 });
      const response = await engine.checkResources({ principal, resources });
      assert.deepEqual(effectsOf(response), Array(5).fill(Effect.Allow));
      assert.equal(seen.principal.length, 1);
      assert.equal(seen.strict.length, 1);
      assert.equal(seen.resource.length, 5);
    });

    it(`should report the failures of the principal on every resource (${driver} driver)`, async () => {
      const { engine } = buildCounting(drivers[driver]());
      const resources = [entry('1', 'report', ['create']), entry('2'), entry('3', 'report'), entry('4', 'secret')];
      const response = await engine.checkResources({ principal: user({ clearance: 1 }), resources });
      const { Allow, Deny } = Effect;
      assert.deepEqual(effectsOf(response), [Allow, Deny, Deny, Allow]);
      const failure = { path: '/department', message: 'is required', source: 'SOURCE_PRINCIPAL' };
      assert.deepEqual(response.results[1].validationErrors, [failure]);
      assert.deepEqual(response.results[2].validationErrors, [failure]);
      assert.notEqual(response.results[1].validationErrors[0], response.results[2].validationErrors[0]);
    });
  }

  it('should validate again in the next call', async () => {
    const { engine, seen } = buildCounting();
    const principal = user({ department: 'IT' });
    const resources = [entry('1'), entry('2')];
    assert.deepEqual(effectsOf(await engine.checkResources({ principal, resources })), [Effect.Allow, Effect.Allow]);
    delete principal.attr.department;
    assert.deepEqual(effectsOf(await engine.checkResources({ principal, resources })), [Effect.Deny, Effect.Deny]);
    assert.equal(seen.principal.length, 2);
  });

  it('should validate again for every resource when a hook runs between them', async () => {
    const hooks = {
      beforeResource({ args }, { index }) {
        if (index === 1) delete args.principal.attr.department;
      },
    };
    const { engine, seen } = buildCounting({ hooks, maxConcurrency: 1 });
    const resources = [entry('1'), entry('2')];
    const response = await engine.checkResources({ principal: user({ department: 'IT' }), resources });
    assert.deepEqual(effectsOf(response), [Effect.Allow, Effect.Deny]);
    assert.equal(seen.principal.length, 2);
  });
});
