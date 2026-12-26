const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const metaschema = require('@alexify/metaschema');
const { toJSONSchema } = require('@alexify/metaschema/generators');
const Ajv2020 = require('ajv/dist/2020');
const jsep = require('jsep');

const {
  Conditions,
  DerivedRoles,
  Effect,
  Kerberos,
  PrincipalPolicy,
  ResourcePolicy,
  RolePolicy,
} = require('../../index.js');
const { RelationSchema } = require('../../relations.js');
const { createSchemas } = require('../../schemas.js');
const { args, policies } = require('../fixtures/shapes.js');
const { createPolicyCache } = require('../../caching.js');
const { createSafeExprCodec, deserializePolicy, serializePolicy } = require('../../codec.js');
const { planner } = require('../../planning.js');

// The engine checks shapes on its own, so these schemas are a second reading of
// the same rules. Every row is put to both, and both must give the verdict of
// the table.

const schemas = createSchemas(metaschema);
const codec = createSafeExprCodec({ jsep });

const CLASSES = {
  resourcePolicy: ResourcePolicy,
  principalPolicy: PrincipalPolicy,
  rolePolicy: RolePolicy,
  derivedRoles: DerivedRoles,
};

const accepts = (make) => {
  try {
    make();
    return true;
  } catch {
    return false;
  }
};

const eachRow = (table, visit) => {
  for (const [kind, verdicts] of Object.entries(table)) {
    for (const [verdict, rows] of Object.entries(verdicts)) {
      for (const [name, value] of Object.entries(rows)) visit(kind, name, value, verdict === 'valid');
    }
  }
};

/** The document a policy in code would be stored as: every function an expression. */
const toDocument = (value) => {
  if (typeof value === 'function') return { $expr: 'true' };
  if (Array.isArray(value)) return value.map(toDocument);
  if (typeof value !== 'object' || value === null) return value;
  const document = {};
  for (const key of Object.keys(value)) if (value[key] !== undefined) document[key] = toDocument(value[key]);
  return document;
};

describe('schemas agree with the engine', () => {
  eachRow(args, (method, name, value, isValid) => {
    it(`should ${isValid ? 'accept' : 'refuse'} ${method} arguments with ${name}`, () => {
      const result = schemas.args[method].check(value);
      assert.equal(result.valid, isValid, result.errors.join('\n'));
    });
  });

  eachRow(policies, (kind, name, policy, isValid) => {
    it(`should ${isValid ? 'accept' : 'refuse'} ${kind} in code with ${name}`, () => {
      const result = schemas.policies[kind].check(policy);
      assert.equal(result.valid, isValid, result.errors.join('\n'));
    });

    it(`should ${isValid ? 'accept' : 'refuse'} ${kind} as a document with ${name}`, () => {
      const document = JSON.parse(JSON.stringify(toDocument(policy)));
      const result = schemas.documents[kind].check(document);
      assert.equal(result.valid, isValid, result.errors.join('\n'));
      const Policy = CLASSES[kind];
      assert.equal(
        accepts(() => new Policy(deserializePolicy(document, codec))),
        isValid,
      );
    });
  });

  it('should refuse an expression with other keys beside it, which would be dropped', () => {
    const $expr = 'true';
    const policyOf = (parts) => ({
      rolePolicy: { role: 'USER', version: 'default', rules: [{ resource: 'doc', allowActions: ['view'], ...parts }] },
    });
    for (const document of [
      policyOf({ condition: { match: { $expr, none: [{ $expr }] } } }),
      policyOf({ output: { $expr, when: { ruleActivated: { $expr } } } }),
    ]) {
      assert.equal(schemas.documents.rolePolicy.check(document).valid, false);
      assert.throws(() => deserializePolicy(document, codec), { code: 'ALX_ERR_EXPR_SYNTAX', message: /\$expr/ });
      assert.throws(() => serializePolicy(document), { code: 'ALX_ERR_EXPR_SYNTAX' });
    }
  });

  it('should refuse what planResources refuses to plan', async () => {
    const kerberos = new Kerberos([], [], { planner });
    const plan = { principal: { id: 'sally', roles: ['USER'] }, resource: { kind: 'doc' } };
    for (const wrong of [
      {},
      { action: '*' },
      { action: '' },
      { action: 'a', actions: ['a'] },
      { actions: ['a', '*'] },
    ]) {
      assert.equal(schemas.args.planResources.check({ ...plan, ...wrong }).valid, false);
      await assert.rejects(kerberos.planResources({ ...plan, ...wrong }), { code: 'ALX_ERR_VALIDATION' });
    }
  });
});

describe('the schema of relation schemas', () => {
  const schemaOf = (doc, rest) => ({ relationSchema: { definitions: { user: {}, doc }, ...rest } });
  const relations = { viewer: ['user'], banned: ['user', 'user:*'], parent: ['doc'] };
  const permit = (view) => schemaOf({ relations, permissions: { view } });
  const expression = { match: { $expr: 'ctx.open' } };

  const valid = {
    'relations of every form': schemaOf(
      { relations: { viewer: ['user', { type: 'user', wildcard: true }, { type: 'user', caveat: 'open' }] } },
      { caveats: { open: expression }, description: 'documents' },
    ),
    'a reference': permit('viewer'),
    'an arrow': permit({ via: 'parent', permission: 'viewer', all: true }),
    'nested operators': permit({ anyOf: ['viewer', { exclude: { base: 'viewer', subtract: ['banned'] } }] }),
  };
  const malformed = {
    'no definitions': { relationSchema: { definitions: {} } },
    'an unknown key': schemaOf({}, { caveat: {} }),
    'an unknown key of a definition': schemaOf({ permission: {} }),
    'an empty relation': schemaOf({ relations: { viewer: [] } }),
    'an unknown key of a subject type': schemaOf({ relations: { viewer: [{ type: 'user', caveatt: 'open' }] } }),
    'a wildcard that is no boolean': schemaOf({ relations: { viewer: [{ type: 'user', wildcard: 1 }] } }),
    'two operators': permit({ anyOf: ['viewer'], allOf: ['viewer'] }),
    'no operator': permit({}),
    'an arrow without a permission': permit({ via: 'parent' }),
    'an arrow whose all is no boolean': permit({ via: 'parent', permission: 'viewer', all: 1 }),
    'all beside anyOf': permit({ anyOf: ['viewer'], all: true }),
    'an exclusion without subtract': permit({ exclude: { base: 'viewer' } }),
    'a caveat without match': schemaOf({}, { caveats: { open: {} } }),
    'a caveat with an unknown operator': schemaOf({}, { caveats: { open: { match: { nome: [expression.match] } } } }),
  };

  eachRow({ relationSchema: { valid, malformed } }, (_, name, document, isValid) => {
    it(`should ${isValid ? 'accept' : 'refuse'} ${name}`, () => {
      const caveats = createSafeExprCodec({ jsep, roots: ['P', 'ctx'] });
      assert.equal(
        accepts(() => new RelationSchema(document, { codec: caveats })),
        isValid,
      );
      assert.equal(schemas.documents.relationSchema.check(document).valid, isValid);
      assert.equal(schemas.policies.relationSchema.check(caveats.deserialize(document)).valid, isValid);
    });
  });
});

describe('the schema of decision metadata', () => {
  const principal = { id: 'sally', roles: ['USER'] };
  const boom = () => {
    throw new Error('boom');
  };

  it('should accept what the engine reports', async () => {
    const rule = { actions: ['view'], effect: Effect.Allow, roles: ['USER'] };
    const policyOf = (resource, rules, extra) => ({
      resourcePolicy: { resource, version: 'default', rules, ...extra },
    });
    const kerberos = new Kerberos(
      [
        policyOf('open', [rule]),
        policyOf('failing', [{ ...rule, condition: { match: boom } }]),
        policyOf('strict', [rule], { schemas: { resourceSchema: { ref: 'never' } } }),
        policyOf('related', [{ actions: ['view'], effect: Effect.Allow, derivedRoles: ['viewer'] }], {
          importDerivedRoles: ['common'],
        }),
      ],
      [{ name: 'common', definitions: [{ name: 'viewer', relation: 'viewer' }] }],
      { schemas: { definitions: { never: () => false } }, cache: createPolicyCache(new Map()) },
    );
    const resources = ['open', 'failing', 'strict', 'related', 'unknown'].map((kind) => ({
      resource: { id: 'r1', kind },
      actions: ['view', 'edit'],
    }));
    const { results } = await kerberos.checkResources({ principal, resources, includeMeta: true });
    const reasons = new Set();
    for (const { meta } of results) {
      const result = schemas.meta.check(meta);
      assert.ok(result.valid, result.errors.join('\n'));
      for (const { reason } of Object.values(meta.actions)) reasons.add(reason);
    }
    assert.deepEqual([...reasons].sort(), [
      'evaluation-error',
      'invalid-attributes',
      'policy-miss',
      'rule-miss',
      undefined,
    ]);
  });

  it('should refuse an unknown reason and an unknown source', () => {
    assert.equal(schemas.meta.check({ actions: { view: { reason: 'because' } } }).valid, false);
    assert.equal(schemas.meta.check({ actions: { view: {} }, resolution: [{ source: 'moon' }] }).valid, false);
  });
});

describe('createSchemas', () => {
  it('should say where the mistake is', () => {
    const rules = [{ resource: 'doc', allowActions: ['view'], condition: { match: { all: [{ $exp: 'true' }] } } }];
    const { errors } = schemas.documents.rolePolicy.check({ rolePolicy: { role: 'USER', version: 'default', rules } });
    assert.match(errors[0], /rolePolicy\.rules\[0\]\.condition\.match\.all\[0\]/);
  });

  it('should accept instances of the parts in code', () => {
    const condition = new Conditions({ match: () => true });
    const rules = [{ resource: 'doc', allowActions: ['view'], condition }];
    assert.ok(schemas.policies.rolePolicy.check({ rolePolicy: { role: 'USER', version: 'default', rules } }).valid);
  });

  it('should be Standard Schemas', () => {
    const { validate } = schemas.args.isAllowed['~standard'];
    assert.deepEqual(validate({ principal: { id: 'sally', roles: [] } }).issues[0].path, ['principal', 'roles']);
  });

  it('should export documents and arguments as JSON Schema with the same verdict on what is valid', () => {
    const ajv = new Ajv2020({ strict: false });
    for (const [group, table] of [
      ['args', args],
      ['documents', policies],
    ]) {
      for (const kind of Object.keys(table)) {
        const validate = ajv.compile(toJSONSchema(schemas[group][kind]));
        for (const [name, value] of Object.entries(table[kind].valid)) {
          assert.ok(validate(JSON.parse(JSON.stringify(toDocument(value)))), `${kind}: ${name}`);
        }
      }
    }
  });

  it('should refuse anything but metaschema', () => {
    for (const wrong of [undefined, null, {}, { Schema: metaschema.Schema }, metaschema.Schema]) {
      assert.throws(() => createSchemas(wrong), { name: 'KerberosConfigError', code: 'ALX_ERR_INVALID_OPTION' });
    }
  });
});
