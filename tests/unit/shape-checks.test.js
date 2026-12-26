const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const {
  Constants,
  DerivedRoles,
  Effect,
  Kerberos,
  Outputs,
  PrincipalPolicy,
  ResourcePolicy,
} = require('../../index.js');
const { RolePolicy, Variables } = require('../../index.js');
const { RelationResolver, RelationSchema, parseTuple } = require('../../relations.js');
const { KerberosTest, KerberosTests, PrincipalMock, PrincipalsMock, ResourceMock } = require('../../tests.js');
const { args, policies } = require('../fixtures/shapes.js');
const { planner } = require('../../planning.js');

const CLASSES = {
  resourcePolicy: ResourcePolicy,
  principalPolicy: PrincipalPolicy,
  rolePolicy: RolePolicy,
  derivedRoles: DerivedRoles,
};

describe('the shape of policies', () => {
  for (const [kind, { valid, malformed }] of Object.entries(policies)) {
    const Policy = CLASSES[kind];
    for (const [name, document] of Object.entries(valid)) {
      it(`should accept ${kind} with ${name}`, () => {
        assert.ok(new Policy(document));
      });
    }
    for (const [name, document] of Object.entries(malformed)) {
      it(`should refuse ${kind} with ${name}`, () => {
        assert.throws(() => new Policy(document), { name: 'KerberosPolicyError', code: 'ALX_ERR_INVALID_POLICY' });
      });
    }
  }

  it('should name the place in the policy', () => {
    const output = { when: { ruleActivated: 1 } };
    const rules = [{ actions: ['view'], effect: Effect.Allow, roles: ['*'], output }];
    const policy = { resourcePolicy: { resource: 'doc', version: 'default', scope: 'acme', rules } };
    assert.throws(() => new ResourcePolicy(policy), {
      message: 'Invalid policy resource.doc.vdefault/acme rules[0].output.when.ruleActivated: expected a function',
    });
  });

  it('should point to the codec when an expression is not compiled', () => {
    for (const make of [
      () => new Variables({ isOwner: { $expr: 'true' } }),
      () => new Outputs({ $expr: '1' }),
      () => new Outputs({ when: { ruleActivated: { $expr: '1' } } }),
    ]) {
      assert.throws(make, { code: 'ALX_ERR_INVALID_POLICY', message: /deserializePolicy/ });
    }
  });

  it('should check the parts that are constructed on their own', () => {
    for (const make of [() => new Constants([]), () => new Variables(null), () => new Outputs(undefined)]) {
      assert.throws(make, { code: 'ALX_ERR_INVALID_POLICY' });
    }
  });
});

describe('the shape of request arguments', () => {
  const rules = [{ actions: ['*'], effect: Effect.Allow, roles: ['*'] }];
  const policy = { resourcePolicy: { resource: 'doc', version: 'default', rules } };
  const kerberos = new Kerberos([policy], [], { planner });
  // `deny` must not turn a malformed request into a decision.
  const denying = new Kerberos([policy], [], { planner, onError: 'deny' });
  for (const [method, { valid, malformed }] of Object.entries(args)) {
    for (const [name, value] of Object.entries(valid)) {
      it(`should accept ${method} with ${name}`, async () => {
        await assert.doesNotReject(kerberos[method](value));
      });
    }
    for (const [name, value] of Object.entries(malformed)) {
      it(`should refuse ${method} with ${name}`, async () => {
        const isRefusal = (error) => {
          assert.equal(error.code, 'ALX_ERR_VALIDATION');
          assert.match(error.message, new RegExp(`^Invalid ${method} arguments`));
          return true;
        };
        await assert.rejects(denying[method](value), isRefusal);
      });
    }
  }

  it('should say where the mistake is, as a JSON pointer', async () => {
    const resources = [{ resource: { id: 'd1', kind: 'doc' }, actions: ['view', 1] }];
    await assert.rejects(kerberos.checkResources({ principal: { id: 'sally', roles: ['USER'] }, resources }), {
      details: [{ path: '/resources/0/actions/1', message: 'must be a string' }],
    });
  });
});

describe('the shape of relations', () => {
  const schemaOf = (definitions, rest) => ({ relationSchema: { definitions: { user: {}, ...definitions }, ...rest } });
  const doc = (body) => schemaOf({ doc: { relations: { viewer: ['user'], parent: ['doc'] }, ...body } });

  const malformed = {
    'an unknown key': schemaOf({}, { caveat: {} }),
    'an unknown key of a definition': doc({ permission: {} }),
    'relations that are a list': schemaOf({ doc: { relations: ['viewer'] } }),
    'permissions that are a list': doc({ permissions: ['view'] }),
    'an unknown key of a subject type': schemaOf({ doc: { relations: { viewer: [{ type: 'user', caveatt: 'x' }] } } }),
    'a wildcard that is no boolean': schemaOf({ doc: { relations: { viewer: [{ type: 'user', wildcard: 'no' }] } } }),
    'an unknown key of an arrow': doc({ permissions: { view: { via: 'parent', permission: 'viewer', al: true } } }),
    'an arrow whose all is no boolean': doc({ permissions: { view: { via: 'parent', permission: 'viewer', all: 1 } } }),
    'an unknown key beside anyOf': doc({ permissions: { view: { anyOf: ['viewer'], except: ['parent'] } } }),
    'an unknown key of exclude': doc({
      permissions: { view: { exclude: { base: 'viewer', subtract: ['parent'], also: ['x'] } } },
    }),
    'a caveat whose condition is malformed': schemaOf(
      {},
      { caveats: { c: { match: { any: [() => true], nome: [] } } } },
    ),
  };
  for (const [name, schema] of Object.entries(malformed)) {
    it(`should refuse a schema with ${name}`, () => {
      assert.throws(() => new RelationSchema(schema), { code: 'ALX_ERR_RELATION_SCHEMA' });
    });
  }

  it('should refuse a tuple whose caveat is misspelled, which would grant without it', () => {
    const tuple = { resource: 'doc:d1', relation: 'viewer', subject: 'user:sally' };
    assert.equal(parseTuple({ ...tuple, caveat: { name: 'c' } }).caveat.name, 'c');
    for (const extra of [
      { caveatt: { name: 'c' } },
      { caveat: { name: 'c', contxt: {} } },
      { caveat: { name: 'c', context: 1 } },
      { caveat: [] },
    ]) {
      assert.throws(() => parseTuple({ ...tuple, ...extra }), { code: 'ALX_ERR_RELATION_TUPLE' });
    }
  });

  it('should refuse arguments of the wrong type', async () => {
    const resolver = new RelationResolver({ schema: doc({}), tuples: ['doc:d1#viewer@user:sally'] });
    const check = { resource: 'doc:d1', relation: 'viewer', subject: 'user:sally' };
    assert.equal(await resolver.check(check), true);
    for (const wrong of [{ subject: 42 }, { principal: 'sally' }, { context: 42 }, { context: [] }]) {
      await assert.rejects(resolver.check({ ...check, principal: { id: 'bob', roles: ['USER'] }, ...wrong }), {
        code: 'ALX_ERR_INVALID_ARGUMENT',
      });
    }
    await assert.rejects(resolver.lookupSubjects({ resource: 'doc:d1', relation: 'viewer', subjectType: 1 }), {
      code: 'ALX_ERR_INVALID_ARGUMENT',
    });
  });
});

describe('the shape of declarative tests', () => {
  const input = { principals: ['sally'], resources: ['doc'], actions: ['view'] };
  const expected = [{ principal: 'sally', resource: 'doc', actions: { view: Effect.Allow } }];
  const test = { name: 'a test', input, expected };

  it('should accept names, mocks, booleans and a Set of actions', () => {
    const principals = new PrincipalsMock({ sally: { id: 'sally', roles: ['USER'] } });
    assert.ok(new KerberosTest(test));
    assert.ok(new KerberosTest({ ...test, input: { ...input, principals, actions: new Set(['view']) } }));
    assert.ok(new KerberosTest({ ...test, expected: [{ ...expected[0], actions: { view: true }, outputs: [] }] }));
  });

  const malformed = {
    'no name': { ...test, name: undefined },
    'no input': { ...test, input: undefined },
    'no principals': { ...test, input: { ...input, principals: [] } },
    'resources that are a string': { ...test, input: { ...input, resources: 'doc' } },
    'no actions': { ...test, input: { ...input, actions: [] } },
    'nothing expected': { ...test, expected: [] },
    'an expectation that is null': { ...test, expected: [null] },
    'an unknown effect': { ...test, expected: [{ ...expected[0], actions: { view: 'ALLOW' } }] },
    'an action that is not an input': { ...test, expected: [{ ...expected[0], actions: { edit: Effect.Deny } }] },
    'outputs that are an object': { ...test, expected: [{ ...expected[0], outputs: {} }] },
    'a principal that is a number': { ...test, expected: [{ ...expected[0], principal: 1 }] },
  };
  for (const [name, shape] of Object.entries(malformed)) {
    it(`should refuse a test with ${name}`, () => {
      assert.throws(() => new KerberosTest(shape), { code: 'ALX_ERR_VALIDATION' });
    });
  }

  it('should refuse malformed groups', () => {
    const kerberos = new Kerberos([], []);
    for (const groups of [undefined, [], [null], [{ name: 'g', tests: [] }], [{ tests: [test] }]]) {
      assert.throws(() => new KerberosTests(kerberos, groups), { code: 'ALX_ERR_VALIDATION' });
    }
  });

  it('should refuse malformed mocks and name them', () => {
    assert.throws(() => new PrincipalMock({ id: 'sally', roles: ['USER'] }), { code: 'ALX_ERR_VALIDATION' });
    assert.throws(() => new PrincipalMock({ name: 'sally', id: 'sally', roles: [] }), {
      message: /principal mock "sally".*\/roles/,
    });
    assert.throws(() => new ResourceMock({ name: 'doc', id: 'd1' }), { message: /resource mock "doc".*\/kind/ });
    assert.throws(() => new PrincipalsMock([{ name: 'sally' }]), { code: 'ALX_ERR_VALIDATION' });
    assert.throws(() => new PrincipalsMock('sally'), { code: 'ALX_ERR_VALIDATION' });
  });
});
