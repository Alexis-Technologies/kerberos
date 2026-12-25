/**
 * Documents and arguments by what is right or wrong with them. The engine and
 * the metaschema definitions of `/schemas` are held to the same table, so
 * neither can accept what the other refuses.
 */

const { Effect } = require('../../index.js');

const yes = () => true;

const RULE = { actions: ['view'], effect: Effect.Allow, roles: ['USER'] };
const ACTION = { action: 'view', effect: Effect.Allow };
const DEFINITION = { name: 'owner', parentRoles: ['USER'], condition: { match: yes } };

const resourcePolicy = (body, rule) => {
  const rules = rule === undefined ? [RULE] : [{ ...RULE, ...rule }];
  return { resourcePolicy: { resource: 'doc', version: 'default', rules, ...body } };
};

const principalPolicy = (body, action, rule) => {
  const actions = action === undefined ? [ACTION] : [{ ...ACTION, ...action }];
  const rules = [{ resource: 'doc', actions, ...rule }];
  return { principalPolicy: { principal: 'sally', version: 'default', rules, ...body } };
};

const rolePolicy = (body, rule) => {
  const rules = [{ resource: 'doc', allowActions: ['view'], ...rule }];
  return { rolePolicy: { role: 'USER', version: 'default', rules, ...body } };
};

const derivedRoles = (body, definition) => {
  const definitions = [{ ...DEFINITION, ...definition }];
  return { name: 'common', definitions, ...body };
};

/** What the four kinds share: a condition, an output, a name. `make` puts the part into a rule. */
const conditionsOf = (make) => ({
  valid: {
    'a function as condition': make({ condition: { match: yes } }),
    'nested conditions': make({ condition: { match: { all: [yes, { any: [yes], none: [yes] }] } } }),
    'a condition that is null': make({ condition: null }),
  },
  malformed: {
    'a condition that is a function': make({ condition: yes }),
    'a condition without match': make({ condition: {} }),
    'a misspelled match': make({ condition: { macth: yes } }),
    'an unknown key beside match': make({ condition: { match: yes, extra: 1 } }),
    'a match that is a string': make({ condition: { match: 'yes' } }),
    'an empty match': make({ condition: { match: {} } }),
    'an empty operator': make({ condition: { match: { all: [] } } }),
    'an operator that is not a list': make({ condition: { match: { all: yes } } }),
    'an unknown operator': make({ condition: { match: { nome: [yes] } } }),
    'an unknown operator beside a known one': make({ condition: { match: { all: [yes], nome: [yes] } } }),
    'a nested leaf that is no condition': make({ condition: { match: { all: [yes, { any: [1] }] } } }),
  },
});

const partsOf = (make) => {
  const { valid, malformed } = conditionsOf(make);
  return {
    valid: {
      ...valid,
      'a rule name': make({ name: 'open' }),
      'an output function': make({ output: () => 1 }),
      'an output branch': make({ output: { when: { ruleActivated: () => 1 } } }),
      'both output branches': make({ output: { when: { ruleActivated: () => 1, conditionNotMet: () => 2 } } }),
    },
    malformed: {
      ...malformed,
      'an unknown key of a rule': make({ condtion: { match: yes } }),
      'a rule name that is a number': make({ name: 42 }),
      'an output that is a number': make({ output: 42 }),
      'an output without when': make({ output: {} }),
      'an output without a branch': make({ output: { when: {} } }),
      'an output branch that is no function': make({ output: { when: { ruleActivated: 1 } } }),
      'an unknown output branch': make({ output: { when: { ruleActivated: yes, ruleSkipped: yes } } }),
    },
  };
};

/** What the body of every policy shares. */
const bodiesOf = (make) => ({
  valid: {
    'the least there is': make({}),
    'a scope': make({ scope: 'acme.emea-1.x_y' }),
    'the base scope': make({ scope: '.' }),
    'an empty scope': make({ scope: '' }),
    'a scope that is null': make({ scope: null }),
    variables: make({ variables: { isOwner: yes } }),
    constants: make({ constants: { limit: 5 } }),
    'no rules': make({ rules: [] }),
    'rules left out': make({ rules: undefined }),
  },
  malformed: {
    'an unknown key': make({ rule: [] }),
    'a missing version': make({ version: undefined }),
    'an empty version': make({ version: '' }),
    'a version that is a number': make({ version: 1 }),
    'rules that are no list': make({ rules: {} }),
    'a scope that is a number': make({ scope: 42 }),
    'a scope with a space': make({ scope: 'a b' }),
    'a scope that is too long': make({ scope: 'a'.repeat(513) }),
    'variables that are a number': make({ variables: 42 }),
    'variables that are a list': make({ variables: [yes] }),
    'a variable that is no function': make({ variables: { a: 1 } }),
    'constants that are a number': make({ constants: 42 }),
    'constants that are a list': make({ constants: [1] }),
  },
});

const merge = (...tables) => {
  const merged = { valid: {}, malformed: {} };
  for (const table of tables) {
    Object.assign(merged.valid, table.valid);
    Object.assign(merged.malformed, table.malformed);
  }
  return merged;
};

const policies = {
  resourcePolicy: merge(
    bodiesOf(resourcePolicy),
    partsOf((rule) => resourcePolicy({}, rule)),
    {
      valid: {
        'roles beside derivedRoles': resourcePolicy({ importDerivedRoles: ['common'] }, { derivedRoles: ['owner'] }),
        'derivedRoles alone': resourcePolicy({}, { roles: undefined, derivedRoles: ['owner'] }),
        'an empty importDerivedRoles': resourcePolicy({ importDerivedRoles: [] }),
        'attribute schemas': resourcePolicy({
          schemas: { principalSchema: { ref: 'p' }, resourceSchema: { ref: 'r', ignoreWhen: { actions: ['create'] } } },
        }),
      },
      malformed: {
        'a missing resource': resourcePolicy({ resource: undefined }),
        'no actions': resourcePolicy({}, { actions: [] }),
        'actions that are a string': resourcePolicy({}, { actions: 'view' }),
        'an action that is a number': resourcePolicy({}, { actions: [1] }),
        'an unknown effect': resourcePolicy({}, { effect: 'DENY' }),
        'a missing effect': resourcePolicy({}, { effect: undefined }),
        'neither roles nor derivedRoles': resourcePolicy({}, { roles: undefined }),
        'empty roles': resourcePolicy({}, { roles: [] }),
        'roles that are a string': resourcePolicy({}, { roles: '*' }),
        'empty derivedRoles': resourcePolicy({}, { derivedRoles: [] }),
        'importDerivedRoles that is a string': resourcePolicy({ importDerivedRoles: 'common' }),
        'importDerivedRoles that is a number': resourcePolicy({ importDerivedRoles: 42 }),
        'attribute schemas that are a number': resourcePolicy({ schemas: 42 }),
        'an attribute schema without ref': resourcePolicy({ schemas: { resourceSchema: {} } }),
        'an attribute schema with an empty ref': resourcePolicy({ schemas: { resourceSchema: { ref: '' } } }),
        'an unknown attribute schema': resourcePolicy({ schemas: { resourcesSchema: { ref: 'r' } } }),
        'ignoreWhen without actions': resourcePolicy({ schemas: { resourceSchema: { ref: 'r', ignoreWhen: {} } } }),
      },
    },
  ),
  principalPolicy: merge(
    bodiesOf(principalPolicy),
    partsOf((action) => principalPolicy({}, action)),
    {
      valid: {},
      malformed: {
        'a missing principal': principalPolicy({ principal: undefined }),
        'a missing resource': principalPolicy({}, {}, { resource: undefined }),
        'no actions': principalPolicy({}, {}, { actions: [] }),
        'an action that is a string': principalPolicy({}, {}, { actions: ['view'] }),
        'a missing action': principalPolicy({}, { action: undefined }),
        'an unknown effect': principalPolicy({}, { effect: 'ALLOW' }),
      },
    },
  ),
  rolePolicy: merge(
    bodiesOf(rolePolicy),
    partsOf((rule) => rolePolicy({}, rule)),
    {
      valid: {
        'parent roles': rolePolicy({ parentRoles: ['ADMIN'] }),
        'empty parent roles': rolePolicy({ parentRoles: [] }),
      },
      malformed: {
        'a missing role': rolePolicy({ role: undefined }),
        'parent roles that are a string': rolePolicy({ parentRoles: 'ADMIN' }),
        'a missing resource': rolePolicy({}, { resource: undefined }),
        'no actions': rolePolicy({}, { allowActions: [] }),
        'a missing allowActions': rolePolicy({}, { allowActions: undefined }),
      },
    },
  ),
  derivedRoles: merge(
    conditionsOf(({ condition }) =>
      // `null` is "not set", and a definition needs a condition or a relation.
      derivedRoles({}, condition === null ? { condition, relation: 'viewer' } : { condition }),
    ),
    {
      valid: {
        'the least there is': derivedRoles({}),
        'a description': derivedRoles({ description: 'who owns what' }),
        variables: derivedRoles({ variables: { isOwner: yes } }),
        constants: derivedRoles({ constants: { limit: 5 } }),
        'a relation': derivedRoles({}, { condition: undefined, parentRoles: undefined, relation: 'viewer' }),
        'a relation with gates': derivedRoles({}, { relation: 'viewer' }),
      },
      malformed: {
        'a missing name': derivedRoles({ name: undefined }),
        'an unknown key': derivedRoles({ definition: [] }),
        'a description that is a number': derivedRoles({ description: 42 }),
        'a variable that is no function': derivedRoles({ variables: { a: 1 } }),
        'constants that are a number': derivedRoles({ constants: 42 }),
        'no definitions': derivedRoles({ definitions: [] }),
        'missing definitions': derivedRoles({ definitions: undefined }),
        'a definition without a name': derivedRoles({}, { name: undefined }),
        'a definition without parent roles': derivedRoles({}, { parentRoles: undefined }),
        'a definition with empty parent roles': derivedRoles({}, { parentRoles: [] }),
        'a definition without condition and relation': derivedRoles({}, { condition: undefined }),
        'a relation that is a number': derivedRoles({}, { relation: 42 }),
        'an unknown key of a definition': derivedRoles({}, { parentRole: ['USER'] }),
      },
    },
  ),
};

const PRINCIPAL = { id: 'sally', roles: ['USER'] };
const RESOURCE = { id: 'd1', kind: 'doc' };

/** What a principal and a resource share. */
const selectorsOf = (make) => ({
  valid: {
    attributes: make({ attr: { a: [1, null] } }),
    'empty attributes': make({ attr: {} }),
    'a policy version': make({ policyVersion: 'v2' }),
    'a scope': make({ scope: 'acme.emea' }),
    'optional fields that are null': make({ attr: null, policyVersion: null, scope: null }),
    'a field nobody knows': make({ tenant: 'acme' }),
  },
  malformed: {
    'attributes that are a number': make({ attr: 42 }),
    'attributes that are a list': make({ attr: [] }),
    'a policy version that is a number': make({ policyVersion: 1 }),
    'a scope that is a number': make({ scope: 42 }),
    'a scope with a space': make({ scope: 'a b' }),
    'a scope that is too long': make({ scope: 'a'.repeat(513) }),
    'an id that is a number': make({ id: 1 }),
  },
});

const principalsOf = (make) =>
  merge(selectorsOf(make), {
    valid: {},
    malformed: {
      'a missing principal id': make({ id: undefined }),
      'missing roles': make({ roles: undefined }),
      'empty roles': make({ roles: [] }),
      'roles that are a string': make({ roles: 'USER' }),
      'a role that is a number': make({ roles: [1] }),
    },
  });

const commonOf = (args) => ({
  valid: {
    'the least there is': args,
    'a request id and includeMeta': { ...args, reqId: 'r1', includeMeta: true },
    'optional arguments that are null': { ...args, reqId: null, includeMeta: null },
  },
  malformed: {
    'no arguments': undefined,
    'arguments that are null': null,
    'arguments that are a list': [],
    'a missing principal': { ...args, principal: undefined },
    'a principal that is a string': { ...args, principal: 'sally' },
    'a request id that is a number': { ...args, reqId: 1 },
    'includeMeta that is a number': { ...args, includeMeta: 1 },
  },
});

const prefixed = (prefix, { valid, malformed }) => {
  const rename = (table) => Object.fromEntries(Object.entries(table).map(([name, value]) => [prefix + name, value]));
  return { valid: rename(valid), malformed: rename(malformed) };
};

const argsOf = (args, withResource) =>
  merge(
    commonOf(args),
    prefixed(
      'principal: ',
      principalsOf((principal) => ({ ...args, principal: { ...PRINCIPAL, ...principal } })),
    ),
    prefixed('resource: ', selectorsOf(withResource)),
    {
      valid: {},
      malformed: {
        'a missing kind': withResource({ kind: undefined }),
        'a kind that is a number': withResource({ kind: 1 }),
      },
    },
  );

const isAllowedArgs = { principal: PRINCIPAL, resource: RESOURCE, action: 'view' };
const checkResourcesArgs = { principal: PRINCIPAL, resources: [{ resource: RESOURCE, actions: ['view'] }] };
const planResourcesArgs = { principal: PRINCIPAL, resource: { kind: 'doc' }, action: 'view' };

const planResourceFields = argsOf(planResourcesArgs, (resource) => ({
  ...planResourcesArgs,
  resource: { kind: 'doc', ...resource },
}));
// A plan has no use for an id, so it does not look at one.
const { 'resource: an id that is a number': ignored, ...planMalformed } = planResourceFields.malformed;

const args = {
  isAllowed: merge(
    argsOf(isAllowedArgs, (resource) => ({ ...isAllowedArgs, resource: { ...RESOURCE, ...resource } })),
    {
      valid: {},
      malformed: {
        'a missing resource': { ...isAllowedArgs, resource: undefined },
        'a missing resource id': { ...isAllowedArgs, resource: { kind: 'doc' } },
        'a missing action': { ...isAllowedArgs, action: undefined },
        'an action that is a list': { ...isAllowedArgs, action: ['view'] },
      },
    },
  ),
  checkResources: merge(
    argsOf(checkResourcesArgs, (resource) => ({
      ...checkResourcesArgs,
      resources: [{ resource: { ...RESOURCE, ...resource }, actions: ['view'] }],
    })),
    {
      valid: {},
      malformed: {
        'missing resources': { ...checkResourcesArgs, resources: undefined },
        'no resources': { ...checkResourcesArgs, resources: [] },
        'resources that are an object': { ...checkResourcesArgs, resources: {} },
        'an entry that is null': { ...checkResourcesArgs, resources: [null] },
        'an entry without a resource': { ...checkResourcesArgs, resources: [{ actions: ['view'] }] },
        'an entry without actions': { ...checkResourcesArgs, resources: [{ resource: RESOURCE }] },
        'an entry with no actions': { ...checkResourcesArgs, resources: [{ resource: RESOURCE, actions: [] }] },
        'actions that are a string': { ...checkResourcesArgs, resources: [{ resource: RESOURCE, actions: 'view' }] },
        'an action that is a number': { ...checkResourcesArgs, resources: [{ resource: RESOURCE, actions: [1] }] },
      },
    },
  ),
  planResources: merge(
    { valid: planResourceFields.valid, malformed: planMalformed },
    {
      valid: { 'a list of actions': { ...planResourcesArgs, action: undefined, actions: ['view', 'edit'] } },
      malformed: {
        'a missing resource': { ...planResourcesArgs, resource: undefined },
        'an action that is a number': { ...planResourcesArgs, action: 1 },
        'no actions in the list': { ...planResourcesArgs, action: undefined, actions: [] },
        'actions that are a string': { ...planResourcesArgs, action: undefined, actions: 'view' },
      },
    },
  ),
};

module.exports = { args, policies };
