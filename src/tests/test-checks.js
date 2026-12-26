/** The shape of declarative tests. A test that checks nothing would pass. */

const { KerberosValidationError } = require('../errors.js');
const { isAbsent, isRecord } = require('../options.js');
const { Effect } = require('../tokens.js');
const { PrincipalMock, PrincipalsMock, ResourceMock, ResourcesMock } = require('./mocks/index.js');

const EXPECTATIONS = new Set([Effect.Allow, Effect.Deny, true, false]);

const refuse = (where, problem) => {
  throw new KerberosValidationError(`Invalid test ${where}: ${problem}`);
};

const isNameList = (value) => {
  if (!Array.isArray(value) || value.length === 0) return false;
  for (const name of value) if (typeof name !== 'string') return false;
  return true;
};

const readActions = ({ actions }, where) => {
  if (actions instanceof Set) return actions;
  if (!isNameList(actions)) refuse(where, '"input.actions" must be a Set or a non-empty list of names');
  return new Set(actions);
};

const assertInput = (input, where) => {
  if (!isRecord(input)) refuse(where, '"input" must be an object');
  if (!(input.principals instanceof PrincipalsMock) && !isNameList(input.principals)) {
    refuse(where, '"input.principals" must be a PrincipalsMock or a non-empty list of names');
  }
  if (!(input.resources instanceof ResourcesMock) && !isNameList(input.resources)) {
    refuse(where, '"input.resources" must be a ResourcesMock or a non-empty list of names');
  }
};

const assertExpectation = (item, inputActions, where) => {
  if (!isRecord(item)) refuse(where, 'expected an object');
  const { actions, outputs, principal, resource } = item;
  if (!(principal instanceof PrincipalMock) && typeof principal !== 'string') {
    refuse(where, '"principal" must be a name');
  }
  if (!(resource instanceof ResourceMock) && typeof resource !== 'string') refuse(where, '"resource" must be a name');
  if (!isRecord(actions)) refuse(where, '"actions" must be an object');
  for (const action of Object.keys(actions)) {
    if (!EXPECTATIONS.has(actions[action])) refuse(where, `"${action}" must expect an effect or a boolean`);
    if (!inputActions.has(action)) refuse(where, `action "${action}" is not among the input actions`);
  }
  if (!isAbsent(outputs) && !Array.isArray(outputs)) refuse(where, '"outputs" must be a list');
};

const assertTest = (test) => {
  if (!isRecord(test) || typeof test.name !== 'string') refuse('', '"name" must be a string');
  const { expected, input, name } = test;
  assertInput(input, `"${name}"`);
  const inputActions = readActions(input, `"${name}"`);
  if (!Array.isArray(expected) || expected.length === 0) refuse(`"${name}"`, '"expected" must be a non-empty list');
  for (let i = 0; i < expected.length; i++) assertExpectation(expected[i], inputActions, `"${name}" expected[${i}]`);
};

/** The groups themselves; the constructors of mocks and tests check what is inside. */
const assertTestGroups = (groups) => {
  if (!Array.isArray(groups) || groups.length === 0) refuse('groups', 'expected a non-empty list');
  for (let i = 0; i < groups.length; i++) {
    const group = groups[i];
    if (!isRecord(group) || typeof group.name !== 'string') refuse(`groups[${i}]`, '"name" must be a string');
    if (!Array.isArray(group.tests) || group.tests.length === 0) {
      refuse(`group "${group.name}"`, '"tests" must be a non-empty list');
    }
  }
};

module.exports = { assertTest, assertTestGroups };
