/**
 * Checks of the parts a policy is made of. The classes of the parts call them,
 * because each can be constructed on its own, and `policy-checks.js` calls them
 * with the place in the policy. This module knows no class, so both can.
 */

const { KerberosPolicyError } = require('./errors.js');
const { isAbsent, isRecord } = require('./options.js');

// Scope is the one string whose depth multiplies the work of a request (scope
// chain × policy sources × cache reads), so it has a length limit where other
// free-form strings have none. The engine limits the number of segments too
// (see `engine/scopes.js`).
const MAX_SCOPE_LENGTH = 512;
const SCOPE_PATTERN = /^[a-zA-Z0-9._-]*$/;
const SCOPE_EXPECTED = `must be a string of at most ${MAX_SCOPE_LENGTH} letters, digits, dots, hyphens and underscores`;

const MATCH_OPERATORS = new Set(['all', 'any', 'none']);
const CONDITION = new Set(['match']);
const OUTPUT = new Set(['when']);
const OUTPUT_BRANCHES = new Set(['ruleActivated', 'conditionNotMet']);

const NOT_COMPILED = 'the { $expr } is not compiled — pass the document through deserializePolicy() first';

const refuse = (where, problem) => {
  throw new KerberosPolicyError(`Invalid policy ${where}: ${problem}`);
};

const isName = (value) => typeof value === 'string' && value !== '';

const isScope = (value) => typeof value === 'string' && value.length <= MAX_SCOPE_LENGTH && SCOPE_PATTERN.test(value);

const isUncompiled = (value) => isRecord(value) && Object.prototype.hasOwnProperty.call(value, '$expr');

const assertRecord = (value, keys, where) => {
  if (!isRecord(value)) refuse(where, 'expected an object');
  for (const key of Object.keys(value)) if (!keys.has(key)) refuse(where, `unknown key "${key}"`);
};

const assertFunction = (value, where) => {
  if (typeof value === 'function') return;
  refuse(where, isUncompiled(value) ? NOT_COMPILED : 'expected a function');
};

const assertMatch = (match, where) => {
  if (typeof match === 'function') return;
  if (!isRecord(match)) refuse(where, 'a condition must be a function or an { all | any | none } list');
  if (isUncompiled(match)) refuse(where, NOT_COMPILED);
  const operators = Object.keys(match);
  if (operators.length === 0) refuse(where, `a condition needs one of ${[...MATCH_OPERATORS].join(', ')}`);
  for (const operator of operators) {
    // Next to a known operator it would be skipped, and `{ any: [...], nome:
    // [isBlocked] }` would hold for those who are blocked.
    if (!MATCH_OPERATORS.has(operator)) refuse(where, `unknown condition operator "${operator}"`);
    const list = match[operator];
    if (!Array.isArray(list) || list.length === 0) refuse(where, `"${operator}" must be a non-empty list`);
    for (let i = 0; i < list.length; i++) assertMatch(list[i], `${where}.${operator}[${i}]`);
  }
};

const assertConditionShape = (condition, where) => {
  if (!isRecord(condition) || condition.match === undefined) refuse(where, 'a condition must have a "match"');
  assertRecord(condition, CONDITION, where);
  assertMatch(condition.match, `${where}.match`);
};

const assertVariablesShape = (variables, where) => {
  if (!isRecord(variables)) refuse(where, 'expected an object of functions');
  for (const name of Object.keys(variables)) assertFunction(variables[name], `${where}.${name}`);
};

const assertConstantsShape = (constants, where) => {
  if (!isRecord(constants)) refuse(where, 'expected an object');
};

const assertOutputShape = (output, where) => {
  if (typeof output === 'function') return;
  if (!isRecord(output) || !isRecord(output.when)) {
    refuse(where, isUncompiled(output) ? NOT_COMPILED : 'an output must be a function or have a "when"');
  }
  assertRecord(output, OUTPUT, where);
  assertRecord(output.when, OUTPUT_BRANCHES, `${where}.when`);
  let branches = 0;
  for (const branch of OUTPUT_BRANCHES) {
    if (isAbsent(output.when[branch])) continue;
    assertFunction(output.when[branch], `${where}.when.${branch}`);
    branches++;
  }
  if (branches === 0) refuse(where, `"when" needs one of ${[...OUTPUT_BRANCHES].join(', ')}`);
};

module.exports = {
  MAX_SCOPE_LENGTH,
  SCOPE_EXPECTED,
  SCOPE_PATTERN,
  assertConditionShape,
  assertConstantsShape,
  assertOutputShape,
  assertRecord,
  assertVariablesShape,
  isName,
  isScope,
  refuse,
};
