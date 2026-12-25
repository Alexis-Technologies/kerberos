/**
 * Structural checks every policy goes through at construction, with or without
 * a validation backend. They refuse what would otherwise be skipped without a
 * word: a rule whose effect is misspelled never fires, and when that rule is a
 * DENY the action is allowed. Cerbos refuses to load the same documents.
 *
 * Only what can change a decision is checked here. Full shape validation stays
 * with the backend (Zod, Ajv, TypeBox).
 */

const { Conditions } = require('./conditions/index.js');
const { KerberosPolicyError } = require('./errors.js');
const { Effect } = require('./schemas/index.js');

const EFFECT_VALUES = new Set([Effect.Allow, Effect.Deny]);

const RESOURCE_BODY = new Set([
  'resource',
  'version',
  'scope',
  'rules',
  'variables',
  'constants',
  'importDerivedRoles',
  'schemas',
]);
const PRINCIPAL_BODY = new Set(['principal', 'version', 'scope', 'rules', 'variables', 'constants']);
const ROLE_BODY = new Set(['role', 'version', 'scope', 'parentRoles', 'rules', 'variables', 'constants']);
const RESOURCE_RULE = new Set(['name', 'actions', 'effect', 'roles', 'derivedRoles', 'condition', 'output']);
const PRINCIPAL_RULE = new Set(['resource', 'actions']);
const PRINCIPAL_ACTION = new Set(['name', 'action', 'effect', 'condition', 'output']);
const ROLE_RULE = new Set(['name', 'resource', 'allowActions', 'condition', 'output']);
const DEFINITION = new Set(['name', 'parentRoles', 'condition', 'relation']);
const MATCH_OPERATORS = new Set(['all', 'any', 'none']);

const refuse = (where, problem) => {
  throw new KerberosPolicyError(`Invalid policy ${where}: ${problem}`);
};

const isRecord = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

const isName = (value) => typeof value === 'string' && value !== '';

const assertRecord = (value, keys, where) => {
  if (!isRecord(value)) refuse(where, 'expected an object');
  for (const key of Object.keys(value)) if (!keys.has(key)) refuse(where, `unknown key "${key}"`);
};

const assertName = (value, key, where) => {
  if (!isName(value)) refuse(where, `"${key}" must be a non-empty string`);
};

const assertNames = (value, key, where) => {
  if (!Array.isArray(value) || value.length === 0) refuse(where, `"${key}" must be a non-empty list`);
  for (const name of value) if (!isName(name)) refuse(where, `"${key}" must hold non-empty strings`);
};

const assertEffect = (rule, where) => {
  if (!EFFECT_VALUES.has(rule.effect)) {
    refuse(where, `unknown effect "${String(rule.effect)}" (expected ${[...EFFECT_VALUES].join(' or ')})`);
  }
};

const assertMatch = (match, where) => {
  if (typeof match === 'function') return;
  if (!isRecord(match)) refuse(where, 'a condition must be a function or an { all | any | none } list');
  if (Object.prototype.hasOwnProperty.call(match, '$expr')) {
    refuse(where, 'the { $expr } is not compiled — pass the document through deserializePolicy() first');
  }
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

const assertCondition = (rule, where) => {
  const { condition } = rule;
  if (condition === undefined || condition === null) return;
  const shape = condition instanceof Conditions ? condition.shape : condition;
  if (!isRecord(shape) || shape.match === undefined) refuse(where, 'a condition must have a "match"');
  assertMatch(shape.match, `${where}.condition.match`);
};

const assertBody = (body, keys, idKey, kind) => {
  if (!isRecord(body)) refuse(kind, 'expected an object');
  const where = `${kind}.${String(body[idKey])}.v${String(body.version)}${body.scope ? `/${body.scope}` : ''}`;
  assertRecord(body, keys, where);
  assertName(body[idKey], idKey, where);
  assertName(body.version, 'version', where);
  if (body.rules !== undefined && !Array.isArray(body.rules)) refuse(where, '"rules" must be a list');
  return where;
};

const assertResourcePolicy = (body) => {
  const where = assertBody(body, RESOURCE_BODY, 'resource', 'resource');
  const { importDerivedRoles, rules = [] } = body;
  if (importDerivedRoles !== undefined && importDerivedRoles.length > 0) {
    assertNames(importDerivedRoles, 'importDerivedRoles', where);
  }
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i];
    const at = `${where} rules[${i}]`;
    assertRecord(rule, RESOURCE_RULE, at);
    assertNames(rule.actions, 'actions', at);
    assertEffect(rule, at);
    if (rule.roles === undefined && rule.derivedRoles === undefined) {
      refuse(at, 'a rule needs "roles" or "derivedRoles", or it reaches nobody');
    }
    if (rule.roles !== undefined) assertNames(rule.roles, 'roles', at);
    if (rule.derivedRoles !== undefined) assertNames(rule.derivedRoles, 'derivedRoles', at);
    assertCondition(rule, at);
  }
};

const assertPrincipalPolicy = (body) => {
  const where = assertBody(body, PRINCIPAL_BODY, 'principal', 'principal');
  const { rules = [] } = body;
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i];
    const at = `${where} rules[${i}]`;
    assertRecord(rule, PRINCIPAL_RULE, at);
    assertName(rule.resource, 'resource', at);
    if (!Array.isArray(rule.actions) || rule.actions.length === 0) refuse(at, '"actions" must be a non-empty list');
    for (let j = 0; j < rule.actions.length; j++) {
      const action = rule.actions[j];
      const atAction = `${at}.actions[${j}]`;
      assertRecord(action, PRINCIPAL_ACTION, atAction);
      assertName(action.action, 'action', atAction);
      assertEffect(action, atAction);
      assertCondition(action, atAction);
    }
  }
};

const assertRolePolicy = (body) => {
  const where = assertBody(body, ROLE_BODY, 'role', 'role');
  const { parentRoles, rules = [] } = body;
  if (parentRoles !== undefined && parentRoles.length > 0) assertNames(parentRoles, 'parentRoles', where);
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i];
    const at = `${where} rules[${i}]`;
    assertRecord(rule, ROLE_RULE, at);
    assertName(rule.resource, 'resource', at);
    assertNames(rule.allowActions, 'allowActions', at);
    assertCondition(rule, at);
  }
};

const duplicateRole = (name, problem) => {
  const message = `Derived role "${name}" is ambiguous: ${problem}. Join the conditions with { any: [...] }`;
  return new KerberosPolicyError(message, { code: 'ALX_ERR_DUPLICATE_DERIVED_ROLE' });
};

/** Checks the definitions of one derived-roles set and returns the names they define. */
const assertDefinitions = (set) => {
  const where = `derived roles ${String(set.name)}`;
  assertName(set.name, 'name', where);
  const names = new Set();
  const definitions = set.definitions ?? [];
  if (!Array.isArray(definitions)) refuse(where, '"definitions" must be a list');
  for (let i = 0; i < definitions.length; i++) {
    const definition = definitions[i];
    const at = `${where} definitions[${i}]`;
    assertRecord(definition, DEFINITION, at);
    assertName(definition.name, 'name', at);
    // A condition-backed definition needs a condition and parent roles, a
    // relation-backed one takes both as optional gates.
    if (!definition.condition && !definition.relation) refuse(at, 'must declare a "condition" or a "relation"');
    if (!definition.relation) assertNames(definition.parentRoles, 'parentRoles', at);
    assertCondition(definition, at);
    if (names.has(definition.name)) throw duplicateRole(definition.name, `${where} defines it twice`);
    names.add(definition.name);
  }
  return names;
};

/**
 * Every derived role a policy asks about must have exactly one definition
 * among the sets it imports. An unknown name would read as "not active" and
 * drop a DENY; two definitions would let the planner and a check disagree.
 *
 * @param {Iterable<string>} names - the derived roles its rules reference
 * @param {ReadonlyArray<{ name: string, names: ReadonlySet<string> }>} sets - the imported sets that resolved
 */
const assertDerivedRoles = (policy, names, sets) => {
  for (const name of names) {
    let owner = null;
    for (const set of sets) {
      if (!set.names.has(name)) continue;
      if (owner !== null && owner !== set) {
        throw duplicateRole(name, `${policy.srcBase} imports it from "${owner.name}" and "${set.name}"`);
      }
      owner = set;
    }
    if (owner === null) {
      const message = `Derived role "${name}" of ${policy.srcBase} is not defined in any derived roles it imports`;
      throw new KerberosPolicyError(message, { code: 'ALX_ERR_UNRESOLVED_DERIVED_ROLE' });
    }
  }
};

module.exports = {
  assertDefinitions,
  assertDerivedRoles,
  assertPrincipalPolicy,
  assertResourcePolicy,
  assertRolePolicy,
};
