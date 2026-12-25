/**
 * Structural checks every policy goes through at construction, with or without
 * a validation backend. They refuse what would otherwise be skipped without a
 * word: a rule whose effect is misspelled never fires, and when that rule is a
 * DENY the action is allowed. Cerbos refuses to load the same documents.
 *
 * Where a shape could be read more strictly than Cerbos reads it, Cerbos wins:
 * a rule may name both `roles` and `derivedRoles`, and a policy may have no
 * rules (checked with `cerbos compile` 0.55.0).
 */

const { Conditions } = require('./conditions/index.js');
const { Constants } = require('./constants/index.js');
const { KerberosPolicyError } = require('./errors.js');
const { isAbsent, isRecord } = require('./options.js');
const { Outputs } = require('./outputs/index.js');
const { Effect } = require('./tokens.js');
const {
  SCOPE_EXPECTED,
  assertConditionShape,
  assertConstantsShape,
  assertOutputShape,
  assertRecord,
  assertVariablesShape,
  isName,
  isScope,
  refuse,
} = require('./shape-checks.js');
const { Variables } = require('./variables/index.js');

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
const DERIVED_ROLES = new Set(['name', 'description', 'definitions', 'variables', 'constants']);
const DEFINITION = new Set(['name', 'parentRoles', 'condition', 'relation']);
const ATTRIBUTE_SCHEMAS = new Set(['principalSchema', 'resourceSchema']);
const ATTRIBUTE_SCHEMA = new Set(['ref', 'ignoreWhen']);
const IGNORE_WHEN = new Set(['actions']);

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

// A part that is an instance already was checked by its constructor.

const assertCondition = ({ condition }, where) => {
  if (isAbsent(condition) || condition instanceof Conditions) return;
  assertConditionShape(condition, `${where}.condition`);
};

const assertOutput = ({ output }, where) => {
  if (isAbsent(output) || output instanceof Outputs) return;
  assertOutputShape(output, `${where}.output`);
};

const assertValues = ({ variables, constants }, where) => {
  if (!isAbsent(variables) && !(variables instanceof Variables)) assertVariablesShape(variables, `${where}.variables`);
  if (!isAbsent(constants) && !(constants instanceof Constants)) assertConstantsShape(constants, `${where}.constants`);
};

const assertOptionalText = (value, key, where) => {
  if (!isAbsent(value) && typeof value !== 'string') refuse(where, `"${key}" must be a string`);
};

/** What every kind of rule may carry: a name, a condition and an output. */
const assertRuleParts = (rule, where) => {
  assertOptionalText(rule.name, 'name', where);
  assertCondition(rule, where);
  assertOutput(rule, where);
};

const assertAttributeSchemas = ({ schemas }, where) => {
  if (isAbsent(schemas)) return;
  assertRecord(schemas, ATTRIBUTE_SCHEMAS, `${where}.schemas`);
  for (const side of ATTRIBUTE_SCHEMAS) {
    const schema = schemas[side];
    if (isAbsent(schema)) continue;
    const at = `${where}.schemas.${side}`;
    assertRecord(schema, ATTRIBUTE_SCHEMA, at);
    assertName(schema.ref, 'ref', at);
    if (isAbsent(schema.ignoreWhen)) continue;
    assertRecord(schema.ignoreWhen, IGNORE_WHEN, `${at}.ignoreWhen`);
    assertNames(schema.ignoreWhen.actions, 'actions', `${at}.ignoreWhen`);
  }
};

const assertBody = (body, keys, idKey, kind) => {
  if (!isRecord(body)) refuse(kind, 'expected an object');
  const where = `${kind}.${String(body[idKey])}.v${String(body.version)}${body.scope ? `/${body.scope}` : ''}`;
  assertRecord(body, keys, where);
  assertName(body[idKey], idKey, where);
  assertName(body.version, 'version', where);
  if (!isAbsent(body.scope) && !isScope(body.scope)) refuse(where, `"scope" ${SCOPE_EXPECTED}`);
  if (!isAbsent(body.rules) && !Array.isArray(body.rules)) refuse(where, '"rules" must be a list');
  assertValues(body, where);
  return where;
};

/** A list that may be missing or empty, but holds names when it does not. */
const assertOptionalNames = (value, key, where) => {
  if (isAbsent(value) || (Array.isArray(value) && value.length === 0)) return;
  assertNames(value, key, where);
};

const assertResourcePolicy = (body) => {
  const where = assertBody(body, RESOURCE_BODY, 'resource', 'resource');
  assertOptionalNames(body.importDerivedRoles, 'importDerivedRoles', where);
  assertAttributeSchemas(body, where);
  const rules = body.rules ?? [];
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i];
    const at = `${where} rules[${i}]`;
    assertRecord(rule, RESOURCE_RULE, at);
    assertNames(rule.actions, 'actions', at);
    assertEffect(rule, at);
    if (isAbsent(rule.roles) && isAbsent(rule.derivedRoles)) {
      refuse(at, 'a rule needs "roles" or "derivedRoles", or it reaches nobody');
    }
    if (!isAbsent(rule.roles)) assertNames(rule.roles, 'roles', at);
    if (!isAbsent(rule.derivedRoles)) assertNames(rule.derivedRoles, 'derivedRoles', at);
    assertRuleParts(rule, at);
  }
};

const assertPrincipalPolicy = (body) => {
  const where = assertBody(body, PRINCIPAL_BODY, 'principal', 'principal');
  const rules = body.rules ?? [];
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
      assertRuleParts(action, atAction);
    }
  }
};

const assertRolePolicy = (body) => {
  const where = assertBody(body, ROLE_BODY, 'role', 'role');
  assertOptionalNames(body.parentRoles, 'parentRoles', where);
  const rules = body.rules ?? [];
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i];
    const at = `${where} rules[${i}]`;
    assertRecord(rule, ROLE_RULE, at);
    assertName(rule.resource, 'resource', at);
    assertNames(rule.allowActions, 'allowActions', at);
    assertRuleParts(rule, at);
  }
};

const duplicateRole = (name, problem) => {
  const message = `Derived role "${name}" is ambiguous: ${problem}. Join the conditions with { any: [...] }`;
  return new KerberosPolicyError(message, { code: 'ALX_ERR_DUPLICATE_DERIVED_ROLE' });
};

/** Checks the definitions of one derived-roles set and returns the names they define. */
const assertDefinitions = (set) => {
  if (!isRecord(set)) refuse('derived roles', 'expected an object');
  const where = `derived roles ${String(set.name)}`;
  assertRecord(set, DERIVED_ROLES, where);
  assertName(set.name, 'name', where);
  assertOptionalText(set.description, 'description', where);
  assertValues(set, where);
  const names = new Set();
  const { definitions } = set;
  if (!Array.isArray(definitions) || definitions.length === 0) refuse(where, '"definitions" must be a non-empty list');
  for (let i = 0; i < definitions.length; i++) {
    const definition = definitions[i];
    const at = `${where} definitions[${i}]`;
    assertRecord(definition, DEFINITION, at);
    assertName(definition.name, 'name', at);
    // A condition-backed definition needs a condition and parent roles, a
    // relation-backed one takes both as optional gates.
    if (!definition.condition && !definition.relation) refuse(at, 'must declare a "condition" or a "relation"');
    if (!isAbsent(definition.relation)) assertName(definition.relation, 'relation', at);
    if (isAbsent(definition.relation)) assertNames(definition.parentRoles, 'parentRoles', at);
    else assertOptionalNames(definition.parentRoles, 'parentRoles', at);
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
