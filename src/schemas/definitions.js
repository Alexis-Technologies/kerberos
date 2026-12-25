/**
 * The shapes of the package as metaschema definitions: arguments, policies as
 * data and with functions, relation schemas and the metadata of a decision.
 * The engine checks the same shapes on its own (`request-checks.js`,
 * `policy-checks.js`); `tests/unit/schemas.test.js` holds the two to one table.
 */

const { Conditions } = require('../conditions/index.js');
const { Constants } = require('../constants/index.js');
const { isAbsent } = require('../options.js');
const { Outputs } = require('../outputs/index.js');
const {
  MAX_SCOPE_LENGTH,
  SCOPE_PATTERN,
  assertConditionShape,
  assertConstantsShape,
  assertOutputShape,
  assertVariablesShape,
} = require('../shape-checks.js');
const { ALL_ACTIONS, Effect } = require('../tokens.js');
const { Variables } = require('../variables/index.js');

const DECISION_REASONS = ['policy-miss', 'rule-miss', 'condition-not-met', 'evaluation-error', 'invalid-attributes'];

const NAME = { type: 'string', length: { min: 1 } };
const NAMES = { array: NAME, length: { min: 1 } };
const TEXTS = { array: 'string', length: { min: 1 } };
const RECORD = { object: { string: 'any' }, required: false };
const EFFECT = { enum: [Effect.Allow, Effect.Deny] };
const SCOPE = { type: 'string', pattern: SCOPE_PATTERN, length: { max: MAX_SCOPE_LENGTH }, required: false };

const optional = (definition) => ({ ...definition, required: false });

// Arguments. The request is an object of the caller, so other fields are fine.

const LENIENT = { Struct: { unknown: 'ignore' } };

const PRINCIPAL = { id: 'string', roles: TEXTS, policyVersion: '?string', scope: SCOPE, attr: RECORD };
const KIND = { kind: 'string', policyVersion: '?string', scope: SCOPE, attr: RECORD };
const RESOURCE = { id: 'string', ...KIND };

const COMMON = { principal: { schema: PRINCIPAL }, reqId: '?string', includeMeta: '?boolean' };

const validatePlannedActions = ({ action, actions }) => {
  if (isAbsent(action) === isAbsent(actions)) return 'provide exactly one of "action" or "actions"';
  for (const name of actions ?? [action]) {
    if (name === '' || name === ALL_ACTIONS) return `"${name}" cannot be planned`;
  }
  return true;
};

const ARGUMENTS = {
  isAllowed: { ...LENIENT, ...COMMON, resource: { schema: RESOURCE }, action: 'string' },
  checkResources: {
    ...LENIENT,
    ...COMMON,
    resources: { array: { schema: { resource: { schema: RESOURCE }, actions: TEXTS } }, length: { min: 1 } },
  },
  planResources: {
    ...LENIENT,
    ...COMMON,
    resource: { schema: KIND },
    action: '?string',
    actions: optional(TEXTS),
    validate: validatePlannedActions,
  },
};

// Policies. The parts that hold expressions differ between a document, where
// they are `{ $expr }`, and a policy in code, where they are functions.

const validateRule = ({ roles, derivedRoles }) =>
  !isAbsent(roles) || !isAbsent(derivedRoles) || 'a rule needs "roles" or "derivedRoles", or it reaches nobody';

const validateDefinition = ({ condition, parentRoles, relation }) => {
  if (!isAbsent(relation)) return true;
  if (isAbsent(condition)) return 'a definition needs a "condition" or a "relation"';
  return !isAbsent(parentRoles) && parentRoles.length > 0 ? true : 'a condition-backed definition needs "parentRoles"';
};

const ATTRIBUTE_SCHEMA = {
  ref: NAME,
  ignoreWhen: { schema: { actions: NAMES }, required: false },
};

const definePolicies = ({ condition, output, variables, constants }) => {
  const body = { version: NAME, scope: SCOPE, variables, constants };
  const parts = { name: '?string', condition, output };
  return {
    resourcePolicy: {
      Struct: {},
      resourcePolicy: {
        schema: {
          resource: NAME,
          ...body,
          importDerivedRoles: { array: NAME, required: false },
          schemas: {
            schema: {
              principalSchema: { schema: ATTRIBUTE_SCHEMA, required: false },
              resourceSchema: { schema: ATTRIBUTE_SCHEMA, required: false },
            },
            required: false,
          },
          rules: {
            array: {
              schema: {
                ...parts,
                actions: NAMES,
                effect: EFFECT,
                roles: optional(NAMES),
                derivedRoles: optional(NAMES),
                validate: validateRule,
              },
            },
            required: false,
          },
        },
      },
    },
    principalPolicy: {
      Struct: {},
      principalPolicy: {
        schema: {
          principal: NAME,
          ...body,
          rules: {
            array: {
              schema: {
                resource: NAME,
                actions: { array: { schema: { ...parts, action: NAME, effect: EFFECT } }, length: { min: 1 } },
              },
            },
            required: false,
          },
        },
      },
    },
    rolePolicy: {
      Struct: {},
      rolePolicy: {
        schema: {
          role: NAME,
          ...body,
          parentRoles: { array: NAME, required: false },
          rules: { array: { schema: { ...parts, resource: NAME, allowActions: NAMES } }, required: false },
        },
      },
    },
    derivedRoles: {
      Struct: {},
      name: NAME,
      description: '?string',
      variables,
      constants,
      definitions: {
        array: {
          schema: {
            name: NAME,
            parentRoles: { array: NAME, required: false },
            condition,
            relation: optional(NAME),
            validate: validateDefinition,
          },
        },
        length: { min: 1 },
      },
    },
  };
};

// Relation schemas.

const PERMISSION_OPERATORS = ['via', 'anyOf', 'allOf', 'exclude'];

const validatePermission = (expression) => {
  const used = [];
  for (const operator of PERMISSION_OPERATORS) if (!isAbsent(expression[operator])) used.push(operator);
  if (used.length !== 1) return `exactly one of ${PERMISSION_OPERATORS.join(', ')} is needed`;
  const isArrow = used[0] === 'via';
  if (isArrow && isAbsent(expression.permission)) return 'an arrow needs a "permission"';
  const hasArrowKeys = !isAbsent(expression.permission) || !isAbsent(expression.all);
  return isArrow || !hasArrowKeys || '"permission" and "all" belong to an arrow';
};

const PERMISSION = { union: ['string', 'RelationPermission'] };
const PERMISSIONS = { array: PERMISSION, length: { min: 1 } };

const RELATION_ENTITIES = {
  RelationPermission: {
    Struct: {},
    via: '?string',
    permission: '?string',
    all: '?boolean',
    anyOf: optional(PERMISSIONS),
    allOf: optional(PERMISSIONS),
    exclude: { schema: { base: PERMISSION, subtract: PERMISSIONS }, required: false },
    validate: validatePermission,
  },
  RelationSubjectType: {
    Struct: {},
    type: NAME,
    relation: optional(NAME),
    wildcard: '?boolean',
    caveat: optional(NAME),
  },
};

const defineRelationSchema = (caveat) => ({
  Struct: {},
  relationSchema: {
    schema: {
      description: '?string',
      caveats: { object: { string: caveat }, required: false },
      definitions: {
        object: {
          string: {
            schema: {
              relations: {
                object: {
                  string: { array: { union: ['string', 'RelationSubjectType'] }, length: { min: 1 } },
                },
                required: false,
              },
              permissions: { object: { string: PERMISSION }, required: false },
            },
          },
        },
      },
    },
  },
});

// Documents: JSON, the expressions as `{ $expr }`.

const validateMatch = ({ $expr, all, any, none }) => {
  const hasOperator = !isAbsent(all) || !isAbsent(any) || !isAbsent(none);
  if (isAbsent($expr)) return hasOperator || 'a condition needs "$expr" or one of all, any, none';
  return !hasOperator || 'an "$expr" stands alone';
};

const validateOutput = ({ $expr, when }) =>
  isAbsent($expr) !== isAbsent(when) || 'an output needs either "$expr" or "when"';

const validateBranches = ({ ruleActivated, conditionNotMet }) =>
  !isAbsent(ruleActivated) || !isAbsent(conditionNotMet) || '"when" needs one of ruleActivated, conditionNotMet';

const MATCHES = { array: 'Match', length: { min: 1 }, required: false };
const CONDITION = { schema: { match: 'Match' } };

const DOCUMENT_ENTITIES = {
  Expression: { Struct: {}, $expr: NAME },
  Match: { Struct: {}, $expr: optional(NAME), all: MATCHES, any: MATCHES, none: MATCHES, validate: validateMatch },
  Output: {
    Struct: {},
    $expr: optional(NAME),
    when: {
      schema: { ruleActivated: '?Expression', conditionNotMet: '?Expression', validate: validateBranches },
      required: false,
    },
    validate: validateOutput,
  },
};

const DOCUMENT_PARTS = {
  condition: optional(CONDITION),
  output: '?Output',
  variables: { object: { string: 'Expression' }, required: false },
  constants: RECORD,
};

// Policies in code: functions, or instances of the classes of the parts.

/** What an assertion of the engine says about the value, as metaschema reports it. */
const verdictOf = (assertShape, Part, where) => (value) => {
  if (value instanceof Part) return true;
  try {
    assertShape(value, where);
    return true;
  } catch (error) {
    return error.message;
  }
};

const live = (assertShape, Part, where) => ({
  type: 'any',
  required: false,
  validate: verdictOf(assertShape, Part, where),
});

const LIVE_PARTS = {
  condition: live(assertConditionShape, Conditions, 'condition'),
  output: live(assertOutputShape, Outputs, 'output'),
  variables: live(assertVariablesShape, Variables, 'variables'),
  constants: live(assertConstantsShape, Constants, 'constants'),
};

// The metadata of a decision (`includeMeta`).

const META = {
  ...LENIENT,
  actions: {
    object: {
      string: {
        schema: {
          matchedPolicy: '?string',
          matchedRule: '?string',
          matchedScope: '?string',
          reason: { enum: DECISION_REASONS, required: false },
          errorName: '?string',
          errorCode: '?string',
        },
      },
    },
  },
  effectiveDerivedRoles: { array: 'string', required: false },
  resolution: {
    array: {
      union: [
        {
          source: { enum: ['principal', 'role', 'resource'] },
          id: 'string',
          version: 'string',
          scopesSearched: { array: 'string' },
          matchedScope: { type: 'string', nullable: true },
          origin: { enum: ['cache'], required: false },
        },
        {
          source: { enum: ['relations'] },
          name: 'string',
          relation: 'string',
          matched: 'boolean',
          reason: { enum: ['no-relations-resolver'], required: false },
        },
        {
          source: { enum: ['derivedRoles'] },
          name: 'string',
          matched: 'boolean',
          origin: { enum: ['cache'], required: false },
        },
      ],
      discriminator: 'source',
    },
    required: false,
  },
};

const DOCUMENTS = { ...definePolicies(DOCUMENT_PARTS), relationSchema: defineRelationSchema(CONDITION) };
const POLICIES = {
  ...definePolicies(LIVE_PARTS),
  relationSchema: defineRelationSchema({ ...LIVE_PARTS.condition, required: true }),
};

module.exports = { ARGUMENTS, DOCUMENTS, DOCUMENT_ENTITIES, META, POLICIES, RELATION_ENTITIES };
