/** Parsing of policies and arguments with whichever validation backend is configured. */

const { DerivedRoles } = require('../derived-roles/index.js');
const { KerberosPolicyError } = require('../errors.js');
const { PrincipalPolicy } = require('../principal-policy/index.js');
const { ResourcePolicy } = require('../resource-policy/index.js');
const { RolePolicy } = require('../role-policy/index.js');
const { KerberosJsonSchemas, KerberosTypeBoxSchemas, KerberosZodSchemas } = require('../schemas/kerberos.js');
const { createAjvAdapter, parseWithValidation } = require('../validation/index.js');

/** The three backends spell every schema builder the same, so one name covers them all. */
const parseWith = (builder, value, options) =>
  parseWithValidation(value, {
    ...options,
    buildJson: () => KerberosJsonSchemas[builder](),
    buildTypeBox: (t) => KerberosTypeBoxSchemas[builder](t),
    buildZod: (z) => KerberosZodSchemas[builder](z),
  });

const parseInstance = (builder, instance, schema, options) =>
  parseWith(builder, instance, { ...options, schema: schema ?? options.schema, ErrorClass: KerberosPolicyError });

// An OWN property only: `in` walks the prototype chain, and a property injected
// there by untrusted JSON must not choose which class is built.
const isShapeOf = (policy, root) =>
  typeof policy === 'object' && policy !== null && Object.prototype.hasOwnProperty.call(policy, root);

const parsePolicy = (policy, options = {}) => {
  const { schema, resourceSchema, principalSchema, roleSchema, ...nested } = options;
  if (policy instanceof ResourcePolicy) {
    return parseInstance('buildResourcePolicyInstance', policy, resourceSchema, options);
  }
  if (policy instanceof PrincipalPolicy) {
    return parseInstance('buildPrincipalPolicyInstance', policy, principalSchema, options);
  }
  if (policy instanceof RolePolicy) return parseInstance('buildRolePolicyInstance', policy, roleSchema, options);
  if (isShapeOf(policy, 'rolePolicy')) return new RolePolicy(policy, nested);
  if (isShapeOf(policy, 'principalPolicy')) return new PrincipalPolicy(policy, nested);
  return new ResourcePolicy(policy, nested);
};

const parseDerivedRoles = (roles, options = {}) => {
  if (roles instanceof DerivedRoles) return parseInstance('buildDerivedRolesInstance', roles, null, options);
  const { schema, ...nested } = options;
  return new DerivedRoles(roles, nested);
};

const buildNothing = () => null;

/**
 * Compiles the validators of an engine once. The priority is that of
 * `resolveValidationAdapter`: Zod, TypeBox with Ajv, JSON Schema with Ajv. All
 * `null` without a backend.
 */
const createValidators = ({ ajv, typebox, z }) => {
  let build = buildNothing;
  if (z) build = (builder) => KerberosZodSchemas[builder](z);
  else if (ajv && typebox) build = (builder) => createAjvAdapter(ajv, KerberosTypeBoxSchemas[builder](typebox));
  else if (ajv) build = (builder) => createAjvAdapter(ajv, KerberosJsonSchemas[builder]());
  return {
    resourcePolicy: build('buildResourcePolicyInstance'),
    principalPolicy: build('buildPrincipalPolicyInstance'),
    rolePolicy: build('buildRolePolicyInstance'),
    derivedRoles: build('buildDerivedRolesInstance'),
    isAllowedArgs: build('buildIsAllowedArgs'),
    checkResourcesArgs: build('buildCheckResourcesArgs'),
    planResourcesArgs: build('buildPlanResourcesArgs'),
  };
};

module.exports = { createValidators, parseDerivedRoles, parsePolicy, parseWith };
