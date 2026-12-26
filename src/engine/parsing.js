/** Policies and derived roles as instances. A shape is checked by the constructor of its class. */

const { DerivedRoles } = require('../derived-roles/index.js');
const { PrincipalPolicy } = require('../principal-policy/index.js');
const { ResourcePolicy } = require('../resource-policy/index.js');
const { RolePolicy } = require('../role-policy/index.js');

const isInstance = (policy) =>
  policy instanceof ResourcePolicy || policy instanceof PrincipalPolicy || policy instanceof RolePolicy;

// An OWN property only: `in` walks the prototype chain, and a property injected
// there by untrusted JSON must not choose which class is built.
const isShapeOf = (policy, root) =>
  typeof policy === 'object' && policy !== null && Object.prototype.hasOwnProperty.call(policy, root);

const parsePolicy = (policy) => {
  if (isInstance(policy)) return policy;
  if (isShapeOf(policy, 'rolePolicy')) return new RolePolicy(policy);
  if (isShapeOf(policy, 'principalPolicy')) return new PrincipalPolicy(policy);
  return new ResourcePolicy(policy);
};

const parseDerivedRoles = (roles) => (roles instanceof DerivedRoles ? roles : new DerivedRoles(roles));

module.exports = { parseDerivedRoles, parsePolicy };
