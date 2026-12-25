/** Names and limits that have a meaning in policies and requests. */

// Both are '*' on the wire, but an action wildcard and a role or resource
// wildcard are different things: use the constant that says which is meant.
const ALL_ACTIONS = '*';
const ALL_ROLES = '*';
const ALL_RESOURCES = '*';

// Policy selection defaults.
const DEFAULT_VERSION = 'default';
const BASE_SCOPE = '';

// Scope is the one string whose depth multiplies the work of a request (scope
// chain × policy sources × cache reads), so it has a length limit where other
// free-form strings have none. The engine limits the number of segments too
// (see `engine/scopes.js`).
const MAX_SCOPE_LENGTH = 512;

const Effect = Object.freeze({
  Allow: 'EFFECT_ALLOW',
  Deny: 'EFFECT_DENY',
});

module.exports = {
  ALL_ACTIONS,
  ALL_RESOURCES,
  ALL_ROLES,
  BASE_SCOPE,
  DEFAULT_VERSION,
  Effect,
  MAX_SCOPE_LENGTH,
};
