/** Names that have a meaning in policies and requests. The main entry exports this module whole. */

// Both are '*' on the wire, but an action wildcard and a role or resource
// wildcard are different things: use the constant that says which is meant.
const ALL_ACTIONS = '*';
const ALL_ROLES = '*';
const ALL_RESOURCES = '*';

// Policy selection defaults.
const DEFAULT_VERSION = 'default';
const BASE_SCOPE = '';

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
};
