/**
 * Role policies of a principal, arranged for the decision walk. Pure: the
 * drivers only differ in how they get the chains.
 */

const EMPTY_ROWS = new Map();

/** Roles named by the policies found so far (`parentRoles`) that nobody has looked up yet. */
const unresolvedParents = (chains) => {
  const parents = new Set();
  for (const chain of chains.values()) {
    for (const { policy } of chain) {
      for (const parent of policy.parentRoles) if (!chains.has(parent)) parents.add(parent);
    }
  }
  return parents;
};

const addRow = (rowsByScope, scope, role, policy) => {
  let rows = rowsByScope.get(scope);
  if (rows === undefined) {
    rows = new Map();
    rowsByScope.set(scope, rows);
  }
  const bucket = rows.get(role);
  if (bucket === undefined) rows.set(role, [policy]);
  else bucket.push(policy);
};

/**
 * scope → role → the role policies that narrow the role there. A parent's
 * policy goes to the bucket of the child, which makes `parentRoles` an
 * intersection along the inheritance chain, while the roles of the principal
 * stay independent of each other.
 */
const groupRoleRows = (roles, chains) => {
  const rowsByScope = new Map();
  for (const role of roles) {
    if (chains.get(role).length === 0) continue;
    // A Set visits what is added to it while it is walked, so roles that
    // inherit from each other end the walk with both policies, as in Cerbos.
    const closure = new Set([role]);
    for (const name of closure) {
      for (const { policy, scope } of chains.get(name)) {
        addRow(rowsByScope, scope, role, policy);
        for (const parent of policy.parentRoles) closure.add(parent);
      }
    }
  }
  return rowsByScope;
};

/**
 * One entry per scope that has a resource policy or role rows, most specific
 * first: the input of the decision walk and of the planner. `derivedRoles` is
 * left to the caller, since imports belong to one policy and are not inherited.
 */
const assembleScopes = (scopeChain, resourceChain, rowsByScope) => {
  const policies = new Map();
  for (const { policy, scope } of resourceChain) policies.set(scope, policy);
  const scopes = [];
  for (const scope of scopeChain) {
    const policy = policies.get(scope);
    const rows = rowsByScope.get(scope) ?? EMPTY_ROWS;
    if (policy === undefined && rows.size === 0) continue;
    scopes.push({ scope, resource: policy === undefined ? null : { policy, derivedRoles: null }, rows });
  }
  return scopes;
};

module.exports = { EMPTY_ROWS, assembleScopes, groupRoleRows, unresolvedParents };
