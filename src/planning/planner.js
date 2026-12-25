/**
 * Layer-composition planner: mirrors the runtime's decision walk
 * (`src/decision.js`) symbolically.
 *
 * Per action:
 *
 *   plan = OR( AND(PA, NOT(PD)),                  — principal decides Allow
 *              AND(NOT(PA), NOT(PD), layer) )     — principal silent → layer
 *
 * PA/PD fold the PRINCIPAL policy chain (most specific scope first): a policy
 * decides an action when a rule fires (deny beats allow within the policy), a
 * failed condition falls through to the parent scope —
 *
 *   PA_i = ¬D_i ∧ (A_i ∨ PA_{i+1})      PD_i = D_i ∨ (¬D_i ∧ ¬A_i ∧ PD_{i+1})
 *
 * `layer` is the unified per-(action, principal-role) walk over the RESOURCE
 * scope chain: at each scope a bucket sees the resource rules reaching it
 * (roles/derivedRoles glob-matched, conditions residual) and the synthetic
 * deny rows of its role policies at that scope (a role policy at scope s
 * denies every action it does not allowlist there — for any kind). Within a
 * scope deny beats allow; the first deciding scope seals the bucket —
 *
 *   allowed_i(r) = ¬D_i(r) ∧ (A_i(r) ∨ allowed_{i+1}(r))
 *
 * and across buckets an allow from any role wins: layer = OR over r.
 *
 * All name matching is static at plan time (principal, kind and action are
 * fully known); only conditions stay residual. All inputs are pre-resolved
 * policy class instances — this module is pure and synchronous; the engine
 * does the (async, cache-aware) lookups, including the transitive
 * `parentRoles` closure baked into each scope's `rows`.
 */

const { FALSE, andNode, constNode, notNode, orNode, relationNode } = require('./nodes.js');
const { createExprPlanner } = require('./partial-eval.js');
const { matchesPattern, sanitizeResourceKind } = require('../matching.js');

/**
 * Builds the query plan for one request.
 *
 * @param {object} input
 * @param {Record<string, unknown>} input.principal
 * @param {{ kind: string, scope?: string, policyVersion?: string, attr?: Record<string, unknown> }} input.resource
 * @param {string[]} input.actions
 * @param {Array<{ policy: import('../principal-policy').PrincipalPolicy, scope: string }>} input.principalChain
 * @param {Array<{
 *   scope: string,
 *   resource: { policy: import('../resource-policy').ResourcePolicy, derivedRolesSets: import('../derived-roles').DerivedRoles[] } | null,
 *   rows: Map<string, import('../role-policy').RolePolicy[]>,
 * }>} input.scopes - resource scope chain entries, most specific first
 * @param {boolean} input.hasRelations
 * @param {Array<object> | null} [input.trace] - decision trace (includeMeta); receives no-resolver entries
 * @returns {{ node: import('./nodes.js').PlanNode, perAction: Map<string, import('./nodes.js').PlanNode> }}
 */
function buildResourcePlan({ principal, resource, actions, principalChain, scopes, hasRelations, trace = null }) {
  const principalRoles = [];
  {
    const seen = new Set();
    for (const role of principal.roles ?? []) {
      if (!seen.has(role)) {
        seen.add(role);
        principalRoles.push(role);
      }
    }
  }
  // Anonymous bucket for a role-less principal — mirrors the runtime.
  const buckets = principalRoles.length > 0 ? principalRoles : [null];

  // Kind names are matched sanitized, exactly as check() does.
  const kind = sanitizeResourceKind(resource.kind);

  // One expression planner per policy: each policy evaluates conditions
  // against its own constants/variables context, exactly like check().
  const planners = new Map();
  function plannerFor(key, holder) {
    let planner = planners.get(key);
    if (!planner) {
      planner = createExprPlanner({
        principal,
        resource,
        actions,
        constants: holder?.constants,
        variables: holder?.variables,
      });
      planners.set(key, planner);
    }
    return planner;
  }

  // ---- principal chain -----------------------------------------------------

  // Per policy: {allow, deny} nodes for one action (deny beats allow inside
  // the policy; a failed condition is no decision).
  function principalPolicyNodes(policy, action) {
    const planner = plannerFor(policy, policy.shape.principalPolicy);
    const allowParts = [];
    const denyParts = [];
    for (const rule of policy.rules ?? []) {
      if (!rule.resourceMatcher.matches(kind)) continue;
      for (const actionRule of rule.actions) {
        if (!actionRule.actionMatcher.matches(action)) continue;
        const node = planner.planCondition(actionRule.condition);
        if (actionRule.effect === 'EFFECT_DENY') denyParts.push(node);
        else allowParts.push(node);
      }
    }
    return { allow: orNode(allowParts), deny: orNode(denyParts) };
  }

  function principalNodes(action) {
    let allow = FALSE;
    let deny = FALSE;
    // Fold from the base scope up so the most specific policy decides first.
    for (let i = principalChain.length - 1; i >= 0; i--) {
      const { allow: a, deny: d } = principalPolicyNodes(principalChain[i].policy, action);
      const undecided = andNode([notNode(a), notNode(d)]);
      allow = orNode([andNode([notNode(d), a]), andNode([undecided, allow])]);
      deny = orNode([d, andNode([undecided, deny])]);
    }
    return { allow, deny };
  }

  // ---- derived roles (per resource-chain policy) ---------------------------

  // A definition covers bucket `r` when its parentRoles glob-match r (bare `*`
  // matches every bucket; relation-backed definitions without parentRoles are
  // ungated). Coverage implies activation: r is one of the principal's roles.
  function definitionCoversBucket(def, bucket) {
    if (!Array.isArray(def.parentRoles) || def.parentRoles.length === 0) return true;
    for (const pattern of def.parentRoles) {
      if (pattern === '*' || (bucket !== null && matchesPattern(pattern, bucket))) return true;
    }
    return false;
  }

  const derivedRoleNodes = new Map();
  const derivedRoleMaps = new Map();
  function definitionsOf(set) {
    // `DerivedRoles.roles` is a getter that rebuilds its Map on every access —
    // snapshot it once per set.
    let definitions = derivedRoleMaps.get(set);
    if (!definitions) {
      definitions = set.roles;
      derivedRoleMaps.set(set, definitions);
    }
    return definitions;
  }

  /** Plans derived role `name` for bucket `forRole`, using ONE policy's imported sets. */
  function derivedRoleNode(entryIndex, sets, name, forRole) {
    const cacheKey = `${entryIndex}|${name}|${forRole ?? '\0'}`;
    if (derivedRoleNodes.has(cacheKey)) return derivedRoleNodes.get(cacheKey);
    const parts = [];
    for (const set of sets) {
      const def = definitionsOf(set).get(name);
      if (!def) continue;
      if (!definitionCoversBucket(def, forRole)) continue;
      const planner = plannerFor(set, set.shape);
      if (def.relation) {
        const gateParts = [];
        if (def.condition) gateParts.push(planner.planCondition(def.condition));
        const gate = andNode(gateParts);
        if (!hasRelations) {
          // Runtime parity: without a resolver the candidate can never
          // activate — trace it instead of denying silently.
          if (trace && gate !== FALSE) {
            trace.push({
              source: 'relations',
              name: def.name,
              relation: def.relation,
              matched: false,
              reason: 'no-relations-resolver',
            });
          }
          parts.push(FALSE);
        } else {
          parts.push(andNode([gate, relationNode(def.name, def.relation)]));
        }
      } else {
        parts.push(planner.planCondition(def.condition));
      }
    }
    const node = orNode(parts);
    derivedRoleNodes.set(cacheKey, node);
    return node;
  }

  // ---- role-policy rows ----------------------------------------------------

  /** Does this rule's roles field reach the bucket? Static (globs, bare `*`). */
  function rolesReachBucket(roles, bucket) {
    if (!Array.isArray(roles)) return false;
    for (const pattern of roles) {
      if (pattern === '*' || (bucket !== null && matchesPattern(pattern, bucket))) return true;
    }
    return false;
  }

  // The allowlist node of one role policy for one action (conditions residual;
  // rules glob-match the kind and the action). The synthetic deny row is its
  // negation.
  const allowlistNodes = new Map();
  function roleAllowlistNode(policy, action) {
    const cacheKey = `${policy.srcBase}|${action}`;
    if (allowlistNodes.has(cacheKey)) return allowlistNodes.get(cacheKey);
    const planner = plannerFor(policy, policy.shape.rolePolicy);
    const parts = [];
    for (const rule of policy.rules ?? []) {
      if (!rule.resourceMatcher.matches(kind)) continue;
      if (!rule.allowActionsMatcher.matches(action)) continue;
      parts.push(planner.planCondition(rule.condition));
    }
    const node = orNode(parts);
    allowlistNodes.set(cacheKey, node);
    return node;
  }

  // ---- unified layer -------------------------------------------------------

  function bucketAllowedNode(action, bucket) {
    let allowed = FALSE;
    // Fold from the base scope up (same recurrence as the principal chain).
    for (let i = scopes.length - 1; i >= 0; i--) {
      const entry = scopes[i];
      const allowParts = [];
      const denyParts = [];

      if (entry.resource) {
        const { policy, derivedRolesSets } = entry.resource;
        const planner = plannerFor(policy, policy.shape.resourcePolicy);
        const rules = policy.rules;
        for (const index of policy.ruleIndicesFor(action)) {
          const rule = rules[index];

          let gate = FALSE;
          if (rolesReachBucket(rule.roles, bucket)) {
            gate = constNode(true);
          } else if (Array.isArray(rule.derivedRoles)) {
            const derivedParts = [];
            for (const name of rule.derivedRoles) {
              derivedParts.push(derivedRoleNode(i, derivedRolesSets, name, bucket));
            }
            gate = orNode(derivedParts);
          }
          if (gate === FALSE) continue;

          const node = andNode([gate, planner.planCondition(rule.condition)]);
          if (rule.effect === 'EFFECT_DENY') denyParts.push(node);
          else allowParts.push(node);
        }
      }

      const rowPolicies = entry.rows.get(bucket);
      if (rowPolicies) {
        for (const policy of rowPolicies) {
          denyParts.push(notNode(roleAllowlistNode(policy, action)));
        }
      }

      const deny = orNode(denyParts);
      const allow = orNode(allowParts);
      allowed = andNode([notNode(deny), orNode([allow, allowed])]);
    }
    return allowed;
  }

  function layerNode(action) {
    const parts = new Array(buckets.length);
    for (let i = 0; i < buckets.length; i++) parts[i] = bucketAllowedNode(action, buckets[i]);
    return orNode(parts);
  }

  // ---- composition ---------------------------------------------------------

  function planAction(action) {
    const { allow, deny } = principalNodes(action);
    return orNode([andNode([allow, notNode(deny)]), andNode([notNode(allow), notNode(deny), layerNode(action)])]);
  }

  // Multi-action requests plan the conjunction (Cerbos semantics: the rows
  // where ALL requested actions are allowed). One pass fills both the
  // per-action map and the conjunction input.
  const perAction = new Map();
  const actionNodes = new Array(actions.length);
  for (let i = 0; i < actions.length; i++) {
    const node = planAction(actions[i]);
    perAction.set(actions[i], node);
    actionNodes[i] = node;
  }
  return { node: andNode(actionNodes), perAction };
}

module.exports = { buildResourcePlan };
