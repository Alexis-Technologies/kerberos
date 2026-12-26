const { settleAll } = require('../async.js');
const { DerivedRoleView, NO_DERIVED_ROLES } = require('../derived-role-view.js');
const { sanitizeResourceKind } = require('../matching.js');
const { completeResult, evaluatePrincipalChain, invalidAttributesResult, withUndecided } = require('./results.js');
const { EMPTY_ROWS, assembleScopes, groupRoleRows, unresolvedParents } = require('./role-rows.js');

// Loaded on first use: most engines have no `schemas`, and cold start pays for
// every module.
let attributeSchemas = null;
const loadAttributeSchemas = () => (attributeSchemas ??= require('../attribute-schemas.js'));

/** One activation per set and request, shared by every scope that imports the set. */
const activate = (set, req, activations) => {
  if (activations === null) return set.createActivation(req);
  let activation = activations.get(set);
  if (activation === undefined) {
    activation = set.createActivation(req);
    activations.set(set, activation);
  }
  return activation;
};

/** The relation-backed roles that a rule of the requested actions refers to. */
const relationCandidates = (policy, sets, req) => {
  const candidates = [];
  for (const set of sets) {
    if (!set.hasRelationDefinitions) continue;
    const referenced = policy.referencedDerivedRoles(req.actions);
    for (const candidate of set.getRelationCandidates(req, referenced)) candidates.push(candidate);
  }
  return candidates;
};

/**
 * Evaluates one request against every policy source: principal policies first,
 * then resource and role policies for the actions they left open. Effects are
 * always `EFFECT_*` strings.
 *
 * There are two drivers. The synchronous one serves an engine without a cache
 * and without relations, where every lookup is a Map hit, and allocates no
 * promise. They differ only in how they get chains and derived roles:
 * everything that decides is shared, and tests/unit/sync-async-parity.test.js
 * holds them together.
 */
class Evaluator {
  #store;

  #relationRoles;

  #schemas;

  constructor(store, relationRoles, { schemas }) {
    this.#store = store;
    this.#relationRoles = relationRoles;
    this.#schemas = schemas === null ? null : loadAttributeSchemas().createAttributeSchemaRegistry(schemas);
  }

  get isSync() {
    return !this.#store.isAsync && !this.#relationRoles.enabled;
  }

  get validatesAttributes() {
    return this.#schemas !== null;
  }

  evaluateSync(req, trace, memos) {
    // Attributes are checked first: under `reject` not even a principal policy
    // rescues the request. The chain is passed on, so it is looked up once.
    const checkedChain = this.#schemas === null ? null : this.#findResourceChain(req, trace);
    const validationErrors = this.#validate(checkedChain, req, memos);
    if (this.#isRejected(validationErrors)) return invalidAttributesResult(req.actions, trace, validationErrors);

    const principalChain = this.#store.lookup('principal', req.P.id, req.P, trace);
    const principalResult = evaluatePrincipalChain(principalChain, req);
    const layerReq = withUndecided(req, principalResult);
    const scopes = layerReq === null ? null : this.#scopesSync(layerReq, trace, checkedChain);
    return completeResult(req, layerReq, { principalResult, scopes, trace, validationErrors });
  }

  /**
   * @param {{
   *   lookups: Map<string, unknown> | null,
   *   principalFailures: Map<string, unknown[]> | null,
   *   relations: Map<string, unknown> | null,
   * }} memos - shared by the resources of a batch, so each distinct policy and
   *   relation is resolved once, and the attributes of the principal are validated once
   */
  async evaluate(req, trace, memos, otel) {
    const checkedChain = this.#schemas === null ? null : await this.#readResourceChain(req, trace, memos.lookups);
    const validationErrors = this.#validate(checkedChain, req, memos);
    if (this.#isRejected(validationErrors)) return invalidAttributesResult(req.actions, trace, validationErrors);

    const principalChain = await this.#store.read('principal', req.P.id, req.P, trace, memos.lookups);
    const principalResult = evaluatePrincipalChain(principalChain, req);
    const layerReq = withUndecided(req, principalResult);
    const scopes = layerReq === null ? null : await this.#scopes(layerReq, trace, checkedChain, memos, otel);
    return completeResult(req, layerReq, { principalResult, scopes, trace, validationErrors });
  }

  /**
   * What the planner needs. The three sources are read together, each into a
   * trace of its own, so `meta.resolution` keeps its order whatever answers
   * first.
   */
  async planSources(principal, resource, actions, trace) {
    const req = { principal, resource, P: principal, R: resource, actions };
    const lookups = this.#store.isAsync ? new Map() : null;
    const traces = trace ? [[], [], []] : [null, null, null];
    const wave = await settleAll([
      this.#store.read('principal', principal.id, principal, traces[0], lookups),
      this.#readRoles(req, traces[1], lookups),
      this.#readPlanChain(req, traces[2], lookups),
    ]);
    if (trace) for (const part of traces) for (const entry of part) trace.push(entry);
    const { rowsByScope, roleChains } = wave[1];
    const { chain: resourceChain, setsByScope } = wave[2];
    const scopes = assembleScopes(this.#store.scopeChain(resource.scope), resourceChain, rowsByScope);
    for (const { scope, resource: entry } of scopes) if (entry !== null) entry.derivedRoles = setsByScope.get(scope);
    return { principalChain: wave[0], resourceChain, roleChains, scopes };
  }

  #validate(resourceChain, req, { principalFailures }) {
    if (this.#schemas === null) return null;
    const { validateRequestAttributes } = loadAttributeSchemas();
    return validateRequestAttributes(this.#schemas, resourceChain, req, principalFailures);
  }

  #isRejected(validationErrors) {
    return validationErrors !== null && validationErrors.length > 0 && this.#schemas.enforcement === 'reject';
  }

  #findResourceChain(req, trace) {
    return this.#store.lookup('resource', sanitizeResourceKind(req.R.kind), req.R, trace);
  }

  #readResourceChain(req, trace, lookups) {
    return this.#store.read('resource', sanitizeResourceKind(req.R.kind), req.R, trace, lookups);
  }

  #scopesSync(req, trace, checkedChain) {
    const rowsByScope = this.#findRoleRows(req, trace);
    const resourceChain = checkedChain ?? this.#findResourceChain(req, trace);
    const scopes = assembleScopes(this.#store.scopeChain(req.R.scope), resourceChain, rowsByScope);
    // Only a chain of several resource policies can import one set twice.
    const activations = resourceChain.length > 1 ? new Map() : null;
    for (const { resource } of scopes) {
      if (resource !== null) resource.derivedRoles = this.#findDerivedRoles(resource.policy, req, trace, activations);
    }
    return scopes;
  }

  async #scopes(req, trace, checkedChain, memos, otel) {
    // One wave of reads. It starts only after the principal policies left
    // something to decide, so a cache error here cannot fail a request that is
    // already decided.
    const resourceTrace = trace ? [] : null;
    const wave = await settleAll([
      this.#readRoles(req, trace, memos.lookups),
      checkedChain ?? this.#readResourceChain(req, resourceTrace, memos.lookups),
    ]);
    if (trace) for (const entry of resourceTrace) trace.push(entry);
    const resourceChain = wave[1];
    const scopes = assembleScopes(this.#store.scopeChain(req.R.scope), resourceChain, wave[0].rowsByScope);
    const activations = resourceChain.length > 1 ? new Map() : null;
    for (const { resource } of scopes) {
      if (resource === null) continue;
      resource.derivedRoles = await this.#readDerivedRoles(resource.policy, req, { activations, memos, otel, trace });
    }
    return scopes;
  }

  #findRoleRows(req, trace) {
    // A traced request still records one miss per role.
    if (!trace && !this.#store.hasRolePolicy(req.P.roles)) return EMPTY_ROWS;
    const roles = new Set(req.P.roles);
    const chains = new Map();
    for (const role of roles) chains.set(role, this.#store.lookup('role', role, req.R, trace));
    let parents = unresolvedParents(chains);
    while (parents.size > 0) {
      for (const role of parents) chains.set(role, this.#store.lookup('role', role, req.R, null));
      parents = unresolvedParents(chains);
    }
    return groupRoleRows(roles, chains);
  }

  async #readRoles(req, trace, lookups) {
    if (!trace && !this.#store.isAsync && !this.#store.hasRolePolicy(req.P.roles)) {
      return { rowsByScope: EMPTY_ROWS, roleChains: EMPTY_ROWS };
    }
    const roles = new Set(req.P.roles);
    const chains = new Map();
    // Every row is needed before the walk starts, so the roles are read
    // together, then their parents, level by level.
    if (roles.size === 1) for (const role of roles) chains.set(role, await this.#readRole(role, req, trace, lookups));
    else await this.#readRoleWave(roles, chains, req, trace, lookups);
    let parents = unresolvedParents(chains);
    while (parents.size > 0) {
      await this.#readRoleWave(parents, chains, req, null, lookups);
      parents = unresolvedParents(chains);
    }
    return { rowsByScope: groupRoleRows(roles, chains), roleChains: chains };
  }

  #readRole(role, req, trace, lookups) {
    return this.#store.read('role', role, req.R, trace, lookups);
  }

  async #readRoleWave(roles, chains, req, trace, lookups) {
    const names = [...roles];
    const traces = [];
    const reads = [];
    for (const role of names) {
      const part = trace ? [] : null;
      traces.push(part);
      reads.push(this.#readRole(role, req, part, lookups));
    }
    const found = await settleAll(reads);
    for (let i = 0; i < names.length; i++) chains.set(names[i], found[i]);
    if (trace) for (const part of traces) for (const entry of part) trace.push(entry);
  }

  #findDerivedRoles(policy, req, trace, activations) {
    if (policy.importDerivedRoles.length === 0) return NO_DERIVED_ROLES;
    const sets = this.#store.findDerivedRoles(policy, trace);
    const active = [];
    for (const set of sets) active.push(activate(set, req, activations));
    // Asked for with or without a trace: a gate that throws fails the request
    // the same way. No resolver, so none of them can be active.
    for (const { name, relation } of relationCandidates(policy, sets, req)) {
      trace?.push({ source: 'relations', name, relation, matched: false, reason: 'no-relations-resolver' });
    }
    return new DerivedRoleView(active);
  }

  /**
   * The derived roles of one policy as a lazy view. Definitions with a
   * condition are evaluated when a rule asks about them; those backed by a
   * relation are resolved here, the only part that has to wait.
   */
  async #readDerivedRoles(policy, req, { activations, memos, otel, trace }) {
    if (policy.importDerivedRoles.length === 0) return NO_DERIVED_ROLES;
    const sets = await this.#store.readDerivedRoles(policy, req.actions, trace, memos.lookups);
    const active = [];
    for (const set of sets) active.push(activate(set, req, activations));
    const candidates = relationCandidates(policy, sets, req);
    const hasCandidates = candidates.length > 0;
    const granted = hasCandidates
      ? await this.#relationRoles.grant(candidates, req, memos.relations, trace, otel)
      : null;
    return active.length > 0 ? new DerivedRoleView(active, granted) : NO_DERIVED_ROLES;
  }

  // The planner activates derived roles symbolically, so it gets the sets.
  async #readPlanChain(req, trace, lookups) {
    const chain = await this.#readResourceChain(req, trace, lookups);
    const setsByScope = new Map();
    for (const { policy, scope } of chain) {
      setsByScope.set(scope, await this.#store.readDerivedRoles(policy, req.actions, trace, lookups));
    }
    return { chain, setsByScope };
  }
}

module.exports = { Evaluator };
