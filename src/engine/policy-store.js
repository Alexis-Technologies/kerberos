const { settleAll } = require('../async.js');
const { DerivedRoles } = require('../derived-roles/index.js');
const { KerberosPolicyError } = require('../errors.js');
const { sanitizeResourceKind } = require('../matching.js');
const { assertDerivedRoles } = require('../policy-checks.js');
const { PrincipalPolicy } = require('../principal-policy/index.js');
const { ResourcePolicy } = require('../resource-policy/index.js');
const { RolePolicy } = require('../role-policy/index.js');
const { DEFAULT_VERSION } = require('../schemas/index.js');
const { parseDerivedRoles, parsePolicy } = require('./parsing.js');
const { createScopeChains, normalizeScope } = require('./scopes.js');

const OTHER_KIND = '_other';

/**
 * Key of a policy in the in-memory maps and the per-request memo. Ids, versions
 * and scopes may contain dots and colons; NUL keeps `a.b` + `c` apart from `a` +
 * `b.c`. A request that smuggles a NUL into an id has more of them than any key.
 */
const policyKey = (id, version, scope) => `${id}\0${version}\0${scope}`;

const refuseDuplicate = (what) => {
  throw new KerberosPolicyError(`Duplicate ${what}`, { code: 'ALX_ERR_DUPLICATE_POLICY' });
};

/** One kind of policies: those in memory by key, and every id that has any. */
const createSource = (Policy) => ({ Policy, ids: new Set(), policies: new Map() });

/** Which source a policy belongs to and under which id. Kinds are sanitized, as in Cerbos: `a-b` is `a_b`. */
const describePolicy = (policy) => {
  if (policy instanceof PrincipalPolicy) return { source: 'principal', id: policy.principal };
  if (policy instanceof RolePolicy) return { source: 'role', id: policy.role };
  return { source: 'resource', id: sanitizeResourceKind(policy.kind) };
};

/**
 * Finds policies and derived-roles sets, in memory first and then in the cache.
 *
 * A lookup returns the whole chain along the scope search chain, most specific
 * first: `[{ policy, scope }]`. At each scope the policy in memory wins over
 * the cached one. `target` is the side of the request whose `policyVersion` and
 * `scope` select the policies: the principal for principal policies, the
 * resource for resource and role policies (see conformance/DIVERGENCES.md on
 * both). Every lookup adds one entry to `trace` when there is one.
 */
class PolicyStore {
  #sources = {
    principal: createSource(PrincipalPolicy),
    role: createSource(RolePolicy),
    resource: createSource(ResourcePolicy),
  };

  #derivedRoles = new Map();

  #documents;

  #backends;

  #scopeChains = createScopeChains();

  #kindLabels = new Map();

  constructor({ policies, derivedRoles, backends, validators, documents }) {
    this.#backends = backends;
    this.#documents = documents;
    const { principalPolicy, resourcePolicy, rolePolicy } = validators;
    const schemas = { principalSchema: principalPolicy, resourceSchema: resourcePolicy, roleSchema: rolePolicy };
    for (const policy of policies) this.#addPolicy(parsePolicy(policy, { ...backends, ...schemas }));
    for (const set of derivedRoles ?? []) {
      this.#addDerivedRoles(parseDerivedRoles(set, { ...backends, schema: validators.derivedRoles }));
    }
    if (!documents.enabled) this.#assertImports();
  }

  // A duplicate throws: letting the last policy win could drop a DENY.
  #addPolicy(policy) {
    const { source, id } = describePolicy(policy);
    const { ids, policies } = this.#sources[source];
    const scope = normalizeScope(policy.scope);
    const key = policyKey(id, policy.version, scope);
    if (policies.has(key)) refuseDuplicate(`${source} policy "${id}.${policy.version}.${scope}"`);
    policies.set(key, policy);
    ids.add(id);
    if (source === 'resource') this.#addKindLabel(policy.kind);
    else for (const rule of policy.rules ?? []) this.#addKindLabel(rule.resource);
  }

  #addKindLabel(kind) {
    if (!kind.includes('*')) this.#kindLabels.set(sanitizeResourceKind(kind), kind);
  }

  #addDerivedRoles(set) {
    if (this.#derivedRoles.has(set.name)) refuseDuplicate(`derived roles definition "${set.name}"`);
    this.#derivedRoles.set(set.name, set);
  }

  /**
   * Without a cache every import must resolve now: a set that is missing, or a
   * rule naming a role nobody defines, would read as "not active" and drop a
   * DENY. With a cache a set may be stored there, so `readDerivedRoles` checks.
   */
  #assertImports() {
    for (const policy of this.#sources.resource.policies.values()) {
      const sets = [];
      for (const name of policy.importDerivedRoles) {
        const set = this.#derivedRoles.get(name);
        if (set === undefined) {
          const message = `${policy.srcBase} imports derived roles "${name}", which are not defined`;
          throw new KerberosPolicyError(message, { code: 'ALX_ERR_UNRESOLVED_DERIVED_ROLE' });
        }
        sets.push(set);
      }
      for (const rule of policy.rules ?? []) assertDerivedRoles(policy, rule.derivedRoles ?? [], sets);
    }
  }

  /** Whether a lookup may have to wait for the cache. */
  get isAsync() {
    return this.#documents.enabled;
  }

  /**
   * The kind of a request as a metric label: the spelling of the policies, or
   * `_other` for a kind none of them names. The caller chooses the kind, and
   * every new label is a new metric series. With a cache any kind may have a
   * policy, so it stays as it came.
   */
  kindLabel(kind) {
    if (this.#documents.enabled) return kind;
    return this.#kindLabels.get(sanitizeResourceKind(kind)) ?? OTHER_KIND;
  }

  scopeChain(scope) {
    return this.#scopeChains(scope);
  }

  hasRolePolicy(roles) {
    const { ids } = this.#sources.role;
    if (ids.size === 0 || !roles) return false;
    for (const role of roles) if (ids.has(role)) return true;
    return false;
  }

  /** The chain in memory. */
  lookup(source, id, target, trace) {
    const { ids, policies } = this.#sources[source];
    const version = target.policyVersion ?? DEFAULT_VERSION;
    const scopesSearched = this.#scopeChains(target.scope);
    const chain = [];
    // An id without any policy misses at every scope, which is most of a
    // request's lookups for a principal with dozens of roles.
    if (ids.has(id)) {
      for (const scope of scopesSearched) {
        const policy = policies.get(policyKey(id, version, scope));
        if (policy !== undefined) chain.push({ policy, scope });
      }
    }
    trace?.push({ source, id, version, scopesSearched, matchedScope: chain[0]?.scope ?? null });
    return chain;
  }

  /**
   * The chain with the cache behind the memory. `lookups` is the memo of one
   * batch or plan: it holds the pending chain, so every resource that needs the
   * same policies waits for the same reads.
   */
  async read(source, id, target, trace, lookups) {
    if (!this.#documents.enabled) return this.lookup(source, id, target, trace);
    const version = target.policyVersion ?? DEFAULT_VERSION;
    const { chain, entry } = await (lookups === null
      ? this.#readChain(source, id, version, target.scope)
      : this.#shareChain(source, id, version, target.scope, lookups));
    trace?.push(entry);
    return chain;
  }

  #shareChain(source, id, version, scope, lookups) {
    const key = `${source}:${policyKey(id, version, normalizeScope(scope))}`;
    let reading = lookups.get(key);
    if (reading === undefined) {
      reading = this.#readChain(source, id, version, scope);
      lookups.set(key, reading);
    }
    return reading;
  }

  // Every scope is needed whatever the others hold, so they are read in one wave.
  async #readChain(source, id, version, targetScope) {
    const { Policy, policies } = this.#sources[source];
    const scopesSearched = this.#scopeChains(targetScope);
    const build = (shape) => new Policy(shape, this.#backends);
    const reads = [];
    for (const scope of scopesSearched) {
      const policy = policies.get(policyKey(id, version, scope));
      reads.push(policy ?? this.#documents.read(`${source}:${id}:${version}:${scope}`, build));
    }
    const found = await settleAll(reads);
    const chain = [];
    for (let i = 0; i < found.length; i++) if (found[i]) chain.push({ policy: found[i], scope: scopesSearched[i] });
    const entry = { source, id, version, scopesSearched, matchedScope: chain[0]?.scope ?? null };
    if (chain.length > 0 && !policies.has(policyKey(id, version, chain[0].scope))) entry.origin = 'cache';
    return { chain, entry };
  }

  /** The derived-roles sets a policy imports, all of them in memory. */
  findDerivedRoles(policy, trace) {
    const sets = [];
    for (const name of policy.importDerivedRoles) {
      sets.push(this.#derivedRoles.get(name));
      trace?.push({ source: 'derivedRoles', name, matched: true });
    }
    return sets;
  }

  /**
   * The derived-roles sets a policy imports, with the cache behind the memory.
   * Refuses when a rule of the requested actions names a role that no set, or
   * more than one, defines.
   */
  async readDerivedRoles(policy, actions, trace, lookups) {
    if (!this.#documents.enabled) return this.findDerivedRoles(policy, trace);
    const names = policy.importDerivedRoles;
    const reads = [];
    for (const name of names) reads.push(this.#derivedRoles.get(name) ?? this.#readDerivedRolesSet(name, lookups));
    const found = await settleAll(reads);
    const sets = [];
    for (let i = 0; i < names.length; i++) {
      // Traced when it is missing too, or a set that vanished would stop rules
      // from matching with nothing to see in `meta.resolution`.
      const entry = { source: 'derivedRoles', name: names[i], matched: Boolean(found[i]) };
      if (found[i]) sets.push(found[i]);
      if (found[i] && !this.#derivedRoles.has(names[i])) entry.origin = 'cache';
      trace?.push(entry);
    }
    assertDerivedRoles(policy, policy.referencedDerivedRoles(actions), sets);
    return sets;
  }

  #readDerivedRolesSet(name, lookups) {
    const key = `derivedRoles:${name}`;
    let reading = lookups?.get(key);
    if (reading === undefined) {
      reading = this.#documents.read(key, (shape) => new DerivedRoles(shape, this.#backends));
      lookups?.set(key, reading);
    }
    return reading;
  }
}

module.exports = { PolicyStore };
