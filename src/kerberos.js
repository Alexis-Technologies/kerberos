const { ResourcePolicy } = require('./resource-policy/index.js');
const { PrincipalPolicy } = require('./principal-policy/index.js');
const { RolePolicy } = require('./role-policy/index.js');
const { DerivedRoles } = require('./derived-roles/index.js');
const { ALL_ACTIONS, DEFAULT_VERSION, Effect, JsonSchemas, TypeBoxSchemas, ZodSchemas } = require('./schemas');
const { KerberosJsonSchemas, KerberosTypeBoxSchemas, KerberosZodSchemas } = require('./schemas/kerberos.js');
const { createLoggerWriter } = require('./logging.js');
const { createTelemetryWriter } = require('./telemetry.js');
const { createCacheReader } = require('./caching/cache.js');
const { createHookRunner } = require('./hooks.js');
const { ENGINE_EVENTS, createEventHub } = require('./events.js');
const {
  CACHE_EVENTS,
  beginRun,
  createLeakReporter,
  createRun,
  createSinkFailureReporter,
  emitRequestEnd,
  emitRequestError,
  emitRequestStart,
  finishRun,
  principalIdentity,
  resourceIdentity,
  withErrorFields,
} = require('./lifecycle.js');
const {
  KerberosCodecError,
  KerberosHookError,
  KerberosPolicyError,
  KerberosRelationsError,
  KerberosValidationError,
} = require('./errors.js');
const { errorIdentity, isKerberosError, messageOf, toValidationError } = require('./error-tools.js');
const { readEngineOptions } = require('./engine-options.js');
const { getOwn, setOwn } = require('./own-property.js');
const { assertDerivedRoles } = require('./policy-checks.js');
const { assertCheckResourcesArgs, assertIsAllowedArgs, assertPlanResourcesArgs } = require('./request-checks.js');
const { Deadline, createLimiter, settleAll, withTimeout } = require('./async.js');
const { createSafeExprCodec } = require('./caching/codec.js');
const { sanitizeResourceKind } = require('./matching.js');
const { PlanKind, countLeaves, toDebugString, toFilter } = require('./planning/nodes.js');
const { evaluateDecisionLayer } = require('./decision.js');
const { DerivedRoleView, NO_DERIVED_ROLES } = require('./derived-role-view.js');
const { createAjvAdapter, parseWithValidation, registerAjvKeywords } = require('./validation');
// Platform runtime: bundlers swap this for `./runtime/browser.js` via the
// package.json `browser` field map when targeting the browser.
const { generateCallId, getChannel, getNow } = require('./runtime/node.js');

// Loaded on first use rather than at require time: most engines never
// configure `schemas` or plan a query, and cold start pays for every module.
let attributeSchemasModule = null;
const loadAttributeSchemas = () => (attributeSchemasModule ??= require('./attribute-schemas.js'));
let plannerModule = null;
const loadPlanner = () => (plannerModule ??= require('./planning/planner.js'));

const EMPTY_ROWS = new Map();

/** The options of one call to the `relations` resolver: `{ memo, callId, signal }`. */
class RelationCall extends Deadline {
  constructor(memo, callId) {
    super();
    this.memo = memo;
    this.callId = callId;
  }
}

const duplicateError = (message) => new KerberosPolicyError(message, { code: 'ALX_ERR_DUPLICATE_POLICY' });

const duplicatePolicy = (kind, id, { version, scope }) =>
  duplicateError(`Duplicate ${kind} policy "${id}.${version}.${Kerberos.normalizeScope(scope)}"`);

/**
 * Key of a policy in the in-memory maps and the per-request memo. Ids, versions
 * and scopes may contain dots and colons; NUL keeps `a.b` + `c` apart from `a` +
 * `b.c`. A request that smuggles a NUL into an id has more of them than any key.
 */
const policyKey = (id, version, scope) => `${id}\0${version}\0${scope}`;

const OTHER_KIND = '_other';

// Correlation fields of every engine event payload (the `fieldsOf` of the
// shared lifecycle emitters in src/lifecycle.js).
function requestFields(callId, reqKind, reqId) {
  const fields = { callId, reqKind };
  if (reqId !== undefined) fields.reqId = reqId;
  return fields;
}

function runFields(run) {
  return requestFields(run.callId, run.reqKind, run.reqId);
}

function createEmptyPolicyResult() {
  return { effects: new Map(), outputs: new Map(), meta: { actions: {}, effectiveDerivedRoles: [] } };
}

// Hard cap on scope depth. Each scope segment multiplies per-request work
// (scope-chain walk × policy sources × cache reads on misses), and the chain
// builder itself is quadratic in segment count — so an unbounded,
// caller-influenced scope is a request-amplification / CPU-exhaustion vector.
// Enforced here (not only in the validation schemas) so the default
// no-validation-backend configuration is covered too; far above any realistic
// scope hierarchy.
const MAX_SCOPE_SEGMENTS = 16;

/**
 * Main authorization entry point. Supports plain runtime use, Zod validation,
 * JSON Schema + Ajv validation and TypeBox + Ajv validation.
 */
class Kerberos {
  /**
   * Generates a request-scoped call identifier used in logs and responses.
   *
   * @returns {string}
   */
  static generateCallId() {
    return generateCallId();
  }

  /**
   * Normalizes request scopes so "." behaves like an empty base scope.
   *
   * @param {string | undefined} scope
   * @returns {string}
   */
  static normalizeScope(scope) {
    if (scope === '.') return '';
    return scope ?? '';
  }

  /**
   * Builds the scope traversal chain from the most specific to the base scope.
   *
   * Throws `KerberosValidationError` when the scope exceeds
   * `MAX_SCOPE_SEGMENTS` dot-segments — a malformed request, so it always
   * propagates regardless of the `onError` option.
   *
   * @param {string | undefined} scope
   * @returns {string[]}
   */
  static getScopeSearchChain(scope) {
    const normalizedScope = Kerberos.normalizeScope(scope);
    if (!normalizedScope) return [''];

    const segments = normalizedScope.split('.');
    if (segments.length > MAX_SCOPE_SEGMENTS) {
      throw new KerberosValidationError(
        `Scope exceeds the maximum depth of ${MAX_SCOPE_SEGMENTS} dot-segments (got ${segments.length})`,
        { code: 'ALX_ERR_SCOPE_TOO_DEEP' },
      );
    }
    const searchChain = [];

    for (let i = segments.length; i > 0; i--) searchChain.push(segments.slice(0, i).join('.'));
    searchChain.push('');

    return searchChain;
  }

  static parsePolicy(policy, options = {}) {
    if (policy instanceof ResourcePolicy) {
      return parseWithValidation(policy, {
        ...options,
        schema: options.resourceSchema ?? options.schema,
        ErrorClass: KerberosPolicyError,
        buildJson: () => KerberosJsonSchemas.buildResourcePolicyInstance(),
        buildTypeBox: (t) => KerberosTypeBoxSchemas.buildResourcePolicyInstance(t),
        buildZod: (z) => KerberosZodSchemas.buildResourcePolicyInstance(z),
      });
    }
    if (policy instanceof PrincipalPolicy) {
      return parseWithValidation(policy, {
        ...options,
        schema: options.principalSchema ?? options.schema,
        ErrorClass: KerberosPolicyError,
        buildJson: () => KerberosJsonSchemas.buildPrincipalPolicyInstance(),
        buildTypeBox: (t) => KerberosTypeBoxSchemas.buildPrincipalPolicyInstance(t),
        buildZod: (z) => KerberosZodSchemas.buildPrincipalPolicyInstance(z),
      });
    }
    if (policy instanceof RolePolicy) {
      return parseWithValidation(policy, {
        ...options,
        schema: options.roleSchema ?? options.schema,
        ErrorClass: KerberosPolicyError,
        buildJson: () => KerberosJsonSchemas.buildRolePolicyInstance(),
        buildTypeBox: (t) => KerberosTypeBoxSchemas.buildRolePolicyInstance(t),
        buildZod: (z) => KerberosZodSchemas.buildRolePolicyInstance(z),
      });
    }
    const { schema, resourceSchema, principalSchema, roleSchema, ...nestedOptions } = options;
    // Classify by an OWN property only: `in` walks the prototype chain, so a
    // prototype-injected `rolePolicy`/`principalPolicy` (e.g. from untrusted
    // cached/deserialized JSON) must not be allowed to steer which policy
    // constructor is chosen.
    if (policy && typeof policy === 'object' && Object.prototype.hasOwnProperty.call(policy, 'rolePolicy')) {
      return new RolePolicy(policy, nestedOptions);
    }
    if (policy && typeof policy === 'object' && Object.prototype.hasOwnProperty.call(policy, 'principalPolicy')) {
      return new PrincipalPolicy(policy, nestedOptions);
    }
    return new ResourcePolicy(policy, nestedOptions);
  }

  static parseDerivedRoles(roles, options = {}) {
    if (roles instanceof DerivedRoles) {
      return parseWithValidation(roles, {
        ...options,
        ErrorClass: KerberosPolicyError,
        buildJson: () => KerberosJsonSchemas.buildDerivedRolesInstance(),
        buildTypeBox: (t) => KerberosTypeBoxSchemas.buildDerivedRolesInstance(t),
        buildZod: (z) => KerberosZodSchemas.buildDerivedRolesInstance(z),
      });
    }
    const { schema, ...nestedOptions } = options;
    return new DerivedRoles(roles, nestedOptions);
  }

  static parseRequest({ principal, resource, actions, reqId, callId, includeMeta }, options = {}) {
    return parseWithValidation(
      { principal, resource, P: principal, R: resource, actions, reqId, callId, includeMeta },
      {
        ...options,
        buildJson: () => JsonSchemas.buildRequest(),
        buildTypeBox: (t) => TypeBoxSchemas.buildRequest(t),
        buildZod: (z) => ZodSchemas.buildRequest(z),
      },
    );
  }

  /**
   * Parses `isAllowed` arguments using the configured validation backend.
   *
   * @param {unknown} args
   * @param {object} [options]
   * @returns {unknown}
   */
  static parseIsAllowedArgs(args, options = {}) {
    return parseWithValidation(args, {
      ...options,
      buildJson: () => KerberosJsonSchemas.buildIsAllowedArgs(),
      buildTypeBox: (t) => KerberosTypeBoxSchemas.buildIsAllowedArgs(t),
      buildZod: (z) => KerberosZodSchemas.buildIsAllowedArgs(z),
    });
  }

  /**
   * Parses `checkResources` arguments using the configured validation backend.
   *
   * @param {unknown} args
   * @param {object} [options]
   * @returns {unknown}
   */
  static parseCheckResourcesArgs(args, options = {}) {
    return parseWithValidation(args, {
      ...options,
      buildJson: () => KerberosJsonSchemas.buildCheckResourcesArgs(),
      buildTypeBox: (t) => KerberosTypeBoxSchemas.buildCheckResourcesArgs(t),
      buildZod: (z) => KerberosZodSchemas.buildCheckResourcesArgs(z),
    });
  }

  /**
   * Parses `planResources` arguments using the configured validation backend.
   *
   * @param {unknown} args
   * @param {object} [options]
   * @returns {unknown}
   */
  static parsePlanResourcesArgs(args, options = {}) {
    return parseWithValidation(args, {
      ...options,
      buildJson: () => KerberosJsonSchemas.buildPlanResourcesArgs(),
      buildTypeBox: (t) => KerberosTypeBoxSchemas.buildPlanResourcesArgs(t),
      buildZod: (z) => KerberosZodSchemas.buildPlanResourcesArgs(z),
    });
  }

  #resourcePolicies = new Map();

  #principalPolicies = new Map();

  #rolePolicies = new Map();

  // Ids (sanitized kind / principal id / role) that have at least one
  // in-memory policy at any version or scope, per lookup source. Without a
  // cache, an id missing here cannot resolve anywhere along any chain, so the
  // lookup skips its per-scope map probes — which is most of a request's
  // cost for principals holding dozens of roles without role policies.
  #policyIds = { resource: new Set(), principal: new Set(), role: new Set() };

  #derivedRoles = new Map();

  #logger = createLoggerWriter(false);

  #telemetry = createTelemetryWriter(null);

  #cache = createCacheReader(null);

  // Lifecycle hooks (awaited, may veto) and events (sync, fire-and-forget) —
  // see src/hooks.js / src/events.js. Both default to disabled/no-op objects
  // so call sites gate on a single boolean.
  #hooks = createHookRunner(null);

  #events = createEventHub();

  /** @type {((json: unknown) => unknown) | null} */
  #codecDeserialize = null;

  #z = null;

  #ajv = null;

  #typebox = null;

  #resourcePolicyValidator = null;

  #principalPolicyValidator = null;

  #rolePolicyValidator = null;

  #derivedRolesValidator = null;

  #isAllowedArgsValidator = null;

  #checkResourcesArgsValidator = null;

  #planResourcesArgsValidator = null;

  #getCallId = null;

  #onError = 'throw';

  #schemas = null;

  // `cacheRetry.onExhausted`: 'throw' (default, fail-closed) or 'miss' — after
  // the reader exhausts its retries, count the read as a cache miss so the
  // scope-chain walk continues to lower-precedence static sources instead of
  // turning a cache outage into a total authorization outage.
  #cacheOnExhausted = 'throw';

  // What a cached policy that cannot be read means: 'throw' (default) fails the
  // evaluation, 'last-valid' keeps the last instance that could be built (what
  // a Cerbos PDP does when a policy file breaks under it), 'miss' reads it as
  // absent — which drops a DENY it may have held.
  #onCorruptPolicy = 'throw';

  // cache key → last instance built from it, filled under 'last-valid' only.
  #lastValid = new Map();

  // Prepended to every cache key (policies + derived roles) so multiple
  // tenants/environments can share one store without colliding — derived-roles
  // names are otherwise a single global namespace.
  #cacheKeyPrefix = '';

  // Optional bound on each `relations.check`/`relations.list` call; 0 = off
  // (hang protection is the resolver's responsibility then).
  #relationsTimeoutMs = 0;

  // Engine-level audit enrichment (`audit: { includeMeta: true }`): decision
  // tracing runs for EVERY request when a logger is attached, so audit entries
  // carry meta.resolution and the policy-miss reason regardless of the
  // caller's per-request includeMeta response flag. The RESPONSE stays gated
  // on the request flag — this only enriches what the audit sink sees.
  #auditIncludeMeta = false;

  // Swallowed-sink reporter (count + warn once PER sink — a noisy event
  // listener must not suppress the later, more important audit-logger
  // warning); built in the constructor once the telemetry writer exists.
  #reportSinkFailure = null;

  // Opt-in bound on every awaited hook invocation (0 = off), like
  // `relationsTimeoutMs` for the relations seam.
  #hooksTimeoutMs = 0;

  // Bounds the checkResources batch fan-out (one evaluation chain per
  // resource otherwise launches simultaneously). Infinity = historical
  // unbounded behavior.
  #maxConcurrency = Infinity;

  // Cross-request memo of built policy instances, keyed by the IDENTITY of the
  // raw cached value: backends with an in-memory layer (plain Map, cacheable's
  // L1) return a stable object reference until the document is replaced, so an
  // unchanged document skips deserialize+validate+construct entirely while
  // TTL/invalidation stays fully backend-owned (a new stored value is a new
  // reference, which naturally misses). Serializing backends (keyv's JSON
  // round-trip) return fresh objects per read and simply keep rebuilding.
  #builtFromCache = new WeakMap();

  // String-valued entries can't go in a WeakMap — bounded per-key memo
  // comparing the raw string instead.
  #builtFromCacheStrings = new Map();

  static #MAX_MEMOIZED_STRING_DOCS = 256;

  static #MAX_LAST_VALID_DOCS = 1000;

  /** @type {{ check: Function, list?: Function } | null} */
  #relations = null;

  // Per-instance memo of scope search chains: requests repeatedly resolve the
  // same scopes, and rebuilding the chain does string split/join work 2+N
  // times per request (once per role). Bounded so unbounded caller-supplied
  // scopes cannot grow memory; beyond the cap chains are computed uncached.
  #scopeChains = new Map();

  static #MAX_CACHED_SCOPE_CHAINS = 1000;

  #getScopeChain(scope) {
    const normalized = Kerberos.normalizeScope(scope);
    const atCapacity = this.#scopeChains.size >= Kerberos.#MAX_CACHED_SCOPE_CHAINS;
    let chain = this.#scopeChains.get(normalized);
    if (!chain) {
      chain = Kerberos.getScopeSearchChain(normalized);
      // Evict the least-recently-used entry instead of refusing to insert —
      // the memo used to freeze on whichever tenants booted first, serving
      // every later tenant from the uncached path forever.
      if (atCapacity) this.#scopeChains.delete(this.#scopeChains.keys().next().value);
      this.#scopeChains.set(normalized, chain);
    } else if (atCapacity) {
      // LRU touch (Map insertion order) — only paid once the memo is full;
      // below capacity the order is irrelevant and the hot path stays a get.
      this.#scopeChains.delete(normalized);
      this.#scopeChains.set(normalized, chain);
    }
    return chain;
  }

  /**
   * @param {unknown[]} policies
   * @param {unknown[]} derivedRoles
   * @param {object} [options]
   */
  constructor(policies, derivedRoles, options = {}) {
    const settings = readEngineOptions(options);
    const { cacheRetry, codec, getCallId, hooks, maxListeners, schemas, z } = settings;
    this.#getCallId = getCallId;
    this.#onError = settings.onError;
    this.#onCorruptPolicy = settings.onCorruptPolicy;
    this.#cacheOnExhausted = settings.cacheOnExhausted;
    this.#cacheKeyPrefix = settings.cacheKeyPrefix;
    this.#relationsTimeoutMs = settings.relationsTimeoutMs;
    this.#hooksTimeoutMs = settings.hooksTimeoutMs;
    this.#auditIncludeMeta = settings.auditIncludeMeta;
    this.#maxConcurrency = settings.maxConcurrency;
    this.#relations = settings.relations;
    this.#ajv = settings.ajv;
    this.#typebox = settings.typebox;

    if (this.#ajv) registerAjvKeywords(this.#ajv);

    // Attribute-schema enforcement (Cerbos `schemas` parity): compiled once
    // here; null when unset or `enforcement: 'none'` — the evaluation drivers
    // skip the whole feature on a single falsy check.
    this.#schemas = schemas === null ? null : loadAttributeSchemas().createAttributeSchemaRegistry(schemas, this.#ajv);

    // Backend dispatch happens ONCE (priority mirrors resolveValidationAdapter:
    // Zod → TypeBox+Ajv → JSON Schema+Ajv), then every validator wires through
    // the same builder-name list — a new argument schema (like planResources'
    // in v3.1) is one line here instead of three hand-synced blocks, and
    // wiring a validator for only one backend is structurally impossible.
    let buildValidator = null;
    if (z) {
      this.#z = z;
      buildValidator = (builderName) => KerberosZodSchemas[builderName](z);
    } else if (this.#ajv && this.#typebox) {
      buildValidator = (builderName) => createAjvAdapter(this.#ajv, KerberosTypeBoxSchemas[builderName](this.#typebox));
    } else if (this.#ajv) {
      buildValidator = (builderName) => createAjvAdapter(this.#ajv, KerberosJsonSchemas[builderName]());
    }
    if (buildValidator) {
      this.#resourcePolicyValidator = buildValidator('buildResourcePolicyInstance');
      this.#principalPolicyValidator = buildValidator('buildPrincipalPolicyInstance');
      this.#rolePolicyValidator = buildValidator('buildRolePolicyInstance');
      this.#derivedRolesValidator = buildValidator('buildDerivedRolesInstance');
      this.#isAllowedArgsValidator = buildValidator('buildIsAllowedArgs');
      this.#checkResourcesArgsValidator = buildValidator('buildCheckResourcesArgs');
      this.#planResourcesArgsValidator = buildValidator('buildPlanResourcesArgs');
    }

    const { resourcePolicies, principalPolicies, rolePolicies } = this.#getPoliciesMaps(policies);
    this.#resourcePolicies = resourcePolicies;
    this.#principalPolicies = principalPolicies;
    this.#rolePolicies = rolePolicies;
    for (const policy of resourcePolicies.values()) this.#policyIds.resource.add(sanitizeResourceKind(policy.kind));
    for (const policy of principalPolicies.values()) this.#policyIds.principal.add(policy.principal);
    for (const policy of rolePolicies.values()) this.#policyIds.role.add(policy.role);
    this.#derivedRoles = this.#getDerivedRolesMap(derivedRoles);

    this.#logger = createLoggerWriter(settings.logger);
    // `logger: false` silences the console warnings as well.
    const silent = settings.logger === false;
    this.#cache = createCacheReader(settings.cache, cacheRetry, {
      now: getNow,
      onBreakerChange: (state) => this.#recordBreakerChange(state),
    });
    // With a cache any kind may have a policy, so only a static engine can tell
    // a known kind from an invented one.
    const kindLabel = this.#cache.enabled ? undefined : this.#createKindLabel();
    this.#telemetry = createTelemetryWriter(settings.telemetry, { kindLabel });
    if (!this.#cache.enabled) this.#assertImports();
    // Built after the telemetry writer so swallowed-sink failures count from
    // the very first request. The hook runner validates its option (TypeError
    // on unknown/non-function hooks) — like `onError` above; the hook clock
    // is only wired when telemetry can record the samples.
    this.#reportSinkFailure = createSinkFailureReporter({
      telemetry: this.#telemetry,
      prefix: 'Kerberos.js',
      unaffected: 'authorization is unaffected',
      silent,
    });
    this.#hooks = createHookRunner(hooks, {
      onSwallowed: (error) => this.#observabilityFailure(error, 'hooks'),
      timeoutMs: this.#hooksTimeoutMs,
      now: this.#telemetry.enabled ? getNow : null,
      onTiming: (hookName, duration) => this.#telemetry.recordHookDuration(hookName, duration),
    });
    this.#events = createEventHub({
      allowed: ENGINE_EVENTS,
      maxListeners,
      onLeak: createLeakReporter('Kerberos.js', silent),
      getChannel,
      onSwallowed: (error) => this.#observabilityFailure(error, 'events'),
    });

    if (codec?.deserialize) {
      this.#codecDeserialize = (value) => codec.deserialize(value);
    } else if (codec) {
      const builtinCodec = createSafeExprCodec(codec);
      this.#codecDeserialize = (value) => builtinCodec.deserialize(value);
    }
  }

  #policyOptions() {
    return { z: this.#z, ajv: this.#ajv, typebox: this.#typebox };
  }

  /**
   * Reads a JSON-safe document from the cache and rebuilds a runtime instance.
   * Returns null on miss so callers can fall through to the next scope/source.
   *
   * @param {string} key
   * @param {(shape: unknown) => unknown} build
   * @returns {Promise<unknown>}
   */
  // Guarded observability signals for cache lookups: a debug log entry plus
  // the kerberos.cache.requests counter with result hit/miss/error.
  #recordCacheResult(key, result, error) {
    this.#telemetry.recordCacheRequest(result, undefined, error);
    // No callId here on purpose: the lookup path has no request context and
    // threading one through the chain resolvers is not worth its cost —
    // parity with the `Cache.*` log entries below, which lack it too.
    if (this.#events.wants(CACHE_EVENTS[result])) {
      const payload = { key };
      if (error !== undefined) withErrorFields(payload, error);
      this.#events.emit(CACHE_EVENTS[result], payload);
    }
    // Skip the timestamp + entry allocation when the logger is the disabled
    // no-op writer (the default): a cache-backed batch calls this once per
    // cache.get, so eager construction is pure waste. The telemetry counter
    // above stays — it is cheap and may be enabled independently.
    if (!this.#logger.enabled) return;
    try {
      this.#logger.debug(
        { timestamp: new Date().toISOString(), event: `Cache.${result}`, key },
        `Kerberos.js cache ${result} for ${key}`,
      );
    } catch (sinkError) {
      // Audit logging must never break authorization.
      this.#observabilityFailure(sinkError);
    }
  }

  #recordBreakerChange(state) {
    this.#telemetry.recordBreakerChange(state);
    if (this.#events.wants('cache:breaker')) this.#events.emit('cache:breaker', { state });
    if (!this.#logger.enabled) return;
    const entry = { timestamp: new Date().toISOString(), event: 'Cache.breaker', state };
    const message = `Kerberos.js cache circuit is ${state}`;
    try {
      if (state === 'open') this.#logger.error(entry, message);
      else this.#logger.info(entry, message);
    } catch (sinkError) {
      this.#observabilityFailure(sinkError);
    }
  }

  /**
   * Maps a requested kind to a metric label: the spelling of the policies, or
   * `_other` for a kind none of them names. The kind of a request comes from the
   * caller, and every new label is a new metric series.
   */
  #createKindLabel() {
    const labels = new Map();
    const add = (kind) => {
      if (!kind.includes('*')) labels.set(sanitizeResourceKind(kind), kind);
    };
    for (const policies of [this.#principalPolicies, this.#rolePolicies]) {
      for (const policy of policies.values()) for (const rule of policy.rules ?? []) add(rule.resource);
    }
    for (const policy of this.#resourcePolicies.values()) add(policy.kind);
    return (kind) => labels.get(sanitizeResourceKind(kind)) ?? OTHER_KIND;
  }

  async #resolveFromCache(key, build) {
    if (!this.#cache.enabled) return null;
    let value;
    try {
      // A transient backend failure surfaces here as KerberosCacheError (after
      // the reader's retry loop) and propagates per the `onError` semantics —
      // unless `cacheRetry.onExhausted: 'miss'` opts into degraded mode below.
      value = await this.#cache.get(key);
    } catch (error) {
      this.#recordCacheResult(key, 'error', error);
      if (this.#cacheOnExhausted === 'miss') {
        // Opt-in degraded mode: the exhausted read counts as a miss so
        // evaluation falls through to the remaining (static) sources. The
        // degradation stays visible via the 'error' cache metric above plus a
        // guarded error log entry.
        this.#logMethodError('CacheDegradedToMiss', null, null, error);
        return null;
      }
      throw error;
    }
    if (value === undefined || value === null) {
      this.#recordCacheResult(key, 'miss');
      return null;
    }

    // Identity-keyed rebuild skip: the same (key, raw value) pair yields the
    // same instance without re-running deserialize/validation/construction.
    // Keyed per cache key too — the same raw object under a DIFFERENT key
    // would be built with a different constructor.
    const isObjectValue = typeof value === 'object';
    if (isObjectValue) {
      const memo = this.#builtFromCache.get(value);
      if (memo && memo.key === key) {
        this.#recordCacheResult(key, 'hit');
        return memo.built;
      }
    } else if (typeof value === 'string') {
      const memo = this.#builtFromCacheStrings.get(key);
      if (memo && memo.raw === value) {
        this.#recordCacheResult(key, 'hit');
        return memo.built;
      }
    }

    try {
      const shape = this.#codecDeserialize ? this.#codecDeserialize(value) : value;
      const built = build(shape);
      this.#recordCacheResult(key, 'hit');
      if (isObjectValue) {
        this.#builtFromCache.set(value, { key, built });
      } else if (typeof value === 'string') {
        // Bounded: evict the oldest entry (Map insertion order) at capacity.
        if (this.#builtFromCacheStrings.size >= Kerberos.#MAX_MEMOIZED_STRING_DOCS) {
          this.#builtFromCacheStrings.delete(this.#builtFromCacheStrings.keys().next().value);
        }
        this.#builtFromCacheStrings.set(key, { raw: value, built });
      }
      if (this.#onCorruptPolicy === 'last-valid') this.#keepLastValid(key, built);
      return built;
    } catch (error) {
      // Deterministic, so never retried — and never read as "no policy": the
      // document may hold a DENY, and the walk would go on to an ALLOW of the
      // parent scope.
      const codecError = new KerberosCodecError(
        `Failed to deserialize cached policy for key "${key}": ${messageOf(error)}`,
        { cause: error },
      );
      this.#recordCacheResult(key, 'error', codecError);
      this.#logMethodError('CacheDeserialize', null, null, codecError);
      if (this.#onCorruptPolicy === 'miss') return null;
      const lastValid = this.#lastValid.get(key);
      if (lastValid !== undefined) return lastValid;
      throw codecError;
    }
  }

  #keepLastValid(key, built) {
    if (!this.#lastValid.has(key) && this.#lastValid.size >= Kerberos.#MAX_LAST_VALID_DOCS) {
      this.#lastValid.delete(this.#lastValid.keys().next().value);
    }
    this.#lastValid.set(key, built);
  }

  /**
   * Without a cache every import must resolve now: a set that is missing, or a
   * rule naming a role nobody defines, would read as "not active" and drop a
   * DENY. With a cache a set may be stored there, so the same check runs per
   * request (`#getImportedDerivedRoles`).
   */
  #assertImports() {
    for (const policy of this.#resourcePolicies.values()) {
      const sets = [];
      for (const name of policy.importDerivedRoles) {
        const set = this.#derivedRoles.get(name);
        if (!set) {
          const message = `${policy.srcBase} imports derived roles "${name}", which are not defined`;
          throw new KerberosPolicyError(message, { code: 'ALX_ERR_UNRESOLVED_DERIVED_ROLE' });
        }
        sets.push(set);
      }
      for (const rule of policy.rules ?? []) assertDerivedRoles(policy, rule.derivedRoles ?? [], sets);
    }
  }

  #getPoliciesMaps(policies) {
    const resourcePolicies = new Map();
    const principalPolicies = new Map();
    const rolePolicies = new Map();
    const keyOf = (id, { version, scope }) => policyKey(id, version, Kerberos.normalizeScope(scope));
    for (const policy of policies) {
      const handledPolicy = Kerberos.parsePolicy(policy, {
        resourceSchema: this.#resourcePolicyValidator,
        principalSchema: this.#principalPolicyValidator,
        roleSchema: this.#rolePolicyValidator,
        z: this.#z,
        ajv: this.#ajv,
        typebox: this.#typebox,
      });

      // Normalize the scope into the storage key so the documented base-scope
      // alias (`'.'` ≡ `''`) is reachable: lookups resolve via the normalized
      // scope chain, so an un-normalized `'.'` key would never be selected.
      // Duplicate keys throw: silently letting the last policy win could drop
      // a deny rule — a privilege-escalation hazard, not a convenience.
      if (handledPolicy instanceof PrincipalPolicy) {
        const key = keyOf(handledPolicy.principal, handledPolicy);
        if (principalPolicies.has(key)) throw duplicatePolicy('principal', handledPolicy.principal, handledPolicy);
        principalPolicies.set(key, handledPolicy);
        continue;
      }

      if (handledPolicy instanceof RolePolicy) {
        const key = keyOf(handledPolicy.role, handledPolicy);
        if (rolePolicies.has(key)) throw duplicatePolicy('role', handledPolicy.role, handledPolicy);
        rolePolicies.set(key, handledPolicy);
        continue;
      }

      // Kind names are keyed sanitized, like Cerbos's policy FQNs: `a-b` and
      // `a_b` are the same resource there (and a duplicate-definition compile
      // error), so they must not silently shadow each other here.
      const kind = sanitizeResourceKind(handledPolicy.kind);
      const key = keyOf(kind, handledPolicy);
      if (resourcePolicies.has(key)) throw duplicatePolicy('resource', kind, handledPolicy);
      resourcePolicies.set(key, handledPolicy);
    }
    return { resourcePolicies, principalPolicies, rolePolicies };
  }

  #getDerivedRolesMap(roles) {
    const derivedRolesMap = new Map();
    if (!roles) return derivedRolesMap;
    for (const role of roles) {
      const handledRole = Kerberos.parseDerivedRoles(role, {
        schema: this.#derivedRolesValidator,
        z: this.#z,
        ajv: this.#ajv,
        typebox: this.#typebox,
      });
      if (derivedRolesMap.has(handledRole.name)) {
        throw duplicateError(`Duplicate derived roles definition "${handledRole.name}"`);
      }
      derivedRolesMap.set(handledRole.name, handledRole);
    }
    return derivedRolesMap;
  }

  /**
   * Resolves one derived-roles definition set by name: in-memory first, then
   * the cache fallback. Shared by runtime evaluation and query planning.
   */
  async #resolveDerivedRolesSetByName(name, lookups) {
    const set = this.#derivedRoles.get(name);
    if (set) return set;
    // The same memo as policy lookups: 'derivedRoles:' cannot collide with the
    // 'principal'/'role'/'resource' sources.
    const memoKey = `derivedRoles:${name}`;
    let promise = lookups?.get(memoKey);
    if (!promise) {
      const build = (shape) => new DerivedRoles(shape, this.#policyOptions());
      promise = this.#resolveFromCache(`${this.#cacheKeyPrefix}derivedRoles:${name}`, build);
      lookups?.set(memoKey, promise);
    }
    return promise;
  }

  // Returns the policy's active derived roles as a lazy view (name →
  // `parentRoles`, null when ungated), which resource-policy conflict
  // resolution needs to attribute a rule to the principal roles it was written
  // for. Condition-backed definitions are evaluated only when a rule asks about
  // them; relation-backed ones are resolved here (the only async step), and
  // only when a rule of the requested actions references them.
  async #getImportedDerivedRoles(policy, req, relationsMemo, trace, lookups, otel, activations) {
    if (policy.importDerivedRoles.length === 0) return NO_DERIVED_ROLES;
    const setActivations = [];
    const relationCandidates = [];
    const sets = await this.#resolveDerivedRolesSets(policy, req.actions, lookups, trace);
    for (const set of sets) {
      setActivations.push(Kerberos.#activationFor(set, req, activations));
      if (!set.hasRelationDefinitions) continue;
      const referenced = policy.referencedDerivedRoles(req.actions);
      for (const candidate of set.getRelationCandidates(req, referenced)) relationCandidates.push(candidate);
    }

    let grantedRoles = null;
    if (relationCandidates.length) {
      if (this.#relations) {
        const granted = await this.#resolveRelationCandidates(relationCandidates, req, relationsMemo, trace, otel);
        if (granted.length) {
          const parentRolesByName = new Map(relationCandidates.map((c) => [c.name, c.parentRoles]));
          grantedRoles = new Map();
          for (const name of granted) grantedRoles.set(name, parentRolesByName.get(name) ?? null);
        }
      } else if (trace) {
        // Relation-backed definitions without a configured `relations`
        // resolver can never activate — surface that in the decision trace
        // instead of denying silently.
        for (const candidate of relationCandidates) {
          trace.push({
            source: 'relations',
            name: candidate.name,
            relation: candidate.relation,
            matched: false,
            reason: 'no-relations-resolver',
          });
        }
      }
    }

    return setActivations.length || grantedRoles ? new DerivedRoleView(setActivations, grantedRoles) : NO_DERIVED_ROLES;
  }

  // One lazy activation per derived-roles set per evaluation, shared by every
  // scope that imports the set — a name is evaluated at most once per request.
  static #activationFor(role, req, activations) {
    let activation = activations?.get(role);
    if (!activation) {
      activation = role.createActivation(req);
      activations?.set(role, activation);
    }
    return activation;
  }

  /**
   * One call to the `relations` resolver. A call that does not answer within
   * `relationsTimeoutMs` fails instead of hanging authorization, and its
   * `signal` is aborted so the resolver can stop.
   * The resolver is user code: what it throws becomes the `cause` of a
   * `KerberosRelationsError`, whatever value it was.
   */
  async #askRelations(op, args, memo, callId) {
    const timeoutMs = this.#relationsTimeoutMs;
    const timedOut = () =>
      new KerberosRelationsError(`relations.${op} timed out after ${timeoutMs}ms`, {
        code: 'ALX_ERR_RELATION_TIMEOUT',
      });
    const options = new RelationCall(memo, callId);
    const expire = (error) => Deadline.expire(options, error);
    const ask = async () => this.#relations[op](args, options);
    try {
      return await withTimeout(ask(), timeoutMs, timedOut, expire);
    } catch (error) {
      if (isKerberosError(error)) throw error;
      const message = `relations.${op} failed: ${messageOf(error)}`;
      throw new KerberosRelationsError(message, { code: 'ALX_ERR_RELATION_LOOKUP', cause: error });
    }
  }

  /**
   * Resolves relation-backed derived-role candidates through the configured
   * `relations` resolver: list-first (one batched call), falling back to
   * parallel `check` calls. The per-request `memo` is shared across every
   * resolution in the request (and across all resources of a batch), so a
   * resolver that honors it evaluates each subproblem once.
   */
  async #resolveRelationCandidates(candidates, req, memo, trace, otel) {
    // Seam-level visibility: with a CUSTOM resolver, relation latency was
    // previously unattributable from the request span — measure the whole
    // resolution and annotate the span (built-in-resolver metrics stay inside
    // the resolver itself to avoid double counting).
    const wantsEvent = this.#events.wants('relations:resolved');
    const startedAt = this.#telemetry.enabled || wantsEvent ? getNow() : 0;
    // Several derived roles may point at the same relation — resolve each
    // relation once.
    const relationNames = [];
    const seenRelations = new Set();
    for (const candidate of candidates) {
      if (seenRelations.has(candidate.relation)) continue;
      seenRelations.add(candidate.relation);
      relationNames.push(candidate.relation);
    }

    let granted;
    const mode = typeof this.#relations.list === 'function' ? 'list' : 'check';
    if (mode === 'list') {
      const args = { principal: req.P, resource: req.R, relations: relationNames };
      // callId joins resolver-side spans/diagnostics to this decision.
      const listed = await this.#askRelations('list', args, memo, req.callId);
      granted = listed instanceof Set ? listed : new Set(listed ?? []);
    } else {
      // Parallel checks; allSettled so one rejection never leaves siblings
      // unawaited. A failure still surfaces after all settle (per the onError
      // semantics) — a resolver error must not silently read as "not granted".
      const checks = [];
      for (const relation of relationNames) {
        const args = { principal: req.P, resource: req.R, relation };
        checks.push(this.#askRelations('check', args, memo, req.callId));
      }
      const answers = await settleAll(checks);
      granted = new Set();
      for (let i = 0; i < answers.length; i++) if (answers[i] === true) granted.add(relationNames[i]);
    }

    if (this.#telemetry.enabled) {
      this.#telemetry.recordRelationResolution(otel, {
        count: relationNames.length,
        duration: getNow() - startedAt,
      });
    }
    if (wantsEvent) {
      this.#events.emit('relations:resolved', {
        callId: req.callId,
        principal: principalIdentity(req.P),
        resource: resourceIdentity(req.R),
        relations: relationNames,
        granted: [...granted],
        mode,
        durationMs: getNow() - startedAt,
      });
    }

    const grantedRoles = [];
    for (const candidate of candidates) {
      const matched = granted.has(candidate.relation);
      trace?.push({ source: 'relations', name: candidate.name, relation: candidate.relation, matched });
      if (matched) grantedRoles.push(candidate.name);
    }
    return grantedRoles;
  }

  // Every logger call is guarded: a throwing user logger must never affect
  // authorization control flow (an ALLOW decision was previously flipped to
  // DENY when logger.write threw after the decision was computed). Mirrors
  // the swallow pattern used by the telemetry writer.
  // Wraps argument/request parsing so validation failures surface as typed
  // KerberosValidationError, which ALWAYS propagates to the caller regardless
  // of the `onError` option — a malformed request is a programming error, not
  // an authorization deny.
  #parseArgs({ validator, label, assertShape }, args) {
    if (!validator) {
      assertShape(args, label);
      return args;
    }
    try {
      return validator.parse(args);
    } catch (error) {
      const refusal = toValidationError(error);
      const { details, cause = refusal } = refusal;
      throw new KerberosValidationError(`${label}: ${refusal.message}`, { cause, details });
    }
  }

  // Swallowed sink failures stay swallowed (the never-affect-authorization
  // contract) but must not be INVISIBLE: count them on the telemetry channel
  // (kerberos.observability.failures) and warn once per instance, so a
  // permanently-broken audit logger is discoverable before someone needs the
  // audit trail.
  #observabilityFailure(sinkError, sink = 'logger') {
    this.#reportSinkFailure(sinkError, sink);
  }

  #log(input, reqKind, callId) {
    if (!this.#logger.enabled) return;
    try {
      this.#logger.write(input, reqKind, callId);
    } catch (sinkError) {
      // Audit logging must never break authorization.
      this.#observabilityFailure(sinkError);
    }
  }

  #logMethodStart(reqKind, callId, reqId) {
    // Every public call hits this twice (start/finish) via #runRequest; build
    // the timestamp/entry only when a logger is actually attached. Mirrors
    // RelationResolver#logDebug's `if (!this.#log.enabled) return`.
    if (!this.#logger.enabled) return;
    try {
      this.#logger.debug(
        {
          callId,
          reqId,
          timestamp: new Date().toISOString(),
          reqKind,
          event: `${reqKind}.start`,
        },
        `Kerberos.js ${reqKind} start!`,
      );
    } catch (sinkError) {
      // Audit logging must never break authorization.
      this.#observabilityFailure(sinkError);
    }
  }

  #logMethodError(reqKind, callId, reqId, error) {
    if (!this.#logger.enabled) return;
    try {
      this.#logger.error(
        {
          callId,
          reqId,
          timestamp: new Date().toISOString(),
          reqKind,
          event: `${reqKind}.error`,
          ...errorIdentity(error),
          errorMessage: error?.message,
          stack: error?.stack,
        },
        `Kerberos.js ${reqKind} error!`,
      );
    } catch (sinkError) {
      // Audit logging must never break authorization.
      this.#observabilityFailure(sinkError);
    }
  }

  // Guarded plan-result audit entry — the decision-level counterpart of the
  // per-action audit logs, so it goes out at INFO level like them: an
  // ALWAYS_ALLOWED filter (a fail-open query) must survive a production
  // `level: 'info'` sink, not vanish with the lifecycle debug events.
  #logPlanResult(callId, reqId, resourceKind, filter, counts, actions) {
    if (!this.#logger.enabled) return;
    try {
      this.#logger.info(
        {
          callId,
          reqId,
          timestamp: new Date().toISOString(),
          reqKind: 'PlanResources',
          event: 'PlanResources.result',
          resourceKind,
          filterKind: filter.kind,
          actions,
          opaqueCount: counts.opaque,
          relationCount: counts.relation,
        },
        'Kerberos.js PlanResources result!',
      );
    } catch (sinkError) {
      // Audit logging must never break authorization.
      this.#observabilityFailure(sinkError);
    }
  }

  #logMethodFinish(reqKind, callId, reqId, duration) {
    if (!this.#logger.enabled) return;
    try {
      this.#logger.debug(
        {
          callId,
          reqId,
          timestamp: new Date().toISOString(),
          reqKind,
          event: `${reqKind}.finish`,
          duration,
        },
        `Kerberos.js ${reqKind} finish!`,
      );
    } catch (sinkError) {
      // Audit logging must never break authorization.
      this.#observabilityFailure(sinkError);
    }
  }

  /**
   * Unified policy resolver: walks the scope search chain over the in-memory
   * map first, then (on a full miss) over the cache. All three policy sources
   * differ only by map, cache key prefix, lookup id and constructor.
   *
   * When a `trace` array is provided (decision tracing, gated on
   * `includeMeta`), every resolution attempt is recorded with the scopes that
   * were searched and where the policy was found (or that it wasn't).
   *
   * When a `lookups` memo is provided (one per `checkResources` batch /
   * `planResources` call), the resolution PROMISE is memoized by
   * `source:id:version:scope` — the same singleflight pattern as the relations
   * memo — so a batch resolves each distinct policy once instead of once per
   * resource (with a remote cache that is the difference between O(resources ×
   * sources × scopes) and O(sources × scopes) backend reads). The trace entry
   * is stored with the result and replayed into every caller's trace buffer.
   * Single-shot `isAllowed` passes no memo and takes the allocation-free fast
   * path below — memo bookkeeping would be pure overhead there.
   */
  /**
   * Resolves the FULL policy chain for one source along the scope search
   * chain — one entry per scope where a policy exists, most specific first.
   *
   * Precedence is per scope: at each scope the in-memory map wins, falling
   * back to the cache. (This also retires the old caveat where a static
   * base-scope policy permanently shadowed a more specific cached one — the
   * walk no longer stops at the first hit.)
   */
  async #resolvePolicyChain(source, map, id, version, scope, Constructor, trace, lookups) {
    if (!this.#cache.enabled) return this.#resolvePolicyChainFromMemory(source, map, id, version, scope, trace);
    if (!lookups) {
      const { chain, entry } = await this.#readPolicyChain(source, map, id, version, scope, Constructor);
      trace?.push(entry);
      return chain;
    }

    const normalizedScope = Kerberos.normalizeScope(scope);
    const memoKey = `${source}:${policyKey(id, version, normalizedScope)}`;
    let promise = lookups.get(memoKey);
    if (!promise) {
      promise = this.#readPolicyChain(source, map, id, version, normalizedScope, Constructor);
      lookups.set(memoKey, promise);
    }
    const { chain, entry } = await promise;
    trace?.push(entry);
    return chain;
  }

  // Every scope of the chain is needed whatever the others hold, so all of
  // them are read in one wave.
  async #readPolicyChain(source, map, id, version, scope, Constructor) {
    const scopesSearched = this.#getScopeChain(scope);
    const build = (shape) => new Constructor(shape, this.#policyOptions());
    const reads = [];
    for (const searchScope of scopesSearched) {
      const policy = map.get(policyKey(id, version, searchScope));
      const key = `${this.#cacheKeyPrefix}${source}:${id}:${version}:${searchScope}`;
      reads.push(policy ?? this.#resolveFromCache(key, build));
    }
    const policies = await settleAll(reads);

    const chain = [];
    for (let i = 0; i < policies.length; i++) {
      if (policies[i]) chain.push({ policy: policies[i], scope: scopesSearched[i] });
    }
    const entry = { source, id, version, scopesSearched, matchedScope: chain[0]?.scope ?? null };
    if (chain.length > 0 && !map.has(policyKey(id, version, chain[0].scope))) entry.origin = 'cache';
    return { chain, entry };
  }

  #getResourcePolicyChain(req, trace, lookups) {
    const version = req.R.policyVersion ?? DEFAULT_VERSION;
    return this.#resolvePolicyChain(
      'resource',
      this.#resourcePolicies,
      sanitizeResourceKind(req.R.kind),
      version,
      req.R.scope,
      ResourcePolicy,
      trace,
      lookups,
    );
  }

  // Principal policies ride the PRINCIPAL's own scope chain and
  // policyVersion — what Cerbos's API shape, its docs and its pre-rule-table
  // engine (<= 0.40) all do. Cerbos 0.41+ regressed: check.go computes
  // `principalVersion` but passes `resourceVersion` to the rule-table query,
  // so a live 0.55 PDP selects principal policies by the RESOURCE's version.
  // Kerberos keeps the documented behaviour; the difference is catalogued in
  // conformance/DIVERGENCES.md.
  #getPrincipalPolicyChain(req, trace, lookups) {
    const version = req.P.policyVersion ?? DEFAULT_VERSION;
    return this.#resolvePolicyChain(
      'principal',
      this.#principalPolicies,
      req.P.id,
      version,
      req.P.scope,
      PrincipalPolicy,
      trace,
      lookups,
    );
  }

  // Role policies ride the RESOURCE pass of the rule table — Cerbos matches
  // their scope and policyVersion against the resource's, not the
  // principal's (its own docs say principal scope; the 0.55 source and a live
  // PDP say resource — recorded in conformance/DIVERGENCES.md).
  #getRolePolicyChain(role, req, trace, lookups) {
    const version = req.R.policyVersion ?? DEFAULT_VERSION;
    return this.#resolvePolicyChain('role', this.#rolePolicies, role, version, req.R.scope, RolePolicy, trace, lookups);
  }

  /**
   * Resolves the role-policy rows for the decision walk: for every unique
   * principal role (and every transitive `parentRoles` ancestor of its
   * policies), the policies found along the RESOURCE scope chain, grouped by
   * the scope they were found at.
   *
   * A parent's policy attaches its rows to the CHILD's bucket, which is what
   * makes `parentRoles` an intersection along the inheritance chain while
   * buckets stay independent (union across the principal's roles).
   *
   * @returns {Promise<{ rowsByScope: Map<string, Map<string|null, object[]>>, roleChains: Map<string, Array<{policy: object, scope: string}>> }>}
   */
  async #getRoleRows(req, trace, lookups) {
    if (!trace && !this.#cache.enabled && !this.#hasAnyRolePolicy(req.P.roles)) {
      return { rowsByScope: new Map(), roleChains: new Map() };
    }
    const uniqueRoles = [];
    const seenRoles = new Set();
    for (const role of req.P.roles ?? []) {
      if (seenRoles.has(role)) continue;
      seenRoles.add(role);
      uniqueRoles.push(role);
    }

    const rowsByScope = new Map();
    const roleChains = new Map();
    if (!uniqueRoles.length) return { rowsByScope, roleChains };

    const chains = new Map();

    // Role lookups have no short-circuit (every bucket's rows are needed
    // before the walk starts), so on the cache path they resolve as one
    // settled wave. Per-role trace buffers keep meta.resolution deterministic
    // regardless of completion order; parent lookups stay untraced.
    if (this.#cache.enabled && uniqueRoles.length > 1) {
      const traces = trace ? uniqueRoles.map(() => []) : null;
      const resolved = await settleAll(
        uniqueRoles.map((role, i) => this.#getRolePolicyChain(role, req, traces ? traces[i] : null, lookups)),
      );
      if (traces) for (const buffer of traces) for (const entry of buffer) trace.push(entry);
      for (let i = 0; i < uniqueRoles.length; i++) chains.set(uniqueRoles[i], resolved[i]);
    } else {
      for (const role of uniqueRoles) {
        chains.set(role, await this.#getRolePolicyChain(role, req, trace, lookups));
      }
    }
    if (!Kerberos.#anyChainResolved(chains)) {
      for (const role of uniqueRoles) roleChains.set(role, chains.get(role));
      return { rowsByScope, roleChains };
    }

    for (const role of uniqueRoles) {
      roleChains.set(role, chains.get(role));
      // The role and its transitive parents. A Set visits what is added to it
      // while it is walked, so roles that inherit from each other end the walk
      // with both policies applied, as in Cerbos.
      const closure = new Set([role]);
      for (const name of closure) {
        if (!chains.has(name)) chains.set(name, await this.#getRolePolicyChain(name, req, null, lookups));
        for (const { policy, scope } of chains.get(name)) {
          Kerberos.#addRoleRow(rowsByScope, scope, role, policy);
          for (const parentRole of policy.parentRoles) closure.add(parentRole);
        }
      }
    }

    return { rowsByScope, roleChains };
  }

  /**
   * Assembles the decision-walk input (`src/decision.js`): one entry per
   * scope of the resource scope chain carrying that scope's resource policy
   * (with its OWN imported derived roles — imports are per policy, not
   * inherited) and the role-policy rows found at that scope.
   */
  async #getDecisionScopes(req, trace, relationsMemo, lookups, otel, precomputedResourceChain = null) {
    // One wave of reads. It starts only after the principal chain left something
    // to decide, so a cache error here cannot fail a request already decided.
    const resourceTrace = trace ? [] : null;
    const [{ rowsByScope }, resourceChain] = await settleAll([
      this.#getRoleRows(req, trace, lookups),
      precomputedResourceChain ?? this.#getResourcePolicyChain(req, resourceTrace, lookups),
    ]);
    if (trace) for (const entry of resourceTrace) trace.push(entry);

    const chainByScope = new Map();
    for (const entry of resourceChain) chainByScope.set(entry.scope, entry);

    // Only a chain with several resource policies can import one set twice.
    const activations = resourceChain.length > 1 ? new Map() : null;
    const scopes = [];
    for (const scope of this.#getScopeChain(req.R.scope)) {
      const chainEntry = chainByScope.get(scope) ?? null;
      const rows = rowsByScope.get(scope) ?? EMPTY_ROWS;
      if (!chainEntry && rows.size === 0) continue;
      let resource = null;
      if (chainEntry) {
        const derivedRoles = await this.#getImportedDerivedRoles(
          chainEntry.policy,
          req,
          relationsMemo,
          trace,
          lookups,
          otel,
          activations,
        );
        resource = { policy: chainEntry.policy, derivedRoles };
      }
      scopes.push({ scope, resource, rows });
    }
    return scopes;
  }

  async #resolveDerivedRolesSets(policy, actions, lookups, trace) {
    const reads = [];
    for (const name of policy.importDerivedRoles) reads.push(this.#resolveDerivedRolesSetByName(name, lookups));
    const resolved = await settleAll(reads);
    const sets = [];
    for (let i = 0; i < resolved.length; i++) {
      const name = policy.importDerivedRoles[i];
      const set = resolved[i];
      // An import is traced too: without it, a document that vanished would
      // stop rules from matching with nothing to see in `meta.resolution`.
      const entry = { source: 'derivedRoles', name, matched: Boolean(set) };
      if (set) {
        sets.push(set);
        if (!this.#derivedRoles.has(name)) entry.origin = 'cache';
      }
      trace?.push(entry);
    }
    // Checked at construction already when nothing can come from a cache.
    if (this.#cache.enabled) assertDerivedRoles(policy, policy.referencedDerivedRoles(actions), sets);
    return sets;
  }

  // Resource chain with each policy's RAW derived-roles sets (the planner
  // activates them symbolically) — split out so #planPolicySources can run the
  // three sources as one concurrent allSettled wave.
  async #planResourceSources(req, trace, lookups) {
    const resourceChain = await this.#getResourcePolicyChain(req, trace, lookups);
    const chain = [];
    for (const { policy, scope } of resourceChain) {
      const derivedRolesSets = await this.#resolveDerivedRolesSets(policy, req.actions, lookups, trace);
      chain.push({ policy, scope, derivedRolesSets });
    }
    return chain;
  }

  /**
   * Resolves every policy source the planner needs (async, cache-aware); the
   * planner itself (`buildResourcePlan`) is pure and synchronous.
   *
   * The three independent chains (principal / role rows / resource+derived
   * roles) resolve concurrently: in-memory lookups stay synchronous-fast, but
   * with a cache-backed store this turns up to three sequential round-trip
   * waves into one. `Promise.allSettled` follows the engine's parallelism
   * policy — every sibling settles, then the first rejection rethrows. Each
   * chain records into its own trace buffer, concatenated in the canonical
   * principal → roles → resource order, so `meta.resolution` stays
   * deterministic regardless of cache-read completion order.
   */
  async #planPolicySources(principal, resource, actions, trace, lookups) {
    const req = { principal, resource, P: principal, R: resource, actions };
    const principalTrace = trace ? [] : null;
    const roleTrace = trace ? [] : null;
    const resourceTrace = trace ? [] : null;

    const settled = await Promise.allSettled([
      this.#getPrincipalPolicyChain(req, principalTrace, lookups),
      this.#getRoleRows(req, roleTrace, lookups),
      this.#planResourceSources(req, resourceTrace, lookups),
    ]);

    if (trace) {
      for (const entry of principalTrace) trace.push(entry);
      for (const entry of roleTrace) trace.push(entry);
      for (const entry of resourceTrace) trace.push(entry);
    }

    for (const outcome of settled) if (outcome.status === 'rejected') throw outcome.reason;

    const principalChain = settled[0].value;
    const { rowsByScope, roleChains } = settled[1].value;
    const resourceChain = settled[2].value;

    const chainByScope = new Map();
    for (const entry of resourceChain) chainByScope.set(entry.scope, entry);
    const scopes = [];
    for (const scope of this.#getScopeChain(resource.scope)) {
      const chainEntry = chainByScope.get(scope) ?? null;
      const rows = rowsByScope.get(scope) ?? EMPTY_ROWS;
      if (!chainEntry && rows.size === 0) continue;
      scopes.push({
        scope,
        resource: chainEntry ? { policy: chainEntry.policy, derivedRolesSets: chainEntry.derivedRolesSets } : null,
        rows,
      });
    }

    return { principalChain, scopes, roleChains, resourceChain };
  }

  /**
   * Evaluates all policy sources for a request. Effects are always canonical
   * `EFFECT_ALLOW`/`EFFECT_DENY` strings — the `effectAsBoolean` response
   * format is applied at the response boundary by `checkResources`.
   *
   * When `req.includeMeta` is set, decision tracing is enabled: `meta` gains a
   * `resolution` array describing every policy lookup (scopes searched, where
   * a policy matched), and unresolved actions get a `reason`
   * (`'policy-miss'` — no policy produced a decision; policy-level checks add
   * `'rule-miss'` / `'condition-not-met'`).
   */
  async #evaluatePolicySources(req, relationsMemo, lookups, otel) {
    // Tracing runs for the response (includeMeta) OR for the audit sink
    // (audit: { includeMeta: true } + an attached logger) — the response
    // itself stays gated on the per-request flag at the call sites.
    const trace = req.includeMeta || (this.#auditIncludeMeta && this.#logger.enabled) ? [] : null;

    // Attribute-schema enforcement runs FIRST: under `reject`, a request
    // whose attributes fail validation is denied outright — a principal
    // policy cannot rescue it. The resolved resource chain is threaded into
    // #getDecisionScopes so enforcement never adds a second chain lookup.
    let validationErrors = null;
    let resourceChain = null;
    if (this.#schemas) {
      resourceChain = await this.#getResourcePolicyChain(req, trace, lookups);
      validationErrors = loadAttributeSchemas().validateRequestAttributes(this.#schemas, resourceChain, req);
      if (validationErrors.length && this.#schemas.enforcement === 'reject') {
        return Kerberos.#invalidAttributesResult(req, trace, validationErrors);
      }
    }

    const principalChain = await this.#getPrincipalPolicyChain(req, trace, lookups);
    const principalResult = Kerberos.#evaluatePrincipalChain(principalChain, req);

    const unresolvedActions = [];
    for (const action of req.actions) {
      if (!principalResult.effects.has(action)) unresolvedActions.push(action);
    }

    let layerResult = null;
    if (unresolvedActions.length) {
      const layerReq = unresolvedActions.length === req.actions.length ? req : { ...req, actions: unresolvedActions };
      const scopes = await this.#getDecisionScopes(layerReq, trace, relationsMemo, lookups, otel, resourceChain);
      layerResult = evaluateDecisionLayer({
        req: layerReq,
        scopes,
        settleDerivedRoles: trace !== null,
        collectDerivedRoles: trace !== null,
      });
    }

    const merged = Kerberos.#mergeSourceResults(req, trace, principalResult, layerResult);
    if (validationErrors?.length) merged.validationErrors = validationErrors;
    return merged;
  }

  /**
   * The fail-closed result of `schemas.enforcement: 'reject'` on invalid
   * attributes: every action denies with `reason: 'invalid-attributes'`, and
   * the failures ride the result as Cerbos-shaped `validationErrors`.
   */
  static #invalidAttributesResult(req, trace, validationErrors) {
    const effects = new Map();
    const actionsMeta = {};
    for (const action of req.actions) {
      effects.set(action, Effect.Deny);
      setOwn(actionsMeta, action, { reason: 'invalid-attributes' });
    }
    const meta = { actions: actionsMeta, effectiveDerivedRoles: [] };
    if (trace) meta.resolution = trace;
    return { effects, outputs: new Map(), meta, validationErrors };
  }

  /**
   * Principal policies along the principal scope chain: per action, the first
   * policy whose rules produce an explicit decision wins (a rule whose
   * condition fails decides nothing — the walk falls through to the parent
   * scope). An explicit result here is final: the resource/role layer is
   * never consulted for that action.
   */
  static #evaluatePrincipalChain(chain, req) {
    if (!chain.length) return createEmptyPolicyResult();

    const effects = new Map();
    const outputs = new Map();
    const actionsMeta = {};
    let remaining = req.actions;

    for (const { policy } of chain) {
      if (!remaining.length) break;
      const result = policy.check(remaining === req.actions ? req : { ...req, actions: remaining });
      for (const [src, output] of result.outputs.entries()) outputs.set(src, output);
      const next = [];
      for (const action of remaining) {
        if (result.effects.has(action)) {
          effects.set(action, result.effects.get(action));
          const meta = getOwn(result.meta.actions, action);
          if (meta) setOwn(actionsMeta, action, meta);
        } else {
          next.push(action);
        }
      }
      remaining = next;
    }

    return { effects, outputs, meta: { actions: actionsMeta, effectiveDerivedRoles: [] } };
  }

  static #mergeSourceResults(req, trace, principalResult, layerResult) {
    const effects = new Map();
    const actionsMeta = {};
    for (const action of req.actions) {
      if (principalResult.effects.has(action)) {
        effects.set(action, principalResult.effects.get(action));
        const meta = getOwn(principalResult.meta.actions, action);
        if (meta) setOwn(actionsMeta, action, meta);
        continue;
      }

      if (layerResult?.effects.has(action)) {
        effects.set(action, layerResult.effects.get(action));
        const meta = getOwn(layerResult.meta.actions, action);
        if (meta) setOwn(actionsMeta, action, meta);
        continue;
      }

      // No policy source produced a decision for this action → default DENY.
      // With tracing on, record WHY: no applicable policy existed at all.
      effects.set(action, Effect.Deny);
      if (trace) setOwn(actionsMeta, action, { reason: 'policy-miss' });
    }

    const meta = {
      actions: actionsMeta,
      effectiveDerivedRoles: layerResult?.meta.effectiveDerivedRoles ?? [],
    };
    if (trace) meta.resolution = trace;

    return {
      effects,
      outputs: new Map([...principalResult.outputs.entries(), ...(layerResult?.outputs.entries() ?? [])]),
      meta,
    };
  }

  // -------------------------------------------------------------------------
  // Synchronous evaluation driver — used when NO cache and NO relations
  // resolver are configured (the zero-dependency in-memory baseline): every
  // lookup is a sync Map hit, so the interior skips promise allocation and
  // microtask hops entirely (~10 awaited frames per request otherwise). The
  // decision semantics are NOT duplicated: both drivers share
  // #evaluatePrincipalChain / evaluateDecisionLayer / #mergeSourceResults,
  // and tests/unit/sync-async-parity.test.js pins driver equivalence end-to-end.
  // -------------------------------------------------------------------------

  #resolvePolicyChainFromMemory(source, map, id, version, scope, trace) {
    const scopeSearchChain = this.#getScopeChain(scope);
    const chain = [];
    // The sync driver never has a cache: an id with no policy anywhere misses
    // at every scope, so the probes (and their key strings) are skipped.
    if (!this.#policyIds[source].has(id)) {
      trace?.push({ source, id, version, scopesSearched: scopeSearchChain, matchedScope: null });
      return chain;
    }
    for (const searchScope of scopeSearchChain) {
      const policy = map.get(policyKey(id, version, searchScope));
      if (policy) chain.push({ policy, scope: searchScope });
    }
    trace?.push({ source, id, version, scopesSearched: scopeSearchChain, matchedScope: chain[0]?.scope ?? null });
    return chain;
  }

  #hasAnyRolePolicy(roles) {
    const known = this.#policyIds.role;
    if (known.size === 0 || !roles) return false;
    for (const role of roles) if (known.has(role)) return true;
    return false;
  }

  static #addRoleRow(rowsByScope, scope, role, policy) {
    let atScope = rowsByScope.get(scope);
    if (!atScope) rowsByScope.set(scope, (atScope = new Map()));
    const bucket = atScope.get(role);
    if (bucket) bucket.push(policy);
    else atScope.set(role, [policy]);
  }

  static #anyChainResolved(chains) {
    for (const chain of chains.values()) if (chain.length > 0) return true;
    return false;
  }

  #getRoleRowsSync(req, trace) {
    // Untraced and none of the principal's roles has a role policy anywhere:
    // nothing to resolve (a traced request still records one miss per role).
    if (!trace && !this.#hasAnyRolePolicy(req.P.roles)) return new Map();
    const uniqueRoles = [];
    const seenRoles = new Set();
    for (const role of req.P.roles ?? []) {
      if (seenRoles.has(role)) continue;
      seenRoles.add(role);
      uniqueRoles.push(role);
    }

    const rowsByScope = new Map();
    if (!uniqueRoles.length) return rowsByScope;

    const version = req.R.policyVersion ?? DEFAULT_VERSION;
    const chains = new Map();
    for (const role of uniqueRoles) {
      chains.set(
        role,
        this.#resolvePolicyChainFromMemory('role', this.#rolePolicies, role, version, req.R.scope, trace),
      );
    }
    // No role of the principal has a role policy along the chain (the common
    // case): no rows, and no parent closure to walk.
    if (!Kerberos.#anyChainResolved(chains)) return rowsByScope;

    for (const role of uniqueRoles) {
      const closure = new Set([role]);
      for (const name of closure) {
        if (!chains.has(name)) {
          const chain = this.#resolvePolicyChainFromMemory(
            'role',
            this.#rolePolicies,
            name,
            version,
            req.R.scope,
            null,
          );
          chains.set(name, chain);
        }
        for (const { policy, scope } of chains.get(name)) {
          Kerberos.#addRoleRow(rowsByScope, scope, role, policy);
          for (const parentRole of policy.parentRoles) closure.add(parentRole);
        }
      }
    }
    return rowsByScope;
  }

  #getImportedDerivedRolesSync(policy, req, trace, activations) {
    if (policy.importDerivedRoles.length === 0) return NO_DERIVED_ROLES;
    const setActivations = [];
    const relationCandidates = [];
    for (const name of policy.importDerivedRoles) {
      // Present: the constructor refuses an import that does not resolve.
      const set = this.#derivedRoles.get(name);
      trace?.push({ source: 'derivedRoles', name, matched: true });
      setActivations.push(Kerberos.#activationFor(set, req, activations));
      // Evaluated with or without tracing, so a gate that throws fails the
      // request the same way whether or not includeMeta is set.
      if (!set.hasRelationDefinitions) continue;
      const referenced = policy.referencedDerivedRoles(req.actions);
      for (const candidate of set.getRelationCandidates(req, referenced)) relationCandidates.push(candidate);
    }

    // The sync driver runs only when no `relations` resolver is configured —
    // relation-backed definitions can never activate; trace mirrors the async
    // no-resolver branch.
    if (relationCandidates.length && trace) {
      for (const candidate of relationCandidates) {
        trace.push({
          source: 'relations',
          name: candidate.name,
          relation: candidate.relation,
          matched: false,
          reason: 'no-relations-resolver',
        });
      }
    }

    return setActivations.length ? new DerivedRoleView(setActivations) : NO_DERIVED_ROLES;
  }

  #getDecisionScopesSync(req, trace, precomputedResourceChain = null) {
    const rowsByScope = this.#getRoleRowsSync(req, trace);
    const resourceChain =
      precomputedResourceChain ??
      this.#resolvePolicyChainFromMemory(
        'resource',
        this.#resourcePolicies,
        sanitizeResourceKind(req.R.kind),
        req.R.policyVersion ?? DEFAULT_VERSION,
        req.R.scope,
        trace,
      );

    const chainByScope = new Map();
    for (const entry of resourceChain) chainByScope.set(entry.scope, entry);

    // Only a chain with several resource policies can import one set twice.
    const activations = resourceChain.length > 1 ? new Map() : null;
    const scopes = [];
    for (const scope of this.#getScopeChain(req.R.scope)) {
      const chainEntry = chainByScope.get(scope) ?? null;
      const rows = rowsByScope.get(scope) ?? EMPTY_ROWS;
      if (!chainEntry && rows.size === 0) continue;
      const resource = chainEntry
        ? {
            policy: chainEntry.policy,
            derivedRoles: this.#getImportedDerivedRolesSync(chainEntry.policy, req, trace, activations),
          }
        : null;
      scopes.push({ scope, resource, rows });
    }
    return scopes;
  }

  #evaluatePolicySourcesSync(req) {
    const trace = req.includeMeta || (this.#auditIncludeMeta && this.#logger.enabled) ? [] : null;

    let validationErrors = null;
    let resourceChain = null;
    if (this.#schemas) {
      resourceChain = this.#resolvePolicyChainFromMemory(
        'resource',
        this.#resourcePolicies,
        sanitizeResourceKind(req.R.kind),
        req.R.policyVersion ?? DEFAULT_VERSION,
        req.R.scope,
        trace,
      );
      validationErrors = loadAttributeSchemas().validateRequestAttributes(this.#schemas, resourceChain, req);
      if (validationErrors.length && this.#schemas.enforcement === 'reject') {
        return Kerberos.#invalidAttributesResult(req, trace, validationErrors);
      }
    }

    const principalChain = this.#resolvePolicyChainFromMemory(
      'principal',
      this.#principalPolicies,
      req.P.id,
      req.P.policyVersion ?? DEFAULT_VERSION,
      req.P.scope,
      trace,
    );
    const principalResult = Kerberos.#evaluatePrincipalChain(principalChain, req);

    const unresolvedActions = [];
    for (const action of req.actions) {
      if (!principalResult.effects.has(action)) unresolvedActions.push(action);
    }

    let layerResult = null;
    if (unresolvedActions.length) {
      const layerReq = unresolvedActions.length === req.actions.length ? req : { ...req, actions: unresolvedActions };
      layerResult = evaluateDecisionLayer({
        req: layerReq,
        scopes: this.#getDecisionScopesSync(layerReq, trace, resourceChain),
        settleDerivedRoles: trace !== null,
        collectDerivedRoles: trace !== null,
      });
    }

    const merged = Kerberos.#mergeSourceResults(req, trace, principalResult, layerResult);
    if (validationErrors?.length) merged.validationErrors = validationErrors;
    return merged;
  }

  #buildResponseResource(resource) {
    const responseResource = { id: resource.id, kind: resource.kind };
    if (resource.policyVersion) responseResource.policyVersion = resource.policyVersion;

    const normalizedScope = Kerberos.normalizeScope(resource.scope);
    if (normalizedScope) responseResource.scope = normalizedScope;

    return responseResource;
  }

  // Response-boundary effect formatting: internals always work with canonical
  // EFFECT_ALLOW/EFFECT_DENY strings; `effectAsBoolean` converts here, once.
  #effectsToResponse(effects, effectAsBoolean) {
    const actions = {};
    for (const [action, effect] of effects) {
      setOwn(actions, action, effectAsBoolean ? effect === Effect.Allow : effect);
    }
    return actions;
  }

  /**
   * Shared request lifecycle for the public methods: telemetry span, start /
   * error / finish audit events, `onError` semantics and duration timing.
   * `denyFallback(callId, otel, error)` builds the method-specific
   * fail-closed result used when `onError: 'deny'` is configured (and may
   * emit its own audit/decision records).
   */
  async #runRequest(reqKind, reqId, handler, denyFallback) {
    const startedAt = getNow();
    const callId = this.#newCallId();
    // Per-request lifecycle record shared with the handler (src/lifecycle.js).
    // `ctx` is set by #beginRequest once the arguments validated (hooks
    // enabled) and doubles as the "beforeRequest ran, so afterRequest is owed"
    // flag.
    const run = createRun({ reqKind, callId, reqId });

    return this.#telemetry.withRequestSpan(reqKind, callId, reqId, async (otel) => {
      try {
        this.#logMethodStart(reqKind, callId, reqId);
        emitRequestStart(this.#events, runFields, run);
        const result = await handler(callId, otel, run);
        // The success-path afterRequest runs INSIDE the try: a throwing hook
        // becomes a KerberosHookError that follows the onError contract like
        // any evaluation error (from a `finally` it would bypass the catch).
        if (run.ctx !== null) await finishRun(run, this.#hooks, getNow() - startedAt, null, false);
        return result;
      } catch (error) {
        run.error = error;
        this.#logMethodError(reqKind, callId, reqId, error);
        this.#telemetry.recordError(otel, error);
        emitRequestError(this.#events, runFields, run, error);
        // Malformed arguments are programming errors and always propagate;
        // evaluation-phase errors follow the configured `onError` semantics.
        const isValidationError = error instanceof KerberosValidationError;
        const failClosed = !isValidationError && this.#onError === 'deny';
        // Pairing invariant: once beforeRequest ran, the onError hook and
        // afterRequest({ success: false }) run exactly once (both swallowed —
        // they must never mask the original error) — unless the success-path
        // afterRequest was itself the failure.
        if (run.ctx !== null && !run.afterFired) {
          await this.#hooks.onError(error, run.ctx);
          await finishRun(run, this.#hooks, getNow() - startedAt, error, failClosed);
        }
        if (isValidationError) throw error;
        if (failClosed) return denyFallback(callId, otel, error, run);
        throw error;
      } finally {
        const duration = getNow() - startedAt;
        this.#logMethodFinish(reqKind, callId, reqId, duration);
        this.#telemetry.endRequest(otel, reqKind, duration);
        emitRequestEnd(this.#events, runFields, run, duration);
      }
    });
  }

  // `getCallId` is user code outside the decision: when it throws, the request
  // gets a generated id and the failure is reported like that of any observer.
  #newCallId() {
    if (this.#getCallId === null) return generateCallId();
    try {
      return this.#getCallId();
    } catch (error) {
      this.#observabilityFailure(error, 'getCallId');
      return generateCallId();
    }
  }

  // Called by each handler right after its LAST argument validation, only
  // when hooks are enabled: builds the frozen request context every hook of
  // this request shares and runs beforeRequest (a throw vetoes the request).
  // Enrichment: a non-undefined return value REPLACES the arguments — it is
  // re-validated with the method's own validator (plus `check`, the method's
  // post-validation invariants) and becomes what the handler evaluates; a
  // replacement that fails validation is the hook's failure (KerberosHookError,
  // onError contract, pairing invariant). Resolves to the arguments to use.
  async #beginRequest(run, args, contract, check = null) {
    run.args = args;
    const replacement = await beginRun(run, this.#hooks, {
      reqKind: run.reqKind,
      callId: run.callId,
      reqId: run.reqId,
    });
    // Only a plain object is a replacement; every other return value (the
    // number a `metrics.increment()` arrow returns, a boolean, null…) keeps the
    // request — expression-bodied arrows must stay safe to use as hooks.
    if (replacement === null || typeof replacement !== 'object' || Array.isArray(replacement)) return args;
    let enriched;
    try {
      enriched = this.#parseArgs(contract, replacement);
      if (check !== null) check(enriched);
    } catch (error) {
      throw new KerberosHookError(`The beforeRequest hook returned invalid arguments: ${error.message}`, {
        hook: 'beforeRequest',
        cause: error,
      });
    }
    run.args = enriched;
    run.enriched = true;
    return enriched;
  }

  // The internal request shape: assembled from ALREADY-validated args (after
  // an enrichment, the replacement) plus engine-generated fields — the old
  // buildRequest pass re-parsed the same principal/resource up to two more
  // times per call. `enriched` rides the request so audit entries and spans
  // can say the decision was made on replaced arguments.
  static #buildRequest(principal, resource, actions, parsedArgs, callId, enriched) {
    const req = {
      principal,
      resource,
      P: principal,
      R: resource,
      actions,
      reqId: parsedArgs.reqId,
      callId,
      includeMeta: parsedArgs.includeMeta,
    };
    if (enriched) req.enriched = true;
    return req;
  }

  // Per-resource hooks around one evaluation: beforeResource → evaluate →
  // afterResource. Only reached when `hasResourceHooks` (the plain drivers
  // stay closure-free otherwise). A failing resource (evaluation error or a
  // vetoing beforeResource) still reaches afterResource with its fail-closed
  // result — swallowed there, so the original error is what fails the
  // resource and checkResources' resource-level isolation applies unchanged.
  async #evaluateWithResourceHooks(run, req, index, total, evaluate) {
    const info = Object.freeze({ index, total, resource: req.R, actions: req.actions });
    let evaluated;
    try {
      await this.#hooks.beforeResource(run.ctx, info);
      evaluated = await evaluate();
    } catch (error) {
      await this.#hooks.afterResourceFailed(run.ctx, info, Kerberos.#failedResourceHookResult(req.actions, error));
      throw error;
    }
    await this.#hooks.afterResource(run.ctx, info, Kerberos.#resourceHookResult(evaluated));
    return evaluated;
  }

  // Hook-facing view of an evaluation: canonical EFFECT_* strings (never the
  // caller's effectAsBoolean view), outputs as a list, meta/validationErrors
  // when present. Frozen (shallow): a hook observes a result, it does not
  // edit the response.
  static #resourceHookResult({ effects, outputs, meta, validationErrors }) {
    const actions = {};
    for (const [action, effect] of effects) setOwn(actions, action, effect);
    const result = { actions: Object.freeze(actions), outputs: [...outputs.values()] };
    if (validationErrors?.length) result.validationErrors = validationErrors;
    if (meta) result.meta = meta;
    return Object.freeze(result);
  }

  // The fail-closed view of a resource whose evaluation failed — the same
  // marker the `decision` event and the audit entry carry.
  static #failedResourceHookResult(requestedActions, error) {
    const actions = {};
    for (const action of requestedActions) setOwn(actions, action, Effect.Deny);
    return Object.freeze({
      actions: Object.freeze(actions),
      outputs: [],
      reason: 'evaluation-error',
      ...errorIdentity(error),
    });
  }

  // One `decision` event per evaluated resource, from the same input shape
  // the audit logger and the decisions counter consume — so fail-closed
  // decisions appear in the event stream too (marked `reason`).
  #emitDecisions(run, input) {
    if (!this.#events.wants('decision')) return;
    for (let i = 0; i < input.length; i++) {
      const { req, result } = input[i];
      const actions = {};
      for (const [action, effect] of result.effects) setOwn(actions, action, effect);
      const payload = runFields(run);
      payload.index = i;
      payload.principal = principalIdentity(req.P);
      payload.resource = resourceIdentity(req.R);
      payload.actions = actions;
      if (run.enriched) payload.enriched = true;
      const first = result.meta ? getOwn(result.meta.actions, req.actions[0]) : undefined;
      if (first?.reason === 'evaluation-error') {
        payload.reason = 'evaluation-error';
        payload.errorName = first.errorName;
        if (first.errorCode !== undefined) payload.errorCode = first.errorCode;
      }
      this.#events.emit('decision', payload);
    }
  }

  // ---------------------------------------------------------------------------
  // Events façade (see src/events.js). Chainable like EventEmitter; there is
  // deliberately no public `emit` — events are the engine's outbound signal
  // and a consumer must not be able to forge `decision` entries into an
  // audit pipeline.
  // ---------------------------------------------------------------------------

  on(eventName, listener) {
    this.#events.on(eventName, listener);
    return this;
  }

  once(eventName, listener) {
    this.#events.once(eventName, listener);
    return this;
  }

  off(eventName, listener) {
    this.#events.off(eventName, listener);
    return this;
  }

  removeAllListeners(eventName) {
    this.#events.removeAllListeners(eventName);
    return this;
  }

  listenerCount(eventName) {
    return this.#events.listenerCount(eventName);
  }

  /**
   * Evaluates a single action against a resource.
   *
   * @param {Record<string, unknown>} args
   * @returns {Promise<boolean>}
   */
  async isAllowed(args) {
    const reqKind = 'IsAllowed';
    // Captured by the deny fallback so a fail-closed decision still produces
    // an audit entry + decisions-counter increment (null until parsing
    // succeeded — a pre-parse failure has nothing decision-shaped to log).
    let auditContext = null;

    return this.#runRequest(
      reqKind,
      args?.reqId,
      async (callId, otel, run) => {
        const contract = {
          validator: this.#isAllowedArgsValidator,
          label: 'Invalid isAllowed arguments',
          assertShape: assertIsAllowedArgs,
        };
        const validated = this.#parseArgs(contract, args);
        // The fail-closed audit entry needs the request shape even when the
        // failure is a vetoing beforeRequest — captured before the hook and
        // updated to the enriched arguments after it.
        auditContext = { args: validated };
        const parsedArgs = this.#hooks.enabled ? await this.#beginRequest(run, validated, contract) : validated;
        auditContext.args = parsedArgs;

        // The public static Kerberos.parseRequest keeps full validation for
        // external callers; internally the validated args are used as-is.
        const req = Kerberos.#buildRequest(
          parsedArgs.principal,
          parsedArgs.resource,
          [parsedArgs.action],
          parsedArgs,
          callId,
          run.enriched,
        );
        const relationsMemo = this.#relations ? new Map() : null;
        // Fully-synchronous configuration (no cache, no relations): the sync
        // driver skips the interior async frames entirely. Otherwise:
        // single-shot call, no lookups memo — #resolvePolicy's fast path
        // skips the memo bookkeeping (batching is checkResources' job).
        // Per-resource hooks wrap either driver in the (async) hook frame.
        const syncDriver = !this.#cache.enabled && !this.#relations;
        let evaluated;
        if (run.ctx !== null && this.#hooks.hasResourceHooks) {
          evaluated = await this.#evaluateWithResourceHooks(run, req, 0, 1, () =>
            syncDriver
              ? this.#evaluatePolicySourcesSync(req)
              : this.#evaluatePolicySources(req, relationsMemo, null, otel),
          );
        } else {
          evaluated = syncDriver
            ? this.#evaluatePolicySourcesSync(req)
            : await this.#evaluatePolicySources(req, relationsMemo, null, otel);
        }
        const { effects } = evaluated;
        const isAllowed = effects.get(parsedArgs.action) === Effect.Allow || effects.get(ALL_ACTIONS) === Effect.Allow;

        const input = [{ req, result: evaluated }];
        this.#log(input, reqKind, callId);
        this.#telemetry.recordDecisions(otel, input, reqKind);
        this.#emitDecisions(run, input);

        return isAllowed;
      },
      (callId, otel, error, run) => {
        if (auditContext) {
          const { args: parsedArgs } = auditContext;
          const { action } = parsedArgs;
          const req = Kerberos.#buildRequest(
            parsedArgs.principal,
            parsedArgs.resource,
            [action],
            parsedArgs,
            callId,
            run.enriched,
          );
          const meta = {
            actions: { [action]: { reason: 'evaluation-error', ...errorIdentity(error) } },
            effectiveDerivedRoles: [],
          };
          const input = [{ req, result: { effects: new Map([[action, Effect.Deny]]), outputs: new Map(), meta } }];
          this.#log(input, reqKind, callId);
          this.#telemetry.recordDecisions(otel, input, reqKind);
          this.#emitDecisions(run, input);
        }
        return false;
      },
    );
  }

  /**
   * Evaluates a set of resources and actions in a single request.
   *
   * @param {Record<string, unknown>} args
   * @param {boolean} [effectAsBoolean=false]
   * @returns {Promise<{ results: unknown[], kerberosCallId: string, reqId?: string }>}
   */
  async checkResources(args, effectAsBoolean = false) {
    const reqKind = 'CheckResources';

    return this.#runRequest(
      reqKind,
      args?.reqId,
      async (callId, otel, run) => {
        const contract = {
          validator: this.#checkResourcesArgsValidator,
          label: 'Invalid checkResources arguments',
          assertShape: assertCheckResourcesArgs,
        };
        const validated = this.#parseArgs(contract, args);
        // An enrichment may replace principal/resources but not the batch
        // shape: callers index results positionally (results[i] ↔
        // resources[i]), so the replacement must keep the resource count.
        const parsedArgs = this.#hooks.enabled
          ? await this.#beginRequest(run, validated, contract, (enriched) =>
              Kerberos.#assertSameBatchShape(validated, enriched),
            )
          : validated;

        // Requests are assembled from the ALREADY-validated args (the batch
        // validator covered the principal once and every resource entry) —
        // the old per-resource buildRequest pass re-parsed the same principal
        // 2x per resource on top of that.
        const reqs = [];
        for (const { resource, actions } of parsedArgs.resources) {
          reqs.push(Kerberos.#buildRequest(parsedArgs.principal, resource, actions, parsedArgs, callId, run.enriched));
        }

        // Resources evaluate concurrently; allSettled keeps result order and
        // guarantees one rejected resource never fails the others. A rejected
        // resource yields a fail-closed result (all its actions DENY) plus an
        // error log/telemetry record, isolating failures at resource level.
        // One relations memo for the whole batch: the principal is the same,
        // so relation subproblems (e.g. group membership chains) resolved for
        // one resource are reused by the others.
        const relationsMemo = this.#relations ? new Map() : null;
        // One lookups memo for the whole batch, like relationsMemo: each
        // distinct policy resolves once per batch instead of once per
        // resource. Only worth its bookkeeping when a cache is configured —
        // in-memory lookups are already O(1) Map hits, so static-only configs
        // take #resolvePolicy's memo-less fast path.
        const lookups = this.#cache.enabled ? new Map() : null;
        let settled;
        const syncDriver = !this.#cache.enabled && !this.#relations;
        const resourceHooks = run.ctx !== null && this.#hooks.hasResourceHooks;
        if (syncDriver && !resourceHooks) {
          // Fully-synchronous configuration: evaluate in a plain loop while
          // preserving the per-resource fail-closed isolation contract via
          // the same settled-shaped outcomes the async wave produces.
          settled = [];
          for (const req of reqs) {
            try {
              settled.push({ status: 'fulfilled', value: this.#evaluatePolicySourcesSync(req) });
            } catch (error) {
              settled.push({ status: 'rejected', reason: error });
            }
          }
        } else {
          const limit = reqs.length > this.#maxConcurrency ? createLimiter(this.#maxConcurrency) : null;
          // Per-resource hooks over a sync configuration: the async wrapper
          // turns a sync throw into a rejection, keeping the settled shape.
          const evaluate = syncDriver
            ? async (req) => this.#evaluatePolicySourcesSync(req)
            : (req) => this.#evaluatePolicySources(req, relationsMemo, lookups, otel);
          const promises = [];
          for (let i = 0; i < reqs.length; i++) {
            const req = reqs[i];
            const task = resourceHooks
              ? () => this.#evaluateWithResourceHooks(run, req, i, reqs.length, () => evaluate(req))
              : () => evaluate(req);
            promises.push(limit ? limit(task) : task());
          }
          settled = await Promise.allSettled(promises);
        }

        const results = [];
        const inputForLog = [];
        for (let i = 0; i < settled.length; i++) {
          const req = reqs[i];
          const { resource } = parsedArgs.resources[i];

          if (settled[i].status === 'rejected') {
            const error = settled[i].reason;
            this.#logMethodError(reqKind, callId, parsedArgs.reqId, error);
            this.#telemetry.recordError(otel, error);

            // Error-shaped denials must be distinguishable from policy
            // denials: every action carries the 'evaluation-error' reason
            // (mirroring the 'policy-miss' convention) so an outage never
            // masquerades as a policy DENY. The marker reaches the RESPONSE
            // only under includeMeta, but ALWAYS reaches the audit log and
            // the kerberos.decisions counter — fail-closed decisions must not
            // vanish from the decision stream exactly when the system is
            // misbehaving. Note `onError` applies at REQUEST level only —
            // per-resource evaluation errors always fail-close here.
            const deniedActions = {};
            const deniedEffects = new Map();
            const actionsMeta = {};
            for (const action of req.actions) {
              setOwn(deniedActions, action, effectAsBoolean ? false : Effect.Deny);
              deniedEffects.set(action, Effect.Deny);
              setOwn(actionsMeta, action, { reason: 'evaluation-error', ...errorIdentity(error) });
            }
            const errorMeta = { actions: actionsMeta, effectiveDerivedRoles: [] };
            const failedResult = {
              resource: this.#buildResponseResource(resource),
              actions: deniedActions,
              outputs: [],
            };
            if (req.includeMeta) failedResult.meta = errorMeta;
            results.push(failedResult);
            inputForLog.push({ req, result: { effects: deniedEffects, outputs: new Map(), meta: errorMeta } });
            continue;
          }

          const { effects, outputs, meta, validationErrors } = settled[i].value;
          const result = {
            resource: this.#buildResponseResource(resource),
            actions: this.#effectsToResponse(effects, effectAsBoolean),
            outputs: [...outputs.values()],
          };
          // Cerbos parity: attribute-validation failures ride the result
          // unconditionally — they are facts about the request, not optional
          // debugging metadata, so they are NOT gated on includeMeta.
          if (validationErrors?.length) result.validationErrors = validationErrors;
          if (req.includeMeta) result.meta = meta;
          results.push(result);
          inputForLog.push({ req, result: { effects, outputs, meta, validationErrors } });
        }

        this.#log(inputForLog, reqKind, callId);
        this.#telemetry.recordDecisions(otel, inputForLog, reqKind);
        this.#emitDecisions(run, inputForLog);

        const response = { results, kerberosCallId: callId };
        if (parsedArgs.reqId) response.reqId = parsedArgs.reqId;
        return response;
      },
      (callId) => {
        // Fail-closed shape parity: callers index results positionally
        // (results[i] ↔ resources[i]) like Cerbos's CheckResources, so the
        // request-level fallback builds one DENY result per requested
        // resource instead of an empty list — guarded field-by-field, since
        // validation may not have run when the failure happened.
        const results = [];
        const rawResources = Array.isArray(args?.resources) ? args.resources : [];
        for (const entry of rawResources) {
          const resource = entry?.resource;
          if (!resource || typeof resource.id !== 'string' || typeof resource.kind !== 'string') continue;
          const deniedActions = {};
          if (Array.isArray(entry.actions)) {
            for (const action of entry.actions) {
              if (typeof action === 'string') setOwn(deniedActions, action, effectAsBoolean ? false : Effect.Deny);
            }
          }
          results.push({ resource: this.#buildResponseResource(resource), actions: deniedActions, outputs: [] });
        }
        const response = { results, kerberosCallId: callId };
        if (typeof args?.reqId === 'string') response.reqId = args.reqId;
        return response;
      },
    );
  }

  // The planResources action invariants. The schemas keep `action`/`actions`
  // independently optional; the exactly-one-of rule, the non-empty rule (an
  // empty conjunction would plan KIND_ALWAYS_ALLOWED — a fail-open) and the
  // wildcard rejection are enforced here so they also hold without a
  // validation backend. Returns the action list to plan.
  static #planActions(parsedArgs) {
    const hasAction = parsedArgs.action !== undefined;
    const hasActions = parsedArgs.actions !== undefined;
    if (hasAction === hasActions) {
      throw new KerberosValidationError(
        'Invalid planResources arguments: provide exactly one of "action" or "actions"',
      );
    }
    const actions = hasAction ? [parsedArgs.action] : [...parsedArgs.actions];
    if (!actions.length) {
      throw new KerberosValidationError('Invalid planResources arguments: "actions" must not be empty');
    }
    for (const action of actions) {
      if (typeof action !== 'string' || !action.length) {
        throw new KerberosValidationError('Invalid planResources arguments: actions must be non-empty strings');
      }
      if (action === ALL_ACTIONS) {
        throw new KerberosValidationError(
          `Invalid planResources arguments: the wildcard action "${ALL_ACTIONS}" cannot be planned`,
        );
      }
    }
    return actions;
  }

  // An enriched checkResources batch must keep its shape (positional results).
  static #assertSameBatchShape(original, enriched) {
    const expected = original.resources.length;
    const actual = Array.isArray(enriched.resources) ? enriched.resources.length : -1;
    if (actual !== expected) {
      throw new KerberosValidationError(
        `"resources" must keep the request's ${expected} entries (positional results), got ${actual}`,
      );
    }
  }

  // Response scaffold shared by the success path and the onError:'deny'
  // fallback: echoes the request form (`action` vs `actions`) like Cerbos.
  static #buildPlanResponse(callId, reqId, resource, action, actions, filter) {
    const response = { kerberosCallId: callId };
    if (reqId) response.reqId = reqId;
    if (action !== undefined) response.action = action;
    else if (actions !== undefined) response.actions = actions;
    response.resourceKind = resource?.kind;
    response.policyVersion = resource?.policyVersion ?? DEFAULT_VERSION;
    response.filter = filter;
    return response;
  }

  /**
   * Builds a Cerbos-compatible resources query plan: which resources of a
   * kind the principal could act on, as a filter to translate into a data
   * query. `resource.attr` carries the KNOWN attributes; everything else is
   * treated as unknown and surfaces in the residual condition as
   * `request.resource.attr.*` / `request.resource.id` operands. Kerberos
   * extensions: the `opaque` operator (statically unplannable condition —
   * translators must post-filter) and `relation` (ReBAC dependency — see
   * `expandRelationOperands`).
   *
   * @param {Record<string, unknown>} args
   * @returns {Promise<Record<string, unknown>>}
   */
  async planResources(args) {
    const reqKind = 'PlanResources';

    return this.#runRequest(
      reqKind,
      args?.reqId,
      async (callId, otel, run) => {
        const contract = {
          validator: this.#planResourcesArgsValidator,
          label: 'Invalid planResources arguments',
          assertShape: assertPlanResourcesArgs,
        };
        const validated = this.#parseArgs(contract, args);
        // The action invariants throw KerberosValidationError, which must
        // never be preceded by beforeRequest — checked before the hook (and
        // again on an enrichment, where a violation is the hook's failure).
        Kerberos.#planActions(validated);
        const parsedArgs = this.#hooks.enabled
          ? await this.#beginRequest(run, validated, contract, Kerberos.#planActions)
          : validated;
        const hasAction = parsedArgs.action !== undefined;
        const actions = Kerberos.#planActions(parsedArgs);

        const trace = parsedArgs.includeMeta ? [] : null;
        const sources = await this.#planPolicySources(
          parsedArgs.principal,
          parsedArgs.resource,
          actions,
          trace,
          // Dedupes role-closure lookups; only worth it on the cache path.
          this.#cache.enabled ? new Map() : null,
        );
        const { node } = loadPlanner().buildResourcePlan({
          principal: parsedArgs.principal,
          resource: parsedArgs.resource,
          actions,
          principalChain: sources.principalChain,
          scopes: sources.scopes,
          hasRelations: Boolean(this.#relations),
          trace,
        });

        const filter = toFilter(node);

        // Decision-level observability: the plan outcome (an ALWAYS_ALLOWED
        // filter is a fail-open query) must be visible to operators, like the
        // per-action decisions of isAllowed/checkResources are.
        const counts = countLeaves(node);
        this.#telemetry.recordPlan(otel, {
          kind: filter.kind,
          resourceKind: parsedArgs.resource.kind,
          actionsCount: actions.length,
          opaqueCount: counts.opaque,
          relationCount: counts.relation,
          principalId: parsedArgs.principal.id,
          enriched: run.enriched,
        });
        this.#logPlanResult(callId, parsedArgs.reqId, parsedArgs.resource.kind, filter, counts, actions);
        if (this.#events.wants('plan')) {
          const payload = requestFields(callId, reqKind, parsedArgs.reqId);
          payload.principal = principalIdentity(parsedArgs.principal);
          payload.resource = resourceIdentity(parsedArgs.resource);
          payload.actions = [...actions];
          payload.filterKind = filter.kind;
          payload.opaqueCount = counts.opaque;
          payload.relationCount = counts.relation;
          if (run.enriched) payload.enriched = true;
          this.#events.emit('plan', payload);
        }

        const response = Kerberos.#buildPlanResponse(
          callId,
          parsedArgs.reqId,
          parsedArgs.resource,
          hasAction ? parsedArgs.action : undefined,
          actions,
          filter,
        );

        if (parsedArgs.includeMeta) {
          // Chain semantics: `matchedScopes` reports the MOST SPECIFIC scope a
          // policy was found at for each source (per-action decisions may still
          // fall through to less specific scopes).
          const matchedScopes = {
            principal: sources.principalChain[0]?.scope ?? null,
            resource: sources.resourceChain[0]?.scope ?? null,
            roles: {},
          };
          const seenRoles = new Set();
          for (const role of parsedArgs.principal.roles) {
            if (seenRoles.has(role)) continue;
            seenRoles.add(role);
            matchedScopes.roles[role] = sources.roleChains.get(role)?.[0]?.scope ?? null;
          }
          response.meta = { filterDebug: toDebugString(node), matchedScopes, resolution: trace };
        }

        return response;
      },
      (callId) =>
        Kerberos.#buildPlanResponse(
          callId,
          args?.reqId,
          args?.resource,
          typeof args?.action === 'string' ? args.action : undefined,
          Array.isArray(args?.actions) ? [...args.actions] : undefined,
          { kind: PlanKind.AlwaysDenied },
        ),
    );
  }
}

module.exports = {
  Kerberos,
  KerberosJsonSchemas,
  KerberosTypeBoxSchemas,
  KerberosZodSchemas,
};
