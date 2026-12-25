const {
  RelationSchema,
  buildAdmissionKey,
  parseObjectRef,
  parseSubjectRef,
  parseTuple,
} = require('./RelationSchema.js');
const { RelationsJsonSchemas, RelationsTypeBoxSchemas, RelationsZodSchemas } = require('./schemas/index.js');

const { createCacheReader } = require('../caching/cache.js');
const { createLimiter, settleAll } = require('../async.js');
const { createLoggerWriter } = require('../logging.js');
const { createTelemetryWriter } = require('../telemetry.js');
const { RESOLVER_HOOKS, createHookRunner } = require('../hooks.js');
const { RESOLVER_EVENTS, createEventHub } = require('../events.js');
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
  withErrorFields,
} = require('../lifecycle.js');
const { KerberosCodecError, KerberosConfigError, KerberosHookError, KerberosRelationsError } = require('../errors.js');
const { messageOf, toValidationError } = require('../error-tools.js');
const { resolveValidationAdapter } = require('../validation');
// Platform runtime: bundlers swap this for `./runtime/browser.js` via the
// package.json `browser` field map when targeting the browser.
const { generateCallId, getNow } = require('../runtime/node.js');

// Swallowed-sink labels (the resolver's logger is a diagnostics sink, not an
// audit sink) and the correlation fields of every resolver event payload.
const SINK_LABELS = Object.freeze({ logger: 'diagnostics logger', hooks: 'lifecycle hook', events: 'event listener' });

function runFields(run) {
  return { callId: run.callId, kind: run.kind };
}

// SpiceDB uses the same default: depth is the only recursion guard — a
// visited-set is deliberately NOT used because it is semantically unsound in
// the presence of exclusions.
const DEFAULT_MAX_DEPTH = 50;
const DEFAULT_MAX_RESULTS = 1000;

const SUBJECT_WILDCARD_ID = '*';

const tupleError = (message) => new KerberosRelationsError(message, { code: 'ALX_ERR_RELATION_TUPLE' });
const argumentError = (message) => new KerberosRelationsError(message, { code: 'ALX_ERR_INVALID_ARGUMENT' });
const depthError = (message) => new KerberosRelationsError(message, { code: 'ALX_ERR_RELATION_DEPTH' });

const CACHE_KIND_RELATION = 'relation';

const EMPTY_ENTRIES = Object.freeze([]);
// Shared resolved promise for static-only misses — avoids allocating a new
// promise per empty read on the hot path.
const EMPTY_ENTRIES_PROMISE = Promise.resolve(EMPTY_ENTRIES);
const EMPTY_CONTEXT = Object.freeze({});

/**
 * Builds a prototype-less dispatch table so lookups can never resolve to
 * inherited members and stay O(1) (same pattern as the codec's
 * NODE_EVALUATORS strategy tables).
 */
function createDispatch(entries) {
  return Object.assign(Object.create(null), entries);
}

function subjectToString(subject) {
  const base = `${subject.type}:${subject.id}`;
  return subject.relation === null ? base : `${base}#${subject.relation}`;
}

function subjectAdmissionKey(subject, caveat) {
  const isWildcard = subject.relation === null && subject.id === SUBJECT_WILDCARD_ID;
  return buildAdmissionKey(subject.type, subject.relation, isWildcard, caveat ? caveat.name : null);
}

const RESERVED_REF_CHARS = /[\s:#@*|]/;

// 'user:emilia' | { subject, caveat? } → { subject, caveat }
function parseDocumentEntry(raw) {
  if (typeof raw === 'string') return { subject: parseSubjectRef(raw), caveat: null };
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    let caveat = null;
    if (raw.caveat !== undefined && raw.caveat !== null) {
      if (typeof raw.caveat !== 'object' || typeof raw.caveat.name !== 'string') {
        throw tupleError('Invalid relation document caveat — expected { name, context? }');
      }
      caveat = { name: raw.caveat.name, context: raw.caveat.context ?? null };
    }
    return { subject: parseSubjectRef(raw.subject), caveat };
  }
  throw tupleError('Invalid relation document entry — expected a subject string or { subject, caveat? }');
}

// 'document:readme#viewer' | { resource: 'document:readme', relation, caveat? }
function parseReverseEntry(raw) {
  if (typeof raw === 'string') {
    const hash = raw.indexOf('#');
    if (hash === -1) throw tupleError(`Invalid reverse entry "${raw}" — expected "type:id#relation"`);
    return { resource: parseObjectRef(raw.slice(0, hash), 'resource'), relation: raw.slice(hash + 1), caveat: null };
  }
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    let caveat = null;
    if (raw.caveat !== undefined && raw.caveat !== null) {
      if (typeof raw.caveat !== 'object' || typeof raw.caveat.name !== 'string') {
        throw tupleError('Invalid reverse entry caveat — expected { name, context? }');
      }
      caveat = { name: raw.caveat.name, context: raw.caveat.context ?? null };
    }
    return { resource: parseObjectRef(raw.resource, 'resource'), relation: raw.relation, caveat };
  }
  throw tupleError('Invalid reverse entry — expected "type:id#relation" or { resource, relation }');
}

const {
  addConcrete,
  cloneSubjectSet,
  emptySubjectSet,
  intersectSubjectSets,
  normalizeSubjectSet,
  subtractSubjectSets,
  unionSubjectSets,
} = require('./subjectSet.js');

/**
 * The built-in in-process "Zanzibar-lite" relation resolver.
 *
 * Implements the Kerberos `relations` delegation contract (`check`/`list`
 * taking `principal`/`resource` objects) plus a standalone SpiceDB-flavoured
 * API (`check` with `subject`/`permission` strings, `lookupSubjects`,
 * `lookupResources`). Static tuples are indexed in memory (zero IO); dynamic
 * tuples are read through the same read-only cache fallback used for policies
 * — storage, TTL, invalidation and reverse documents are fully owned by the
 * backend. Optional OpenTelemetry via the `telemetry` option (spans per
 * public call + `kerberos.relations.checks` / `kerberos.cache.requests`
 * metrics), guarded so telemetry can never affect resolution.
 */
// A check subproblem that is still being computed, stored in the decision
// memo under its `check|` key until it settles — so concurrent checks sharing
// one memo (the resources of a checkResources batch, a lookupResources
// verification wave) wait for each other's work instead of repeating it.
//
// Waiting on an unfinished subproblem is what used to rule this out: on
// cyclic data a computation would wait for itself. `waitingOn` records the
// one record each computation is waiting for at any moment — its own child
// subproblem, or another computation's in-flight record. Evaluating one
// subproblem is sequential (union/intersection/exclusion/arrow and userset
// redispatch all await one child at a time), so every record waits on at
// most one other and the wait-for graph is a set of chains. Before waiting
// on a record, the chain from that record is followed: reaching the waiter
// itself means the wait would close a cycle, and the subproblem is computed
// directly instead — exactly the pre-sharing behaviour, which runs into the
// depth guard. Every added edge is checked this way, so the graph never
// becomes cyclic and a wait can never deadlock.
class InFlightCheck {
  /** @type {Promise<boolean> | null} */
  promise = null;

  /** @type {InFlightCheck | null} */
  waitingOn = null;
}

// Bound on the wait-chain walk; the chain is at most as long as the number of
// unfinished subproblems, so hitting this means something is badly wrong —
// treat it as a cycle and compute directly rather than wait.
const MAX_WAIT_CHAIN = 100_000;

function waitWouldCycle(target, waiter) {
  let steps = 0;
  for (let node = target; node !== null; node = node.waitingOn) {
    if (node === waiter || (steps += 1) > MAX_WAIT_CHAIN) return true;
  }
  return false;
}

// Monotonic id per resolver instance — part of the decision-memo scope key so
// one caller-provided memo Map can never leak decisions across two resolvers
// (e.g. two tenants with different schemas but identical type/name strings).
let resolverSeq = 0;

class RelationResolver {
  /** @type {RelationSchema} */
  #schema;

  #reader;

  #log;

  #telemetry;

  // Lifecycle hooks (request-level only: beforeRequest/afterRequest/onError)
  // and events — same factories as the engine (src/hooks.js, src/events.js).
  #hooks = createHookRunner(null);

  #events = createEventHub();

  // Swallowed-sink reporter (count + warn once per sink); see src/lifecycle.js.
  #reportSinkFailure = null;

  #hooksTimeoutMs = 0;

  #includeIdentity = true;

  // Decision-memo scoping (see #createSession): caveat outcomes depend on the
  // principal and check-time context, so `check|`/`lr|` memo entries are keyed
  // by identity tokens of the exact principal/context object references. Same
  // reference → same token → full sharing (the engine reuses one principal
  // object across a whole checkResources batch); different references →
  // isolated entries instead of stale reuse.
  #resolverToken = (resolverSeq += 1);

  // Precomputed outer-memo key for this resolver's shared inner map.
  #sharedKey = `@@r${this.#resolverToken}`;

  // One-slot cache for the decisions key: the engine reuses the same
  // principal object (and no context) across every call of a batch, so a
  // reference-equality hit replaces the token lookups and template build.
  #lastPrincipal = undefined;

  #lastContext = undefined;

  #lastDecisionsKey = '';

  /** @type {WeakMap<object, number>} */
  #identityTokens = new WeakMap();

  #identitySeq = 0;

  #limits;

  #subjectType;

  #mapPrincipal = null;

  #mapResource = null;

  #reverseIndex = false;

  /** @type {Map<string, Array<{ subject: object, caveat: object | null }>>} */
  #forwardIndex = new Map();

  /**
   * Built lazily on first reverse-API use (see #ensureReverseStaticIndex):
   * check/list-only deployments — the engine-seam contract — otherwise pay
   * double the index memory for a structure they never read.
   * @type {Map<string, Array<{ resource: { type: string, id: string }, relation: string, caveat: object | null }>> | null}
   */
  #reverseStaticIndex = null;

  // Structural reachability analyses per `${type}#${name}` — instance-scoped
  // and bounded by schema size, so a plain Map (not WeakMap) is the right
  // structure; session memos are request-scoped Maps owned by the caller.
  #reachabilityMemo = new Map();

  // Seeded from the schema's type names at construction: known kinds skip the
  // reserved-char regex on the hot object-form path, and UNKNOWN kinds are
  // never cached — a caller-supplied kind outside the schema is about to fail
  // #assertCheckable anyway, and caching arbitrary strings would let a fuzzing
  // caller grow resolver memory without bound.
  #validKinds = new Set();

  // Argument validators are resolved ONCE here (mirroring Kerberos'
  // constructor-precompiled validators) instead of re-resolving the backend on
  // every public call.
  #checkArgsValidator = null;

  #listArgsValidator = null;

  #lookupSubjectsArgsValidator = null;

  #lookupResourcesArgsValidator = null;

  // O(1) strategy tables over rewrite-node kinds (prototype-less, built once).
  #rewriteEvaluators;

  #subjectCollectors;

  #reachabilityCollectors;

  /**
   * @param {object} options
   */
  constructor(options = {}) {
    const {
      schema,
      tuples,
      cache,
      cacheRetry,
      codec,
      logger,
      telemetry,
      subjectType = 'user',
      mapPrincipal,
      mapResource,
      reverseIndex = false,
      maxDepth,
      maxResults,
      maxConcurrency,
      onTruncated,
      hooks,
      hooksTimeoutMs,
      maxListeners,
      z,
      ajv,
      typebox,
    } = options;

    if (maxConcurrency !== undefined && maxConcurrency !== null) {
      if (typeof maxConcurrency !== 'number' || Number.isNaN(maxConcurrency) || maxConcurrency < 1) {
        throw new KerberosConfigError('Invalid maxConcurrency option — expected a number >= 1');
      }
    }

    if (onTruncated !== undefined && onTruncated !== null && onTruncated !== 'ignore' && onTruncated !== 'throw') {
      throw new KerberosConfigError(`Invalid onTruncated option "${onTruncated}" — expected 'ignore' or 'throw'`);
    }

    // Same contract (and TypeError, like the engine) as the `hooks` option.
    if (hooksTimeoutMs !== undefined && hooksTimeoutMs !== null) {
      if (typeof hooksTimeoutMs !== 'number' || !Number.isFinite(hooksTimeoutMs) || hooksTimeoutMs < 0) {
        throw new KerberosConfigError('Invalid hooksTimeoutMs option — expected a non-negative finite number');
      }
      this.#hooksTimeoutMs = hooksTimeoutMs;
    }
    if (maxListeners !== undefined && maxListeners !== null) {
      if (typeof maxListeners !== 'number' || !Number.isInteger(maxListeners) || maxListeners < 0) {
        throw new KerberosConfigError(
          'Invalid maxListeners option — expected a non-negative integer (0 disables the warning)',
        );
      }
    }

    this.#schema = schema instanceof RelationSchema ? schema : new RelationSchema(schema, { z, ajv, typebox, codec });
    for (const type of this.#schema.definitions.keys()) this.#validKinds.add(type);
    this.#limits = {
      maxDepth: maxDepth ?? DEFAULT_MAX_DEPTH,
      maxResults: maxResults ?? DEFAULT_MAX_RESULTS,
      // 'throw' turns a maxResults truncation of lookupSubjects /
      // lookupResources into a typed error instead of a silently narrowed
      // result — for authorization filtering (query-plan expansion), a loud
      // failure beats missing authorized rows. Default 'ignore' preserves the
      // historical cap-and-return behavior.
      onTruncated: onTruncated ?? 'ignore',
      // Bounds the candidate-verification fan-out of lookupResources (the one
      // wave that scales with tuple volume, not schema size). Infinity =
      // historical unbounded behavior.
      maxConcurrency: Number.isFinite(maxConcurrency) ? maxConcurrency : Infinity,
    };
    this.#reader = createCacheReader(cache, cacheRetry);
    this.#log = createLoggerWriter(logger);
    this.#telemetry = createTelemetryWriter(telemetry);
    // The runner validates the option (TypeError on unknown/non-function
    // hooks, like the engine's — not KerberosRelationsError).
    this.#reportSinkFailure = createSinkFailureReporter({
      telemetry: this.#telemetry,
      prefix: 'Kerberos.js relations',
      labels: SINK_LABELS,
      unaffected: 'resolution is unaffected',
    });
    this.#hooks = createHookRunner(hooks, {
      allowed: RESOLVER_HOOKS,
      onSwallowed: (error) => this.#observabilityFailure(error, 'hooks'),
      timeoutMs: this.#hooksTimeoutMs,
      now: this.#telemetry.enabled ? getNow : null,
      onTiming: (hookName, duration) => this.#telemetry.recordHookDuration(hookName, duration),
    });
    this.#events = createEventHub({
      allowed: RESOLVER_EVENTS,
      maxListeners: maxListeners ?? undefined,
      onLeak: createLeakReporter('Kerberos.js relations'),
      onSwallowed: (error) => this.#observabilityFailure(error, 'events'),
    });
    this.#includeIdentity = telemetry?.includeIdentity !== false;
    this.#subjectType = subjectType;
    if (typeof mapPrincipal === 'function') this.#mapPrincipal = mapPrincipal;
    if (typeof mapResource === 'function') this.#mapResource = mapResource;
    this.#reverseIndex = reverseIndex === true;

    this.#checkArgsValidator = resolveValidationAdapter({
      z,
      ajv,
      typebox,
      buildJson: () => RelationsJsonSchemas.buildCheckArgs(),
      buildTypeBox: (t) => RelationsTypeBoxSchemas.buildCheckArgs(t),
      buildZod: (zed) => RelationsZodSchemas.buildCheckArgs(zed),
    });
    this.#listArgsValidator = resolveValidationAdapter({
      z,
      ajv,
      typebox,
      buildJson: () => RelationsJsonSchemas.buildListArgs(),
      buildTypeBox: (t) => RelationsTypeBoxSchemas.buildListArgs(t),
      buildZod: (zed) => RelationsZodSchemas.buildListArgs(zed),
    });
    this.#lookupSubjectsArgsValidator = resolveValidationAdapter({
      z,
      ajv,
      typebox,
      buildJson: () => RelationsJsonSchemas.buildLookupSubjectsArgs(),
      buildTypeBox: (t) => RelationsTypeBoxSchemas.buildLookupSubjectsArgs(t),
      buildZod: (zed) => RelationsZodSchemas.buildLookupSubjectsArgs(zed),
    });
    this.#lookupResourcesArgsValidator = resolveValidationAdapter({
      z,
      ajv,
      typebox,
      buildJson: () => RelationsJsonSchemas.buildLookupResourcesArgs(),
      buildTypeBox: (t) => RelationsTypeBoxSchemas.buildLookupResourcesArgs(t),
      buildZod: (zed) => RelationsZodSchemas.buildLookupResourcesArgs(zed),
    });

    if (tuples !== undefined && tuples !== null) {
      if (!Array.isArray(tuples)) throw new KerberosConfigError('"tuples" must be an array of relationship tuples');
      for (const raw of tuples) this.#indexStaticTuple(raw);
    }

    // Strategy tables (dispatch on node.kind). Sequential-vs-parallel choices
    // are deliberate per handler: `check` keeps short-circuiting sequential
    // (the first ALLOW/DENY skips the remaining branches AND their cache
    // reads); `collect` needs every branch, so children resolve as one
    // allSettled wave.
    this.#rewriteEvaluators = createDispatch({
      ref: (node, resource, subject, session, depth, frame) =>
        this.#checkInternal(resource, node.name, subject, session, depth - 1, frame),
      union: async (node, resource, subject, session, depth, frame) => {
        for (const child of node.children) {
          if (await this.#evalRewrite(child, resource, subject, session, depth, frame)) return true;
        }
        return false;
      },
      intersection: async (node, resource, subject, session, depth, frame) => {
        for (const child of node.children) {
          if (!(await this.#evalRewrite(child, resource, subject, session, depth, frame))) return false;
        }
        return true;
      },
      exclusion: async (node, resource, subject, session, depth, frame) => {
        // Base first (order-sensitive); an empty base short-circuits.
        if (!(await this.#evalRewrite(node.base, resource, subject, session, depth, frame))) return false;
        for (const subtracted of node.subtract) {
          if (await this.#evalRewrite(subtracted, resource, subject, session, depth, frame)) return false;
        }
        return true;
      },
      arrow: async (node, resource, subject, session, depth, frame) => {
        const entries = await this.#readRelationEntries(resource.type, resource.id, node.via, session);
        // Compile guarantees tupleset entries are direct object refs; a false
        // caveat removes the tuple, shrinking the reached object set.
        const objects = [];
        for (const entry of entries) {
          if (entry.caveat && !this.#evaluateCaveat(entry.caveat, session)) continue;
          objects.push(entry.subject);
        }
        if (node.all) {
          // Intersection arrow (`.all`): every reached object must grant the
          // target; zero reached objects yield false (SpiceDB semantics).
          if (!objects.length) return false;
          for (const object of objects) {
            const matched = await this.#checkInternal(
              { type: object.type, id: object.id },
              node.target,
              subject,
              session,
              depth - 1,
              frame,
            );
            if (!matched) return false;
          }
          return true;
        }
        for (const object of objects) {
          const matched = await this.#checkInternal(
            { type: object.type, id: object.id },
            node.target,
            subject,
            session,
            depth - 1,
            frame,
          );
          if (matched) return true;
        }
        return false;
      },
    });

    this.#subjectCollectors = createDispatch({
      ref: (node, resource, session, depth) => this.#collectSubjectsInternal(resource, node.name, session, depth - 1),
      union: async (node, resource, session, depth) => {
        const waves = [];
        for (const child of node.children) waves.push(this.#collectRewriteSubjects(child, resource, session, depth));
        const collected = await settleAll(waves);
        const result = emptySubjectSet();
        for (const set of collected) unionSubjectSets(result, set);
        return result;
      },
      intersection: async (node, resource, session, depth) => {
        const waves = [];
        for (const child of node.children) waves.push(this.#collectRewriteSubjects(child, resource, session, depth));
        const collected = await settleAll(waves);
        let result = collected[0];
        for (let i = 1; i < collected.length; i++) result = intersectSubjectSets(result, collected[i]);
        return result;
      },
      exclusion: async (node, resource, session, depth) => {
        const waves = [this.#collectRewriteSubjects(node.base, resource, session, depth)];
        for (const subtracted of node.subtract) {
          waves.push(this.#collectRewriteSubjects(subtracted, resource, session, depth));
        }
        const collected = await settleAll(waves);
        // The base may be an object stored in the session memo (`subjects|…`);
        // subtractSubjectSets mutates its target in place, so subtract from a
        // CLONE — otherwise later lookups reusing the memo would read a
        // corrupted base set.
        const result = cloneSubjectSet(collected[0]);
        for (let i = 1; i < collected.length; i++) subtractSubjectSets(result, collected[i]);
        return result;
      },
      arrow: async (node, resource, session, depth) => {
        const entries = await this.#readRelationEntries(resource.type, resource.id, node.via, session);
        const waves = [];
        for (const entry of entries) {
          const object = entry.subject;
          waves.push(
            this.#collectSubjectsInternal({ type: object.type, id: object.id }, node.target, session, depth - 1),
          );
        }
        if (node.all) {
          if (!waves.length) return emptySubjectSet();
          const collected = await settleAll(waves);
          let result = collected[0];
          for (let i = 1; i < collected.length; i++) result = intersectSubjectSets(result, collected[i]);
          return result;
        }
        const collected = await settleAll(waves);
        const result = emptySubjectSet();
        for (const set of collected) unionSubjectSets(result, set);
        return result;
      },
    });

    this.#reachabilityCollectors = createDispatch({
      ref: (node, type, analysis, visited) => this.#collectReachability(type, node.name, analysis, visited),
      union: (node, type, analysis, visited) => {
        for (const child of node.children) this.#collectReachabilityNode(type, child, analysis, visited);
      },
      intersection: (node, type, analysis, visited) => {
        // Candidates from the first branch suffice (a member must be in all);
        // verification filters the superset.
        analysis.needsCheck = true;
        this.#collectReachabilityNode(type, node.children[0], analysis, visited);
      },
      exclusion: (node, type, analysis, visited) => {
        // Only the base produces candidates; subtraction is verification-only.
        analysis.needsCheck = true;
        this.#collectReachabilityNode(type, node.base, analysis, visited);
      },
      arrow: (node, type, analysis) => {
        if (node.all) analysis.needsCheck = true;
        for (const ref of this.#schema.getRelationSubjects(type, node.via)) {
          if (ref.caveat) analysis.needsCheck = true;
          const edgeKey = `${node.via}|${ref.type}|${node.target}`;
          if (!analysis.arrowEdgeKeys.has(edgeKey)) {
            analysis.arrowEdgeKeys.add(edgeKey);
            analysis.arrowEdges.push({ via: node.via, objectType: ref.type, target: node.target });
          }
        }
      },
    });
  }

  get schema() {
    return this.#schema;
  }

  /**
   * Checks whether a subject holds a relation/permission on a resource.
   * Accepts both the engine-contract form (`{ principal, resource, relation }`
   * with objects) and the standalone form (`{ resource: 'type:id', permission,
   * subject: 'type:id', context? }`).
   *
   * @param {Record<string, unknown>} args
   * @param {{ memo?: Map<string, unknown> | null }} [opts]
   * @returns {Promise<boolean>}
   */
  async check(args, opts = {}) {
    // Validation runs INSIDE the instrumented scope so argument errors get an
    // error span and a duration sample too.
    return this.#runInstrumented(
      'RelationsCheck',
      'check',
      async (otel, run) => {
        if (!args || typeof args !== 'object') throw argumentError('check requires an arguments object');
        const validated = this.#parseArgs(this.#checkArgsValidator, 'Invalid check arguments', args);
        const parsed = await this.#beginRun(run, validated, this.#checkArgsValidator, 'Invalid check arguments');

        const name = resolveName(parsed, 'check');
        const resource = this.#normalizeResource(parsed.resource);
        const subject = this.#normalizeSubject(parsed);
        this.#assertCheckable(resource.type, name, 'check');

        const session = this.#createSession(parsed, opts, run);
        const allowed = await this.#checkInternal(
          resource,
          name,
          subject,
          session,
          this.#limits.maxDepth,
          new InFlightCheck(),
        );
        this.#telemetry.recordRelationCheck(allowed);
        this.#emitRelationChecked(run, resource, name, subject, allowed);
        this.#setSpanAttributes(otel, resource.type, name, {
          'kerberos.allowed': allowed,
          subjectKey: subjectToString(subject),
          resourceId: resource.id,
        });
        return allowed;
      },
      opts?.callId ?? null,
    );
  }

  /**
   * Resolves which of the requested relations/permissions the subject holds
   * on the resource. Sequential on purpose: the shared session memo lets
   * later names reuse the subproblems (and cache reads) of earlier ones.
   *
   * @param {Record<string, unknown>} args
   * @param {{ memo?: Map<string, unknown> | null }} [opts]
   * @returns {Promise<Set<string>>}
   */
  async list(args, opts = {}) {
    return this.#runInstrumented(
      'RelationsList',
      'list',
      async (otel, run) => {
        if (!args || typeof args !== 'object') throw argumentError('list requires an arguments object');
        const validated = this.#parseArgs(this.#listArgsValidator, 'Invalid list arguments', args);
        const parsed = await this.#beginRun(run, validated, this.#listArgsValidator, 'Invalid list arguments');
        const names = parsed.relations;
        if (!Array.isArray(names) || !names.length) {
          throw argumentError('list requires a non-empty "relations" array');
        }

        const resource = this.#normalizeResource(parsed.resource);
        const subject = this.#normalizeSubject(parsed);
        for (const name of names) this.#assertCheckable(resource.type, name, 'list');

        const session = this.#createSession(parsed, opts, run);
        const granted = new Set();
        const root = new InFlightCheck();
        for (const name of names) {
          const allowed = await this.#checkInternal(resource, name, subject, session, this.#limits.maxDepth, root);
          this.#telemetry.recordRelationCheck(allowed);
          this.#emitRelationChecked(run, resource, name, subject, allowed);
          if (allowed) granted.add(name);
        }
        this.#setSpanAttributes(otel, resource.type, null, {
          'kerberos.relations.requested': names.length,
          'kerberos.relations.granted': granted.size,
          subjectKey: subjectToString(subject),
          resourceId: resource.id,
        });
        return granted;
      },
      opts?.callId ?? null,
    );
  }

  /**
   * "Who can access `resource#permission`?" — expands the permission tree to
   * terminal subjects (auto-recursive through groups). Wildcards come back as
   * `'type:*'` strings, or `{ subject: 'type:*', exclusions: [...] }` under
   * exclusions.
   *
   * @param {Record<string, unknown>} args
   * @param {{ memo?: Map<string, unknown> | null }} [opts]
   * @returns {Promise<Array<string | { subject: string, exclusions: string[] }>>}
   */
  async lookupSubjects(args, opts = {}) {
    return this.#runInstrumented(
      'RelationsLookupSubjects',
      'lookupSubjects',
      async (otel, run) => {
        if (!args || typeof args !== 'object') {
          throw argumentError('lookupSubjects requires an arguments object');
        }
        const validated = this.#parseArgs(this.#lookupSubjectsArgsValidator, 'Invalid lookupSubjects arguments', args);
        const parsed = await this.#beginRun(
          run,
          validated,
          this.#lookupSubjectsArgsValidator,
          'Invalid lookupSubjects arguments',
        );

        const name = resolveName(parsed, 'lookupSubjects');
        const resource = this.#normalizeResource(parsed.resource);
        this.#assertCheckable(resource.type, name, 'lookupSubjects');

        const session = this.#createSession(parsed, opts, run);
        const collected = await this.#collectSubjectsInternal(resource, name, session, this.#limits.maxDepth);

        const subjectTypeFilter = typeof parsed.subjectType === 'string' ? parsed.subjectType : null;
        const results = [];
        for (const [type, ids] of collected.concrete) {
          if (subjectTypeFilter && type !== subjectTypeFilter) continue;
          const exclusions = collected.wildcards.get(type);
          for (const id of ids) {
            // A concrete subject already covered by an unexcluded wildcard of
            // the same type is redundant in the result.
            if (exclusions !== undefined && !exclusions.has(id)) continue;
            results.push(`${type}:${id}`);
          }
        }
        for (const [type, exclusions] of collected.wildcards) {
          if (subjectTypeFilter && type !== subjectTypeFilter) continue;
          if (exclusions.size) {
            const excluded = [];
            for (const id of exclusions) excluded.push(`${type}:${id}`);
            excluded.sort();
            results.push({ subject: `${type}:*`, exclusions: excluded });
          } else {
            results.push(`${type}:*`);
          }
        }
        results.sort(compareSubjectResults);
        const truncated = results.length > this.#limits.maxResults;
        const limited = truncated ? results.slice(0, this.#limits.maxResults) : results;
        this.#setSpanAttributes(otel, resource.type, name, {
          'kerberos.result.count': limited.length,
          'kerberos.result.truncated': truncated,
          resourceId: resource.id,
        });
        if (truncated) this.#assertNotTruncated('lookupSubjects', results.length);
        return limited;
      },
      opts?.callId ?? null,
    );
  }

  /**
   * "Which resources of `resourceType` can the subject access?" — reachability
   * entrypoints over the reverse index plus candidate verification for
   * intersection/exclusion/caveat paths (SpiceDB's LookupResources2 pattern).
   *
   * @param {Record<string, unknown>} args
   * @param {{ memo?: Map<string, unknown> | null }} [opts]
   * @returns {Promise<string[]>}
   */
  async lookupResources(args, opts = {}) {
    return this.#runInstrumented(
      'RelationsLookupResources',
      'lookupResources',
      async (otel, run) => {
        if (!args || typeof args !== 'object') {
          throw argumentError('lookupResources requires an arguments object');
        }
        const validated = this.#parseArgs(
          this.#lookupResourcesArgsValidator,
          'Invalid lookupResources arguments',
          args,
        );
        const parsed = await this.#beginRun(
          run,
          validated,
          this.#lookupResourcesArgsValidator,
          'Invalid lookupResources arguments',
        );

        const name = resolveName(parsed, 'lookupResources');
        const subject = this.#normalizeSubject(parsed);
        const resourceType = parsed.resourceType;
        this.#assertCheckable(resourceType, name, 'lookupResources');

        // Cache-backed tuples make the static reverse index incomplete: the
        // backend must opt in by maintaining `rel:rev:<subject>` documents.
        if (this.#reader.enabled && !this.#reverseIndex) {
          throw new KerberosRelationsError(
            'lookupResources over cache-backed tuples requires reverseIndex: true and backend-maintained "rel:rev:<subject>" reverse documents',
            { code: 'ALX_ERR_REVERSE_INDEX' },
          );
        }

        const session = this.#createSession(parsed, opts, run);
        const ids = await this.#lookupResourcesInternal(subject, resourceType, name, session, this.#limits.maxDepth);
        const sortedIds = [...ids].sort();
        const truncated = sortedIds.length > this.#limits.maxResults;
        const limitedIds = truncated ? sortedIds.slice(0, this.#limits.maxResults) : sortedIds;
        const results = [];
        for (const id of limitedIds) results.push(`${resourceType}:${id}`);
        this.#setSpanAttributes(otel, resourceType, name, {
          'kerberos.result.count': results.length,
          'kerberos.result.truncated': truncated,
          subjectKey: subjectToString(subject),
        });
        if (truncated) this.#assertNotTruncated('lookupResources', sortedIds.length);
        return results;
      },
      opts?.callId ?? null,
    );
  }

  // -------------------------------------------------------------------------
  // Telemetry plumbing — every call is guarded; a broken tracer/meter must
  // never affect resolution, and with telemetry disabled the public methods
  // run the handler directly (zero instrumentation overhead).
  // -------------------------------------------------------------------------

  #runInstrumented(reqKind, kind, handler, callId = null) {
    // Nothing observing: run the handler directly — no span, no `run` record,
    // no async wrapper (the handler receives `run: null`). `events.active` is
    // derived from live subscriptions, so unsubscribing restores this path.
    if (!this.#telemetry.enabled && !this.#hooks.enabled && !this.#events.active) return handler(null, null);

    const startedAt = getNow();
    // callId (from opts, e.g. the engine's kerberosCallId through the
    // relations seam) joins resolver spans/hooks/events to the authorization
    // decision they served even when span parent-child nesting is
    // unavailable; standalone calls get a generated one so all three agree.
    const run = createRun({ kind, callId: callId ?? generateCallId() });
    return this.#telemetry.withRequestSpan(reqKind, run.callId, null, async (otel) => {
      try {
        emitRequestStart(this.#events, runFields, run);
        const result = await handler(otel, run);
        // Success-path afterRequest inside the try: its KerberosHookError
        // takes the same path as any other failure (no `onError` option
        // here — it always propagates).
        if (run.ctx !== null) await finishRun(run, this.#hooks, getNow() - startedAt, null, false);
        return result;
      } catch (error) {
        run.error = error;
        this.#telemetry.recordError(otel, error);
        emitRequestError(this.#events, runFields, run, error);
        // Pairing invariant (see the engine): onError + afterRequest run
        // exactly once after beforeRequest, both swallowed.
        if (run.ctx !== null && !run.afterFired) {
          await this.#hooks.onError(error, run.ctx);
          await finishRun(run, this.#hooks, getNow() - startedAt, error, false);
        }
        throw error;
      } finally {
        const duration = getNow() - startedAt;
        this.#telemetry.endRequest(otel, reqKind, duration);
        emitRequestEnd(this.#events, runFields, run, duration);
      }
    });
  }

  // Called by each public method right after its argument validation and
  // BEFORE normalization: runs beforeRequest (hooks enabled) and applies an
  // enrichment — a returned replacement is re-validated with the method's
  // validator and becomes what the method resolves; an invalid replacement is
  // the hook's failure (KerberosHookError, always propagates here). Resolves
  // to the arguments to use; a no-op on the fast path (`run === null`).
  async #beginRun(run, args, validator, label) {
    if (run === null || !this.#hooks.enabled) return args;
    run.args = args;
    const replacement = await beginRun(run, this.#hooks, { kind: run.kind, callId: run.callId });
    // Only a plain object is a replacement; every other return value (the
    // number a `metrics.increment()` arrow returns, a boolean, null…) keeps the
    // request — expression-bodied arrows must stay safe to use as hooks.
    if (replacement === null || typeof replacement !== 'object' || Array.isArray(replacement)) return args;
    let enriched;
    try {
      enriched = this.#parseArgs(validator, label, replacement);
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

  #emitRelationChecked(run, resource, name, subject, allowed) {
    if (run === null || !this.#events.wants('relation:checked')) return;
    const payload = runFields(run);
    payload.resource = { kind: resource.type, id: resource.id };
    payload.relation = name;
    payload.subject = subjectToString(subject);
    payload.allowed = allowed;
    if (run.enriched) payload.enriched = true;
    this.#events.emit('relation:checked', payload);
  }

  // Cache-read observability: the kerberos.cache.requests counter (kind
  // 'relation') plus the cache:* event, correlated through the session's
  // callId (the engine's kerberosCallId when called through the seam).
  #recordCacheResult(session, key, result, error) {
    this.#telemetry.recordCacheRequest(result, CACHE_KIND_RELATION);
    if (!this.#events.wants(CACHE_EVENTS[result])) return;
    const payload = { key, kind: CACHE_KIND_RELATION, callId: session?.callId ?? null };
    if (error !== undefined) withErrorFields(payload, error);
    this.#events.emit(CACHE_EVENTS[result], payload);
  }

  // Swallowed sink failures stay swallowed but must not be invisible: count
  // them on the telemetry channel and warn once per sink (same contract as
  // the engine's #observabilityFailure, one implementation in src/lifecycle.js).
  #observabilityFailure(sinkError, sink) {
    this.#reportSinkFailure(sinkError, sink);
  }

  // ---------------------------------------------------------------------------
  // Events façade (see src/events.js) — chainable, no public `emit`.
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

  // `subjectKey`/`resourceId` are identity attributes, gated on the same
  // `includeIdentity` flag as the engine writer; the rest is applied as-is.
  #setSpanAttributes(otel, resourceKind, name, attributes) {
    const span = otel?.span;
    if (!span) return;
    try {
      span.setAttribute?.('kerberos.resource.kind', resourceKind);
      if (name) span.setAttribute?.('kerberos.relations.name', name);
      for (const key of Object.keys(attributes)) {
        if (key === 'subjectKey' || key === 'resourceId') continue;
        span.setAttribute?.(key, attributes[key]);
      }
      if (this.#includeIdentity) {
        if (attributes.subjectKey) span.setAttribute?.('kerberos.relations.subject', attributes.subjectKey);
        if (attributes.resourceId) span.setAttribute?.('kerberos.resource.id', attributes.resourceId);
      }
    } catch {
      // Telemetry must never break resolution.
    }
  }

  // -------------------------------------------------------------------------
  // Argument normalization
  // -------------------------------------------------------------------------

  #parseArgs(validator, label, args) {
    if (!validator) return args;
    try {
      return validator.parse(args);
    } catch (error) {
      const refusal = toValidationError(error);
      throw new KerberosRelationsError(`${label}: ${refusal.message}`, {
        code: 'ALX_ERR_INVALID_ARGUMENT',
        cause: refusal.cause ?? refusal,
        details: refusal.details,
      });
    }
  }

  // Object-form resources bypass the string-reference grammar, so their parts
  // are checked here: a `#`/`:` inside an id (or reserved chars in a kind)
  // would make memo keys ambiguous.
  #checkedObjectRef(ref, label) {
    if (!this.#validKinds.has(ref.type)) {
      if (RESERVED_REF_CHARS.test(ref.type)) {
        throw argumentError(
          `Invalid ${label} kind "${ref.type}" — kinds must not contain whitespace, ":", "#", "@", "*" or "|"`,
        );
      }
      // Deliberately NOT cached — see the #validKinds field comment.
    }
    const id = ref.id;
    if (id.indexOf(':') !== -1 || id.indexOf('#') !== -1) {
      throw argumentError(`Invalid ${label} id "${id}" — ids must not contain ":" or "#"`);
    }
    return ref;
  }

  #normalizeResource(input) {
    if (typeof input === 'string') return this.#checkedObjectRef(parseObjectRef(input, 'resource'), 'resource');
    if (input && typeof input === 'object') {
      if (this.#mapResource) {
        return this.#checkedObjectRef(parseObjectRef(this.#mapResource(input), 'resource'), 'resource');
      }
      if (typeof input.kind === 'string' && typeof input.id === 'string') {
        return this.#checkedObjectRef({ type: input.kind, id: input.id }, 'resource');
      }
      if (typeof input.type === 'string' && typeof input.id === 'string') {
        return this.#checkedObjectRef({ type: input.type, id: input.id }, 'resource');
      }
    }
    throw argumentError('A resource is required — pass a "type:id" string or a { kind, id } object');
  }

  #normalizeSubject(args) {
    if (typeof args.subject === 'string') return parseSubjectRef(args.subject);
    if (args.principal && typeof args.principal === 'object') {
      if (this.#mapPrincipal) return parseSubjectRef(this.#mapPrincipal(args.principal));
      if (typeof args.principal.id === 'string') {
        const id = args.principal.id;
        // Reference-grammar characters in a principal id would make memo keys
        // ambiguous, and a literal '*' id would silently match wildcard
        // tuples — reject instead of guessing.
        if (id === SUBJECT_WILDCARD_ID || id.indexOf(':') !== -1 || id.indexOf('#') !== -1) {
          throw argumentError(`Invalid principal id "${id}" — ids must not be "*" or contain ":" / "#"`);
        }
        return { type: this.#subjectType, id, relation: null };
      }
    }
    throw argumentError('A subject is required — pass a "subject" string or a "principal" object');
  }

  #assertCheckable(resourceType, name, label) {
    if (!this.#schema.isCheckable(resourceType, name)) {
      throw argumentError(`${label}: "${name}" is not a relation or permission of "${resourceType}"`);
    }
  }

  // With onTruncated: 'throw', a capped reverse lookup fails loudly instead of
  // returning a silently narrowed result (which downstream query-plan
  // expansion would bake into an incomplete id filter, dropping authorized
  // rows). Called after the span attributes are set so traces still record the
  // truncation either way.
  #assertNotTruncated(label, totalCount) {
    if (this.#limits.onTruncated !== 'throw') return;
    throw new KerberosRelationsError(
      `${label}: result truncated to maxResults=${this.#limits.maxResults} (found ${totalCount}); ` +
        'raise maxResults or handle truncation explicitly',
      { code: 'ALX_ERR_RELATION_TRUNCATED' },
    );
  }

  #identityToken(value) {
    if (!value) return 0;
    let token = this.#identityTokens.get(value);
    if (!token) {
      token = this.#identitySeq += 1;
      this.#identityTokens.set(value, token);
    }
    return token;
  }

  // The caller-provided memo is a two-level structure: the outer Map is keyed
  // by SCOPE strings (resolved once per session, never per subproblem) and
  // holds inner Maps with short unscoped keys.
  //
  // - `session.shared` (scope = resolver token) holds IO reads and
  //   caveat-independent walks (`doc|`/`rev|`/`closure|`/`subjects|`): one
  //   memo Map shared with a DIFFERENT resolver instance can never leak its
  //   documents.
  // - `session.decisions` (scope = resolver + principal/context identity
  //   tokens) holds `check|`/`lr|` results, whose caveat outcomes depend on
  //   the principal and check-time context.
  //
  // Same object references → same identity tokens → full sharing (the engine
  // reuses one principal object and one memo across a whole checkResources
  // batch); different references → isolated inner Maps instead of stale reuse.
  #createSession(args, opts, run = null) {
    const principal = args.principal && typeof args.principal === 'object' ? args.principal : null;
    const context = args.context && typeof args.context === 'object' ? args.context : null;
    // Correlation id for cache:* events raised during this call (the run's
    // resolved id, or the caller's when the fast path skipped the run record).
    const callId = run !== null ? run.callId : (opts?.callId ?? null);

    const memo = opts?.memo;
    if (!(memo instanceof Map)) {
      // Private session (no caller-provided memo): nothing can be shared
      // across calls, so skip the scope bookkeeping entirely — hot path for
      // standalone one-shot checks. One Map serves both roles: the namespaced
      // key prefixes (`check|`/`doc|`/...) already keep entries apart, and a
      // private session has exactly one resolver/principal/context.
      const single = new Map();
      return { shared: single, decisions: single, principal, context, callId, sharesWork: false };
    }

    let shared = memo.get(this.#sharedKey);
    if (!shared) {
      shared = new Map();
      memo.set(this.#sharedKey, shared);
    }

    let decisionsKey;
    if (principal === this.#lastPrincipal && context === this.#lastContext) {
      decisionsKey = this.#lastDecisionsKey;
    } else {
      decisionsKey = `${this.#sharedKey}:p${this.#identityToken(principal)}:c${this.#identityToken(context)}`;
      this.#lastPrincipal = principal;
      this.#lastContext = context;
      this.#lastDecisionsKey = decisionsKey;
    }
    let decisions = memo.get(decisionsKey);
    if (!decisions) {
      decisions = new Map();
      memo.set(decisionsKey, decisions);
    }

    // A caller memo may be shared by concurrent calls (a checkResources batch).
    return { shared, decisions, principal, context, callId, sharesWork: true };
  }

  // -------------------------------------------------------------------------
  // Diagnostics (fail-open logging; early return avoids the timestamp/object
  // allocations entirely when no logger is configured)
  // -------------------------------------------------------------------------

  #logDebug(entry, message) {
    if (!this.#log.enabled) return;
    try {
      this.#log.debug({ timestamp: new Date().toISOString(), ...entry }, message);
    } catch (sinkError) {
      // Diagnostics must never affect resolution.
      this.#observabilityFailure(sinkError, 'logger');
    }
  }

  #logError(entry, message) {
    if (!this.#log.enabled) return;
    try {
      this.#log.error({ timestamp: new Date().toISOString(), ...entry }, message);
    } catch (sinkError) {
      // Diagnostics must never affect resolution.
      this.#observabilityFailure(sinkError, 'logger');
    }
  }

  // -------------------------------------------------------------------------
  // Tuple storage — static indexes + cache-backed documents
  // -------------------------------------------------------------------------

  #indexStaticTuple(raw) {
    const tuple = parseTuple(raw);
    const admission = this.#schema.getRelationAdmission(tuple.resource.type, tuple.relation);
    if (!admission) {
      throw tupleError(`Invalid tuple — "${tuple.relation}" is not a relation of "${tuple.resource.type}"`);
    }
    if (!admission.has(subjectAdmissionKey(tuple.subject, tuple.caveat))) {
      throw tupleError(
        `Invalid tuple — subject "${subjectToString(tuple.subject)}"${tuple.caveat ? ` with caveat "${tuple.caveat.name}"` : ''} is not allowed on "${tuple.resource.type}#${tuple.relation}"`,
      );
    }

    const forwardKey = `${tuple.resource.type}:${tuple.resource.id}#${tuple.relation}`;
    let entries = this.#forwardIndex.get(forwardKey);
    if (!entries) {
      entries = [];
      this.#forwardIndex.set(forwardKey, entries);
    }
    entries.push({ subject: tuple.subject, caveat: tuple.caveat });
  }

  // One O(n) pass over the forward index reconstructs the reverse view — all
  // inputs are retained there, and the key format `type:id#relation` parses
  // back unambiguously (types cannot contain ':', ids cannot contain '#').
  // Reverse-set consumers are order-insensitive (results are set-built and
  // sorted at the API boundary).
  #ensureReverseStaticIndex() {
    if (this.#reverseStaticIndex) return this.#reverseStaticIndex;
    const index = new Map();
    for (const [forwardKey, entries] of this.#forwardIndex) {
      const typeEnd = forwardKey.indexOf(':');
      const relationStart = forwardKey.indexOf('#', typeEnd + 1);
      const resource = { type: forwardKey.slice(0, typeEnd), id: forwardKey.slice(typeEnd + 1, relationStart) };
      const relation = forwardKey.slice(relationStart + 1);
      for (const entry of entries) {
        const reverseKey = subjectToString(entry.subject);
        let reverseEntries = index.get(reverseKey);
        if (!reverseEntries) {
          reverseEntries = [];
          index.set(reverseKey, reverseEntries);
        }
        reverseEntries.push({ resource, relation, caveat: entry.caveat });
      }
    }
    this.#reverseStaticIndex = index;
    return index;
  }

  async #readCachedEntries(type, id, relation, session) {
    const key = `rel:${type}:${id}:${relation}`;
    let value;
    try {
      // A transient backend failure surfaces as KerberosCacheError (after the
      // reader's retry loop) and propagates to the caller.
      value = await this.#reader.get(key);
    } catch (error) {
      this.#recordCacheResult(session, key, 'error', error);
      throw error;
    }
    if (value === undefined || value === null) {
      this.#recordCacheResult(session, key, 'miss');
      return EMPTY_ENTRIES;
    }

    try {
      const doc = typeof value === 'string' ? JSON.parse(value) : value;
      if (!Array.isArray(doc)) {
        throw tupleError('relation document must be a JSON array of subject entries');
      }
      const admission = this.#schema.getRelationAdmission(type, relation);
      const entries = [];
      for (const raw of doc) {
        const entry = parseDocumentEntry(raw);
        // Entries the schema does not admit are data problems, not crashes:
        // skip them fail-closed and leave a trace for the operator.
        if (!admission.has(subjectAdmissionKey(entry.subject, entry.caveat))) {
          this.#logDebug(
            { event: 'Relations.entrySkipped', key },
            `Kerberos.js relations: skipped subject entry not allowed by schema on "${type}#${relation}"`,
          );
          continue;
        }
        entries.push(entry);
      }
      this.#recordCacheResult(session, key, 'hit');
      return entries;
    } catch (error) {
      // A corrupt document THROWS (typed) instead of resolving as empty: in
      // the subtract position of an exclusion an "empty" read would silently
      // WIDEN access (a real editor gains read_only when the editor document
      // fails to parse). Errors are never read as an answer — they propagate
      // per the engine's onError semantics. Genuine absence (miss) stays empty.
      const codecError = new KerberosCodecError(`Corrupt relation document for "${key}": ${error.message}`, {
        cause: error,
      });
      this.#recordCacheResult(session, key, 'error', codecError);
      this.#logError(
        { event: 'Relations.corruptDocument', key, errorMessage: error.message },
        `Kerberos.js relations: corrupt relation document for "${key}"`,
      );
      throw codecError;
    }
  }

  // Singleflight memoization for the session's shared read map. Stores the
  // read PROMISE (not the value) so identical reads that start before the first
  // settles coalesce. On rejection the entry is EVICTED (if it is still the
  // stored promise) so a transient backend failure does not poison the subtree
  // for the memo's lifetime — callers the README invites to reuse one memo
  // across calls would otherwise keep re-throwing the stale error after the
  // backend recovered. The eviction `.catch` keeps the rejection handled on its
  // own branch; the returned promise still rejects for the awaiting caller.
  #memoizeShared(session, key, factory) {
    const existing = session.shared.get(key);
    if (existing) return existing;
    const promise = factory();
    session.shared.set(key, promise);
    promise.catch(() => {
      if (session.shared.get(key) === promise) session.shared.delete(key);
    });
    return promise;
  }

  // Doc-level fallback mirrors policy resolution: a static key wins and the
  // cache is only consulted on a full static miss — sources for the SAME
  // (resource, relation) key are never merged.
  //
  // Uses the singleflight memo (see #memoizeShared): static/empty reads resolve
  // and stay memoized; a cache read that rejects evicts itself. (Check
  // subproblems share in-flight work too, through InFlightCheck records and
  // their cycle-safe wait chains.)
  #readRelationEntries(type, id, relation, session) {
    const docKey = `doc|${type}:${id}#${relation}`;
    return this.#memoizeShared(session, docKey, () => {
      const staticEntries = this.#forwardIndex.get(`${type}:${id}#${relation}`);
      if (staticEntries) return Promise.resolve(staticEntries);
      return this.#reader.enabled ? this.#readCachedEntries(type, id, relation, session) : EMPTY_ENTRIES_PROMISE;
    });
  }

  async #loadReverseEntries(subjectKey, session) {
    const staticEntries = this.#ensureReverseStaticIndex().get(subjectKey) ?? EMPTY_ENTRIES;
    if (!this.#reader.enabled || !this.#reverseIndex) return staticEntries;

    // Reverse documents are keyed by the canonical subject string; unlike the
    // forward direction, static and cached entries are UNIONED — a subject can
    // legitimately appear in both static tuples and backend-maintained docs.
    const key = `rel:rev:${subjectKey}`;
    let value;
    try {
      value = await this.#reader.get(key);
    } catch (error) {
      this.#recordCacheResult(session, key, 'error', error);
      throw error;
    }
    if (value === undefined || value === null) {
      this.#recordCacheResult(session, key, 'miss');
      return staticEntries;
    }

    try {
      const doc = typeof value === 'string' ? JSON.parse(value) : value;
      if (!Array.isArray(doc)) {
        throw tupleError('reverse document must be a JSON array of entries');
      }
      const entries = staticEntries.length ? [] : null;
      const parsed = [];
      for (const raw of doc) {
        const entry = parseReverseEntry(raw);
        // A reverse entry pointing at a name that is not a relation of the
        // resource type is a data problem — skip it fail-closed.
        if (!this.#schema.getRelationSubjects(entry.resource.type, entry.relation)) {
          this.#logDebug(
            { event: 'Relations.entrySkipped', key },
            `Kerberos.js relations: skipped reverse entry with unknown relation "${entry.resource.type}#${entry.relation}"`,
          );
          continue;
        }
        parsed.push(entry);
      }
      this.#recordCacheResult(session, key, 'hit');
      if (!staticEntries.length) return parsed;
      for (const entry of staticEntries) entries.push(entry);
      for (const entry of parsed) entries.push(entry);
      return entries;
    } catch (error) {
      // Same rule as forward documents: corrupt data throws instead of
      // silently narrowing the reverse index (which would drop candidates).
      const codecError = new KerberosCodecError(`Corrupt reverse document for "${key}": ${error.message}`, {
        cause: error,
      });
      this.#recordCacheResult(session, key, 'error', codecError);
      this.#logError(
        { event: 'Relations.corruptDocument', key, errorMessage: error.message },
        `Kerberos.js relations: corrupt reverse document for "${key}"`,
      );
      throw codecError;
    }
  }

  // Promise-memoized like forward documents (reverse reads never recurse).
  #readReverseEntries(subjectKey, session) {
    return this.#memoizeShared(session, `rev|${subjectKey}`, () => this.#loadReverseEntries(subjectKey, session));
  }

  // -------------------------------------------------------------------------
  // Caveats — conditions see `{ P, ctx }`, deliberately NOT the resource:
  // SpiceDB caveats only receive context, and keeping R out of scope is what
  // makes memoized subproblems safely shareable across a batch of resources.
  // Written (tuple) context takes precedence over check-time context.
  // -------------------------------------------------------------------------

  #evaluateCaveat(caveat, session) {
    const condition = this.#schema.getCaveat(caveat.name);
    if (!condition) return false;

    // The condition always receives a COPY (or the shared frozen empty
    // object): a mutating raw-function caveat must never poison the stored
    // tuple context or the caller's context object.
    const written = caveat.context;
    const checkTime = session.context;
    let ctx;
    if (written && checkTime) ctx = { ...checkTime, ...written };
    else if (written) ctx = { ...written };
    else if (checkTime) ctx = { ...checkTime };
    else ctx = EMPTY_CONTEXT;

    try {
      return condition.isFulfilled({ P: session.principal, ctx, context: ctx }) === true;
    } catch (error) {
      // A THROWING caveat is an evaluation error, not a "no" — treating it as
      // not-matched would widen access in exclusion subtract positions. It
      // propagates (typed) per the engine's onError semantics; a caveat that
      // EVALUATES to false still simply does not match.
      this.#logError(
        { event: 'Relations.caveatError', caveat: caveat.name, errorMessage: error.message },
        `Kerberos.js relations: caveat "${caveat.name}" threw during evaluation`,
      );
      throw new KerberosRelationsError(`Caveat "${caveat.name}" threw during evaluation: ${messageOf(error)}`, {
        code: 'ALX_ERR_CAVEAT_FAILED',
        cause: error,
      });
    }
  }

  // -------------------------------------------------------------------------
  // Check engine
  // -------------------------------------------------------------------------

  // Single pass over the document: terminal matches (exact subjects,
  // including userset subjects, and type-wide wildcards) resolve immediately
  // and stay ahead of recursion; userset entries are gathered and redispatched
  // only after every cheap terminal candidate has been ruled out.
  async #checkDirect(resource, relation, subject, session, depth, frame) {
    const entries = await this.#readRelationEntries(resource.type, resource.id, relation, session);

    let usersets = null;
    for (const entry of entries) {
      const es = entry.subject;
      const exact = es.type === subject.type && es.id === subject.id && es.relation === subject.relation;
      const wildcard =
        es.relation === null && es.id === SUBJECT_WILDCARD_ID && subject.relation === null && es.type === subject.type;
      if (exact || wildcard) {
        if (!entry.caveat || this.#evaluateCaveat(entry.caveat, session)) return true;
        continue;
      }
      if (es.relation !== null) (usersets ??= []).push(entry);
    }

    if (usersets) {
      // Sequential on purpose: the first match wins, so parallel redispatch
      // would only waste cache reads. A caveat on the userset tuple gates the
      // whole traversal.
      for (const entry of usersets) {
        if (entry.caveat && !this.#evaluateCaveat(entry.caveat, session)) continue;
        const es = entry.subject;
        const matched = await this.#checkInternal(
          { type: es.type, id: es.id },
          es.relation,
          subject,
          session,
          depth - 1,
          frame,
        );
        if (matched) return true;
      }
    }

    return false;
  }

  #evalRewrite(node, resource, subject, session, depth, frame) {
    const evaluator = this.#rewriteEvaluators[node.kind];
    if (!evaluator) throw new KerberosRelationsError(`Unsupported rewrite node "${node.kind}"`);
    return evaluator(node, resource, subject, session, depth, frame);
  }

  // `frame` is the caller's record (see InFlightCheck): the computation that is
  // about to wait for this subproblem.
  async #checkInternal(resource, name, subject, session, depth, frame) {
    if (depth <= 0) {
      throw depthError(
        `Relation check exceeded the maximum depth of ${this.#limits.maxDepth} — the relationship graph is recursive or too deep`,
      );
    }

    // Identity: a userset subject trivially contains itself.
    if (subject.relation === name && subject.type === resource.type && subject.id === resource.id) return true;

    // Decisions live in the principal/context-scoped inner map (see
    // #createSession): caveat outcomes depend on them, so a shared memo must
    // never replay a decision computed under a different principal or context.
    const key = `check|${resource.type}:${resource.id}#${name}@${subjectToString(subject)}`;
    const known = session.decisions.get(key);
    if (known === true || known === false) return known;

    // A session no other computation can see (a standalone check or list
    // without a caller memo) is one sequential walk: nothing to share, so
    // only completed values are memoized.
    if (!session.sharesWork) {
      const result = await this.#evaluateCheck(resource, name, subject, session, depth, null);
      session.decisions.set(key, result);
      return result;
    }

    frame ??= new InFlightCheck();
    let registerKey = key;
    if (known instanceof InFlightCheck) {
      if (!waitWouldCycle(known, frame)) {
        frame.waitingOn = known;
        try {
          return await known.promise;
        } catch {
          // Another computation's failure (its depth budget, a cache error)
          // is not an answer for this one: compute it with our own budget,
          // exactly as if the work had never been shared.
        } finally {
          frame.waitingOn = null;
        }
      }
      // Waiting would close a cycle (or the shared attempt failed): compute
      // directly, without registering — the pre-sharing behaviour.
      registerKey = null;
    }

    const record = new InFlightCheck();
    frame.waitingOn = record;
    if (registerKey !== null) session.decisions.set(registerKey, record);
    // Assigned before any other computation can run (the evaluation returns
    // its promise at its first await), so no one ever sees a null promise.
    record.promise = this.#evaluateCheck(resource, name, subject, session, depth, record);
    try {
      const result = await record.promise;
      if (registerKey !== null) session.decisions.set(registerKey, result);
      return result;
    } catch (error) {
      if (registerKey !== null && session.decisions.get(registerKey) === record) session.decisions.delete(registerKey);
      throw error;
    } finally {
      frame.waitingOn = null;
    }
  }

  #evaluateCheck(resource, name, subject, session, depth, frame) {
    if (this.#schema.getRelationSubjects(resource.type, name)) {
      return this.#checkDirect(resource, name, subject, session, depth, frame);
    }
    const node = this.#schema.getPermissionNode(resource.type, name);
    // A type or name outside the schema simply resolves to no access.
    return node ? this.#evalRewrite(node, resource, subject, session, depth, frame) : Promise.resolve(false);
  }

  // -------------------------------------------------------------------------
  // Reachability analysis (structural, memoized per resolver; the memo entry
  // is seeded before the walk so recursive schemas converge) — which
  // relations ON the type can contribute candidates, which arrows jump to
  // other objects, and whether candidates must be re-verified with check()
  // (intersections, exclusions, `.all` arrows or caveated refs on the path —
  // SpiceDB's "optimized vs full entrypoints" distinction).
  // -------------------------------------------------------------------------

  #collectReachabilityNode(type, node, analysis, visited) {
    const collector = this.#reachabilityCollectors[node.kind];
    if (!collector) throw new KerberosRelationsError(`Unsupported rewrite node "${node.kind}"`);
    collector(node, type, analysis, visited);
  }

  #collectReachability(type, name, analysis, visited) {
    const visitKey = `${type}#${name}`;
    if (visited.has(visitKey)) return;
    visited.add(visitKey);

    const refs = this.#schema.getRelationSubjects(type, name);
    if (refs) {
      analysis.entryRelations.add(name);
      for (const ref of refs) if (ref.caveat) analysis.needsCheck = true;
      return;
    }
    const node = this.#schema.getPermissionNode(type, name);
    if (node) this.#collectReachabilityNode(type, node, analysis, visited);
  }

  #analyzeReachability(type, name) {
    const key = `${type}#${name}`;
    let analysis = this.#reachabilityMemo.get(key);
    if (!analysis) {
      analysis = { entryRelations: new Set(), arrowEdges: [], arrowEdgeKeys: new Set(), needsCheck: false };
      this.#reachabilityMemo.set(key, analysis);
      this.#collectReachability(type, name, analysis, new Set());
    }
    return analysis;
  }

  // -------------------------------------------------------------------------
  // Reverse lookups
  // -------------------------------------------------------------------------

  // The membership closure of a subject: every userset (`type:id#relation`)
  // the subject transitively belongs to via direct tuples, plus the type-wide
  // wildcard key. BFS proceeds level by level with each level's reverse reads
  // fired as one settled wave (reads are independent and all needed).
  // `caveated` reports whether any traversed tuple carried a caveat —
  // candidates found through it must then be verified with check().
  #subjectClosure(subject, session) {
    const memoKey = `closure|${subjectToString(subject)}`;
    return this.#memoizeShared(session, memoKey, async () => {
      const members = new Set();
      let caveated = false;
      let level = [subjectToString(subject)];
      if (subject.relation === null && subject.id !== SUBJECT_WILDCARD_ID) level.push(`${subject.type}:*`);
      const seen = new Set(level);

      while (level.length) {
        const reads = [];
        for (const memberKey of level) {
          members.add(memberKey);
          reads.push(this.#readReverseEntries(memberKey, session));
        }
        const entryLists = await settleAll(reads);

        const next = [];
        for (const entries of entryLists) {
          for (const entry of entries) {
            if (entry.caveat) caveated = true;
            // Every tuple `res#rel@member` makes the subject a member of the
            // userset `res#rel`, which may itself appear as a subject elsewhere.
            const usersetKey = `${entry.resource.type}:${entry.resource.id}#${entry.relation}`;
            if (!seen.has(usersetKey)) {
              seen.add(usersetKey);
              next.push(usersetKey);
            }
          }
        }
        level = next;
      }
      return { members, caveated };
    });
  }

  async #lookupResourcesInternal(subject, type, name, session, depth) {
    if (depth <= 0) {
      throw depthError(
        `Relation lookup exceeded the maximum depth of ${this.#limits.maxDepth} — the relationship graph is recursive or too deep`,
      );
    }

    // Lives with `check|` decisions — verified candidate sets embed caveat outcomes.
    const memoKey = `lr|${type}#${name}@${subjectToString(subject)}`;
    if (session.decisions.has(memoKey)) return session.decisions.get(memoKey);

    const analysis = this.#analyzeReachability(type, name);
    const closure = await this.#subjectClosure(subject, session);
    const candidates = new Set();

    // Entrypoint candidates: reverse entries of any closure member that hit a
    // contributing relation of the target type. All reads fire as one wave
    // (independent, all needed), then a synchronous scan collects candidates.
    const memberReads = [];
    for (const member of closure.members) memberReads.push(this.#readReverseEntries(member, session));
    const memberEntryLists = await settleAll(memberReads);
    for (const entries of memberEntryLists) {
      for (const entry of entries) {
        if (entry.resource.type === type && analysis.entryRelations.has(entry.relation)) {
          candidates.add(entry.resource.id);
        }
      }
    }

    // Arrow candidates. Cross-type arrows recurse in parallel (independent
    // subtrees, all needed); same-type arrows (recursive hierarchies like
    // folder→parent→folder) are resolved as a fixpoint BFS over the candidate
    // set instead of recursing on an identical subproblem.
    const sameTypeEdges = [];
    const crossEdges = [];
    for (const edge of analysis.arrowEdges) {
      if (edge.objectType === type && edge.target === name) sameTypeEdges.push(edge);
      else crossEdges.push(edge);
    }
    if (crossEdges.length) {
      const recursions = [];
      for (const edge of crossEdges) {
        recursions.push(this.#lookupResourcesInternal(subject, edge.objectType, edge.target, session, depth - 1));
      }
      const objectSets = await settleAll(recursions);

      // One wave of reverse reads over every reached object, then a scan.
      const objectReads = [];
      const objectEdges = [];
      for (let i = 0; i < crossEdges.length; i++) {
        const edge = crossEdges[i];
        for (const objectId of objectSets[i]) {
          objectEdges.push(edge);
          objectReads.push(this.#readReverseEntries(`${edge.objectType}:${objectId}`, session));
        }
      }
      const objectEntryLists = await settleAll(objectReads);
      for (let i = 0; i < objectEntryLists.length; i++) {
        const edge = objectEdges[i];
        for (const entry of objectEntryLists[i]) {
          if (entry.resource.type === type && entry.relation === edge.via) candidates.add(entry.resource.id);
        }
      }
    }
    if (sameTypeEdges.length) {
      // Fixpoint BFS in waves: each frontier's reverse reads settle together.
      let frontier = [...candidates];
      while (frontier.length) {
        const reads = [];
        for (const id of frontier) reads.push(this.#readReverseEntries(`${type}:${id}`, session));
        const entryLists = await settleAll(reads);

        const next = [];
        for (const entries of entryLists) {
          for (const entry of entries) {
            if (entry.resource.type !== type || candidates.has(entry.resource.id)) continue;
            for (const edge of sameTypeEdges) {
              if (entry.relation !== edge.via) continue;
              candidates.add(entry.resource.id);
              next.push(entry.resource.id);
              break;
            }
          }
        }
        frontier = next;
      }
    }

    // Verification (SpiceDB LookupResources2 pattern): candidate sets reached
    // through intersections, exclusions, `.all` arrows or caveats are a
    // superset — filter them through the check engine as one settled wave
    // (all results needed, no short-circuit; document reads coalesce through
    // the promise memo).
    let ids = candidates;
    if (analysis.needsCheck || closure.caveated) {
      // Candidate verification is the wave that scales with tuple volume (one
      // check chain per candidate) — the opt-in maxConcurrency limiter applies
      // here so a 100k-candidate lookup cannot launch 100k chains at once.
      const limit = Number.isFinite(this.#limits.maxConcurrency) ? createLimiter(this.#limits.maxConcurrency) : null;
      // The verification chains run concurrently on this session: let them
      // share unfinished subproblems.
      session.sharesWork = true;
      const candidateList = [];
      const checks = [];
      for (const id of candidates) {
        candidateList.push(id);
        checks.push(
          limit
            ? limit(() => this.#checkInternal({ type, id }, name, subject, session, depth - 1, new InFlightCheck()))
            : this.#checkInternal({ type, id }, name, subject, session, depth - 1, new InFlightCheck()),
        );
      }
      const outcomes = await settleAll(checks);
      ids = new Set();
      for (let i = 0; i < outcomes.length; i++) {
        if (outcomes[i] === true) ids.add(candidateList[i]);
      }
    }

    session.decisions.set(memoKey, ids);
    return ids;
  }

  // -------------------------------------------------------------------------
  // lookupSubjects collection
  // -------------------------------------------------------------------------

  async #collectRelationSubjects(resource, relation, session, depth) {
    const result = emptySubjectSet();
    const entries = await this.#readRelationEntries(resource.type, resource.id, relation, session);

    // Single pass: terminal subjects land directly in the set, userset
    // expansions are gathered and resolved as one settled wave (collect needs
    // every branch — there is no short-circuit to preserve).
    let waves = null;
    for (const entry of entries) {
      const es = entry.subject;
      if (es.relation !== null) {
        (waves ??= []).push(
          this.#collectSubjectsInternal({ type: es.type, id: es.id }, es.relation, session, depth - 1),
        );
        continue;
      }
      if (es.id === SUBJECT_WILDCARD_ID) {
        if (!result.wildcards.has(es.type)) result.wildcards.set(es.type, new Set());
        continue;
      }
      addConcrete(result, es.type, es.id);
    }

    if (waves) {
      const expanded = await settleAll(waves);
      for (const set of expanded) unionSubjectSets(result, set);
    }
    return normalizeSubjectSet(result);
  }

  #collectRewriteSubjects(node, resource, session, depth) {
    const collector = this.#subjectCollectors[node.kind];
    if (!collector) throw new KerberosRelationsError(`Unsupported rewrite node "${node.kind}"`);
    return collector(node, resource, session, depth);
  }

  async #collectSubjectsInternal(resource, name, session, depth) {
    if (depth <= 0) {
      throw depthError(
        `Relation lookup exceeded the maximum depth of ${this.#limits.maxDepth} — the relationship graph is recursive or too deep`,
      );
    }

    // Value-memo (completed results only). Unlike check subproblems (see
    // InFlightCheck), subject collection runs its branches as parallel waves,
    // so one computation can wait on several others at once and the wait
    // chains that keep check sharing deadlock-free do not apply here.
    const memoKey = `subjects|${resource.type}:${resource.id}#${name}`;
    if (session.shared.has(memoKey)) return session.shared.get(memoKey);

    let result;
    if (this.#schema.getRelationSubjects(resource.type, name)) {
      result = await this.#collectRelationSubjects(resource, name, session, depth);
    } else {
      const node = this.#schema.getPermissionNode(resource.type, name);
      result = node ? await this.#collectRewriteSubjects(node, resource, session, depth) : emptySubjectSet();
    }

    session.shared.set(memoKey, result);
    return result;
  }
}

function resolveName(args, label) {
  const relation = args.relation ?? args.permission;
  if (typeof relation !== 'string' || !relation.length) {
    throw argumentError(`${label} requires a "relation" or "permission" name`);
  }
  if (args.relation != null && args.permission != null && args.relation !== args.permission) {
    throw argumentError(`${label} received both "relation" and "permission" with different values`);
  }
  return relation;
}

function compareSubjectResults(left, right) {
  const a = typeof left === 'string' ? left : left.subject;
  const b = typeof right === 'string' ? right : right.subject;
  return a < b ? -1 : a > b ? 1 : 0;
}

module.exports = {
  RelationResolver,
};
