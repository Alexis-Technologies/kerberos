const { createCacheReader } = require('../caching/cache.js');
const { toValidationError } = require('../error-tools.js');
const { KerberosRelationsError } = require('../errors.js');
const { enrichRun } = require('../lifecycle.js');
const {
  DEFAULT_HOOKS_TIMEOUT_MS,
  DEFAULT_MAX_CONCURRENCY,
  assertBackends,
  readBoolean,
  readCacheRetry,
  readChoice,
  readDuration,
  readFunction,
  readLimit,
  readMaxListeners,
  readRecord,
} = require('../options.js');
// Bundlers swap this for `../runtime/browser.js` through the `browser` map of
// package.json.
const { generateCallId, getChannel, getNow } = require('../runtime/node.js');
const { resolveValidationAdapter } = require('../validation/index.js');
const { argumentError, createReaders, readName, readNames } = require('./call-arguments.js');
const { CheckEngine } = require('./check-engine.js');
const { subjectToString } = require('./entries.js');
const { InFlightCheck } = require('./in-flight-check.js');
const { RelationSchema } = require('./relation-schema.js');
const { ResolverObserver } = require('./resolver-observer.js');
const { ResourceLookup } = require('./resource-lookup.js');
const { RelationsJsonSchemas, RelationsTypeBoxSchemas, RelationsZodSchemas } = require('./schemas/index.js');
const { Sessions } = require('./sessions.js');
const { SubjectLookup, toSubjectList } = require('./subject-lookup.js');
const { TupleStore } = require('./tuple-store.js');

// As in SpiceDB. Depth is the only guard against recursion: remembering visited
// nodes gives wrong answers under an exclusion.
const DEFAULT_MAX_DEPTH = 50;
const DEFAULT_MAX_RESULTS = 1000;

const RESOLVER_OPTIONS = [
  'schema',
  'tuples',
  'cache',
  'cacheRetry',
  'codec',
  'logger',
  'telemetry',
  'subjectType',
  'mapPrincipal',
  'mapResource',
  'reverseIndex',
  'maxDepth',
  'maxResults',
  'maxConcurrency',
  'onTruncated',
  'hooks',
  'hooksTimeoutMs',
  'maxListeners',
  'z',
  'ajv',
  'typebox',
];

/** Method → the name of its span and of the builder of its argument schema. */
const METHODS = {
  check: { reqKind: 'RelationsCheck', schema: 'buildCheckArgs' },
  list: { reqKind: 'RelationsList', schema: 'buildListArgs' },
  lookupSubjects: { reqKind: 'RelationsLookupSubjects', schema: 'buildLookupSubjectsArgs' },
  lookupResources: { reqKind: 'RelationsLookupResources', schema: 'buildLookupResourcesArgs' },
};

const createValidators = ({ ajv, typebox, z }) => {
  const validators = {};
  for (const method of Object.keys(METHODS)) {
    const { schema } = METHODS[method];
    validators[method] = resolveValidationAdapter({
      ajv,
      typebox,
      z,
      buildJson: () => RelationsJsonSchemas[schema](),
      buildTypeBox: (t) => RelationsTypeBoxSchemas[schema](t),
      buildZod: (zod) => RelationsZodSchemas[schema](zod),
    });
  }
  return validators;
};

/**
 * The built-in relation resolver, a small Zanzibar in the process. It answers
 * the `relations` contract of the engine (`check` and `list` with objects) and
 * an API of its own in the manner of SpiceDB. Static tuples live in memory;
 * others are read from a cache that owns storage, TTL and invalidation.
 */
class RelationResolver {
  #checks;

  #limits;

  #observer;

  #readers;

  #resources;

  #schema;

  #sessions = new Sessions();

  #subjects;

  #tuples;

  #validators;

  constructor(options = {}) {
    readRecord(options, RESOLVER_OPTIONS, 'resolver options');
    assertBackends(options);
    const { ajv, codec, hooks, logger, schema, subjectType = 'user', telemetry, tuples, typebox, z } = options;
    const hooksTimeoutMs = readDuration(options, 'hooksTimeoutMs', DEFAULT_HOOKS_TIMEOUT_MS);
    this.#schema = schema instanceof RelationSchema ? schema : new RelationSchema(schema, { ajv, codec, typebox, z });
    this.#limits = {
      maxConcurrency: readLimit(options, 'maxConcurrency', DEFAULT_MAX_CONCURRENCY),
      maxDepth: readLimit(options, 'maxDepth', DEFAULT_MAX_DEPTH),
      maxResults: readLimit(options, 'maxResults', DEFAULT_MAX_RESULTS),
      onTruncated: readChoice(options, 'onTruncated', ['throw', 'ignore']),
    };
    const observers = { logger, telemetry, hooks, hooksTimeoutMs, maxListeners: readMaxListeners(options) };
    const observer = new ResolverObserver(observers, { generateCallId, getChannel, getNow });
    this.#observer = observer;
    this.#validators = createValidators(options);
    const mapping = {
      mapPrincipal: readFunction(options, 'mapPrincipal'),
      mapResource: readFunction(options, 'mapResource'),
      subjectType,
    };
    this.#readers = createReaders(mapping, new Set(this.#schema.definitions.keys()));

    const onBreakerChange = (state) => observer.breakerChanged(state);
    const reader = createCacheReader(options.cache, readCacheRetry(options), { now: getNow, onBreakerChange });
    const reverseIndex = readBoolean(options, 'reverseIndex', false);
    this.#tuples = new TupleStore({ schema: this.#schema, tuples, reader, reverseIndex, observer });
    const { maxDepth } = this.#limits;
    const parts = { schema: this.#schema, tuples: this.#tuples, maxDepth, limits: this.#limits, observer };
    this.#checks = new CheckEngine(parts);
    this.#subjects = new SubjectLookup(parts);
    this.#resources = new ResourceLookup({ ...parts, checks: this.#checks });
  }

  get schema() {
    return this.#schema;
  }

  // Events (see src/events.js). There is no public `emit`.

  on(eventName, listener) {
    this.#observer.events.on(eventName, listener);
    return this;
  }

  once(eventName, listener) {
    this.#observer.events.once(eventName, listener);
    return this;
  }

  off(eventName, listener) {
    this.#observer.events.off(eventName, listener);
    return this;
  }

  removeAllListeners(eventName) {
    this.#observer.events.removeAllListeners(eventName);
    return this;
  }

  listenerCount(eventName) {
    return this.#observer.events.listenerCount(eventName);
  }

  check(args, opts = {}) {
    return this.#call('check', args, opts, async (accepted, session, otel, run) => {
      const relation = readName(accepted, 'check');
      const resource = this.#readers.readResource(accepted);
      const subject = this.#readers.readSubject(accepted);
      this.#assertKnown(resource.type, relation, 'check');
      const { maxDepth } = this.#limits;
      const allowed = await this.#checks.check(resource, relation, subject, session, maxDepth, new InFlightCheck());
      const subjectKey = subjectToString(subject);
      this.#observer.checked(run, { resource, relation, subject: subjectKey, allowed });
      const what = { kind: resource.type, name: relation, subject: subjectKey, resourceId: resource.id };
      this.#observer.describe(otel, what, { 'kerberos.allowed': allowed });
      return allowed;
    });
  }

  // One name after another on purpose: later ones reuse the subproblems and
  // reads of earlier ones.
  list(args, opts = {}) {
    return this.#call('list', args, opts, async (accepted, session, otel, run) => {
      const relations = readNames(accepted, 'list');
      const resource = this.#readers.readResource(accepted);
      const subject = this.#readers.readSubject(accepted);
      for (const relation of relations) this.#assertKnown(resource.type, relation, 'list');
      const { maxDepth } = this.#limits;
      const subjectKey = subjectToString(subject);
      const root = new InFlightCheck();
      const granted = new Set();
      for (const relation of relations) {
        const allowed = await this.#checks.check(resource, relation, subject, session, maxDepth, root);
        this.#observer.checked(run, { resource, relation, subject: subjectKey, allowed });
        if (allowed) granted.add(relation);
      }
      const what = { kind: resource.type, subject: subjectKey, resourceId: resource.id };
      const counts = { 'kerberos.relations.requested': relations.length, 'kerberos.relations.granted': granted.size };
      this.#observer.describe(otel, what, counts);
      return granted;
    });
  }

  lookupSubjects(args, opts = {}) {
    return this.#call('lookupSubjects', args, opts, async (accepted, session, otel) => {
      const name = readName(accepted, 'lookupSubjects');
      const resource = this.#readers.readResource(accepted);
      this.#assertKnown(resource.type, name, 'lookupSubjects');
      const set = await this.#subjects.collect(resource, name, session, this.#limits.maxDepth);
      const what = { kind: resource.type, name, resourceId: resource.id };
      return this.#limit('lookupSubjects', toSubjectList(set, accepted.subjectType), otel, what);
    });
  }

  lookupResources(args, opts = {}) {
    return this.#call('lookupResources', args, opts, async (accepted, session, otel) => {
      const name = readName(accepted, 'lookupResources');
      const subject = this.#readers.readSubject(accepted);
      const { resourceType } = accepted;
      this.#assertKnown(resourceType, name, 'lookupResources');
      if (!this.#tuples.isReversible) {
        throw new KerberosRelationsError(
          'lookupResources over cache-backed tuples requires reverseIndex: true and backend-maintained "rel:rev:<subject>" reverse documents',
          { code: 'ALX_ERR_REVERSE_INDEX' },
        );
      }
      const ids = await this.#resources.lookUp(subject, resourceType, name, session, this.#limits.maxDepth);
      const resources = [];
      for (const id of [...ids].sort()) resources.push(`${resourceType}:${id}`);
      const what = { kind: resourceType, name, subject: subjectToString(subject) };
      return this.#limit('lookupResources', resources, otel, what);
    });
  }

  /** What the methods share: reports and hooks, the checks of the arguments and a session. */
  #call(method, args, opts, answer) {
    const { reqKind } = METHODS[method];
    const callId = opts?.callId ?? null;
    return this.#observer.observe(reqKind, method, callId, async (otel, run) => {
      if (typeof args !== 'object' || args === null) throw argumentError(`${method} requires an arguments object`);
      const accepted = await this.#enrich(run, method, this.#accept(method, args));
      const session = this.#sessions.open(accepted, opts?.memo, run === null ? callId : run.callId);
      return answer(accepted, session, otel, run);
    });
  }

  #accept(method, args) {
    const validator = this.#validators[method];
    if (!validator) return args;
    try {
      return validator.parse(args);
    } catch (error) {
      const refusal = toValidationError(error);
      const { details, cause = refusal } = refusal;
      const message = `Invalid ${method} arguments: ${refusal.message}`;
      throw new KerberosRelationsError(message, { code: 'ALX_ERR_INVALID_ARGUMENT', cause, details });
    }
  }

  /** `beforeRequest` may replace the arguments. `run` is `null` when nobody watches. */
  #enrich(run, method, args) {
    const { hooks } = this.#observer;
    if (run === null || !hooks.enabled) return args;
    const { callId, kind } = run;
    return enrichRun(run, hooks, { kind, callId }, args, (replacement) => this.#accept(method, replacement));
  }

  #assertKnown(type, name, method) {
    if (this.#schema.isCheckable(type, name)) return;
    throw argumentError(`${method}: "${name}" is not a relation or permission of "${type}"`);
  }

  /**
   * A list cut at `maxResults` is not the answer: as a filter it drops rows the
   * subject may see, and under a DENY it lets through rows it may not. Hence
   * the error, unless `onTruncated` is `'ignore'`. The span records the cut
   * either way.
   */
  #limit(method, results, otel, what) {
    const { maxResults, onTruncated } = this.#limits;
    const isTruncated = results.length > maxResults;
    const limited = isTruncated ? results.slice(0, maxResults) : results;
    const counts = { 'kerberos.result.count': limited.length, 'kerberos.result.truncated': isTruncated };
    this.#observer.describe(otel, what, counts);
    if (isTruncated && onTruncated === 'throw') {
      throw new KerberosRelationsError(
        `${method}: result truncated to maxResults=${maxResults} (found ${results.length}); ` +
          'raise maxResults or handle truncation explicitly',
        { code: 'ALX_ERR_RELATION_TRUNCATED' },
      );
    }
    return limited;
  }
}

module.exports = { RelationResolver };
