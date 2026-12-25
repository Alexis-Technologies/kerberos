const { errorIdentity } = require('../error-tools.js');
const { ENGINE_EVENTS, createEventHub } = require('../events.js');
const { createHookRunner } = require('../hooks.js');
const {
  CACHE_EVENTS,
  createLeakReporter,
  createSinkFailureReporter,
  emitRequestEnd,
  emitRequestError,
  emitRequestStart,
  principalIdentity,
  resourceIdentity,
  withErrorFields,
} = require('../lifecycle.js');
const { createLoggerWriter } = require('../logging.js');
const { getOwn, setOwn } = require('../own-property.js');
const { createTelemetryWriter } = require('../telemetry.js');

const PREFIX = 'Kerberos.js';

/** The correlation fields of every event about a request. */
const requestFields = ({ callId, reqKind, reqId }) =>
  reqId === undefined ? { callId, reqKind } : { callId, reqKind, reqId };

const decisionPayload = (run, index, { req, result }) => {
  const payload = requestFields(run);
  payload.index = index;
  payload.principal = principalIdentity(req.P);
  payload.resource = resourceIdentity(req.R);
  payload.actions = {};
  for (const entry of result.effects) setOwn(payload.actions, entry[0], entry[1]);
  if (run.enriched) payload.enriched = true;
  const meta = getOwn(result.meta.actions, req.actions[0]);
  if (meta?.reason === 'evaluation-error') {
    const { reason, errorName, errorCode } = meta;
    Object.assign(payload, errorCode === undefined ? { reason, errorName } : { reason, errorName, errorCode });
  }
  return payload;
};

/**
 * Everything that watches the engine: the logger, telemetry, events and hooks.
 * Whatever a logger, an exporter or a listener throws is counted, warned about
 * once per sink and swallowed: it never changes a decision. An entry or a
 * payload is built only when somebody takes it.
 */
class EngineObserver {
  #logger;

  #telemetry;

  #events;

  #now;

  #reportFailure;

  constructor(settings, { getChannel, kindLabel, now }) {
    // `logger: false` silences the console warnings as well.
    const silent = settings.logger === false;
    this.#now = now;
    this.#logger = createLoggerWriter(settings.logger);
    this.#telemetry = createTelemetryWriter(settings.telemetry, { kindLabel });
    this.#reportFailure = createSinkFailureReporter({
      telemetry: this.#telemetry,
      prefix: PREFIX,
      unaffected: 'authorization is unaffected',
      silent,
    });
    this.#events = createEventHub({
      allowed: ENGINE_EVENTS,
      maxListeners: settings.maxListeners,
      onLeak: createLeakReporter(PREFIX, silent),
      onSwallowed: (error) => this.sinkFailed(error, 'events'),
      getChannel,
    });
    this.hooks = createHookRunner(settings.hooks, {
      onSwallowed: (error) => this.sinkFailed(error, 'hooks'),
      timeoutMs: settings.hooksTimeoutMs,
      now: this.#telemetry.enabled ? now : null,
      onTiming: (name, durationMs) => this.#telemetry.recordHookDuration(name, durationMs),
    });
  }

  get events() {
    return this.#events;
  }

  get isLogging() {
    return this.#logger.enabled;
  }

  sinkFailed(error, sink) {
    this.#reportFailure(error, sink);
  }

  #log(level, entry, message) {
    if (!this.#logger.enabled) return;
    try {
      this.#logger[level]({ timestamp: new Date().toISOString(), ...entry }, `${PREFIX} ${message}`);
    } catch (error) {
      this.sinkFailed(error, 'logger');
    }
  }

  #logRequest(level, stage, { reqKind, callId, reqId }, rest) {
    if (!this.#logger.enabled) return;
    this.#log(level, { callId, reqId, reqKind, event: `${reqKind}.${stage}`, ...rest }, `${reqKind} ${stage}!`);
  }

  // Requests

  withSpan({ reqKind, callId, reqId }, fn) {
    return this.#telemetry.withRequestSpan(reqKind, callId, reqId, fn);
  }

  requestStarted(run) {
    this.#logRequest('debug', 'start', run);
    emitRequestStart(this.#events, requestFields, run);
  }

  requestErrored(run, otel, error) {
    this.#reportError(run, otel, error);
    emitRequestError(this.#events, requestFields, run, error);
  }

  requestFinished(run, otel, durationMs) {
    this.#logRequest('debug', 'finish', run, { duration: durationMs });
    this.#telemetry.endRequest(otel, run.reqKind, durationMs);
    emitRequestEnd(this.#events, requestFields, run, durationMs);
  }

  /** One resource of a batch failed; the request goes on. */
  resourceFailed(run, otel, error) {
    this.#reportError(run, otel, error);
  }

  #reportError(run, otel, error) {
    this.requestFailed(run.reqKind, run.callId, run.reqId, error);
    this.#telemetry.recordError(otel, error);
  }

  /** The log entry of a failure. A cache read has no request, hence the plain arguments. */
  requestFailed(reqKind, callId, reqId, error) {
    const failure = { ...errorIdentity(error), errorMessage: error?.message, stack: error?.stack };
    this.#logRequest('error', 'error', { reqKind, callId, reqId }, failure);
  }

  // Decisions

  /** `input` is `[{ req, result }]`, one per resource, the failed ones included. */
  decided(run, otel, input) {
    if (this.#logger.enabled) {
      try {
        this.#logger.write(input, run.reqKind, run.callId);
      } catch (error) {
        this.sinkFailed(error, 'logger');
      }
    }
    this.#telemetry.recordDecisions(otel, input, run.reqKind);
    if (!this.#events.wants('decision')) return;
    for (let i = 0; i < input.length; i++) this.#events.emit('decision', decisionPayload(run, i, input[i]));
  }

  /**
   * Logged at `info`, like decisions: an ALWAYS_ALLOWED plan is an open query
   * and must not vanish with the debug entries.
   */
  planned(run, otel, { principal, resource, actions, reqId, filterKind, counts }) {
    const { opaque: opaqueCount, relation: relationCount } = counts;
    this.#telemetry.recordPlan(otel, {
      kind: filterKind,
      resourceKind: resource.kind,
      actionsCount: actions.length,
      opaqueCount,
      relationCount,
      principalId: principal.id,
      enriched: run.enriched,
    });
    const { callId, reqKind } = run;
    const facts = { resourceKind: resource.kind, filterKind, actions, opaqueCount, relationCount };
    this.#logRequest('info', 'result', { callId, reqKind, reqId }, facts);
    if (!this.#events.wants('plan')) return;
    const payload = requestFields({ callId, reqKind, reqId });
    payload.principal = principalIdentity(principal);
    payload.resource = resourceIdentity(resource);
    payload.actions = [...actions];
    payload.filterKind = filterKind;
    payload.opaqueCount = opaqueCount;
    payload.relationCount = relationCount;
    if (run.enriched) payload.enriched = true;
    this.#events.emit('plan', payload);
  }

  // Relations. Measured here, so the latency of a custom resolver without
  // telemetry of its own shows on the request span too.

  relationsStarted() {
    return this.#telemetry.enabled || this.#events.wants('relations:resolved') ? this.#now() : 0;
  }

  relationsResolved(otel, req, { relations, granted, mode, startedAt }) {
    if (this.#telemetry.enabled) {
      this.#telemetry.recordRelationResolution(otel, { count: relations.length, duration: this.#now() - startedAt });
    }
    if (!this.#events.wants('relations:resolved')) return;
    this.#events.emit('relations:resolved', {
      callId: req.callId,
      principal: principalIdentity(req.P),
      resource: resourceIdentity(req.R),
      relations,
      granted: [...granted],
      mode,
      durationMs: this.#now() - startedAt,
    });
  }

  // The cache. A read has no request to refer to, so there is no `callId`.

  cacheRead(key, result, error) {
    this.#telemetry.recordCacheRequest(result, undefined, error);
    const event = CACHE_EVENTS[result];
    if (this.#events.wants(event)) {
      this.#events.emit(event, error === undefined ? { key } : withErrorFields({ key }, error));
    }
    if (this.#logger.enabled) this.#log('debug', { event: `Cache.${result}`, key }, `cache ${result} for ${key}`);
  }

  breakerChanged(state) {
    this.#telemetry.recordBreakerChange(state);
    if (this.#events.wants('cache:breaker')) this.#events.emit('cache:breaker', { state });
    this.#log(state === 'open' ? 'error' : 'info', { event: 'Cache.breaker', state }, `cache circuit is ${state}`);
  }
}

module.exports = { EngineObserver };
