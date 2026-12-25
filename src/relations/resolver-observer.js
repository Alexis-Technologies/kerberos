const { RESOLVER_EVENTS, createEventHub } = require('../events.js');
const { RESOLVER_HOOKS, createHookRunner } = require('../hooks.js');
const {
  CACHE_EVENTS,
  createLeakReporter,
  createRun,
  createSinkFailureReporter,
  emitRequestEnd,
  emitRequestError,
  emitRequestStart,
  finishRun,
  withErrorFields,
} = require('../lifecycle.js');
const { createLoggerWriter } = require('../logging.js');
const { createTelemetryWriter } = require('../telemetry.js');

const PREFIX = 'Kerberos.js relations';
const CACHE_KIND = 'relation';
const SINK_LABELS = { logger: 'diagnostics logger', hooks: 'lifecycle hook', events: 'event listener' };

const runFields = ({ callId, kind }) => ({ callId, kind });

/**
 * Everything that watches the resolver: the logger, telemetry, events and
 * hooks. The contract is that of the engine's observer: whatever they throw is
 * counted and swallowed, and changes no answer.
 */
class ResolverObserver {
  #logger;

  #telemetry;

  #events;

  #runtime;

  #reportFailure;

  #hasIdentity;

  constructor({ logger, telemetry, hooks, hooksTimeoutMs, maxListeners }, runtime) {
    // `logger: false` silences the console warnings as well.
    const silent = logger === false;
    this.#runtime = runtime;
    this.#logger = createLoggerWriter(logger);
    this.#telemetry = createTelemetryWriter(telemetry);
    this.#hasIdentity = telemetry?.includeIdentity !== false;
    this.#reportFailure = createSinkFailureReporter({
      telemetry: this.#telemetry,
      prefix: PREFIX,
      labels: SINK_LABELS,
      unaffected: 'resolution is unaffected',
      silent,
    });
    this.#events = createEventHub({
      allowed: RESOLVER_EVENTS,
      maxListeners,
      onLeak: createLeakReporter(PREFIX, silent),
      onSwallowed: (error) => this.#reportFailure(error, 'events'),
      getChannel: runtime.getChannel,
      source: 'relations',
    });
    this.hooks = createHookRunner(hooks, {
      allowed: RESOLVER_HOOKS,
      onSwallowed: (error) => this.#reportFailure(error, 'hooks'),
      timeoutMs: hooksTimeoutMs,
      now: this.#telemetry.enabled ? runtime.getNow : null,
      onTiming: (name, durationMs) => this.#telemetry.recordHookDuration(name, durationMs),
    });
  }

  get events() {
    return this.#events;
  }

  /**
   * Runs one call of the resolver between its reports and hooks. When nobody
   * watches there is no span, no record and no extra promise, and `answer` gets
   * `null` for both.
   */
  observe(reqKind, kind, callId, answer) {
    if (!this.#telemetry.enabled && !this.hooks.enabled && !this.#events.active) return answer(null, null);
    const { generateCallId, getNow } = this.#runtime;
    const startedAt = getNow();
    const run = createRun({ kind, callId: callId ?? generateCallId() });
    return this.#telemetry.withRequestSpan(reqKind, run.callId, null, async (otel) => {
      try {
        emitRequestStart(this.#events, runFields, run);
        const result = await answer(otel, run);
        // Inside the `try`: what this hook throws fails the call like anything else.
        if (run.ctx !== null) await finishRun(run, this.hooks, getNow() - startedAt, null, false);
        return result;
      } catch (error) {
        run.error = error;
        this.#telemetry.recordError(otel, error);
        emitRequestError(this.#events, runFields, run, error);
        // Once beforeRequest ran, onError and afterRequest run exactly once.
        if (run.ctx !== null && !run.afterFired) {
          await this.hooks.onError(error, run.ctx);
          await finishRun(run, this.hooks, getNow() - startedAt, error, false);
        }
        throw error;
      } finally {
        const durationMs = getNow() - startedAt;
        this.#telemetry.endRequest(otel, reqKind, durationMs);
        emitRequestEnd(this.#events, runFields, run, durationMs);
      }
    });
  }

  checked(run, { resource, relation, subject, allowed }) {
    this.#telemetry.recordRelationCheck(allowed);
    if (run === null || !this.#events.wants('relation:checked')) return;
    const payload = runFields(run);
    payload.resource = { kind: resource.type, id: resource.id };
    payload.relation = relation;
    payload.subject = subject;
    payload.allowed = allowed;
    if (run.enriched) payload.enriched = true;
    this.#events.emit('relation:checked', payload);
  }

  /** `subject` and `resourceId` identify somebody and follow `telemetry.includeIdentity`. */
  describe(otel, { kind, name = null, subject = null, resourceId = null }, attributes) {
    const span = otel?.span;
    if (!span) return;
    try {
      span.setAttribute?.('kerberos.resource.kind', kind);
      if (name !== null) span.setAttribute?.('kerberos.relations.name', name);
      for (const key of Object.keys(attributes)) span.setAttribute?.(key, attributes[key]);
      if (!this.#hasIdentity) return;
      if (subject !== null) span.setAttribute?.('kerberos.relations.subject', subject);
      if (resourceId !== null) span.setAttribute?.('kerberos.resource.id', resourceId);
    } catch {
      // Telemetry never breaks an answer.
    }
  }

  cacheRead({ callId }, key, result, error) {
    this.#telemetry.recordCacheRequest(result, CACHE_KIND, error);
    const event = CACHE_EVENTS[result];
    if (!this.#events.wants(event)) return;
    const payload = { key, kind: CACHE_KIND, callId };
    this.#events.emit(event, error === undefined ? payload : withErrorFields(payload, error));
  }

  breakerChanged(state) {
    this.#telemetry.recordBreakerChange(state, CACHE_KIND);
    if (this.#events.wants('cache:breaker')) this.#events.emit('cache:breaker', { state, kind: CACHE_KIND });
    this.logDebug({ event: 'Cache.breaker', state }, `cache circuit is ${state}`);
  }

  logDebug(entry, message) {
    this.#log('debug', entry, message);
  }

  logError(entry, message) {
    this.#log('error', entry, message);
  }

  #log(level, entry, message) {
    if (!this.#logger.enabled) return;
    try {
      this.#logger[level]({ timestamp: new Date().toISOString(), ...entry }, `${PREFIX}: ${message}`);
    } catch (error) {
      this.#reportFailure(error, 'logger');
    }
  }
}

module.exports = { ResolverObserver };
