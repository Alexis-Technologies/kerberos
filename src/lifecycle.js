/**
 * Request-lifecycle plumbing shared by the engine (`src/kerberos.js`) and the
 * relations resolver (`src/relations/relation-resolver.js`): the run record
 * that enforces the hooks pairing invariant, the `request:*` event emitters,
 * identity-only payload projections and the swallowed-sink reporter. One
 * implementation of the contract on both classes — they must not drift.
 * Platform-neutral: no Node builtins (the callers pass their clock in).
 */

const { errorIdentity, messageOf } = require('./error-tools.js');
const { KerberosHookError } = require('./errors.js');

// Cache-result → event name, precomputed so the per-read hot path does no
// string building before the `wants()` gate.
const CACHE_EVENTS = Object.freeze({ hit: 'cache:hit', miss: 'cache:miss', error: 'cache:error' });

// Event payloads never carry Error objects (they may reach metrics/alerting
// pipelines): the message, the class name and the code only.
const withErrorFields = (payload, error) => {
  payload.error = messageOf(error);
  return Object.assign(payload, errorIdentity(error));
};

// Identity-only projections for event payloads: never the attribute bags —
// hooks get the full request context, events get correlation data.
const principalIdentity = (principal) => {
  return { id: principal.id, roles: Array.isArray(principal.roles) ? [...principal.roles] : principal.roles };
};

const resourceIdentity = (resource) => {
  const identity = { kind: resource.kind };
  // planResources resources carry no id — keep the payload key-minimal.
  if (resource.id !== undefined) identity.id = resource.id;
  if (resource.scope !== undefined) identity.scope = resource.scope;
  if (resource.policyVersion !== undefined) identity.policyVersion = resource.policyVersion;
  return identity;
};

/**
 * Per-request lifecycle record shared between a request wrapper and its
 * handler. `ctx` is set by `beginRun` once the arguments validated (hooks
 * enabled) and doubles as the "beforeRequest ran, so afterRequest is owed"
 * flag; `afterFired` guards the exactly-once invariant; `enriched` records
 * that `beforeRequest` replaced the arguments; `args` holds what the handler
 * must evaluate (the replacement after enrichment).
 */
const createRun = (fields) => ({ ...fields, ctx: null, args: null, enriched: false, afterFired: false, error: null });

/**
 * Builds the frozen context every hook of this run shares and runs
 * `beforeRequest`. `args`/`enriched` are live accessors over the run record so
 * the SAME frozen object reflects an enrichment to the later hooks, while
 * `ctx.args = …` throws in strict mode — mutation is not the contract.
 * Resolves to the hook's return value (a replacement, or undefined).
 */
const beginRun = (run, hooks, fields) => {
  run.ctx = Object.freeze({
    ...fields,
    get args() {
      return run.args;
    },
    get enriched() {
      return run.enriched;
    },
  });
  return hooks.beforeRequest(run.ctx);
};

/**
 * Runs `beforeRequest` and applies what it returned. Only a plain object
 * replaces the arguments: a hook written as `() => metrics.increment()` returns
 * something too. `accept` checks a replacement like the original; one that
 * fails is the hook's failure. Resolves to the arguments to use.
 */
const enrichRun = async (run, hooks, fields, args, accept) => {
  run.args = args;
  const replacement = await beginRun(run, hooks, fields);
  if (typeof replacement !== 'object' || replacement === null || Array.isArray(replacement)) return args;
  try {
    run.args = accept(replacement);
  } catch (error) {
    throw new KerberosHookError(`The beforeRequest hook returned invalid arguments: ${error.message}`, {
      hook: 'beforeRequest',
      cause: error,
    });
  }
  run.enriched = true;
  return run.args;
};

/**
 * Runs `afterRequest` exactly once with the outcome summary. The runner
 * throws on the success path and swallows on the failure path.
 */
const finishRun = (run, hooks, durationMs, error, failClosed) => {
  run.afterFired = true;
  const summary = { success: error === null, durationMs };
  if (error !== null) {
    summary.error = error;
    if (failClosed) summary.failClosed = true;
  }
  if (run.enriched) summary.enriched = true;
  return hooks.afterRequest(run.ctx, summary);
};

// `request:*` emitters. `fieldsOf(run)` builds the correlation fields of the
// caller's payload shape (engine: callId/reqKind/reqId; resolver:
// callId/kind); payloads are built only behind the `wants()` gate.
const emitRequestStart = (events, fieldsOf, run) => {
  if (!events.wants('request:start')) return;
  events.emit('request:start', fieldsOf(run));
};

const emitRequestError = (events, fieldsOf, run, error) => {
  if (!events.wants('request:error')) return;
  events.emit('request:error', withErrorFields(fieldsOf(run), error));
};

const emitRequestEnd = (events, fieldsOf, run, durationMs) => {
  if (!events.wants('request:end')) return;
  const payload = fieldsOf(run);
  payload.durationMs = durationMs;
  payload.success = run.error === null;
  if (run.error !== null) withErrorFields(payload, run.error);
  if (run.enriched) payload.enriched = true;
  events.emit('request:end', payload);
};

// Observability sinks whose failures are swallowed + counted + warned once
// per sink (kerberos.observability.failures{kerberos.observability.sink}).
const SINK_LABELS = Object.freeze({
  logger: 'audit logger',
  hooks: 'lifecycle hook',
  events: 'event listener',
  getCallId: 'getCallId function',
});

/**
 * Builds the `(sinkError, sink) => void` reporter behind every guarded
 * observability call: counts the failure on the telemetry channel and warns
 * once PER sink (a noisy event listener must not suppress the later, more
 * important audit-logger warning), so a permanently broken sink is
 * discoverable before someone needs its output. `silent` keeps the count and
 * drops the warning.
 */
const createSinkFailureReporter = ({ telemetry, prefix, labels = SINK_LABELS, unaffected, silent = false }) => {
  const warned = new Set();
  return (sinkError, sink) => {
    telemetry.recordObservabilityFailure(sink);
    if (silent || warned.has(sink)) return;
    warned.add(sink);
    try {
      // oxlint-disable-next-line no-console -- without a logger this is the only sign
      console.warn(
        `${prefix}: the ${labels[sink] ?? sink} threw and was swallowed (${unaffected}; further warnings suppressed): ${sinkError?.message}`,
      );
    } catch {
      // Even the warning is best-effort.
    }
  };
};

/**
 * Builds the `onLeak` callback of an event hub: one console warning per event
 * name the first time its listener count passes `maxListeners`.
 */
const createLeakReporter = (prefix, silent = false) => {
  if (silent) return () => {};
  return (eventName, count, max) => {
    try {
      // oxlint-disable-next-line no-console -- without a logger this is the only sign
      console.warn(
        `${prefix}: possible listener leak — ${count} listeners on "${eventName}" (maxListeners: ${max}). Subscribe once at startup, not per request; raise maxListeners (0 disables) if this is intended. Further warnings for this event suppressed.`,
      );
    } catch {
      // Best-effort.
    }
  };
};

module.exports = {
  CACHE_EVENTS,
  SINK_LABELS,
  createLeakReporter,
  createRun,
  createSinkFailureReporter,
  emitRequestEnd,
  emitRequestError,
  emitRequestStart,
  enrichRun,
  finishRun,
  principalIdentity,
  resourceIdentity,
  withErrorFields,
};
