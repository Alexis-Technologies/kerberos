/**
 * The parts of the engine that live in subpaths: a planner, a cache, a logger,
 * telemetry. Bundles without them stay small, so the engine never imports one;
 * it is given one as an option.
 *
 * A part is `{ kind, connect(host) }`. `connect` is called once by every engine
 * or resolver that gets the part and returns what that one works with, so a
 * part can be shared. The `kind` is a mark of its own because the objects of
 * other libraries have a `connect` too: a Redis client is not a cache part.
 */

const { KerberosConfigError } = require('./errors.js');
const { isAbsent } = require('./options.js');

const KINDS = {
  cache: 'kerberos:cache',
  cacheReader: 'kerberos:cache-reader',
  logger: 'kerberos:logger',
  planner: 'kerberos:planner',
  telemetry: 'kerberos:telemetry',
};

/** The part under `name`, or `null`. `advice` says what to pass instead of anything else. */
const readPart = (options, name, kind, advice) => {
  const part = options[name];
  if (isAbsent(part) || part === false) return null;
  if (part.kind === kind) return part;
  throw new KerberosConfigError(`Invalid ${name} option — pass ${advice}`);
};

// What takes the place of a part that is not there.

const SILENT_LOGGER = Object.freeze({
  enabled: false,
  write() {},
  info() {},
  debug() {},
  error() {},
});

const SILENT_TELEMETRY = Object.freeze({
  enabled: false,
  includeIdentity: false,
  withRequestSpan(reqKind, callId, reqId, fn) {
    return fn(null);
  },
  recordDecisions() {},
  recordPlan() {},
  recordError() {},
  recordCacheRequest() {},
  recordBreakerChange() {},
  recordRelationCheck() {},
  recordRelationResolution() {},
  recordObservabilityFailure() {},
  recordHookDuration() {},
  endRequest() {},
});

const LOGGER_ADVICE = 'createLogger(logger) from "@alexify/kerberos/logging", or false';
const TELEMETRY_ADVICE = 'createTelemetry({ api }) from "@alexify/kerberos/telemetry"';

/** `logger: false` differs from no logger: it silences the console warnings as well. */
const readObservers = (options) => ({
  isSilent: options.logger === false,
  logger: readPart(options, 'logger', KINDS.logger, LOGGER_ADVICE),
  telemetry: readPart(options, 'telemetry', KINDS.telemetry, TELEMETRY_ADVICE),
});

// An engine without a cache: every lookup is a hit or a miss in memory.
const NO_DOCUMENTS = Object.freeze({ enabled: false });

const NO_READER = Object.freeze({ enabled: false });

const connectLogger = (logger) => (logger === null ? SILENT_LOGGER : logger.connect());

const connectTelemetry = (telemetry, host) => (telemetry === null ? SILENT_TELEMETRY : telemetry.connect(host));

const connectDocuments = (cache, host) => (cache === null ? NO_DOCUMENTS : cache.connect(host));

const connectReader = (cache, host) => (cache === null ? NO_READER : cache.connect(host));

module.exports = {
  KINDS,
  SILENT_TELEMETRY,
  connectDocuments,
  connectLogger,
  connectReader,
  connectTelemetry,
  readObservers,
  readPart,
};
