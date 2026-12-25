const { KerberosConfigError } = require('./errors.js');

const LEGACY_EXCLUDED_FOR_TABLE = new Set([
  'principalRoles',
  'principalScope',
  'principalPolicyVersion',
  'resourceScope',
  'resourcePolicyVersion',
  'outputs',
  'meta',
]);

const LEGACY_READABLE_HEADERS_MAP = {
  callId: 'Call ID',
  reqId: 'Request ID',
  timestamp: 'Timestamp',
  reqKind: 'Request kind',
  principalId: 'Principal ID',
  principalScope: 'Principal Scope',
  principalPolicyVersion: 'Principal Policy Version',
  resourceKind: 'Resource kind',
  resourceId: 'Resource ID',
  resourceScope: 'Resource Scope',
  resourcePolicyVersion: 'Resource Policy Version',
  action: 'Action',
  effect: 'Effect',
  outputs: 'Outputs',
  meta: 'Meta',
};

const hasMethod = (value, methodName) => typeof value?.[methodName] === 'function';

// A console-like logger is identified by console-SPECIFIC methods (table /
// group / groupEnd). A bare `.log` is deliberately NOT part of this test:
// structured loggers such as winston and consola expose `.log` alongside
// `.info`/`.debug`, and classifying them as console-like routed their audit
// entries into the legacy writer — where `logger.log(summaryString)` misfires
// (winston reads the first arg as a level) and the per-entry writes land on
// `debug`, silently losing the audit trail. Only true console-likes have
// table/group.
const isConsoleLikeLogger = (logger) => {
  return hasMethod(logger, 'table') || hasMethod(logger, 'group') || hasMethod(logger, 'groupEnd');
};

const isStructuredLogger = (logger) => hasMethod(logger, 'info') || hasMethod(logger, 'debug');

/**
 * One entry per evaluated action. Fields that are not set stay out of the
 * entry; they are added, not deleted, because `delete` costs more than the rest
 * of the entry.
 */
const buildAuditEntries = (input, reqKind, callId) => {
  const auditEntries = [];
  const timestamp = new Date().toISOString();

  for (const { req, result } of input) {
    const { P, R, reqId } = req;
    const { meta, validationErrors } = result;
    for (const action of req.actions) {
      const auditEntry = {};
      if (callId) auditEntry.callId = callId;
      if (reqId) auditEntry.reqId = reqId;
      auditEntry.timestamp = timestamp;
      auditEntry.reqKind = reqKind;
      auditEntry.principalId = P.id;
      // The role layer decides outcomes, and roles change over time — an
      // audit entry must record the set the decision was based on.
      auditEntry.principalRoles = P.roles;
      if (P.scope) auditEntry.principalScope = P.scope;
      if (P.policyVersion) auditEntry.principalPolicyVersion = P.policyVersion;
      auditEntry.resourceKind = R.kind;
      auditEntry.resourceId = R.id;
      if (R.scope) auditEntry.resourceScope = R.scope;
      if (R.policyVersion) auditEntry.resourcePolicyVersion = R.policyVersion;
      auditEntry.action = action;
      auditEntry.effect = result.effects.get(action);
      auditEntry.outputs = result.outputs ? [...result.outputs.values()] : [];
      if (meta) auditEntry.meta = meta;
      if (validationErrors) auditEntry.validationErrors = validationErrors;
      // A `beforeRequest` hook replaced the arguments: the entry records the
      // ENRICHED principal/resource (what was evaluated) and says so.
      if (req.enriched) auditEntry.enriched = true;
      auditEntries.push(auditEntry);
    }
  }

  return auditEntries;
};

const buildLegacyTableEntries = (auditEntries) => {
  const tableEntries = [];
  for (const auditEntry of auditEntries) {
    const redundantId = auditEntry.reqId ? 'callId' : 'reqId';
    const tableEntry = {};
    for (const key of Object.keys(auditEntry)) {
      if (key === redundantId || LEGACY_EXCLUDED_FOR_TABLE.has(key)) continue;
      tableEntry[LEGACY_READABLE_HEADERS_MAP[key]] = auditEntry[key];
    }
    tableEntries.push(tableEntry);
  }
  return tableEntries;
};

const buildIsAllowedSummary = (input) => {
  if (input.length !== 1) return null;

  const { req, result } = input[0];
  const action = req.actions[0];
  const effect = result.effects.get(action);

  return `Principal ${req.P.id} is ${effect === 'EFFECT_ALLOW' || effect === true ? 'ALLOWED' : 'DENIED'} to perform action ${action} on resource ${req.R.id}`;
};

const buildStructuredMessage = (auditEntry) => {
  if (auditEntry.reqKind === 'IsAllowed') {
    return `Kerberos.js authorization decision for ${auditEntry.principalId} on ${auditEntry.resourceId}`;
  }

  return `Kerberos.js ${auditEntry.reqKind} audit log`;
};

const createDisabledLoggerWriter = () => {
  return {
    enabled: false,
    write() {},
    info() {},
    debug() {},
    error() {},
  };
};

const createLegacyLoggerWriter = (logger) => {
  return {
    enabled: true,
    write(input, reqKind, callId) {
      logger.group?.('Kerberos.js');

      if (reqKind === 'IsAllowed') {
        const summary = buildIsAllowedSummary(input);
        if (summary) logger.log?.(summary);
      }

      const auditEntries = buildAuditEntries(input, reqKind, callId);
      logger.table?.(buildLegacyTableEntries(auditEntries));

      if (hasMethod(logger, 'debug')) {
        for (const auditEntry of auditEntries) logger.debug(auditEntry, 'Kerberos.js request log');
      }

      logger.groupEnd?.();
    },
    // Decision-level entries that must not be filtered out at production log
    // levels (unlike lifecycle `debug` events) — e.g. PlanResources results.
    info(entry, message) {
      if (hasMethod(logger, 'info')) {
        logger.info(entry, message);
        return;
      }
      logger.log?.(message, entry);
    },
    debug(entry, message) {
      logger.debug?.(entry, message);
    },
    error(entry, message) {
      if (hasMethod(logger, 'error')) {
        logger.error(entry, message);
        return;
      }

      logger.debug?.(entry, message);
    },
  };
};

const createStructuredLoggerWriter = (logger) => {
  const sink = hasMethod(logger, 'child') ? logger.child({ component: 'Kerberos.js' }) : logger;
  const writeMethod = hasMethod(sink, 'info') ? sink.info.bind(sink) : sink.debug.bind(sink);
  const debugMethod = hasMethod(sink, 'debug') ? sink.debug.bind(sink) : writeMethod;
  const errorMethod = hasMethod(sink, 'error') ? sink.error.bind(sink) : writeMethod;

  return {
    enabled: true,
    write(input, reqKind, callId) {
      const auditEntries = buildAuditEntries(input, reqKind, callId);

      for (const auditEntry of auditEntries) {
        writeMethod(auditEntry, buildStructuredMessage(auditEntry));
      }
    },
    // Same level as decision audit entries (`write`) — plan results are
    // decisions, not lifecycle noise, so they survive a `level: 'info'` sink.
    info(entry, message) {
      writeMethod(entry, message);
    },
    debug(entry, message) {
      debugMethod(entry, message);
    },
    error(entry, message) {
      errorMethod(entry, message);
    },
  };
};

const createLoggerWriter = (logger) => {
  if (logger === undefined || logger === null || logger === false) return createDisabledLoggerWriter();
  if (logger === true) return createLegacyLoggerWriter(console);
  // Console-likes (console itself, custom table/group loggers) → legacy writer.
  if (isConsoleLikeLogger(logger)) return createLegacyLoggerWriter(logger);
  // Structured loggers (Pino, winston, consola, bunyan) → structured writer,
  // even though several of them also expose `.log`.
  if (isStructuredLogger(logger)) return createStructuredLoggerWriter(logger);
  // A bare `console.log`-only shim (no table/group, no info/debug): preserve the
  // legacy behavior of emitting the summary line rather than silently dropping it.
  if (hasMethod(logger, 'log')) return createLegacyLoggerWriter(logger);
  // An audit log that silently goes nowhere is found when it is needed.
  throw new KerberosConfigError(
    'Invalid logger option — expected true, false or an object with info(), debug() or log()',
  );
};

module.exports = {
  buildAuditEntries,
  buildLegacyTableEntries,
  createLoggerWriter,
};
