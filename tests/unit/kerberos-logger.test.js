const { describe, it } = require('node:test');
const { strict: assert } = require('node:assert');
const diagnosticsChannel = require('node:diagnostics_channel');
const { Writable } = require('node:stream');

// pino 10 calls `diagnostics_channel.tracingChannel` while loading, which Node
// has since 18.19. That is a floor of the logger under test here, not of
// Kerberos: the other suites of this file run on every supported Node.
const pinoSkip = diagnosticsChannel.tracingChannel ? false : 'pino 10 needs Node 18.19 or newer';
const pino = pinoSkip ? null : require('pino');

const { commonRolesPolicy, principalsPolicy, resourcesPolicy, expensePolicy } = require('../mocks/index.js');
const { Effect, Kerberos } = require('../../src/index.js');
const { createLogger } = require('../../logging.js');
const { createPolicyCache } = require('../../caching.js');
const { planner } = require('../../planning.js');

const createKerberosWithLogger = (logger, options = {}) => {
  return new Kerberos([expensePolicy], [commonRolesPolicy], {
    planner,
    logger: logger === false ? false : createLogger(logger),
    getCallId: () => 'call-123',
    ...options,
  });
};

const withPatchedConsole = async (overrides, callback) => {
  const originalConsole = {};

  for (const [methodName, replacement] of Object.entries(overrides)) {
    originalConsole[methodName] = console[methodName];
    console[methodName] = replacement;
  }

  try {
    return await callback();
  } finally {
    Object.assign(console, originalConsole);
  }
};

const createPinoCollector = (level = 'info') => {
  const lines = [];
  const destination = new Writable({
    write(chunk, _encoding, callback) {
      lines.push(chunk.toString());
      callback();
    },
  });

  const logger = pino(
    {
      level,
      base: null,
      timestamp: false,
    },
    destination,
  );

  return {
    logger,
    async flush() {
      logger.flush?.();
      await new Promise((resolve) => setImmediate(resolve));
    },
    entries() {
      return lines
        .join('')
        .split('\n')
        .filter(Boolean)
        .map((line) => JSON.parse(line));
    },
  };
};

const splitLifecycleAndAuditEntries = (entries) => {
  return {
    lifecycleEntries: entries.filter((entry) => typeof entry.event === 'string'),
    auditEntries: entries.filter((entry) => typeof entry.event !== 'string'),
  };
};

describe('Kerberos logger support', () => {
  it('should preserve legacy table and json logging for createLogger()', async () => {
    const events = {
      group: [],
      log: [],
      table: [],
      debug: [],
      groupEnd: 0,
    };

    const kerberos = createKerberosWithLogger(undefined);

    await withPatchedConsole(
      {
        group: (...args) => events.group.push(args),
        log: (...args) => events.log.push(args),
        table: (...args) => events.table.push(args),
        debug: (...args) => events.debug.push(args),
        groupEnd: () => {
          events.groupEnd++;
        },
      },
      async () => {
        const isAllowed = await kerberos.isAllowed({
          principal: principalsPolicy.sally,
          action: 'view',
          resource: resourcesPolicy.expense1,
        });

        assert.strictEqual(isAllowed, true);
      },
    );

    assert.deepStrictEqual(events.group, [['Kerberos.js']]);
    assert.deepStrictEqual(events.log, [['Principal sally is ALLOWED to perform action view on resource expense1']]);
    assert.strictEqual(events.table.length, 1);
    assert.strictEqual(events.debug.length, 3);
    assert.strictEqual(events.groupEnd, 1);

    const [tableRows] = events.table[0];
    assert.strictEqual(Array.isArray(tableRows), true);
    assert.strictEqual(tableRows.length, 1);
    assert.strictEqual(tableRows[0]['Call ID'], 'call-123');
    assert.strictEqual(tableRows[0]['Request kind'], 'IsAllowed');
    assert.strictEqual(tableRows[0]['Principal ID'], 'sally');
    assert.strictEqual(tableRows[0]['Resource kind'], 'expense');
    assert.strictEqual(tableRows[0]['Resource ID'], 'expense1');
    assert.strictEqual(tableRows[0].Action, 'view');
    assert.strictEqual(tableRows[0].Effect, Effect.Allow);

    const [startEntry, startMessage] = events.debug[0];
    assert.strictEqual(startEntry.event, 'IsAllowed.start');
    assert.strictEqual(startEntry.callId, 'call-123');
    assert.strictEqual(startEntry.reqKind, 'IsAllowed');
    assert.strictEqual(startMessage, 'Kerberos.js IsAllowed start!');

    const [debugEntry, debugMessage] = events.debug[1];
    assert.strictEqual(debugMessage, 'Kerberos.js request log');
    assert.strictEqual(debugEntry.callId, 'call-123');
    assert.strictEqual(debugEntry.reqKind, 'IsAllowed');
    assert.strictEqual(debugEntry.principalId, 'sally');
    assert.strictEqual(debugEntry.resourceKind, 'expense');
    assert.strictEqual(debugEntry.resourceId, 'expense1');
    assert.strictEqual(debugEntry.action, 'view');
    assert.strictEqual(debugEntry.effect, Effect.Allow);
    assert.strictEqual(Array.isArray(debugEntry.outputs), true);
    assert.ok(typeof debugEntry.timestamp === 'string');

    const [finishEntry, finishMessage] = events.debug[2];
    assert.strictEqual(finishEntry.event, 'IsAllowed.finish');
    assert.strictEqual(finishEntry.callId, 'call-123');
    assert.strictEqual(finishEntry.reqKind, 'IsAllowed');
    assert.ok(typeof finishEntry.duration === 'number');
    assert.strictEqual(finishMessage, 'Kerberos.js IsAllowed finish!');
  });

  it('should support legacy custom console-like loggers', async () => {
    const events = {
      group: [],
      log: [],
      table: [],
      debug: [],
      error: [],
      groupEnd: 0,
    };

    const logger = {
      group: (...args) => events.group.push(args),
      log: (...args) => events.log.push(args),
      table: (...args) => events.table.push(args),
      debug: (...args) => events.debug.push(args),
      error: (...args) => events.error.push(args),
      groupEnd: () => {
        events.groupEnd++;
      },
    };

    const kerberos = createKerberosWithLogger(logger);

    const results = await kerberos.checkResources({
      reqId: 'req-42',
      principal: principalsPolicy.sally,
      resources: [
        {
          resource: resourcesPolicy.expense1,
          actions: ['view', 'delete'],
        },
      ],
      includeMeta: true,
    });

    assert.strictEqual(results.kerberosCallId, 'call-123');
    assert.strictEqual(events.group.length, 1);
    assert.strictEqual(events.log.length, 0);
    assert.strictEqual(events.table.length, 1);
    assert.strictEqual(events.debug.length, 4);
    assert.strictEqual(events.error.length, 0);
    assert.strictEqual(events.groupEnd, 1);

    const [firstDebugEntry] = events.debug[1];
    const [secondDebugEntry] = events.debug[2];
    const [tableRows] = events.table[0];
    assert.strictEqual(Array.isArray(tableRows), true);
    assert.strictEqual(tableRows.length, 2);
    assert.strictEqual(tableRows[0]['Request ID'], 'req-42');
    assert.strictEqual(Object.prototype.hasOwnProperty.call(tableRows[0], 'Call ID'), false);
    assert.strictEqual(tableRows[1]['Request ID'], 'req-42');
    assert.strictEqual(Object.prototype.hasOwnProperty.call(tableRows[1], 'Call ID'), false);
    assert.strictEqual(firstDebugEntry.reqId, 'req-42');
    assert.strictEqual(secondDebugEntry.reqId, 'req-42');
    assert.strictEqual(firstDebugEntry.action, 'view');
    assert.strictEqual(secondDebugEntry.action, 'delete');
    assert.strictEqual(events.debug[0][0].event, 'CheckResources.start');
    assert.strictEqual(events.debug[3][0].event, 'CheckResources.finish');
  });

  it('should emit structured audit entries with pino', { skip: pinoSkip }, async () => {
    const collector = createPinoCollector('debug');
    const kerberos = createKerberosWithLogger(collector.logger);

    const results = await kerberos.checkResources({
      reqId: 'req-42',
      principal: principalsPolicy.sally,
      resources: [
        {
          resource: resourcesPolicy.expense1,
          actions: ['view', 'delete'],
        },
      ],
      includeMeta: true,
    });

    assert.strictEqual(results.kerberosCallId, 'call-123');

    await collector.flush();

    const entries = collector.entries();
    const { lifecycleEntries, auditEntries } = splitLifecycleAndAuditEntries(entries);
    assert.strictEqual(lifecycleEntries.length, 2);
    assert.strictEqual(auditEntries.length, 2);

    assert.strictEqual(lifecycleEntries[0].level, 20);
    assert.strictEqual(lifecycleEntries[0].event, 'CheckResources.start');
    assert.strictEqual(lifecycleEntries[0].reqKind, 'CheckResources');
    assert.strictEqual(lifecycleEntries[0].msg, 'Kerberos.js CheckResources start!');
    assert.strictEqual(lifecycleEntries[1].level, 20);
    assert.strictEqual(lifecycleEntries[1].event, 'CheckResources.finish');
    assert.strictEqual(lifecycleEntries[1].reqKind, 'CheckResources');
    assert.ok(typeof lifecycleEntries[1].duration === 'number');
    assert.strictEqual(lifecycleEntries[1].msg, 'Kerberos.js CheckResources finish!');

    for (const entry of auditEntries) {
      assert.strictEqual(entry.level, 30);
      assert.strictEqual(entry.component, 'Kerberos.js');
      assert.strictEqual(entry.callId, 'call-123');
      assert.strictEqual(entry.reqId, 'req-42');
      assert.strictEqual(entry.reqKind, 'CheckResources');
      assert.strictEqual(entry.principalId, 'sally');
      assert.strictEqual(entry.resourceKind, 'expense');
      assert.strictEqual(entry.resourceId, 'expense1');
      assert.strictEqual(Array.isArray(entry.outputs), true);
      assert.ok(entry.meta);
      assert.strictEqual(entry.msg, 'Kerberos.js CheckResources audit log');
    }

    assert.strictEqual(auditEntries[0].action, 'view');
    assert.strictEqual(auditEntries[0].effect, Effect.Allow);
    assert.strictEqual(auditEntries[1].action, 'delete');
    assert.strictEqual(auditEntries[1].effect, Effect.Deny);
  });

  it('should route winston/consola-shaped loggers (with .log) to the structured writer', async () => {
    // winston and consola expose `.log` ALONGSIDE `.info`/`.debug`. They must be
    // classified as structured loggers, not console-like — otherwise the legacy
    // writer calls `logger.log(summaryString)` (winston reads arg 1 as a level)
    // and the audit entries are silently lost.
    const calls = { log: [], info: [], debug: [], error: [] };
    const winstonShaped = {
      log: (...args) => calls.log.push(args),
      info: (...args) => calls.info.push(args),
      debug: (...args) => calls.debug.push(args),
      error: (...args) => calls.error.push(args),
      // winston exposes `.child`; the structured writer must be able to use it.
      child() {
        return winstonShaped;
      },
    };

    const kerberos = createKerberosWithLogger(winstonShaped);
    const allowed = await kerberos.isAllowed({
      principal: principalsPolicy.sally,
      resource: resourcesPolicy.expense1,
      action: 'view',
    });

    assert.strictEqual(allowed, true);
    // The audit entry lands on `.info` (the structured write method)…
    assert.strictEqual(calls.info.length, 1);
    const [auditEntry, auditMessage] = calls.info[0];
    assert.strictEqual(auditEntry.reqKind, 'IsAllowed');
    assert.strictEqual(auditEntry.principalId, 'sally');
    assert.strictEqual(auditEntry.action, 'view');
    assert.strictEqual(auditEntry.effect, Effect.Allow);
    assert.strictEqual(auditMessage, 'Kerberos.js authorization decision for sally on expense1');
    // …and `.log` (which winston would misinterpret) is never used.
    assert.strictEqual(calls.log.length, 0);
    // Lifecycle events go to `.debug`.
    assert.ok(calls.debug.length >= 2);
  });

  it('should use structured summaries for pino isAllowed logs', { skip: pinoSkip }, async () => {
    const collector = createPinoCollector('debug');
    const kerberos = createKerberosWithLogger(collector.logger);

    const isAllowed = await kerberos.isAllowed({
      principal: principalsPolicy.sally,
      action: 'view',
      resource: resourcesPolicy.expense1,
    });

    assert.strictEqual(isAllowed, true);

    await collector.flush();

    const entries = collector.entries();
    const { lifecycleEntries, auditEntries } = splitLifecycleAndAuditEntries(entries);
    assert.strictEqual(lifecycleEntries.length, 2);
    assert.strictEqual(auditEntries.length, 1);
    assert.strictEqual(lifecycleEntries[0].event, 'IsAllowed.start');
    assert.strictEqual(lifecycleEntries[0].reqKind, 'IsAllowed');
    assert.strictEqual(lifecycleEntries[0].msg, 'Kerberos.js IsAllowed start!');
    assert.strictEqual(lifecycleEntries[1].event, 'IsAllowed.finish');
    assert.strictEqual(lifecycleEntries[1].reqKind, 'IsAllowed');
    assert.ok(typeof lifecycleEntries[1].duration === 'number');
    assert.strictEqual(lifecycleEntries[1].msg, 'Kerberos.js IsAllowed finish!');
    assert.strictEqual(auditEntries[0].component, 'Kerberos.js');
    assert.strictEqual(auditEntries[0].callId, 'call-123');
    assert.strictEqual(auditEntries[0].reqKind, 'IsAllowed');
    assert.strictEqual(auditEntries[0].action, 'view');
    assert.strictEqual(auditEntries[0].effect, Effect.Allow);
    assert.strictEqual(auditEntries[0].msg, 'Kerberos.js authorization decision for sally on expense1');
  });

  it('should log structured method errors with pino and rethrow validation errors', { skip: pinoSkip }, async () => {
    const collector = createPinoCollector('debug');
    const kerberos = createKerberosWithLogger(collector.logger);

    // Malformed arguments are programming errors: they always throw
    // (KerberosValidationError), regardless of logger presence or `onError`.
    await assert.rejects(
      () =>
        kerberos.isAllowed({
          principal: principalsPolicy.sally,
          resource: resourcesPolicy.expense1,
        }),
      { code: 'ALX_ERR_VALIDATION', name: 'KerberosValidationError' },
    );

    await collector.flush();

    const entries = collector.entries();
    const { lifecycleEntries, auditEntries } = splitLifecycleAndAuditEntries(entries);
    assert.strictEqual(auditEntries.length, 0);
    assert.strictEqual(lifecycleEntries.length, 3);

    assert.strictEqual(lifecycleEntries[0].event, 'IsAllowed.start');
    assert.strictEqual(lifecycleEntries[0].reqKind, 'IsAllowed');
    assert.strictEqual(lifecycleEntries[0].msg, 'Kerberos.js IsAllowed start!');

    assert.strictEqual(lifecycleEntries[1].level, 50);
    assert.strictEqual(lifecycleEntries[1].event, 'IsAllowed.error');
    assert.strictEqual(lifecycleEntries[1].reqKind, 'IsAllowed');
    assert.strictEqual(lifecycleEntries[1].callId, 'call-123');
    assert.ok(typeof lifecycleEntries[1].errorMessage === 'string');
    assert.ok(typeof lifecycleEntries[1].stack === 'string');
    assert.strictEqual(lifecycleEntries[1].msg, 'Kerberos.js IsAllowed error!');

    assert.strictEqual(lifecycleEntries[2].event, 'IsAllowed.finish');
    assert.strictEqual(lifecycleEntries[2].reqKind, 'IsAllowed');
    assert.ok(typeof lifecycleEntries[2].duration === 'number');
    assert.strictEqual(lifecycleEntries[2].msg, 'Kerberos.js IsAllowed finish!');
  });

  it('should rethrow method errors when logging is disabled', async () => {
    const kerberos = createKerberosWithLogger(false);

    await assert.rejects(
      async () => {
        await kerberos.isAllowed({
          principal: principalsPolicy.sally,
          resource: resourcesPolicy.expense1,
        });
      },
      { code: 'ALX_ERR_VALIDATION' },
    );
  });

  describe('audit completeness (wave-2)', () => {
    // Plain structured capture logger: info/debug/error only (no .log/.table),
    // so createLogger routes it to the structured writer.
    const createCaptureLogger = () => {
      const info = [];
      const debug = [];
      const errors = [];
      return {
        info: (entry, msg) => info.push({ ...entry, msg }),
        debug: (entry, msg) => debug.push({ ...entry, msg }),
        error: (entry, msg) => errors.push({ ...entry, msg }),
        captured: { info, debug, errors },
      };
    };

    const throwingPolicy = {
      resourcePolicy: {
        version: 'default',
        resource: 'broken',
        rules: [
          {
            actions: ['view'],
            effect: Effect.Allow,
            roles: ['USER'],
            condition: {
              match: () => {
                throw new Error('boom');
              },
            },
          },
        ],
      },
    };

    it('should record principal roles in every audit entry', async () => {
      const logger = createCaptureLogger();
      const kerberos = createKerberosWithLogger(logger);

      await kerberos.isAllowed({
        principal: principalsPolicy.sally,
        action: 'view',
        resource: resourcesPolicy.expense1,
      });

      const decision = logger.captured.info.find((entry) => entry.action === 'view');
      assert.deepEqual(decision.principalRoles, ['USER']);
    });

    it('should audit-log fail-closed batch denials with the evaluation-error reason', async () => {
      const logger = createCaptureLogger();
      const kerberos = new Kerberos([expensePolicy, throwingPolicy], [commonRolesPolicy], {
        logger: createLogger(logger),
      });

      const response = await kerberos.checkResources({
        principal: principalsPolicy.sally,
        resources: [
          { resource: { id: 'b1', kind: 'broken' }, actions: ['view'] },
          { resource: resourcesPolicy.expense1, actions: ['view'] },
        ],
      });

      // Response fail-closes without meta (no includeMeta requested)...
      assert.equal(response.results[0].actions.view, Effect.Deny);
      assert.equal(response.results[0].meta, undefined);

      // ...but the decision reaches the audit stream, marked as error-shaped.
      const failed = logger.captured.info.find((entry) => entry.resourceId === 'b1');
      assert.equal(failed.effect, Effect.Deny);
      assert.equal(failed.meta.actions.view.reason, 'evaluation-error');
      assert.equal(failed.meta.actions.view.errorName, 'KerberosPolicyError');
      // The healthy resource still logs normally.
      assert.ok(logger.captured.info.some((entry) => entry.resourceId === resourcesPolicy.expense1.id));
    });

    it("should audit-log the onError:'deny' fallback decision of isAllowed", async () => {
      const logger = createCaptureLogger();
      const deadCache = {
        async get() {
          throw new Error('ECONNRESET');
        },
      };
      const kerberos = new Kerberos([], [], {
        logger: createLogger(logger),
        cache: createPolicyCache(deadCache, { retry: { attempts: 1 } }),
        onError: 'deny',
      });

      const allowed = await kerberos.isAllowed({
        principal: principalsPolicy.sally,
        action: 'view',
        resource: resourcesPolicy.expense1,
      });

      assert.equal(allowed, false);
      const decision = logger.captured.info.find((entry) => entry.action === 'view');
      assert.equal(decision.effect, Effect.Deny);
      assert.equal(decision.meta.actions.view.reason, 'evaluation-error');
      assert.equal(decision.meta.actions.view.errorName, 'KerberosCacheError');
    });

    it('should enrich audit entries without changing the response with audit: { includeMeta: true }', async () => {
      const logger = createCaptureLogger();
      const kerberos = createKerberosWithLogger(logger, { audit: { includeMeta: true } });

      const response = await kerberos.checkResources({
        principal: principalsPolicy.sally,
        resources: [{ resource: resourcesPolicy.expense1, actions: ['view'] }],
      });

      // Response: no meta (the request did not ask for it).
      assert.equal(response.results[0].meta, undefined);
      // Audit entry: full resolution trace, forced by the engine-level option.
      const decision = logger.captured.info.find((entry) => entry.action === 'view');
      assert.ok(Array.isArray(decision.meta.resolution));
      assert.ok(decision.meta.resolution.some((entry) => entry.source === 'resource'));
    });

    it('should reject an invalid audit option at construction', () => {
      assert.throws(() => new Kerberos([expensePolicy], [commonRolesPolicy], { audit: 'yes' }), {
        code: 'ALX_ERR_INVALID_OPTION',
        name: 'KerberosConfigError',
      });
    });

    it('should emit the PlanResources result at info level, lifecycle events at debug', async () => {
      const logger = createCaptureLogger();
      const kerberos = createKerberosWithLogger(logger);

      await kerberos.planResources({
        principal: principalsPolicy.sally,
        resource: { kind: 'expense' },
        action: 'view',
      });

      // The plan result is a decision-level entry: it must survive a
      // production `level: 'info'` sink (README's "never goes unnoticed").
      const planResult = logger.captured.info.find((entry) => entry.event === 'PlanResources.result');
      assert.ok(planResult);
      assert.ok(typeof planResult.filterKind === 'string');
      // Lifecycle start/finish stay at debug.
      assert.ok(logger.captured.debug.some((entry) => entry.event === 'PlanResources.start'));
      assert.ok(logger.captured.debug.some((entry) => entry.event === 'PlanResources.finish'));
      assert.ok(!logger.captured.debug.some((entry) => entry.event === 'PlanResources.result'));
    });

    it('should warn once (and only once) when the audit logger keeps throwing', async () => {
      const warnings = [];
      const throwingLogger = {
        info() {
          throw new Error('sink down');
        },
        debug() {
          throw new Error('sink down');
        },
        error() {
          throw new Error('sink down');
        },
      };

      await withPatchedConsole({ warn: (message) => warnings.push(message) }, async () => {
        const kerberos = createKerberosWithLogger(throwingLogger);
        assert.equal(
          await kerberos.isAllowed({
            principal: principalsPolicy.sally,
            action: 'view',
            resource: resourcesPolicy.expense1,
          }),
          true,
        );
        await kerberos.isAllowed({
          principal: principalsPolicy.sally,
          action: 'view',
          resource: resourcesPolicy.expense1,
        });
      });

      assert.equal(warnings.length, 1);
      assert.match(warnings[0], /audit logger threw/);
    });
  });
});
