'use strict';

/**
 * What an operator sees: diagnostics channels, error codes in every sink,
 * bounded metric labels and the state of the cache circuit.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const diagnostics = require('node:diagnostics_channel');

const { Effect, Kerberos } = require('../../src/index.js');
const { RelationResolver } = require('../../relations.js');
const browserRuntime = require('../../src/runtime/browser.js');
const { CHANNEL_NAMES } = require('../../src/events.js');
const { createLogger } = require('../../logging.js');
const { createTelemetry } = require('../../telemetry.js');
const { createPolicyCache } = require('../../caching.js');
const { planner } = require('../../planning.js');

const allow = (resource, rest = {}) => ({
  resourcePolicy: {
    version: 'default',
    resource,
    rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'], ...rest }],
  },
});
const broken = allow('expense', {
  condition: {
    match: () => {
      throw new Error('boom');
    },
  },
});

const principal = { id: 'sally', roles: ['USER'], attr: { salary: 1 } };
const resource = { id: 'e1', kind: 'expense', attr: { secret: 'x' } };
const request = { principal, action: 'view', resource };

/** Collects what the channels publish while `fn` runs. */
const collect = async (names, fn) => {
  const messages = [];
  const listener = (message, name) => messages.push({ name, message });
  for (const name of names) diagnostics.channel(name).subscribe(listener);
  try {
    await fn();
  } finally {
    for (const name of names) diagnostics.channel(name).unsubscribe(listener);
  }
  return messages;
};

/** A meter that keeps every measurement by instrument name. */
const createMeter = () => {
  const records = {};
  const create = (name) => {
    records[name] = [];
    const keep = (value, attributes) => records[name].push(attributes);
    return { add: keep, record: keep };
  };
  return { meter: { createCounter: create, createHistogram: create }, records };
};

const captureWarnings = async (fn) => {
  const { warn } = console;
  const warnings = [];
  console.warn = (message) => warnings.push(message);
  try {
    await fn();
  } finally {
    console.warn = warn;
  }
  return warnings;
};

describe('diagnostics channels', () => {
  const channelNames = [...new Set(Object.values(CHANNEL_NAMES))];

  it('should publish the events of a check without attributes', async () => {
    const kerberos = new Kerberos([allow('expense')], [], { planner });
    const messages = await collect(channelNames, () => kerberos.isAllowed(request));
    assert.deepEqual(
      messages.map(({ name, message }) => [name, message.event]),
      [
        ['alexify:kerberos:request', 'request:start'],
        ['alexify:kerberos:decision', 'decision'],
        ['alexify:kerberos:request', 'request:end'],
      ],
    );
    const { message: decision } = messages[1];
    assert.equal(decision.source, 'engine');
    assert.deepEqual(decision.actions, { view: Effect.Allow });
    assert.deepEqual(decision.principal, { id: 'sally', roles: ['USER'] });
    assert.doesNotMatch(JSON.stringify(messages), /salary|secret/);
  });

  it('should publish plans, cache reads and relation checks', async () => {
    const policy = allow('expense');
    const cache = new Map([['resource:expense:default:', policy]]);
    const kerberos = new Kerberos([], [], { planner, cache: createPolicyCache(cache) });
    const schema = { relationSchema: { definitions: { user: {}, doc: { relations: { viewer: ['user'] } } } } };
    const resolver = new RelationResolver({ schema, tuples: ['doc:d1#viewer@user:sally'] });
    const messages = await collect(channelNames, async () => {
      await kerberos.planResources({ principal, action: 'view', resource: { kind: 'expense' } });
      await resolver.check({ resource: 'doc:d1', subject: 'user:sally', relation: 'viewer' });
    });
    const events = new Set(messages.map(({ message }) => `${message.source} ${message.event}`));
    for (const expected of ['engine plan', 'engine cache:hit', 'engine cache:miss', 'relations relation:checked']) {
      assert.ok(events.has(expected), `${expected} in ${[...events].join(', ')}`);
    }
  });

  it('should build no payload without a subscriber', async () => {
    const kerberos = new Kerberos([allow('expense')], [], { planner });
    const roles = ['USER'];
    let copies = 0;
    roles[Symbol.iterator] = function* iterate() {
      copies++;
      yield 'USER';
    };
    const ask = () => kerberos.isAllowed({ ...request, principal: { id: 'sally', roles } });
    await ask();
    const silent = copies;
    await collect(['alexify:kerberos:decision'], ask);
    assert.ok(copies - silent > silent, 'the decision payload copies the roles');
  });

  it('should have a silent channel in browsers', () => {
    const channel = browserRuntime.getChannel('alexify:kerberos:request');
    assert.equal(channel.hasSubscribers, false);
    assert.doesNotThrow(() => channel.publish({}));
  });
});

describe('error codes for observers', () => {
  const code = 'ALX_ERR_CONDITION_FAILED';

  it('should carry the code in events, audit entries and the metadata', async () => {
    const events = [];
    const entries = [];
    const logger = { info: (entry) => entries.push(entry), debug() {}, error: (entry) => entries.push(entry) };
    const kerberos = new Kerberos([broken], [], { logger: createLogger(logger), onError: 'deny' });
    for (const name of ['request:error', 'request:end', 'decision']) {
      kerberos.on(name, (payload) => events.push([name, payload.errorCode]));
    }
    await kerberos.isAllowed(request);
    assert.deepEqual(events, [
      ['request:error', code],
      ['decision', code],
      ['request:end', code],
    ]);
    const [failure, decision] = entries;
    assert.equal(failure.errorCode, code);
    assert.deepEqual(decision.meta.actions.view, {
      reason: 'evaluation-error',
      errorName: 'KerberosPolicyError',
      errorCode: code,
    });
    const { results } = await kerberos.checkResources({
      principal,
      resources: [{ resource, actions: ['view'] }],
      includeMeta: true,
    });
    assert.equal(results[0].meta.actions.view.errorCode, code);
  });

  it('should label failed requests and failed cache reads with error.type', async () => {
    const { meter, records } = createMeter();
    const attributes = {};
    const span = { setAttribute: (name, value) => (attributes[name] = value), end() {} };
    const tracer = { startSpan: () => span };
    const kerberos = new Kerberos([broken], [], { onError: 'deny', telemetry: createTelemetry({ meter, tracer }) });
    await kerberos.isAllowed(request);
    assert.equal(attributes['error.type'], code);
    assert.deepEqual(records['kerberos.request.duration'], [
      { 'kerberos.req_kind': 'IsAllowed', error: true, 'error.type': code },
    ]);

    const corrupt = createMeter();
    const cache = new Map([['principal:sally:default:', '{']]);
    const cached = new Kerberos([], [], {
      cache: createPolicyCache(cache),
      onError: 'deny',
      telemetry: createTelemetry({ meter: corrupt.meter }),
    });
    await cached.isAllowed(request);
    assert.deepEqual(corrupt.records['kerberos.cache.requests'], [
      { 'kerberos.cache.result': 'error', 'error.type': 'ALX_ERR_CORRUPT_DOCUMENT' },
    ]);
  });
});

describe('metric labels', () => {
  const kindsOf = async (policies, kinds, options = {}) => {
    const { meter, records } = createMeter();
    const kerberos = new Kerberos(policies, [], { telemetry: createTelemetry({ meter }), ...options });
    for (const kind of kinds) await kerberos.isAllowed({ ...request, resource: { id: '1', kind } });
    return records['kerberos.decisions'].map((record) => record['kerberos.resource.kind']);
  };

  it('should count kinds no policy names as _other', async () => {
    const own = {
      principalPolicy: {
        version: 'default',
        principal: 'sally',
        rules: [
          { resource: 'report', actions: [{ action: 'view', effect: Effect.Allow }] },
          { resource: 'tmp*', actions: [{ action: 'view', effect: Effect.Allow }] },
        ],
      },
    };
    const kinds = ['leave-request', 'leave--request', 'report', 'tmp1', 'invented'];
    assert.deepEqual(await kindsOf([allow('leave-request'), own], kinds), [
      'leave-request',
      'leave-request',
      'report',
      '_other',
      '_other',
    ]);
  });

  it('should keep the kind as it came when policies live in a cache', async () => {
    assert.deepEqual(await kindsOf([], ['expense', 'invented'], { cache: createPolicyCache(new Map()) }), [
      'expense',
      'invented',
    ]);
  });
});

describe('cache circuit', () => {
  it('should report every change of state to events, metrics and the log', async () => {
    const { meter, records } = createMeter();
    const states = [];
    const logged = [];
    const logger = {
      info: (entry) => logged.push(['info', entry]),
      debug() {},
      error: (entry) => logged.push(['error', entry]),
    };
    let isDown = true;
    const get = async () => {
      if (isDown) throw new Error('down');
      return undefined;
    };
    const kerberos = new Kerberos([allow('expense')], [], {
      cache: createPolicyCache(
        { get },
        { retry: { attempts: 1, onExhausted: 'miss', breaker: { threshold: 1, resetMs: 0 } } },
      ),
      logger: createLogger(logger),
      telemetry: createTelemetry({ meter }),
    });
    kerberos.on('cache:breaker', ({ state }) => states.push(state));
    const readOnce = () => kerberos.isAllowed(request);
    await readOnce();
    isDown = false;
    await readOnce();
    assert.equal(states[0], 'open');
    assert.equal(states.at(-1), 'closed');
    assert.ok(states.includes('half-open'));
    assert.deepEqual(
      records['kerberos.cache.breaker.changes'].map((record) => record['kerberos.cache.breaker.state']),
      states,
    );
    const changes = logged.filter(([, entry]) => entry.event === 'Cache.breaker');
    assert.deepEqual(
      changes.map(([level, entry]) => [level, entry.state]),
      states.map((state) => [state === 'open' ? 'error' : 'info', state]),
    );
  });
});

describe('console warnings', () => {
  const breakListener = async (options) => {
    const kerberos = new Kerberos([allow('expense')], [], { maxListeners: 1, ...options });
    for (let i = 0; i < 2; i++) {
      kerberos.on('decision', () => {
        throw new Error('listener');
      });
    }
    await kerberos.isAllowed(request);
  };

  it('should warn about a leak and a failing listener without a logger', async () => {
    const warnings = await captureWarnings(() => breakListener({}));
    assert.equal(warnings.length, 2);
  });

  it('should print nothing with logger: false', async () => {
    const warnings = await captureWarnings(() => breakListener({ logger: false }));
    assert.deepEqual(warnings, []);
  });

  it('should print nothing with logger: false in the resolver', async () => {
    const schema = { relationSchema: { definitions: { user: {}, doc: { relations: { viewer: ['user'] } } } } };
    const warnings = await captureWarnings(async () => {
      const resolver = new RelationResolver({ schema, logger: false });
      resolver.on('request:start', () => {
        throw new Error('listener');
      });
      await resolver.check({ resource: 'doc:d1', subject: 'user:sally', relation: 'viewer' });
    });
    assert.deepEqual(warnings, []);
  });
});
