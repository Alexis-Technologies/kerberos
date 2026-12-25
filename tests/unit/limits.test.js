'use strict';

/**
 * Bounded waits and bounded load: default deadlines, reads shared between
 * requests, the circuit breaker, the concurrency limiter and the abort signals
 * of user code. Nothing here waits for a real deadline.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const { Effect, Kerberos } = require('../../src/index.js');
const { Deadline, createLimiter, settleAll } = require('../../src/async.js');
const { createCacheReader, createPolicyCache } = require('../../caching.js');

const tick = () => new Promise((resolve) => setImmediate(resolve));
const never = () => new Promise(() => {});

/** Runs `fn` with timers that fire at once and returns the delays it asked for. */
const withInstantTimers = async (fn) => {
  const { setTimeout: realSetTimeout } = globalThis;
  const delays = [];
  globalThis.setTimeout = (callback, ms) => {
    delays.push(ms);
    return realSetTimeout(callback, 0);
  };
  try {
    await fn();
  } finally {
    globalThis.setTimeout = realSetTimeout;
  }
  return delays;
};

const allow = (resource, rest = {}) => ({
  resourcePolicy: {
    version: 'default',
    resource,
    rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
    ...rest,
  },
});

const principal = { id: 'sally', roles: ['USER'] };
const resource = { id: 'e1', kind: 'expense' };
const request = { principal, action: 'view', resource };

describe('createLimiter', () => {
  it('should not run a newcomer beside the waiting task that takes the released slot', async () => {
    const limit = createLimiter(1);
    let active = 0;
    let peak = 0;
    const task = async () => {
      active++;
      peak = Math.max(peak, active);
      await tick();
      active--;
    };
    const first = tick();
    const running = [limit(() => first), limit(task)];
    // Registered after the limiter's own reaction to `first`, so it runs when
    // the slot is released and the waiting task has not resumed yet.
    running.push(first.then(() => limit(task)));
    await Promise.all(running);
    assert.equal(peak, 1);
  });

  it('should never run more than max tasks and start them in the order they came', async () => {
    const limit = createLimiter(3);
    let active = 0;
    let peak = 0;
    const order = [];
    const running = [];
    for (let i = 0; i < 5000; i++) {
      const task = async () => {
        active++;
        peak = Math.max(peak, active);
        order.push(i);
        await null;
        active--;
      };
      running.push(limit(task));
    }
    await Promise.all(running);
    assert.equal(peak, 3);
    assert.deepEqual(
      order,
      Array.from({ length: 5000 }, (_, i) => i),
    );
  });

  it('should release the slot of a task that fails', async () => {
    const limit = createLimiter(1);
    const failing = limit(async () => {
      throw new Error('boom');
    });
    const next = limit(async () => 'done');
    await assert.rejects(failing, /boom/);
    assert.equal(await next, 'done');
  });
});

describe('Deadline', () => {
  it('should abort a signal read before the deadline', () => {
    const deadline = new Deadline();
    const { signal } = deadline;
    const reason = new Error('late');
    assert.equal(signal.aborted, false);
    Deadline.expire(deadline, reason);
    assert.equal(signal.aborted, true);
    assert.equal(signal.reason, reason);
  });

  it('should hand out an aborted signal after the deadline', () => {
    const deadline = new Deadline();
    const reason = new Error('late');
    Deadline.expire(deadline, reason);
    assert.equal(deadline.signal.aborted, true);
    assert.equal(deadline.signal.reason, reason);
  });
});

describe('default deadlines', () => {
  it('should give every cache read one second', async () => {
    const reader = createCacheReader({ get: never }, { delayMs: 0 }).connect();
    const delays = await withInstantTimers(() =>
      assert.rejects(reader.get('k'), { name: 'KerberosCacheError', code: 'ALX_ERR_CACHE_TIMEOUT' }),
    );
    assert.deepEqual(delays, [1000, 1000, 1000]);
  });

  it('should deny when the cache hangs and onError is deny', async () => {
    const kerberos = new Kerberos([allow('expense')], [], {
      cache: createPolicyCache({ get: never }),
      onError: 'deny',
    });
    await withInstantTimers(async () => assert.equal(await kerberos.isAllowed(request), false));
  });

  it('should give a relations resolver and a hook five seconds', async () => {
    const roles = [{ name: 'shared', definitions: [{ name: 'VIEWER', relation: 'viewer' }] }];
    const policy = allow('expense', {
      importDerivedRoles: ['shared'],
      rules: [{ actions: ['view'], effect: Effect.Allow, derivedRoles: ['VIEWER'] }],
    });
    const related = new Kerberos([policy], roles, { relations: { check: never } });
    const relationDelays = await withInstantTimers(() =>
      assert.rejects(related.isAllowed(request), { code: 'ALX_ERR_RELATION_TIMEOUT' }),
    );
    assert.deepEqual(relationDelays, [5000]);

    const hooked = new Kerberos([allow('expense')], [], { hooks: { beforeRequest: never } });
    const hookDelays = await withInstantTimers(() =>
      assert.rejects(hooked.isAllowed(request), { code: 'ALX_ERR_HOOK_TIMEOUT', timedOut: true }),
    );
    assert.deepEqual(hookDelays, [5000]);
  });

  it('should set no timer for a cache that answers synchronously or when the limit is 0', async () => {
    const delays = await withInstantTimers(async () => {
      assert.equal(
        await createCacheReader(new Map([['k', 1]]))
          .connect()
          .get('k'),
        1,
      );
      assert.equal(
        await createCacheReader({ get: async () => 2 }, { timeoutMs: 0 })
          .connect()
          .get('k'),
        2,
      );
    });
    assert.deepEqual(delays, []);
  });
});

describe('abort signals', () => {
  it('should abort the signal of a relations call that timed out', async () => {
    const roles = [{ name: 'shared', definitions: [{ name: 'VIEWER', relation: 'viewer' }] }];
    const policy = allow('expense', {
      importDerivedRoles: ['shared'],
      rules: [{ actions: ['view'], effect: Effect.Allow, derivedRoles: ['VIEWER'] }],
    });
    let seen = null;
    const list = (args, { signal }) => {
      seen = signal;
      return never();
    };
    const relations = { check: never, list };
    const kerberos = new Kerberos([policy], roles, { relations, relationsTimeoutMs: 5 });
    await assert.rejects(kerberos.isAllowed(request), { code: 'ALX_ERR_RELATION_TIMEOUT' });
    assert.equal(seen.aborted, true);
    assert.equal(seen.reason.code, 'ALX_ERR_RELATION_TIMEOUT');
  });

  it('should give every hook a signal of its own as the last argument', async () => {
    const signals = {};
    const keep = (name, position) => {
      const hook = (...args) => {
        signals[name] = args[position].signal;
      };
      return hook;
    };
    const hooks = {
      beforeRequest: keep('beforeRequest', 1),
      beforeResource: keep('beforeResource', 2),
      afterResource: (ctx, info, result, { signal }) => {
        signals.afterResource = signal;
        return never();
      },
      onError: keep('onError', 2),
      afterRequest: keep('afterRequest', 2),
    };
    const kerberos = new Kerberos([allow('expense')], [], { hooks, hooksTimeoutMs: 5 });
    await assert.rejects(kerberos.isAllowed(request), { code: 'ALX_ERR_HOOK_TIMEOUT', hook: 'afterResource' });
    const aborted = Object.keys(signals).filter((name) => signals[name].aborted);
    assert.equal(Object.keys(signals).length, 5);
    assert.deepEqual(aborted, ['afterResource']);
  });
});

describe('cache reads', () => {
  /** Counts the reads and the times the backend went from idle to busy. */
  const createCountingCache = (documents = {}) => {
    const stats = { reads: 0, waves: 0 };
    let active = 0;
    const get = async (key) => {
      stats.reads++;
      if (active === 0) stats.waves++;
      active++;
      await tick();
      active--;
      return documents[key];
    };
    return { cache: { get }, stats };
  };

  const scoped = {
    principal: { ...principal, scope: 'a.b' },
    action: 'view',
    resource: { ...resource, scope: 'a.b' },
  };

  it('should share one read of a key between concurrent requests', async () => {
    const { cache, stats } = createCountingCache({ 'resource:expense:default:': allow('expense') });
    const kerberos = new Kerberos([], [], { cache: createPolicyCache(cache) });
    const answers = await Promise.all(Array.from({ length: 100 }, () => kerberos.isAllowed(scoped)));
    assert.ok(answers.every((answer) => answer === true));
    // Three scopes for the principal, the role and the resource.
    assert.equal(stats.reads, 9);
  });

  it('should read again once a shared read is over', async () => {
    const { cache, stats } = createCountingCache();
    const reader = createCacheReader(cache).connect();
    await Promise.all([reader.get('k'), reader.get('k')]);
    await reader.get('k');
    assert.equal(stats.reads, 2);
  });

  it('should share a failure and forget it', async () => {
    let reads = 0;
    const get = async () => {
      reads++;
      if (reads === 1) throw new Error('down');
      return 'up';
    };
    const reader = createCacheReader({ get }, { attempts: 1 }).connect();
    const settled = await Promise.allSettled([reader.get('k'), reader.get('k')]);
    assert.deepEqual(
      settled.map(({ status }) => status),
      ['rejected', 'rejected'],
    );
    assert.equal(await reader.get('k'), 'up');
  });

  it('should need three waves of reads for a request with derived roles', async () => {
    const policy = allow('expense', {
      importDerivedRoles: ['one', 'two'],
      rules: [{ actions: ['view'], effect: Effect.Allow, derivedRoles: ['A', 'B'] }],
    });
    const set = (name, role) => ({
      name,
      definitions: [{ name: role, parentRoles: ['USER'], condition: { match: () => true } }],
    });
    const { cache, stats } = createCountingCache({
      'resource:expense:default:': policy,
      'derivedRoles:one': set('one', 'A'),
      'derivedRoles:two': set('two', 'B'),
    });
    const kerberos = new Kerberos([], [], { cache: createPolicyCache(cache) });
    assert.equal(await kerberos.isAllowed(scoped), true);
    assert.deepEqual(stats, { reads: 11, waves: 3 });
  });

  it('should trace the lookups in the same order whatever answers first', async () => {
    const get = async (key) => {
      if (!key.startsWith('resource:')) await tick();
      return key === 'resource:expense:default:' ? allow('expense') : undefined;
    };
    const kerberos = new Kerberos([], [], { cache: createPolicyCache({ get }) });
    const { results } = await kerberos.checkResources({
      principal: { id: 'sally', roles: ['USER', 'ADMIN'] },
      resources: [{ resource, actions: ['view'] }],
      includeMeta: true,
    });
    const order = results[0].meta.resolution.map(({ source, id }) => `${source}:${id}`);
    assert.deepEqual(order, ['principal:sally', 'role:USER', 'role:ADMIN', 'resource:expense']);
  });

  it('should not read further once a principal policy decided', async () => {
    const own = {
      principalPolicy: {
        version: 'default',
        principal: 'sally',
        rules: [{ resource: 'expense', actions: [{ action: 'view', effect: Effect.Allow }] }],
      },
    };
    const get = async () => {
      throw new Error('down');
    };
    const kerberos = new Kerberos([own], [], { cache: createPolicyCache({ get }) });
    assert.equal(await kerberos.isAllowed(request), true);
  });
});

describe('circuit breaker', () => {
  const createBackend = () => {
    const backend = { error: new Error('down'), reads: 0 };
    backend.get = async (key) => {
      backend.reads++;
      if (backend.error !== null) throw backend.error;
      return key;
    };
    return backend;
  };
  const refused = { name: 'KerberosCacheError', code: 'ALX_ERR_UNAVAILABLE' };
  const failed = { name: 'KerberosCacheError', code: 'ALX_ERR_CACHE_READ' };

  it('should open after the threshold, let one trial through and close on success', async () => {
    let time = 0;
    const backend = createBackend();
    const retry = { attempts: 1, breaker: { threshold: 2, resetMs: 100 } };
    const reader = createCacheReader(backend, retry).connect({ now: () => time });

    await assert.rejects(reader.get('a'), failed);
    await assert.rejects(reader.get('b'), failed);
    time = 40;
    await assert.rejects(reader.get('c'), { ...refused, details: { retryAfterMs: 60 } });
    assert.equal(backend.reads, 2);

    // Half-open: the trial fails and the circuit opens again.
    time = 100;
    await assert.rejects(reader.get('a'), failed);
    await assert.rejects(reader.get('a'), refused);
    assert.equal(backend.reads, 3);

    backend.error = null;
    time = 200;
    const [trial, other] = await Promise.allSettled([reader.get('a'), reader.get('b')]);
    assert.equal(trial.value, 'a');
    assert.equal(other.reason.code, 'ALX_ERR_UNAVAILABLE');
    assert.equal(await reader.get('b'), 'b');
  });

  it('should count failures in a row only', async () => {
    const backend = createBackend();
    const { error } = backend;
    const reader = createCacheReader(backend, { attempts: 1, breaker: { threshold: 2 } }).connect();
    for (let i = 0; i < 3; i++) {
      backend.error = error;
      await assert.rejects(reader.get('a'), failed);
      backend.error = null;
      assert.equal(await reader.get('a'), 'a');
    }
  });

  it('should not open on a programming error of the adapter', async () => {
    const backend = createBackend();
    backend.error = new TypeError('adapter bug');
    const reader = createCacheReader(backend, { breaker: { threshold: 1 } }).connect();
    await assert.rejects(reader.get('a'), failed);
    await assert.rejects(reader.get('a'), failed);
    assert.equal(backend.reads, 2);
  });

  it('should stop asking a dead cache in degraded mode', async () => {
    const backend = createBackend();
    const cacheRetry = { delayMs: 0, onExhausted: 'miss', breaker: true };
    const kerberos = new Kerberos([allow('expense')], [], { cache: createPolicyCache(backend, { retry: cacheRetry }) });
    for (let i = 0; i < 5; i++) assert.equal(await kerberos.isAllowed(request), true);
    const { reads } = backend;
    for (let i = 0; i < 20; i++) assert.equal(await kerberos.isAllowed(request), true);
    assert.equal(backend.reads, reads);
  });

  it('should be off by default', async () => {
    const backend = createBackend();
    const reader = createCacheReader(backend, { attempts: 1 }).connect();
    for (let i = 0; i < 10; i++) await assert.rejects(reader.get('a'), failed);
    assert.equal(backend.reads, 10);
  });

  it('should refuse wrong options', () => {
    const invalid = { code: 'ALX_ERR_INVALID_OPTION' };
    const wrong = [
      { breaker: { treshold: 1 } },
      { breaker: { threshold: 0 } },
      { breaker: 'on' },
      { attempts: Number.NaN },
      { timeoutMs: -1 },
      { jitter: 'yes' },
    ];
    for (const cacheRetry of wrong) {
      assert.throws(
        () => new Kerberos([], [], { cache: createPolicyCache(new Map(), { retry: cacheRetry }) }),
        invalid,
      );
    }
  });
});

describe('in-memory policy keys', () => {
  it('should keep ids, versions and scopes with dots apart', async () => {
    const wide = allow('a', { scope: 'b.c', version: 'default' });
    const dotted = allow('a.default', {
      version: 'b',
      scope: 'c',
      rules: [{ actions: ['edit'], effect: Effect.Allow, roles: ['USER'] }],
    });
    const kerberos = new Kerberos([wide, dotted], []);
    const ask = (action, target) => kerberos.isAllowed({ principal, action, resource: { id: '1', ...target } });
    assert.equal(await ask('view', { kind: 'a', scope: 'b.c' }), true);
    assert.equal(await ask('edit', { kind: 'a', scope: 'b.c' }), false);
    assert.equal(await ask('edit', { kind: 'a.default', policyVersion: 'b', scope: 'c' }), true);
    assert.equal(await ask('view', { kind: 'a.default', policyVersion: 'b', scope: 'c' }), false);
  });

  it('should still refuse two policies of one id, version and scope', () => {
    assert.throws(() => new Kerberos([allow('a'), allow('a')], []), { code: 'ALX_ERR_DUPLICATE_POLICY' });
  });
});

describe('settleAll', () => {
  it('should wait for every sibling before it rethrows the first rejection', async () => {
    let isSettled = false;
    const settleLate = async () => {
      await tick();
      isSettled = true;
    };
    await assert.rejects(settleAll([Promise.reject(new Error('first')), settleLate()]), /first/);
    assert.equal(isSettled, true);
  });
});
