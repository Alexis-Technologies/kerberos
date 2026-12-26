const { withTimeout } = require('../async.js');
const { KerberosCacheError, KerberosConfigError } = require('../errors.js');
const { isAbsent, readBoolean, readDuration, readLimit, readRecord } = require('../options.js');
const { KINDS } = require('../parts.js');
const { createBreaker } = require('./breaker.js');

const DEFAULT_ATTEMPTS = 3;
// Retries back to back do not outlast a network blip and triple the load of a
// struggling backend, so they are spaced: full-jitter exponential backoff
// (delay in [0, delayMs × 2^(attempt-1)]).
const DEFAULT_DELAY_MS = 25;
const DEFAULT_TIMEOUT_MS = 1000;
const DEFAULT_BREAKER_THRESHOLD = 5;
const DEFAULT_BREAKER_RESET_MS = 30_000;

const RETRY_OPTIONS = ['attempts', 'delayMs', 'jitter', 'timeoutMs', 'breaker'];
const BREAKER_OPTIONS = ['threshold', 'resetMs'];

// A programming error of the cache adapter is not transient: a retry delays
// the failure, and it says nothing about the health of the backend.
const isDeterministic = (error) => error instanceof TypeError || error instanceof SyntaxError;

const ignore = () => {};

const isThenable = (value) => typeof value?.then === 'function';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const readBreaker = ({ breaker }) => {
  if (isAbsent(breaker) || breaker === false) return null;
  const options = readRecord(breaker === true ? {} : breaker, BREAKER_OPTIONS, 'retry.breaker option');
  return {
    threshold: readLimit(options, 'threshold', DEFAULT_BREAKER_THRESHOLD),
    resetMs: readDuration(options, 'resetMs', DEFAULT_BREAKER_RESET_MS),
  };
};

/** `extra` names the keys that only the caller of this function knows. */
const readRetry = (retry, extra = []) => {
  const options = isAbsent(retry) ? {} : readRecord(retry, [...RETRY_OPTIONS, ...extra], 'retry option');
  return {
    attempts: readLimit(options, 'attempts', DEFAULT_ATTEMPTS),
    delayMs: readDuration(options, 'delayMs', DEFAULT_DELAY_MS),
    jitter: readBoolean(options, 'jitter', true),
    timeoutMs: readDuration(options, 'timeoutMs', DEFAULT_TIMEOUT_MS),
    breaker: readBreaker(options),
  };
};

const assertStore = (store) => {
  // Reading a wrong backend as "no cache" would drop every stored DENY.
  if (typeof store?.get === 'function') return;
  throw new KerberosConfigError('Invalid cache store — expected an object with a get(key) method');
};

/**
 * Reads any store that exposes `get(key)` (keyv, cacheable, cache-manager, a
 * `Map`). Storage, TTL and invalidation belong to that store; Kerberos only
 * reads.
 *
 * - `get` is idempotent, so failed reads are retried (`attempts`, `delayMs`,
 *   `jitter`), except for deterministic adapter errors. A read that does not
 *   answer within `timeoutMs` is a failed attempt.
 * - Reads of one key that overlap share one call, across requests.
 * - With `breaker` set, a backend that keeps failing is left alone for a while.
 *
 * What is left surfaces as a `KerberosCacheError`.
 *
 * @returns {{ enabled: true, get: (key: string) => unknown }} `get` answers at once when the store does
 */
const openReader = (cache, settings, { now = Date.now, onBreakerChange = ignore } = {}) => {
  const { attempts, delayMs, jitter, timeoutMs, breaker } = settings;

  const timedOut = () => new KerberosCacheError(`timed out after ${timeoutMs}ms`, { code: 'ALX_ERR_CACHE_TIMEOUT' });

  const start = (key) => {
    try {
      return cache.get(key);
    } catch (error) {
      return Promise.reject(error);
    }
  };

  const readWithRetry = async (key, first = start(key)) => {
    let answer = first;
    for (let attempt = 1; ; attempt++) {
      try {
        // A synchronous cache answers without a timer.
        return isThenable(answer) ? await withTimeout(answer, timeoutMs, timedOut) : answer;
      } catch (error) {
        if (attempt >= attempts || isDeterministic(error)) {
          throw new KerberosCacheError(
            `Cache get("${key}") failed after ${attempt} attempt(s): ${error?.message ?? String(error)}`,
            { cause: error, code: error instanceof KerberosCacheError ? error.code : undefined },
          );
        }
        const backoffMs = delayMs * 2 ** (attempt - 1);
        if (backoffMs > 0) await sleep(jitter ? Math.random() * backoffMs : backoffMs);
      }
      answer = start(key);
    }
  };

  const inFlight = new Map();
  const share = (key, reading) => {
    inFlight.set(key, reading);
    const forget = () => inFlight.delete(key);
    reading.then(forget, forget);
    return reading;
  };

  if (breaker !== null) {
    const isFailure = ({ cause }) => !isDeterministic(cause);
    const read = createBreaker((key) => readWithRetry(key), {
      ...breaker,
      isFailure,
      now,
      onChange: onBreakerChange,
    });
    return { enabled: true, get: (key) => inFlight.get(key) ?? share(key, read(key)) };
  }

  // An answer that is there already needs no sharing.
  const get = (key) => {
    const shared = inFlight.get(key);
    if (shared !== undefined) return shared;
    const answer = start(key);
    return isThenable(answer) ? share(key, readWithRetry(key, answer)) : answer;
  };

  return { enabled: true, get };
};

/** The `cache` part of a relation resolver: tuple documents in a store. */
const createCacheReader = (store, retry) => {
  assertStore(store);
  const settings = readRetry(retry);
  return { kind: KINDS.cacheReader, connect: (host) => openReader(store, settings, host) };
};

module.exports = { assertStore, createCacheReader, openReader, readRetry };
