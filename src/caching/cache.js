const { withTimeout } = require('../async.js');
const { createBreaker } = require('../breaker.js');
const { KerberosCacheError, KerberosConfigError } = require('../errors.js');
const { isAbsent, readBoolean, readDuration, readLimit, readRecord } = require('../options.js');

const DEFAULT_ATTEMPTS = 3;
// Retries back to back do not outlast a network blip and triple the load of a
// struggling backend, so they are spaced: full-jitter exponential backoff
// (delay in [0, delayMs × 2^(attempt-1)]).
const DEFAULT_DELAY_MS = 25;
const DEFAULT_TIMEOUT_MS = 1000;
const DEFAULT_BREAKER_THRESHOLD = 5;
const DEFAULT_BREAKER_RESET_MS = 30_000;

const BREAKER_OPTIONS = ['threshold', 'resetMs'];

const DISABLED_READER = Object.freeze({ enabled: false, get: async () => undefined });

// A programming error of the cache adapter is not transient: a retry delays
// the failure, and it says nothing about the health of the backend.
const isDeterministic = (error) => error instanceof TypeError || error instanceof SyntaxError;

const ignore = () => {};

const isThenable = (value) => typeof value?.then === 'function';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const readBreaker = ({ breaker }) => {
  if (isAbsent(breaker) || breaker === false) return null;
  const options = readRecord(breaker === true ? {} : breaker, BREAKER_OPTIONS, 'cacheRetry.breaker option');
  return {
    threshold: readLimit(options, 'threshold', DEFAULT_BREAKER_THRESHOLD),
    resetMs: readDuration(options, 'resetMs', DEFAULT_BREAKER_RESET_MS),
  };
};

/**
 * Wraps any cache that exposes `get(key)` (keyv, cacheable, cache-manager, a
 * `Map`). Storage, TTL and invalidation belong to that cache; Kerberos only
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
 * @param {{ get: (key: string) => unknown } | false | null | undefined} cache
 * @param {{ attempts?: number, delayMs?: number, jitter?: boolean, timeoutMs?: number, breaker?: object | boolean } | null} [retry]
 * @param {{ now?: () => number, onBreakerChange?: (state: string) => void }} [deps]
 * @returns {{ enabled: boolean, get: (key: string) => unknown }} `get` answers at once when the cache does
 */
const createCacheReader = (cache, retry, { now = Date.now, onBreakerChange = ignore } = {}) => {
  if (isAbsent(cache) || cache === false) return DISABLED_READER;
  // Reading a wrong backend as "no cache" would drop every stored DENY.
  if (typeof cache.get !== 'function') {
    throw new KerberosConfigError('Invalid cache option — expected an object with a get(key) method');
  }

  const options = retry ?? {};
  const attempts = readLimit(options, 'attempts', DEFAULT_ATTEMPTS);
  const delayMs = readDuration(options, 'delayMs', DEFAULT_DELAY_MS);
  const jitter = readBoolean(options, 'jitter', true);
  const timeoutMs = readDuration(options, 'timeoutMs', DEFAULT_TIMEOUT_MS);
  const breaker = readBreaker(options);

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

module.exports = { createCacheReader };
