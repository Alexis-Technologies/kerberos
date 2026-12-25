const { KerberosCacheError } = require('./errors.js');

/**
 * Circuit breaker: after `threshold` failures in a row calls are refused at
 * once with `ALX_ERR_UNAVAILABLE` for `resetMs`, then a single trial call
 * decides. Without it every request waits out the retries of a dead backend and
 * adds to its load. `isFailure` leaves out errors that say nothing about the
 * health of the backend.
 *
 * @param {(key: string) => Promise<unknown>} fn
 * @param {{ threshold: number, resetMs: number, isFailure: (error: unknown) => boolean, now: () => number }} options
 */
const createBreaker = (fn, options) => {
  const { threshold, resetMs, isFailure, now } = options;
  let failures = 0;
  let openedAt = 0;
  let isTrialRunning = false;

  return async (key) => {
    const isOpen = failures >= threshold;
    if (isOpen) {
      const retryAfterMs = Math.max(resetMs - (now() - openedAt), 0);
      if (retryAfterMs > 0 || isTrialRunning) {
        throw new KerberosCacheError(`Cache get("${key}") refused: the circuit is open`, {
          code: 'ALX_ERR_UNAVAILABLE',
          details: { retryAfterMs },
        });
      }
      isTrialRunning = true;
    }
    try {
      const value = await fn(key);
      failures = 0;
      return value;
    } catch (error) {
      if (isFailure(error)) {
        failures++;
        if (failures >= threshold) openedAt = now();
      } else if (isOpen) {
        // The backend answered: what failed is not its health.
        failures = 0;
      }
      throw error;
    } finally {
      if (isOpen) isTrialRunning = false;
    }
  };
};

module.exports = { createBreaker };
