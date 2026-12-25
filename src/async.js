/**
 * Waits, waves and limits shared by the engine, the resolver and the loader.
 * Platform-neutral: only `setTimeout`, `clearTimeout` and `AbortController`.
 */

const ignore = () => {};

/**
 * Waits for a promise no longer than `timeoutMs`; `0` waits without a limit.
 * On timeout the result rejects with `makeError()` and `onTimeout(error)` is
 * told, so the work can be cancelled. What the abandoned promise does later is
 * ignored. The hot path of every cached read and resolver call, hence one
 * promise and no `Promise.race`.
 *
 * @param {PromiseLike<unknown>} promise
 * @param {number} timeoutMs
 * @param {() => Error} makeError
 * @param {(error: Error) => void} [onTimeout]
 * @returns {PromiseLike<unknown>}
 */
const withTimeout = (promise, timeoutMs, makeError, onTimeout = ignore) => {
  if (!timeoutMs) return promise;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      const error = makeError();
      reject(error);
      onTimeout(error);
    }, timeoutMs);
    const succeed = (value) => {
      clearTimeout(timer);
      resolve(value);
    };
    const fail = (error) => {
      clearTimeout(timer);
      reject(error);
    };
    promise.then(succeed, fail);
  });
};

/**
 * The `signal` handed to user code that runs under a deadline. Its
 * `AbortController` exists only once somebody reads it: most callees ignore it,
 * and one per call is not free.
 */
class Deadline {
  #controller = null;

  #reason = null;

  get signal() {
    if (this.#controller === null) {
      this.#controller = new AbortController();
      if (this.#reason !== null) this.#controller.abort(this.#reason);
    }
    return this.#controller.signal;
  }

  /** Static, so the callee cannot reach it through the object it is given. */
  static expire(deadline, error) {
    deadline.#reason = error;
    if (deadline.#controller !== null) deadline.#controller.abort(error);
  }
}

/**
 * `allSettled` with the engine's error rule: every sibling settles, so no
 * rejection is left unawaited, then the FIRST rejection is rethrown. Otherwise
 * the values come back in input order. Plain values may stand among the
 * promises.
 *
 * @param {unknown[]} promises
 * @returns {Promise<unknown[]>}
 */
const settleAll = async (promises) => {
  // The first one is awaited at once. The rest may reject while it is awaited,
  // so their rejections are marked handled here.
  for (let i = 1; i < promises.length; i++) {
    if (promises[i] instanceof Promise) promises[i].catch(ignore);
  }
  const values = new Array(promises.length);
  let isRejected = false;
  let reason = null;
  for (let i = 0; i < promises.length; i++) {
    try {
      values[i] = await promises[i];
    } catch (error) {
      // The flag decides, never the reason: a rejection with `undefined` is a
      // rejection, and reading it as an answer would drop a DENY.
      if (!isRejected) reason = error;
      isRejected = true;
    }
  }
  if (isRejected) throw reason;
  return values;
};

const COMPACT_AFTER = 1024;

/**
 * At most `max` tasks run at once, the rest wait in FIFO order. A finished task
 * hands its slot to the next one directly: were it freed first, a newcomer
 * arriving in the same tick could take it as well.
 *
 * @param {number} max
 * @returns {(fn: () => Promise<unknown>) => Promise<unknown>}
 */
const createLimiter = (max) => {
  let active = 0;
  let queue = [];
  // A cursor instead of shift(), which moves the whole array.
  let head = 0;

  const release = () => {
    if (head === queue.length) {
      active--;
      return;
    }
    const start = queue[head];
    queue[head] = null;
    head++;
    if (head === queue.length || (head >= COMPACT_AFTER && head * 2 >= queue.length)) {
      queue = queue.slice(head);
      head = 0;
    }
    start();
  };

  return async (fn) => {
    if (active < max) active++;
    else await new Promise((resolve) => queue.push(resolve));
    try {
      return await fn();
    } finally {
      release();
    }
  };
};

module.exports = { Deadline, createLimiter, settleAll, withTimeout };
