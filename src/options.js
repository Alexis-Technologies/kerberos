/**
 * Checks shared by the constructors of the engine and the relations resolver.
 * An option nobody reads is refused: `onerror: 'deny'` or a cache without
 * `get()` would otherwise switch a protection off without a word.
 */

const { KerberosConfigError } = require('./errors.js');

// Every wait of a request has a limit (0 lifts it), and so has a fan-out
// (Infinity lifts it).
const DEFAULT_HOOKS_TIMEOUT_MS = 5000;
const DEFAULT_MAX_CONCURRENCY = 64;

const isRecord = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

const isAbsent = (value) => value === undefined || value === null;

/** `options` as an object; refuses keys outside `allowed`. */
const readRecord = (options, allowed, label) => {
  if (!isRecord(options)) throw new KerberosConfigError(`Invalid ${label} — expected an object`);
  for (const key of Object.keys(options)) {
    if (!allowed.includes(key)) {
      throw new KerberosConfigError(
        `Invalid ${label} — unknown option "${key}" (expected one of ${allowed.join(', ')})`,
      );
    }
  }
  return options;
};

const readDuration = (options, name, fallback) => {
  const value = options[name];
  if (isAbsent(value)) return fallback;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new KerberosConfigError(`Invalid ${name} option — expected a non-negative finite number`);
  }
  return value;
};

/** A count of at least 1; `Infinity` means no limit. */
const readLimit = (options, name, fallback) => {
  const value = options[name];
  if (isAbsent(value)) return fallback;
  if (typeof value !== 'number' || Number.isNaN(value) || value < 1) {
    throw new KerberosConfigError(`Invalid ${name} option — expected a number >= 1`);
  }
  return value;
};

const readBoolean = (options, name, fallback) => {
  const value = options[name];
  if (isAbsent(value)) return fallback;
  if (typeof value !== 'boolean') throw new KerberosConfigError(`Invalid ${name} option — expected true or false`);
  return value;
};

const readChoice = (options, name, choices) => {
  const value = options[name];
  if (isAbsent(value)) return choices[0];
  if (!choices.includes(value)) {
    const expected = choices.map((choice) => `'${choice}'`).join(' or ');
    throw new KerberosConfigError(`Invalid ${name} option "${String(value)}" — expected ${expected}`);
  }
  return value;
};

const readMaxListeners = (options) => {
  const value = options.maxListeners;
  if (isAbsent(value)) return undefined;
  if (!Number.isInteger(value) || value < 0) {
    const expected = 'expected a non-negative integer (0 disables the warning)';
    throw new KerberosConfigError(`Invalid maxListeners option — ${expected}`);
  }
  return value;
};

const readFunction = (options, name) => {
  const value = options[name];
  if (isAbsent(value)) return null;
  if (typeof value !== 'function') throw new KerberosConfigError(`Invalid ${name} option — expected a function`);
  return value;
};

const CACHE_RETRY_OPTIONS = ['attempts', 'delayMs', 'jitter', 'timeoutMs', 'breaker'];

/** `extra` names the keys that only one of the two readers of `cacheRetry` knows. */
const readCacheRetry = (options, extra = []) => {
  const { cacheRetry } = options;
  if (isAbsent(cacheRetry)) return null;
  return readRecord(cacheRetry, [...CACHE_RETRY_OPTIONS, ...extra], 'cacheRetry option');
};

/** Validation backends work in pairs: TypeBox schemas are compiled by Ajv. */
const assertBackends = ({ z, ajv, typebox }) => {
  if (!isAbsent(typebox) && isAbsent(ajv) && isAbsent(z)) {
    throw new KerberosConfigError('Invalid typebox option — TypeBox schemas are compiled with Ajv, pass `ajv` too');
  }
};

module.exports = {
  DEFAULT_HOOKS_TIMEOUT_MS,
  DEFAULT_MAX_CONCURRENCY,
  assertBackends,
  isAbsent,
  isRecord,
  readBoolean,
  readCacheRetry,
  readChoice,
  readDuration,
  readFunction,
  readLimit,
  readMaxListeners,
  readRecord,
};
