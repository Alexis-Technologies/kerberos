const { messageOf } = require('../error-tools.js');
const { KerberosCodecError, KerberosConfigError } = require('../errors.js');
const { isAbsent, readChoice, readRecord } = require('../options.js');
const { KINDS } = require('../parts.js');
const { assertStore, openReader, readRetry } = require('./reader.js');

const MAX_STRING_DOCUMENTS = 256;
const MAX_LAST_VALID = 1000;

/** Sets an entry of a Map with a size limit; the oldest one makes room. */
const setBounded = (map, limit, key, value) => {
  if (!map.has(key) && map.size >= limit) map.delete(map.keys().next().value);
  map.set(key, value);
};

const readCodec = ({ codec }) => {
  if (isAbsent(codec)) return null;
  if (typeof codec.deserialize === 'function') return codec;
  throw new KerberosConfigError(
    'Invalid codec option — pass createSafeExprCodec({ jsep }) from "@alexify/kerberos/codec", or an object with deserialize()',
  );
};

const readKeyPrefix = ({ keyPrefix }) => {
  if (isAbsent(keyPrefix)) return '';
  if (typeof keyPrefix === 'string') return keyPrefix;
  throw new KerberosConfigError('Invalid keyPrefix option — expected a string');
};

/**
 * Policies and derived-roles sets that live in the cache, as built instances.
 * An unchanged raw value is built once: objects are recognized by identity
 * (caches with a layer in memory return the same reference until the document
 * is replaced), strings by their text.
 */
class CachedDocuments {
  #reader;

  #codec;

  #keyPrefix;

  #onExhausted;

  #onCorrupt;

  #observer;

  // raw object → { key, built }. The key is compared too: the same object under
  // another key is built by another class.
  #objects = new WeakMap();

  // cache key → { raw, built }
  #strings = new Map();

  // cache key → the last instance built from it, only with 'last-valid'.
  #lastValid = new Map();

  constructor(store, settings, { observer, now }) {
    const onBreakerChange = (state) => observer.breakerChanged(state);
    this.#reader = openReader(store, settings.retry, { now, onBreakerChange });
    this.#codec = settings.codec;
    this.#keyPrefix = settings.keyPrefix;
    this.#onExhausted = settings.onExhausted;
    this.#onCorrupt = settings.onCorruptPolicy;
    this.#observer = observer;
  }

  get enabled() {
    return true;
  }

  /** The instance `build` makes of the document under the key, or `null` when there is none. */
  async read(name, build) {
    const key = `${this.#keyPrefix}${name}`;
    let value = null;
    try {
      value = await this.#reader.get(key);
    } catch (error) {
      return this.#degrade(key, error);
    }
    if (value === undefined || value === null) {
      this.#observer.cacheRead(key, 'miss');
      return null;
    }
    const known = this.#recall(key, value);
    if (known === null) return this.#build(key, value, build);
    this.#observer.cacheRead(key, 'hit');
    return known;
  }

  /** After the retries: fail, or count as a miss and let the policies in memory decide. */
  #degrade(key, error) {
    this.#observer.cacheRead(key, 'error', error);
    if (this.#onExhausted !== 'miss') throw error;
    this.#observer.requestFailed('CacheDegradedToMiss', null, null, error);
    return null;
  }

  #recall(key, value) {
    if (typeof value === 'object') {
      const known = this.#objects.get(value);
      return known !== undefined && known.key === key ? known.built : null;
    }
    const known = this.#strings.get(key);
    return known !== undefined && known.raw === value ? known.built : null;
  }

  #build(key, value, build) {
    try {
      const built = build(this.#codec === null ? value : this.#codec.deserialize(value));
      this.#observer.cacheRead(key, 'hit');
      if (typeof value === 'object') this.#objects.set(value, { key, built });
      else setBounded(this.#strings, MAX_STRING_DOCUMENTS, key, { raw: value, built });
      if (this.#onCorrupt === 'last-valid') setBounded(this.#lastValid, MAX_LAST_VALID, key, built);
      return built;
    } catch (error) {
      return this.#refuse(key, error);
    }
  }

  /**
   * A document that cannot be read is not a missing one: it may hold a DENY,
   * and the walk would go on to an ALLOW of the parent scope.
   */
  #refuse(key, cause) {
    const message = `Failed to deserialize cached policy for key "${key}": ${messageOf(cause)}`;
    const error = new KerberosCodecError(message, { cause });
    this.#observer.cacheRead(key, 'error', error);
    this.#observer.requestFailed('CacheDeserialize', null, null, error);
    if (this.#onCorrupt === 'miss') return null;
    const lastValid = this.#lastValid.get(key);
    if (lastValid !== undefined) return lastValid;
    throw error;
  }
}

/**
 * The `cache` part of an engine: policies and derived roles in a store, with
 * everything that says how to read them.
 */
const createPolicyCache = (store, options = {}) => {
  assertStore(store);
  readRecord(options, ['codec', 'keyPrefix', 'retry', 'onCorruptPolicy'], 'policy cache options');
  const settings = {
    codec: readCodec(options),
    keyPrefix: readKeyPrefix(options),
    retry: readRetry(options.retry, ['onExhausted']),
    onExhausted: readChoice(options.retry ?? {}, 'onExhausted', ['throw', 'miss']),
    onCorruptPolicy: readChoice(options, 'onCorruptPolicy', ['throw', 'last-valid', 'miss']),
  };
  return { kind: KINDS.cache, connect: (host) => new CachedDocuments(store, settings, host) };
};

module.exports = { createPolicyCache };
