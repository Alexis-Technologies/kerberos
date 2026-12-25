const { createCacheReader } = require('../caching/cache.js');
const { createSafeExprCodec } = require('../caching/codec.js');
const { messageOf } = require('../error-tools.js');
const { KerberosCodecError } = require('../errors.js');

const MAX_STRING_DOCUMENTS = 256;
const MAX_LAST_VALID = 1000;

/** Sets an entry of a Map with a size limit; the oldest one makes room. */
const setBounded = (map, limit, key, value) => {
  if (!map.has(key) && map.size >= limit) map.delete(map.keys().next().value);
  map.set(key, value);
};

const createDeserialize = (codec) => {
  if (codec === null) return (value) => value;
  const { deserialize } = codec;
  if (typeof deserialize === 'function') return (value) => codec.deserialize(value);
  const safeCodec = createSafeExprCodec(codec);
  return (value) => safeCodec.deserialize(value);
};

/**
 * Policies and derived-roles sets that live in the cache, as built instances.
 * An unchanged raw value is built once: objects are recognized by identity
 * (caches with a layer in memory return the same reference until the document
 * is replaced), strings by their text.
 */
class CachedDocuments {
  #reader;

  #deserialize;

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

  constructor(settings, observer, now) {
    const onBreakerChange = (state) => observer.breakerChanged(state);
    this.#reader = createCacheReader(settings.cache, settings.cacheRetry, { now, onBreakerChange });
    this.#deserialize = createDeserialize(settings.codec);
    this.#keyPrefix = settings.cacheKeyPrefix;
    this.#onExhausted = settings.cacheOnExhausted;
    this.#onCorrupt = settings.onCorruptPolicy;
    this.#observer = observer;
  }

  get enabled() {
    return this.#reader.enabled;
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
      const built = build(this.#deserialize(value));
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

module.exports = { CachedDocuments };
