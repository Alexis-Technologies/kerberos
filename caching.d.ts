import type { KerberosPart, KerberosPolicyCache, PolicyCodec } from './index.js';

/**
 * Any store with a `get(key)`: keyv, cacheable, cache-manager, a `Map`. Storage,
 * TTL and invalidation belong to the store; Kerberos only reads.
 */
export type CacheLike = { get(key: string): unknown };

/** How reads of a store are repeated and given up. */
export type KerberosCacheRetry = {
  /** Read attempts per key. Default 3; `attempts: 1` disables retrying. */
  attempts?: number;
  /** Base backoff delay between attempts (exponential, default 25ms); `delayMs: 0` restores immediate retries. */
  delayMs?: number;
  /** Full-jitter randomization of the backoff delay (default true). */
  jitter?: boolean;
  /** Bound on each read attempt; a hung `get` counts as a failed attempt. Default 1000 ms; `0` waits without a limit. */
  timeoutMs?: number;
  /**
   * Circuit breaker, off by default. After `threshold` failed reads in a row
   * (default 5) reads fail at once with `ALX_ERR_UNAVAILABLE` for `resetMs`
   * (default 30000), then one trial read decides. `true` takes the defaults.
   */
  breaker?: boolean | { threshold?: number; resetMs?: number } | null;
};

export type KerberosPolicyCacheOptions = {
  /**
   * Turns a stored document into policies: `createSafeExprCodec({ jsep })` of
   * `@alexify/kerberos/codec`, or an object with a `deserialize` of your own.
   * Without it a value goes to the policy classes as it is.
   */
  codec?: PolicyCodec | null;
  /** Put before every key, to share a store between tenants or environments. */
  keyPrefix?: string | null;
  /** Defaults: `{ attempts: 3, delayMs: 25, jitter: true, timeoutMs: 1000 }`. */
  retry?: KerberosPolicyCacheRetry | null;
  /**
   * What a stored policy or derived-roles document that cannot be read means.
   * `'throw'` (default) raises `KerberosCodecError`, which follows `onError`.
   * `'last-valid'` keeps the last version of the document this engine could
   * build, as a Cerbos PDP does, and raises only when there is none. `'miss'`
   * reads it as absent, which drops any DENY it held.
   */
  onCorruptPolicy?: 'throw' | 'last-valid' | 'miss' | null;
};

export type KerberosPolicyCacheRetry = KerberosCacheRetry & {
  /**
   * What to do after the retry budget is exhausted: `'throw'` (default)
   * surfaces `KerberosCacheError` per the `onError` semantics; `'miss'` counts
   * the read as a cache miss so evaluation falls through to the remaining
   * static sources (opt-in degraded mode — a cache outage no longer disables
   * statically-resolvable decisions). Applies to the engine's policy reads
   * only.
   */
  onExhausted?: 'throw' | 'miss';
};

/**
 * Policies and derived roles that live in a store, as the `cache` option of an
 * engine. Policies in memory win over stored ones at the same scope.
 *
 * ```ts
 * import { createPolicyCache } from '@alexify/kerberos/caching';
 * import { createSafeExprCodec } from '@alexify/kerberos/codec';
 *
 * const cache = createPolicyCache(new Keyv(), { codec: createSafeExprCodec({ jsep }) });
 * const kerberos = new Kerberos(policies, derivedRoles, { cache });
 * ```
 */
export function createPolicyCache(store: CacheLike, options?: KerberosPolicyCacheOptions): KerberosPolicyCache;

/** `createCacheReader()`, as the `cache` option of a `RelationResolver`. */
export type KerberosCacheReader = KerberosPart<'cache-reader'>;

/**
 * Relationship documents that live in a store, as the `cache` option of a
 * `RelationResolver`. There is no degraded mode: a document that cannot be read
 * fails the call, because "not found" would widen access under an exclusion.
 */
export function createCacheReader(store: CacheLike, retry?: KerberosCacheRetry | null): KerberosCacheReader;
