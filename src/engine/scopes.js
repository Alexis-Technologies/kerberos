const { KerberosValidationError } = require('../errors.js');

// Every segment multiplies the work of a request (scopes × sources × cache
// reads), and the scope comes from the caller. The limit holds without a
// validation backend too and is far above any real hierarchy.
const MAX_SCOPE_SEGMENTS = 16;
const MAX_CACHED_CHAINS = 1000;

/** `.` and an absent scope both name the base scope. */
const normalizeScope = (scope) => (scope === '.' ? '' : (scope ?? ''));

/** The scopes to search, from the most specific one to the base scope. */
const getScopeSearchChain = (scope) => {
  const normalized = normalizeScope(scope);
  if (!normalized) return [''];
  const segments = normalized.split('.');
  if (segments.length > MAX_SCOPE_SEGMENTS) {
    throw new KerberosValidationError(
      `Scope exceeds the maximum depth of ${MAX_SCOPE_SEGMENTS} dot-segments (got ${segments.length})`,
      { code: 'ALX_ERR_SCOPE_TOO_DEEP' },
    );
  }
  const chain = [];
  for (let i = segments.length; i > 0; i--) chain.push(segments.slice(0, i).join('.'));
  chain.push('');
  return chain;
};

/**
 * `getScopeSearchChain` with a memo: a request resolves the same scope once per
 * source and role. Least recently used chains go first, so the scopes callers
 * invent cannot grow memory.
 */
const createScopeChains = () => {
  const chains = new Map();
  return (scope) => {
    const normalized = normalizeScope(scope);
    const cached = chains.get(normalized);
    const isFull = chains.size >= MAX_CACHED_CHAINS;
    if (cached !== undefined && !isFull) return cached;
    const chain = cached ?? getScopeSearchChain(normalized);
    // Map keeps insertion order: a hit moves to the end, a miss evicts the head.
    if (isFull) chains.delete(cached === undefined ? chains.keys().next().value : normalized);
    chains.set(normalized, chain);
    return chain;
  };
};

module.exports = { createScopeChains, getScopeSearchChain, normalizeScope };
