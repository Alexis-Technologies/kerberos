/**
 * Cerbos-style glob matching for policy name fields (actions, roles,
 * parentRoles, principal-policy resource, role-policy resource/allowActions).
 *
 * Semantics, verified against a live Cerbos PDP and Cerbos's own
 * `internal/util/globs_common.go` (globs compiled with `:` as the separator;
 * `fixGlob` rewrites a bare `*` to `**`):
 * - a bare `*` is special-cased and matches ANY value, `:` included;
 * - `**` matches across `:` segments;
 * - any other `*` matches within a single `:`-delimited segment only —
 *   `view:*` matches `view:public` but neither the bare `view` nor
 *   `view:a:b`, and `v*w` matches `view` but not `view:public`;
 * - patterns without a `*` are literal. Other gobwas-glob forms (`?`,
 *   `[...]`, `{a,b}`) are deliberately NOT supported — Cerbos's docs only
 *   document `*` wildcards, and anything fancier is treated here as literal
 *   text (recorded in conformance/DIVERGENCES.md).
 *
 * `rules[].derivedRoles` references are deliberately NOT globbed — Cerbos's
 * policy schema rejects `*` there (`^[\w\-\.]+$`).
 *
 * Platform-neutral, zero dependencies.
 */

const { ALL_ACTIONS } = require('./schemas');

// Cerbos sanitizes resource KIND names before they reach the rule table:
// `namer.SanitizedResource` (internal/namer/namer.go) replaces every run of
// `[^\w.]` with `_`, but only for names matching its legacy `oldNamePattern`.
// Both sides of a kind comparison go through it — the `resource` field of
// resource/principal/role policies AND the `resource.kind` of the request —
// so for Cerbos `a-b`, `a/b`, `a@b` and `a:b` are all the same kind `a_b`
// (two policies spelled that way are a duplicate-definition COMPILE error),
// and a glob like `gl*` matches the kind `gla:b` because the `:` is gone by
// the time the pattern runs. A pattern that itself contains `*` never
// matches the legacy pattern, so it is passed through unchanged — which is
// why `doc:*` matches NO kind at all in Cerbos.
//
// Verified against a live Cerbos 0.55.0 PDP; recorded in
// conformance/DIVERGENCES.md. Names are ASCII-only in Go's RE2
// (`[[:alpha:]]` / `[[:word:]]`), which is what `\w` means here too (no `u`
// flag), so the two regexes match the same strings.
const LEGACY_KIND_NAME = /^[A-Za-z][\w@.\-/]*(:[A-Za-z][\w@.\-/]*)*$/;
const NON_IDENTIFIER_CHARS = /[^\w.]+/g;
// Same class, non-global: `.test()` on a /g regex is stateful (lastIndex).
const HAS_NON_IDENTIFIER_CHAR = /[^\w.]/;

/**
 * Cerbos's resource-name sanitization, applied to one kind or one policy
 * `resource` field. Returns the value unchanged when it is not a legacy-shaped
 * name (a glob, a name starting with a digit, `a::b`, …).
 *
 * @param {string} kind
 * @returns {string}
 */
// One request asks for the same kind several times (the resource-policy
// lookup, then every principal/role policy along the chain), so the last
// answer is memoized — a string identity check instead of a regex test. One
// slot, no eviction policy needed.
let lastKind;
let lastSanitizedKind;

function sanitizeResourceKind(kind) {
  if (kind === lastKind) return lastSanitizedKind;
  // A kind made only of identifier characters sanitizes to itself, whatever
  // its shape — one unanchored test, no replace, no allocation.
  let sanitized = kind;
  if (typeof kind === 'string' && HAS_NON_IDENTIFIER_CHAR.test(kind) && LEGACY_KIND_NAME.test(kind)) {
    sanitized = kind.replace(NON_IDENTIFIER_CHARS, '_');
  }
  lastKind = kind;
  lastSanitizedKind = sanitized;
  return sanitized;
}

const STAR = 0;
const DOUBLE_STAR = 1;

/** Literal characters and stars; a run of stars is one token, and two or more cross segments. */
const tokenize = (pattern) => {
  const tokens = [];
  let i = 0;
  while (i < pattern.length) {
    if (pattern[i] !== '*') {
      tokens.push(pattern[i]);
      i++;
      continue;
    }
    const start = i;
    while (pattern[i] === '*') i++;
    tokens.push(i - start > 1 ? DOUBLE_STAR : STAR);
  }
  return tokens;
};

const isStar = (token) => typeof token === 'number';

// A star may match nothing, so reaching it also reaches what follows it.
const skipStars = (tokens, states) => {
  for (let t = 0; t < tokens.length; t++) if (states[t] === 1 && isStar(tokens[t])) states[t + 1] = 1;
};

/**
 * Follows every possible position in the pattern at once, one character at a
 * time: `value.length × tokens.length` steps whatever the pattern. A RegExp
 * with several stars backtracks instead, and each star multiplies the time by
 * the length of the value: a stored policy with six of them stops the process.
 */
const matchTokens = (tokens, value) => {
  let states = new Uint8Array(tokens.length + 1);
  let next = new Uint8Array(tokens.length + 1);
  states[0] = 1;
  skipStars(tokens, states);
  for (let i = 0; i < value.length; i++) {
    const char = value[i];
    next.fill(0);
    let isAlive = false;
    for (let t = 0; t < tokens.length; t++) {
      if (states[t] === 0) continue;
      const token = tokens[t];
      if (token === DOUBLE_STAR || (token === STAR && char !== ':')) next[t] = 1;
      else if (token === char) next[t + 1] = 1;
      else continue;
      isAlive = true;
    }
    if (!isAlive) return false;
    skipStars(tokens, next);
    const previous = states;
    states = next;
    next = previous;
  }
  return states[tokens.length] === 1;
};

/**
 * Compiles a glob into a predicate. One star, which is nearly every pattern in
 * practice, needs no walk: the value starts with what precedes the star, ends
 * with what follows it, and a single `*` leaves no `:` in between.
 *
 * @param {string} pattern
 * @returns {(value: string) => boolean}
 */
const compileGlob = (pattern) => {
  const tokens = tokenize(pattern);
  const at = tokens.findIndex(isStar);
  if (tokens.findLastIndex(isStar) !== at) return (value) => typeof value === 'string' && matchTokens(tokens, value);
  const prefix = pattern.slice(0, at);
  const suffix = pattern.slice(pattern.lastIndexOf('*') + 1);
  const isCrossing = tokens[at] === DOUBLE_STAR;
  const fixedLength = prefix.length + suffix.length;
  return (value) => {
    if (typeof value !== 'string' || value.length < fixedLength) return false;
    if (!value.startsWith(prefix) || !value.endsWith(suffix)) return false;
    if (isCrossing) return true;
    const colon = value.indexOf(':', prefix.length);
    return colon === -1 || colon >= value.length - suffix.length;
  };
};

// Bounded pattern → predicate cache for eval-time matching of patterns that are
// not precompiled at construction (derived-role parentRoles read back off the
// activation Map). Policies are static per instance, but dynamic/cache-backed
// policies could otherwise grow this without bound — evict FIFO like the
// codec's AST cache.
const MAX_CACHED_PATTERNS = 1000;
const compiledPatterns = new Map();

/**
 * Does one pattern match one value?
 *
 * @param {string} pattern
 * @param {string} value
 * @returns {boolean}
 */
function matchesPattern(pattern, value) {
  if (pattern === value) return true;
  if (pattern === ALL_ACTIONS) return true; // bare '*' — same token for every field
  if (typeof pattern !== 'string' || !pattern.includes('*')) return false;
  let matches = compiledPatterns.get(pattern);
  if (!matches) {
    if (compiledPatterns.size >= MAX_CACHED_PATTERNS) {
      compiledPatterns.delete(compiledPatterns.keys().next().value);
    }
    matches = compileGlob(pattern);
    compiledPatterns.set(pattern, matches);
  }
  return matches(value);
}

/**
 * Precompiles a list of patterns into an O(1)-for-exact matcher. Built once
 * per rule at policy construction (mirrors the existing `actionsSet`
 * optimization), so the hot path pays a Set lookup for literal patterns and a
 * glob test only when a rule actually uses globs.
 *
 * @param {readonly string[]} patterns
 * @returns {{ matchesAll: boolean, matches(value: string): boolean, matchesAny(values: Iterable<string>): boolean }}
 */
function compileMatcher(patterns) {
  const exact = new Set();
  const globs = [];
  let matchAll = false;
  for (const pattern of patterns) {
    if (pattern === ALL_ACTIONS) matchAll = true;
    else if (typeof pattern === 'string' && pattern.includes('*')) globs.push(compileGlob(pattern));
    else exact.add(pattern);
  }
  return {
    // True when the list contains a bare `*` — the only pattern that reaches
    // the anonymous bucket of a principal with no roles.
    matchesAll: matchAll,
    matches(value) {
      if (matchAll || exact.has(value)) return true;
      for (const matches of globs) if (matches(value)) return true;
      return false;
    },
    matchesAny(values) {
      for (const value of values) if (this.matches(value)) return true;
      return false;
    },
  };
}

/**
 * `compileMatcher` for a policy field that names a resource KIND
 * (principal-policy / role-policy `resource`): the pattern is sanitized the
 * way Cerbos sanitizes it at compile time. Callers must pass an equally
 * sanitized kind to `matches()` — use `sanitizeResourceKind` once per
 * request rather than once per rule.
 *
 * @param {string} pattern
 * @returns {{ matches(value: string): boolean, matchesAny(values: Iterable<string>): boolean }}
 */
function compileKindMatcher(pattern) {
  return compileMatcher([sanitizeResourceKind(pattern)]);
}

module.exports = { compileKindMatcher, compileMatcher, matchesPattern, sanitizeResourceKind };
