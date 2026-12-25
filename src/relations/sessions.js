/**
 * What one call of the resolver works with: the subject's side of the caveats
 * and the memos.
 *
 * A caller may pass a memo to share work between calls (the engine does so for
 * a batch). It has two levels. The outer Map is keyed by scope, resolved once
 * per call, and holds inner Maps with short keys:
 *
 * - `shared` (one per resolver) holds document reads and walks that no caveat
 *   touches, so a memo used with another resolver never leaks its documents;
 * - `decisions` (one per resolver, principal and context) holds `check|` and
 *   `lr|` results, which depend on both through caveats.
 *
 * Principals and contexts are told apart by reference: the same object shares
 * everything, another one never reuses an answer made for the first.
 */

let resolverCount = 0;

const getOrCreate = (map, key) => {
  let inner = map.get(key);
  if (inner === undefined) {
    inner = new Map();
    map.set(key, inner);
  }
  return inner;
};

const objectOrNull = (value) => (typeof value === 'object' && value !== null ? value : null);

class Sessions {
  #sharedKey;

  #tokens = new WeakMap();

  #tokenCount = 0;

  // The engine uses one principal and no context for a whole batch, so the last
  // key usually fits the next call.
  #last = { principal: undefined, context: undefined, key: '' };

  constructor() {
    resolverCount++;
    this.#sharedKey = `@@r${resolverCount}`;
  }

  open(args, memo, callId) {
    const principal = objectOrNull(args.principal);
    const context = objectOrNull(args.context);
    if (!(memo instanceof Map)) {
      // Nobody else sees this Map, and the prefixes of the keys keep the two
      // roles apart.
      const own = new Map();
      return { shared: own, decisions: own, principal, context, callId, sharesWork: false };
    }
    const shared = getOrCreate(memo, this.#sharedKey);
    const decisions = getOrCreate(memo, this.#decisionsKey(principal, context));
    return { shared, decisions, principal, context, callId, sharesWork: true };
  }

  #decisionsKey(principal, context) {
    if (principal === this.#last.principal && context === this.#last.context) return this.#last.key;
    const key = `${this.#sharedKey}:p${this.#tokenOf(principal)}:c${this.#tokenOf(context)}`;
    this.#last = { principal, context, key };
    return key;
  }

  #tokenOf(value) {
    if (value === null) return 0;
    let token = this.#tokens.get(value);
    if (token === undefined) {
      this.#tokenCount++;
      token = this.#tokenCount;
      this.#tokens.set(value, token);
    }
    return token;
  }
}

module.exports = { Sessions };
