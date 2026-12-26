const { Deadline, settleAll, withTimeout } = require('../async.js');
const { isKerberosError, messageOf } = require('../error-tools.js');
const { KerberosRelationsError } = require('../errors.js');

/** The options of one call to the `relations` resolver: `{ memo, callId, signal }`. */
class RelationCall extends Deadline {
  constructor(memo, callId) {
    super();
    this.memo = memo;
    this.callId = callId;
  }
}

const relationsOf = (candidates) => {
  const relations = new Set();
  for (const { relation } of candidates) relations.add(relation);
  return [...relations];
};

const toSet = (listed) => (listed instanceof Set ? listed : new Set(listed ?? []));

/**
 * Asks the `relations` resolver which relation-backed derived roles are active.
 * The resolver is user code: what it throws becomes the `cause` of a
 * `KerberosRelationsError`, whatever value it was, and an answer that does not
 * come within the timeout fails. A failure never reads as "not granted".
 */
class RelationRoles {
  #resolver;

  #timeoutMs;

  #observer;

  constructor({ relations, relationsTimeoutMs }, observer) {
    this.#resolver = relations;
    this.#timeoutMs = relationsTimeoutMs;
    this.#observer = observer;
  }

  get enabled() {
    return this.#resolver !== null;
  }

  /**
   * The active ones among `candidates` as name → `parentRoles`, `null` when
   * none is. `memo` is shared by every call of one request, so a resolver that
   * uses it works out each subproblem once.
   */
  async grant(candidates, req, memo, trace, otel) {
    const granted = this.enabled ? await this.#resolve(relationsOf(candidates), req, memo, otel) : null;
    const roles = new Map();
    for (const { name, parentRoles, relation } of candidates) {
      const entry = { source: 'relations', name, relation, matched: granted !== null && granted.has(relation) };
      if (entry.matched) roles.set(name, parentRoles ?? null);
      // Without a resolver the role can never be active: say so in the trace.
      if (granted === null) entry.reason = 'no-relations-resolver';
      trace?.push(entry);
    }
    return roles.size > 0 ? roles : null;
  }

  async #resolve(relations, req, memo, otel) {
    const mode = typeof this.#resolver.list === 'function' ? 'list' : 'check';
    const startedAt = this.#observer.relationsStarted();
    const args = { principal: req.P, resource: req.R, relations };
    const granted =
      mode === 'list'
        ? toSet(await this.#ask('list', args, memo, req.callId))
        : await this.#check(relations, req, memo);
    this.#observer.relationsResolved(otel, req, { relations, granted, mode, startedAt });
    return granted;
  }

  async #check(relations, req, memo) {
    const checks = [];
    for (const relation of relations) {
      checks.push(this.#ask('check', { principal: req.P, resource: req.R, relation }, memo, req.callId));
    }
    const answers = await settleAll(checks);
    const granted = new Set();
    for (let i = 0; i < answers.length; i++) if (answers[i] === true) granted.add(relations[i]);
    return granted;
  }

  async #ask(method, args, memo, callId) {
    const timedOut = () =>
      new KerberosRelationsError(`relations.${method} timed out after ${this.#timeoutMs}ms`, {
        code: 'ALX_ERR_RELATION_TIMEOUT',
      });
    const call = new RelationCall(memo, callId);
    const expire = (error) => Deadline.expire(call, error);
    const ask = async () => this.#resolver[method](args, call);
    try {
      return await withTimeout(ask(), this.#timeoutMs, timedOut, expire);
    } catch (error) {
      if (isKerberosError(error)) throw error;
      const message = `relations.${method} failed: ${messageOf(error)}`;
      throw new KerberosRelationsError(message, { code: 'ALX_ERR_RELATION_LOOKUP', cause: error });
    }
  }
}

module.exports = { RelationRoles };
