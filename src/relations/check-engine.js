const { messageOf } = require('../error-tools.js');
const { KerberosRelationsError } = require('../errors.js');
const { SUBJECT_WILDCARD_ID, subjectToString } = require('./entries.js');
const { InFlightCheck, waitWouldCycle } = require('./in-flight-check.js');

const NO_CONTEXT = Object.freeze({});

/**
 * How each node of a compiled permission is checked. Branches go one after
 * another on purpose: the first that decides saves the reads of the others.
 */
const NODE_CHECKS = {
  ref: (engine, node, resource, subject, session, depth, frame) =>
    engine.check(resource, node.name, subject, session, depth - 1, frame),

  union: async (engine, node, resource, subject, session, depth, frame) => {
    for (const child of node.children) {
      if (await engine.checkNode(child, resource, subject, session, depth, frame)) return true;
    }
    return false;
  },

  intersection: async (engine, node, resource, subject, session, depth, frame) => {
    for (const child of node.children) {
      if (!(await engine.checkNode(child, resource, subject, session, depth, frame))) return false;
    }
    return true;
  },

  exclusion: async (engine, node, resource, subject, session, depth, frame) => {
    if (!(await engine.checkNode(node.base, resource, subject, session, depth, frame))) return false;
    for (const child of node.subtract) {
      if (await engine.checkNode(child, resource, subject, session, depth, frame)) return false;
    }
    return true;
  },

  // `parent->view` asks for one reached object that grants, `parent.all->view`
  // for all of them, and reaching none is a "no" for both (as in SpiceDB).
  arrow: async (engine, node, resource, subject, session, depth, frame) => {
    const needsAll = node.all === true;
    const objects = engine.objectsOf(await engine.read(resource, node.via, session), session);
    if (objects.length === 0) return false;
    for (const { type, id } of objects) {
      const isGranted = await engine.check({ type, id }, node.target, subject, session, depth - 1, frame);
      if (isGranted !== needsAll) return isGranted;
    }
    return needsAll;
  },
};

/**
 * Whether a subject has a relation or a permission on a resource.
 *
 * Recursion is bounded by depth alone, as in SpiceDB: remembering visited nodes
 * gives wrong answers under an exclusion.
 */
class CheckEngine {
  #schema;

  #tuples;

  #maxDepth;

  #observer;

  constructor({ schema, tuples, maxDepth, observer }) {
    this.#schema = schema;
    this.#tuples = tuples;
    this.#maxDepth = maxDepth;
    this.#observer = observer;
  }

  /**
   * The answer when it is known, a promise of it otherwise: most subproblems of
   * a walk repeat, and a promise for each would cost more than the lookup.
   * `frame` is the record of the computation that is about to wait for this one.
   */
  check(resource, name, subject, session, depth, frame) {
    if (depth <= 0) {
      throw new KerberosRelationsError(
        `Relation check exceeded the maximum depth of ${this.#maxDepth} — the relationship graph is recursive or too deep`,
        { code: 'ALX_ERR_RELATION_DEPTH' },
      );
    }
    // A userset contains itself.
    if (subject.relation === name && subject.type === resource.type && subject.id === resource.id) return true;

    const key = `check|${resource.type}:${resource.id}#${name}@${subjectToString(subject)}`;
    const known = session.decisions.get(key);
    if (known === true || known === false) return known;
    if (!session.sharesWork) return this.#computeAlone(key, resource, name, subject, session, depth);
    const waiter = frame ?? new InFlightCheck();
    if (known === undefined) return this.#compute(key, resource, name, subject, session, depth, waiter);
    return this.#join(known, resource, name, subject, session, depth, waiter);
  }

  // A memo nobody else sees is walked by one computation: only what is finished
  // is worth keeping.
  async #computeAlone(key, resource, name, subject, session, depth) {
    const answer = await this.#evaluate(resource, name, subject, session, depth, null);
    session.decisions.set(key, answer);
    return answer;
  }

  /** Works a subproblem out, visible to others under `key` unless it is `null`. */
  async #compute(key, resource, name, subject, session, depth, waiter) {
    const { decisions } = session;
    const record = new InFlightCheck();
    waiter.waitingOn = record;
    if (key !== null) decisions.set(key, record);
    try {
      // Set before any other computation can run, so nobody sees it as `null`.
      record.promise = this.#evaluate(resource, name, subject, session, depth, record);
      const answer = await record.promise;
      if (key !== null) decisions.set(key, answer);
      return answer;
    } catch (error) {
      if (key !== null && decisions.get(key) === record) decisions.delete(key);
      throw error;
    } finally {
      waiter.waitingOn = null;
    }
  }

  /** Waits for a computation that is under way, or works the subproblem out when that cannot help. */
  async #join(record, resource, name, subject, session, depth, waiter) {
    if (!waitWouldCycle(record, waiter)) {
      waiter.waitingOn = record;
      try {
        return await record.promise;
      } catch {
        // The failure of another computation (its depth, a cache error) is no
        // answer for this one, which goes on with a depth of its own.
      } finally {
        waiter.waitingOn = null;
      }
    }
    return this.#compute(null, resource, name, subject, session, depth, waiter);
  }

  #evaluate(resource, name, subject, session, depth, frame) {
    if (this.#schema.getRelationSubjects(resource.type, name)) {
      return this.#checkRelation(resource, name, subject, session, depth, frame);
    }
    const node = this.#schema.getPermissionNode(resource.type, name);
    // A type or a name the schema does not have gives no access.
    return node ? this.checkNode(node, resource, subject, session, depth, frame) : false;
  }

  checkNode(node, resource, subject, session, depth, frame) {
    return NODE_CHECKS[node.kind](this, node, resource, subject, session, depth, frame);
  }

  // Subjects named directly and wildcards answer at once. Usersets need a check
  // of their own and wait until nothing cheaper has matched.
  async #checkRelation(resource, relation, subject, session, depth, frame) {
    const entries = await this.read(resource, relation, session);
    let usersets = null;
    for (const entry of entries) {
      const { type, id, relation: member } = entry.subject;
      const isSameKind = type === subject.type && member === subject.relation;
      if (isSameKind && (id === subject.id || (id === SUBJECT_WILDCARD_ID && member === null))) {
        if (this.#holds(entry.caveat, session)) return true;
      } else if (member !== null) {
        if (usersets === null) usersets = [entry];
        else usersets.push(entry);
      }
    }
    if (usersets === null) return false;
    for (const { subject: userset, caveat } of usersets) {
      if (!this.#holds(caveat, session)) continue;
      const { type, id, relation: member } = userset;
      if (await this.check({ type, id }, member, subject, session, depth - 1, frame)) return true;
    }
    return false;
  }

  read(resource, relation, session) {
    return this.#tuples.readSubjects(resource.type, resource.id, relation, session);
  }

  /** The objects a relation leads to; a caveat that does not hold removes its tuple. */
  objectsOf(entries, session) {
    const objects = [];
    for (const { subject, caveat } of entries) if (this.#holds(caveat, session)) objects.push(subject);
    return objects;
  }

  /**
   * A caveat sees the principal and the context, never the resource: that is
   * what lets the resources of a batch share subproblems. What was written with
   * the tuple wins over the context of the check. The condition gets a copy, so
   * it cannot change either. One that throws is an error, not a "no".
   */
  #holds(caveat, session) {
    if (caveat === null) return true;
    const condition = this.#schema.getCaveat(caveat.name);
    if (!condition) return false;
    const { principal, context } = session;
    const ctx = caveat.context || context ? { ...context, ...caveat.context } : NO_CONTEXT;
    try {
      return condition.isFulfilled({ P: principal, ctx, context: ctx }) === true;
    } catch (error) {
      const problem = `Caveat "${caveat.name}" threw during evaluation`;
      const entry = { event: 'Relations.caveatError', caveat: caveat.name, errorMessage: messageOf(error) };
      this.#observer.logError(entry, problem);
      throw new KerberosRelationsError(`${problem}: ${messageOf(error)}`, {
        code: 'ALX_ERR_CAVEAT_FAILED',
        cause: error,
      });
    }
  }
}

module.exports = { CheckEngine };
