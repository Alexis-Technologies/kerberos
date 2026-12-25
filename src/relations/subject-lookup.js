const { settleAll } = require('../async.js');
const { KerberosRelationsError } = require('../errors.js');
const { SUBJECT_WILDCARD_ID } = require('./entries.js');
const {
  addConcrete,
  cloneSubjectSet,
  emptySubjectSet,
  intersectSubjectSets,
  normalizeSubjectSet,
  subtractSubjectSets,
  unionSubjectSets,
} = require('./subject-set.js');

const unite = (sets) => {
  const result = emptySubjectSet();
  for (const set of sets) unionSubjectSets(result, set);
  return result;
};

const intersect = (sets) => {
  if (sets.length === 0) return emptySubjectSet();
  let result = sets[0];
  for (let i = 1; i < sets.length; i++) result = intersectSubjectSets(result, sets[i]);
  return result;
};

/** How each node of a compiled permission is expanded. Every branch is needed, so they are read together. */
const NODE_EXPANSIONS = {
  ref: (lookup, node, resource, session, depth) => lookup.collect(resource, node.name, session, depth - 1),

  union: async (lookup, node, resource, session, depth) =>
    unite(await lookup.collectNodes(node.children, resource, session, depth)),

  intersection: async (lookup, node, resource, session, depth) =>
    intersect(await lookup.collectNodes(node.children, resource, session, depth)),

  exclusion: async (lookup, node, resource, session, depth) => {
    const sets = await lookup.collectNodes([node.base, ...node.subtract], resource, session, depth);
    // Subtraction changes its target, and the base may be a set of the memo.
    const result = cloneSubjectSet(sets[0]);
    for (let i = 1; i < sets.length; i++) subtractSubjectSets(result, sets[i]);
    return result;
  },

  arrow: async (lookup, node, resource, session, depth) => {
    const sets = await lookup.collectThrough(resource, node, session, depth);
    return node.all === true ? intersect(sets) : unite(sets);
  },
};

/** Who has a permission on a resource: expands it down to subjects, through groups. */
class SubjectLookup {
  #schema;

  #tuples;

  #maxDepth;

  constructor({ schema, tuples, maxDepth }) {
    this.#schema = schema;
    this.#tuples = tuples;
    this.#maxDepth = maxDepth;
  }

  /**
   * Only finished sets are kept: branches run in parallel, so one computation
   * may wait for several others, and the wait chains of `InFlightCheck` do not
   * apply.
   */
  async collect(resource, name, session, depth) {
    if (depth <= 0) {
      throw new KerberosRelationsError(
        `Relation lookup exceeded the maximum depth of ${this.#maxDepth} — the relationship graph is recursive or too deep`,
        { code: 'ALX_ERR_RELATION_DEPTH' },
      );
    }
    const key = `subjects|${resource.type}:${resource.id}#${name}`;
    const known = session.shared.get(key);
    if (known !== undefined) return known;
    const set = await this.#expand(resource, name, session, depth);
    session.shared.set(key, set);
    return set;
  }

  #expand(resource, name, session, depth) {
    if (this.#schema.getRelationSubjects(resource.type, name)) {
      return this.#collectRelation(resource, name, session, depth);
    }
    const node = this.#schema.getPermissionNode(resource.type, name);
    return node ? this.#collectNode(node, resource, session, depth) : emptySubjectSet();
  }

  #collectNode(node, resource, session, depth) {
    return NODE_EXPANSIONS[node.kind](this, node, resource, session, depth);
  }

  collectNodes(nodes, resource, session, depth) {
    const sets = [];
    for (const node of nodes) sets.push(this.#collectNode(node, resource, session, depth));
    return settleAll(sets);
  }

  /** The sets of every object an arrow leads to. Tuples with a caveat count as present. */
  async collectThrough(resource, { via, target }, session, depth) {
    const sets = [];
    for (const { subject } of await this.#tuples.readSubjects(resource.type, resource.id, via, session)) {
      sets.push(this.collect({ type: subject.type, id: subject.id }, target, session, depth - 1));
    }
    return settleAll(sets);
  }

  async #collectRelation(resource, relation, session, depth) {
    const result = emptySubjectSet();
    const groups = [];
    for (const { subject } of await this.#tuples.readSubjects(resource.type, resource.id, relation, session)) {
      const { type, id, relation: member } = subject;
      if (member !== null) groups.push(this.collect({ type, id }, member, session, depth - 1));
      else if (id !== SUBJECT_WILDCARD_ID) addConcrete(result, type, id);
      else if (!result.wildcards.has(type)) result.wildcards.set(type, new Set());
    }
    for (const set of await settleAll(groups)) unionSubjectSets(result, set);
    return normalizeSubjectSet(result);
  }
}

const compareSubjects = (left, right) => {
  const a = typeof left === 'string' ? left : left.subject;
  const b = typeof right === 'string' ? right : right.subject;
  if (a === b) return 0;
  return a < b ? -1 : 1;
};

/**
 * A set as the API returns it, sorted: `type:id`, `type:*`, and
 * `{ subject: 'type:*', exclusions }` for a wildcard somebody is excluded from.
 * `subjectType` limits it to one type.
 */
const toSubjectList = ({ concrete, wildcards }, subjectType) => {
  const isWanted = (type) => typeof subjectType !== 'string' || type === subjectType;
  const subjects = [];
  for (const type of concrete.keys()) {
    if (!isWanted(type)) continue;
    const exclusions = wildcards.get(type);
    for (const id of concrete.get(type)) {
      // Covered by the wildcard of its type already.
      if (exclusions === undefined || exclusions.has(id)) subjects.push(`${type}:${id}`);
    }
  }
  for (const type of wildcards.keys()) {
    if (!isWanted(type)) continue;
    const exclusions = [];
    for (const id of wildcards.get(type)) exclusions.push(`${type}:${id}`);
    exclusions.sort();
    subjects.push(exclusions.length === 0 ? `${type}:*` : { subject: `${type}:*`, exclusions });
  }
  return subjects.sort(compareSubjects);
};

module.exports = { SubjectLookup, toSubjectList };
