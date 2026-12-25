const { createLimiter, settleAll } = require('../async.js');
const { KerberosRelationsError } = require('../errors.js');
const { SUBJECT_WILDCARD_ID, subjectToString } = require('./entries.js');
const { InFlightCheck } = require('./in-flight-check.js');
const { memoize } = require('./tuple-store.js');

/** What each node of a compiled permission adds to the analysis of where candidates come from. */
const NODE_ANALYSES = {
  ref: (lookup, node, type, analysis, visited) => lookup.analyzeName(type, node.name, analysis, visited),

  union: (lookup, node, type, analysis, visited) => {
    for (const child of node.children) lookup.analyzeNode(child, type, analysis, visited);
  },

  // A member is in every branch, so the candidates of the first are enough.
  intersection: (lookup, node, type, analysis, visited) => {
    analysis.needsCheck = true;
    lookup.analyzeNode(node.children[0], type, analysis, visited);
  },

  exclusion: (lookup, node, type, analysis, visited) => {
    analysis.needsCheck = true;
    lookup.analyzeNode(node.base, type, analysis, visited);
  },

  arrow: (lookup, node, type, analysis) => lookup.analyzeArrow(node, type, analysis),
};

/**
 * Which resources of a type a subject has a permission on: the
 * `LookupResources2` pattern of SpiceDB. Reverse reads from everything the
 * subject is a member of give candidates. Where intersections, exclusions,
 * `.all` arrows or caveats are involved they are a superset, and each is
 * checked.
 */
class ResourceLookup {
  #schema;

  #tuples;

  #checks;

  #limits;

  // `type#name` → its analysis. It depends on the schema only, so it is kept
  // for the life of the resolver.
  #analyses = new Map();

  constructor({ schema, tuples, checks, limits }) {
    this.#schema = schema;
    this.#tuples = tuples;
    this.#checks = checks;
    this.#limits = limits;
  }

  async lookUp(subject, type, name, session, depth) {
    if (depth <= 0) {
      throw new KerberosRelationsError(
        `Relation lookup exceeded the maximum depth of ${this.#limits.maxDepth} — the relationship graph is recursive or too deep`,
        { code: 'ALX_ERR_RELATION_DEPTH' },
      );
    }
    // Kept with the decisions: caveats decided about the candidates.
    const key = `lr|${type}#${name}@${subjectToString(subject)}`;
    const known = session.decisions.get(key);
    if (known !== undefined) return known;

    const analysis = this.#analyze(type, name);
    const membership = await this.#findMembership(subject, session);
    const candidates = await this.#findDirect(type, analysis, membership, session);
    const sameTypeVias = new Set();
    const crossEdges = [];
    for (const edge of analysis.edges.values()) {
      if (edge.objectType === type && edge.target === name) sameTypeVias.add(edge.via);
      else crossEdges.push(edge);
    }
    await this.#addThrough(crossEdges, type, candidates, subject, session, depth);
    // folder → parent → folder leads back to this very question: a walk over
    // the candidates answers it without recursion.
    if (sameTypeVias.size > 0) await this.#closeOver(type, sameTypeVias, candidates, session);

    const needsCheck = analysis.needsCheck || membership.hasCaveats;
    const ids = needsCheck ? await this.#verify(candidates, type, name, subject, session, depth) : candidates;
    session.decisions.set(key, ids);
    return ids;
  }

  #analyze(type, name) {
    const key = `${type}#${name}`;
    let analysis = this.#analyses.get(key);
    if (analysis === undefined) {
      analysis = { relations: new Set(), edges: new Map(), needsCheck: false };
      this.#analyses.set(key, analysis);
      this.analyzeName(type, name, analysis, new Set());
    }
    return analysis;
  }

  /** `visited` ends the walk of a permission that refers to itself. */
  analyzeName(type, name, analysis, visited) {
    if (visited.has(name)) return;
    visited.add(name);
    const refs = this.#schema.getRelationSubjects(type, name);
    if (refs) {
      analysis.relations.add(name);
      for (const { caveat } of refs) if (caveat) analysis.needsCheck = true;
      return;
    }
    const node = this.#schema.getPermissionNode(type, name);
    if (node) this.analyzeNode(node, type, analysis, visited);
  }

  analyzeNode(node, type, analysis, visited) {
    NODE_ANALYSES[node.kind](this, node, type, analysis, visited);
  }

  analyzeArrow({ all, target, via }, type, analysis) {
    if (all) analysis.needsCheck = true;
    for (const ref of this.#schema.getRelationSubjects(type, via)) {
      if (ref.caveat) analysis.needsCheck = true;
      analysis.edges.set(`${via}|${ref.type}|${target}`, { via, objectType: ref.type, target });
    }
  }

  /** One wave of reverse reads, joined. */
  async #readAll(subjectKeys, session) {
    const reads = [];
    for (const key of subjectKeys) reads.push(this.#tuples.readResources(key, session));
    const entries = [];
    for (const found of await settleAll(reads)) for (const entry of found) entries.push(entry);
    return entries;
  }

  /**
   * Everything the subject is: itself, the wildcard of its type and every
   * userset it belongs to, level by level.
   */
  #findMembership(subject, session) {
    const self = subjectToString(subject);
    return memoize(session, `closure|${self}`, async () => {
      const members = new Set([self]);
      if (subject.relation === null && subject.id !== SUBJECT_WILDCARD_ID) members.add(`${subject.type}:*`);
      let hasCaveats = false;
      let level = [...members];
      while (level.length > 0) {
        const next = [];
        for (const { resource, relation, caveat } of await this.#readAll(level, session)) {
          if (caveat) hasCaveats = true;
          // `group:a#member@user:x` makes the user part of `group:a#member`,
          // which may be the subject of other tuples.
          const userset = `${resource.type}:${resource.id}#${relation}`;
          if (members.has(userset)) continue;
          members.add(userset);
          next.push(userset);
        }
        level = next;
      }
      return { members, hasCaveats };
    });
  }

  async #findDirect(type, { relations }, { members }, session) {
    const ids = new Set();
    for (const { resource, relation } of await this.#readAll(members, session)) {
      if (resource.type === type && relations.has(relation)) ids.add(resource.id);
    }
    return ids;
  }

  /** Adds the resources that reach, through an arrow, an object of another type the subject has access to. */
  async #addThrough(edges, type, candidates, subject, session, depth) {
    const lookups = [];
    for (const { objectType, target } of edges) {
      lookups.push(this.lookUp(subject, objectType, target, session, depth - 1));
    }
    const found = await settleAll(lookups);
    const waves = [];
    for (let i = 0; i < edges.length; i++) {
      const objects = [];
      for (const id of found[i]) objects.push(`${edges[i].objectType}:${id}`);
      waves.push(this.#readAll(objects, session));
    }
    const entries = await settleAll(waves);
    for (let i = 0; i < edges.length; i++) {
      for (const { resource, relation } of entries[i]) {
        if (resource.type === type && relation === edges[i].via) candidates.add(resource.id);
      }
    }
  }

  /** Adds the resources that reach a candidate through others of the same type. */
  async #closeOver(type, vias, candidates, session) {
    let frontier = [...candidates];
    while (frontier.length > 0) {
      const objects = [];
      for (const id of frontier) objects.push(`${type}:${id}`);
      frontier = [];
      for (const { resource, relation } of await this.#readAll(objects, session)) {
        if (resource.type !== type || candidates.has(resource.id) || !vias.has(relation)) continue;
        candidates.add(resource.id);
        frontier.push(resource.id);
      }
    }
  }

  /** Checks every candidate: the one wave that grows with the tuples, hence the limit. */
  async #verify(candidates, type, name, subject, session, depth) {
    const { maxConcurrency } = this.#limits;
    const limit = candidates.size > maxConcurrency ? createLimiter(maxConcurrency) : (task) => task();
    // The checks run side by side on this session, so let them share work.
    session.sharesWork = true;
    const ids = [...candidates];
    const checks = [];
    for (const id of ids) {
      const check = async () =>
        this.#checks.check({ type, id }, name, subject, session, depth - 1, new InFlightCheck());
      checks.push(limit(check));
    }
    const answers = await settleAll(checks);
    const verified = new Set();
    for (let i = 0; i < ids.length; i++) if (answers[i]) verified.add(ids[i]);
    return verified;
  }
}

module.exports = { ResourceLookup };
