const { KerberosCodecError, KerberosConfigError } = require('../errors.js');
const {
  parseDocumentEntry,
  parseReverseEntry,
  subjectAdmissionKey,
  subjectToString,
  tupleError,
} = require('./entries.js');
const { parseTuple } = require('./relation-schema.js');

const NO_ENTRIES = Object.freeze([]);
// Shared, so a miss without a cache allocates no promise.
const NO_ENTRIES_PROMISE = Promise.resolve(NO_ENTRIES);

/**
 * Keeps the read itself in the memo, so reads that overlap share one call. A
 * read that fails leaves the memo: a caller may keep it for many calls, and
 * they should not see the failure after the backend has recovered.
 */
const memoize = ({ shared }, key, read) => {
  const known = shared.get(key);
  if (known !== undefined) return known;
  const reading = read();
  shared.set(key, reading);
  reading.catch(() => {
    if (shared.get(key) === reading) shared.delete(key);
  });
  return reading;
};

const isAbsent = (value) => value === undefined || value === null;

/**
 * Relationships by resource (`rel:<type>:<id>:<relation>`) and by subject
 * (`rel:rev:<subject>`): static tuples in memory, documents in the cache.
 * Entries a schema does not admit are skipped and logged. A document that
 * cannot be read throws: as the subtracted side of an exclusion, "empty" would
 * widen access.
 */
class TupleStore {
  #schema;

  #reader;

  #hasReverseDocuments;

  #observer;

  // `type:id#relation` → [{ subject, caveat }]
  #byResource = new Map();

  // subject → [{ resource, relation, caveat }]. Built from the other index when
  // a reverse lookup first needs it: engines only check, and would pay for the
  // memory twice.
  #bySubject = null;

  constructor({ schema, tuples, reader, reverseIndex, observer }) {
    this.#schema = schema;
    this.#reader = reader;
    this.#hasReverseDocuments = reverseIndex;
    this.#observer = observer;
    if (isAbsent(tuples)) return;
    if (!Array.isArray(tuples)) throw new KerberosConfigError('"tuples" must be an array of relationship tuples');
    for (const raw of tuples) this.#add(parseTuple(raw));
  }

  /** Whether every tuple can be found by its subject. */
  get isReversible() {
    return !this.#reader.enabled || this.#hasReverseDocuments;
  }

  #add({ resource, relation, subject, caveat }) {
    const admission = this.#schema.getRelationAdmission(resource.type, relation);
    if (!admission) throw tupleError(`Invalid tuple — "${relation}" is not a relation of "${resource.type}"`);
    if (!admission.has(subjectAdmissionKey(subject, caveat))) {
      const who = `subject "${subjectToString(subject)}"${caveat ? ` with caveat "${caveat.name}"` : ''}`;
      throw tupleError(`Invalid tuple — ${who} is not allowed on "${resource.type}#${relation}"`);
    }
    const key = `${resource.type}:${resource.id}#${relation}`;
    const entries = this.#byResource.get(key);
    if (entries === undefined) this.#byResource.set(key, [{ subject, caveat }]);
    else entries.push({ subject, caveat });
  }

  /**
   * Who has the relation on the resource. A static tuple wins over the cache;
   * sources of one resource and relation are never merged.
   */
  readSubjects(type, id, relation, session) {
    const name = `${type}:${id}#${relation}`;
    return memoize(session, `doc|${name}`, () => {
      const entries = this.#byResource.get(name);
      if (entries !== undefined) return Promise.resolve(entries);
      return this.#reader.enabled ? this.#readSubjectDocument(type, id, relation, session) : NO_ENTRIES_PROMISE;
    });
  }

  async #readSubjectDocument(type, id, relation, session) {
    const admission = this.#schema.getRelationAdmission(type, relation);
    const entries = await this.#readDocument(`rel:${type}:${id}:${relation}`, 'relation', session, (raw) => {
      const entry = parseDocumentEntry(raw);
      if (admission.has(subjectAdmissionKey(entry.subject, entry.caveat))) return { entry, problem: '' };
      return { entry, problem: `subject entry not allowed by schema on "${type}#${relation}"` };
    });
    return entries ?? NO_ENTRIES;
  }

  /**
   * What the subject has relations on. Here static tuples and documents are
   * joined: a subject may appear in both.
   */
  readResources(subjectKey, session) {
    return memoize(session, `rev|${subjectKey}`, () => this.#readResources(subjectKey, session));
  }

  async #readResources(subjectKey, session) {
    const known = this.#reverseIndex().get(subjectKey) ?? NO_ENTRIES;
    if (!this.#reader.enabled || !this.#hasReverseDocuments) return known;
    const entries = await this.#readDocument(`rel:rev:${subjectKey}`, 'reverse', session, (raw) => {
      const entry = parseReverseEntry(raw);
      const { type } = entry.resource;
      if (this.#schema.getRelationSubjects(type, entry.relation)) return { entry, problem: '' };
      return { entry, problem: `reverse entry with unknown relation "${type}#${entry.relation}"` };
    });
    return entries === null ? known : known.concat(entries);
  }

  #reverseIndex() {
    if (this.#bySubject !== null) return this.#bySubject;
    const index = new Map();
    for (const name of this.#byResource.keys()) {
      // Unambiguous: a type has no `:` and an id no `#`.
      const typeEnd = name.indexOf(':');
      const idEnd = name.indexOf('#', typeEnd + 1);
      const resource = { type: name.slice(0, typeEnd), id: name.slice(typeEnd + 1, idEnd) };
      const relation = name.slice(idEnd + 1);
      for (const { subject, caveat } of this.#byResource.get(name)) {
        const key = subjectToString(subject);
        const entries = index.get(key);
        if (entries === undefined) index.set(key, [{ resource, relation, caveat }]);
        else entries.push({ resource, relation, caveat });
      }
    }
    this.#bySubject = index;
    return index;
  }

  /** The admitted entries of a document; `null` when there is no document. */
  async #readDocument(key, kind, session, readEntry) {
    let value = null;
    try {
      value = await this.#reader.get(key);
    } catch (error) {
      this.#observer.cacheRead(session, key, 'error', error);
      throw error;
    }
    if (isAbsent(value)) {
      this.#observer.cacheRead(session, key, 'miss');
      return null;
    }
    try {
      const entries = this.#parseDocument(key, value, readEntry);
      this.#observer.cacheRead(session, key, 'hit');
      return entries;
    } catch (cause) {
      const problem = `Corrupt ${kind} document for "${key}"`;
      const error = new KerberosCodecError(`${problem}: ${cause.message}`, { cause });
      this.#observer.cacheRead(session, key, 'error', error);
      const entry = { event: 'Relations.corruptDocument', key, errorMessage: cause.message };
      this.#observer.logError(entry, problem);
      throw error;
    }
  }

  #parseDocument(key, value, readEntry) {
    const doc = typeof value === 'string' ? JSON.parse(value) : value;
    if (!Array.isArray(doc)) throw tupleError('the document must be a JSON array of entries');
    const entries = [];
    for (const raw of doc) {
      const { entry, problem } = readEntry(raw);
      if (problem === '') entries.push(entry);
      else this.#observer.logDebug({ event: 'Relations.entrySkipped', key }, `skipped ${problem}`);
    }
    return entries;
  }
}

module.exports = { TupleStore, memoize };
