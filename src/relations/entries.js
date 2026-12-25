/** References, entries of relationship documents and the errors about them. */

const { KerberosRelationsError } = require('../errors.js');
const { buildAdmissionKey, parseObjectRef, parseSubjectRef } = require('./relation-schema.js');

const SUBJECT_WILDCARD_ID = '*';

const tupleError = (message) => new KerberosRelationsError(message, { code: 'ALX_ERR_RELATION_TUPLE' });

const subjectToString = ({ type, id, relation }) => (relation === null ? `${type}:${id}` : `${type}:${id}#${relation}`);

/** The key under which a schema admits the subject to a relation. */
const subjectAdmissionKey = ({ type, id, relation }, caveat) => {
  const isWildcard = relation === null && id === SUBJECT_WILDCARD_ID;
  return buildAdmissionKey(type, relation, isWildcard, caveat === null ? null : caveat.name);
};

const readCaveat = (caveat, where) => {
  if (caveat === undefined || caveat === null) return null;
  if (typeof caveat !== 'object' || typeof caveat.name !== 'string') {
    throw tupleError(`Invalid ${where} caveat — expected { name, context? }`);
  }
  return { name: caveat.name, context: caveat.context ?? null };
};

const isRecord = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

/** `'user:emilia'` or `{ subject, caveat? }`: an entry of `rel:<type>:<id>:<relation>`. */
const parseDocumentEntry = (raw) => {
  if (typeof raw === 'string') return { subject: parseSubjectRef(raw), caveat: null };
  if (!isRecord(raw)) {
    throw tupleError('Invalid relation document entry — expected a subject string or { subject, caveat? }');
  }
  return { subject: parseSubjectRef(raw.subject), caveat: readCaveat(raw.caveat, 'relation document') };
};

/** `'document:readme#viewer'` or `{ resource, relation, caveat? }`: an entry of `rel:rev:<subject>`. */
const parseReverseEntry = (raw) => {
  if (typeof raw === 'string') {
    const hash = raw.indexOf('#');
    if (hash === -1) throw tupleError(`Invalid reverse entry "${raw}" — expected "type:id#relation"`);
    return { resource: parseObjectRef(raw.slice(0, hash), 'resource'), relation: raw.slice(hash + 1), caveat: null };
  }
  if (!isRecord(raw)) {
    throw tupleError('Invalid reverse entry — expected "type:id#relation" or { resource, relation }');
  }
  const { resource, relation, caveat } = raw;
  return { resource: parseObjectRef(resource, 'resource'), relation, caveat: readCaveat(caveat, 'reverse entry') };
};

module.exports = {
  SUBJECT_WILDCARD_ID,
  parseDocumentEntry,
  parseReverseEntry,
  subjectAdmissionKey,
  subjectToString,
  tupleError,
};
