/** Turns the arguments of a call into references the resolver can walk. */

const { KerberosRelationsError } = require('../errors.js');
const { isAbsent, isRecord } = require('../options.js');
const { SUBJECT_WILDCARD_ID } = require('./entries.js');
const { parseObjectRef, parseSubjectRef } = require('./relation-schema.js');

const RESERVED_CHARS = /[\s:#@*|]/;

const argumentError = (message) => new KerberosRelationsError(message, { code: 'ALX_ERR_INVALID_ARGUMENT' });

const isObject = (value) => typeof value === 'object' && value !== null;

/**
 * What no reader below looks at closely: a `subject` of the wrong type would
 * lose to `principal`, and a wrong `context` would leave a caveat without its
 * values.
 */
const assertArguments = (args, method) => {
  if (!isRecord(args)) throw argumentError(`${method} requires an arguments object`);
  const { context, principal, subject, subjectType } = args;
  if (!isAbsent(subject) && typeof subject !== 'string') {
    throw argumentError(`${method}: "subject" must be a "type:id" string`);
  }
  if (!isAbsent(principal) && !isRecord(principal)) throw argumentError(`${method}: "principal" must be an object`);
  if (!isAbsent(context) && !isRecord(context)) throw argumentError(`${method}: "context" must be an object`);
  if (!isAbsent(subjectType) && typeof subjectType !== 'string') {
    throw argumentError(`${method}: "subjectType" must be a string`);
  }
};

/** The name to check: `relation` in the contract of the engine, `permission` in calls of one's own. */
const readName = ({ relation, permission }, method) => {
  const name = relation ?? permission;
  if (typeof name !== 'string' || name === '') {
    throw argumentError(`${method} requires a "relation" or "permission" name`);
  }
  if (!isAbsent(relation) && !isAbsent(permission) && relation !== permission) {
    throw argumentError(`${method} received both "relation" and "permission" with different values`);
  }
  return name;
};

const readNames = ({ relations }, method) => {
  if (Array.isArray(relations) && relations.length > 0) return relations;
  throw argumentError(`${method} requires a non-empty "relations" array`);
};

/**
 * @param {{ mapResource: Function | null, mapPrincipal: Function | null, subjectType: string }} options
 * @param {ReadonlySet<string>} kinds - the types of the schema, known to be well formed
 */
const createReaders = ({ mapResource, mapPrincipal, subjectType }, kinds) => {
  // Objects do not go through the grammar of references, and a `#` or `:` in
  // one of their parts would make memo keys ambiguous.
  const checked = (type, id) => {
    if (!kinds.has(type) && RESERVED_CHARS.test(type)) {
      const expected = 'kinds must not contain whitespace, ":", "#", "@", "*" or "|"';
      throw argumentError(`Invalid resource kind "${type}" — ${expected}`);
    }
    if (id.includes(':') || id.includes('#')) {
      throw argumentError(`Invalid resource id "${id}" — ids must not contain ":" or "#"`);
    }
    return { type, id };
  };

  const readResource = ({ resource }) => {
    const isMapped = isObject(resource) && mapResource !== null;
    if (typeof resource === 'string' || isMapped) {
      const { type, id } = parseObjectRef(isMapped ? mapResource(resource) : resource, 'resource');
      return checked(type, id);
    }
    const type = typeof resource?.kind === 'string' ? resource.kind : resource?.type;
    if (typeof type === 'string' && typeof resource.id === 'string') return checked(type, resource.id);
    throw argumentError('A resource is required — pass a "type:id" string or a { kind, id } object');
  };

  const readSubject = ({ subject, principal }) => {
    if (typeof subject === 'string') return parseSubjectRef(subject);
    if (isObject(principal) && mapPrincipal !== null) return parseSubjectRef(mapPrincipal(principal));
    if (typeof principal?.id !== 'string') {
      throw argumentError('A subject is required — pass a "subject" string or a "principal" object');
    }
    const { id } = principal;
    // An id of "*" would match the tuples of the wildcard.
    if (id === SUBJECT_WILDCARD_ID || id.includes(':') || id.includes('#')) {
      throw argumentError(`Invalid principal id "${id}" — ids must not be "*" or contain ":" / "#"`);
    }
    return { type: subjectType, id, relation: null };
  };

  return { readResource, readSubject };
};

module.exports = { argumentError, assertArguments, createReaders, readName, readNames };
