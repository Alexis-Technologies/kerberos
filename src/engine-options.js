/** Reads and checks the options of the `Kerberos` constructor, once. */

const { KerberosConfigError } = require('./errors.js');
const {
  DEFAULT_HOOKS_TIMEOUT_MS,
  DEFAULT_MAX_CONCURRENCY,
  isAbsent,
  readChoice,
  readDuration,
  readFunction,
  readLimit,
  readMaxListeners,
  readRecord,
} = require('./options.js');
const { KINDS, readObservers, readPart } = require('./parts.js');

const ENGINE_OPTIONS = [
  'logger',
  'telemetry',
  'audit',
  'cache',
  'onError',
  'planner',
  'relations',
  'relationsTimeoutMs',
  'maxConcurrency',
  'schemas',
  'getCallId',
  'hooks',
  'hooksTimeoutMs',
  'maxListeners',
];

const DEFAULT_RELATIONS_TIMEOUT_MS = 5000;

const PLANNER_ADVICE = 'planner from "@alexify/kerberos/planning"';
const CACHE_ADVICE = 'createPolicyCache(store) from "@alexify/kerberos/caching"';

const readAudit = ({ audit }) => {
  if (isAbsent(audit)) return false;
  return readRecord(audit, ['includeMeta'], 'audit option').includeMeta === true;
};

const readRelations = ({ relations }) => {
  if (isAbsent(relations)) return null;
  if (typeof relations.check === 'function') return relations;
  throw new KerberosConfigError('Invalid relations option — expected an object with a check(args, options) method');
};

const readEngineOptions = (input) => {
  const options = readRecord(input, ENGINE_OPTIONS, 'engine options');
  return {
    auditIncludeMeta: readAudit(options),
    cache: readPart(options, 'cache', KINDS.cache, CACHE_ADVICE),
    getCallId: readFunction(options, 'getCallId'),
    hooks: options.hooks,
    hooksTimeoutMs: readDuration(options, 'hooksTimeoutMs', DEFAULT_HOOKS_TIMEOUT_MS),
    maxConcurrency: readLimit(options, 'maxConcurrency', DEFAULT_MAX_CONCURRENCY),
    maxListeners: readMaxListeners(options),
    observers: readObservers(options),
    onError: readChoice(options, 'onError', ['throw', 'deny']),
    planner: readPart(options, 'planner', KINDS.planner, PLANNER_ADVICE),
    relations: readRelations(options),
    relationsTimeoutMs: readDuration(options, 'relationsTimeoutMs', DEFAULT_RELATIONS_TIMEOUT_MS),
    schemas: options.schemas ?? null,
  };
};

module.exports = { readEngineOptions };
