/** Reads and checks the options of the `Kerberos` constructor, once. */

const { KerberosConfigError } = require('./errors.js');
const {
  DEFAULT_HOOKS_TIMEOUT_MS,
  DEFAULT_MAX_CONCURRENCY,
  assertBackends,
  isAbsent,
  isRecord,
  readCacheRetry,
  readChoice,
  readDuration,
  readFunction,
  readLimit,
  readMaxListeners,
  readRecord,
} = require('./options.js');

const ENGINE_OPTIONS = [
  'logger',
  'telemetry',
  'audit',
  'cache',
  'cacheRetry',
  'cacheKeyPrefix',
  'onCorruptPolicy',
  'codec',
  'onError',
  'relations',
  'relationsTimeoutMs',
  'maxConcurrency',
  'schemas',
  'z',
  'ajv',
  'typebox',
  'getCallId',
  'hooks',
  'hooksTimeoutMs',
  'maxListeners',
];

const DEFAULT_RELATIONS_TIMEOUT_MS = 5000;

const CODEC_OPTIONS = ['jsep', 'relational', 'maxCachedExprs', 'maxExprLength', 'maxDepth', 'maxBuiltStringLength'];

const readCodec = ({ codec }) => {
  if (isAbsent(codec)) return null;
  if (!isRecord(codec)) throw new KerberosConfigError('Invalid codec option — expected { jsep } or { deserialize }');
  // A codec object of the caller may carry anything besides `deserialize`.
  if (typeof codec.deserialize === 'function') return codec;
  if (isAbsent(codec.jsep)) {
    throw new KerberosConfigError('Invalid codec option — expected { jsep } or { deserialize }');
  }
  return readRecord(codec, CODEC_OPTIONS, 'codec option');
};

const readAudit = ({ audit }) => {
  if (isAbsent(audit)) return false;
  return readRecord(audit, ['includeMeta'], 'audit option').includeMeta === true;
};

const readCacheKeyPrefix = ({ cacheKeyPrefix }) => {
  if (isAbsent(cacheKeyPrefix)) return '';
  if (typeof cacheKeyPrefix === 'string') return cacheKeyPrefix;
  throw new KerberosConfigError('Invalid cacheKeyPrefix option — expected a string');
};

const readRelations = ({ relations }) => {
  if (isAbsent(relations)) return null;
  if (typeof relations.check === 'function') return relations;
  throw new KerberosConfigError('Invalid relations option — expected an object with a check(args, options) method');
};

const readEngineOptions = (input) => {
  const options = readRecord(input, ENGINE_OPTIONS, 'engine options');
  assertBackends(options);
  const cacheRetry = readCacheRetry(options, ['onExhausted']);
  return {
    ajv: options.ajv ?? null,
    auditIncludeMeta: readAudit(options),
    cache: options.cache,
    cacheKeyPrefix: readCacheKeyPrefix(options),
    cacheOnExhausted: readChoice(cacheRetry ?? {}, 'onExhausted', ['throw', 'miss']),
    cacheRetry,
    codec: readCodec(options),
    getCallId: readFunction(options, 'getCallId'),
    hooks: options.hooks,
    hooksTimeoutMs: readDuration(options, 'hooksTimeoutMs', DEFAULT_HOOKS_TIMEOUT_MS),
    logger: options.logger,
    maxConcurrency: readLimit(options, 'maxConcurrency', DEFAULT_MAX_CONCURRENCY),
    maxListeners: readMaxListeners(options),
    onCorruptPolicy: readChoice(options, 'onCorruptPolicy', ['throw', 'last-valid', 'miss']),
    onError: readChoice(options, 'onError', ['throw', 'deny']),
    relations: readRelations(options),
    relationsTimeoutMs: readDuration(options, 'relationsTimeoutMs', DEFAULT_RELATIONS_TIMEOUT_MS),
    schemas: options.schemas ?? null,
    telemetry: options.telemetry,
    typebox: options.typebox ?? null,
    z: options.z ?? null,
  };
};

module.exports = { readEngineOptions };
