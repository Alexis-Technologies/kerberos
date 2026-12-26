/**
 * Builds the engine the CLI checks. The optional tools of the documented setup
 * (`jsep` and its plugins, `ajv`) come from the project the CLI runs in, then
 * from the CLI's own `node_modules`.
 */

const { createRequire } = require('node:module');
const path = require('node:path');

const { createSafeExprCodec } = require('../caching/codec.js');
const { Kerberos } = require('../index.js');
const { promises: loader } = require('../loader/index.js');
const { UsageError } = require('./usage-error.js');

const JSEP_PLUGINS = ['@jsep-plugin/object', '@jsep-plugin/ternary', '@jsep-plugin/new'];
const SCHEMA_MODES = new Set(['none', 'warn', 'reject']);

const interop = (module) => module.default ?? module;

/** Loads a package from the first place that has it; `null` when none does. */
const requireOptional = (name, requirers) => {
  for (const localRequire of requirers) {
    try {
      return interop(localRequire(name));
    } catch (error) {
      // Only "not installed" means "try the next place". A package that is
      // there and fails to load must say so.
      if (error?.code !== 'MODULE_NOT_FOUND') throw error;
    }
  }
  return null;
};

const createCodec = (requirers) => {
  const jsep = requireOptional('jsep', requirers);
  if (jsep === null) return null;
  for (const name of JSEP_PLUGINS) {
    // An expression that needs a missing plugin fails with the codec's error.
    const plugin = requireOptional(name, requirers);
    if (plugin !== null) jsep.plugins.register(plugin);
  }
  jsep.addUnaryOp('typeof');
  return createSafeExprCodec({ jsep });
};

/** Whether a document still carries a `{ $expr }` descriptor, which no engine evaluates uncompiled. */
const usesExpressions = (value) => {
  if (typeof value !== 'object' || value === null) return false;
  if (Object.prototype.hasOwnProperty.call(value, '$expr')) return true;
  for (const key of Object.keys(value)) if (usesExpressions(value[key])) return true;
  return false;
};

const createSchemaOptions = (mode, schemas, dir, requirers) => {
  if (!SCHEMA_MODES.has(mode)) throw new UsageError(`--schemas expects none, warn or reject (got ${mode})`);
  if (mode === 'none') return {};
  if (Object.keys(schemas).length === 0) {
    throw new UsageError(`--schemas ${mode}: no _schemas/ directory found under ${dir}`);
  }
  const Ajv = requireOptional('ajv', requirers);
  if (Ajv === null) throw new UsageError('--schemas needs ajv to compile JSON Schemas: npm i ajv');
  const ajv = new Ajv({ allErrors: true, strict: false });
  return { schemas: { enforcement: mode, definitions: schemas, compile: (schema) => ajv.compile(schema) } };
};

const createEngine = async (dir, { schemas: mode = 'none', cwd }) => {
  const requirers = [createRequire(path.join(cwd, 'package.json')), require];
  const codec = createCodec(requirers);
  const options = codec === null ? {} : { codec };
  const { policies, derivedRoles, schemas } = await loader.loadPolicyDirectory(dir, options);
  if (codec === null && usesExpressions([policies, derivedRoles])) {
    throw new UsageError(
      `${dir}: these policies use { $expr } conditions, which need jsep. Install the documented setup:\n` +
        `  npm i jsep ${JSEP_PLUGINS.join(' ')}`,
    );
  }
  if (policies.length + derivedRoles.length === 0) throw new UsageError(`${dir}: no policy documents found`);
  return new Kerberos(policies, derivedRoles, createSchemaOptions(mode, schemas, dir, requirers));
};

module.exports = { createEngine };
