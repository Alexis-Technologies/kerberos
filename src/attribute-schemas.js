/**
 * Attribute schema enforcement — Cerbos `schemas` parity.
 *
 * A resource policy may declare `schemas.principalSchema` / `resourceSchema`
 * references (with optional `ignoreWhen.actions` globs); the engine's
 * `schemas` option maps those refs to actual validators and picks the
 * enforcement level:
 *
 * - `reject` (default when the option is set): a request whose attributes
 *   fail validation is denied for every action, with the failures reported as
 *   `validationErrors` on the result;
 * - `warn`:  failures are reported on the result (and reach the audit log)
 *   but evaluation proceeds normally;
 * - `none`:  schema references in policies are inert (Cerbos's own default).
 *
 * A definition may be a plain object (JSON Schema — compiled with the
 * engine's `ajv` option), a Zod-like schema (anything with `safeParse`), or a
 * function returning error messages. Every validator is normalized to
 * `(value) => Array<{ path, message }>` at construction, so evaluation-time
 * validation is a plain call. Validation errors follow Cerbos's shape:
 * `{ path, message, source: 'SOURCE_PRINCIPAL' | 'SOURCE_RESOURCE' }`.
 *
 * Platform-neutral, zero dependencies.
 */

const { KerberosConfigError, KerberosValidationError } = require('./errors.js');
const { ajvIssues, zodIssues } = require('./error-tools.js');
const { readRecord } = require('./options.js');

const ENFORCEMENT_LEVELS = new Set(['none', 'warn', 'reject']);

/** What a validator function returned for one failure, as `{ path, message }`. */
const toFailure = (entry) => {
  if (typeof entry !== 'object' || entry === null) return { path: '', message: String(entry) };
  return { path: typeof entry.path === 'string' ? entry.path : '', message: String(entry.message ?? 'invalid') };
};

const normalizeErrors = (raw, ref) => {
  if (raw === undefined || raw === null || raw === true) return [];
  if (raw === false) return [{ path: '', message: `does not match schema "${ref}"` }];
  if (!Array.isArray(raw)) {
    throw new KerberosValidationError(
      `Attribute schema "${ref}": a validator function must return an array of errors (or nothing when valid)`,
      { code: 'ALX_ERR_INVALID_OPTION' },
    );
  }
  const failures = [];
  for (let i = 0; i < raw.length; i++) failures.push(toFailure(raw[i]));
  return failures;
};

const compileDefinition = (ref, definition, ajv) => {
  // Zod-like: anything exposing safeParse (covers Zod 3/4 schemas).
  if (definition && typeof definition.safeParse === 'function') {
    return (value) => {
      const parsed = definition.safeParse(value);
      return parsed.success ? [] : zodIssues(parsed.error);
    };
  }

  // Custom validator function.
  if (typeof definition === 'function') {
    return (value) => normalizeErrors(definition(value), ref);
  }

  // Plain object: JSON Schema, compiled through the engine's ajv option.
  if (definition && typeof definition === 'object') {
    if (!ajv) {
      throw new KerberosConfigError(
        `Attribute schema "${ref}" is a JSON Schema, which requires the \`ajv\` engine option to compile ` +
          '(or provide a Zod schema / validator function instead)',
      );
    }
    const validate = ajv.compile(definition);
    return (value) => {
      return validate(value) ? [] : ajvIssues(validate.errors);
    };
  }

  throw new KerberosConfigError(
    `Attribute schema "${ref}": expected a JSON Schema object, a Zod-like schema or a validator function`,
  );
};

/**
 * Builds the engine's attribute-schema registry from the `schemas` option.
 * Returns `null` when enforcement is off (no option, or `enforcement: 'none'`).
 *
 * @param {unknown} ajv - the engine's ajv option (used to compile JSON Schema definitions)
 */
const createAttributeSchemaRegistry = (options, ajv) => {
  if (options === undefined || options === null) return null;
  readRecord(options, ['enforcement', 'definitions'], 'schemas option');
  const enforcement = options.enforcement ?? 'reject';
  if (!ENFORCEMENT_LEVELS.has(enforcement)) {
    throw new KerberosConfigError(`Invalid schemas.enforcement "${enforcement}" — expected 'none', 'warn' or 'reject'`);
  }
  if (enforcement === 'none') return null;

  const definitions = options.definitions ?? {};
  if (typeof definitions !== 'object' || definitions === null || Array.isArray(definitions)) {
    throw new KerberosConfigError(
      'Invalid schemas.definitions — expected an object mapping refs to schema definitions',
    );
  }

  const validators = new Map();
  for (const ref of Object.keys(definitions)) validators.set(ref, compileDefinition(ref, definitions[ref], ajv));

  return {
    enforcement,
    resolve(ref) {
      const validator = validators.get(ref);
      if (!validator) {
        // A policy referencing an undefined schema is a configuration error,
        // and KerberosValidationError always propagates regardless of the
        // onError option — this must never silently read as valid OR invalid.
        throw new KerberosValidationError(
          `Attribute schema "${ref}" is referenced by a policy but missing from schemas.definitions`,
          { code: 'ALX_ERR_SCHEMA_NOT_FOUND' },
        );
      }
      return validator;
    },
  };
};

/** Cerbos semantics: validation is skipped only when EVERY requested action matches the `ignoreWhen` globs. */
const ignoresAll = ({ ignoreMatcher }, actions) => {
  if (!ignoreMatcher) return false;
  for (const action of actions) if (!ignoreMatcher.matches(action)) return false;
  return true;
};

/**
 * Validates one request's principal/resource attributes against the schema
 * bindings of the most specific resource policy in the chain that declares
 * any. Pure and synchronous — validators were compiled at construction.
 *
 * @param {Array<{ policy: { attributeSchemas: object | null } }>} resourceChain - most specific scope first
 */
const validateRequestAttributes = (registry, resourceChain, req) => {
  let bindings = null;
  for (const entry of resourceChain) {
    if (entry.policy.attributeSchemas) {
      bindings = entry.policy.attributeSchemas;
      break;
    }
  }
  if (!bindings) return [];

  const errors = [];
  const sources = [
    { binding: bindings.principalSchema, source: 'SOURCE_PRINCIPAL', attr: req.P.attr },
    { binding: bindings.resourceSchema, source: 'SOURCE_RESOURCE', attr: req.R.attr },
  ];
  for (const { binding, source, attr } of sources) {
    if (!binding || ignoresAll(binding, req.actions)) continue;
    for (const { path, message } of registry.resolve(binding.ref)(attr ?? {})) {
      errors.push({ path, message, source });
    }
  }
  return errors;
};

module.exports = { createAttributeSchemaRegistry, validateRequestAttributes };
