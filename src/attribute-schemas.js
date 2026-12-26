/**
 * Attribute schema enforcement — Cerbos `schemas` parity.
 *
 * A resource policy may declare `schemas.principalSchema` / `resourceSchema`
 * references (with optional `ignoreWhen.actions` globs); the engine's
 * `schemas` option maps those refs to validators and picks the enforcement
 * level:
 *
 * - `reject` (default when the option is set): a request whose attributes
 *   fail validation is denied for every action, with the failures reported as
 *   `validationErrors` on the result;
 * - `warn`:  failures are reported on the result (and reach the audit log)
 *   but evaluation proceeds normally;
 * - `none`:  schema references in policies are inert (Cerbos's own default).
 *
 * A definition is a Standard Schema of any library, a function, or a JSON
 * Schema that the `compile` hook turns into one of the two. Each becomes
 * `(value) => Array<{ path, message }>` at construction. Only the verdict is
 * used: conditions read the attributes of the request, not what a schema made
 * of them. Failures follow Cerbos's shape:
 * `{ path, message, source: 'SOURCE_PRINCIPAL' | 'SOURCE_RESOURCE' }`.
 */

const { KerberosConfigError, KerberosValidationError } = require('./errors.js');
const { isRecord, readChoice, readFunction, readRecord } = require('./options.js');

const ENFORCEMENT_LEVELS = ['reject', 'warn', 'none'];

const ignore = () => {};

const misbehaved = (ref, problem) =>
  new KerberosValidationError(`Attribute schema "${ref}": ${problem}`, { code: 'ALX_ERR_INVALID_OPTION' });

/** A promise is truthy and carries no issues, so it would read as valid. */
const assertSync = (result, ref) => {
  if (typeof result?.then !== 'function') return;
  result.then(undefined, ignore);
  throw misbehaved(ref, 'the validator returned a promise. Attributes are validated synchronously');
};

/** `['items', 0]` or `[{ key: 'items' }, ...]` as `/items/0`. */
const toPointer = (path) => {
  let pointer = '';
  for (const segment of path ?? []) pointer += `/${String(segment?.key ?? segment)}`;
  return pointer;
};

/** One failure as a function reports it: a text, Ajv's error or `{ path, message }`. */
const toFailure = (entry) => {
  if (typeof entry !== 'object' || entry === null) return { path: '', message: String(entry) };
  const path = entry.instancePath ?? entry.path;
  return { path: typeof path === 'string' ? path : '', message: String(entry.message ?? 'invalid') };
};

const readFailures = (entries, ref, toEntry) => {
  const failures = [];
  for (const entry of entries) failures.push(toEntry(entry));
  // Refused without a reason is still refused.
  if (failures.length === 0) failures.push({ path: '', message: `does not match schema "${ref}"` });
  return failures;
};

const toIssueFailure = ({ path, message }) => ({ path: toPointer(path), message: message ?? 'invalid' });

const fromStandardSchema = (ref, schema) => (value) => {
  const result = schema['~standard'].validate(value);
  assertSync(result, ref);
  if (!isRecord(result)) throw misbehaved(ref, 'validate() of a Standard Schema must return an object');
  return result.issues === undefined ? [] : readFailures(result.issues, ref, toIssueFailure);
};

// A function of the caller, or a compiled Ajv schema: it answers `false` and
// leaves the reasons in `errors`.
const fromFunction = (ref, validate) => (value) => {
  const answer = validate(value);
  assertSync(answer, ref);
  if (answer === undefined || answer === null || answer === true) return [];
  if (answer === false) return readFailures(validate.errors ?? [], ref, toFailure);
  if (!Array.isArray(answer)) {
    throw misbehaved(ref, 'a validator function must return an array of errors (or nothing when valid)');
  }
  return answer.length === 0 ? [] : readFailures(answer, ref, toFailure);
};

/** `null` when the definition cannot validate by itself. */
const toValidator = (ref, definition) => {
  // Before functions: the schemas of some libraries are callable.
  if (typeof definition?.['~standard']?.validate === 'function') return fromStandardSchema(ref, definition);
  if (typeof definition === 'function') return fromFunction(ref, definition);
  return null;
};

const compileDefinition = (ref, definition, compile) => {
  const validator = toValidator(ref, definition);
  if (validator !== null) return validator;
  const where = `Attribute schema "${ref}"`;
  if (!isRecord(definition)) {
    throw new KerberosConfigError(`${where}: expected a Standard Schema, a validator function or a JSON Schema`);
  }
  if (typeof definition.safeParse === 'function') {
    throw new KerberosConfigError(`${where}: this Zod schema is no Standard Schema — update zod to 3.24 or later`);
  }
  if (compile === null) {
    throw new KerberosConfigError(
      `${where} is a JSON Schema — pass schemas.compile, for example (schema) => ajv.compile(schema)`,
    );
  }
  const compiled = toValidator(ref, compile(definition, ref));
  if (compiled !== null) return compiled;
  throw new KerberosConfigError(`${where}: schemas.compile must return a Standard Schema or a validator function`);
};

/**
 * Builds the engine's attribute-schema registry from the `schemas` option.
 * Returns `null` when enforcement is off (no option, or `enforcement: 'none'`).
 */
const createAttributeSchemaRegistry = (options) => {
  if (options === undefined || options === null) return null;
  readRecord(options, ['enforcement', 'definitions', 'compile'], 'schemas option');
  const enforcement = readChoice(options, 'enforcement', ENFORCEMENT_LEVELS);
  const compile = readFunction(options, 'compile');
  if (enforcement === 'none') return null;

  const definitions = options.definitions ?? {};
  if (!isRecord(definitions)) {
    throw new KerberosConfigError(
      'Invalid schemas.definitions — expected an object mapping refs to schema definitions',
    );
  }

  const validators = new Map();
  for (const ref of Object.keys(definitions)) validators.set(ref, compileDefinition(ref, definitions[ref], compile));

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

const failuresOf = (registry, ref, attr, known) => {
  if (known === null) return registry.resolve(ref)(attr ?? {});
  let failures = known.get(ref);
  if (failures === undefined) {
    failures = registry.resolve(ref)(attr ?? {});
    known.set(ref, failures);
  }
  return failures;
};

/**
 * Validates one request's principal/resource attributes against the schema
 * bindings of the most specific resource policy in the chain that declares
 * any. Pure and synchronous — validators were compiled at construction.
 *
 * @param {Array<{ policy: { attributeSchemas: object | null } }>} resourceChain - most specific scope first
 * @param {Map<string, Array<{ path: string, message: string }>> | null} principalFailures - by schema ref, shared by
 *   the resources of a batch: they have one principal, and its attributes may be large
 */
const validateRequestAttributes = (registry, resourceChain, req, principalFailures) => {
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
    { binding: bindings.principalSchema, source: 'SOURCE_PRINCIPAL', attr: req.P.attr, known: principalFailures },
    { binding: bindings.resourceSchema, source: 'SOURCE_RESOURCE', attr: req.R.attr, known: null },
  ];
  for (const { binding, source, attr, known } of sources) {
    if (!binding || ignoresAll(binding, req.actions)) continue;
    for (const { path, message } of failuresOf(registry, binding.ref, attr, known)) {
      errors.push({ path, message, source });
    }
  }
  return errors;
};

module.exports = { createAttributeSchemaRegistry, validateRequestAttributes };
