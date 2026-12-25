const { registerAjvKeywords } = require('./ajv.js');
const { KerberosConfigError, KerberosValidationError } = require('../errors.js');
const { ajvIssues, describeIssues, toValidationError } = require('../error-tools.js');

const refuse = (ajvErrors) => {
  const issues = ajvIssues(ajvErrors);
  return new KerberosValidationError(describeIssues(issues), { details: issues });
};

/** Detects whether a value looks like a plain object schema rather than a parser. */
const isPlainObject = (value) => !!value && typeof value === 'object' && !Array.isArray(value);

/** Builds a parse-like adapter from a parser, validator or compiled Ajv function. */
const toValidationAdapter = (validator) => {
  if (!validator) return null;

  if (typeof validator.parse === 'function') {
    return {
      parse(value) {
        try {
          return validator.parse(value);
        } catch (error) {
          throw toValidationError(error);
        }
      },
    };
  }

  if (typeof validator.validate === 'function') {
    return {
      parse(value) {
        const result = validator.validate(value);
        if (result === false) throw new KerberosValidationError(validator.message ?? 'Validation failed');
        return result === true || result === undefined ? value : result;
      },
    };
  }

  if (typeof validator === 'function') {
    return {
      parse(value) {
        const result = validator(value);
        if (result === false) throw refuse(validator.errors);
        return result === true || result === undefined ? value : result;
      },
    };
  }

  return null;
};

/** Compiles a JSON Schema / TypeBox schema with Ajv and returns a parse-like adapter. */
const createAjvAdapter = (ajv, schema) => {
  if (!ajv || typeof ajv.compile !== 'function') {
    throw new KerberosConfigError('Ajv instance with compile() is required');
  }

  const validate = ajv.compile(schema);
  return {
    parse(value) {
      if (!validate(value)) throw refuse(validate.errors);
      return value;
    },
  };
};

/**
 * Resolves the appropriate validation adapter using the supported backends.
 *
 * Priority:
 * 1. Explicit schema / parser
 * 2. Zod builders
 * 3. TypeBox builders compiled with Ajv
 * 4. JSON Schema builders compiled with Ajv
 */
const resolveValidationAdapter = ({ schema, z, ajv, typebox, buildZod, buildTypeBox, buildJson }) => {
  const explicitAdapter = toValidationAdapter(schema);
  if (explicitAdapter) return explicitAdapter;

  if (schema && isPlainObject(schema) && ajv) return createAjvAdapter(ajv, schema);
  if (z && typeof buildZod === 'function') return toValidationAdapter(buildZod(z));
  if (ajv && typebox && typeof buildTypeBox === 'function') return createAjvAdapter(ajv, buildTypeBox(typebox));
  if (ajv && typeof buildJson === 'function') return createAjvAdapter(ajv, buildJson());

  return null;
};

/**
 * Parses a value with the best available validation backend, or returns it as-is.
 *
 * A refusal is a `KerberosValidationError` unless the caller names the class
 * of the document it parses (`ErrorClass`): a policy that fails its schema is
 * a policy error, not a request error.
 */
const parseWithValidation = (value, options) => {
  const adapter = resolveValidationAdapter(options);
  if (!adapter) return value;
  const { ErrorClass } = options;
  if (!ErrorClass) return adapter.parse(value);
  try {
    return adapter.parse(value);
  } catch (error) {
    const refusal = toValidationError(error);
    throw new ErrorClass(refusal.message, { cause: refusal.cause ?? refusal, details: refusal.details });
  }
};

module.exports = {
  createAjvAdapter,
  parseWithValidation,
  registerAjvKeywords,
  resolveValidationAdapter,
  toValidationAdapter,
};
