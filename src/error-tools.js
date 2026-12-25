/**
 * Internal helpers around the error classes. They live apart from
 * `errors.js` because the main entry re-exports that module whole.
 */

const errors = require('./errors.js');

const OWN_ERRORS = Object.values(errors);

/** Whether the package itself threw this error, so it already has a code and needs no wrapping. */
const isKerberosError = (error) => {
  for (let i = 0; i < OWN_ERRORS.length; i++) if (error instanceof OWN_ERRORS[i]) return true;
  return false;
};

/** The text of anything that was thrown: user code may throw values that are not errors. */
const messageOf = (error) => (error instanceof Error ? error.message : String(error));

/**
 * What observers learn about an error: its class and its code. The code is what
 * alerts should match, the class name is there for people.
 */
const errorIdentity = (error) => {
  const identity = { errorName: error?.name };
  if (typeof error?.code === 'string') identity.errorCode = error.code;
  return identity;
};

/** The code as a metric label: a closed set, `_OTHER` for errors that are not ours (as in OpenTelemetry). */
const errorType = (error) => (isKerberosError(error) ? error.code : '_OTHER');

// Validation failures have one shape whatever backend found them:
// `{ path, message }`, the path as a JSON pointer.

const ajvIssues = (ajvErrors) => {
  const issues = [];
  for (const error of ajvErrors ?? []) {
    issues.push({ path: error.instancePath ?? '', message: error.message ?? 'invalid' });
  }
  return issues;
};

const zodIssues = (zodError) => {
  const issues = [];
  for (const issue of zodError?.issues ?? []) {
    issues.push({ path: `/${(issue.path ?? []).join('/')}`, message: issue.message ?? 'invalid' });
  }
  return issues;
};

/** One line for a message: the first issue and how many more there are. The rest is in `details`. */
const describeIssues = (issues) => {
  if (issues.length === 0) return 'Validation failed';
  const { path, message } = issues[0];
  const rest = issues.length > 1 ? ` (and ${issues.length - 1} more)` : '';
  return `Validation failed: ${path === '' || path === '/' ? '' : `${path} `}${message}${rest}`;
};

/**
 * Turns whatever a validator threw into a `KerberosValidationError` that
 * carries the issues in `details`. An error the package threw passes through.
 */
const toValidationError = (error) => {
  if (error instanceof errors.KerberosValidationError) return error;
  const issues = zodIssues(error);
  const message = issues.length > 0 ? describeIssues(issues) : messageOf(error);
  return new errors.KerberosValidationError(message, { cause: error, details: issues.length > 0 ? issues : null });
};

module.exports = {
  ajvIssues,
  describeIssues,
  errorIdentity,
  errorType,
  isKerberosError,
  messageOf,
  toValidationError,
  zodIssues,
};
