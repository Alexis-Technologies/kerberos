/**
 * Internal helpers around the error classes. They live apart from
 * `errors.js` because the main entry re-exports that module whole.
 */

const errors = require('./errors.js');

const OWN_ERRORS = Object.keys(errors);

/** Whether the package itself threw this error, so it already has a code and needs no wrapping. */
const isKerberosError = (error) => {
  for (const name of OWN_ERRORS) if (error instanceof errors[name]) return true;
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

/** One line for a message out of `{ path, message }` issues: the first and how many more there are. */
const describeIssues = (issues) => {
  if (issues.length === 0) return 'Validation failed';
  const { path, message } = issues[0];
  const rest = issues.length > 1 ? ` (and ${issues.length - 1} more)` : '';
  return `Validation failed: ${path === '' || path === '/' ? '' : `${path} `}${message}${rest}`;
};

module.exports = {
  describeIssues,
  errorIdentity,
  errorType,
  isKerberosError,
  messageOf,
};
