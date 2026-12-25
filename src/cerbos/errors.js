/**
 * Error thrown by the Cerbos importer (`@alexify/kerberos/cerbos`) when a
 * document, expression or YAML construct falls outside the supported subset.
 *
 * The importer's governing invariant is that it REFUSES TO GUESS: anything it
 * cannot translate faithfully throws instead of being dropped or approximated,
 * because a silently-skipped rule or a mistranslated condition would change
 * authorization decisions without a trace.
 */

/** Well-formed input that Kerberos does not support. */
const UNSUPPORTED = 'ALX_ERR_IMPORT_UNSUPPORTED';
/** Input that is not valid YAML, JSON or CEL. */
const SYNTAX = 'ALX_ERR_IMPORT_SYNTAX';

class KerberosImportError extends Error {
  /**
   * @param {string} message
   * @param {{ code?: string, cause?: unknown, details?: unknown, line?: number }} [options]
   */
  constructor(message, options = {}) {
    const { line } = options;
    super(typeof line === 'number' ? `line ${line}: ${message}` : message, options);
    this.name = 'KerberosImportError';
    this.code = options.code ?? UNSUPPORTED;
    this.details = options.details ?? null;
    this.line = line;
  }
}

module.exports = { KerberosImportError, SYNTAX, UNSUPPORTED };
