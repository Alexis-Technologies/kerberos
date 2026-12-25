const FORMAT = 'ALX_ERR_LOADER_FORMAT';

/**
 * Error thrown by the policy loader (`@alexify/kerberos/loader`) for I/O,
 * format and bundle-integrity failures. The failure of the filesystem or of
 * the importer is the `cause`.
 */
class KerberosLoaderError extends Error {
  /**
   * @param {string} message
   * @param {{ code?: string, cause?: unknown, details?: unknown, file?: string }} [options]
   */
  constructor(message, options = {}) {
    const { file } = options;
    super(file ? `${file}: ${message}` : message, options);
    this.name = 'KerberosLoaderError';
    this.code = options.code ?? FORMAT;
    this.details = options.details ?? null;
    this.file = file;
  }
}

module.exports = { KerberosLoaderError };
