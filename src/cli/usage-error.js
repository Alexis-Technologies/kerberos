/** A mistake in the command line or in the files it names: a message for people, no stack. */
class UsageError extends Error {
  constructor(message, options = {}) {
    super(message, options);
    this.name = 'UsageError';
  }
}

module.exports = { UsageError };
