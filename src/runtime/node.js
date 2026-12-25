const { randomUUID } = require('node:crypto');
const diagnostics = require('node:diagnostics_channel');

/**
 * Node.js platform runtime. The browser counterpart (`./browser.js`) is
 * substituted by bundlers via the package.json `browser` field map — keep both
 * modules exporting the exact same interface.
 */

/** Generates a UUID v4 call identifier. */
const generateCallId = () => randomUUID();

/**
 * Returns a high-resolution timestamp in milliseconds. Only differences are
 * ever used (durations), so the monotonic `process.hrtime` clock serves as
 * well as `performance.now()` — without loading node:perf_hooks at startup.
 */
const getNow = () => {
  const time = process.hrtime();
  return time[0] * 1e3 + time[1] / 1e6;
};

/**
 * A named diagnostics channel. Only plain channels: `tracingChannel` does not
 * exist on every supported Node.js version.
 */
const getChannel = (name) => diagnostics.channel(name);

module.exports = { generateCallId, getChannel, getNow };
