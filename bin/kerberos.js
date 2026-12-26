#!/usr/bin/env node
'use strict';

/**
 * The Kerberos policy CLI:
 *
 *   kerberos test <policiesDir> <testsDir>       run Cerbos-TestSuite-format
 *                                                suites against the policies
 *   kerberos bundle <policiesDir> --out <file>   bake a hash-stamped bundle
 */

const { run } = require('../src/cli/run.js');

const { stdout, stderr, env } = process;

// A reader that closes the pipe early (`| head`) is not a failure.
stdout.on('error', (error) => {
  if (error.code !== 'EPIPE') throw error;
});

const main = async () => {
  process.exitCode = await run(process.argv.slice(2), { stdout, stderr, cwd: process.cwd(), env });
};

main();
