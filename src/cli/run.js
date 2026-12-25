/**
 * The commands of the `kerberos` binary. `run` writes to the streams it is
 * given and returns the exit code: calling `process.exit` after a write cuts
 * off what a pipe has not taken yet. Node.js only, and no entry of the package
 * loads it.
 */

const { version } = require('../../package.json');
const { promises: loader } = require('../loader/index.js');
const { createEngine } = require('./policies.js');
const { formatReport, runSuites } = require('./suites.js');
const { UsageError } = require('./usage-error.js');

const EXIT_OK = 0;
const EXIT_TEST_FAILURES = 1;
const EXIT_USAGE = 2;

const USAGE = `Usage:
  kerberos test <policiesDir> <testsDir> [--schemas none|warn|reject] [--json]
  kerberos bundle <policiesDir> --out <file> [--reproducible]
  kerberos --version | --help

test    Runs every *_test.{yaml,yml,json} suite (Cerbos TestSuite format)
        under <testsDir> against the policies under <policiesDir>.
        --schemas wires <policiesDir>/_schemas into attribute-schema
        enforcement (default: none). --json prints a machine-readable report.
bundle  Loads <policiesDir> and writes a hash-stamped policy bundle
        (see the /loader subpath). --reproducible omits the timestamp.
`;

/** Positional arguments and `--flag` or `--flag value` options; `flags` says which take a value. */
const parseArguments = (args, flags) => {
  const positional = [];
  const options = {};
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!arg.startsWith('--')) {
      positional.push(arg);
      continue;
    }
    const name = arg.slice(2);
    const kind = flags[name];
    if (kind === undefined) throw new UsageError(`unknown option --${name}\n\n${USAGE}`);
    if (kind === 'boolean') {
      options[name] = true;
      continue;
    }
    i++;
    if (i === args.length) throw new UsageError(`--${name} needs a value`);
    options[name] = args[i];
  }
  return { positional, options };
};

const runTest = async (args, { stdout, cwd, env }) => {
  const { positional, options } = parseArguments(args, { schemas: 'value', json: 'boolean' });
  if (positional.length !== 2) throw new UsageError(`test needs <policiesDir> and <testsDir>\n\n${USAGE}`);
  const engine = await createEngine(positional[0], { schemas: options.schemas, cwd });
  const report = await runSuites(engine, positional[1]);
  const hasColor = stdout.isTTY === true && !env.NO_COLOR;
  stdout.write(options.json ? `${JSON.stringify(report, null, 2)}\n` : formatReport(report, hasColor));
  return report.failed > 0 ? EXIT_TEST_FAILURES : EXIT_OK;
};

const runBundle = async (args, { stdout }) => {
  const { positional, options } = parseArguments(args, { out: 'value', reproducible: 'boolean' });
  if (positional.length !== 1) throw new UsageError(`bundle needs <policiesDir>\n\n${USAGE}`);
  if (!options.out) throw new UsageError('bundle needs --out <file>');
  // Bundles hold serialized documents, so nothing is compiled here.
  const loaded = await loader.loadPolicyDirectory(positional[0]);
  const stamp = options.reproducible ? { createdAt: null } : {};
  const bundle = await loader.writePolicyBundle(options.out, loaded, stamp);
  const lines = [`wrote ${options.out}`, `  version:      ${bundle.version}`];
  for (const name of Object.keys(bundle.counts)) lines.push(`  ${`${name}:`.padEnd(13)} ${bundle.counts[name]}`);
  stdout.write(`${lines.join('\n')}\n`);
  return EXIT_OK;
};

const print = (text, code) => {
  const command = async (args, { stdout }) => {
    stdout.write(text);
    return code;
  };
  return command;
};

const COMMANDS = {
  test: runTest,
  bundle: runBundle,
  help: print(USAGE, EXIT_OK),
  '--help': print(USAGE, EXIT_OK),
  '--version': print(`${version}\n`, EXIT_OK),
};

/** An error with a code is an answer about the input; anything else is a bug and keeps its stack. */
const describeFailure = (error) => {
  if (error instanceof UsageError) return error.message;
  if (typeof error?.code === 'string' && error.code.startsWith('ALX_ERR_')) return `${error.code}: ${error.message}`;
  return String(error?.stack ?? error);
};

/**
 * @param {string[]} argv - the arguments after the script name
 * @param {{ stdout: object, stderr: object, cwd: string, env: Record<string, string | undefined> }} io
 * @returns {Promise<number>} the exit code
 */
const run = async (argv, io) => {
  const [name, ...args] = argv;
  try {
    if (name === undefined) return await print(USAGE, EXIT_USAGE)(args, io);
    if (!Object.prototype.hasOwnProperty.call(COMMANDS, name)) {
      throw new UsageError(`unknown command \`${name}\`\n\n${USAGE}`);
    }
    return await COMMANDS[name](args, io);
  } catch (error) {
    io.stderr.write(`kerberos: ${describeFailure(error)}\n`);
    return EXIT_USAGE;
  }
};

module.exports = { run };
