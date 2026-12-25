/**
 * `kerberos test`: runs suites in Cerbos's own `TestSuite` format, so policy
 * tests are not tied to one engine. An expectation this runner does not check
 * is refused, never passed.
 */

const fsp = require('node:fs/promises');
const path = require('node:path');

const { KerberosImportError } = require('../cerbos/errors.js');
const { parseYamlDocuments } = require('../cerbos/yaml.js');
const { getOwn } = require('../own-property.js');
const { UsageError } = require('./usage-error.js');

const SUITE_FILE = /_test\.(ya?ml|json)$/i;
const EXPECTATION_KEYS = ['principal', 'principals', 'resource', 'resources', 'actions'];

const byName = (a, b) => a.name.localeCompare(b.name, 'en');

const readDirectory = async (dir) => {
  try {
    return await fsp.readdir(dir, { withFileTypes: true });
  } catch (error) {
    const isMissing = error.code === 'ENOENT' || error.code === 'ENOTDIR';
    throw new UsageError(isMissing ? `${dir}: not a directory` : `${dir}: ${error.message}`, { cause: error });
  }
};

/** Relative paths of the suites under `dir`, in a stable order; `_` and `.` entries are skipped. */
const collectSuiteFiles = async (dir, relative = '') => {
  const entries = await readDirectory(path.join(dir, relative));
  entries.sort(byName);
  const files = [];
  for (const entry of entries) {
    if (entry.name.startsWith('.') || entry.name.startsWith('_')) continue;
    const file = relative === '' ? entry.name : `${relative}/${entry.name}`;
    if (entry.isDirectory()) files.push(...(await collectSuiteFiles(dir, file)));
    else if (SUITE_FILE.test(entry.name)) files.push(file);
  }
  return files;
};

const parseSuite = (text, file) => {
  if (file.endsWith('.json')) {
    try {
      return JSON.parse(text);
    } catch (error) {
      throw new UsageError(`${file}: invalid JSON — ${error.message}`, { cause: error });
    }
  }
  let documents = [];
  try {
    documents = parseYamlDocuments(text);
  } catch (error) {
    if (error instanceof KerberosImportError) throw new UsageError(`${file}: ${error.message}`, { cause: error });
    throw error;
  }
  if (documents.length === 1) return documents[0];
  throw new UsageError(`${file}: expected exactly one YAML document, found ${documents.length}`);
};

const readFixtures = (kind, expectation, fixtures, where) => {
  const single = expectation[kind];
  const names = single === undefined ? expectation[`${kind}s`] : [single];
  if (!Array.isArray(names) || names.length === 0) {
    throw new UsageError(`${where}: expectation names neither \`${kind}\` nor \`${kind}s\``);
  }
  const found = [];
  for (const name of names) {
    const value = getOwn(fixtures, name);
    if (!value) throw new UsageError(`${where}: unknown ${kind} fixture \`${name}\``);
    found.push({ name, value });
  }
  return found;
};

const assertExpectation = ({ actions, ...rest }, where) => {
  for (const key of Object.keys(rest)) {
    if (!EXPECTATION_KEYS.includes(key)) throw new UsageError(`${where}: unsupported expectation key \`${key}\``);
  }
  if (!actions || Object.keys(actions).length === 0) throw new UsageError(`${where}: expectation carries no actions`);
};

/** One case per principal and resource of every expectation. */
const expandSuite = ({ tests = [], principals = {}, resources = {} }, file) => {
  const cases = [];
  for (let i = 0; i < tests.length; i++) {
    const { name = `tests[${i}]`, skip, input, expected = [] } = tests[i];
    if (skip) continue;
    const where = `${file} › ${name}`;
    if (!Array.isArray(input?.actions) || input.actions.length === 0) {
      throw new UsageError(`${where}: input.actions is required`);
    }
    for (let j = 0; j < expected.length; j++) {
      const expectation = expected[j];
      const at = `${where} › expected[${j}]`;
      assertExpectation(expectation, at);
      for (const principal of readFixtures('principal', expectation, principals, at)) {
        for (const resource of readFixtures('resource', expectation, resources, at)) {
          cases.push({
            label: `${name} [${principal.name} → ${resource.name}]`,
            principal: principal.value,
            resource: resource.value,
            expected: expectation.actions,
          });
        }
      }
    }
  }
  return cases;
};

const runCase = async (engine, { label, principal, resource, expected }) => {
  const actions = Object.keys(expected);
  const { results } = await engine.checkResources({ principal, resources: [{ resource, actions }] });
  const mismatches = [];
  for (const action of actions) {
    const actual = getOwn(results[0].actions, action);
    if (actual !== expected[action]) mismatches.push({ action, expected: expected[action], actual });
  }
  return { label, ok: mismatches.length === 0, mismatches };
};

const runSuites = async (engine, dir) => {
  const files = await collectSuiteFiles(dir);
  if (files.length === 0) throw new UsageError(`${dir}: no *_test.{yaml,yml,json} suites found`);
  const report = { suites: [], passed: 0, failed: 0 };
  for (const file of files) {
    const suite = parseSuite(await fsp.readFile(path.join(dir, file), 'utf8'), file);
    const cases = [];
    for (const testCase of expandSuite(suite, file)) {
      const result = await runCase(engine, testCase);
      report[result.ok ? 'passed' : 'failed']++;
      cases.push(result);
    }
    report.suites.push({ file, name: suite.name ?? file, cases });
  }
  return report;
};

const formatReport = (report, hasColor) => {
  const paint = (code, text) => (hasColor ? `\x1b[${code}m${text}\x1b[0m` : text);
  const green = (text) => paint(32, text);
  const red = (text) => paint(31, text);
  const lines = [];
  for (const { name, file, cases } of report.suites) {
    lines.push(`${name} ${paint(2, `(${file})`)}`);
    for (const { label, ok, mismatches } of cases) {
      lines.push(`  ${ok ? green('✓') : red('✗')} ${label}`);
      for (const { action, expected, actual } of mismatches) {
        lines.push(`      ${red(`${action}: expected ${expected}, got ${actual}`)}`);
      }
    }
  }
  const summary = `${report.passed} passed, ${report.failed} failed`;
  lines.push('', report.failed > 0 ? red(summary) : green(summary), '');
  return lines.join('\n');
};

module.exports = { formatReport, runSuites };
