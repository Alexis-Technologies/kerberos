/**
 * Checks the files `pnpm publish` would pack, run by `prepublishOnly` and in
 * CI: the tarball must hold every file package.json points at and the whole of
 * `src/`, and nothing the `files` allowlist is meant to keep out (tests, docs,
 * scripts, benchmarks, the conformance corpus, notes for agents).
 */

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const pkg = require('../package.json');

const ROOT = path.join(__dirname, '..');
const DOCUMENTS = ['package.json', 'README.md', 'CHANGELOG.md', 'LICENSE', 'SECURITY.md'];
const ALLOWED =
  /^(?:bin\/kerberos\.js|src\/.+\.js|(?:index|browser|tests|relations|cerbos|loader|schemas|planning|caching|codec|telemetry|logging)\.js|(?:index|tests|relations|cerbos|loader|schemas|planning|caching|codec|telemetry|logging)\.d\.ts|package\.json|README\.md|CHANGELOG\.md|LICENSE|SECURITY\.md)$/;

/** Every file package.json names: main, types, bins and the conditions of `exports`. */
const manifestFiles = (manifest) => {
  const files = new Set([manifest.main, manifest.types, ...Object.values(manifest.bin)]);
  for (const target of Object.values(manifest.exports)) {
    const paths = typeof target === 'string' ? [target] : Object.values(target);
    for (const file of paths) files.add(file);
  }
  return [...files].map((file) => path.posix.normalize(file));
};

const sourceFiles = () => {
  const names = fs.readdirSync(path.join(ROOT, 'src'), { recursive: true });
  const files = names.map((name) => `src/${name.split(path.sep).join('/')}`);
  return files.filter((file) => file.endsWith('.js'));
};

const packProblems = (files, required) => {
  const packed = new Set(files);
  const problems = [];
  for (const file of required) {
    if (!packed.has(file)) problems.push(`${file} is missing from the tarball`);
  }
  for (const file of files) {
    if (!ALLOWED.test(file)) problems.push(`${file} should not be in the tarball`);
  }
  return problems;
};

const packedFiles = () => {
  const output = execFileSync('pnpm', ['pack', '--dry-run', '--json'], {
    cwd: ROOT,
    encoding: 'utf8',
    shell: process.platform === 'win32',
  });
  // `prepare` runs first and prints to the same stream, so the JSON starts at
  // the first line that opens an object.
  const report = JSON.parse(output.slice(output.search(/^\{/m)));
  return report.files.map((file) => file.path);
};

if (require.main === module) {
  const files = packedFiles();
  const required = [...DOCUMENTS, ...manifestFiles(pkg), ...sourceFiles()];
  const problems = packProblems(files, required);
  for (const problem of problems) console.error(problem);
  if (problems.length > 0) process.exitCode = 1;
  else console.log(`The tarball holds the ${files.length} files it should.`);
}

module.exports = { manifestFiles, packProblems };
