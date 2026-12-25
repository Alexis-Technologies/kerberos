/**
 * Honest bundle-size measurement for the README "Bundle size" table.
 *
 * Bundles the BROWSER variant of every entry of the `exports` map (the
 * package.json `browser` field swaps `src/runtime/node.js` for
 * `src/runtime/browser.js`) exactly the way a consumer's bundler would, then
 * reports:
 *   - raw:      bundled, un-minified
 *   - min:      fully minified (whitespace + identifier mangling + syntax,
 *               comments stripped)
 *   - min+gzip: the number that matters for shipping to browsers
 *
 * Usage: pnpm size [--check]   (`--check` exits 1 when an entry is over its
 * row in size-budgets.json, in bytes of min+gzip, or has no row there)
 *
 * What a consumer passes in (jsep, a schema library, @opentelemetry/api) is not
 * part of the package and not included.
 */

const path = require('node:path');
const { gzipSync } = require('node:zlib');

const esbuild = require('esbuild');

const pkg = require('../package.json');
const budgets = require('./size-budgets.json');

const ROOT = path.join(__dirname, '..');

const LABELS = {
  '.': 'main entry (@alexify/kerberos)',
  // Node-only at runtime; bundling it proves the `browser` map really does
  // swap in the throwing stub — a broken map would fail to resolve `node:fs`
  // here rather than in a consumer's build.
  './loader': '/loader subpath (browser stub)',
};

const bundle = async (entry, minify) => {
  const result = await esbuild.build({
    entryPoints: [path.join(ROOT, entry)],
    bundle: true,
    minify,
    platform: 'browser',
    conditions: ['browser'],
    write: false,
    logLevel: 'silent',
  });
  return Buffer.from(result.outputFiles[0].contents);
};

const kb = (bytes) => `${(bytes / 1024).toFixed(1)} KB`;

const measure = async (subpath) => {
  const entry = pkg.exports[subpath].default;
  const raw = await bundle(entry, false);
  const min = await bundle(entry, true);
  const builtin = /\bnode:[a-z_/]+/.exec(raw.toString());
  if (builtin) throw new Error(`${entry}: browser bundle unexpectedly contains a Node builtin (${builtin[0]})`);
  const label = LABELS[subpath] ?? `${subpath.slice(1)} subpath`;
  return { subpath, label, raw: raw.length, min: min.length, gzip: gzipSync(min, { level: 9 }).length };
};

const sizeProblems = (rows, limits) => {
  const problems = [];
  for (const { subpath, gzip } of rows) {
    const limit = limits[subpath];
    if (limit === undefined) problems.push(`${subpath}: no row in scripts/size-budgets.json`);
    else if (gzip > limit) problems.push(`${subpath}: ${gzip} bytes min+gzip, budget ${limit}`);
  }
  return problems;
};

const main = async () => {
  const subpaths = Object.keys(pkg.exports).filter((subpath) => !subpath.endsWith('.json'));
  const rows = await Promise.all(subpaths.map(measure));
  console.log('| Entry | raw | min | min+gzip |');
  console.log('| ----- | ---:| ---:| --------:|');
  for (const row of rows) console.log(`| ${row.label} | ${kb(row.raw)} | ${kb(row.min)} | ${kb(row.gzip)} |`);
  const problems = sizeProblems(rows, budgets);
  for (const problem of problems) console.error(problem);
  if (process.argv.includes('--check') && problems.length > 0) process.exitCode = 1;
};

if (require.main === module) {
  main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
}

module.exports = { sizeProblems };
