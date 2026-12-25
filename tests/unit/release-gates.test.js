const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const pkg = require('../../package.json');
const budgets = require('../../scripts/size-budgets.json');
const { manifestFiles, packProblems } = require('../../scripts/check-pack.js');

const REQUIRED = ['package.json', 'src/index.js'];

describe('check-pack', () => {
  it('should accept a tarball that holds the required files and nothing else', () => {
    assert.deepEqual(packProblems(['package.json', 'src/index.js', 'src/caching/cache.js'], REQUIRED), []);
  });

  it('should name a required file that is missing', () => {
    assert.deepEqual(packProblems(['package.json'], REQUIRED), ['src/index.js is missing from the tarball']);
  });

  for (const file of ['tests/unit/kerberos.test.js', 'docs/index.md', 'src/caching/CLAUDE.md', '.oxlintrc.json']) {
    it(`should refuse ${file}`, () => {
      const problems = packProblems([...REQUIRED, file], REQUIRED);
      assert.deepEqual(problems, [`${file} should not be in the tarball`]);
    });
  }

  it('should require every file package.json points at', () => {
    const files = manifestFiles(pkg);
    for (const file of ['index.js', 'index.d.ts', 'browser.js', 'bin/kerberos.js', 'src/loader/browser.js']) {
      assert.ok(files.includes(file), file);
    }
  });
});

describe('size budgets', () => {
  it('should have a row for every entry of the exports map', () => {
    const subpaths = Object.keys(pkg.exports).filter((subpath) => !subpath.endsWith('.json'));
    assert.deepEqual(Object.keys(budgets).sort(), subpaths.sort());
  });
});
