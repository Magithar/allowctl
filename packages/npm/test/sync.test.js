'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const repo = path.join(__dirname, '..', '..', '..');

// A scratch copy of the files the sync script reads, so the test never edits
// the real package manifests.
function scratchRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'allowctl-sync-'));
  fs.mkdirSync(path.join(root, 'scripts'));
  fs.copyFileSync(path.join(repo, 'Cargo.toml'), path.join(root, 'Cargo.toml'));
  fs.copyFileSync(
    path.join(repo, 'scripts', 'sync-npm-version.mjs'),
    path.join(root, 'scripts', 'sync-npm-version.mjs'),
  );
  const npm = path.join(root, 'packages', 'npm');
  fs.mkdirSync(path.join(npm, 'platforms'), { recursive: true });
  fs.copyFileSync(path.join(repo, 'packages', 'npm', 'package.json'), path.join(npm, 'package.json'));
  for (const platform of fs.readdirSync(path.join(repo, 'packages', 'npm', 'platforms'))) {
    fs.mkdirSync(path.join(npm, 'platforms', platform));
    fs.copyFileSync(
      path.join(repo, 'packages', 'npm', 'platforms', platform, 'package.json'),
      path.join(npm, 'platforms', platform, 'package.json'),
    );
  }
  return root;
}

function sync(root, ...args) {
  return spawnSync(process.execPath, [path.join(root, 'scripts', 'sync-npm-version.mjs'), ...args], {
    encoding: 'utf8',
  });
}

test('version sync catches and fixes stale platform pins', () => {
  const root = scratchRepo();
  const manifest = path.join(root, 'packages', 'npm', 'package.json');
  const pkg = JSON.parse(fs.readFileSync(manifest, 'utf8'));
  const expected = pkg.version;
  pkg.optionalDependencies['@allowctl/cli-linux-x64'] = '0.0.0-stale';
  fs.writeFileSync(manifest, JSON.stringify(pkg, null, 2));

  const check = sync(root, '--check');
  assert.equal(check.status, 1);
  assert.match(check.stderr, /optionalDependencies\.@allowctl\/cli-linux-x64/);

  assert.equal(sync(root).status, 0);
  const fixed = JSON.parse(fs.readFileSync(manifest, 'utf8'));
  for (const pinned of Object.values(fixed.optionalDependencies)) {
    assert.equal(pinned, expected);
  }
  assert.equal(sync(root, '--check').status, 0);
});
