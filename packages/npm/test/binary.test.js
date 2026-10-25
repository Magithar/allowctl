'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const {
  PLATFORM_PACKAGES,
  platformKey,
  resolveBinary,
  supportedPlatforms,
} = require('../lib/binary');

function temporaryBinary(contents = '#!/bin/sh\nexit 0\n') {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'allowctl-npm-'));
  const binary = path.join(directory, 'allowctl');
  fs.writeFileSync(binary, contents, { mode: 0o755 });
  return binary;
}

test('map covers the supported Node platforms', () => {
  assert.deepEqual(supportedPlatforms(), [
    'darwin-arm64',
    'darwin-x64',
    'linux-arm64',
    'linux-x64',
    'win32-arm64',
    'win32-x64',
  ]);
  assert.equal(platformKey('linux', 'x64'), 'linux-x64');
  assert.equal(PLATFORM_PACKAGES['darwin-arm64'], '@allowctl/cli-darwin-arm64');
});

test('package metadata matches the platform map', () => {
  const root = require('../package.json');
  for (const [platform, name] of Object.entries(PLATFORM_PACKAGES)) {
    const pkg = require(`../platforms/${platform}/package.json`);
    assert.equal(pkg.name, name);
    assert.equal(pkg.version, root.version);
    assert.equal(root.optionalDependencies[name], root.version);
    assert.equal(pkg.os[0], platform.split('-')[0]);
    assert.equal(pkg.cpu[0], platform.split('-')[1]);
  }
});

test('ALLOWCTL_BINARY takes precedence', () => {
  const binary = temporaryBinary();
  assert.equal(
    resolveBinary({ env: { ALLOWCTL_BINARY: binary }, platform: 'linux', arch: 'x64' }),
    path.resolve(binary),
  );
});

test('a missing ALLOWCTL_BINARY fails clearly', () => {
  assert.throws(
    () =>
      resolveBinary({
        env: { ALLOWCTL_BINARY: '/definitely/missing/allowctl' },
        platform: 'linux',
        arch: 'x64',
      }),
    /ALLOWCTL_BINARY does not exist/,
  );
});

test('unsupported platforms list the available targets', () => {
  assert.throws(
    () => resolveBinary({ env: {}, platform: 'freebsd', arch: 'x64' }),
    /Supported platforms: darwin-arm64, darwin-x64, linux-arm64, linux-x64, win32-arm64, win32-x64/,
  );
});

test(
  'wrapper forwards arguments and exit status',
  { skip: process.platform === 'win32' },
  () => {
    const binary = temporaryBinary('#!/bin/sh\nprintf "%s\\n" "$@"\nexit 7\n');
    const result = spawnSync(
      process.execPath,
      [path.join(__dirname, '..', 'bin', 'allowctl.js'), 'scan', '--json'],
      {
        encoding: 'utf8',
        env: { ...process.env, ALLOWCTL_BINARY: binary },
      },
    );
    assert.equal(result.status, 7);
    assert.equal(result.stdout, 'scan\n--json\n');
    assert.match(result.stderr, /using ALLOWCTL_BINARY=.*not the packaged binary/);
  },
);

test(
  'wrapper does not report success when the binary is killed by a signal',
  { skip: process.platform === 'win32' },
  () => {
    for (const signal of ['TERM', 'INT', 'HUP', 'KILL', 'PIPE']) {
      const binary = temporaryBinary(`#!/bin/sh\nkill -${signal} $$\nexit 0\n`);
      const result = spawnSync(
        process.execPath,
        [path.join(__dirname, '..', 'bin', 'allowctl.js'), 'verify'],
        { env: { ...process.env, ALLOWCTL_BINARY: binary } },
      );
      assert.ok(
        result.status !== 0,
        `SIG${signal}: status=${result.status} signal=${result.signal}`,
      );
      assert.ok(result.status !== null || result.signal === `SIG${signal}`);
    }
  },
);

test('package links point at the allowctl repository', () => {
  const cargo = fs.readFileSync(path.join(__dirname, '..', '..', '..', 'Cargo.toml'), 'utf8');
  const repository = /^repository = "([^"]+)"/m.exec(cargo)[1];
  const manifests = [require('../package.json')].concat(
    Object.keys(PLATFORM_PACKAGES).map((platform) => require(`../platforms/${platform}/package.json`)),
  );
  for (const pkg of manifests) {
    assert.equal(pkg.repository.url, `git+${repository}.git`, pkg.name);
    if (pkg.homepage) {
      assert.ok(pkg.homepage.startsWith(repository), pkg.name);
    }
    if (pkg.bugs) {
      assert.equal(pkg.bugs.url, `${repository}/issues`, pkg.name);
    }
  }
});
