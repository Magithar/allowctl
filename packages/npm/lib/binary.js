'use strict';

const fs = require('node:fs');
const path = require('node:path');

const PLATFORM_PACKAGES = Object.freeze({
  'darwin-arm64': '@allowctl/cli-darwin-arm64',
  'darwin-x64': '@allowctl/cli-darwin-x64',
  'linux-arm64': '@allowctl/cli-linux-arm64',
  'linux-x64': '@allowctl/cli-linux-x64',
  'win32-arm64': '@allowctl/cli-win32-arm64',
  'win32-x64': '@allowctl/cli-win32-x64',
});

function executableName(platform) {
  return platform === 'win32' ? 'allowctl.exe' : 'allowctl';
}

function platformKey(platform = process.platform, arch = process.arch) {
  return `${platform}-${arch}`;
}

function supportedPlatforms() {
  return Object.keys(PLATFORM_PACKAGES).sort();
}

function resolveBinary(options = {}) {
  const env = options.env || process.env;
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const key = platformKey(platform, arch);

  if (env.ALLOWCTL_BINARY) {
    const explicit = path.resolve(env.ALLOWCTL_BINARY);
    if (!fs.existsSync(explicit)) {
      throw new Error(`ALLOWCTL_BINARY does not exist: ${explicit}`);
    }
    return explicit;
  }

  const packageName = PLATFORM_PACKAGES[key];
  if (packageName) {
    try {
      const packageJson = require.resolve(`${packageName}/package.json`);
      const candidate = path.join(
        path.dirname(packageJson),
        'bin',
        executableName(platform),
      );
      if (fs.existsSync(candidate)) {
        return candidate;
      }
    } catch (error) {
      if (error.code !== 'MODULE_NOT_FOUND') {
        throw error;
      }
    }
  }

  const local = path.join(
    __dirname,
    '..',
    'vendor',
    key,
    executableName(platform),
  );
  if (fs.existsSync(local)) {
    return local;
  }

  throw new Error(
    `no prebuilt allowctl binary for ${key}. Supported platforms: ${supportedPlatforms().join(
      ', ',
    )}. Reinstall with optional dependencies enabled, or set ALLOWCTL_BINARY to a local build.`,
  );
}

module.exports = {
  PLATFORM_PACKAGES,
  executableName,
  platformKey,
  resolveBinary,
  supportedPlatforms,
};
