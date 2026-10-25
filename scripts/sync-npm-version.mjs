#!/usr/bin/env node
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const check = process.argv.includes('--check');
const cargo = readFileSync(join(root, 'Cargo.toml'), 'utf8');
const workspace = cargo
  .split(/^\[/m)
  .find((section) => section.startsWith('workspace.package]'));
if (!workspace) {
  console.error('could not find [workspace.package] in Cargo.toml');
  process.exit(1);
}
const version = /^version = "([^"]+)"/m.exec(workspace);
if (!version) {
  console.error('could not find workspace package version in Cargo.toml');
  process.exit(1);
}

function packageFiles(directory) {
  const files = [];
  for (const entry of readdirSync(directory)) {
    if (entry === 'node_modules' || entry === 'dist') {
      continue;
    }
    const path = join(directory, entry);
    if (statSync(path).isDirectory()) {
      files.push(...packageFiles(path));
    } else if (entry === 'package.json') {
      files.push(path);
    }
  }
  return files;
}

// The root package pins each platform package to the same version, so a bump
// must update those pins too or npm would install the previous binaries.
function stale(pkg) {
  const fields = [];
  if (pkg.version !== version[1]) {
    fields.push(['version', pkg.version]);
  }
  for (const [name, pinned] of Object.entries(pkg.optionalDependencies || {})) {
    if (name.startsWith('@allowctl/') && pinned !== version[1]) {
      fields.push([`optionalDependencies.${name}`, pinned]);
    }
  }
  return fields;
}

let failed = false;
for (const path of packageFiles(join(root, 'packages', 'npm'))) {
  const pkg = JSON.parse(readFileSync(path, 'utf8'));
  const label = relative(root, path);
  const fields = stale(pkg);
  if (fields.length === 0) {
    continue;
  }
  if (check) {
    for (const [field, found] of fields) {
      console.error(`${label}: ${field} expected ${version[1]}, found ${found}`);
    }
    failed = true;
  } else {
    pkg.version = version[1];
    for (const name of Object.keys(pkg.optionalDependencies || {})) {
      if (name.startsWith('@allowctl/')) {
        pkg.optionalDependencies[name] = version[1];
      }
    }
    writeFileSync(path, `${JSON.stringify(pkg, null, 2)}\n`);
    console.log(`updated ${label} to ${version[1]}`);
  }
}

if (failed) {
  process.exit(1);
}
if (check) {
  console.log(`npm package versions match ${version[1]}`);
}
