#!/usr/bin/env node
// Prints the CHANGELOG.md section for one version, for use as GitHub Release
// notes. Fails if the section is missing or empty.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const version = process.argv[2];
if (!version || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
  console.error('usage: release-notes.mjs <version>');
  process.exit(1);
}

const root = fileURLToPath(new URL('..', import.meta.url));
const lines = readFileSync(join(root, 'CHANGELOG.md'), 'utf8').split('\n');
const heading = `## [${version}]`;
const start = lines.findIndex((line) => line.startsWith(heading));
if (start === -1) {
  console.error(`CHANGELOG.md has no "${heading}" section`);
  process.exit(1);
}

let end = lines.findIndex((line, index) => index > start && /^## |^\[[^\]]+\]: /.test(line));
if (end === -1) {
  end = lines.length;
}
const body = lines.slice(start + 1, end).join('\n').trim();
if (!body) {
  console.error(`CHANGELOG.md section "${heading}" is empty`);
  process.exit(1);
}
console.log(body);
