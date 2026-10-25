#!/usr/bin/env node
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const skillsRoot = join(root, 'skills');
const namePattern = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const errors = [];
const names = new Map();

function fail(path, message) {
  errors.push(`${relative(root, path)}: ${message}`);
}

function markdownFiles(directory) {
  const files = [];
  for (const entry of readdirSync(directory)) {
    const path = join(directory, entry);
    if (statSync(path).isDirectory()) {
      files.push(...markdownFiles(path));
    } else if (entry.endsWith('.md')) {
      files.push(path);
    }
  }
  return files;
}

function frontmatter(path, source) {
  if (!source.startsWith('---\n')) {
    fail(path, 'SKILL.md must start with YAML frontmatter');
    return {};
  }
  const end = source.indexOf('\n---', 4);
  if (end === -1) {
    fail(path, 'frontmatter is not closed');
    return {};
  }
  const fields = {};
  for (const line of source.slice(4, end).split('\n')) {
    if (!line.trim() || line.startsWith(' ') || line.startsWith('\t')) {
      continue;
    }
    const match = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(line);
    if (!match) {
      fail(path, `invalid frontmatter line: ${line}`);
      continue;
    }
    fields[match[1]] = match[2].trim().replace(/^['"]|['"]$/g, '');
  }
  return fields;
}

function checkLinks(path, source) {
  const text = source.replace(/```[\s\S]*?```/g, '').replace(/`[^`\n]*`/g, '');
  const linkPattern = /\[[^\]]*\]\(([^)]+)\)/g;
  for (const match of text.matchAll(linkPattern)) {
    let target = match[1].trim();
    if (
      target.startsWith('#') ||
      target.startsWith('http://') ||
      target.startsWith('https://') ||
      target.startsWith('mailto:') ||
      target.startsWith('/')
    ) {
      continue;
    }
    target = target.split('#')[0].split('?')[0];
    if (!target) {
      continue;
    }
    const resolved = resolve(dirname(path), target);
    if (!existsSync(resolved)) {
      fail(path, `broken relative link: ${match[1]}`);
    }
  }
}

if (!existsSync(skillsRoot)) {
  console.error('skills/ directory not found');
  process.exit(1);
}

const skillFiles = readdirSync(skillsRoot)
  .map((entry) => join(skillsRoot, entry, 'SKILL.md'))
  .filter((path) => existsSync(path))
  .sort();

for (const path of skillFiles) {
  const source = readFileSync(path, 'utf8');
  const fields = frontmatter(path, source);
  const folder = basename(dirname(path));

  if (!fields.name) {
    fail(path, 'name is required');
  } else if (!namePattern.test(fields.name)) {
    fail(path, 'name must be lowercase kebab-case');
  } else if (fields.name !== folder) {
    fail(path, `name "${fields.name}" must match folder "${folder}"`);
  } else if (names.has(fields.name)) {
    fail(path, `duplicate skill name also used by ${names.get(fields.name)}`);
  } else {
    names.set(fields.name, relative(root, path));
  }

  if (!fields.description) {
    fail(path, 'description is required');
  } else if (fields.description.length < 40) {
    fail(path, 'description must be at least 40 characters');
  } else if (fields.description.length > 1024) {
    fail(path, 'description must be at most 1024 characters');
  }

  if (source.split('\n').length > 500) {
    fail(path, 'SKILL.md must be at most 500 lines');
  }
}

for (const file of markdownFiles(skillsRoot)) {
  checkLinks(file, readFileSync(file, 'utf8'));
}

if (errors.length > 0) {
  for (const error of errors) {
    console.error(error);
  }
  process.exit(1);
}

console.log(`validated ${skillFiles.length} skill(s)`);
