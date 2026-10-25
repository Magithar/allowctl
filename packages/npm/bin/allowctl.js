#!/usr/bin/env node
'use strict';

const { spawn } = require('node:child_process');
const os = require('node:os');
const { resolveBinary } = require('../lib/binary');

let binary;
try {
  binary = resolveBinary();
} catch (error) {
  console.error(`allowctl: ${error.message}`);
  process.exit(1);
}
// An override runs whatever file it names, including one that only prints
// PASS, so it is always announced on stderr rather than applied silently.
if (process.env.ALLOWCTL_BINARY) {
  console.error(`allowctl: using ALLOWCTL_BINARY=${binary}, not the packaged binary`);
}

const child = spawn(binary, process.argv.slice(2), {
  stdio: 'inherit',
  env: process.env,
});

const forwarders = new Map();
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  const forward = () => {
    if (!child.killed) {
      child.kill(signal);
    }
  };
  forwarders.set(signal, forward);
  process.on(signal, forward);
}

child.on('error', (error) => {
  console.error(`allowctl: cannot start ${binary}: ${error.message}`);
  process.exit(1);
});

child.on('exit', (code, signal) => {
  if (signal) {
    // A child killed by a signal must never look like success. Re-raise the
    // signal without our forwarders, which would otherwise swallow it and let
    // Node exit 0; if it does not terminate us (for example, an ignored
    // signal), exit with the conventional 128 + signal number.
    process.exitCode = 128 + (os.constants.signals[signal] || 0);
    for (const [name, forward] of forwarders) {
      process.removeListener(name, forward);
    }
    try {
      process.kill(process.pid, signal);
      return;
    } catch {
      process.exit(process.exitCode);
    }
  }
  process.exit(code === null ? 1 : code);
});
