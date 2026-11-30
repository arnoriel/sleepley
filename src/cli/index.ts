#!/usr/bin/env node
const [command] = process.argv.slice(2);

process.stderr.write(`sleepley ${__VERSION__}: command "${command ?? ''}" is not available yet\n`);
process.exitCode = 1;
