const assert = require('node:assert/strict');
const { VERSION } = require('sleepley');

assert.equal(typeof VERSION, 'string');
for (const mod of [
  require('sleepley/express'),
  require('sleepley/fastify'),
  require('sleepley/web'),
  require('sleepley/testing'),
]) {
  assert.equal(typeof mod, 'object');
}
