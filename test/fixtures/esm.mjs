import assert from 'node:assert/strict';
import { VERSION } from 'sleepley';
import * as express from 'sleepley/express';
import * as fastify from 'sleepley/fastify';
import * as testing from 'sleepley/testing';
import * as web from 'sleepley/web';

assert.equal(typeof VERSION, 'string');
for (const mod of [express, fastify, web, testing]) assert.equal(typeof mod, 'object');
