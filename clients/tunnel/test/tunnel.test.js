import assert from 'node:assert/strict';
import test from 'node:test';
import { buildRoutes, openHansTunnel, publicUrl } from '../src/tunnel.js';
import { parseArgs } from '../src/cli.js';

function fakeClient({ urls = { '@': 'https://demo.example' }, fail } = {}) {
  const state = { calls: [], closed: false };
  const client = {
    tunnel: {
      connect: async (options) => {
        state.calls.push(options);
        if (fail) throw fail;
        return {
          urls,
          status: () => 'connected',
          close: async () => {
            state.closed = true;
          },
          closed: Promise.resolve(),
          events: [],
        };
      },
    },
  };
  return { client, state };
}

test('buildRoutes validates the port, name and target', () => {
  assert.deepEqual(buildRoutes(8080), { '@': '127.0.0.1:8080' });
  assert.deepEqual(buildRoutes('8902', 'api'), { api: '127.0.0.1:8902' });
  assert.deepEqual(buildRoutes(8080, '@', '[::1]'), { '@': '[::1]:8080' });
  assert.throws(() => buildRoutes(0), /invalid Hans port/);
  assert.throws(() => buildRoutes(70000), /invalid Hans port/);
  assert.throws(() => buildRoutes(8080, 'Bad_Name'), /invalid route name/);
  assert.throws(() => buildRoutes(8080, '@', 'evil;rm'), /invalid tunnel target host/);
});

test('publicUrl requires an HTTPS URL for the requested route', () => {
  assert.equal(publicUrl({ api: 'https://api.example' }, 'api'), 'https://api.example');
  assert.throws(() => publicUrl({ api: 'http://api.example' }, 'api'), /no HTTPS/);
  assert.throws(() => publicUrl({}, 'api'), /no HTTPS/);
});

test('openHansTunnel forwards routes, profile and abort signal', async () => {
  const { client, state } = fakeClient({ urls: { api: 'https://api.example' } });
  const controller = new AbortController();
  const tunnel = await openHansTunnel({
    port: 8902,
    name: 'api',
    profile: 'hans-ci',
    signal: controller.signal,
    client,
  });
  assert.equal(tunnel.url, 'https://api.example');
  assert.equal(tunnel.status(), 'connected');
  assert.deepEqual(state.calls, [
    {
      routes: { api: '127.0.0.1:8902' },
      profile: 'hans-ci',
      onRouteConflict: 'retry',
      signal: controller.signal,
    },
  ]);
  await tunnel.close();
  assert.equal(state.closed, true);
});

test('connect errors propagate without a published URL', async () => {
  const failure = new Error('relay rejected the profile');
  const { client } = fakeClient({ fail: failure });
  await assert.rejects(
    () => openHansTunnel({ port: 8080, client }),
    /relay rejected the profile/,
  );
});

test('parseArgs accepts flags and env defaults', () => {
  const saved = { ...process.env };
  try {
    process.env.HANS_TUNNEL_PORT = '9001';
    process.env.HANS_TUNNEL_ROUTE = 'api';
    process.env.HANS_TUNNEL_PROFILE = 'hans-ci';
    assert.deepEqual(parseArgs([]), {
      port: 9001,
      name: 'api',
      profile: 'hans-ci',
      host: '127.0.0.1',
    });
    assert.deepEqual(parseArgs(['--port', '8902', '--name', '@', '--host', '127.0.0.1']), {
      port: 8902,
      name: '@',
      profile: 'hans-ci',
      host: '127.0.0.1',
    });
    assert.equal(parseArgs(['--help']).help, true);
    assert.throws(() => parseArgs(['--port']), /unexpected argument/);
    assert.throws(() => parseArgs(['--bogus', 'x']), /unknown flag/);
  } finally {
    process.env = saved;
  }
});
