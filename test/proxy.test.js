import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { after, before, beforeEach, describe, test } from 'node:test';
import RedisStore from 'connect-redis';
import express from 'express';
import session from 'express-session';
import WebSocket, { WebSocketServer } from 'ws';
import {
  buildUpstreamUrl,
  createEngineProxy,
  getQlikCookieFromSocket,
  logAuthenticationFailure,
  normalizeTenantHost,
  parseEngineAppPath,
  shouldRetryInteractively,
  startAuthenticatedSession,
} from '../proxy.js';

const tenant = 'tenant.example.qlikcloud.com';
const appOrigin = 'http://localhost:3000';
const appId = '1b2c3d4e-0000-4000-8000-123456789abc';

describe('IdP error handling', () => {
  test('retries interactively only after a silent attempt that needs interaction', () => {
    for (const error of ['login_required', 'interaction_required', 'consent_required', 'account_selection_required']) {
      assert.equal(shouldRetryInteractively('none', error), true, error);
    }
    // The interactive attempt never falls back again, which prevents a loop.
    assert.equal(shouldRetryInteractively(undefined, 'login_required'), false);
    for (const error of ['access_denied', 'invalid_scope', 'unauthorized_client', 'server_error']) {
      assert.equal(shouldRetryInteractively('none', error), false, error);
    }
  });

  test('logs only the failure stage, numeric status, and allowlisted IdP code', (t) => {
    const errors = t.mock.method(console, 'error', () => {});
    const credential = 'dummy-credential';
    logAuthenticationFailure('IdP authorization failed', { errorCode: credential, errorDescription: credential });
    logAuthenticationFailure('IdP token exchange failed', { errorCode: 'invalid_grant', status: 400, message: credential });
    logAuthenticationFailure('Qlik session creation failed', { status: 502, body: credential });
    logAuthenticationFailure('Qlik session creation failed', { status: `502 ${credential}` });
    assert.deepEqual(errors.mock.calls.map(({ arguments: args }) => args), [
      ['IdP authorization failed'],
      ['IdP token exchange failed (HTTP 400, invalid_grant)'],
      ['Qlik session creation failed (HTTP 502)'],
      ['Qlik session creation failed'],
    ]);
  });
});

describe('upstream route restrictions', () => {
  test('keeps paths inside the route prefix and preserves the query', () => {
    const url = buildUpstreamUrl(tenant, '/api/v1/items?resourceType=app', '/api/v1/');
    assert.equal(url.href, `https://${tenant}/api/v1/items?resourceType=app`);
    assert.equal(buildUpstreamUrl(tenant, '/resources/a/../b.js', '/resources/').pathname, '/resources/b.js');
  });

  test('rejects paths that leave the prefix after normalization', () => {
    for (const [prefix, path] of [
      ['/api/v1/', '/api/v1/../../login'],
      ['/api/v1/', '/api/v1/%2e%2e/%2e%2e/login'],
      ['/api/v1/', '/api/v1/.%2E/.%2e/login'],
      ['/single/', '/single/..\\..\\login'],
      ['/api/v1/', '/api/v1/..%2f..%2flogin'],
      ['/assets/', '/assets/..%5C..%5Clogin'],
    ]) {
      assert.equal(buildUpstreamUrl(tenant, path, prefix), null, path);
    }
  });

  test('accepts equivalent tenant hosts without relaxing route restrictions', () => {
    for (const configured of [tenant.toUpperCase(), `https://${tenant}:443/`]) {
      const host = normalizeTenantHost(configured);
      assert.equal(buildUpstreamUrl(host, '/api/v1/items', '/api/v1/').href, `https://${tenant}/api/v1/items`);
      assert.equal(buildUpstreamUrl(host, '/api/v1/../../login', '/api/v1/'), null);
    }
    assert.equal(normalizeTenantHost(`https://${tenant}:8443`), `${tenant}:8443`);
    assert.throws(() => normalizeTenantHost(`${tenant}/api/v1`), /TENANT_URI must be a hostname/);
  });

  test('accepts only safe engine app paths', () => {
    assert.equal(parseEngineAppPath(`/app/${appId}?reloadUri=x`), appId);
    assert.equal(parseEngineAppPath(`/app/${appId}/identity/abc_1`), `${appId}/identity/abc_1`);
    for (const path of [
      '/app/',
      '/other',
      `/app/${appId}/../../api/v1/users`,
      '/app/..%2Fapi%2Fv1',
      '/app/a.b',
      `/app/${appId}/extra`,
      undefined,
    ]) {
      assert.equal(parseEngineAppPath(path), null, String(path));
    }
  });
});

describe('session regeneration after login', () => {
  let server;
  let baseUrl;

  before(async () => {
    const app = express();
    app.use(session({ store: new session.MemoryStore(), secret: 'test-secret', resave: false, saveUninitialized: false }));
    app.get('/start', (req, res) => {
      req.session.pendingLogin = { state: 'x' };
      res.end();
    });
    app.get('/callback', async (req, res) => {
      await startAuthenticatedSession(req, { qlikSession: 'eas.sid=1;_csrfToken=2' });
      res.redirect('/');
    });
    app.get('/whoami', (req, res) => res.json({ qlikSession: req.session.qlikSession ?? null }));
    server = app.listen(0, '127.0.0.1');
    await once(server, 'listening');
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(() => server.close());

  const sessionCookie = (res) => res.headers.get('set-cookie')?.split(';')[0];

  test('issues a new session ID and leaves the pre-login session unauthenticated', async () => {
    const preLoginCookie = sessionCookie(await fetch(`${baseUrl}/start`));
    assert.ok(preLoginCookie);

    const callback = await fetch(`${baseUrl}/callback`, { headers: { cookie: preLoginCookie }, redirect: 'manual' });
    assert.equal(callback.status, 302);
    const postLoginCookie = sessionCookie(callback);
    assert.ok(postLoginCookie);
    assert.notEqual(postLoginCookie, preLoginCookie);

    const asAttacker = await fetch(`${baseUrl}/whoami`, { headers: { cookie: preLoginCookie } });
    assert.deepEqual(await asAttacker.json(), { qlikSession: null });
    const asUser = await fetch(`${baseUrl}/whoami`, { headers: { cookie: postLoginCookie } });
    assert.deepEqual(await asUser.json(), { qlikSession: 'eas.sid=1;_csrfToken=2' });
  });

  test('saves the new session before resolving, and reports failures', async () => {
    const calls = [];
    const fakeSession = (failOn) => ({
      regenerate(cb) {
        calls.push('regenerate');
        cb(failOn === 'regenerate' ? new Error('regenerate failed') : null);
      },
      save(cb) {
        calls.push(`save:${this.qlikSession}`);
        setImmediate(() => cb(failOn === 'save' ? new Error('save failed') : null));
      },
    });

    const req = { session: fakeSession() };
    await startAuthenticatedSession(req, { qlikSession: 'cookie' });
    assert.deepEqual(calls, ['regenerate', 'save:cookie']);

    await assert.rejects(startAuthenticatedSession({ session: fakeSession('regenerate') }, {}), /regenerate failed/);
    await assert.rejects(startAuthenticatedSession({ session: fakeSession('save') }, {}), /save failed/);
  });
});

describe('engine websocket proxy', { timeout: 10_000 }, () => {
  // A local websocket server stands in for the Qlik engine.
  let upstreamServer;
  let upstreamUrl;
  let upstreamConnections;
  let onUpstreamConnection;
  let proxyServer;
  let proxyUrl;
  let options;
  let sessionId;
  let signedCookie;

  const sessionSecret = 'test-secret';
  const storedSessions = new Map();
  // Use the real store adapter; only the Redis client I/O is simulated.
  const redisClient = {
    async get(key) {
      await delay(50);
      return storedSessions.get(key) ?? null;
    },
    async set(key, value) {
      storedSessions.set(key, value);
    },
  };
  const store = new RedisStore({ client: redisClient });

  before(async () => {
    upstreamServer = new WebSocketServer({ port: 0, host: '127.0.0.1' });
    await once(upstreamServer, 'listening');
    upstreamUrl = `ws://127.0.0.1:${upstreamServer.address().port}`;
    upstreamServer.on('connection', (socket, req) => {
      upstreamConnections.push({ socket, req });
      onUpstreamConnection(socket, req);
    });

    const app = express();
    app.use(session({ store, secret: sessionSecret, resave: false, saveUninitialized: false }));
    app.get('/test-session', (req, res) => {
      sessionId = req.sessionID;
      req.session.qlikSession = encodeURIComponent('eas.sid=1; _csrfToken=abc');
      res.sendStatus(204);
    });

    // Recreate the handler for each upgrade so tests can change the options.
    proxyServer = createServer(app);
    proxyServer.on('upgrade', (req, socket, head) => createEngineProxy({ appOrigin, ...options })(req, socket, head));
    proxyServer.listen(0, '127.0.0.1');
    await once(proxyServer, 'listening');
    const address = `127.0.0.1:${proxyServer.address().port}`;
    proxyUrl = `ws://${address}`;
    const response = await fetch(`http://${address}/test-session`);
    assert.equal(response.status, 204);
    signedCookie = response.headers.get('set-cookie')?.split(';')[0];
    assert.ok(signedCookie);
  });

  after(() => {
    for (const client of upstreamServer.clients) {
      client.terminate();
    }
    upstreamServer.close();
    proxyServer.closeAllConnections();
    proxyServer.close();
  });

  beforeEach(() => {
    upstreamConnections = [];
    onUpstreamConnection = () => {};
    options = {
      getQlikCookie: (req) => getQlikCookieFromSocket(req, store, sessionSecret),
      connectUpstream: (appPath, qlikCookie) => new WebSocket(`${upstreamUrl}/app/${appPath}`, {
        headers: { cookie: qlikCookie },
      }),
    };
  });

  function connect(path = `/app/${appId}`, { origin = appOrigin, cookie = signedCookie } = {}) {
    return new WebSocket(`${proxyUrl}${path}`, { origin, headers: cookie ? { cookie } : {} });
  }

  async function expectRejected(client, status) {
    const outcome = await Promise.race([
      once(client, 'error').then(([err]) => err.message),
      once(client, 'open').then(() => {
        client.terminate();
        return 'connection opened';
      }),
    ]);
    assert.equal(outcome, `Unexpected server response: ${status}`);
  }

  async function closeEvent(client) {
    const [code, reason] = await once(client, 'close');
    return { code, reason: reason.toString() };
  }

  test('rejects upgrades from other origins, including other localhost ports', async () => {
    await expectRejected(connect(undefined, { origin: 'http://localhost:8080' }), 403);
    await expectRejected(connect(undefined, { origin: 'http://evil.example' }), 403);
    await expectRejected(connect(undefined, { origin: null }), 403);
    assert.equal(upstreamConnections.length, 0);
  });

  test('rejects invalid engine paths before upgrading', async () => {
    await expectRejected(connect('/app/..%2Fapi%2Fv1%2Fusers'), 404);
    await expectRejected(connect('/api/v1/users'), 404);
  });

  test('rejects an unparseable upgrade target', () => {
    const response = [];
    createEngineProxy({ appOrigin, ...options })(
      { url: 'https://', headers: { origin: appOrigin } },
      { end: (data) => response.push(data) },
      Buffer.alloc(0),
    );
    assert.match(response.join(''), /^HTTP\/1\.1 404 /);
  });

  test('rejects missing, unsigned, and tampered cookies before looking up the session', async (t) => {
    const get = t.mock.method(redisClient, 'get');
    for (const cookie of ['', `connect.sid=${sessionId}`, `${signedCookie}tampered`]) {
      const result = await closeEvent(connect(undefined, { cookie }));
      assert.deepEqual(result, { code: 1008, reason: 'Missing Qlik session.' });
    }
    assert.equal(get.mock.callCount(), 0);
    assert.equal(upstreamConnections.length, 0);
  });

  test('closes with 1011 without logging session lookup error details', async (t) => {
    const errors = t.mock.method(console, 'error', () => {});
    t.mock.method(redisClient, 'get', async () => {
      throw new Error('Redis unavailable: dummy-credential');
    });
    assert.equal((await closeEvent(connect())).code, 1011);
    assert.deepEqual(errors.mock.calls.map(({ arguments: args }) => args), [['Websocket session lookup failed.']]);
  });

  test('relays messages sent during the session lookup, in order', async () => {
    const received = [];
    onUpstreamConnection = (socket, req) => {
      assert.equal(req.url, `/app/${appId}`);
      assert.equal(req.headers.cookie, 'eas.sid=1; _csrfToken=abc');
      socket.on('message', (data, isBinary) => {
        received.push([data.toString(), isBinary]);
        socket.send(`echo:${data}`);
      });
    };

    const client = connect();
    await once(client, 'open');
    client.send('first');
    client.send('second');
    client.send(Buffer.from('third'), { binary: true });

    const replies = [];
    client.on('message', (data) => replies.push(data.toString()));
    while (replies.length < 3) {
      await once(client, 'message');
    }
    assert.deepEqual(received, [['first', false], ['second', false], ['third', true]]);
    assert.deepEqual(replies, ['echo:first', 'echo:second', 'echo:third']);
    client.close();
  });

  test('closes when too many messages are queued before Qlik opens', async () => {
    options.maxBufferedMessages = 2;
    const client = connect();
    await once(client, 'open');
    for (let i = 0; i < 5; i += 1) {
      client.send(`message ${i}`);
    }
    assert.equal((await closeEvent(client)).code, 1013);
    await delay(100);
    assert.equal(upstreamConnections.length, 0);
  });

  test('closes when queued bytes exceed the limit', async () => {
    options.maxBufferedBytes = 10;
    const client = connect();
    await once(client, 'open');
    client.send('x'.repeat(11));
    assert.equal((await closeEvent(client)).code, 1013);
  });

  test('does not open a Qlik connection if the browser leaves during the lookup', async () => {
    const client = connect();
    await once(client, 'open');
    client.close();
    await delay(150);
    assert.equal(upstreamConnections.length, 0);
  });

  test('closes the Qlik connection when the browser closes', async () => {
    const client = connect();
    const [upstreamSocket] = await once(upstreamServer, 'connection');
    client.close();
    const [code] = await once(upstreamSocket, 'close');
    assert.equal(code, 1005);
  });

  test('forwards Qlik-side close codes to the browser', async () => {
    onUpstreamConnection = (socket) => socket.close(4204, 'Session ended');
    assert.deepEqual(await closeEvent(connect()), { code: 4204, reason: 'Session ended' });
  });

  test('closes the browser on an upstream error without waiting for upstream close', async (t) => {
    t.mock.method(console, 'error', () => {});
    const connectUpstream = options.connectUpstream;
    options.connectUpstream = (...args) => {
      const upstream = connectUpstream(...args);
      upstream.once('open', () => upstream.emit('error', new Error('Upstream error')));
      return upstream;
    };
    assert.deepEqual(await closeEvent(connect()), { code: 1011, reason: 'Qlik websocket failed.' });
  });

  test('closes the browser with 1011 when the Qlik connection drops or fails', async (t) => {
    t.mock.method(console, 'error', () => {});
    onUpstreamConnection = (socket) => socket.terminate();
    assert.equal((await closeEvent(connect())).code, 1011);

    // A port with nothing listening simulates a Qlik connection failure.
    const unused = createServer().listen(0, '127.0.0.1');
    await once(unused, 'listening');
    const closedPort = unused.address().port;
    await new Promise((resolve) => unused.close(resolve));
    options.connectUpstream = () => new WebSocket(`ws://127.0.0.1:${closedPort}/app/x`);
    assert.equal((await closeEvent(connect())).code, 1011);

    options.connectUpstream = () => {
      throw new Error('Invalid tenant URL');
    };
    assert.equal((await closeEvent(connect())).code, 1011);
  });

  test('survives a malformed frame from the browser', async (t) => {
    const errors = t.mock.method(console, 'error', () => {});
    const client = connect();
    await once(client, 'open');
    // Client frames must be masked; send an unmasked text frame directly.
    client._socket.write(Buffer.from([0x81, 0x02, 0x68, 0x69]));
    assert.equal((await closeEvent(client)).code, 1002);
    assert.match(errors.mock.calls[0].arguments.join(' '), /MASK must be set/);

    // The process is still running and accepts new connections.
    const next = connect();
    await once(next, 'open');
    next.close();
  });
});
