import 'dotenv/config';

import crypto from 'crypto';
import express from 'express';
import session from 'express-session';
import RedisStore from 'connect-redis';
import { createClient } from 'redis';
import compression from 'compression';
import { generators } from 'openid-client';
import jsonwebtoken from 'jsonwebtoken';
import WebSocket from 'ws';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { createIdpClient, takeLoginState, validateIdpCallback } from './oidc.js';
import {
  buildUpstreamUrl,
  createEngineProxy,
  getCsrfToken,
  getQlikCookieFromSession,
  getQlikCookieFromSocket,
  logAuthenticationFailure,
  normalizeTenantHost,
  shouldRetryInteractively,
  startAuthenticatedSession,
} from './proxy.js';

// This example authenticates users through an OpenID Connect provider,
// then exchanges a signed JWT for a Qlik Cloud session cookie.
//
// The Qlik session cookie is stored in Redis and never sent to the browser.
// Embedded content accesses Qlik Cloud through this same-origin proxy.
const __dirname = dirname(fileURLToPath(import.meta.url));
const env = process.env;

// Configuration
const port = Number(env.PORT || 3000);
// Listen on the loopback interface only, so other hosts on the network cannot
// reach the proxy. Set HOST=0.0.0.0 only when running inside a container.
const host = env.HOST || '127.0.0.1';
const appBaseUrl = removeTrailingSlash(env.APP_BASE_URL || `http://localhost:${port}`);
const appOrigin = new URL(appBaseUrl).origin;
const qlikWebId = env.WEB_INTEGRATION_ID;
const idpScope = env.IDP_SCOPE || 'openid email profile';

// Qlik tenant and JWT identity-provider settings. tenantUri accepts either a
// bare host or URL so the rest of the app can always build https:// URLs.
const qlikConfig = {
  tenantUri: normalizeTenantHost(env.TENANT_URI),
  privateKey: env.QLIK_JWT_PRIVATE_KEY?.replaceAll('\\n', '\n'),
  keyId: env.QLIK_JWT_KEY_ID,
  issuer: env.QLIK_JWT_ISSUER,
};

const authConfig = {
  clientId: env.IDP_CLIENT_ID,
  clientSecret: env.IDP_CLIENT_SECRET,
  redirectUri: env.IDP_REDIRECT_URI || `${appBaseUrl}/login/callback`,
  idpUri: removeTrailingSlash(env.IDP_URI || ''),
};

validateConfig();

// Discovery provides the IdP endpoints and signing keys used by openid-client
// to validate the ID token's signature, issuer, audience, expiry, and nonce.
const idpClient = await createIdpClient(authConfig);

// Session Storage
const redisClient = createClient(buildRedisOptions());
redisClient.on('error', (err) => console.error('Redis error:', err));
await redisClient.connect();

// Redis-backed sessions let HTTP requests and websocket upgrades share the same
// Qlik cookie, including when the app is scaled beyond one Node process.
const store = new RedisStore({ client: redisClient });

const app = express();
app.use(compression({ threshold: 0 }));
app.use(session({
  store,
  secret: env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    // The browser should not expose this application session to frontend code;
    // it only identifies the server-side Redis session.
    sameSite: 'lax',
    secure: parseBoolean(env.COOKIE_SECURE, appBaseUrl.startsWith('https://')),
    httpOnly: true,
    maxAge: Number(env.SESSION_MAX_AGE_MS || 1000 * 60 * 10),
  },
}));

// App Routes
app.get('/', (req, res) => res.sendFile(join(__dirname, 'index.html')));

app.get('/app-config.js', (req, res) => {
  // Keep demo IDs out of static frontend code so the same quickstart can be
  // reused with different Qlik apps, sheets, and themes through environment vars.
  res.type('application/javascript').send(`window.__APP_CONFIG__ = ${JSON.stringify({
    appId: env.APP_ID || '<APP_ID>',
    sheetId: env.SHEET_ID || '<SHEET_ID>',
    iframeAppId: env.IFRAME_APP_ID || env.APP_ID || '<APP_ID>',
    iframeSheetId: env.IFRAME_SHEET_ID || '<SHEET_ID>',
    theme: env.QLIK_THEME || 'breeze',
    qlikEmbedAppId: env.QLIK_EMBED_APP_ID || env.APP_ID || '<APP_ID>',
    qlikEmbedObjectId: env.QLIK_EMBED_OBJECT_ID || '<OBJECT_ID>',
  })};`);
});

app.get('/session', (req, res) => {
  // The frontend only needs a yes/no answer. The actual Qlik cookie stays
  // server-side and is never returned to browser JavaScript.
  res.json({ authenticated: Boolean(req.session?.qlikSession) });
});

// Authentication Routes
// Login starts with a silent SSO attempt (prompt=none).
// If the IdP reports that user interaction is required, the callback starts
// one interactive authorization request to display the login page.
app.get('/login', (req, res) => startLogin(req, res, 'none'));

app.get('/login/callback', async (req, res) => {
  try {
    const { code, error, state } = req.query;
    // Pending OIDC parameters belong to the browser session that started login.
    // Consume them once, whether the IdP returns a code or an error.
    const loginState = takeLoginState(req.session, state);
    if (!loginState) {
      res.status(401).send('Invalid or expired login state.');
      return;
    }

    if (error) {
      // Fall back to interactive login only once, after a silent attempt that
      // needs user interaction. Other errors, or an error from the interactive
      // attempt, end the login instead of redirecting in a loop.
      if (shouldRetryInteractively(loginState.prompt, error)) {
        startLogin(req, res);
        return;
      }

      logAuthenticationFailure('IdP authorization failed', { errorCode: error });
      res.status(401).send('The identity provider returned an error. Check the application logs for details.');
      return;
    }

    if (!code) {
      res.status(400).send('Missing authorization code from identity provider.');
      return;
    }

    let idToken;
    try {
      idToken = await validateIdpCallback(idpClient, authConfig.redirectUri, code, state, loginState);
    } catch (err) {
      logAuthenticationFailure('IdP token exchange or validation failed', {
        errorCode: err?.error,
        status: err?.response?.statusCode,
      });
      res.status(502).send('The identity provider token exchange or validation failed.');
      return;
    }

    if (!idToken?.email || !idToken?.sub) {
      res.status(502).send('The identity provider did not return the required user claims.');
      return;
    }

    if (idToken.email_verified !== true) {
      res.status(403).send('The identity provider has not verified the email address.');
      return;
    }

    let qlikSession;
    try {
      const qlikJwt = createQlikJwt(idToken.email, idToken.name || idToken.email, idToken.sub);
      qlikSession = await exchangeJwtForQlikCookie(qlikJwt);
    } catch (err) {
      logAuthenticationFailure('Qlik session creation failed', { status: err?.status });
      res.status(500).send('Login callback failed.');
      return;
    }

    // Store only the Qlik session cookie. The IdP token is no longer needed
    // after creating the Qlik session and should not be kept in Redis.
    // Encoding preserves cookie separators through session serialization.
    try {
      await startAuthenticatedSession(req, { qlikSession: encodeURIComponent(qlikSession) });
    } catch {
      console.error('Failed to create the authenticated session.');
      res.status(500).send('Failed to create the application session.');
      return;
    }
    res.redirect(appBaseUrl);
  } catch {
    console.error('Login callback failed.');
    res.status(500).send('Login callback failed.');
  }
});

// Qlik HTTP Proxy Routes
app.get('/single/*', async (req, res) => {
  try {
    const upstreamUrl = buildUpstreamUrl(qlikConfig.tenantUri, req.originalUrl, '/single/');
    if (!upstreamUrl) {
      sendPathNotAllowed(res);
      return;
    }

    const qlikCookie = getQlikCookieFromSession(req.session);
    if (!qlikCookie) {
      sendNoSession(res);
      return;
    }

    const csrfToken = getCsrfToken(qlikCookie);
    if (!csrfToken) {
      res.status(401).send('Qlik session is missing a CSRF token.');
      return;
    }

    // Qlik requires CSRF and web integration IDs on embedded content URLs even
    // though the session cookie is also forwarded by the proxy.
    upstreamUrl.searchParams.set('qlik-csrf-token', csrfToken);
    upstreamUrl.searchParams.set('qlik-web-integration-id', qlikWebId);

    const upstream = await fetch(upstreamUrl, { headers: { cookie: qlikCookie } });
    setCors(res);
    res.set('content-type', upstream.headers.get('content-type') || 'text/html; charset=UTF-8');
    await sendUpstream(res, upstream);
  } catch (err) {
    console.error('Proxy /single failed:', err.message);
    res.status(502).send('Failed to load content from Qlik Cloud. Check that TENANT_URI is correct and reachable.');
  }
});

app.get('/api/v1/*', async (req, res) => {
  try {
    const upstreamUrl = buildUpstreamUrl(qlikConfig.tenantUri, req.originalUrl, '/api/v1/');
    if (!upstreamUrl) {
      sendPathNotAllowed(res);
      return;
    }

    const qlikCookie = getQlikCookieFromSession(req.session);
    // Some Qlik API endpoints are public while others require a Qlik session.
    // Forward the stored Qlik session cookie when it exists. If no session
    // exists, forward the request without a cookie and let Qlik Cloud return the
    // appropriate public response or authorization error.
    const upstream = await fetch(upstreamUrl, {
      headers: qlikCookie ? { cookie: qlikCookie } : {},
    });

    setCors(res);
    await sendUpstream(res, upstream);
  } catch (err) {
    console.error('Proxy /api/v1 failed:', err.message);
    res.status(502).send('Failed to reach Qlik Cloud API. Check that TENANT_URI is correct and reachable.');
  }
});

app.get('/resources/*', (req, res) => proxyPublicAsset(req, res, 'resources'));
app.get('/assets/*', (req, res) => proxyPublicAsset(req, res, 'assets'));

app.options('/*', (req, res) => {
  // Embedded Qlik assets are loaded through this origin, so preflight responses
  // need to allow the browser to include the Express session cookie.
  setCors(res);
  res.status(200).end();
});

const server = app.listen(port, host, () => {
  // URL.host excludes credentials and query parameters from REDIS_URL.
  const redisEndpoint = env.REDIS_URL
    ? new URL(env.REDIS_URL).host
    : `${env.REDIS_HOST || 'localhost'}:${env.REDIS_PORT || 6379}`;
  console.log(`Qlik JWT proxy running at ${appBaseUrl} (listening on ${host}:${port})`);
  console.log(`  Tenant:   ${qlikConfig.tenantUri}`);
  console.log(`  IdP:      ${idpClient.issuer.metadata.authorization_endpoint}`);
  console.log(`  Callback: ${authConfig.redirectUri}`);
  console.log(`  Redis:    ${redisEndpoint}`);
});

// Qlik Websocket Proxy
// Engine websockets are accepted only from APP_BASE_URL's origin and only for
// /app/<appId> paths. See proxy.js for the message relay.
server.on('upgrade', createEngineProxy({
  appOrigin,
  getQlikCookie: (req) => getQlikCookieFromSocket(req, store, env.SESSION_SECRET),
  connectUpstream: (appPath, qlikCookie) => {
    const csrfToken = encodeURIComponent(getCsrfToken(qlikCookie));
    return new WebSocket(`wss://${qlikConfig.tenantUri}/app/${appPath}?qlik-csrf-token=${csrfToken}`, {
      headers: { cookie: qlikCookie },
    });
  },
}));

// Helpers
function startLogin(req, res, prompt) {
  const state = generators.state();
  const codeVerifier = generators.codeVerifier(43);
  const nonce = generators.nonce();
  // PKCE sends only the derived challenge to the IdP. The verifier and nonce
  // stay in the browser's server-side session until the callback arrives.
  const params = {
    response_type: 'code',
    code_challenge: generators.codeChallenge(codeVerifier),
    code_challenge_method: 'S256',
    scope: idpScope,
    state,
    nonce,
  };

  if (prompt) {
    params.prompt = prompt;
  }

  // The prompt is kept so the callback can tell a silent attempt from an
  // interactive one.
  req.session.pendingLogin = { state, codeVerifier, nonce, prompt };
  res.redirect(idpClient.authorizationUrl(params));
}

function createQlikJwt(email, name, sub) {
  // This JWT is intentionally short-lived: it is only a bridge token used to
  // ask Qlik Cloud for a browser-compatible session cookie.
  return jsonwebtoken.sign({
    jti: crypto.randomBytes(16).toString('hex'),
    // Prefixing the IdP subject creates a stable user identity namespace in Qlik.
    sub: `BackendApp|${sub}`,
    subType: 'user',
    email_verified: true,
    email,
    name,
  }, qlikConfig.privateKey, {
    keyid: qlikConfig.keyId,
    algorithm: 'RS256',
    issuer: qlikConfig.issuer,
    expiresIn: '1m',
    audience: 'qlik.api/login/jwt-session',
    notBefore: '0s',
  });
}

async function exchangeJwtForQlikCookie(token) {
  const resp = await fetch(`https://${qlikConfig.tenantUri}/login/jwt-session`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
  });

  if (!resp.ok) {
    await resp.body?.cancel();
    throw Object.assign(new Error('Qlik JWT session request failed.'), { status: resp.status });
  }

  const cookies = getSetCookieHeaders(resp.headers);
  if (!cookies.length) {
    throw new Error('Qlik JWT session response did not include a set-cookie header.');
  }

  // Qlik returns Set-Cookie headers; the proxy stores only name=value pairs to
  // replay back to Qlik on later HTTP and websocket requests.
  return cookies.map((value) => value.split(';')[0]).join(';');
}

function getSetCookieHeaders(headers) {
  if (typeof headers.getSetCookie === 'function') {
    return headers.getSetCookie();
  }

  return splitCombinedSetCookieHeader(headers.get('set-cookie'));
}

function splitCombinedSetCookieHeader(value) {
  // Older Node versions may combine Set-Cookie headers. Split only on commas
  // that look like the start of another cookie, not cookie attributes.
  return value ? value.split(/,(?=\s*[^;,]+=)/) : [];
}

async function proxyPublicAsset(req, res, assetType) {
  try {
    const upstreamUrl = buildUpstreamUrl(qlikConfig.tenantUri, req.originalUrl, `/${assetType}/`);
    if (!upstreamUrl) {
      sendPathNotAllowed(res);
      return;
    }

    // Static Qlik assets do not use the stored Qlik session cookie, but they
    // still need to be served through this origin for the embedded experience.
    const upstream = await fetch(upstreamUrl);
    setCors(res);
    res.set('Content-Type', upstream.headers.get('content-type'));
    await sendUpstream(res, upstream);
  } catch (err) {
    console.error(`Proxy /${assetType} failed:`, err.message);
    setCors(res);
    res.status(502).send(`Failed to reach Qlik Cloud ${assetType}.`);
  }
}

async function sendUpstream(res, upstream) {
  res.status(upstream.status);
  res.end(Buffer.from(await upstream.arrayBuffer()), 'binary');
}

function sendNoSession(res) {
  setCors(res);
  res.status(401).send('No web application session or Qlik session cookie.');
}

function sendPathNotAllowed(res) {
  res.status(404).send('Path is outside the proxied Qlik routes.');
}

function setCors(res) {
  res.set('Access-Control-Allow-Origin', appBaseUrl);
  res.set('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.set('Access-Control-Allow-Headers', 'Content-Type, x-proxy-session-id');
  res.set('Access-Control-Allow-Credentials', 'true');
}

function buildRedisOptions() {
  if (env.REDIS_URL) {
    return { url: env.REDIS_URL };
  }

  const options = {
    socket: {
      host: env.REDIS_HOST || 'localhost',
      port: Number(env.REDIS_PORT || 6379),
    },
  };

  if (env.REDIS_PASSWORD) {
    options.password = env.REDIS_PASSWORD;
  }

  return options;
}

function removeTrailingSlash(value) {
  return value.replace(/\/$/, '');
}

function parseBoolean(value, fallback) {
  return value === undefined ? fallback : ['1', 'true', 'yes'].includes(value.toLowerCase());
}

function validateConfig() {
  const missing = Object.entries({
    TENANT_URI: qlikConfig.tenantUri,
    QLIK_JWT_PRIVATE_KEY: qlikConfig.privateKey,
    QLIK_JWT_KEY_ID: qlikConfig.keyId,
    QLIK_JWT_ISSUER: qlikConfig.issuer,
    WEB_INTEGRATION_ID: qlikWebId,
    SESSION_SECRET: env.SESSION_SECRET,
    IDP_CLIENT_ID: authConfig.clientId,
    IDP_CLIENT_SECRET: authConfig.clientSecret,
    IDP_URI: env.IDP_URI,
  }).filter(([, value]) => !value).map(([key]) => key);

  if (missing.length) {
    throw new Error(`Missing required environment variables: ${missing.join(', ')}`);
  }
}
