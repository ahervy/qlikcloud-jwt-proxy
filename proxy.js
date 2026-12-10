import { STATUS_CODES } from 'http';
import cookieParser from 'cookie-parser';
import { parse as parseCookie } from 'cookie';
import WebSocket, { WebSocketServer } from 'ws';

// Helpers for the Qlik proxy routes and the engine websocket bridge. They are
// kept separate from index.js so they can be tested without Redis, an IdP, or
// a Qlik Cloud tenant.

// OIDC errors that mean a silent (prompt=none) login needs user interaction.
// Only these errors restart login interactively; any other IdP error is final.
const SILENT_LOGIN_ERRORS = new Set([
  'login_required',
  'interaction_required',
  'consent_required',
  'account_selection_required',
]);

export function shouldRetryInteractively(prompt, error) {
  return prompt === 'none' && SILENT_LOGIN_ERRORS.has(error);
}

const LOGGABLE_IDP_ERRORS = new Set([
  ...SILENT_LOGIN_ERRORS,
  'access_denied',
  'invalid_client',
  'invalid_grant',
  'invalid_request',
  'invalid_scope',
  'server_error',
  'temporarily_unavailable',
  'unauthorized_client',
  'unsupported_grant_type',
  'unsupported_response_type',
]);

// Upstream error messages and descriptions can contain credentials.
export function logAuthenticationFailure(stage, { errorCode, status } = {}) {
  const details = [];
  if (Number.isInteger(status) && status >= 100 && status <= 599) {
    details.push(`HTTP ${status}`);
  }
  if (LOGGABLE_IDP_ERRORS.has(errorCode)) {
    details.push(errorCode);
  }
  console.error(details.length ? `${stage} (${details.join(', ')})` : stage);
}

// Replace the pre-login session with a new session ID before storing the Qlik
// session cookie, and persist it before the browser follows the redirect.
// This prevents session fixation: a session ID planted before login never
// gains access to the user's Qlik session.
export async function startAuthenticatedSession(req, values) {
  await new Promise((resolve, reject) => {
    req.session.regenerate((err) => (err ? reject(err) : resolve()));
  });
  Object.assign(req.session, values);
  await new Promise((resolve, reject) => {
    req.session.save((err) => (err ? reject(err) : resolve()));
  });
}

export function getQlikCookieFromSession(sessionData) {
  return sessionData?.qlikSession ? decodeURIComponent(sessionData.qlikSession) : '';
}

export function getCsrfToken(cookieString) {
  return parseCookie(cookieString || '')._csrfToken;
}

export async function getQlikCookieFromSocket(req, store, sessionSecret) {
  const appCookie = parseCookie(req.headers.cookie || '')['connect.sid'];
  // Upgrades bypass Express middleware, and signedCookie leaves unsigned values unchanged.
  if (!appCookie?.startsWith('s:')) {
    return '';
  }
  const sessionId = cookieParser.signedCookie(appCookie, sessionSecret);
  if (!sessionId) {
    return '';
  }

  const sessionData = await new Promise((resolve, reject) => {
    store.get(sessionId, (err, data) => (err ? reject(err) : resolve(data)));
  });
  const qlikCookie = getQlikCookieFromSession(sessionData);
  return getCsrfToken(qlikCookie) ? qlikCookie : '';
}

export function normalizeTenantHost(value) {
  if (!value) {
    return '';
  }
  const host = value.replace(/^https?:\/\//i, '').replace(/\/$/, '');
  const baseUrl = `https://${host}`;
  if (/[\\/?#@]/.test(host) || !URL.canParse(baseUrl)) {
    throw new Error('TENANT_URI must be a hostname or an HTTP(S) URL without a path, query, or credentials.');
  }
  return new URL(baseUrl).host;
}

// Build the upstream Qlik URL for a proxied request. Returns null when the
// normalized path no longer starts with the route prefix, for example
// /api/v1/../../other, so the proxy only reaches the intended Qlik routes.
export function buildUpstreamUrl(tenantHost, originalUrl, prefix) {
  const url = new URL(`https://${tenantHost}${originalUrl}`);
  // URL normalization resolves ./ and ../ segments, including %2e variants,
  // but not encoded slashes or backslashes, which some servers decode later.
  if (url.host !== tenantHost || !url.pathname.startsWith(prefix) || /%(2f|5c)/i.test(url.pathname)) {
    return null;
  }
  return url;
}

// Engine websocket paths are /app/<appId>, optionally followed by
// /identity/<identity>. IDs may only contain letters, digits, _ and -.
const ENGINE_PATH = /^\/app\/([\w-]+(?:\/identity\/[\w-]+)?)$/;

export function parseEngineAppPath(requestUrl) {
  const baseUrl = 'http://localhost';
  if (!requestUrl || !URL.canParse(requestUrl, baseUrl)) {
    return null;
  }
  const { pathname } = new URL(requestUrl, baseUrl);
  return pathname.match(ENGINE_PATH)?.[1] ?? null;
}

// Close codes that may be sent in a close frame. 1005, 1006, and 1015 are
// reserved for local use and cannot be forwarded.
function isSendableCloseCode(code) {
  return (code >= 1000 && code <= 1014 && ![1004, 1005, 1006].includes(code)) || (code >= 3000 && code <= 4999);
}

function rejectUpgrade(socket, status) {
  socket.end(`HTTP/1.1 ${status} ${STATUS_CODES[status]}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
}

// Creates the handler for the HTTP server's 'upgrade' event. It accepts engine
// websockets only from the app's own origin, loads the Qlik session cookie, and
// relays messages between the browser and the Qlik engine.
//
// - getQlikCookie(req): resolves to the stored Qlik cookie, or '' when the
//   request has no valid application session.
// - connectUpstream(appPath, qlikCookie): returns a ws WebSocket to Qlik.
export function createEngineProxy({
  appOrigin,
  getQlikCookie,
  connectUpstream,
  maxBufferedMessages = 100,
  maxBufferedBytes = 1024 * 1024,
}) {
  const wss = new WebSocketServer({ noServer: true });

  function handleUpgrade(req, socket, head) {
    // Browsers always send Origin on websocket handshakes. The session cookie
    // is sent automatically, so a page on another origin, including another
    // localhost port, must not be able to use it to open an engine session.
    if (req.headers.origin !== appOrigin) {
      rejectUpgrade(socket, 403);
      return;
    }

    const appPath = parseEngineAppPath(req.url);
    if (!appPath) {
      rejectUpgrade(socket, 404);
      return;
    }

    wss.handleUpgrade(req, socket, head, (browser) => {
      bridge(browser, req, appPath).catch((err) => {
        console.error('Websocket proxy failed:', err.message);
        browser.close(1011, 'Proxy websocket failed.');
      });
    });
  }

  async function bridge(browser, req, appPath) {
    let upstream;
    // Messages received before the Qlik websocket opens, including during the
    // session lookup, are queued in order. The queue is bounded so a client
    // cannot use it to exhaust memory.
    let queue = [];
    let queuedBytes = 0;

    // Register all browser listeners before any asynchronous work, so no
    // message, error, or close event is missed.
    browser.on('error', (err) => console.error('Browser websocket error:', err.message));

    browser.on('message', (data, isBinary) => {
      if (browser.readyState !== WebSocket.OPEN) {
        return;
      }
      if (upstream?.readyState === WebSocket.OPEN) {
        upstream.send(data, { binary: isBinary });
        return;
      }

      queue.push({ data, isBinary });
      queuedBytes += data.length;
      if (queue.length > maxBufferedMessages || queuedBytes > maxBufferedBytes) {
        queue = [];
        browser.close(1013, 'Too many messages before Qlik connection opened.');
      }
    });

    browser.on('close', () => {
      queue = [];
      // close() also aborts a connection that is still being established.
      upstream?.close();
    });

    let qlikCookie;
    try {
      qlikCookie = await getQlikCookie(req);
    } catch {
      console.error('Websocket session lookup failed.');
      browser.close(1011, 'Session lookup failed.');
      return;
    }

    // The browser may have disconnected, or exceeded the queue, during the lookup.
    if (browser.readyState !== WebSocket.OPEN) {
      return;
    }

    if (!qlikCookie) {
      browser.close(1008, 'Missing Qlik session.');
      return;
    }

    upstream = connectUpstream(appPath, qlikCookie);

    upstream.on('open', () => {
      for (const { data, isBinary } of queue) {
        upstream.send(data, { binary: isBinary });
      }
      queue = [];
      queuedBytes = 0;
    });

    upstream.on('message', (data, isBinary) => {
      if (browser.readyState === WebSocket.OPEN) {
        browser.send(data, { binary: isBinary });
      }
    });

    upstream.on('error', (err) => {
      // Aborting a pending connection after the browser left also emits an
      // error; only log errors that affect an active browser connection.
      if (browser.readyState === WebSocket.OPEN) {
        console.error('Qlik websocket error:', err.message);
        browser.close(1011, 'Qlik websocket failed.');
      }
    });

    // Propagate Qlik-side closes, including failed connections, so embedded
    // content can react instead of waiting on a dead connection.
    upstream.on('close', (code, reason) => {
      if (browser.readyState !== WebSocket.OPEN) {
        return;
      }
      if (isSendableCloseCode(code)) {
        browser.close(code, reason);
      } else if (code === 1005) {
        browser.close(1000);
      } else {
        browser.close(1011, 'Qlik websocket closed unexpectedly.');
      }
    });
  }

  return handleUpgrade;
}
