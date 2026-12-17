// PhishGuard — Public Review Gateway (Docker-free)
// Serves the React production build and proxies /api/* to the local
// FastAPI backend. Hardened for temporary public exposure via a
// Cloudflare Quick Tunnel:
//   - client-supplied forwarding headers are stripped; X-Forwarded-For is
//     rebuilt from the Cloudflare edge header only
//   - per-IP API rate limit + bounded in-flight proxy concurrency
//   - request body size cap
//   - conservative security headers (CSP, HSTS, frame/nosniff)
//   - static file path-traversal protection

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const HOST = '127.0.0.1';
const PORT = 8080;
// Frontend build root - override with PHISHGUARD_DIST on other machines.
const ROOT = process.env.PHISHGUARD_DIST || 'D:/Works/phishguard/phishguard/frontend/dist';
const BACKEND = { hostname: '127.0.0.1', port: 8000 };
const BACKEND_TIMEOUT_MS = 120000;

// Abuse controls (generous for a demo, still bounded)
const API_RATE_LIMIT = 240;          // requests per window per client IP
const STATIC_RATE_LIMIT = 1200;      // requests per window per client IP
const RATE_WINDOW_MS = 60_000;
const MAX_IN_FLIGHT_API = 64;        // concurrent proxied API requests
const MAX_BODY_BYTES = 25 * 1024 * 1024; // document/image uploads headroom
const MAX_STORE_KEYS = 20000;        // bound the rate-limit map

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript',
  '.css': 'text/css',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.wasm': 'application/wasm'
};

const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "font-src 'self' data:",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join('; ');

// ─── Rate limiting (fixed window, per client IP) ──────────────────────────
const rateBuckets = new Map(); // ip -> { windowStart, count }
let inFlightApi = 0;

function clientIp(req) {
  // F06 — the Cloudflare edge overwrites CF-Connecting-IP with the genuine
  // client address, so it is the only trustworthy forwarded value. X-Forwarded-For
  // is deliberately NOT consulted: a client can inject arbitrary XFF hops and
  // Cloudflare preserves the prefix, so trusting it would let attackers rotate
  // spoofed IPs and bypass the per-IP rate limit. Non-tunnel (direct local)
  // requests fall back to the real socket peer.
  const cf = req.headers['cf-connecting-ip'];
  if (typeof cf === 'string' && isIp(cf.trim())) return cf.trim();
  return req.socket.remoteAddress || 'unknown';
}

function isIp(v) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(v) ||
         /^[0-9a-fA-F:]+$/.test(v) && v.includes(':');
}

function rateLimited(ip, limit) {
  const now = Date.now();
  let b = rateBuckets.get(ip);
  if (!b || now - b.windowStart >= RATE_WINDOW_MS) {
    if (rateBuckets.size > MAX_STORE_KEYS) {
      // F06 — evict only expired buckets; a clear() here would let an
      // attacker spraying >MAX_STORE_KEYS IPs reset every client's window.
      for (const [k, v] of rateBuckets) {
        if (now - v.windowStart >= RATE_WINDOW_MS) rateBuckets.delete(k);
      }
      if (rateBuckets.size > MAX_STORE_KEYS) rateBuckets.clear();
    }
    b = { windowStart: now, count: 0 };
    rateBuckets.set(ip, b);
  }
  b.count += 1;
  return b.count > limit;
}

function securityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
}

function tooMany(res) {
  res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '60' });
  res.end(JSON.stringify({ detail: 'Rate limit exceeded' }));
}

const server = http.createServer((req, res) => {
  securityHeaders(res);

  let pathname;
  try {
    pathname = decodeURIComponent(
      new URL(req.url, 'http://localhost').pathname
    );
  } catch {
    res.writeHead(400);
    return res.end('Invalid request');
  }

  const ip = clientIp(req);

  // Forward API requests to the existing FastAPI backend.
  if (pathname.startsWith('/api/')) {
    if (rateLimited(ip, API_RATE_LIMIT)) return tooMany(res);
    if (inFlightApi >= MAX_IN_FLIGHT_API) {
      res.writeHead(503, { 'Content-Type': 'application/json', 'Retry-After': '5' });
      return res.end(JSON.stringify({ detail: 'Gateway busy — try again shortly' }));
    }

    // Reject oversized bodies up-front; also count streamed bytes below.
    const declared = Number(req.headers['content-length'] || 0);
    if (declared > MAX_BODY_BYTES) {
      res.writeHead(413, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ detail: 'Request body too large' }));
    }

    const headers = { ...req.headers };
    delete headers.connection;
    delete headers.upgrade;
    delete headers['proxy-authorization'];
    // Strip every client-supplied forwarding header, then set exactly one
    // trusted value derived from the Cloudflare edge header.
    for (const h of [
      'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto',
      'x-forwarded-port', 'x-real-ip', 'forwarded',
      'cf-connecting-ip', 'cf-ipcountry', 'true-client-ip',
    ]) delete headers[h];
    headers['x-forwarded-for'] = ip;
    headers['x-real-ip'] = ip;
    headers.host = '127.0.0.1:8000';

    inFlightApi += 1;
    let responded = false;
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      inFlightApi = Math.max(0, inFlightApi - 1);
    };

    // F06 — hard lifetime cap for the proxied request. The socket 'timeout'
    // below is an *inactivity* timeout that trickling uploads reset, so
    // without this cap a slowloris client could hold one of the
    // MAX_IN_FLIGHT_API slots indefinitely.
    const deadline = setTimeout(() => {
      proxy.destroy();
      release();
      if (!res.headersSent) {
        res.writeHead(504, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ detail: 'Backend request timed out' }));
      } else {
        res.destroy();
      }
    }, BACKEND_TIMEOUT_MS + 5000);
    const clearDeadline = () => clearTimeout(deadline);
    res.on('close', clearDeadline);

    const proxy = http.request({
      hostname: BACKEND.hostname,
      port: BACKEND.port,
      path: req.url,
      method: req.method,
      headers,
      timeout: BACKEND_TIMEOUT_MS
    }, upstream => {
      responded = true;
      // Do not leak backend server fingerprinting headers.
      const upHeaders = { ...upstream.headers };
      delete upHeaders['server'];
      delete upHeaders['x-powered-by'];
      res.writeHead(upstream.statusCode, upHeaders);
      upstream.pipe(res);
      upstream.on('end', release);
      upstream.on('error', release);
    });

    proxy.on('timeout', () => { proxy.destroy(); release(); });

    proxy.on('error', () => {
      release();
      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ detail: 'PhishGuard backend unavailable' }));
      } else {
        res.destroy();
      }
    });

    res.on('close', () => { if (!responded) { proxy.destroy(); release(); } });

    // Enforce the body cap on streamed/chunked uploads too.
    let received = 0;
    req.on('data', chunk => {
      received += chunk.length;
      if (received > MAX_BODY_BYTES && !proxy.destroyed) {
        proxy.destroy();
        if (!res.headersSent) {
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ detail: 'Request body too large' }));
        }
      }
    });

    req.pipe(proxy);
    return;
  }

  // Serve production frontend (GET/HEAD only).
  if (!['GET', 'HEAD'].includes(req.method)) {
    res.writeHead(405);
    return res.end('Method not allowed');
  }

  if (rateLimited(ip, STATIC_RATE_LIMIT)) return tooMany(res);

  let file = path.resolve(ROOT, '.' + pathname);
  const relative = path.relative(ROOT, file);

  if (
    relative.startsWith('..') ||
    path.isAbsolute(relative) ||
    pathname.includes('\\') ||
    pathname.includes('\0') ||
    pathname.split('/').some(p => p.startsWith('.'))
  ) {
    res.writeHead(403);
    return res.end('Forbidden');
  }

  if (!fs.existsSync(file) || !fs.statSync(file).isFile()) {
    if (pathname.startsWith('/assets/')) {
      res.writeHead(404);
      return res.end('Not found');
    }
    file = path.join(ROOT, 'index.html');
  }

  res.setHeader(
    'Content-Type',
    MIME[path.extname(file)] || 'application/octet-stream'
  );

  res.setHeader(
    'Cache-Control',
    pathname.startsWith('/assets/')
      ? 'public, max-age=2592000, immutable'
      : 'no-cache'
  );

  if (req.method === 'HEAD') return res.end();

  const stream = fs.createReadStream(file);
  stream.on('error', () => {
    if (!res.headersSent) res.writeHead(500);
    res.end();
  });
  stream.pipe(res);
});

if (require.main === module) {
  server.listen(PORT, HOST, () => {
    console.log('======================================');
    console.log(' PHISHGUARD - REVIEW DEPLOYMENT');
    console.log('======================================');
    console.log('Gateway : http://127.0.0.1:8080');
    console.log('Backend : http://127.0.0.1:8000');
    console.log('Mode    : Docker-free production build');
    console.log('======================================');
  });
}

// Exported for regression tests (gateway.test.cjs).
module.exports = { clientIp, isIp, rateLimited, rateBuckets, MAX_IN_FLIGHT_API };
