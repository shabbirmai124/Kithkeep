import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, createPublicKey, randomBytes, timingSafeEqual, verify as verifySignature } from 'node:crypto';

const root = fileURLToPath(new URL('.', import.meta.url));
const port = Number(process.env.PORT || 3000);
const googleClientId = process.env.GOOGLE_CLIENT_ID || '';
const googleClientSecret = process.env.GOOGLE_CLIENT_SECRET || '';
const googleEnabled = Boolean(googleClientId && googleClientSecret);
const configuredBase = process.env.APP_BASE_URL || `http://localhost:${port}`;
const baseUrl = new URL(configuredBase);
if (!['http:', 'https:'].includes(baseUrl.protocol) || baseUrl.pathname !== '/' || baseUrl.search || baseUrl.hash) throw new Error('APP_BASE_URL must be an origin, such as https://app.example.com');
const isSecure = baseUrl.protocol === 'https:';
const sessionCookieName = isSecure ? '__Host-kk_session' : 'kk_session';
const oauthCookieName = 'kk_oauth_state';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const OAUTH_TTL_MS = 5 * 60 * 1000;
const types = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp' };
const publicFiles = new Set(['/', '/index.html', '/styles.css', '/app.js', '/crypto.js', '/safety.js', '/legacy.js', '/vault-insights.js', '/session-lock.js', '/favicon.svg']);
const imageRoot = normalize(join(root, 'src', 'assets', 'images'));
const oauthAttempts = new Map();
const sessions = new Map();
let jwksCache = { keys: [], expiresAt: 0 };

const randomToken = (size = 32) => randomBytes(size).toString('base64url');
const sha256Base64Url = (value) => createHash('sha256').update(value).digest('base64url');
function parseCookies(header = '') {
  return Object.fromEntries(header.split(';').map((piece) => piece.trim().split(/=(.*)/s).slice(0, 2)).filter(([name, value]) => name && value !== undefined).map(([name, value]) => [name, decodeURIComponent(value)]));
}
function cookie(name, value, maxAge, sameSite = 'Lax') {
  return `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=${sameSite}${isSecure ? '; Secure' : ''}`;
}
function expiredCookie(name, sameSite = 'Lax') { return `${name}=; Path=/; Max-Age=0; HttpOnly; SameSite=${sameSite}${isSecure ? '; Secure' : ''}`; }
function replyJson(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' });
  res.end(JSON.stringify(body));
}
function replyHtml(res, status, heading, message) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'" });
  res.end(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Kithkeep sign-in</title><body style="font:16px system-ui;background:#f7f8f5;color:#26352b;max-width:40rem;margin:12vh auto;padding:2rem"><h1>${heading}</h1><p>${message}</p><p><a href="/">Return to Kithkeep</a></p></body></html>`);
}
function appendCookie(res, value) {
  const current = res.getHeader('Set-Cookie');
  res.setHeader('Set-Cookie', current ? [...(Array.isArray(current) ? current : [current]), value] : value);
}
function equalToken(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const left = Buffer.from(a), right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}
function pruneExpired() {
  const now = Date.now();
  for (const [key, attempt] of oauthAttempts) if (attempt.expiresAt <= now) oauthAttempts.delete(key);
  for (const [key, session] of sessions) if (session.expiresAt <= now) sessions.delete(key);
}
function currentSession(req) {
  pruneExpired();
  const sessionId = parseCookies(req.headers.cookie)[sessionCookieName];
  return sessionId ? sessions.get(sessionId) : undefined;
}
function redirect(res, location) { res.writeHead(303, { Location: location, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' }); res.end(); }

async function getGoogleSigningKey(kid) {
  if (jwksCache.expiresAt <= Date.now()) {
    const response = await fetch('https://www.googleapis.com/oauth2/v3/certs', { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(8000) });
    if (!response.ok) throw new Error('Google signing keys are temporarily unavailable.');
    const body = await response.json();
    if (!Array.isArray(body.keys)) throw new Error('Google returned invalid signing keys.');
    const maxAge = Number(/max-age=(\d+)/i.exec(response.headers.get('cache-control') || '')?.[1] || 300);
    jwksCache = { keys: body.keys, expiresAt: Date.now() + Math.max(60, Math.min(maxAge, 3600)) * 1000 };
  }
  const jwk = jwksCache.keys.find((key) => key.kid === kid && key.kty === 'RSA' && key.alg === 'RS256');
  if (!jwk) { jwksCache.expiresAt = 0; throw new Error('Google token signing key did not match.'); }
  return createPublicKey({ key: jwk, format: 'jwk' });
}
async function verifyGoogleIdToken(token, expectedNonce) {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Google returned a malformed identity token.');
  const [headerPart, payloadPart, signaturePart] = parts;
  const header = JSON.parse(Buffer.from(headerPart, 'base64url').toString('utf8'));
  const claims = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8'));
  if (header.alg !== 'RS256' || typeof header.kid !== 'string') throw new Error('Google used an unsupported token signature.');
  const key = await getGoogleSigningKey(header.kid);
  const signature = Buffer.from(signaturePart, 'base64url');
  if (!verifySignature('RSA-SHA256', Buffer.from(`${headerPart}.${payloadPart}`), key, signature)) throw new Error('Google identity signature could not be verified.');
  const now = Math.floor(Date.now() / 1000);
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!['accounts.google.com', 'https://accounts.google.com'].includes(claims.iss)) throw new Error('Google identity issuer did not match.');
  if (!audiences.includes(googleClientId) || (audiences.length > 1 && claims.azp !== googleClientId)) throw new Error('Google identity was issued for a different app.');
  if (!Number.isFinite(claims.exp) || claims.exp <= now || !Number.isFinite(claims.iat) || claims.iat > now + 60) throw new Error('Google identity token has expired or is not yet valid.');
  if (!equalToken(claims.nonce, expectedNonce)) throw new Error('Google sign-in confirmation did not match this browser.');
  if (claims.email_verified !== true || typeof claims.email !== 'string' || typeof claims.sub !== 'string') throw new Error('Google did not provide a verified account identity.');
  return { sub: claims.sub, email: claims.email, name: typeof claims.name === 'string' ? claims.name.slice(0, 120) : claims.email, picture: typeof claims.picture === 'string' ? claims.picture.slice(0, 2048) : null };
}
function requestOrigin(req) {
  const forwardedProto = req.headers['x-forwarded-proto'];
  const protocol = typeof forwardedProto === 'string' && forwardedProto ? `${forwardedProto.split(',')[0].trim()}:` : (isSecure ? 'https:' : 'http:');
  return `${protocol}//${req.headers.host || ''}`;
}
async function handleGoogleStart(req, res) {
  if (!googleEnabled) { replyHtml(res, 503, 'Google Sign-In needs setup', 'Add GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, and APP_BASE_URL to your local environment. See the README.'); return; }
  const state = randomToken(32), nonce = randomToken(32), verifier = randomToken(48);
  oauthAttempts.set(state, { nonce, verifier, expiresAt: Date.now() + OAUTH_TTL_MS });
  const params = new URLSearchParams({ client_id: googleClientId, redirect_uri: new URL('/auth/google/callback', baseUrl).href, response_type: 'code', scope: 'openid email profile', state, nonce, code_challenge: sha256Base64Url(verifier), code_challenge_method: 'S256', prompt: 'select_account' });
  appendCookie(res, cookie(oauthCookieName, state, 300));
  redirect(res, `https://accounts.google.com/o/oauth2/v2/auth?${params}`);
}
async function handleGoogleCallback(req, res, url) {
  const state = url.searchParams.get('state'), code = url.searchParams.get('code');
  const cookies = parseCookies(req.headers.cookie);
  const attempt = state ? oauthAttempts.get(state) : undefined;
  if (!state || !equalToken(state, cookies[oauthCookieName]) || !attempt || attempt.expiresAt <= Date.now()) {
    if (state) oauthAttempts.delete(state);
    appendCookie(res, expiredCookie(oauthCookieName));
    replyHtml(res, 400, 'Sign-in expired', 'Start sign-in again from this browser. No Kithkeep data was changed.'); return;
  }
  oauthAttempts.delete(state);
  appendCookie(res, expiredCookie(oauthCookieName));
  if (url.searchParams.has('error') || !code) { replyHtml(res, 400, 'Sign-in was not completed', 'You can return to Kithkeep and try again.'); return; }
  try {
    const tokenResponse = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' }, body: new URLSearchParams({ code, client_id: googleClientId, client_secret: googleClientSecret, redirect_uri: new URL('/auth/google/callback', baseUrl).href, grant_type: 'authorization_code', code_verifier: attempt.verifier }), signal: AbortSignal.timeout(10000) });
    if (!tokenResponse.ok) throw new Error('Google could not complete sign-in. Check the OAuth redirect URL and try again.');
    const tokens = await tokenResponse.json();
    if (typeof tokens.id_token !== 'string') throw new Error('Google did not return an identity token.');
    const user = await verifyGoogleIdToken(tokens.id_token, attempt.nonce);
    const sessionId = randomToken(32);
    sessions.set(sessionId, { user, expiresAt: Date.now() + SESSION_TTL_MS });
    appendCookie(res, cookie(sessionCookieName, sessionId, SESSION_TTL_MS / 1000, 'Strict'));
    redirect(res, new URL('/', baseUrl).href);
  } catch (error) {
    console.error('Google sign-in failed:', error.message);
    replyHtml(res, 502, 'Could not finish sign-in', 'Google sign-in could not be verified right now. Your vault data was not changed; please try again.');
  }
}
async function handleRequest(req, res) {
  const url = new URL(req.url, baseUrl);
  if (req.method === 'GET' && url.pathname === '/api/auth/status') { replyJson(res, 200, { googleEnabled }); return; }
  if (req.method === 'GET' && url.pathname === '/api/auth/me') { const session = currentSession(req); replyJson(res, 200, { user: session?.user || null }); return; }
  if (req.method === 'GET' && url.pathname === '/auth/google') { await handleGoogleStart(req, res); return; }
  if (req.method === 'GET' && url.pathname === '/auth/google/callback') { await handleGoogleCallback(req, res, url); return; }
  if (req.method === 'POST' && url.pathname === '/auth/logout') {
    if (!req.headers.origin || req.headers.origin !== requestOrigin(req)) { replyJson(res, 403, { error: 'Request origin did not match.' }); return; }
    const sessionId = parseCookies(req.headers.cookie)[sessionCookieName]; if (sessionId) sessions.delete(sessionId);
    appendCookie(res, expiredCookie(sessionCookieName, 'Strict')); replyJson(res, 200, { signedOut: true }); return;
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405, { Allow: 'GET, HEAD, POST' }).end('Method not allowed'); return; }
  const isGeneratedImage = url.pathname.startsWith('/src/assets/images/') && !url.pathname.includes('..');
  if (!publicFiles.has(url.pathname) && !isGeneratedImage) { res.writeHead(404, { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }).end('Not found'); return; }
  const requested = url.pathname === '/' ? '/index.html' : url.pathname;
  const target = normalize(join(root, requested));
  if (!target.startsWith(root) || (isGeneratedImage && !target.startsWith(imageRoot))) { res.writeHead(403).end('Forbidden'); return; }
  try {
    if (!(await stat(target)).isFile()) throw new Error('not a file');
    const body = await readFile(target);
    res.writeHead(200, {
      'Content-Type': types[extname(target)] ?? 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'",
      'Cache-Control': isGeneratedImage ? 'public, max-age=3600' : 'no-store',
    });
    if (req.method === 'HEAD') res.end(); else res.end(body);
  } catch { res.writeHead(404, { 'X-Content-Type-Options': 'nosniff' }).end('Not found'); }
}
const server = createServer((req, res) => { handleRequest(req, res).catch((error) => { console.error('Request failed:', error.message); if (!res.headersSent) replyJson(res, 500, { error: 'The request could not be completed.' }); else res.destroy(); }); });
server.listen(port, '0.0.0.0', () => console.log(`Kithkeep is ready at http://0.0.0.0:${port}${googleEnabled ? ' · Google Sign-In configured' : ' · local demo mode'}`));
