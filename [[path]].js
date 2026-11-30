const COOKIE_NAME = 'shaye_owner_session';
const encoder = new TextEncoder();

function toBase64Url(bytes) {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
function fromBase64Url(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}
async function hmac(value, secret) {
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(value)));
}
async function makeSession(secret) {
  const payload = toBase64Url(encoder.encode(JSON.stringify({ exp: Date.now() + 8 * 60 * 60 * 1000, nonce: crypto.randomUUID() })));
  return `${payload}.${toBase64Url(await hmac(payload, secret))}`;
}
async function validSession(request, secret) {
  const raw = request.headers.get('Cookie') || '';
  const token = raw.split(';').map(x => x.trim()).find(x => x.startsWith(COOKIE_NAME + '='))?.slice(COOKIE_NAME.length + 1);
  if (!token) return false;
  const [payload, signature] = token.split('.');
  if (!payload || !signature) return false;
  try {
    const key = await crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    if (!await crypto.subtle.verify('HMAC', key, fromBase64Url(signature), encoder.encode(payload))) return false;
    const data = JSON.parse(new TextDecoder().decode(fromBase64Url(payload)));
    return data.exp > Date.now();
  } catch { return false; }
}
function json(status, body, headers = {}) {
  const h = new Headers(headers);
  h.set('content-type', 'application/json; charset=utf-8');
  h.set('cache-control', 'no-store');
  return new Response(JSON.stringify(body), { status, headers: h });
}
async function readBody(request) {
  try { return await request.json(); } catch { return {}; }
}
async function callAppsScript(env, action, payload = {}) {
  const url = env.SHAYE_APPS_SCRIPT_URL;
  const secret = env.SHAYE_API_SECRET;
  if (!url || !secret) throw new Error('Backend is not configured. Add SHAYE_APPS_SCRIPT_URL and SHAYE_API_SECRET to Cloudflare Pages environment variables.');
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ secret, action, ...payload })
  });
  const raw = await res.text();
  let data;
  try { data = JSON.parse(raw); }
  catch { throw new Error('Google Apps Script did not return JSON. Check its web app deployment and access.'); }
  if (!res.ok || data.ok === false) throw new Error(data.error || `Backend returned ${res.status}`);
  return data;
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();
  const ownerSecret = env.OWNER_SESSION_SECRET;

  if (path.endsWith('/owner-login') && method === 'POST') {
    const { password } = await readBody(request);
    const expected = env.OWNER_PASSWORD || '';
    if (!ownerSecret || expected.length < 12) return json(503, { error: 'Owner login is not configured. Set OWNER_PASSWORD (12+ characters) and OWNER_SESSION_SECRET in Cloudflare Pages.' });
    const a = encoder.encode(String(password || ''));
    const b = encoder.encode(expected);
    let diff = a.length ^ b.length;
    for (let i = 0; i < Math.max(a.length, b.length); i++) diff |= (a[i] || 0) ^ (b[i] || 0);
    if (diff !== 0) return json(401, { error: 'Incorrect password.' });
    const token = await makeSession(ownerSecret);
    return json(200, { ok: true }, { 'set-cookie': `${COOKIE_NAME}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800` });
  }

  if (path.endsWith('/owner-logout') && method === 'POST') {
    return json(200, { ok: true }, { 'set-cookie': `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0` });
  }

  if (path.endsWith('/availability') && method === 'GET') {
    try { return json(200, await callAppsScript(env, 'availability')); }
    catch (e) { return json(503, { error: e.message }); }
  }

  if (path.endsWith('/bookings') && method === 'POST') {
    const body = await readBody(request);
    if (!body.name || !body.phone || !body.type) return json(400, { error: 'Please complete the required booking details.' });
    for (const f of [body.validId, body.paymentProof]) {
      if (f?.data && f.data.length > 2_800_000) return json(413, { error: 'Each upload must be 2 MB or smaller. Please compress the image or upload a smaller file.' });
    }
    try {
      const result = await callAppsScript(env, 'create', { booking: body });
      return json(200, { ok: true, id: result.id, message: 'Your request has been sent to Shaye Couture. It is pending owner review; it is not confirmed yet.' });
    } catch (e) { return json(502, { error: e.message }); }
  }

  if (!ownerSecret || !await validSession(request, ownerSecret)) return json(401, { error: 'Please log in to the owner dashboard.' });
  try {
    if (path.endsWith('/bookings') && method === 'GET') return json(200, await callAppsScript(env, 'list'));
    if (path.endsWith('/bookings') && method === 'PATCH') {
      const body = await readBody(request);
      if (!body.id || !body.status) return json(400, { error: 'Booking ID and status are required.' });
      return json(200, await callAppsScript(env, 'update', { id: body.id, status: body.status }));
    }
    return json(404, { error: 'Not found.' });
  } catch (e) { return json(502, { error: e.message }); }
}
