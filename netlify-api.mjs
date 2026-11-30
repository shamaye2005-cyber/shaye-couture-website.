import crypto from 'node:crypto';

const enc = (v) => Buffer.from(v).toString('base64url');
const dec = (v) => Buffer.from(v, 'base64url').toString('utf8');
const cookieName = 'shaye_owner_session';

function sign(value, secret) {
  return crypto.createHmac('sha256', secret).update(value).digest('base64url');
}
function makeSession(secret) {
  const payload = enc(JSON.stringify({ exp: Date.now() + 8 * 60 * 60 * 1000, nonce: crypto.randomUUID() }));
  return `${payload}.${sign(payload, secret)}`;
}
function validSession(event, secret) {
  const raw = event.headers?.cookie || event.headers?.Cookie || '';
  const token = raw.split(';').map(x => x.trim()).find(x => x.startsWith(cookieName + '='))?.slice(cookieName.length + 1);
  if (!token) return false;
  const [payload, signature] = token.split('.');
  if (!payload || !signature) return false;
  const expected = sign(payload, secret);
  const a = Buffer.from(signature), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  try { return JSON.parse(dec(payload)).exp > Date.now(); } catch { return false; }
}
const response = (statusCode, body, headers = {}) => ({ statusCode, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers }, body: JSON.stringify(body) });
const parseBody = (event) => { try { return JSON.parse(event.body || '{}'); } catch { return {}; } };

async function callAppsScript(action, payload = {}) {
  const url = process.env.SHAYE_APPS_SCRIPT_URL;
  const secret = process.env.SHAYE_API_SECRET;
  if (!url || !secret) throw new Error('Backend is not configured yet. Add SHAYE_APPS_SCRIPT_URL and SHAYE_API_SECRET in Netlify environment variables.');
  const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ secret, action, ...payload }) });
  const raw = await res.text();
  let data; try { data = JSON.parse(raw); } catch { throw new Error('Google Apps Script did not return JSON. Check that its web app is deployed and accessible.'); }
  if (!res.ok || data.ok === false) throw new Error(data.error || `Backend returned ${res.status}`);
  return data;
}

export const handler = async (event) => {
  const path = new URL(event.rawUrl || 'https://local.invalid').pathname;
  const method = event.httpMethod || 'GET';
  const ownerSecret = process.env.OWNER_SESSION_SECRET;

  if (path.endsWith('/owner-login') && method === 'POST') {
    const { password } = parseBody(event);
    const expected = process.env.OWNER_PASSWORD || '';
    if (!ownerSecret || expected.length < 12) return response(503, { error: 'Owner login is not configured. Set OWNER_PASSWORD (12+ characters) and OWNER_SESSION_SECRET in Netlify.' });
    const a = Buffer.from(String(password || ''));
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return response(401, { error: 'Incorrect password.' });
    const token = makeSession(ownerSecret);
    return response(200, { ok: true }, { 'set-cookie': `${cookieName}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800` });
  }
  if (path.endsWith('/owner-logout') && method === 'POST') {
    return response(200, { ok: true }, { 'set-cookie': `${cookieName}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0` });
  }

  if (path.endsWith('/availability') && method === 'GET') {
    try {
      const result = await callAppsScript('availability');
      return response(200, result);
    } catch (e) { return response(503, { error: e.message }); }
  }

  if (path.endsWith('/bookings') && method === 'POST') {
    const body = parseBody(event);
    if (!body.name || !body.phone || !body.type) return response(400, { error: 'Please complete the required booking details.' });
    for (const f of [body.validId, body.paymentProof]) {
      if (f?.data && f.data.length > 2_800_000) return response(413, { error: 'Each upload must be 2 MB or smaller. Please compress the image or upload a smaller file.' });
    }
    try {
      const result = await callAppsScript('create', { booking: body });
      return response(200, { ok: true, id: result.id, message: 'Your request has been sent to Shaye Couture. It is pending owner review; it is not confirmed yet.' });
    } catch (e) { return response(502, { error: e.message }); }
  }

  if (!ownerSecret || !validSession(event, ownerSecret)) return response(401, { error: 'Please log in to the owner dashboard.' });
  try {
    if (path.endsWith('/bookings') && method === 'GET') {
      const result = await callAppsScript('list');
      return response(200, result);
    }
    if (path.endsWith('/bookings') && method === 'PATCH') {
      const body = parseBody(event);
      if (!body.id || !body.status) return response(400, { error: 'Booking ID and status are required.' });
      const result = await callAppsScript('update', { id: body.id, status: body.status });
      return response(200, result);
    }
    return response(404, { error: 'Not found.' });
  } catch (e) { return response(502, { error: e.message }); }
};
