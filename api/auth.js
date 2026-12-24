// Channel Desk: keeps each YouTube channel connected.
// The refresh token is stored only in YOUR browser, in an encrypted cookie that page scripts cannot read.
const crypto = require('crypto');
const SCOPES = ['https://www.googleapis.com/auth/youtube']; // upload, schedule, thumbnails, playlists
const VERSION = 2; // raise when SCOPES change, so older logins are asked to connect again
const ID = () => (process.env.GOOGLE_CLIENT_ID || '').trim();
const SECRET = () => (process.env.GOOGLE_CLIENT_SECRET || '').trim();
const key = () => Buffer.from(crypto.hkdfSync('sha256', SECRET(), 'channel-desk', 'cookie-v1', 32));
const seal = o => {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', key(), iv);
  const d = Buffer.concat([c.update(JSON.stringify(o), 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), d]).toString('base64url');
};
const open = s => {
  try {
    const b = Buffer.from(s, 'base64url'), c = crypto.createDecipheriv('aes-256-gcm', key(), b.subarray(0, 12));
    c.setAuthTag(b.subarray(12, 28));
    return JSON.parse(Buffer.concat([c.update(b.subarray(28)), c.final()]).toString('utf8'));
  } catch { return null; }
};
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(/; */).filter(Boolean).map(p => { const i = p.indexOf('='); return [p.slice(0, i), p.slice(i + 1)]; }));
const cookie = (n, v, age) => `${n}=${v}; Path=/api/auth; HttpOnly; Secure; SameSite=Lax; Max-Age=${age}`;
const YEAR = 34560000; // 400 days, the longest a browser allows; renewed on every visit
const name = channelId => 'cd_' + channelId.replace(/[^\w-]/g, '');
const google = async body => {
  const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: ID(), client_secret: SECRET(), ...body }) });
  return { ok: r.ok, data: await r.json().catch(() => ({})) };
};

module.exports = async (req, res) => {
  const base = `${req.headers['x-forwarded-proto'] || 'https'}://${req.headers['x-forwarded-host'] || req.headers.host}`;
  const url = new URL(req.url, base), q = url.searchParams, redirect = base + '/api/auth', set = [];
  const send = (code, type, body) => {
    res.statusCode = code; res.setHeader('Content-Type', type); res.setHeader('Cache-Control', 'no-store');
    if (set.length) res.setHeader('Set-Cookie', set);
    res.end(body);
  };
  const json = (o, code = 200) => send(code, 'application/json; charset=utf-8', JSON.stringify(o));
  // Result page inside the small login window
  const page = o => send(200, 'text/html; charset=utf-8', `<!DOCTYPE html><html lang="bn"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>চ্যানেল ডেস্ক</title><body style="font:18px/1.6 system-ui;padding:32px"><p id="m"></p><script>const o=${JSON.stringify(o).replace(/</g, '\\u003c')};document.getElementById('m').textContent=o.error||'যুক্ত হয়েছে। এই উইন্ডো বন্ধ করতে পারেন।';new BroadcastChannel('channel-desk').postMessage(o);if(!o.error)setTimeout(()=>window.close(),300)</script></body></html>`);

  const ready = !!(ID() && SECRET());

  if (req.method === 'POST') {
    // Only our own page may call these
    const site = req.headers['sec-fetch-site'];
    if (req.headers['x-channel-desk'] !== '1' || (site && site !== 'same-origin')) return json({ error: 'forbidden' }, 403);
    if (!ready) return json({ ready: false, channels: [] });
    const jar = cookies(req);
    if (q.get('do') === 'remove') {
      const n = name(String(q.get('id') || ''));
      if (n !== 'cd_' && jar[n]) set.push(cookie(n, '', 0));
      return json({ ok: true });
    }
    const only = q.get('id');
    const list = Object.keys(jar).filter(n => n.startsWith('cd_') && n !== 'cd_state' && (!only || n === name(only)));
    const channels = await Promise.all(list.map(async n => {
      const s = open(jar[n]);
      if (!s) { set.push(cookie(n, '', 0)); return null; }
      const pub = { id: s.id, handle: s.handle, title: s.title };
      if (s.v !== VERSION) { set.push(cookie(n, '', 0)); return { ...pub, error: 'expired' }; }
      try {
        const { ok, data } = await google({ grant_type: 'refresh_token', refresh_token: s.rt });
        if (ok) { set.push(cookie(n, jar[n], YEAR)); return { ...pub, token: data.access_token, expiresIn: data.expires_in }; }
        if (data.error === 'invalid_grant') { set.push(cookie(n, '', 0)); return { ...pub, error: 'expired' }; }
        return { ...pub, error: data.error || 'google' };
      } catch { return { ...pub, error: 'network' }; }
    }));
    return json({ ready: true, channels: channels.filter(Boolean) });
  }

  if (!ready) return page({ error: 'Vercel-এ GOOGLE_CLIENT_ID আর GOOGLE_CLIENT_SECRET বসানো নেই।' });

  if (q.get('do') === 'start') {
    const state = crypto.randomBytes(24).toString('base64url');
    set.push(cookie('cd_state', state, 900));
    res.setHeader('Location', 'https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({ client_id: ID(), redirect_uri: redirect, response_type: 'code', scope: SCOPES.join(' '), access_type: 'offline', prompt: 'consent select_account', state }));
    return send(302, 'text/plain', '');
  }

  // Google sends the person back here
  const st = cookies(req).cd_state;
  set.push(cookie('cd_state', '', 0));
  if (!st || st !== q.get('state')) return page({ error: 'লগইন মেলেনি। এই উইন্ডো বন্ধ করে আবার "যুক্ত করুন" চাপুন।' });
  if (q.get('error')) return page({ error: q.get('error') === 'access_denied' ? 'অনুমতি দেওয়া হয়নি। আবার চেষ্টা করুন।' : 'Google error: ' + q.get('error') });
  try {
    const { ok, data } = await google({ grant_type: 'authorization_code', code: q.get('code') || '', redirect_uri: redirect });
    if (!ok) return page({ error: data.error === 'invalid_client' ? 'Vercel-এর Client ID বা Client Secret ভুল। মিলিয়ে দেখে আবার Deploy করুন।' : 'Google লগইন শেষ করতে পারেনি: ' + (data.error_description || data.error || '') });
    const got = String(data.scope || '').split(' ');
    if (!SCOPES.every(s => got.includes(s))) return page({ error: 'সব অনুমতি দেওয়া হয়নি। আবার যুক্ত করে সব ঘরে টিক দিন।' });
    if (!data.refresh_token) return page({ error: 'Google স্থায়ী অনুমতি দেয়নি। আবার যুক্ত করুন।' });
    const r = await fetch('https://www.googleapis.com/youtube/v3/channels?part=snippet&mine=true', { headers: { Authorization: 'Bearer ' + data.access_token } });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) return page({ error: d.error?.errors?.[0]?.reason === 'accessNotConfigured' ? 'Google Cloud-এ YouTube Data API v3 Enable করা নেই।' : 'YouTube সমস্যা: ' + (d.error?.message || r.status) });
    const c = d.items?.[0];
    if (!c) return page({ error: 'এই অ্যাকাউন্টে কোনো YouTube চ্যানেল নেই।' });
    const info = { id: c.id, handle: String(c.snippet.customUrl || '').toLowerCase(), title: c.snippet.title };
    set.push(cookie(name(c.id), seal({ ...info, v: VERSION, rt: data.refresh_token }), YEAR));
    return page({ connected: info });
  } catch { return page({ error: 'Google-এর সাথে যোগাযোগ হয়নি। আবার চেষ্টা করুন।' }); }
};
