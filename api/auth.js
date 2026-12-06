// Kayıt / giriş / oturum kontrolü. Veritabanı: Upstash Redis (Vercel'den bağlanır).
const crypto = require('crypto');
const DB_URL = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
const DB_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
const SECRET = process.env.SESSION_SECRET;

async function redis(cmd) {
  const r = await fetch(DB_URL, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + DB_TOKEN, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd)
  });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
}
const sign = p => crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
function makeToken(u) {
  const p = Buffer.from(JSON.stringify({ u, exp: Date.now() + 30 * 864e5 })).toString('base64url');
  return p + '.' + sign(p);
}
function readToken(t) {
  if (typeof t !== 'string') return null;
  const [p, s] = t.split('.');
  if (!p || !s) return null;
  const a = Buffer.from(s), b = Buffer.from(sign(p));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const d = JSON.parse(Buffer.from(p, 'base64url').toString());
    return d.exp > Date.now() ? d : null;
  } catch (e) { return null; }
}
const hashPw = (pw, salt) => new Promise((ok, no) => crypto.scrypt(pw, salt, 64, (e, k) => e ? no(e) : ok(k.toString('hex'))));
const fail = (res, code, error) => res.status(code).json({ ok: false, error });

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return fail(res, 405, 'Yöntem desteklenmiyor.');
  if (!DB_URL || !DB_TOKEN || !SECRET) return fail(res, 500, 'Sunucu ayarları eksik (veritabanı veya SESSION_SECRET).');
  try {
    const b = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});

    if (b.action === 'me') {
      const d = readToken(b.token);
      if (!d) return fail(res, 401, 'Oturum süresi doldu.');
      const raw = await redis(['GET', 'user:' + d.u]);
      if (!raw) return fail(res, 401, 'Hesap bulunamadı.');
      return res.json({ ok: true, user: { username: d.u, age: JSON.parse(raw).age } });
    }

    const name = String(b.username || '').trim().toLowerCase();
    const pw = String(b.password || '');
    if (!/^[a-z0-9_]{3,20}$/.test(name)) return fail(res, 400, 'Kullanıcı adı 3-20 karakter olmalı: harf, rakam veya _ kullan.');
    if (pw.length < 6 || pw.length > 100) return fail(res, 400, 'Şifre en az 6 karakter olmalı.');

    if (b.action === 'register') {
      const age = parseInt(b.age, 10);
      if (!(age >= 5 && age <= 120)) return fail(res, 400, 'Geçerli bir yaş gir.');
      const salt = crypto.randomBytes(16).toString('hex');
      const h = await hashPw(pw, salt);
      const saved = await redis(['SET', 'user:' + name, JSON.stringify({ salt, h, age, created: Date.now() }), 'NX']);
      if (!saved) return fail(res, 409, 'Bu kullanıcı adı alınmış, başka bir tane dene.');
      return res.json({ ok: true, token: makeToken(name), user: { username: name, age } });
    }

    if (b.action === 'login') {
      const tries = await redis(['INCR', 'try:' + name]);
      if (tries === 1) await redis(['EXPIRE', 'try:' + name, 600]);
      if (tries > 10) return fail(res, 429, 'Çok fazla deneme yaptın, 10 dakika sonra tekrar dene.');
      const raw = await redis(['GET', 'user:' + name]);
      const wrong = 'Kullanıcı adı veya şifre yanlış.';
      if (!raw) return fail(res, 401, wrong);
      const u = JSON.parse(raw);
      const a = Buffer.from(await hashPw(pw, u.salt)), c = Buffer.from(u.h);
      if (a.length !== c.length || !crypto.timingSafeEqual(a, c)) return fail(res, 401, wrong);
      await redis(['DEL', 'try:' + name]);
      return res.json({ ok: true, token: makeToken(name), user: { username: name, age: u.age } });
    }
    return fail(res, 400, 'Geçersiz istek.');
  } catch (e) {
    return fail(res, 500, 'Sunucu hatası, biraz sonra tekrar dene.');
  }
};
