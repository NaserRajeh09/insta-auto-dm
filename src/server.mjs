import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
loadEnv(path.join(root, '.env'));
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.DATA_DIR || path.join(root, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const KEY_FILE = path.join(DATA_DIR, 'encryption.key');
fs.mkdirSync(DATA_DIR, { recursive: true });

function loadEnv(file) {
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/i);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^['"]|['"]$/g, '');
  }
}
function encryptionKey() {
  const raw = process.env.APP_ENCRYPTION_KEY || '';
  if (raw) {
    const b = /^[0-9a-f]{64}$/i.test(raw) ? Buffer.from(raw, 'hex') : Buffer.from(raw, 'base64');
    if (b.length === 32) return b;
    throw new Error('APP_ENCRYPTION_KEY يجب أن يكون 32 بايت بصيغة base64 أو hex');
  }
  if (!fs.existsSync(KEY_FILE)) fs.writeFileSync(KEY_FILE, crypto.randomBytes(32).toString('base64'), { mode: 0o600 });
  return Buffer.from(fs.readFileSync(KEY_FILE, 'utf8').trim(), 'base64');
}
const KEY = encryptionKey();
export function encrypt(value) {
  if (!value) return '';
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const enc = Buffer.concat([cipher.update(String(value), 'utf8'), cipher.final()]);
  return ['v1', iv.toString('base64url'), cipher.getAuthTag().toString('base64url'), enc.toString('base64url')].join('.');
}
export function decrypt(value) {
  if (!value) return '';
  const [v, iv, tag, enc] = String(value).split('.');
  if (v !== 'v1') return '';
  const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, Buffer.from(iv, 'base64url'));
  decipher.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(enc, 'base64url')), decipher.final()]).toString('utf8');
}
const defaultDb = () => ({ admin: null, settings: { appId: process.env.META_APP_ID || '', appSecretEnc: process.env.META_APP_SECRET ? encrypt(process.env.META_APP_SECRET) : '', verifyTokenEnc: process.env.META_VERIFY_TOKEN ? encrypt(process.env.META_VERIFY_TOKEN) : '', baseUrl: process.env.APP_BASE_URL || `http://localhost:${PORT}`, graphVersion: process.env.GRAPH_VERSION || 'v23.0' }, instagram: null, rules: [], events: [], deliveries: [] });
let db;
try { db = fs.existsSync(DB_FILE) ? { ...defaultDb(), ...JSON.parse(fs.readFileSync(DB_FILE, 'utf8')) } : defaultDb(); } catch { db = defaultDb(); }
function save() { const tmp = DB_FILE + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 }); fs.renameSync(tmp, DB_FILE); }
if (!fs.existsSync(DB_FILE)) save();
const sessions = new Map();
const esc = (s = '') => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const id = () => crypto.randomUUID();
const now = () => new Date().toISOString();
export const normalizeKeyword = s => String(s || '').trim().toUpperCase().replace(/\s+/g, ' ');
export function matchRule(rules, text, mediaId = '') {
  const clean = normalizeKeyword(text).replace(/[^\p{L}\p{N}_ ]/gu, ' ').replace(/\s+/g, ' ').trim();
  const tokens = new Set(clean.split(' '));
  return rules.find(r => r.enabled && (!r.mediaId || !mediaId || r.mediaId === mediaId) && (tokens.has(normalizeKeyword(r.keyword)) || clean === normalizeKeyword(r.keyword))) || null;
}
export function verifySignature(rawBody, signature, secret) {
  if (!secret || !signature?.startsWith('sha256=')) return false;
  const expected = 'sha256=' + crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  return signature.length === expected.length && crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));
}
export function isDuplicate(deliveries, commentId, userId, ruleId) {
  return deliveries.some(d => d.commentId === commentId || (d.status === 'sent' && d.userId === userId && d.ruleId === ruleId));
}
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  return { salt, hash: crypto.scryptSync(password, salt, 64).toString('hex') };
}
function checkPassword(password, admin) {
  if (!admin) return false;
  const h = crypto.scryptSync(password, admin.salt, 64);
  return crypto.timingSafeEqual(h, Buffer.from(admin.hash, 'hex'));
}
function parseCookies(req) { return Object.fromEntries((req.headers.cookie || '').split(';').filter(Boolean).map(x => { const i = x.indexOf('='); return [x.slice(0, i).trim(), decodeURIComponent(x.slice(i + 1))]; })); }
function session(req) { const sid = parseCookies(req).sid; return sid ? sessions.get(sid) : null; }
function requireAuth(req, res) { if (!db.admin) { redirect(res, '/setup'); return false; } if (!session(req)) { redirect(res, '/login'); return false; } return true; }
function csrf(req) { return session(req)?.csrf || ''; }
function validCsrf(req, body) { return session(req) && body._csrf && crypto.timingSafeEqual(Buffer.from(body._csrf), Buffer.from(session(req).csrf)); }
function redirect(res, url) { res.writeHead(302, { Location: url }); res.end(); }
async function readBody(req) { const chunks = []; let size = 0; for await (const c of req) { size += c.length; if (size > 1_000_000) throw new Error('body too large'); chunks.push(c); } return Buffer.concat(chunks); }
async function form(req) { return Object.fromEntries(new URLSearchParams((await readBody(req)).toString())); }
function send(res, status, body, type = 'text/html; charset=utf-8') { res.writeHead(status, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin' }); res.end(body); }
function layout(req, title, content) {
  const authed = !!session(req);
  return `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)} | Insta Auto DM</title><link rel="stylesheet" href="/styles.css"></head><body>
  <header><a class="brand" href="/">Insta Auto DM</a>${authed ? `<nav><a href="/">لوحة التحكم</a><a href="/rules">الكلمات والردود</a><a href="/logs">السجل</a><a href="/simulate">اختبار آمن</a><a href="/settings">الربط والإعدادات</a><form method="post" action="/logout"><input type="hidden" name="_csrf" value="${csrf(req)}"><button class="link">خروج</button></form></nav>` : ''}</header>
  <main>${content}</main><footer>رد خاص واحد لكل تعليق وفق قواعد Meta. لا تُحفظ الأسرار في Git.</footer></body></html>`;
}
function flash(url) { const u = new URL(url, 'http://x'); const msg = u.searchParams.get('msg'); const err = u.searchParams.get('err'); return `${msg ? `<div class="ok">${esc(msg)}</div>` : ''}${err ? `<div class="error">${esc(err)}</div>` : ''}`; }
function settings() { return { ...db.settings, appSecret: decrypt(db.settings.appSecretEnc), verifyToken: decrypt(db.settings.verifyTokenEnc) }; }
function baseUrl(req) { return (db.settings.baseUrl || `http://${req.headers.host}`).replace(/\/$/, ''); }
async function graph(pathname, options = {}, token = '') {
  const s = settings();
  const url = pathname.startsWith('http') ? pathname : `https://graph.instagram.com/${s.graphVersion}${pathname}`;
  const res = await fetch(url, { ...options, headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(options.headers || {}) } });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data?.error?.message || `Meta API ${res.status}`);
  return data;
}
async function processComment({ commentId, userId, username, text, mediaId, simulated = false }) {
  const rule = matchRule(db.rules, text, mediaId);
  const event = { id: id(), commentId, userId, username, text, mediaId, ruleId: rule?.id || null, keyword: rule?.keyword || '', simulated, createdAt: now(), status: rule ? 'matched' : 'no_match' };
  db.events.unshift(event); db.events = db.events.slice(0, 1000);
  if (!rule) { save(); return { event, status: 'no_match' }; }
  if (isDuplicate(db.deliveries, commentId, userId, rule.id)) {
    event.status = 'duplicate_blocked'; save(); return { event, status: 'duplicate_blocked' };
  }
  const message = [rule.message, rule.link].filter(Boolean).join('\n\n');
  const delivery = { id: id(), commentId, userId, username, ruleId: rule.id, keyword: rule.keyword, message, simulated, createdAt: now(), status: simulated ? 'simulated' : 'pending', error: '' };
  db.deliveries.unshift(delivery);
  if (simulated) { event.status = 'simulated'; save(); return { event, delivery, status: 'simulated' }; }
  if (!db.instagram?.accessTokenEnc) { delivery.status = 'failed'; delivery.error = 'Instagram غير مربوط'; event.status = 'failed'; save(); return { event, delivery, status: 'failed' }; }
  try {
    const token = decrypt(db.instagram.accessTokenEnc);
    const result = await graph(`/${db.instagram.igId}/messages`, { method: 'POST', body: JSON.stringify({ recipient: { comment_id: commentId }, message: { text: message } }) }, token);
    delivery.status = 'sent'; delivery.metaMessageId = result.message_id || ''; delivery.recipientId = result.recipient_id || ''; event.status = 'sent';
  } catch (e) { delivery.status = 'failed'; delivery.error = e.message; event.status = 'failed'; }
  save(); return { event, delivery, status: delivery.status };
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const p = url.pathname;
    if (p === '/styles.css') return send(res, 200, fs.readFileSync(path.join(root, 'public/styles.css')), 'text/css; charset=utf-8');
    if (p === '/health') return send(res, 200, JSON.stringify({ ok: true, instagramConnected: !!db.instagram, rules: db.rules.length }), 'application/json');

    if (p === '/webhook' && req.method === 'GET') {
      const s = settings();
      if (url.searchParams.get('hub.mode') === 'subscribe' && s.verifyToken && url.searchParams.get('hub.verify_token') === s.verifyToken) return send(res, 200, url.searchParams.get('hub.challenge') || '', 'text/plain');
      return send(res, 403, 'verification failed', 'text/plain');
    }
    if (p === '/webhook' && req.method === 'POST') {
      const raw = await readBody(req); const s = settings();
      if (!verifySignature(raw, req.headers['x-hub-signature-256'], s.appSecret)) return send(res, 403, 'invalid signature', 'text/plain');
      const payload = JSON.parse(raw.toString() || '{}');
      // Respond fast; process after acknowledging to avoid Meta retries duplicating work.
      send(res, 200, 'EVENT_RECEIVED', 'text/plain');
      for (const entry of payload.entry || []) for (const change of entry.changes || []) {
        if (change.field !== 'comments') continue;
        const v = change.value || {};
        if (v.from?.id && db.instagram && String(v.from.id) === String(db.instagram.igId)) continue;
        await processComment({ commentId: String(v.id || ''), userId: String(v.from?.id || ''), username: v.from?.username || '', text: v.text || '', mediaId: String(v.media?.id || '') });
      }
      return;
    }

    if (p === '/setup' && req.method === 'GET') {
      if (db.admin) return redirect(res, '/login');
      return send(res, 200, layout(req, 'إنشاء حساب المدير', `<section class="card narrow"><h1>إنشاء حساب المدير</h1><p>هذه أول مرة تشغّل الأداة. أنشئ كلمة مرور قوية للداشبورد.</p>${flash(req.url)}<form method="post"><label>اسم المستخدم<input name="username" required autocomplete="username"></label><label>كلمة المرور<input type="password" name="password" required minlength="10" autocomplete="new-password"></label><button>إنشاء الحساب</button></form></section>`));
    }
    if (p === '/setup' && req.method === 'POST') {
      if (db.admin) return redirect(res, '/login');
      const b = await form(req); if (!b.username || String(b.password).length < 10) return redirect(res, '/setup?err=' + encodeURIComponent('كلمة المرور يجب أن تكون 10 أحرف على الأقل'));
      db.admin = { username: b.username.trim(), ...hashPassword(b.password), createdAt: now() }; save(); return redirect(res, '/login?msg=' + encodeURIComponent('تم إنشاء حساب المدير'));
    }
    if (p === '/login' && req.method === 'GET') {
      if (!db.admin) return redirect(res, '/setup');
      return send(res, 200, layout(req, 'تسجيل الدخول', `<section class="card narrow"><h1>تسجيل الدخول</h1>${flash(req.url)}<form method="post"><label>اسم المستخدم<input name="username" required autocomplete="username"></label><label>كلمة المرور<input type="password" name="password" required autocomplete="current-password"></label><button>دخول</button></form></section>`));
    }
    if (p === '/login' && req.method === 'POST') {
      const b = await form(req);
      if (b.username !== db.admin?.username || !checkPassword(b.password || '', db.admin)) return redirect(res, '/login?err=' + encodeURIComponent('بيانات الدخول غير صحيحة'));
      const sid = crypto.randomBytes(32).toString('base64url'); sessions.set(sid, { csrf: crypto.randomBytes(24).toString('base64url'), createdAt: Date.now() });
      res.writeHead(302, { Location: '/', 'Set-Cookie': `sid=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400${baseUrl(req).startsWith('https://') ? '; Secure' : ''}` }); return res.end();
    }
    if (p === '/logout' && req.method === 'POST') { const b = await form(req); if (validCsrf(req, b)) sessions.delete(parseCookies(req).sid); res.writeHead(302, { Location: '/login', 'Set-Cookie': 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0' }); return res.end(); }

    if (!requireAuth(req, res)) return;
    if (req.method === 'POST' && p !== '/webhook') {
      const raw = await readBody(req); req._body = Object.fromEntries(new URLSearchParams(raw.toString()));
      if (!validCsrf(req, req._body)) return send(res, 403, layout(req, 'خطأ', '<section class="card"><h1>طلب غير صالح</h1><p>حدّث الصفحة وحاول مجدداً.</p></section>'));
    }
    const b = req._body || {};

    if (p === '/' && req.method === 'GET') {
      const sent = db.deliveries.filter(d => d.status === 'sent').length, failed = db.deliveries.filter(d => d.status === 'failed').length;
      return send(res, 200, layout(req, 'لوحة التحكم', `${flash(req.url)}<section class="hero"><div><h1>أتمتة ردود Instagram</h1><p>عندما يكتب متابع كلمة مثل <b dir="ltr">PROMPT01</b> أو <b dir="ltr">CODE01</b> في تعليق، ترسل الأداة له رداً خاصاً واحداً بالنص والرابط اللذين تحددهما.</p></div><div class="status ${db.instagram ? 'on' : 'off'}">${db.instagram ? `مربوط: @${esc(db.instagram.username)}` : 'Instagram غير مربوط بعد'}</div></section>
      <section class="grid"><div class="card stat"><span>${db.rules.filter(r => r.enabled).length}</span>قاعدة مفعّلة</div><div class="card stat"><span>${db.events.length}</span>تعليق مسجل</div><div class="card stat"><span>${sent}</span>رسالة ناجحة</div><div class="card stat"><span>${failed}</span>رسالة فاشلة</div></section>
      <section class="card"><h2>ابدأ من هنا</h2><ol><li>أدخل بيانات Meta App في <a href="/settings">الربط والإعدادات</a>.</li><li>اضغط «ربط Instagram» ووافق من حسابك.</li><li>أضف قواعد <span dir="ltr">PROMPT01</span> و<span dir="ltr">CODE01</span> في <a href="/rules">الكلمات والردود</a>.</li><li>جرّب من <a href="/simulate">الاختبار الآمن</a> قبل النشر.</li></ol></section>`));
    }

    if (p === '/rules' && req.method === 'GET') {
      const rows = db.rules.map(r => `<tr><td dir="ltr"><b>${esc(r.keyword)}</b></td><td>${esc(r.message)}</td><td dir="ltr">${r.link ? `<a href="${esc(r.link)}">${esc(r.link)}</a>` : '—'}</td><td dir="ltr">${esc(r.mediaId || 'كل المنشورات')}</td><td>${r.enabled ? 'مفعّلة' : 'موقوفة'}</td><td class="actions"><a href="/rules/edit?id=${r.id}">تعديل</a><form method="post" action="/rules/toggle"><input type="hidden" name="_csrf" value="${csrf(req)}"><input type="hidden" name="id" value="${r.id}"><button class="small">${r.enabled ? 'إيقاف' : 'تفعيل'}</button></form><form method="post" action="/rules/delete" onsubmit="return confirm('حذف القاعدة؟')"><input type="hidden" name="_csrf" value="${csrf(req)}"><input type="hidden" name="id" value="${r.id}"><button class="small danger">حذف</button></form></td></tr>`).join('');
      return send(res, 200, layout(req, 'الكلمات والردود', `${flash(req.url)}<div class="head"><h1>الكلمات والردود</h1><a class="button" href="/rules/new">إضافة قاعدة</a></div><section class="card tablewrap"><table><thead><tr><th>الكلمة</th><th>نص الخاص</th><th>الرابط</th><th>المنشور</th><th>الحالة</th><th></th></tr></thead><tbody>${rows || '<tr><td colspan="6">لا توجد قواعد بعد.</td></tr>'}</tbody></table></section>`));
    }
    if ((p === '/rules/new' || p === '/rules/edit') && req.method === 'GET') {
      const r = db.rules.find(x => x.id === url.searchParams.get('id')) || { keyword: '', message: '', link: '', mediaId: '', enabled: true };
      return send(res, 200, layout(req, 'قاعدة', `<section class="card"><h1>${r.id ? 'تعديل قاعدة' : 'قاعدة جديدة'}</h1><form method="post" action="/rules/save"><input type="hidden" name="_csrf" value="${csrf(req)}"><input type="hidden" name="id" value="${esc(r.id || '')}">
      <label>الكلمة المفتاحية<input dir="ltr" name="keyword" value="${esc(r.keyword)}" placeholder="PROMPT01" required></label>
      <label>نص الرسالة الخاصة<textarea name="message" rows="6" required placeholder="هذا هو البرومت الكامل...">${esc(r.message)}</textarea></label>
      <label>رابط GitHub أو أي رابط<input dir="ltr" type="url" name="link" value="${esc(r.link)}" placeholder="https://github.com/naserrajeh09/promptlab"></label>
      <label>معرّف منشور محدد (اختياري)<input dir="ltr" name="mediaId" value="${esc(r.mediaId)}" placeholder="اتركه فارغاً لكل المنشورات"></label>
      <label class="check"><input type="checkbox" name="enabled" ${r.enabled ? 'checked' : ''}> مفعّلة</label><button>حفظ القاعدة</button></form></section>`));
    }
    if (p === '/rules/save' && req.method === 'POST') {
      const keyword = normalizeKeyword(b.keyword); if (!keyword || !b.message) return redirect(res, '/rules?err=' + encodeURIComponent('الكلمة والنص مطلوبان'));
      const existing = db.rules.find(r => r.id === b.id);
      if (db.rules.some(r => r.keyword === keyword && r.id !== b.id && (r.mediaId || '') === (b.mediaId || ''))) return redirect(res, '/rules?err=' + encodeURIComponent('هذه الكلمة موجودة مسبقاً لهذا النطاق'));
      const data = { keyword, message: b.message.trim(), link: b.link.trim(), mediaId: b.mediaId.trim(), enabled: !!b.enabled, updatedAt: now() };
      if (existing) Object.assign(existing, data); else db.rules.unshift({ id: id(), createdAt: now(), ...data });
      save(); return redirect(res, '/rules?msg=' + encodeURIComponent('تم حفظ القاعدة'));
    }
    if (p === '/rules/toggle' && req.method === 'POST') { const r = db.rules.find(x => x.id === b.id); if (r) r.enabled = !r.enabled; save(); return redirect(res, '/rules'); }
    if (p === '/rules/delete' && req.method === 'POST') { db.rules = db.rules.filter(x => x.id !== b.id); save(); return redirect(res, '/rules?msg=' + encodeURIComponent('تم حذف القاعدة')); }

    if (p === '/logs' && req.method === 'GET') {
      const events = db.events.slice(0, 100).map(e => `<tr><td>${esc(new Date(e.createdAt).toLocaleString('ar'))}</td><td>@${esc(e.username || e.userId)}</td><td>${esc(e.text)}</td><td dir="ltr">${esc(e.keyword || '—')}</td><td>${esc(e.status)}${e.simulated ? ' (محاكاة)' : ''}</td></tr>`).join('');
      const deliveries = db.deliveries.slice(0, 100).map(d => `<tr><td>${esc(new Date(d.createdAt).toLocaleString('ar'))}</td><td>@${esc(d.username || d.userId)}</td><td dir="ltr">${esc(d.keyword)}</td><td>${esc(d.status)}</td><td>${esc(d.error || d.message)}</td></tr>`).join('');
      return send(res, 200, layout(req, 'السجل', `<h1>سجل التعليقات</h1><section class="card tablewrap"><table><thead><tr><th>الوقت</th><th>المستخدم</th><th>التعليق</th><th>الكلمة</th><th>الحالة</th></tr></thead><tbody>${events || '<tr><td colspan="5">لا توجد تعليقات بعد.</td></tr>'}</tbody></table></section><h1>سجل الرسائل</h1><section class="card tablewrap"><table><thead><tr><th>الوقت</th><th>المستخدم</th><th>الكلمة</th><th>الحالة</th><th>النص / الخطأ</th></tr></thead><tbody>${deliveries || '<tr><td colspan="5">لا توجد رسائل بعد.</td></tr>'}</tbody></table></section>`));
    }

    if (p === '/simulate' && req.method === 'GET') return send(res, 200, layout(req, 'اختبار آمن', `${flash(req.url)}<section class="card"><h1>محاكاة تعليق</h1><p>هذا الاختبار لا يرسل أي رسالة حقيقية ولا يتواصل مع Meta.</p><form method="post"><input type="hidden" name="_csrf" value="${csrf(req)}"><label>اسم المستخدم التجريبي<input dir="ltr" name="username" value="test_user"></label><label>نص التعليق<input name="text" placeholder="PROMPT01" required></label><label>معرّف المنشور (اختياري)<input dir="ltr" name="mediaId"></label><button>تشغيل المحاكاة</button></form></section>`));
    if (p === '/simulate' && req.method === 'POST') {
      const result = await processComment({ commentId: 'sim-' + id(), userId: 'sim-' + (b.username || 'user'), username: b.username || 'test_user', text: b.text, mediaId: b.mediaId, simulated: true });
      const detail = result.delivery ? `النص الذي كان سيُرسل:\n${result.delivery.message}` : 'لم تطابق أي قاعدة مفعّلة.';
      return send(res, 200, layout(req, 'نتيجة المحاكاة', `<section class="card"><h1>نتيجة المحاكاة: ${esc(result.status)}</h1><pre>${esc(detail)}</pre><a class="button" href="/simulate">اختبار آخر</a> <a href="/logs">عرض السجل</a></section>`));
    }

    if (p === '/settings' && req.method === 'GET') {
      const s = settings(); const base = baseUrl(req);
      return send(res, 200, layout(req, 'الربط والإعدادات', `${flash(req.url)}<h1>ربط Instagram والإعدادات</h1>
      <section class="card"><h2>حالة الربط</h2>${db.instagram ? `<div class="ok">مربوط بحساب @${esc(db.instagram.username)} — IG ID: <span dir="ltr">${esc(db.instagram.igId)}</span>${db.instagram.expiresAt ? ` — ينتهي التوكن: ${esc(new Date(db.instagram.expiresAt).toLocaleString('ar'))}` : ''}</div><form method="post" action="/instagram/refresh"><input type="hidden" name="_csrf" value="${csrf(req)}"><button>تجديد التوكن</button></form><form method="post" action="/instagram/disconnect" onsubmit="return confirm('فصل الحساب؟')"><input type="hidden" name="_csrf" value="${csrf(req)}"><button class="danger">فصل الحساب</button></form>` : '<div class="error">غير مربوط. أكمل الخطوات بالأسفل ثم اضغط زر الربط.</div>'}
      <p><a class="button" href="/instagram/connect">ربط Instagram عبر Meta</a></p></section>
      <section class="card"><h2>بيانات Meta App</h2><p>تُشفّر الأسرار قبل حفظها محلياً، ولا تظهر بعد الحفظ. اترك حقل السر فارغاً للإبقاء على القيمة الحالية.</p><form method="post" action="/settings/save"><input type="hidden" name="_csrf" value="${csrf(req)}">
      <label>رابط الأداة العام APP_BASE_URL<input dir="ltr" type="url" name="baseUrl" value="${esc(base)}" required></label>
      <label>Instagram App ID<input dir="ltr" name="appId" value="${esc(s.appId)}" required></label>
      <label>Instagram App Secret<input dir="ltr" type="password" name="appSecret" placeholder="${s.appSecret ? 'محفوظ ومشفر — اتركه فارغاً للإبقاء عليه' : 'الصق السر هنا'}"></label>
      <label>Verify Token<input dir="ltr" name="verifyToken" placeholder="${s.verifyToken ? 'محفوظ ومشفر — اتركه فارغاً للإبقاء عليه' : 'أنشئ قيمة عشوائية طويلة'}"></label>
      <label>Graph Version<input dir="ltr" name="graphVersion" value="${esc(s.graphVersion)}"></label><button>حفظ الإعدادات</button></form></section>
      <section class="card"><h2>خطوات إنشاء Meta App والربط</h2><ol class="steps">
      <li>ادخل <a href="https://developers.facebook.com/apps/" target="_blank" rel="noreferrer">Meta for Developers</a> وأنشئ App من نوع Business، ثم أضف منتج Instagram واختر <b>API setup with Instagram login</b>.</li>
      <li>من إعدادات Instagram انسخ <b>Instagram App ID</b> و<b>Instagram App Secret</b> وضعهما في النموذج أعلاه. لا تستخدم Meta App ID العام بدل Instagram App ID.</li>
      <li>أضف Redirect URI التالي حرفياً في Business login settings:<code dir="ltr">${esc(base)}/instagram/callback</code></li>
      <li>اطلب الصلاحيات: <code dir="ltr">instagram_business_basic</code>، <code dir="ltr">instagram_business_manage_comments</code>، <code dir="ltr">instagram_business_manage_messages</code>.</li>
      <li>في Webhooks اختر Instagram، وضع Callback URL:<code dir="ltr">${esc(base)}/webhook</code> واستخدم نفس Verify Token المحفوظ هنا.</li>
      <li>اشترك في حقول <code dir="ltr">comments</code> و<code dir="ltr">messages</code>، ثم احفظ الإعدادات هنا واضغط «ربط Instagram عبر Meta».</li>
      <li>سجّل الدخول بحساب Instagram الاحترافي ووافق. بعد العودة ستظهر حالة الربط واسم الحساب هنا.</li>
      <li>للإنتاج: انشر الأداة على HTTPS، اجعل التطبيق Live، وأكمل App Review / Advanced Access والتحقق من النشاط التجاري إذا طلبت Meta ذلك. حسابك الاحترافي يجب أن يسمح بالوصول إلى الرسائل من إعدادات Instagram.</li>
      <li>اختبر أولاً من صفحة المحاكاة، ثم علّق من حساب آخر على منشورك بكلمة القاعدة. تعليقك من نفس الحساب المالك قد لا يطلق Webhook.</li></ol></section>`));
    }
    if (p === '/settings/save' && req.method === 'POST') {
      db.settings.baseUrl = b.baseUrl.replace(/\/$/, ''); db.settings.appId = b.appId.trim(); db.settings.graphVersion = b.graphVersion.trim() || 'v23.0';
      if (b.appSecret) db.settings.appSecretEnc = encrypt(b.appSecret.trim());
      if (b.verifyToken) db.settings.verifyTokenEnc = encrypt(b.verifyToken.trim());
      save(); return redirect(res, '/settings?msg=' + encodeURIComponent('تم حفظ الإعدادات بصورة مشفرة'));
    }
    if (p === '/instagram/connect' && req.method === 'GET') {
      const s = settings(); if (!s.appId || !s.appSecret || !s.verifyToken) return redirect(res, '/settings?err=' + encodeURIComponent('أدخل App ID وApp Secret وVerify Token أولاً'));
      const state = crypto.randomBytes(24).toString('base64url'); session(req).oauthState = state;
      const q = new URLSearchParams({ client_id: s.appId, redirect_uri: `${baseUrl(req)}/instagram/callback`, response_type: 'code', scope: 'instagram_business_basic,instagram_business_manage_comments,instagram_business_manage_messages', state });
      return redirect(res, `https://www.instagram.com/oauth/authorize?${q}`);
    }
    if (p === '/instagram/callback' && req.method === 'GET') {
      const s = settings();
      if (!url.searchParams.get('code') || url.searchParams.get('state') !== session(req).oauthState) return redirect(res, '/settings?err=' + encodeURIComponent('فشل التحقق من طلب الربط'));
      try {
        const formData = new URLSearchParams({ client_id: s.appId, client_secret: s.appSecret, grant_type: 'authorization_code', redirect_uri: `${baseUrl(req)}/instagram/callback`, code: url.searchParams.get('code').replace(/#_$/, '') });
        const shortRes = await fetch('https://api.instagram.com/oauth/access_token', { method: 'POST', body: formData });
        const short = await shortRes.json(); if (!shortRes.ok) throw new Error(short.error_message || short.error?.message || 'فشل تبادل رمز OAuth');
        const longUrl = new URL('https://graph.instagram.com/access_token'); longUrl.search = new URLSearchParams({ grant_type: 'ig_exchange_token', client_secret: s.appSecret, access_token: short.access_token });
        const longRes = await fetch(longUrl); const long = await longRes.json(); if (!longRes.ok) throw new Error(long.error?.message || 'فشل إنشاء التوكن طويل الأجل');
        const token = long.access_token || short.access_token;
        const profile = await graph('/me?fields=user_id,username,account_type', {}, token);
        const igId = String(profile.user_id || profile.id || short.user_id);
        await graph(`/${igId}/subscribed_apps?subscribed_fields=comments,messages`, { method: 'POST' }, token);
        db.instagram = { igId, username: profile.username || '', accountType: profile.account_type || '', accessTokenEnc: encrypt(token), expiresAt: long.expires_in ? new Date(Date.now() + long.expires_in * 1000).toISOString() : null, connectedAt: now() };
        save(); return redirect(res, '/settings?msg=' + encodeURIComponent(`تم ربط @${db.instagram.username} والاشتراك في التعليقات والرسائل`));
      } catch (e) { return redirect(res, '/settings?err=' + encodeURIComponent(e.message)); }
    }
    if (p === '/instagram/refresh' && req.method === 'POST') {
      try { const token = decrypt(db.instagram.accessTokenEnc); const u = new URL('https://graph.instagram.com/refresh_access_token'); u.search = new URLSearchParams({ grant_type: 'ig_refresh_token', access_token: token }); const r = await fetch(u); const data = await r.json(); if (!r.ok) throw new Error(data.error?.message || 'فشل التجديد'); db.instagram.accessTokenEnc = encrypt(data.access_token); db.instagram.expiresAt = new Date(Date.now() + data.expires_in * 1000).toISOString(); save(); return redirect(res, '/settings?msg=' + encodeURIComponent('تم تجديد التوكن')); }
      catch (e) { return redirect(res, '/settings?err=' + encodeURIComponent(e.message)); }
    }
    if (p === '/instagram/disconnect' && req.method === 'POST') { db.instagram = null; save(); return redirect(res, '/settings?msg=' + encodeURIComponent('تم فصل الحساب من الأداة')); }

    return send(res, 404, layout(req, 'غير موجود', '<section class="card"><h1>الصفحة غير موجودة</h1></section>'));
  } catch (e) { console.error(e); return send(res, 500, 'حدث خطأ داخلي. راجع سجل الخادم.'); }
});
if (process.argv[1] === fileURLToPath(import.meta.url)) server.listen(PORT, () => console.log(`Insta Auto DM dashboard: http://localhost:${PORT}`));
export { server, processComment };
