'use strict';
// اختبارات تكامل كاملة (Express + MongoDB حقيقي في الذاكرة).
// تحتاج: npm install ثم npm test. لو المكتبات غير مثبتة بيتم تخطي الملف.
// ⚠️ تم كتابتها لكن لم تُنفَّذ في بيئة إعداد المشروع (لا إنترنت/مكتبات هناك).
const test = require('node:test');
const assert = require('node:assert/strict');

let supertest, MongoMemoryServer, mongoose;
try { supertest = require('supertest'); ({ MongoMemoryServer } = require('mongodb-memory-server')); mongoose = require('mongoose'); }
catch (_) { test('integration (تخطي: المكتبات غير مثبتة)', { skip: true }, () => {}); return; }

const H = { 'X-Requested-With': 'cybernexa' };
let mongod, agent, userAgent, adminAgent, User, app, issuedCookie;

test.before(async () => {
  mongod = await MongoMemoryServer.create();
  process.env.MONGO_URI = mongod.getUri();
  process.env.JWT_SECRET = 'x'.repeat(40);
  process.env.NODE_ENV = 'test';
  process.env.CLIENT_URL = 'https://site.example';
  await mongoose.connect(process.env.MONGO_URI);
  User = require('../models/User');
  const { createApp } = require('../app');
  app = createApp();
  agent = () => supertest.agent(app);
});
test.after(async () => { await mongoose.disconnect(); await mongod.stop(); });

test('CSRF: POST بدون الهيدر يترفض', async () => {
  const r = await agent().post('/api/auth/login').send({ email: 'a@b.com', password: 'x' });
  assert.equal(r.status, 403);
});

test('تسجيل + دخول + me + خروج', async () => {
  userAgent = agent();
  let r = await userAgent.post('/api/auth/register').set(H).send({ name: 'Test User', email: 'u@test.com', password: 'Passw0rd!123' });
  assert.equal(r.status, 201);
  issuedCookie = (r.headers['set-cookie'] || []).find(x => x.startsWith('jwt='))?.split(';')[0];
  assert.ok(issuedCookie, 'JWT cookie should be issued');
  r = await userAgent.get('/api/auth/me');
  assert.equal(r.status, 200);
  assert.equal(r.body.data.user.role, 'user');
  assert.equal(r.body.data.user.passwordHash, undefined);
  r = await userAgent.post('/api/auth/logout').set(H);
  assert.equal(r.status, 200);
  r = await supertest(app).get('/api/auth/me').set('Cookie', issuedCookie);
  assert.equal(r.status, 401, 'a previously issued JWT must be revoked after logout');
  r = await agent().post('/api/auth/login').set(H).send({ email: 'u@test.com', password: 'wrong' });
  assert.equal(r.status, 401);
  r = await userAgent.post('/api/auth/login').set(H).send({ email: 'u@test.com', password: 'Passw0rd!123' });
  assert.equal(r.status, 200);
});

test('Injection: $ne في الدخول مرفوض', async () => {
  const r = await agent().post('/api/auth/login').set(H).send({ email: { $ne: null }, password: { $ne: null } });
  assert.ok([400, 401].includes(r.status));
});

test('تصعيد الصلاحيات: التسجيل بـ role=admin يتجاهل الحقل، والمستخدم العادي ممنوع من مسارات المدير', async () => {
  const a = agent();
  let r = await a.post('/api/auth/register').set(H).send({ name: 'Evil', email: 'e@test.com', password: 'Passw0rd!123', role: 'admin' });
  assert.ok(r.status === 400 || r.body.data.user.role === 'user');
  for (const p of ['/api/admin/stats', '/api/admin/users', '/api/admin/audit-logs', '/api/admin/soc-summary', '/api/tickets/all']) {
    r = await userAgent.get(p);
    assert.equal(r.status, 403, p);
  }
  r = await agent().get('/api/admin/stats');
  assert.equal(r.status, 401);
});

test('المدير يدخل مساراته ويشوف سجل التدقيق', async () => {
  await agent().post('/api/auth/register').set(H).send({ name: 'Boss', email: 'boss@test.com', password: 'Passw0rd!123' });
  await User.updateOne({ email: 'boss@test.com' }, { role: 'admin' });
  adminAgent = agent();
  await adminAgent.post('/api/auth/login').set(H).send({ email: 'boss@test.com', password: 'Passw0rd!123' });
  let r = await adminAgent.get('/api/admin/audit-logs');
  assert.equal(r.status, 200);
  assert.ok(r.body.data.some(x => x.action === 'login_failed'));
  r = await adminAgent.get('/api/admin/soc-summary');
  assert.equal(r.status, 200);
});

test('الفحوصات: رابط + ملف + SSRF', async () => {
  let r = await userAgent.post('/api/scans/url').set(H).send({ url: 'paypa1-secure-login.xyz/verify' });
  assert.equal(r.status, 200);
  assert.ok(r.body.data.riskScore >= 60);
  r = await userAgent.post('/api/scans/file').set(H).send({ fileName: 'photo.jpg', headHex: '4d5a9000' });
  assert.ok(r.body.data.riskScore >= 60);
  r = await userAgent.post('/api/scans/ssl').set(H).send({ host: 'localhost' });
  assert.equal(r.status, 400);
});

test('التذاكر: إنشاء ورد المدير', async () => {
  let r = await userAgent.post('/api/tickets').set(H).send({ subject: 'مشكلة', message: 'تفاصيل المشكلة' });
  assert.equal(r.status, 201);
  const id = r.body.data._id;
  r = await userAgent.put(`/api/tickets/${id}/reply`).set(H).send({ adminReply: 'hack' });
  assert.equal(r.status, 403);
  r = await adminAgent.put(`/api/tickets/${id}/reply`).set(H).send({ adminReply: 'تم الحل' });
  assert.equal(r.status, 200);
});

test('قفل الحساب: بعد 5 محاولات فاشلة يترفض الدخول (429) حتى بكلمة المرور الصح، ويرجع بعد انتهاء القفل', async () => {
  await agent().post('/api/auth/register').set(H).send({ name: 'Lock Me', email: 'lock@test.com', password: 'Passw0rd!123' });
  let r;
  for (let i = 0; i < 5; i++) {
    r = await agent().post('/api/auth/login').set(H).send({ email: 'lock@test.com', password: 'wrong-password' });
    assert.equal(r.status, 401);
  }
  r = await agent().post('/api/auth/login').set(H).send({ email: 'lock@test.com', password: 'Passw0rd!123' });
  assert.equal(r.status, 429);
  r = await adminAgent.get('/api/admin/audit-logs?limit=200');
  assert.ok(r.body.data.some(x => x.action === 'account_locked'));
  await User.updateOne({ email: 'lock@test.com' }, { lockUntil: new Date(Date.now() - 1000) });
  r = await agent().post('/api/auth/login').set(H).send({ email: 'lock@test.com', password: 'Passw0rd!123' });
  assert.equal(r.status, 200);
  r = await agent().get('/api/admin/users');
  assert.equal(r.status, 401);
});

test('/me و قائمة المستخدمين لا يكشفون حقول القفل أو tokenVersion', async () => {
  let r = await userAgent.get('/api/auth/me');
  assert.equal(r.status, 200);
  for (const k of ['failedLoginAttempts', 'lockUntil', 'tokenVersion', 'passwordHash']) assert.equal(r.body.data.user[k], undefined, k);
  r = await adminAgent.get('/api/admin/users');
  assert.ok(r.body.data.every(u => u.failedLoginAttempts === undefined && u.lockUntil === undefined && u.passwordHash === undefined));
});

test('الواجهة من نفس السيرفر، وكود الـ backend غير مكشوف، وحذف الحساب', async () => {
  assert.equal((await agent().get('/login.html')).status, 200);
  assert.equal((await agent().get('/backend/app.js')).status, 404);
  const a = agent();
  await a.post('/api/auth/register').set(H).send({ name: 'Del Me', email: 'del@x.com', password: 'Str0ng!Passw0rd#1' });
  assert.equal((await a.delete('/api/auth/me').set(H).send({ password: 'wrong' })).status, 400);
  assert.equal((await a.delete('/api/auth/me').set(H).send({ password: 'Str0ng!Passw0rd#1' })).status, 200);
  assert.equal(await User.countDocuments({ email: 'del@x.com' }), 0);
});

test('استعادة كلمة المرور وتفعيل البريد', async () => {
  Object.assign(process.env, { BREVO_API_KEY: 'k', MAIL_FROM: 'a@x.com', APP_URL: 'https://site.example' });
  const real = global.fetch, sent = [];
  global.fetch = async (_u, o) => { sent.push(JSON.parse(o.body).textContent); return { ok: true }; };
  const wait = async n => { for (let i = 0; i < 200 && sent.length < n; i++) await new Promise(r => setTimeout(r, 20)); };
  const post = (p, b) => agent().post('/api/auth/' + p).set(H).send(b);
  try {
    await post('register', { name: 'Reset Me', email: 'reset@x.com', password: 'Str0ng!Passw0rd#1' });
    await wait(1);
    const v = /#verify=(\w+)/.exec(sent[0])[1];
    assert.equal((await post('verify', { token: v })).status, 200);
    await post('forgot', { email: 'reset@x.com' });
    await wait(2);
    const token = /#reset=(\w+)/.exec(sent[1])[1];
    assert.equal((await post('reset', { token, password: 'N3w!Passw0rd#22' })).status, 200);
    assert.equal((await post('reset', { token, password: 'N3w!Passw0rd#33' })).status, 400);
    assert.equal((await post('login', { email: 'reset@x.com', password: 'N3w!Passw0rd#22' })).status, 200);
  } finally { global.fetch = real; delete process.env.BREVO_API_KEY; }
});
