'use strict';
// اختبارات وحدات بدون أي مكتبات خارجية: node --test tests/
const test = require('node:test');
const assert = require('node:assert/strict');
const { isPrivateIp, normalizeHost, resolveSafe } = require('../lib/ssrfGuard');
const { analyzeUrl } = require('../lib/urlAnalyzer');
const { analyzeFile, validateInput } = require('../lib/fileAnalyzer');
const { parseKev } = require('../lib/intelSync');
const { csrfGuard, sanitizeInput, stripMongoOperators } = require('../middleware/security');

test('SSRF: عناوين داخلية ترفض والعامة تعدي', () => {
  for (const ip of ['127.0.0.1', '10.0.0.5', '169.254.169.254', '192.168.0.1', '172.16.5.5', '100.64.0.1', '::1', 'fd00::1', 'fe80::1', '::ffff:10.0.0.1', '::ffff:a00:1', 'garbage'])
    assert.equal(isPrivateIp(ip), true, ip);
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700:4700::1111', '::ffff:808:808']) assert.equal(isPrivateIp(ip), false, ip);
});
test('SSRF: normalizeHost يرفض IP وبيانات الدخول والبروتوكولات الغريبة', () => {
  assert.equal(normalizeHost('https://Sub.Example.com/x?y=1'), 'sub.example.com');
  assert.equal(normalizeHost('example.com'), 'example.com');
  for (const bad of ['127.0.0.1', 'http://[::1]/', 'http://u:p@a.com', 'localhost', 'ftp://a.com', 'javascript:alert(1)', 'a b.com', '', null, {}])
    assert.equal(normalizeHost(bad), null, String(bad));
});
test('SSRF: resolveSafe يرفض localhost', async () => {
  await assert.rejects(() => resolveSafe('localhost'), { code: 'SSRF_BLOCKED' });
});

test('URL: روابط تصيد واضحة تاخد درجة عالية وروابط سليمة منخفضة', () => {
  assert.ok(analyzeUrl('paypa1-secure-login.xyz/verify').riskScore >= 60);
  assert.ok(analyzeUrl('https://paypal.com.evil.tk/signin').riskScore >= 60);
  assert.ok(analyzeUrl('javascript:alert(1)').riskScore >= 60);
  assert.ok(analyzeUrl('http://192.168.1.5/login').riskScore >= 30);
  assert.ok(analyzeUrl('https://xn--pypal-4ve.com').riskScore >= 30);
  for (const ok of ['https://www.google.com/search?q=a', 'https://github.com/user/repo', 'https://example.com', 'https://accounts.google.com/signin'])
    assert.ok(analyzeUrl(ok).riskScore < 30, ok);
});
test('URL: مدخلات غريبة ما تكسرش', () => {
  for (const x of ['', ' ', 'http://', '%%%', 'a'.repeat(5000), 'http://[::1', '\u0000'])
    assert.doesNotThrow(() => analyzeUrl(x));
});

test('ملفات: امتداد مزدوج وتنكّر exe كصورة', () => {
  assert.ok(analyzeFile({ fileName: 'invoice.pdf.exe' }).riskScore >= 60);
  assert.ok(analyzeFile({ fileName: 'photo.jpg', headHex: '4d5a9000' }).riskScore >= 60);
  assert.ok(analyzeFile({ fileName: 'cv.pdf', headHex: '25504446' }).riskScore < 30);
  assert.ok(analyzeFile({ fileName: 'report\u202Efdp.exe' }).riskScore >= 60);
  assert.equal(analyzeFile({ fileName: 'a.txt' }).level, 'low');
});
test('ملفات: validateInput', () => {
  assert.ok(validateInput({ fileName: '' }));
  assert.ok(validateInput({ fileName: 'a', sha256: 'xyz' }));
  assert.ok(validateInput({ fileName: 'a', headHex: 'zz' }));
  assert.equal(validateInput({ fileName: 'a.txt', sha256: 'a'.repeat(64), headHex: '4d5a', fileSize: 10 }), null);
});

test('Threat Intel: parseKev على بيانات بنفس مخطط CISA KEV', () => {
  const fixture = { vulnerabilities: [
    { cveID: 'CVE-2024-0001', vendorProject: 'V', product: 'P', vulnerabilityName: 'N', dateAdded: '2024-05-01', shortDescription: 'd', requiredAction: 'patch', dueDate: '2024-05-22', knownRansomwareCampaignUse: 'Known' },
    { cveID: 'CVE-2023-9999', vendorProject: 'V2', product: 'P2', vulnerabilityName: 'N2', dateAdded: '2023-01-01', shortDescription: 'd2', knownRansomwareCampaignUse: 'Unknown' },
    { cveID: 'not-a-cve', dateAdded: '2024-01-01' }, null
  ] };
  const r = parseKev(fixture);
  assert.equal(r.length, 2);
  assert.equal(r[0].externalId, 'CVE-2024-0001');
  assert.equal(r[0].severity, 'High');
  assert.equal(r[1].severity, 'Medium');
  assert.throws(() => parseKev({}));
});

test('CSRF: يرفض طلب POST بدون الهيدر أو من Origin غريب', () => {
  const guard = csrfGuard(['https://site.com'], true);
  const run = (method, headers) => { let out = { next: false }; guard({ method, get: k => headers[k.toLowerCase()] }, { status(c) { out.code = c; return this; }, json() {} }, () => { out.next = true; }); return out; };
  assert.equal(run('GET', {}).next, true);
  assert.equal(run('POST', {}).code, 403);
  assert.equal(run('POST', { 'x-requested-with': 'cybernexa', origin: 'https://evil.com' }).code, 403);
  assert.equal(run('POST', { 'x-requested-with': 'cybernexa', origin: 'https://site.com' }).next, true);
  assert.equal(run('DELETE', { 'x-requested-with': 'cybernexa' }).next, true);
});
test('Injection: تنظيف مفاتيح $ والنقط', () => {
  const clean = stripMongoOperators({ email: { $ne: null }, a: { 'b.c': 1, ok: 2 }, __proto__: { x: 1 }, list: [{ $gt: 1, k: 1 }] });
  assert.deepEqual(clean, { email: {}, a: { ok: 2 }, list: [{ k: 1 }] });
  const req = { body: { password: { $gt: '' } }, query: {}, params: {} };
  sanitizeInput(req, {}, () => {});
  assert.deepEqual(req.body, { password: {} });
});
