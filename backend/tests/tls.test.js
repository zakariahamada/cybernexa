'use strict';
// اختبار فاحص TLS على سيرفر TLS محلي بشهادة موقّعة ذاتياً (يحتاج openssl)
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs'); const os = require('node:os'); const path = require('node:path');
const tls = require('node:tls');
const { scanTls, evaluate } = require('../lib/tlsScanner');

function makeCert(days) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cn-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${dir}/k.pem`, '-out', `${dir}/c.pem`, '-days', String(days), '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'], { stdio: 'ignore' });
  return { key: fs.readFileSync(`${dir}/k.pem`), cert: fs.readFileSync(`${dir}/c.pem`) };
}
const listen = (opts) => new Promise(r => { const s = tls.createServer(opts, c => c.end()); s.listen(0, '127.0.0.1', () => r(s)); });

test('TLS: يرفض فحص localhost بدون allowPrivate (SSRF)', async () => {
  await assert.rejects(() => scanTls('localhost'), { code: 'SSRF_BLOCKED' });
});
test('TLS: يقرأ شهادة موقّعة ذاتياً ويعتبرها غير موثوقة', async () => {
  const s = await listen(makeCert(365));
  try {
    const r = await scanTls('localhost', { port: s.address().port, allowPrivate: true });
    assert.equal(r.summary.protocol.startsWith('TLSv1.'), true);
    assert.equal(r.summary.selfSigned, true);
    assert.ok(r.findings.some(f => /غير موثوقة/.test(f.message)));
    assert.ok(r.summary.daysLeft >= 364 && r.summary.daysLeft <= 365);
    assert.ok(r.riskScore >= 30);
  } finally { s.close(); }
});
test('TLS: evaluate يكتشف شهادة منتهية وعدم تطابق الاسم', () => {
  const day = 86400000;
  const cert = { valid_from: new Date(Date.now() - 400 * day).toUTCString(), valid_to: new Date(Date.now() - 10 * day).toUTCString(), subject: { CN: 'other.com' }, issuer: { O: 'X' }, subjectaltname: 'DNS:other.com', bits: 1024 };
  const r = evaluate('example.com', { cert, protocol: 'TLSv1', cipher: { name: 'RC4-SHA' }, authorized: false, authError: 'CERT_HAS_EXPIRED' });
  const msgs = r.findings.map(f => f.message).join('|');
  for (const part of ['منتهية', 'لا يطابق', 'غير موثوقة', 'قديم', 'ضعيف', 'شفرة ضعيفة']) assert.ok(msgs.includes(part), part);
  assert.equal(r.riskScore, 100);
});
