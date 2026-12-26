'use strict';
// فاحص SSL/TLS: اتصال حقيقي بالسيرفر المستهدف وقراءة الشهادة والبروتوكول
const tls = require('tls');
const { resolveSafe } = require('./ssrfGuard');

const DAY = 86400000;

function probe(ip, host, port, timeoutMs, minVersion) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host: ip, port, servername: host, rejectUnauthorized: false, minVersion, timeout: timeoutMs }, () => {
      try {
        const cert = socket.getPeerCertificate(true);
        resolve({
          cert,
          protocol: socket.getProtocol(),
          cipher: socket.getCipher(),
          authorized: socket.authorized,
          authError: socket.authorizationError ? String(socket.authorizationError) : null
        });
      } catch (e) { reject(e); } finally { socket.end(); }
    });
    socket.on('timeout', () => { socket.destroy(); reject(new Error('انتهت مهلة الاتصال')); });
    socket.on('error', reject);
  });
}

function evaluate(host, info, now = Date.now()) {
  const { cert, protocol, cipher, authorized, authError } = info;
  const findings = [];
  const add = (points, severity, message) => findings.push({ points, severity, message });

  const validTo = cert.valid_to ? Date.parse(cert.valid_to) : NaN;
  const validFrom = cert.valid_from ? Date.parse(cert.valid_from) : NaN;
  const daysLeft = Number.isFinite(validTo) ? Math.floor((validTo - now) / DAY) : null;

  if (daysLeft === null) add(40, 'high', 'تعذر قراءة تاريخ انتهاء الشهادة');
  else if (daysLeft < 0) add(60, 'high', `الشهادة منتهية منذ ${-daysLeft} يوم`);
  else if (daysLeft < 14) add(25, 'high', `الشهادة تنتهي خلال ${daysLeft} يوم`);
  else if (daysLeft < 30) add(10, 'medium', `الشهادة تنتهي خلال ${daysLeft} يوم`);
  if (Number.isFinite(validFrom) && validFrom > now) add(50, 'high', 'الشهادة لم يبدأ سريانها بعد');

  if (tls.checkServerIdentity(host, cert)) add(50, 'high', 'اسم الدومين لا يطابق الشهادة');
  if (!authorized) add(35, 'high', `الشهادة غير موثوقة: ${authError || 'سبب غير معروف'}`);

  if (protocol && /^TLSv1(\.1)?$/.test(protocol)) add(40, 'high', `بروتوكول قديم غير آمن (${protocol})`);
  else if (protocol === 'TLSv1.2') add(0, 'info', 'يدعم TLS 1.2 (مقبول). يُفضّل دعم TLS 1.3');
  if (cert.bits && !cert.asn1Curve && cert.bits < 2048) add(30, 'high', `طول مفتاح RSA ضعيف (${cert.bits} bit)`);
  if (cipher && /RC4|3DES|DES-|NULL|EXPORT|MD5/i.test(cipher.name || '')) add(30, 'high', `شفرة ضعيفة (${cipher.name})`);

  const riskScore = Math.min(100, findings.reduce((s, f) => s + f.points, 0));
  const issuer = (cert.issuer && (cert.issuer.O || cert.issuer.CN)) || '-';
  const selfSigned = cert.issuer && cert.subject && JSON.stringify(cert.issuer) === JSON.stringify(cert.subject);
  if (selfSigned) add(0, 'info', 'شهادة موقّعة ذاتياً');
  return {
    riskScore,
    summary: {
      host, protocol, cipher: cipher && cipher.name, issuer, subject: cert.subject && cert.subject.CN,
      validFrom: cert.valid_from, validTo: cert.valid_to, daysLeft, selfSigned: !!selfSigned
    },
    findings
  };
}

async function scanTls(host, { port = 443, timeoutMs = 8000, allowPrivate = false, now } = {}) {
  const ips = await resolveSafe(host, { allowPrivate });
  let lastErr;
  for (const ip of ips.slice(0, 2)) {
    try {
      // minVersion منخفض لنكشف السيرفرات القديمة (لو OpenSSL يسمح)، وإلا نرجع للافتراضي
      let info;
      try { info = await probe(ip, host, port, timeoutMs, 'TLSv1'); }
      catch (e) { if (/version|protocol/i.test(e.message)) info = await probe(ip, host, port, timeoutMs, undefined); else throw e; }
      return evaluate(host, info, now);
    } catch (e) { lastErr = e; }
  }
  throw lastErr || new Error('تعذر الاتصال');
}

module.exports = { scanTls, evaluate };
