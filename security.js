'use strict';
// حماية عامة: هيدرز أمان، CSRF، تنظيف NoSQL injection
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const CSRF_HEADER = 'x-requested-with';
const CSRF_VALUE = 'cybernexa';

function securityHeaders(isProd) {
  return (req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin'); // الواجهة على دومين مختلف
    res.setHeader('Cache-Control', 'no-store');
    if (isProd) res.setHeader('Strict-Transport-Security', 'max-age=15552000; includeSubDomains');
    next();
  };
}

// CSRF: الكوكي بيتبعت cross-site (SameSite=None) فلازم نحمي كل الطلبات المغيّرة للبيانات:
// 1) هيدر مخصص (المتصفح مش بيسمح لموقع غريب يضيفه من غير preflight، والـ CORS بيرفض دومينه)
// 2) فحص Origin لو موجود
function csrfGuard(allowedOrigins, isProd) {
  return (req, res, next) => {
    if (SAFE_METHODS.has(req.method)) return next();
    if (req.get(CSRF_HEADER) !== CSRF_VALUE) {
      return res.status(403).json({ status: 'error', message: 'طلب مرفوض (CSRF)' });
    }
    const origin = req.get('Origin');
    if (origin) {
      let sameSite = false;
      try { sameSite = new URL(origin).host === req.get('host'); } catch (_) { /* origin غير صالح */ }
      const ok = sameSite || allowedOrigins.includes(origin.replace(/\/$/, '')) || (!isProd && allowedOrigins.length === 0);
      if (!ok) return res.status(403).json({ status: 'error', message: 'مصدر الطلب غير مسموح' });
    }
    next();
  };
}

// يمنع مفاتيح مثل $ne / $gt و "a.b" داخل body/query/params (NoSQL injection)
function stripMongoOperators(value, depth = 0) {
  if (depth > 10 || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(v => stripMongoOperators(v, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (k.startsWith('$') || k.includes('.') || k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    out[k] = stripMongoOperators(v, depth + 1);
  }
  return out;
}
function sanitizeInput(req, _res, next) {
  if (req.body) req.body = stripMongoOperators(req.body);
  if (req.query) req.query = stripMongoOperators(req.query);
  if (req.params) req.params = stripMongoOperators(req.params);
  next();
}

module.exports = { securityHeaders, csrfGuard, sanitizeInput, stripMongoOperators, CSRF_HEADER, CSRF_VALUE };
