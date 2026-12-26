'use strict';
// تجميع تطبيق Express (بدون listen) عشان نقدر نختبره
const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const mongoose = require('mongoose');
const { securityHeaders, csrfGuard, sanitizeInput } = require('./middleware/security');

function createApp(env = process.env) {
  const app = express();
  const isProd = env.NODE_ENV === 'production';

  app.disable('x-powered-by');
  app.set('trust proxy', 1); // الاستضافة (Suga/Render...) شغالة ورا proxy

  const allowedOrigins = (env.CLIENT_URL || '').split(',').map(s => s.trim().replace(/\/$/, '')).filter(Boolean);
  if (isProd && allowedOrigins.length === 0) console.warn('⚠️  CLIENT_URL مش متحدد: الواجهة مش هتقدر تدخل.');

  // الواجهة من نفس السيرفر: ملفات محددة فقط، عشان كود الـ backend ما يتعرضش أبداً
  const fs = require('fs'), path = require('path');
  const packed = path.join(__dirname, 'public');
  const site = fs.existsSync(path.join(packed, 'index.html')) ? packed : path.join(__dirname, '..');
  const PUBLIC = /^\/(?:[a-z-]+\.html|css\/[a-z-]+\.css|js\/[a-z-]+\.js|icons\/[a-z0-9-]+\.png|manifest\.webmanifest)$/;
  app.use((req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') return next();
    const file = req.path === '/' ? '/index.html' : req.path;
    if (!PUBLIC.test(file)) return next();
    res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer' });
    res.sendFile(file.slice(1), { root: site }, err => { if (err) next(); });
  });

  app.use(securityHeaders(isProd));
  app.use(cors({
    origin(origin, cb) {
      if (!origin) return cb(null, true);
      if (allowedOrigins.includes(origin)) return cb(null, true);
      if (!isProd && allowedOrigins.length === 0) return cb(null, true);
      return cb(null, false);
    },
    credentials: true,
    allowedHeaders: ['Content-Type', 'X-Requested-With'],
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS']
  }));
  app.use(express.json({ limit: '10kb' }));
  app.use(cookieParser());
  app.use(sanitizeInput);
  app.use(csrfGuard(allowedOrigins, isProd));

  const limiter = (windowMs, max, message) => rateLimit({ windowMs, max, standardHeaders: true, legacyHeaders: false, message: { status: 'error', message } });
  app.use('/api', limiter(15 * 60 * 1000, 600, 'طلبات كثيرة، حاول لاحقاً'));
  app.use('/api/auth/login', limiter(15 * 60 * 1000, 20, 'محاولات كثيرة، حاول مرة تانية بعد 15 دقيقة'));
  app.use('/api/auth/register', limiter(15 * 60 * 1000, 20, 'محاولات كثيرة، حاول مرة تانية بعد 15 دقيقة'));
  app.use('/api/scans', limiter(60 * 1000, 30, 'عدد الفحوصات كبير، انتظر دقيقة'));

  app.delete('/api/auth/me', limiter(15 * 60 * 1000, 10, 'محاولات كثيرة، حاول لاحقاً'));
  app.use(['/api/auth/forgot', '/api/auth/reset', '/api/auth/verify', '/api/auth/send-verification'], limiter(15 * 60 * 1000, 5 * 2, 'محاولات كثيرة، حاول لاحقاً'));
  app.use('/api/auth', require('./routes/authRoutes'));
  app.use('/api/scans', require('./routes/scanRoutes'));
  app.use('/api/admin', require('./routes/adminRoutes'));
  app.use('/api/tickets', require('./routes/ticketRoutes'));
  app.use('/api/intel', require('./routes/intelRoutes'));

  app.get('/', (req, res) => res.json({ message: 'CYBERNEXA API is running' }));
  app.get('/health', (_req, res) => {
    const database = mongoose.connection.readyState === 1 ? 'connected' : 'disconnected';
    const ready = database === 'connected';
    res.status(ready ? 200 : 503).json({ status: ready ? 'ok' : 'not_ready', database });
  });

  app.use((req, res) => res.status(404).json({ status: 'error', message: 'المسار غير موجود' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err && err.type === 'entity.parse.failed') return res.status(400).json({ status: 'error', message: 'JSON غير صالح' });
    if (err && err.type === 'entity.too.large') return res.status(413).json({ status: 'error', message: 'الطلب كبير جداً' });
    console.error('Unhandled error:', err && err.message);
    res.status(500).json({ status: 'error', message: 'حدث خطأ' });
  });
  return app;
}
module.exports = { createApp };
