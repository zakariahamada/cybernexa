'use strict';
const AuditLog = require('../models/AuditLog');

// تسجيل الأحداث ما يكسرش الطلب لو فشل
function audit(req, action, { user, details, severity = 'info' } = {}) {
  return AuditLog.create({
    user: user || (req.user && req.user._id) || null,
    action, severity,
    ipAddress: req.ip,
    userAgent: (req.get('User-Agent') || '').slice(0, 500),
    details: details ? String(details).slice(0, 1000) : undefined
  }).catch(() => {});
}
module.exports = { audit };
