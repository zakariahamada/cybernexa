'use strict';
// قفل الحساب المؤقت بعد محاولات دخول فاشلة متتالية (منطق نقي بدون قاعدة بيانات عشان يتختبر بسهولة)
const MAX_ATTEMPTS = Math.max(3, parseInt(process.env.LOGIN_MAX_ATTEMPTS, 10) || 5);
const LOCK_MINUTES = Math.max(1, parseInt(process.env.LOGIN_LOCK_MINUTES, 10) || 15);
const LOCK_MS = LOCK_MINUTES * 60 * 1000;

// هل الحساب مقفول الآن؟ (lockUntil تاريخ في المستقبل)
function isLocked(user, now = Date.now()) {
  if (!user || !user.lockUntil) return false;
  const t = new Date(user.lockUntil).getTime();
  return Number.isFinite(t) && t > now;
}

// الدقائق المتبقية (تقريب لأعلى) لعرضها للمستخدم
function minutesLeft(user, now = Date.now()) {
  if (!isLocked(user, now)) return 0;
  return Math.max(1, Math.ceil((new Date(user.lockUntil).getTime() - now) / 60000));
}

// بعد زيادة عداد الفشل: هل نقفل الحساب؟ ولحد امتى؟
function decideLock(failedAttempts, now = Date.now()) {
  if (failedAttempts >= MAX_ATTEMPTS) return { locked: true, lockUntil: new Date(now + LOCK_MS) };
  return { locked: false, lockUntil: null };
}

module.exports = { MAX_ATTEMPTS, LOCK_MINUTES, LOCK_MS, isLocked, minutesLeft, decideLock };
