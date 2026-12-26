const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const User = require('../models/User');
const { isLocked, minutesLeft, decideLock } = require('../lib/lockout');

// هاش وهمي لتساوي زمن الرد سواء الحساب موجود أو لا (منع كشف الحسابات بالتوقيت)
const DUMMY_HASH = bcrypt.hashSync('cybernexa-dummy-password', 12);

function createToken(user) {
  if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
    throw new Error('JWT_SECRET must be set and contain at least 32 characters');
  }
  return jwt.sign({ id: user._id.toString(), version: Number(user.tokenVersion || 0) }, process.env.JWT_SECRET, { expiresIn: '12h', algorithm: 'HS256' });
}

function publicUser(user) {
  return { _id: user._id, name: user.name, email: user.email, phone: user.phone, role: user.role, createdAt: user.createdAt };
}

exports.publicUser = publicUser;

exports.registerUser = async ({ name, email, phone, password }) => {
  const normalizedEmail = email ? String(email).trim().toLowerCase() : undefined;
  const normalizedPhone = phone ? String(phone).trim() : undefined;
  const existing = await User.findOne(normalizedEmail ? { email: normalizedEmail } : { phone: normalizedPhone });
  if (existing) {
    const error = new Error('هذا الحساب مسجل بالفعل');
    error.code = 11000;
    throw error;
  }
  const passwordHash = await bcrypt.hash(password, 12);
  const user = await User.create({ name, email: normalizedEmail, phone: normalizedPhone, passwordHash, role: 'user' });
  return { user: publicUser(user), token: createToken(user) };
};

exports.loginUser = async (identifier, password) => {
  const value = String(identifier || '').trim();
  const query = value.includes('@') ? { email: value.toLowerCase() } : { phone: value };
  const user = await User.findOne(query).select('+passwordHash +failedLoginAttempts +lockUntil');

  // الحساب مقفول مؤقتاً: نرفض حتى لو كلمة المرور صح
  if (user && isLocked(user)) {
    const e = new Error('Account locked');
    e.code = 'ACCOUNT_LOCKED';
    e.minutesLeft = minutesLeft(user);
    e.userId = user._id;
    throw e;
  }

  const ok = await bcrypt.compare(password, user ? user.passwordHash : DUMMY_HASH);
  if (!user || !ok) {
    const err = new Error('Invalid credentials');
    if (user) {
      // زيادة العداد بشكل atomic عشان محاولات متوازية ما تتخطاش الحد
      const updated = await User.findByIdAndUpdate(user._id, { $inc: { failedLoginAttempts: 1 } }, { new: true }).select('+failedLoginAttempts');
      const decision = decideLock(updated ? updated.failedLoginAttempts : 0);
      if (decision.locked) {
        await User.updateOne({ _id: user._id }, { $set: { lockUntil: decision.lockUntil, failedLoginAttempts: 0 } });
        err.justLocked = true;
        err.userId = user._id;
      }
    }
    throw err;
  }

  // نجاح: نصفّر العداد لو كان فيه فشل سابق أو قفل منتهي
  if ((user.failedLoginAttempts || 0) > 0 || user.lockUntil) {
    await User.updateOne({ _id: user._id }, { $set: { failedLoginAttempts: 0, lockUntil: null } });
  }
  return { user: publicUser(user), token: createToken(user) };
};
