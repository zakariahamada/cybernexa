const authService = require('../services/authService');
const { registerSchema, loginSchema } = require('../validators/authValidator');
const { audit } = require('../lib/audit');
const User = require('../models/User');

// الموقع على دومين والسيرفر على دومين تاني (Suga) = طلبات cross-site.
// 'strict' كان بيخلي المتصفح يتجاهل الكوكي. في الإنتاج لازم SameSite=None مع Secure.
// ملحوظة: لازم تحط NODE_ENV=production في متغيرات البيئة على Suga.
const isProd = process.env.NODE_ENV === 'production';
const cookieOptions = {
  httpOnly: true,
  secure: isProd,
  sameSite: isProd ? 'none' : 'lax',
  path: '/'
};

// نفس مدة صلاحية التوكن (12 ساعة) في authService.createToken، عشان الكوكي ما يفضلش أطول من التوكن
const SESSION_MS = 12 * 60 * 60 * 1000;

const sendTokenCookie = (res, token) => {
  res.cookie('jwt', token, { ...cookieOptions, maxAge: SESSION_MS });
};


exports.register = async (req, res) => {
  try {
    const { error } = registerSchema.validate(req.body);
    if (error) return res.status(400).json({ status: 'error', message: error.details[0].message });

    const { user, token } = await authService.registerUser(req.body);
    sendTokenCookie(res, token);
    audit(req, 'register', { user: user._id });
    require('./recoveryController').afterRegister(user);
    res.status(201).json({ status: 'success', message: 'تم إنشاء الحساب بنجاح', data: { user } });
  } catch (err) {
    if (err && err.code === 11000) return res.status(409).json({ status: 'error', message: 'هذا الحساب مسجل بالفعل' });
    if (err && err.isJoi) return res.status(400).json({ status: 'error', message: err.message });
    console.error('Registration failed:', err && err.message);
    res.status(500).json({ status: 'error', message: 'تعذر إنشاء الحساب حالياً' });
  }
};

exports.login = async (req, res) => {
  const identifier = String(req.body.email || req.body.phone || '').slice(0, 100);
  try {
    const { error } = loginSchema.validate(req.body);
    if (error) return res.status(400).json({ status: 'error', message: error.details[0].message });

    const { user, token } = await authService.loginUser(req.body.email || req.body.phone, req.body.password);

    await audit(req, 'login_success', { user: user._id });

    sendTokenCookie(res, token);
    res.status(200).json({ status: 'success', message: 'تم تسجيل الدخول', data: { user } });
  } catch (err) {
    if (err && err.code === 'ACCOUNT_LOCKED') {
      await audit(req, 'login_blocked_locked', { user: err.userId, details: identifier, severity: 'warning' });
      return res.status(429).json({ status: 'error', message: `تم إيقاف الدخول مؤقتاً بسبب محاولات فاشلة كثيرة. حاول بعد ${err.minutesLeft} دقيقة تقريباً.` });
    }
    if (err && err.message === 'Invalid credentials') {
      if (err.justLocked) await audit(req, 'account_locked', { user: err.userId, details: identifier, severity: 'critical' });
      await audit(req, 'login_failed', { details: identifier, severity: 'warning' });
      // رسالة واحدة لكل الحالات: ما نقولش هل الحساب موجود ولا كلمة المرور غلط
      return res.status(401).json({ status: 'error', message: 'بيانات الدخول غير صحيحة' });
    }
    console.error('Login failed:', err && err.message);
    return res.status(500).json({ status: 'error', message: 'تعذر تسجيل الدخول حالياً' });
  }
};

exports.getMe = async (req, res) => {
  res.status(200).json({ status: 'success', data: { user: authService.publicUser(req.user) } });
};

exports.logout = async (req, res) => {
  // Revoke all active JWTs for this account, not just the browser cookie.
  await User.updateOne({ _id: req.user._id }, { $inc: { tokenVersion: 1 } });
  audit(req, 'logout');
  // لازم نفس خصائص الكوكي (secure/sameSite) وإلا المتصفح ممكن يتجاهل المسح
  res.clearCookie('jwt', cookieOptions);
  res.status(200).json({ status: 'success', message: 'تم تسجيل الخروج' });
};

// حذف المستخدم لحسابه بنفسه (مع تأكيد كلمة المرور)
exports.deleteMe = async (req, res) => {
  try {
    if (req.user.role === 'admin') return res.status(403).json({ status: 'error', message: 'لا يمكن حذف حساب المدير من هنا' });
    const user = await User.findById(req.user._id).select('+passwordHash');
    const ok = await require('bcryptjs').compare(String(req.body.password || ''), user.passwordHash);
    if (!ok) return res.status(400).json({ status: 'error', message: 'كلمة المرور غير صحيحة' });
    await require('../models/Scan').deleteMany({ user: user._id });
    await require('../models/Ticket').deleteMany({ user: user._id });
    await User.deleteOne({ _id: user._id });
    res.clearCookie('jwt', cookieOptions);
    res.status(200).json({ status: 'success', message: 'تم حذف الحساب' });
  } catch (err) {
    console.error('Account deletion failed:', err && err.message);
    res.status(500).json({ status: 'error', message: 'تعذر حذف الحساب حالياً' });
  }
};
