const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const Joi = require('joi');
const User = require('../models/User');
const mailer = require('../lib/mailer');
const { audit } = require('../lib/audit');

const sha = t => crypto.createHash('sha256').update(String(t || '')).digest('hex');
const reply = (res, code, message) => res.status(code).json({ status: code < 400 ? 'success' : 'error', message });
const off = res => reply(res, 503, 'خدمة البريد غير مفعّلة حالياً');

async function issue(user, kind, minutes, subject) {
  const token = crypto.randomBytes(32).toString('hex');
  await User.updateOne({ _id: user._id }, { [`${kind}Hash`]: sha(token), [`${kind}Expires`]: new Date(Date.now() + minutes * 60000) });
  await mailer.sendLink(user.email, subject, 'reset.html', `${kind}=${token}`);
}
const fail = (res, err) => { console.error('Recovery failed:', err.message); reply(res, 500, 'تعذر تنفيذ الطلب'); };

exports.forgot = async (req, res) => {
  if (!mailer.enabled()) return off(res);
  // نفس الرد دايماً عشان ما نكشفش الحسابات المسجلة
  reply(res, 200, 'لو البريد مسجل عندنا هيوصلك رابط خلال دقايق');
  try {
    const user = await User.findOne({ email: String(req.body.email || '').trim().toLowerCase() });
    if (user && user.email) await issue(user, 'reset', 30, 'إعادة تعيين كلمة المرور');
  } catch (err) { console.error('Forgot failed:', err.message); }
};

exports.reset = async (req, res) => {
  try {
    const { error } = Joi.string().min(8).max(72).required().validate(req.body.password);
    if (error) return reply(res, 400, 'كلمة المرور لازم تكون من 8 إلى 72 حرف');
    const user = await User.findOneAndUpdate(
      { resetHash: sha(req.body.token), resetExpires: { $gt: new Date() } },
      { $set: { passwordHash: await bcrypt.hash(req.body.password, 12), failedLoginAttempts: 0, lockUntil: null, emailVerified: true },
        $unset: { resetHash: 1, resetExpires: 1 }, $inc: { tokenVersion: 1 } });
    if (!user) return reply(res, 400, 'الرابط غير صالح أو انتهت صلاحيته');
    audit(req, 'password_reset', { user: user._id });
    reply(res, 200, 'تم تغيير كلمة المرور، سجّل الدخول');
  } catch (err) { fail(res, err); }
};

exports.sendVerification = async (req, res) => {
  if (!mailer.enabled()) return off(res);
  try {
    if (!req.user.email) return reply(res, 400, 'الحساب مفيهوش بريد');
    if (req.user.emailVerified) return reply(res, 200, 'البريد مفعّل بالفعل');
    await issue(req.user, 'verify', 1440, 'تفعيل البريد');
    reply(res, 200, 'بعتنالك رابط التفعيل');
  } catch (err) { fail(res, err); }
};

exports.verify = async (req, res) => {
  try {
    const user = await User.findOneAndUpdate(
      { verifyHash: sha(req.body.token), verifyExpires: { $gt: new Date() } },
      { $set: { emailVerified: true }, $unset: { verifyHash: 1, verifyExpires: 1 } });
    if (!user) return reply(res, 400, 'الرابط غير صالح أو انتهت صلاحيته');
    reply(res, 200, 'تم تفعيل البريد');
  } catch (err) { fail(res, err); }
};

exports.afterRegister = user => {
  if (mailer.enabled() && user.email) issue(user, 'verify', 1440, 'تفعيل البريد').catch(e => console.error('Verify mail:', e.message));
};
