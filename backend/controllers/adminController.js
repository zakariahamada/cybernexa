const mongoose = require('mongoose');
const User = require('../models/User');
const Scan = require('../models/Scan');
const AuditLog = require('../models/AuditLog');
const { audit } = require('../lib/audit');
const Ticket = require('../models/Ticket');

exports.getStats = async (req, res) => {
  try {
    const totalUsers = await User.countDocuments();
    const totalScans = await Scan.countDocuments();
    // التهديدات = روابط وملفات خطرة فقط (نفس حد الواجهة > 50)
    // فحوصات كلمات المرور الضعيفة مش "تهديدات مكتشفة" وكانت بتنفخ الرقم
    const threatsDetected = await Scan.countDocuments({
      type: { $in: ['url', 'file'] },
      riskScore: { $gt: 50 }
    });
    res.status(200).json({ status: 'success', data: { totalUsers, totalScans, threatsDetected } });
  } catch (error) { res.status(500).json({ message: 'حدث خطأ' }); }
};

exports.getAllUsers = async (req, res) => {
  try {
    const users = await User.find().select('-passwordHash').sort('-createdAt');
    res.status(200).json({ status: 'success', data: users });
  } catch (error) { res.status(500).json({ message: 'حدث خطأ' }); }
};

exports.deleteUser = async (req, res) => {
  try {
    const { id } = req.params;

    // id غلط كان بيرمي CastError ويرجّع 500
    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ status: 'error', message: 'معرّف المستخدم غير صحيح' });
    }
    // المدير ما يحذفش نفسه
    if (String(req.user._id) === String(id)) {
      return res.status(400).json({ status: 'error', message: 'لا يمكنك حذف حسابك الخاص' });
    }

    const target = await User.findById(id);
    if (!target) {
      return res.status(404).json({ status: 'error', message: 'المستخدم غير موجود' });
    }
    // الواجهة بتخفي زرار الحذف عن المديرين، لكن الحماية الحقيقية هنا
    if (target.role === 'admin') {
      return res.status(403).json({ status: 'error', message: 'لا يمكن حذف حساب مدير' });
    }

    await target.deleteOne();

    audit(req, 'user_deleted', { details: String(id), severity: 'warning' });

    res.status(200).json({ status: 'success', message: 'تم حذف المستخدم' });
  } catch (error) { res.status(500).json({ message: 'حدث خطأ' }); }
};

exports.getSuspiciousLogins = async (req, res) => {
  try {
    const failedLogins = await AuditLog.find({ action: 'login_failed' }).sort('-createdAt').limit(50);
    res.status(200).json({ status: 'success', data: failedLogins });
  } catch (error) { res.status(500).json({ message: 'حدث خطأ' }); }
};

// سجل التدقيق (Audit Logs) للمدير: فلترة بالإجراء/الخطورة + حد أقصى
exports.getAuditLogs = async (req, res) => {
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), 200);
    const filter = {};
    if (typeof req.query.action === 'string' && /^[a-z_]{1,80}$/.test(req.query.action)) filter.action = req.query.action;
    if (['info', 'warning', 'critical'].includes(req.query.severity)) filter.severity = req.query.severity;
    const data = await AuditLog.find(filter).populate('user', 'name email').sort('-createdAt').limit(limit).lean();
    res.status(200).json({ status: 'success', data });
  } catch (error) { res.status(500).json({ message: 'حدث خطأ' }); }
};

// ملخص SOC آخر 24 ساعة (أرقام حقيقية من قاعدة البيانات)
exports.getSocSummary = async (_req, res) => {
  try {
    const since = new Date(Date.now() - 24 * 3600 * 1000);
    const [failedLogins24h, warnings24h, openTickets] = await Promise.all([
      AuditLog.countDocuments({ action: 'login_failed', createdAt: { $gte: since } }),
      AuditLog.countDocuments({ severity: { $in: ['warning', 'critical'] }, createdAt: { $gte: since } }),
      Ticket.countDocuments({ status: 'open' })
    ]);
    res.status(200).json({ status: 'success', data: { failedLogins24h, warnings24h, openTickets } });
  } catch (error) { res.status(500).json({ message: 'حدث خطأ' }); }
};
