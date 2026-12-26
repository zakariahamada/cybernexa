const mongoose = require('mongoose');
const Ticket = require('../models/Ticket');
const { audit } = require('../lib/audit');

exports.createTicket = async (req, res) => {
  try {
    const subject = typeof req.body.subject === 'string' ? req.body.subject.trim() : '';
    const message = typeof req.body.message === 'string' ? req.body.message.trim() : '';
    if (subject.length < 3 || subject.length > 120 || message.length < 5 || message.length > 5000) {
      return res.status(400).json({ status: 'error', message: 'تحقق من موضوع التذكرة وتفاصيلها' });
    }
    const ticket = await Ticket.create({ user: req.user._id, subject, message });
    audit(req, 'ticket_created', { details: String(ticket._id) });
    return res.status(201).json({ status: 'success', data: ticket });
  } catch (_) { return res.status(500).json({ status: 'error', message: 'تعذر إنشاء التذكرة' }); }
};

exports.getMyTickets = async (req, res) => {
  try {
    const data = await Ticket.find({ user: req.user._id }).sort({ createdAt: -1 }).limit(100).lean();
    return res.json({ status: 'success', data });
  } catch (_) { return res.status(500).json({ status: 'error', message: 'تعذر تحميل التذاكر' }); }
};

exports.getAllTickets = async (_req, res) => {
  try {
    const data = await Ticket.find().populate('user', 'name email').sort({ createdAt: -1 }).limit(300).lean();
    return res.json({ status: 'success', data });
  } catch (_) { return res.status(500).json({ status: 'error', message: 'تعذر تحميل التذاكر' }); }
};

exports.replyTicket = async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(400).json({ status: 'error', message: 'معرّف التذكرة غير صحيح' });
    const adminReply = typeof req.body.adminReply === 'string' ? req.body.adminReply.trim() : '';
    if (!adminReply || adminReply.length > 5000) return res.status(400).json({ status: 'error', message: 'اكتب ردًا صحيحًا' });
    const ticket = await Ticket.findByIdAndUpdate(req.params.id, {
      $set: { adminReply, status: 'closed', repliedBy: req.user._id, repliedAt: new Date() }
    }, { new: true, runValidators: true });
    if (!ticket) return res.status(404).json({ status: 'error', message: 'التذكرة غير موجودة' });
    audit(req, 'ticket_replied', { details: String(ticket._id) });
    return res.json({ status: 'success', data: ticket });
  } catch (_) { return res.status(500).json({ status: 'error', message: 'تعذر إرسال الرد' }); }
};
