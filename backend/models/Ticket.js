const mongoose = require('mongoose');
const ticketSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  subject: { type: String, required: true, trim: true, maxlength: 120 },
  message: { type: String, required: true, trim: true, maxlength: 5000 },
  adminReply: { type: String, trim: true, maxlength: 5000, default: '' },
  status: { type: String, enum: ['open', 'closed'], default: 'open' },
  repliedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
  repliedAt: { type: Date, default: null }
}, { timestamps: true, versionKey: false });
ticketSchema.index({ user: 1, createdAt: -1 });
module.exports = mongoose.model('Ticket', ticketSchema);
