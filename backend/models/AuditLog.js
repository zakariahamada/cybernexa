const mongoose = require('mongoose');
const auditLogSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
  action: { type: String, required: true, maxlength: 80, index: true },
  severity: { type: String, enum: ['info', 'warning', 'critical'], default: 'info' },
  ipAddress: { type: String, maxlength: 80 },
  userAgent: { type: String, maxlength: 500 },
  details: { type: String, maxlength: 1000 }
}, { timestamps: true, versionKey: false });
auditLogSchema.index({ createdAt: -1 });
module.exports = mongoose.model('AuditLog', auditLogSchema);
