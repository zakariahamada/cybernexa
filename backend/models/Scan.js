const mongoose = require('mongoose');
const scanSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  type: { type: String, enum: ['url', 'file', 'password', 'ssl'], required: true },
  target: { type: String, required: true, maxlength: 2048 },
  result: { type: String, required: true, maxlength: 500 },
  riskScore: { type: Number, required: true, min: 0, max: 100 }
}, { timestamps: true, versionKey: false });
scanSchema.index({ user: 1, createdAt: -1 });
module.exports = mongoose.model('Scan', scanSchema);
