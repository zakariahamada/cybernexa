const mongoose = require('mongoose');
const threatIntelSchema = new mongoose.Schema({
  externalId: { type: String, unique: true, sparse: true, maxlength: 60 },
  source: { type: String, default: 'manual', maxlength: 60 },
  title: { type: String, required: true, trim: true, maxlength: 180 },
  description: { type: String, required: true, trim: true, maxlength: 3000 },
  severity: { type: String, enum: ['High', 'Medium', 'Low'], default: 'Low' },
  sourceUrl: { type: String, default: '' },
  publishedAt: { type: Date, default: Date.now },
  isSample: { type: Boolean, default: false }
}, { timestamps: true, versionKey: false });
threatIntelSchema.index({ publishedAt: -1 });
module.exports = mongoose.model('ThreatIntel', threatIntelSchema);
