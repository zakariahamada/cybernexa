const ThreatIntel = require('../models/ThreatIntel');
const { syncIntel } = require('../lib/intelSync');
const { audit } = require('../lib/audit');

exports.getFeed = async (_req, res) => {
  try {
    const data = await ThreatIntel.find({ isSample: { $ne: true } }).sort({ publishedAt: -1 }).limit(100).lean();
    return res.json({ status: 'success', data });
  } catch (_) { return res.status(500).json({ status: 'error', message: 'تعذر تحميل معلومات التهديدات' }); }
};

// مزامنة يدوية للمدير من CISA KEV
exports.sync = async (req, res) => {
  try {
    const r = await syncIntel(ThreatIntel);
    audit(req, 'intel_sync', { details: JSON.stringify(r) });
    return res.json({ status: 'success', data: r });
  } catch (e) { return res.status(502).json({ status: 'error', message: 'تعذرت المزامنة: ' + e.message }); }
};
