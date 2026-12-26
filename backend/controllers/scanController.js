const Scan = require('../models/Scan');
const { analyzeUrl } = require('../lib/urlAnalyzer');
const { analyzeFile, validateInput } = require('../lib/fileAnalyzer');
const { scanTls } = require('../lib/tlsScanner');
const { normalizeHost } = require('../lib/ssrfGuard');
const { safeBrowsing, virusTotalHash } = require('../lib/reputation');
const { audit } = require('../lib/audit');

const MAX_URL = 2048;
const MAX_FILE_NAME = 255;

// المدخلات لازم تكون نصوص (object مبعوت من برّه كان هيكسر .includes ويرجّع 500)
const isText = (v, max) => typeof v === 'string' && v.trim().length > 0 && v.length <= max;

// 1. فحص الروابط: تحليل استدلالي (بدون زيارة الرابط) + Google Safe Browsing لو المفتاح متاح
const LEVEL_AR = { high: 'خطر مرتفع', suspicious: 'مشبوه', low: 'لا توجد مؤشرات قوية' };
const summarize = (head, findings) =>
  [head, ...findings.filter(f => f.points > 0 || f.severity === 'info').map(f => f.message)].join(' • ').slice(0, 480);

exports.scanUrl = async (req, res) => {
  try {
    const url = req.body.url;
    if (!isText(url, MAX_URL)) return res.status(400).json({ message: 'الرجاء إدخال رابط صحيح' });

    const analysis = analyzeUrl(url);
    const sb = await safeBrowsing(/^[a-z][a-z0-9+.-]*:\/\//i.test(url.trim()) ? url.trim() : 'http://' + url.trim());
    let riskScore = analysis.riskScore;
    const findings = [...analysis.findings];
    if (sb.matched) { riskScore = 100; findings.unshift({ points: 100, severity: 'high', message: `Google Safe Browsing: الرابط مُبلَّغ عنه (${sb.types.join(', ')})` }); }
    findings.push({ points: 0, severity: 'info', message: sb.configured ? (sb.error ? 'تعذر الاتصال بـ Safe Browsing' : 'فُحص عبر Google Safe Browsing') : 'Safe Browsing غير مفعّل (فحص استدلالي فقط)' });

    const level = riskScore >= 60 ? 'high' : riskScore >= 30 ? 'suspicious' : 'low';
    const result = summarize(`${LEVEL_AR[level]} (${riskScore}/100)`, findings);
    const newScan = await Scan.create({ user: req.user._id, type: 'url', target: url.trim(), result, riskScore });
    audit(req, 'scan_url', { details: `${riskScore} ${url.trim().slice(0, 200)}`, severity: riskScore >= 60 ? 'warning' : 'info' });
    res.status(200).json({ status: 'success', data: newScan, details: findings });
  } catch (error) {
    res.status(500).json({ message: 'حدث خطأ أثناء الفحص' });
  }
};

// 3. فحص الملفات: الملف نفسه ما بيترفعش. المتصفح بيبعت الاسم والحجم وSHA-256 وأول بايتات
exports.scanFile = async (req, res) => {
  try {
    const { fileName, fileSize, sha256, headHex } = req.body;
    const bad = validateInput({ fileName, fileSize, sha256, headHex });
    if (bad) return res.status(400).json({ message: bad });

    const analysis = analyzeFile({ fileName, fileSize, sha256, headHex });
    const vt = await virusTotalHash(analysis.sha256);
    let riskScore = analysis.riskScore;
    const findings = [...analysis.findings];
    if (vt.known && (vt.malicious > 0)) { riskScore = 100; findings.unshift({ points: 100, severity: 'high', message: `VirusTotal: ${vt.malicious} محرك صنّفه خبيثاً` }); }
    else if (vt.known) findings.push({ points: 0, severity: 'info', message: `VirusTotal: معروف ولم يصنَّف خبيثاً (${vt.harmless} نظيف)` });
    else if (vt.configured && !vt.error && analysis.sha256) findings.push({ points: 0, severity: 'info', message: 'VirusTotal: الملف غير معروف لديهم (مش معناها إنه سليم)' });
    if (analysis.sha256) findings.push({ points: 0, severity: 'info', message: `SHA-256: ${analysis.sha256}` });

    const level = riskScore >= 60 ? 'high' : riskScore >= 30 ? 'suspicious' : 'low';
    const result = summarize(`${LEVEL_AR[level]} (${riskScore}/100)`, findings.filter(f => !f.message.startsWith('SHA-256')));
    const newScan = await Scan.create({ user: req.user._id, type: 'file', target: fileName.trim(), result, riskScore });
    audit(req, 'scan_file', { details: `${riskScore} ${fileName.trim().slice(0, 200)}`, severity: riskScore >= 60 ? 'warning' : 'info' });
    res.status(200).json({ status: 'success', data: newScan, details: findings });
  } catch (error) {
    res.status(500).json({ message: 'حدث خطأ أثناء الفحص' });
  }
};

// فحص SSL/TLS: اتصال حقيقي بالدومين على 443 (مع حماية SSRF)
exports.scanSsl = async (req, res) => {
  try {
    const host = normalizeHost(req.body.host);
    if (!host) return res.status(400).json({ message: 'اكتب اسم دومين صحيح (بدون IP)' });
    let out;
    try { out = await scanTls(host); }
    catch (e) {
      if (e.code === 'SSRF_BLOCKED') { audit(req, 'ssrf_blocked', { details: host, severity: 'warning' }); return res.status(400).json({ message: e.message }); }
      return res.status(502).json({ message: 'تعذر الاتصال بالدومين على المنفذ 443 (الدومين غير موجود أو لا يدعم HTTPS)' });
    }
    const level = out.riskScore >= 60 ? 'high' : out.riskScore >= 30 ? 'suspicious' : 'low';
    const s = out.summary;
    const head = `${LEVEL_AR[level]} (${out.riskScore}/100) — ${s.protocol || '?'} • ينتهي بعد ${s.daysLeft ?? '?'} يوم • المُصدِر: ${s.issuer}`;
    const result = summarize(head, out.findings);
    const newScan = await Scan.create({ user: req.user._id, type: 'ssl', target: host, result, riskScore: out.riskScore });
    audit(req, 'scan_ssl', { details: `${out.riskScore} ${host}` });
    res.status(200).json({ status: 'success', data: newScan, details: out.findings, summary: s });
  } catch (error) {
    res.status(500).json({ message: 'حدث خطأ أثناء الفحص' });
  }
};

// 4. جلب سجل الفحوصات
exports.getHistory = async (req, res) => {
  try {
    const scans = await Scan.find({ user: req.user._id }).sort('-createdAt').limit(100);
    res.status(200).json({ status: 'success', data: scans });
  } catch (error) {
    res.status(500).json({ message: 'حدث خطأ في جلب السجل' });
  }
};
