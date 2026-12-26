'use strict';
// تحليل ملف بدون رفعه: المتصفح يحسب SHA-256 ويرسل أول بايتات (magic bytes) واسم الملف وحجمه فقط.
const EXEC_EXT = new Set(['exe', 'dll', 'scr', 'com', 'pif', 'msi', 'bat', 'cmd', 'vbs', 'vbe', 'ps1', 'jse', 'wsf', 'hta', 'jar', 'lnk', 'reg', 'apk', 'sh', 'cpl', 'msc']);
const MACRO_EXT = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xlam']);
const SCRIPT_EXT = new Set(['js', 'py', 'php', 'pl', 'rb']);
const ARCHIVE_EXT = new Set(['zip', 'rar', '7z', 'iso', 'img', 'gz', 'tar']);
const DOC_EXT = new Set(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'rtf', 'jpg', 'jpeg', 'png', 'gif']);

const MAGIC = [
  ['4d5a', 'exec', 'ملف تنفيذي ويندوز (PE)'], ['7f454c46', 'exec', 'ملف تنفيذي لينكس (ELF)'],
  ['cafebabe', 'exec', 'Java class / Mach-O'], ['2321', 'script', 'سكربت (shebang)'],
  ['25504446', 'pdf', 'PDF'], ['ffd8ff', 'image', 'JPEG'], ['89504e47', 'image', 'PNG'], ['47494638', 'image', 'GIF'],
  ['504b0304', 'zip', 'ZIP/OOXML/JAR'], ['d0cf11e0', 'ole', 'مستند Office قديم (OLE)'],
  ['52617221', 'archive', 'RAR'], ['377abcaf', 'archive', '7-Zip'], ['1f8b', 'archive', 'GZIP']
];

function detectMagic(headHex) {
  const h = (headHex || '').toLowerCase();
  for (const [sig, kind, label] of MAGIC) if (h.startsWith(sig)) return { kind, label };
  return null;
}

function validateInput({ fileName, fileSize, sha256, headHex }) {
  if (typeof fileName !== 'string' || !fileName.trim() || fileName.length > 255) return 'اسم الملف غير صحيح';
  if (sha256 !== undefined && !/^[a-f0-9]{64}$/i.test(sha256)) return 'قيمة SHA-256 غير صحيحة';
  if (headHex !== undefined && !/^[a-f0-9]{0,64}$/i.test(headHex)) return 'بيانات رأس الملف غير صحيحة';
  if (fileSize !== undefined && (!Number.isFinite(Number(fileSize)) || Number(fileSize) < 0)) return 'حجم الملف غير صحيح';
  return null;
}

function analyzeFile({ fileName, fileSize, sha256, headHex }) {
  const findings = [];
  const add = (points, severity, message) => findings.push({ points, severity, message });
  const name = fileName.trim();
  const parts = name.toLowerCase().split('.');
  const ext = parts.length > 1 ? parts[parts.length - 1] : '';
  const inner = parts.length > 2 ? parts[parts.length - 2] : '';

  if (/[\u202e\u202d\u200e\u200f]/.test(name)) add(60, 'high', 'الاسم يحتوي أحرف تغيير اتجاه (تُستخدم لإخفاء الامتداد الحقيقي)');
  if (EXEC_EXT.has(ext)) add(70, 'high', `امتداد قابل للتنفيذ (.${ext})`);
  else if (MACRO_EXT.has(ext)) add(40, 'medium', `مستند يدعم الماكرو (.${ext})`);
  else if (SCRIPT_EXT.has(ext)) add(30, 'medium', `ملف سكربت (.${ext})`);
  else if (ARCHIVE_EXT.has(ext)) add(10, 'low', 'ملف مضغوط: محتواه غير مفحوص');
  if (inner && (DOC_EXT.has(inner)) && (EXEC_EXT.has(ext) || SCRIPT_EXT.has(ext))) add(30, 'high', `امتداد مزدوج مضلل (.${inner}.${ext})`);

  const magic = detectMagic(headHex);
  if (headHex) {
    if (!magic) add(0, 'info', 'نوع المحتوى الحقيقي غير معروف من التوقيع');
    else {
      if (magic.kind === 'exec' && !EXEC_EXT.has(ext)) add(80, 'high', `المحتوى الحقيقي ${magic.label} لكن الامتداد (.${ext || 'بدون'}) يوحي بغير ذلك`);
      if (magic.kind === 'script' && !SCRIPT_EXT.has(ext) && !EXEC_EXT.has(ext)) add(30, 'medium', 'المحتوى سكربت بامتداد مختلف');
      if (magic.kind === 'ole') add(15, 'low', 'صيغة Office قديمة قد تحتوي ماكرو');
      if (magic.kind === 'image' && !['jpg', 'jpeg', 'png', 'gif'].includes(ext)) add(20, 'medium', 'المحتوى صورة بامتداد مختلف');
      if (magic.kind === 'pdf' && ext !== 'pdf') add(20, 'medium', 'المحتوى PDF بامتداد مختلف');
    }
  } else add(0, 'info', 'لم تُرسل بيانات المحتوى: الفحص بالاسم فقط');

  const riskScore = Math.min(100, findings.reduce((s, f) => s + f.points, 0));
  return { riskScore, level: riskScore >= 60 ? 'high' : riskScore >= 30 ? 'suspicious' : 'low', ext, detected: magic && magic.label, sha256: sha256 && sha256.toLowerCase(), findings };
}

module.exports = { analyzeFile, validateInput, detectMagic };
