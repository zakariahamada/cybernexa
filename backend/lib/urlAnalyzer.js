'use strict';
// تحليل الروابط بقواعد استدلالية (Heuristics) بدون زيارة الرابط إطلاقاً (لا SSRF).
// ملحوظة: ده مش بديل لقواعد بيانات التصيد؛ لذلك في تكامل اختياري مع Google Safe Browsing.

const BRANDS = {
  paypal: ['paypal.com'], google: ['google.com', 'google.com.eg'], microsoft: ['microsoft.com', 'live.com', 'office.com'],
  apple: ['apple.com', 'icloud.com'], amazon: ['amazon.com', 'amazon.eg'], facebook: ['facebook.com', 'fb.com'],
  instagram: ['instagram.com'], netflix: ['netflix.com'], binance: ['binance.com'], whatsapp: ['whatsapp.com'],
  linkedin: ['linkedin.com'], github: ['github.com'], dropbox: ['dropbox.com'], telegram: ['telegram.org', 't.me']
};
const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 'tiny.cc', 'rb.gy']);
const RISKY_TLDS = new Set(['zip', 'mov', 'top', 'xyz', 'click', 'country', 'gq', 'tk', 'ml', 'cf', 'ga', 'work', 'support', 'rest', 'loan', 'monster', 'cfd', 'sbs']);
const SLD = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac']);
const KEYWORDS = ['login', 'signin', 'verify', 'secure', 'account', 'update', 'confirm', 'wallet', 'password', 'billing', 'suspend', 'unlock'];

function registrable(host) {
  const p = host.split('.');
  if (p.length <= 2) return host;
  const tld = p[p.length - 1];
  return (tld.length === 2 && SLD.has(p[p.length - 2])) ? p.slice(-3).join('.') : p.slice(-2).join('.');
}

function distance(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++)
    dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return dp[a.length][b.length];
}
const deLeet = (s) => s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/\$/g, 's');

function analyzeUrl(raw) {
  const findings = [];
  const add = (points, severity, message) => findings.push({ points, severity, message });
  let input = String(raw).trim();
  const hasScheme = /^[a-z][a-z0-9+.-]*:/i.test(input) && !/^[^/]+:\d+(\/|$)/.test(input);
  if (!hasScheme) input = 'http://' + input;

  let u;
  try { u = new URL(input); } catch (_) { return { riskScore: 60, level: 'suspicious', findings: [{ points: 60, severity: 'high', message: 'الرابط غير صالح الصياغة' }] }; }

  if (u.protocol !== 'http:' && u.protocol !== 'https:') add(90, 'high', `بروتوكول خطير (${u.protocol})`);
  else if (u.protocol === 'http:' && hasScheme) add(10, 'low', 'الرابط غير مشفر (HTTP)');
  if (u.username || u.password) add(30, 'high', 'الرابط يحتوي بيانات دخول (user@) وده أسلوب شائع لإخفاء الوجهة الحقيقية');

  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[');
  if (isIp) add(30, 'high', 'الرابط يستخدم عنوان IP بدل اسم دومين');

  if (host && !isIp) {
    const reg = registrable(host);
    const labels = host.split('.');
    const tld = labels[labels.length - 1];
    if (labels.some(l => l.startsWith('xn--'))) add(25, 'high', 'دومين بحروف دولية (Punycode) قد يكون تقليداً بصرياً لموقع معروف');
    if (labels.length - reg.split('.').length >= 3) add(15, 'medium', 'عدد كبير من النطاقات الفرعية');
    if (RISKY_TLDS.has(tld)) add(15, 'medium', `امتداد دومين شائع في الاستخدام السيئ (.${tld})`);
    if (SHORTENERS.has(reg)) add(20, 'medium', 'رابط مختصر يخفي الوجهة الحقيقية');
    if ((host.match(/-/g) || []).length >= 3) add(10, 'medium', 'دومين فيه شرطات كثيرة');

    const isOfficial = Object.values(BRANDS).some(o => o.some(d => host === d || host.endsWith('.' + d)));
    let brandHit = false;
    const regLabel = reg.split('.')[0];
    for (const [brand, official] of Object.entries(BRANDS)) {
      if (official.includes(reg) || official.some(o => host.endsWith('.' + o))) continue;
      const norm = deLeet(host.replace(/\.[a-z]{2,}$/, ''));
      const typo = regLabel.length >= 5 && brand.length >= 5 && distance(deLeet(regLabel), brand) <= 1 && regLabel !== brand;
      if (norm.includes(brand) || typo) { add(40, 'high', `يحاكي اسم علامة معروفة (${brand}) وليس دومينها الرسمي`); brandHit = true; break; }
    }
    const text = (host + u.pathname).toLowerCase();
    const kws = KEYWORDS.filter(k => text.includes(k));
    if (kws.length && !isOfficial) add(brandHit ? 15 : 8 + Math.min(kws.length, 3) * 2, 'low', `كلمات شائعة في صفحات التصيد: ${kws.slice(0, 4).join('، ')}`);
  }
  if (input.length > 200) add(10, 'low', 'رابط طويل جداً');
  else if (input.length > 100) add(5, 'low', 'رابط طويل');
  if (/%[0-9a-f]{2}/i.test(u.pathname) && (u.pathname.match(/%[0-9a-f]{2}/gi) || []).length > 6) add(8, 'low', 'ترميز مفرط في المسار');

  const riskScore = Math.min(100, findings.reduce((s, f) => s + f.points, 0));
  const level = riskScore >= 60 ? 'high' : riskScore >= 30 ? 'suspicious' : 'low';
  return { riskScore, level, host, findings };
}

module.exports = { analyzeUrl, registrable, distance };
