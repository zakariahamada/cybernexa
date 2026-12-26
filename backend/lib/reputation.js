'use strict';
// تكاملات اختيارية بمصادر سمعة حقيقية. بتشتغل فقط لو مفاتيح API متحطة في متغيرات البيئة.
// مهم: بنبعت للمزوّد الرابط/الهاش فقط، ومابنزورش الرابط من السيرفر عندنا (لا SSRF).
const TIMEOUT = 6000;

async function safeBrowsing(url) {
  const key = process.env.GOOGLE_SAFE_BROWSING_KEY;
  if (!key) return { configured: false };
  try {
    const r = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(key)}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: AbortSignal.timeout(TIMEOUT),
      body: JSON.stringify({
        client: { clientId: 'cybernexa', clientVersion: '1.0' },
        threatInfo: {
          threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
          platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: [{ url }]
        }
      })
    });
    if (!r.ok) return { configured: true, error: true };
    const j = await r.json();
    const types = (j.matches || []).map(m => m.threatType);
    return { configured: true, matched: types.length > 0, types };
  } catch (_) { return { configured: true, error: true }; }
}

async function virusTotalHash(sha256) {
  const key = process.env.VIRUSTOTAL_API_KEY;
  if (!key || !sha256) return { configured: !!key };
  try {
    const r = await fetch(`https://www.virustotal.com/api/v3/files/${encodeURIComponent(sha256)}`, { headers: { 'x-apikey': key }, signal: AbortSignal.timeout(TIMEOUT) });
    if (r.status === 404) return { configured: true, known: false };
    if (!r.ok) return { configured: true, error: true };
    const s = (await r.json()).data.attributes.last_analysis_stats || {};
    return { configured: true, known: true, malicious: s.malicious || 0, suspicious: s.suspicious || 0, harmless: s.harmless || 0 };
  } catch (_) { return { configured: true, error: true }; }
}

module.exports = { safeBrowsing, virusTotalHash };
