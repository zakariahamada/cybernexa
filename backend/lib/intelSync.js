'use strict';
// مصدر حقيقي: كتالوج CISA Known Exploited Vulnerabilities (مجاني وعام وبدون مفتاح)
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const MAX_BYTES = 8 * 1024 * 1024;

function parseKev(json, limit = 200) {
  if (!json || !Array.isArray(json.vulnerabilities)) throw new Error('شكل بيانات CISA KEV غير متوقع');
  return json.vulnerabilities
    .filter(v => v && /^CVE-\d{4}-\d{4,}$/.test(v.cveID || ''))
    .sort((a, b) => String(b.dateAdded).localeCompare(String(a.dateAdded)))
    .slice(0, limit)
    .map(v => ({
      externalId: v.cveID,
      source: 'CISA KEV',
      title: `${v.cveID} — ${v.vulnerabilityName || v.product || ''}`.slice(0, 180),
      description: [`${v.vendorProject || ''} ${v.product || ''}: ${v.shortDescription || ''}`.trim(),
        v.requiredAction ? `الإجراء المطلوب: ${v.requiredAction}` : '',
        v.dueDate ? `الموعد النهائي (CISA): ${v.dueDate}` : ''].filter(Boolean).join('\n').slice(0, 3000),
      severity: v.knownRansomwareCampaignUse === 'Known' ? 'High' : 'Medium',
      sourceUrl: `https://nvd.nist.gov/vuln/detail/${v.cveID}`,
      publishedAt: new Date(v.dateAdded),
      isSample: false
    }))
    .filter(d => !Number.isNaN(d.publishedAt.getTime()));
}

async function fetchKev(fetchImpl = fetch) {
  const r = await fetchImpl(KEV_URL, { signal: AbortSignal.timeout(20000), headers: { Accept: 'application/json' } });
  if (!r.ok) throw new Error(`CISA رجّع ${r.status}`);
  const text = await r.text();
  if (text.length > MAX_BYTES) throw new Error('حجم الرد أكبر من المسموح');
  return JSON.parse(text);
}

async function syncIntel(ThreatIntel, fetchImpl) {
  const docs = parseKev(await fetchKev(fetchImpl));
  if (!docs.length) return { upserted: 0 };
  const res = await ThreatIntel.bulkWrite(docs.map(d => ({
    updateOne: { filter: { externalId: d.externalId }, update: { $set: d }, upsert: true }
  })), { ordered: false });
  return { upserted: res.upsertedCount || 0, modified: res.modifiedCount || 0, total: docs.length };
}

module.exports = { parseKev, fetchKev, syncIntel, KEV_URL };
