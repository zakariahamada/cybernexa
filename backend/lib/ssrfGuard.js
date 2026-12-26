'use strict';
// حماية SSRF: نمنع أي اتصال صادر من السيرفر إلى عناوين داخلية/محجوزة
const net = require('net');
const dns = require('dns').promises;

const blocked = new net.BlockList();
[
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0', 4], ['240.0.0.0', 4]
].forEach(([ip, p]) => blocked.addSubnet(ip, p, 'ipv4'));
[['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8], ['2001:db8::', 32], ['64:ff9b::', 96], ['2001:10::', 28]]
  .forEach(([ip, p]) => blocked.addSubnet(ip, p, 'ipv6'));

function isPrivateIp(ip) {
  const v = net.isIP(ip);
  if (!v) return true; // أي شيء مش IP صالح نعتبره غير آمن
  if (v === 6) {
    // IPv4-mapped IPv6 may be written in dotted or hexadecimal notation.
    const m = /^::ffff:(?:(\d+\.\d+\.\d+\.\d+)|([0-9a-f]{1,4}):([0-9a-f]{1,4}))$/i.exec(ip);
    if (m) {
      const mapped = m[1] || [parseInt(m[2], 16) >> 8, parseInt(m[2], 16) & 255, parseInt(m[3], 16) >> 8, parseInt(m[3], 16) & 255].join('.');
      return blocked.check(mapped, 'ipv4');
    }
    return blocked.check(ip, 'ipv6');
  }
  return blocked.check(ip, 'ipv4');
}

const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

// يستخرج اسم الدومين من مدخل المستخدم، أو يرجّع null لو غير صالح (IP مباشر مرفوض)
function normalizeHost(input) {
  if (typeof input !== 'string') return null;
  let s = input.trim();
  if (!s || s.length > 300) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
  let u;
  try { u = new URL(s); } catch (_) { return null; }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  if (u.username || u.password) return null;
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  if (net.isIP(host) || host.startsWith('[')) return null;
  return HOST_RE.test(host) ? host : null;
}

// يحل الدومين ويرفض لو أي عنوان داخلي. يرجّع عناوين آمنة فقط (نتصل بالـ IP مباشرة لمنع DNS rebinding)
async function resolveSafe(host, { allowPrivate = false } = {}) {
  const records = await dns.lookup(host, { all: true });
  if (!records.length) throw new Error('تعذر حل اسم الدومين');
  if (!allowPrivate && records.some(r => isPrivateIp(r.address))) {
    const e = new Error('هذا العنوان داخلي/محجوز ولا يمكن فحصه');
    e.code = 'SSRF_BLOCKED';
    throw e;
  }
  return records.map(r => r.address);
}

module.exports = { isPrivateIp, normalizeHost, resolveSafe };
