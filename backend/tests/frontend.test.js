'use strict';
// فحوصات ثابتة للواجهة (بدون متصفح): الملفات المرتبطة موجودة، config.js قبل سكربت الصفحة، CSP موجود، عنوان الـ API HTTPS.
// ⚠️ ده مش بديل لتجربة الواجهة في متصفح حقيقي.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..', '..');
const pages = fs.readdirSync(root).filter(f => f.endsWith('.html'));
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const API_PAGES = ['login.html', 'register.html', 'dashboard.html', 'admin.html', 'soc.html', 'tickets.html', 'threat-intel.html'];

test('الواجهة: كل ملفات js/css المحلية المرتبطة موجودة', () => {
  assert.ok(pages.length >= 8, 'الصفحات الأساسية موجودة');
  for (const page of pages) {
    const html = read(page);
    for (const m of html.matchAll(/(?:src|href)="([^"#?]+\.(?:js|css))"/g)) {
      if (/^https?:\/\//i.test(m[1])) continue;
      assert.ok(fs.existsSync(path.join(root, m[1])), `${page} يشير لملف مفقود: ${m[1]}`);
    }
  }
});

test('الواجهة: config.js يتحمل قبل سكربت كل صفحة بتكلم الـ API', () => {
  for (const page of API_PAGES) {
    const html = read(page);
    const cfg = html.indexOf('js/config.js');
    const own = html.search(/src="js\/(?!config\.js)[a-z-]+\.js"/);
    assert.ok(cfg !== -1, `${page}: config.js غير مضاف`);
    assert.ok(own === -1 || cfg < own, `${page}: config.js لازم يسبق سكربت الصفحة`);
  }
});

test('الواجهة: CSP موجود على صفحات الـ API ويمنع السكربتات الخارجية', () => {
  for (const page of API_PAGES) {
    const m = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(read(page));
    assert.ok(m, `${page}: CSP غير موجود`);
    assert.match(m[1], /object-src 'none'/);
    assert.match(m[1], /base-uri 'none'/);
    const scriptSrc = /script-src ([^;]+)/.exec(m[1])[1];
    assert.ok(!/https?:/.test(scriptSrc), `${page}: script-src لا يجب أن يسمح بدومينات خارجية`);
    assert.ok(!scriptSrc.includes("'unsafe-eval'"), `${page}: ممنوع unsafe-eval`);
  }
});

test('الواجهة: عنوان الـ API في config.js يستخدم HTTPS وبدون أسرار', () => {
  const cfg = fs.readFileSync(path.join(root, 'js', 'config.js'), 'utf8');
  const m = /CYBERNEXA_API_BASE\s*=\s*'([^']+)'/.exec(cfg);
  assert.ok(m, 'CYBERNEXA_API_BASE غير معرف');
  assert.ok(m[1] === '/api' || m[1].startsWith('https://') || /^http:\/\/(localhost|127\.0\.0\.1)/.test(m[1]), 'لازم HTTPS (أو localhost للتطوير)');
  assert.ok(!/key|secret|token|password/i.test(cfg.replace(/X-Requested-With/g, '')), 'config.js لا يجب أن يحتوي أسرار');
});

test('الواجهة: لا استخدام eval أو document.write في سكربتات الواجهة', () => {
  const dir = path.join(root, 'js');
  for (const f of fs.readdirSync(dir).filter(x => x.endsWith('.js'))) {
    const code = fs.readFileSync(path.join(dir, f), 'utf8');
    assert.ok(!/\beval\s*\(|new Function\s*\(|document\.write\s*\(/.test(code), `${f}: استخدام خطير`);
  }
});
