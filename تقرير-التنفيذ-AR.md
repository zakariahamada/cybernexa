# تقرير تنفيذ CYBERNEXA (المرحلة الثانية)

> **قبل أي شيء — صدق التقرير:** بيئة العمل اللي اتعدّل فيها المشروع **مفيهاش إنترنت ولا MongoDB ولا مكتبات npm متثبتة**.
> يعني **ماقدرتش أشغّل السيرفر الكامل (Express + MongoDB) ولا أجرّب الواجهة في متصفح**. اللي اتجرّب فعلياً موضّح في قسم "الاختبارات" بالظبط، واللي ماتجرّبش مكتوب صراحة. **لا تعتبر المشروع جاهزاً للإنتاج قبل ما تشغّل خطوات "التحقق على جهازك" تحت.**

## 1) ما تم إنجازه

| المهمة | الحالة |
|---|---|
| مراجعة كل الملفات والتوافق | تمت مراجعة الكود بالقراءة؛ لم يتم تشغيل كامل |
| فاحص الروابط / التصيد | **جديد** — تحليل استدلالي حقيقي (بدون زيارة الرابط) + Google Safe Browsing اختياري |
| فحص الملفات بأمان | **جديد** — الملف لا يُرفع؛ المتصفح يحسب SHA-256 وأول بايتات، والسيرفر يكشف التنكر (exe بامتداد صورة، امتداد مزدوج، RTL) + VirusTotal اختياري بالهاش |
| SSL/TLS Scanner | **جديد** — اتصال TLS حقيقي (شهادة، انتهاء، بروتوكول، تطابق الاسم، شفرات، طول المفتاح) مع حماية SSRF |
| Threat Intelligence حقيقي | **جديد** — مزامنة من كتالوج CISA KEV (مصدر رسمي، مجاني، بدون مفتاح) كل 6 ساعات + زر مزامنة للمدير |
| SOC Dashboard | **تعديل** — شلت الأرقام والأحداث العشوائية، وبقت من سجل التدقيق الحقيقي (للمديرين) |
| Tickets | موجود أصلاً؛ أضفت تسجيل Audit |
| Audit Logs | **جديد** — تسجيل (دخول، فشل دخول، تسجيل، خروج، فحوصات، حذف مستخدم، تذاكر، SSRF محظور) + `GET /api/admin/audit-logs` |
| CSRF | **جديد** — هيدر `X-Requested-With: cybernexa` إلزامي + فحص Origin |
| SSRF | **جديد** — حظر العناوين الداخلية، رفض IP المباشر، الاتصال بالـ IP المحلول (ضد DNS rebinding)، ولا يوجد أي مكان يزور رابط المستخدم |
| XSS | الواجهة أصلاً تستخدم `textContent`؛ أضفت هيدرز أمان (CSP/nosniff/X-Frame) على الـ API |
| NoSQL Injection | **جديد** — تنظيف مفاتيح `$` و`.` + Joi + فحوص الأنواع |
| تحسينات أمنية | تثبيت خوارزمية JWT (HS256)، تساوي زمن الدخول (منع كشف الحسابات)، حدود معدل للفحوصات، معالجة أخطاء JSON، `x-powered-by` مخفي |
| اختبارات | 13 اختبار وحدات ناجح + اختبار تكامل مكتوب (يتضمن اختبار إبطال JWT بعد تسجيل الخروج، لكنه لم يُنفَّذ في هذه البيئة) |
| جاهزية النشر | `/health`، إنشاء مدير بسكربت بدون أسرار في الكود، عنوان API في ملف واحد |

## 2) الملفات المضافة
- `backend/app.js` (تجميع التطبيق بدون listen للاختبار)
- `backend/lib/`: `urlAnalyzer.js`, `fileAnalyzer.js`, `tlsScanner.js`, `ssrfGuard.js`, `intelSync.js`, `reputation.js`, `audit.js`
- `backend/middleware/security.js`
- `backend/scripts/createAdmin.js`
- `backend/tests/`: `unit.test.js`, `tls.test.js`, `integration.test.js`
- `js/config.js` (عنوان الـ API + هيدر CSRF)
- هذا التقرير

## 3) الملفات المعدّلة
- `backend/server.js` (فصل التشغيل عن التطبيق، مزامنة التهديدات، فحص JWT_SECRET)
- `backend/package.json`, `backend/.env.example`
- `backend/controllers/`: `scanController.js` (إعادة كتابة الروابط والملفات + SSL), `authController.js`, `adminController.js`, `ticketController.js`, `intelController.js`
- `backend/routes/`: `scanRoutes.js`, `adminRoutes.js`, `intelRoutes.js`
- `backend/middleware/authMiddleware.js`, `backend/services/authService.js`
- `backend/models/`: `AuditLog.js`, `ThreatIntel.js`, `Scan.js`
- الواجهة: `dashboard.html` (حقل اختيار ملف + كارت SSL)، `soc.html` (إزالة الأرقام الوهمية)، و`js/dashboard.js`, `js/soc.js`, `js/auth.js`, `js/admin.js`, `js/tickets.js`, `js/threat-intel.js` + إضافة `<script src="js/config.js">` في كل الصفحات المرتبطة.
- **لم أحذف أي صفحة، ولم أغيّر CSS ولا التصميم.** (الإضافات بنفس الكلاسات الموجودة.)

## 4) الاختبارات

**نجحت فعلياً (نُفّذت هنا):**
- `node --test tests/*.test.js` ← **13 ناجح / 0 فاشل / 1 متخطى**: SSRF (عناوين داخلية، IPv6، IPv4-mapped، رفض localhost)، محلل الروابط (تصيد/سليم/مدخلات غريبة)، محلل الملفات، محلل بيانات CISA KEV، منطق CSRF، تنظيف Injection، **وفاحص TLS على سيرفر TLS محلي حقيقي بشهادة موقّعة ذاتياً**.
- تشغيل متحكمات الفحص (رابط/ملف/SSL/كلمة مرور) مع قاعدة بيانات وهمية للتأكد من منطق الاستجابة.
- فحص Syntax لكل ملفات JS (وده **ليس** دليل أن التطبيق يعمل).

**لم تُنفَّذ (لا يمكن هنا) — لازم تشغّلها أنت:**
- تشغيل السيرفر فعلياً واتصال MongoDB.
- تسجيل حساب / دخول / خروج / صلاحيات Admin عبر HTTP حقيقي (مكتوبة في `tests/integration.test.js`، تشتغل بـ `npm test` بعد `npm install`).
- اختبار الواجهة في متصفح (لا توجد اختبارات Frontend آلية، ولم أكتب أي منها).
- المزامنة الحية من CISA، وGoogle Safe Browsing، وVirusTotal (الكود مكتوب، لم يُجرَّب على الإنترنت). فحص SSL على دومين حقيقي لم يُجرَّب (جُرّب محلياً فقط).

## 5) الأخطاء/النقاط المتبقية (بصراحة)
1. **الكوكيز بين دومينين:** الواجهة والـ API على دومينين مختلفين = "third-party cookies"، والمتصفحات تتجه لحظرها. الحل المضمون: انشرهم على نفس الدومين الأب (مثلاً `app.site.com` و`api.site.com`).
2. **JWT بدون إبطال:** الخروج يمسح الكوكي فقط؛ التوكن يظل صالحاً حتى ينتهي (7 أيام) لو اتسرق. محتاج قائمة إبطال أو sessions.
3. لا يوجد تفعيل بريد، ولا استعادة كلمة مرور، ولا قفل حساب (فقط حد معدل 20 محاولة/15 دقيقة).
4. فحص الروابط **استدلالي** (قد يخطئ بالاتجاهين) ويحتاج مفتاح Safe Browsing ليبقى قوياً. فحص الملفات **ليس مضاد فيروسات**؛ لا يفتح الملف ولا الأرشيفات.
5. فحص كلمة المرور في الواجهة يرسل كلمة المرور للسيرفر (تصميم قديم). الأفضل نقله للمتصفح بالكامل.
6. Threat Intel من مصدر واحد (CISA KEV). تحتاج مصادر إضافية لو عايز تغطية أوسع.
7. SSL Scanner يفحص منفذ 443 فقط، وكشف TLS 1.0/1.1 يعتمد على إعدادات OpenSSL عندك.
8. لا CSP على صفحات الواجهة نفسها (`index.html` تستخدم Tailwind من CDN).
9. SOC "حي" كل 10 ثواني بالـ polling وليس WebSocket، ولا توجد تنبيهات بريد/Slack.
10. الأرقام في لوحة المدير (`threatsDetected`) تعد فحوصات الروابط/الملفات > 50 فقط (ولا تشمل SSL).

## 6) التثبيت والتشغيل
```bash
cd backend
npm install
cp .env.example .env      # عدّل القيم (تحت)
npm test                  # لازم يمر قبل أي نشر
npm start
```
في `.env`: `MONGO_URI` و`JWT_SECRET` (32+ حرف عشوائي، مثال: `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"`) و`CLIENT_URL` (دومين الواجهة بدون `/` في الآخر). اختياري: `GOOGLE_SAFE_BROWSING_KEY`, `VIRUSTOTAL_API_KEY`, `INTEL_SYNC=off` لإيقاف المزامنة.

## 7) ربط قاعدة البيانات
- محلياً: `MONGO_URI=mongodb://127.0.0.1:27017/cybernexa`
- سحابياً (مثل MongoDB Atlas): ضع رابط الاتصال في `MONGO_URI` واسمح بعنوان IP السيرفر في Network Access. **لا ترفع `.env` على Git.**

## 8) إنشاء حساب المدير (بدون أسرار في الكود)
```bash
ADMIN_EMAIL=you@site.com ADMIN_PASSWORD='كلمة-سر-قوية-12+' ADMIN_NAME='اسمك' npm run create-admin
```
بعدها أزل `ADMIN_PASSWORD` من البيئة.

## 9) التحقق على جهازك (لازم قبل اعتباره مكتمل)
1. `npm test` — كل الاختبارات تمر (بما فيها integration).
2. سجّل حساب → دخول → افتح dashboard → جرّب كل فاحص → خروج.
3. افتح `admin.html` بحساب عادي: لازم يتحول/يترفض؛ وبحساب المدير يشتغل.
4. افتح `soc.html` بحساب المدير: لازم تظهر أحداثك الحقيقية.
5. من الـ Console: `fetch(API+'/auth/logout',{method:'POST',credentials:'include'})` بدون الهيدر لازم يرجع 403.
6. جرّب فحص SSL على `example.com`، ثم على `localhost` (لازم يترفض).
7. من لوحة المدير نفّذ `POST /api/intel/sync` وتأكد إن صفحة Threat Intel امتلأت.

## 10) النشر
1. السيرفر (Suga/Render/Railway/VPS): `NODE_ENV=production` + المتغيرات أعلاه، أمر التشغيل `npm start` من مجلد `backend`، ومراقبة `/health`.
2. الواجهة: ارفع الملفات الثابتة (GitHub Pages/Netlify/Cloudflare Pages…).
3. عدّل `js/config.js` ليشير لعنوان الـ API، واضبط `CLIENT_URL` على دومين الواجهة بالظبط (HTTPS).
4. فعّل HTTPS، وفضّل نفس الدومين الأب (نقطة 1 في المتبقي).
5. أنشئ المدير، ثم راجع الـ logs في أول يوم.
