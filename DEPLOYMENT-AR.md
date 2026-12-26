# تشغيل ونشر CYBERNEXA

## تشغيل محلي باستخدام Docker Compose

1. ثبّت Docker Desktop.
2. أنشئ ملف `.env` في جذر المشروع، ولا ترفعه إلى Git:

```env
JWT_SECRET=ضع_قيمة_عشوائية_طويلة_لا_تقل_عن_32_حرفاً
CLIENT_URL=http://localhost:5500
INTEL_SYNC=on
GOOGLE_SAFE_BROWSING_KEY=
VIRUSTOTAL_API_KEY=
```

لتوليد سر قوي باستخدام Node.js:

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

3. من جذر المشروع شغّل:

```bash
docker compose up --build -d
```

4. تحقق من جاهزية الـ API:

```text
http://localhost:5000/health
```

يجب أن يظهر `status: ok` و`database: connected`.

5. شغّل الواجهة الثابتة من جذر المشروع باستخدام Live Server على المنفذ 5500، أو أي خادم ملفات ثابتة. تأكد أن `CLIENT_URL` يطابق Origin الفعلي للواجهة حرفياً.

## إنشاء مدير

بعد تشغيل الحاويات، من جذر المشروع نفّذ (استبدل القيم):

```bash
docker compose exec api sh -lc "ADMIN_EMAIL='admin@example.com' ADMIN_PASSWORD='ضع-كلمة-مرور-قوية-وطويلة' ADMIN_NAME='CYBERNEXA Admin' npm run create-admin"
```

لا تضع كلمة المرور في ملفات المشروع أو سجلات الطرفية المشتركة، وغيّرها إذا ظهرت في سجل الأوامر.

## إيقاف الخدمة

```bash
docker compose down
```

لا تستخدم `docker compose down -v` إلا إذا كنت تقصد حذف بيانات MongoDB المخزنة في الـ volume.

## نشر الإنترنت

- استخدم نطاقاً وHTTPS للواجهة والـ API.
- اضبط `CLIENT_URL` على أصل الواجهة الحقيقي دون مسار أو `/` في النهاية.
- خزّن `JWT_SECRET` ومفاتيح Safe Browsing وVirusTotal في Secrets الخاصة بمزود الاستضافة، لا في Git.
- فضّل نشر الواجهة والـ API تحت النطاق الأب نفسه لتقليل مشاكل third-party cookies.
- راقب `/health` وسجلات الخدمة والنسخ الاحتياطية لقاعدة البيانات.
- لا تعتبر النشر مكتملاً قبل تشغيل اختبارات التكامل على بيئة متوافقة وتجربة التدفقات من متصفح حقيقي.

## حدود التكاملات

- `GOOGLE_SAFE_BROWSING_KEY` اختياري؛ بدونه يكون تقييم الروابط استدلالياً.
- `VIRUSTOTAL_API_KEY` اختياري؛ فحص الملفات يعتمد على الهاش المعروف لدى VirusTotal، ولا يرفع الملف ولا يفحص محتواه محلياً.
- Threat Intelligence يستخدم CISA KEV. وجود بيانات يتطلب نجاح اتصال الإنترنت عند تشغيل المزامنة.
