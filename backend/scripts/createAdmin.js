// إنشاء/ترقية حساب مدير بدون وضع أي سر داخل الكود:
//   ADMIN_EMAIL=you@site.com ADMIN_PASSWORD='كلمة-قوية-طويلة' ADMIN_NAME='اسمك' npm run create-admin
require('dotenv').config();
const bcrypt = require('bcryptjs');
const mongoose = require('mongoose');
const User = require('../models/User');

(async () => {
  const { ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_NAME = 'Admin', MONGO_URI } = process.env;
  if (!MONGO_URI || !ADMIN_EMAIL || !ADMIN_PASSWORD) { console.error('لازم تحدد MONGO_URI و ADMIN_EMAIL و ADMIN_PASSWORD'); process.exit(1); }
  if (ADMIN_PASSWORD.length < 12) { console.error('كلمة مرور المدير لازم 12 حرف على الأقل'); process.exit(1); }
  await mongoose.connect(MONGO_URI, { serverSelectionTimeoutMS: 10000 });
  const email = ADMIN_EMAIL.trim().toLowerCase();
  const passwordHash = await bcrypt.hash(ADMIN_PASSWORD, 12);
  await User.findOneAndUpdate({ email }, { $set: { name: ADMIN_NAME, passwordHash, role: 'admin' }, $setOnInsert: { email } }, { upsert: true, new: true });
  console.log(`تم تجهيز حساب المدير: ${email}`);
  await mongoose.disconnect();
})().catch(e => { console.error('فشل:', e.message); process.exit(1); });
