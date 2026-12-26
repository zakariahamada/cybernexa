const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, minlength: 2, maxlength: 80 },
  email: { type: String, trim: true, lowercase: true, sparse: true, unique: true },
  phone: { type: String, trim: true, sparse: true, unique: true },
  passwordHash: { type: String, required: true, select: false },
  role: { type: String, enum: ['user', 'admin'], default: 'user' },
  // Incremented on logout/password reset to revoke every previously issued JWT.
  tokenVersion: { type: Number, default: 0, min: 0 },
  // قفل الحساب المؤقت بعد محاولات فاشلة (select:false عشان ما يظهرش في /me أو قائمة المستخدمين)
  emailVerified: { type: Boolean, default: false },
  resetHash: { type: String, select: false }, resetExpires: { type: Date, select: false },
  verifyHash: { type: String, select: false }, verifyExpires: { type: Date, select: false },
  failedLoginAttempts: { type: Number, default: 0, min: 0, select: false },
  lockUntil: { type: Date, default: null, select: false }
}, { timestamps: true, versionKey: false });

userSchema.pre('validate', function(next) {
  if (!this.email && !this.phone) this.invalidate('email', 'Email or phone is required');
  next();
});

module.exports = mongoose.model('User', userSchema);
