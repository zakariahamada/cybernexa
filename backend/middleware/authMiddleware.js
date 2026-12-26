const jwt = require('jsonwebtoken');
const User = require('../models/User');

const protect = async (req, res, next) => {
  try {
    const token = req.cookies.jwt;
    if (!token) return res.status(401).json({ message: 'غير مصرح لك بالدخول' });

    const decoded = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
    // select('-passwordHash'): ما نحمّلش هاش كلمة المرور مع المستخدم (وإلا ممكن يتبعت للواجهة في /auth/me)
    const currentUser = await User.findById(decoded.id).select('-passwordHash');
    if (!currentUser) return res.status(401).json({ message: 'المستخدم غير موجود' });
    // Legacy tokens without a version are treated as version 0 and revoked at next logout.
    if (Number(decoded.version || 0) !== Number(currentUser.tokenVersion || 0)) {
      return res.status(401).json({ message: 'انتهت الجلسة، سجّل الدخول مرة أخرى' });
    }

    req.user = currentUser;
    next();
  } catch (error) {
    res.status(401).json({ message: 'التوكن غير صالح أو انتهت صلاحيته' });
  }
};

// حماية بالدور: استخدمها بعد protect، مثال: router.get('/all', restrictTo('admin'), handler)
const restrictTo = (...roles) => (req, res, next) => {
  if (!req.user || !roles.includes(req.user.role)) {
    return res.status(403).json({ status: 'error', message: 'غير مصرح لك بتنفيذ هذا الإجراء' });
  }
  next();
};

module.exports = { protect, restrictTo };
