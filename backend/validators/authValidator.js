const Joi = require('joi');
const identifier = Joi.alternatives().try(
  Joi.string().email({ tlds: { allow: false } }).max(254),
  Joi.string().pattern(/^\+?[0-9\s()-]{7,20}$/)
);
exports.registerSchema = Joi.object({
  name: Joi.string().trim().min(2).max(80).required(),
  email: identifier,
  phone: identifier,
  password: Joi.string().min(8).max(128).required()
}).or('email', 'phone').messages({ 'object.missing': 'أدخل البريد الإلكتروني أو رقم الهاتف' });
exports.loginSchema = Joi.object({
  email: identifier,
  phone: identifier,
  password: Joi.string().min(1).max(128).required()
}).or('email', 'phone').messages({ 'object.missing': 'أدخل البريد الإلكتروني أو رقم الهاتف' });
