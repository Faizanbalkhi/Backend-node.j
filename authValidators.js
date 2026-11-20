const { body } = require('express-validator');

const email = body('email').trim().isEmail().withMessage('Valid email is required').normalizeEmail();

const strongPassword = (field) =>
  body(field)
    .isString()
    .isLength({ min: 8, max: 64 })
    .withMessage('Password must be 8-64 characters')
    .matches(/[A-Za-z]/)
    .withMessage('Password must contain a letter')
    .matches(/\d/)
    .withMessage('Password must contain a number');

const otp = body('otp').trim().matches(/^\d{6}$/).withMessage('OTP must be a 6-digit number');
const purpose = body('purpose')
  .optional()
  .isIn(['verify', 'reset'])
  .withMessage("purpose must be 'verify' or 'reset'");

exports.register = [
  body('name').trim().isLength({ min: 2, max: 60 }).withMessage('Name must be 2-60 characters'),
  email,
  strongPassword('password'),
];
exports.login = [email, body('password').notEmpty().withMessage('Password is required')];
exports.sendOtp = [email, purpose];
exports.verifyOtp = [email, otp];
exports.forgotPassword = [email];
exports.resetPassword = [email, otp, strongPassword('newPassword')];
