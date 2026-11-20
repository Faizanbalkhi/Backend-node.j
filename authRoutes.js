const router = require('express').Router();
const c = require('../controllers/authController');
const v = require('../validators/authValidators');
const validate = require('../middleware/validate');
const { protect } = require('../middleware/auth');

router.post('/register', v.register, validate, c.register);
router.post('/login', v.login, validate, c.login);
router.post('/send-otp', v.sendOtp, validate, c.sendOtp);
router.post('/resend-otp', v.sendOtp, validate, c.resendOtp);
router.post('/verify-otp', v.verifyOtp, validate, c.verifyOtp);
router.post('/forgot-password', v.forgotPassword, validate, c.forgotPassword);
router.post('/reset-password', v.resetPassword, validate, c.resetPassword);
router.get('/me', protect, c.me);

module.exports = router;
