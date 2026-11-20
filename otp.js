const crypto = require('crypto');

// Cryptographically secure 6-digit OTP
exports.generateOtp = () => String(crypto.randomInt(0, 1000000)).padStart(6, '0');
