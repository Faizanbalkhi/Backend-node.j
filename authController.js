const bcrypt = require('bcrypt');
const User = require('../models/User');
const Otp = require('../models/Otp');
const AppError = require('../utils/AppError');
const asyncHandler = require('../utils/asyncHandler');
const sendEmail = require('../utils/sendEmail');
const { generateOtp } = require('../utils/otp');
const { signToken } = require('../utils/jwt');

const OTP_MINUTES = Number(process.env.OTP_EXPIRES_MINUTES) || 10;
const COOLDOWN_SEC = Number(process.env.OTP_RESEND_COOLDOWN_SECONDS) || 60;
const MAX_ATTEMPTS = Number(process.env.OTP_MAX_ATTEMPTS) || 5;

const publicUser = (u) => ({
  id: u._id,
  name: u.name,
  email: u.email,
  isVerified: u.isVerified,
  createdAt: u.createdAt,
});

// ---------- helpers ----------

// Create/replace the OTP for (email, purpose) and email it. Enforces resend cooldown.
async function issueOtp(email, purpose) {
  const existing = await Otp.findOne({ email, purpose });
  if (existing) {
    const waited = (Date.now() - existing.lastSentAt.getTime()) / 1000;
    if (waited < COOLDOWN_SEC) {
      const left = Math.ceil(COOLDOWN_SEC - waited);
      throw new AppError(`Please wait ${left}s before requesting another OTP`, 429);
    }
  }

  const otp = generateOtp();
  const otpHash = await bcrypt.hash(otp, 10);

  await Otp.findOneAndUpdate(
    { email, purpose },
    {
      otpHash,
      attempts: 0,
      lastSentAt: new Date(),
      expiresAt: new Date(Date.now() + OTP_MINUTES * 60 * 1000),
    },
    { upsert: true, new: true, setDefaultsOnInsert: true }
  );

  const title = purpose === 'verify' ? 'Verify your email' : 'Reset your password';
  await sendEmail({
    to: email,
    subject: `${title} - your OTP`,
    text: `Your OTP is ${otp}. It expires in ${OTP_MINUTES} minutes. If you didn't request this, ignore this email.`,
    html: `<p>Your OTP is <b style="font-size:20px">${otp}</b></p><p>It expires in ${OTP_MINUTES} minutes. If you didn't request this, ignore this email.</p>`,
  });
}

// Check OTP; throws on failure; deletes the record on success (one-time use)
async function consumeOtp(email, otp, purpose) {
  const record = await Otp.findOne({ email, purpose });
  if (!record || record.expiresAt < new Date()) {
    throw new AppError('OTP expired or not requested. Please request a new one.', 400);
  }
  if (record.attempts >= MAX_ATTEMPTS) {
    await record.deleteOne();
    throw new AppError('Too many wrong attempts. Please request a new OTP.', 429);
  }
  const ok = await bcrypt.compare(otp, record.otpHash);
  if (!ok) {
    record.attempts += 1;
    await record.save();
    throw new AppError('Invalid OTP', 400);
  }
  await record.deleteOne();
}

// ---------- controllers ----------

// POST /api/auth/register
exports.register = asyncHandler(async (req, res) => {
  const { name, email, password } = req.body;

  let user = await User.findOne({ email });
  if (user && user.isVerified) throw new AppError('Email already registered', 409);

  if (user) {
    // Registered earlier but never verified: update details and re-send OTP
    user.name = name;
    user.password = password;
    await user.save();
  } else {
    user = await User.create({ name, email, password });
  }

  await issueOtp(email, 'verify');

  res.status(201).json({
    success: true,
    message: 'Registered successfully. An OTP has been sent to your email to verify your account.',
    data: { user: publicUser(user) },
  });
});

// POST /api/auth/send-otp   { email, purpose?: 'verify' | 'reset' }
exports.sendOtp = asyncHandler(async (req, res) => {
  const { email, purpose = 'verify' } = req.body;
  const user = await User.findOne({ email });

  if (user) {
    if (purpose === 'verify' && user.isVerified) throw new AppError('Account is already verified', 400);
    await issueOtp(email, purpose);
  }
  // Same response whether or not the email exists (prevents user enumeration)
  res.json({ success: true, message: 'If the account exists, an OTP has been sent to the email.' });
});

// POST /api/auth/resend-otp   { email, purpose?: 'verify' | 'reset' }
exports.resendOtp = asyncHandler(async (req, res) => {
  const { email, purpose = 'verify' } = req.body;
  const user = await User.findOne({ email });

  if (user) {
    if (purpose === 'verify' && user.isVerified) throw new AppError('Account is already verified', 400);
    const prior = await Otp.findOne({ email, purpose });
    if (!prior) throw new AppError('No OTP was requested before. Use /send-otp first.', 400);
    await issueOtp(email, purpose); // cooldown enforced inside
  }
  res.json({ success: true, message: 'If the account exists, a new OTP has been sent.' });
});

// POST /api/auth/verify-otp   { email, otp }  -> verifies the account and returns a JWT
exports.verifyOtp = asyncHandler(async (req, res) => {
  const { email, otp } = req.body;
  const user = await User.findOne({ email });
  if (!user) throw new AppError('Invalid OTP', 400);
  if (user.isVerified) throw new AppError('Account is already verified', 400);

  await consumeOtp(email, otp, 'verify');
  user.isVerified = true;
  await user.save();

  res.json({
    success: true,
    message: 'Email verified successfully',
    data: { token: signToken(user._id), user: publicUser(user) },
  });
});

// POST /api/auth/login
exports.login = asyncHandler(async (req, res) => {
  const { email, password } = req.body;
  const user = await User.findOne({ email }).select('+password');

  if (!user || !(await user.comparePassword(password))) {
    throw new AppError('Invalid email or password', 401);
  }
  if (!user.isVerified) {
    throw new AppError('Email not verified. Please verify with the OTP sent to your email.', 403);
  }

  res.json({
    success: true,
    message: 'Login successful',
    data: { token: signToken(user._id), user: publicUser(user) },
  });
});

// POST /api/auth/forgot-password   { email }
exports.forgotPassword = asyncHandler(async (req, res) => {
  const { email } = req.body;
  const user = await User.findOne({ email });
  if (user) await issueOtp(email, 'reset');
  res.json({ success: true, message: 'If the account exists, a password reset OTP has been sent.' });
});

// POST /api/auth/reset-password   { email, otp, newPassword }
exports.resetPassword = asyncHandler(async (req, res) => {
  const { email, otp, newPassword } = req.body;
  const user = await User.findOne({ email });
  if (!user) throw new AppError('Invalid OTP', 400);

  await consumeOtp(email, otp, 'reset');

  user.password = newPassword; // hashed by the pre-save hook
  user.passwordChangedAt = new Date(Date.now() - 1000);
  user.isVerified = true; // they proved ownership of the email
  await user.save();

  res.json({ success: true, message: 'Password reset successful. You can now log in.' });
});

// GET /api/auth/me   (protected)
exports.me = asyncHandler(async (req, res) => {
  res.json({ success: true, data: { user: publicUser(req.user) } });
});
