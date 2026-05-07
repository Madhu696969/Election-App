const express = require('express');
const router = express.Router();
const User = require('../models/User');
const { generateOTP, getOTPExpiry, sendOTPEmail } = require('../utils/otp');
const { signToken } = require('../utils/jwt');
const { protect } = require('../middleware/auth');

// ─────────────────────────────────────────────
// POST /api/auth/signup
// Register with email + password → send OTP
// ─────────────────────────────────────────────
router.post('/signup', async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({ success: false, message: 'name, email and password are required.' });
    }

    // Check if user already exists and is verified
    const existing = await User.findOne({ email });
    if (existing && existing.isVerified) {
      return res.status(409).json({ success: false, message: 'Email already registered. Please sign in.' });
    }

    const otp = generateOTP();
    const expiresAt = getOTPExpiry();

    let user;
    if (existing) {
      // Unverified user trying again — update their details & resend OTP
      existing.name = name;
      existing.password = password;
      existing.otp = { code: otp, expiresAt, purpose: 'verify_email' };
      user = await existing.save();
    } else {
      user = await User.create({
        name,
        email,
        password,
        otp: { code: otp, expiresAt, purpose: 'verify_email' },
      });
    }

    await sendOTPEmail({ to: email, name, otp, purpose: 'verify_email' });

    res.status(201).json({
      success: true,
      message: `OTP sent to ${email}. Please verify to complete registration.`,
    });
  } catch (err) {
    if (err.code === 11000) {
      return res.status(409).json({ success: false, message: 'Email already in use.' });
    }
    if (err.name === 'ValidationError') {
      const messages = Object.values(err.errors).map((e) => e.message);
      return res.status(400).json({ success: false, message: messages.join(', ') });
    }
    res.status(500).json({ success: false, message: 'Server error.', error: err.message });
  }
});

// ─────────────────────────────────────────────
// POST /api/auth/verify-otp
// Verify OTP after signup
// ─────────────────────────────────────────────
router.post('/verify-otp', async (req, res) => {
  try {
    const { email, otp } = req.body;

    if (!email || !otp) {
      return res.status(400).json({ success: false, message: 'email and otp are required.' });
    }

    const user = await User.findOne({ email }).select('+otp.code +otp.expiresAt +otp.purpose');
    if (!user) {
      return res.status(404).json({ success: false, message: 'User not found.' });
    }

    if (user.otp?.purpose !== 'verify_email') {
      return res.status(400).json({ success: false, message: 'No email verification OTP pending.' });
    }

    if (!user.isOTPValid(otp)) {
      return res.status(400).json({ success: false, message: 'Invalid or expired OTP.' });
    }

    user.isVerified = true;
    await user.clearOTP();

    const token = signToken({ id: user._id, email: user.email });

    res.status(200).json({
      success: true,
      message: 'Email verified! Welcome aboard.',
      token,
      user: { name: user.name, email: user.email },
    });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.', error: err.message });
  }
});

// ─────────────────────────────────────────────
// POST /api/auth/signin
// Login with email + password
// ─────────────────────────────────────────────
router.post('/signin', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ success: false, message: 'email and password are required.' });
    }

    const user = await User.findOne({ email }).select('+password');
    if (!user) {
      return res.status(401).json({ success: false, message: 'Invalid email or password.' });
    }

    if (!user.isVerified) {
      return res.status(403).json({
        success: false,
        message: 'Email not verified. Please complete OTP verification.',
      });
    }

    const isMatch = await user.comparePassword(password);
    if (!isMatch) {
      return res.status(401).json({ success: false, message: 'Invalid email or password.' });
    }

    const token = signToken({ id: user._id, email: user.email });

    res.status(200).json({
      success: true,
      message: 'Signed in successfully.',
      token,
      user: { name: user.name, email: user.email },
    });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.', error: err.message });
  }
});

// ─────────────────────────────────────────────
// POST /api/auth/resend-otp
// Resend OTP (email verification)
// ─────────────────────────────────────────────
router.post('/resend-otp', async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ success: false, message: 'email is required.' });

    const user = await User.findOne({ email });
    if (!user) return res.status(404).json({ success: false, message: 'User not found.' });

    if (user.isVerified) {
      return res.status(400).json({ success: false, message: 'Email is already verified.' });
    }

    const otp = generateOTP();
    user.otp = { code: otp, expiresAt: getOTPExpiry(), purpose: 'verify_email' };
    await user.save({ validateBeforeSave: false });

    await sendOTPEmail({ to: email, name: user.name, otp, purpose: 'verify_email' });

    res.status(200).json({ success: true, message: 'OTP resent successfully.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.', error: err.message });
  }
});

// ─────────────────────────────────────────────
// POST /api/auth/forgot-password
// Send OTP for password reset
// ─────────────────────────────────────────────
router.post('/forgot-password', async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ success: false, message: 'email is required.' });

    const user = await User.findOne({ email });
    // Always respond OK to prevent email enumeration
    if (!user || !user.isVerified) {
      return res.status(200).json({
        success: true,
        message: 'If that email exists, an OTP has been sent.',
      });
    }

    const otp = generateOTP();
    user.otp = { code: otp, expiresAt: getOTPExpiry(), purpose: 'reset_password' };
    await user.save({ validateBeforeSave: false });

    await sendOTPEmail({ to: email, name: user.name, otp, purpose: 'reset_password' });

    res.status(200).json({ success: true, message: 'Password reset OTP sent to your email.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.', error: err.message });
  }
});

// ─────────────────────────────────────────────
// POST /api/auth/reset-password
// Verify OTP + set new password
// ─────────────────────────────────────────────
router.post('/reset-password', async (req, res) => {
  try {
    const { email, otp, newPassword } = req.body;

    if (!email || !otp || !newPassword) {
      return res.status(400).json({ success: false, message: 'email, otp and newPassword are required.' });
    }

    if (newPassword.length < 6) {
      return res.status(400).json({ success: false, message: 'Password must be at least 6 characters.' });
    }

    const user = await User.findOne({ email }).select('+otp.code +otp.expiresAt +otp.purpose');
    if (!user) return res.status(404).json({ success: false, message: 'User not found.' });

    if (user.otp?.purpose !== 'reset_password') {
      return res.status(400).json({ success: false, message: 'No password reset OTP pending.' });
    }

    if (!user.isOTPValid(otp)) {
      return res.status(400).json({ success: false, message: 'Invalid or expired OTP.' });
    }

    user.password = newPassword;
    await user.clearOTP();  // clears OTP + saves

    res.status(200).json({ success: true, message: 'Password reset successful. You can now sign in.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.', error: err.message });
  }
});

// ─────────────────────────────────────────────
// GET /api/auth/me  (protected)
// ─────────────────────────────────────────────
router.get('/me', protect, (req, res) => {
  res.status(200).json({
    success: true,
    user: { name: req.user.name, email: req.user.email, isVerified: req.user.isVerified },
  });
});

module.exports = router;
