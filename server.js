require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const rateLimit = require('express-rate-limit');
const connectDB = require('./config/db');
const authApiRoutes = require('./routes/auth');
const User = require('./models/User');
const { generateOTP, getOTPExpiry, sendOTPEmail } = require('./utils/otp');
const { signToken, verifyToken } = require('./utils/jwt');

const app = express();

connectDB();

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Simple cookie parser
app.use((req, res, next) => {
  req.cookies = {};
  const header = req.headers.cookie || '';
  header.split(';').forEach(part => {
    const [k, ...v] = part.trim().split('=');
    if (k) req.cookies[k.trim()] = decodeURIComponent(v.join('='));
  });
  next();
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, max: 20,
  message: { success: false, message: 'Too many requests. Try again in 15 minutes.' },
});
app.use('/api/auth', authLimiter);
app.use('/api/auth', authApiRoutes);

const getSessionUser = (req) => {
  try {
    const token = req.cookies?.token;
    if (!token) return null;
    return verifyToken(token);
  } catch { return null; }
};

const setTokenCookie = (res, token) => {
  res.setHeader('Set-Cookie', `token=${token}; HttpOnly; Path=/; Max-Age=${7 * 24 * 3600}`);
};

// ════════════════════════════════════════════════
//  WEB ROUTES
// ════════════════════════════════════════════════

app.get('/', (req, res) => {
  getSessionUser(req) ? res.redirect('/dashboard') : res.redirect('/signin');
});

// ── SIGN UP ──────────────────────────────────────
app.get('/signup', (req, res) => {
  if (getSessionUser(req)) return res.redirect('/dashboard');
  res.render('signup', { error: null });
});

app.post('/signup', async (req, res) => {
  const { name, email, password } = req.body;

  // Field validation first
  if (!name || !email || !password) {
    return res.render('signup', { error: 'All fields are required.', name, email });
  }
  if (password.length < 6) {
    return res.render('signup', { error: 'Password must be at least 6 characters.', name, email });
  }

  // Save user to DB
  let savedEmail = email;
  const otp = generateOTP();
  const expiresAt = getOTPExpiry();

  try {
    const existing = await User.findOne({ email });
    if (existing && existing.isVerified) {
      return res.render('signup', { error: 'Email already registered. Please sign in.', name, email });
    }
    if (existing) {
      existing.name = name;
      existing.password = password;
      existing.otp = { code: otp, expiresAt, purpose: 'verify_email' };
      await existing.save();
    } else {
      await User.create({ name, email, password, otp: { code: otp, expiresAt, purpose: 'verify_email' } });
    }
  } catch (err) {
    console.error('[Signup DB Error]', err.message, err.code, err.errors);
    if (err.name === 'ValidationError') {
      const msg = Object.values(err.errors).map(e => e.message).join(', ');
      return res.render('signup', { error: msg, name, email });
    }
    if (err.code === 11000) {
      return res.render('signup', { error: 'Email already registered. Please sign in.', name, email });
    }
    return res.render('signup', { error: 'Database error: ' + err.message, name, email });
  }

  // Send OTP email separately — user is already saved
  try {
    await sendOTPEmail({ to: email, name, otp, purpose: 'verify_email' });
  } catch (emailErr) {
    console.error('[Signup Email Error]', emailErr.message);
    // User saved — redirect with warning so they can resend
    return res.redirect(
      `/verify-otp?email=${encodeURIComponent(email)}&purpose=verify_email&emailError=1`
    );
  }

  res.redirect(`/verify-otp?email=${encodeURIComponent(email)}&purpose=verify_email`);
});

// ── VERIFY OTP ───────────────────────────────────
app.get('/verify-otp', (req, res) => {
  const { email, purpose, emailError } = req.query;
  if (!email) return res.redirect('/signup');
  res.render('verify-otp', {
    email,
    purpose: purpose || 'verify_email',
    error: emailError === '1' ? 'Failed to send OTP email — check your .env email settings, then click Resend OTP.' : null,
    success: null,
  });
});

app.post('/vote', async (req, res) => {

  const session = getSessionUser(req);

  if (!session) {
    return res.redirect('/signin');
  }

  try {

    const user = await User.findById(session.id);

    if (!user || !user.isVerified) {
      return res.redirect('/signin');
    }

    // 🚫 Prevent double voting
    if (user.isVoted) {
      return res.send("❌ You have already voted.");
    }

    const { party } = req.body;

    if (!party) {
      return res.send("❌ No party selected.");
    }

    // ✅ Save Vote
    user.isVoted = true;

    await user.save();

    // ✅ Send Confirmation Mail
    await sendOTPEmail({
      to: user.email,
      name: user.name,
      purpose: 'vote_success',
    });

    // ✅ Success Message + Redirect
    res.send(`
      <div style="
        font-family: Arial;
        text-align: center;
        margin-top: 100px;
      ">
        <h2 style="color: green;">
          ✅ Vote casted successfully for ${party}
        </h2>

        <p>Redirecting to dashboard...</p>
      </div>

      <script>
        setTimeout(() => {
          window.location.href = '/dashboard';
        }, 2000);
      </script>
    `);

  } catch (err) {

    console.error(err);

    res.send("Server error");
  }
});

app.post('/verify-otp', async (req, res) => {
  const { email, otp, purpose } = req.body;
  const renderErr = (msg) => res.render('verify-otp', { email, purpose, error: msg, success: null });
  try {
    const user = await User.findOne({ email }).select('+otp.code +otp.expiresAt +otp.purpose');
    if (!user) return renderErr('User not found.');
    if (!user.isOTPValid(otp)) return renderErr('Invalid or expired OTP. Please try again.');
    if (purpose === 'verify_email') {
      user.isVerified = true;
      await user.clearOTP();
      const token = signToken({ id: user._id, email: user.email });
      setTokenCookie(res, token);
      res.redirect('/dashboard');
    } else {
      await user.clearOTP();
      res.redirect(`/reset-password?email=${encodeURIComponent(email)}`);
    }
  } catch (err) {
    console.error('[Verify OTP Error]', err.message);
    renderErr('Server error. Please try again.');
  }
});

// ── RESEND OTP ───────────────────────────────────
app.post('/resend-otp', async (req, res) => {
  const { email, purpose } = req.body;
  try {
    const user = await User.findOne({ email });
    if (user) {
      const otp = generateOTP();
      user.otp = { code: otp, expiresAt: getOTPExpiry(), purpose: purpose || 'verify_email' };
      await user.save({ validateBeforeSave: false });
      await sendOTPEmail({ to: email, name: user.name, otp, purpose: user.otp.purpose });
    }
    res.render('verify-otp', { email, purpose: purpose || 'verify_email', error: null, success: 'New OTP sent to your email!' });
  } catch (err) {
    console.error('[Resend OTP Error]', err.message);
    res.render('verify-otp', {
      email, purpose,
      error: `Failed to send email: ${err.message}. Check your .env EMAIL_* settings.`,
      success: null,
    });
  }
});

// ── SIGN IN ─────────────────────────────────────
app.get('/signin', (req, res) => {
  if (getSessionUser(req)) return res.redirect('/dashboard');
  res.render('signin', { error: null, success: req.query.msg || null });
});

app.post('/signin', async (req, res) => {
  const { email, password } = req.body;
  const renderErr = (msg) => res.render('signin', { error: msg, success: null, email });
  if (!email || !password) return renderErr('Email and password are required.');
  try {
    const user = await User.findOne({ email }).select('+password');
    if (!user) return renderErr('Invalid email or password.');
    if (!user.isVerified)
      return res.redirect(`/verify-otp?email=${encodeURIComponent(email)}&purpose=verify_email`);
    const ok = await user.comparePassword(password);
    if (!ok) return renderErr('Invalid email or password.');
    const token = signToken({ id: user._id, email: user.email });
    setTokenCookie(res, token);
    res.redirect('/dashboard');
  } catch (err) {
    console.error('[Signin Error]', err.message);
    renderErr('Server error. Please try again.');
  }
});

// ── FORGOT PASSWORD ──────────────────────────────
app.get('/forgot-password', (req, res) => {
  res.render('forgot-password', { error: null, success: null });
});

app.post('/forgot-password', async (req, res) => {
  const { email } = req.body;
  if (!email) return res.render('forgot-password', { error: 'Email is required.', success: null });
  try {
    const user = await User.findOne({ email });
    if (user && user.isVerified) {
      const otp = generateOTP();
      user.otp = { code: otp, expiresAt: getOTPExpiry(), purpose: 'reset_password' };
      await user.save({ validateBeforeSave: false });
      try {
        await sendOTPEmail({ to: email, name: user.name, otp, purpose: 'reset_password' });
        return res.redirect(`/verify-otp?email=${encodeURIComponent(email)}&purpose=reset_password`);
      } catch (emailErr) {
        console.error('[Forgot PW Email Error]', emailErr.message);
        return res.redirect(`/verify-otp?email=${encodeURIComponent(email)}&purpose=reset_password&emailError=1`);
      }
    }
    res.render('forgot-password', { error: null, success: 'If that email exists, an OTP has been sent.' });
  } catch (err) {
    console.error('[Forgot PW Error]', err.message);
    res.render('forgot-password', { error: 'Server error. Please try again.', success: null });
  }
});

// ── RESET PASSWORD ───────────────────────────────
app.get('/reset-password', (req, res) => {
  const { email } = req.query;
  if (!email) return res.redirect('/forgot-password');
  res.render('reset-password', { email, error: null });
});

app.post('/reset-password', async (req, res) => {
  const { email, otp, newPassword } = req.body;
  const renderErr = (msg) => res.render('reset-password', { email, error: msg });
  if (!newPassword || newPassword.length < 6) return renderErr('Password must be at least 6 characters.');
  try {
    const user = await User.findOne({ email }).select('+otp.code +otp.expiresAt +otp.purpose');
    if (!user) return renderErr('User not found.');
    if (!user.isOTPValid(otp)) return renderErr('Invalid or expired OTP.');
    user.password = newPassword;
    await user.clearOTP();
    res.redirect('/signin?msg=Password+reset+successful.+Please+sign+in.');
  } catch (err) {
    console.error('[Reset PW Error]', err.message);
    renderErr('Server error. Please try again.');
  }
});

// ── DASHBOARD ────────────────────────────────────
app.get('/dashboard', async (req, res) => {
  const session = getSessionUser(req);
  if (!session) return res.redirect('/signin');

  try {
    const user = await User.findById(session.id);

    if (!user || !user.isVerified) {
      return res.redirect('/signin');
    }

    // ✅ Pass full user object
    res.render('dashboard', { user });

  } catch (err) {
    console.error(err);
    res.redirect('/signin');
  }
});

// ── SIGN OUT ─────────────────────────────────────
app.post('/signout', (req, res) => {
  res.setHeader('Set-Cookie', 'token=; HttpOnly; Path=/; Max-Age=0');
  res.redirect('/signin');
});

app.use((req, res) => res.status(404).json({ success: false, message: `Route ${req.originalUrl} not found.` }));
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ success: false, message: err.message || 'Internal Server Error' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🚀 Server running on http://localhost:${PORT}`));
