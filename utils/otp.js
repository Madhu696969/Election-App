const crypto = require('crypto');
const nodemailer = require('nodemailer');

// ======================
// Generate OTP
// ======================
const generateOTP = () => {
  return crypto.randomInt(100000, 999999).toString();
};

// ======================
// OTP Expiry
// ======================
const getOTPExpiry = () => {
  const minutes = parseInt(process.env.OTP_EXPIRES_MINUTES || '10');

  return new Date(Date.now() + minutes * 60 * 1000);
};

// ======================
// Nodemailer Transporter
// ======================
const createTransporter = () => {
  return nodemailer.createTransport({
    host: process.env.EMAIL_HOST,
    port: parseInt(process.env.EMAIL_PORT || '587'),
    secure: false,

    auth: {
      user: process.env.EMAIL_USER,
      pass: process.env.EMAIL_PASS,
    },
  });
};

// ======================
// Send Email Function
// ======================
const sendOTPEmail = async ({ to, name, otp, purpose }) => {

  const transporter = createTransporter();

  const subjects = {
    verify_email: '📧 Verify Your Email - OTP',
    reset_password: '🔐 Reset Your Password - OTP',
    vote_success: '🗳️ Vote Confirmation',
  };

  const intros = {
    verify_email:
      'Welcome! Please verify your email address using the OTP below.',

    reset_password:
      'You requested a password reset. Use the OTP below.',

    vote_success:
      'Your vote has been successfully casted. Thank you for participating in the election.',
  };

  const minutes = process.env.OTP_EXPIRES_MINUTES || '10';

  const html = `
    <!DOCTYPE html>
    <html>
    <head>
      <style>
        body {
          font-family: Arial, sans-serif;
          background: #f4f4f4;
          margin: 0;
          padding: 0;
        }

        .container {
          max-width: 480px;
          margin: 40px auto;
          background: #fff;
          border-radius: 10px;
          overflow: hidden;
          box-shadow: 0 4px 20px rgba(0,0,0,0.08);
        }

        .header {
          background: #1a1a2e;
          padding: 30px;
          text-align: center;
        }

        .header h1 {
          color: #fff;
          margin: 0;
          font-size: 24px;
        }

        .body {
          padding: 30px;
        }

        .otp-box {
          background: #f0f4ff;
          border: 2px dashed #4a6cf7;
          border-radius: 8px;
          text-align: center;
          padding: 20px;
          margin: 24px 0;
        }

        .otp-code {
          font-size: 42px;
          font-weight: bold;
          letter-spacing: 10px;
          color: #1a1a2e;
        }

        .footer {
          background: #f9f9f9;
          padding: 16px;
          text-align: center;
          font-size: 12px;
          color: #999;
        }

        p {
          color: #444;
          line-height: 1.6;
        }
      </style>
    </head>

    <body>

      <div class="container">

        <div class="header">
          <h1>Voting App</h1>
        </div>

        <div class="body">

          <p>Hi <strong>${name}</strong>,</p>

          <p>${intros[purpose]}</p>

          ${
            purpose !== 'vote_success'
              ? `
                <div class="otp-box">
                  <div class="otp-code">${otp}</div>
                </div>

                <p>
                  This OTP is valid for
                  <strong>${minutes} minutes</strong>.
                  Do not share it with anyone.
                </p>
              `
              : `
                <div class="otp-box">
                  <div style="font-size:22px; font-weight:bold; color:green;">
                    ✅ Vote Successfully Casted
                  </div>
                </div>
              `
          }

          <p>
            If you did not request this, please ignore this email.
          </p>

        </div>

        <div class="footer">
          © ${new Date().getFullYear()} Voting App.
          All rights reserved.
        </div>

      </div>

    </body>
    </html>
  `;

  await transporter.sendMail({
    from: process.env.EMAIL_FROM,
    to,
    subject: subjects[purpose],
    html,
  });
};

module.exports = {
  generateOTP,
  getOTPExpiry,
  sendOTPEmail,
};