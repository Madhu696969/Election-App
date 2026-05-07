# 🔐 Auth API — Node.js + MongoDB + OTP

A complete authentication system with email OTP verification, built with Express, MongoDB, and Nodemailer.

---

## 📁 Project Structure

```
auth-app/
├── config/
│   └── db.js              # MongoDB connection
├── middleware/
│   └── auth.js            # JWT protect middleware
├── models/
│   └── User.js            # User schema (email as primary key)
├── routes/
│   └── auth.js            # All auth routes
├── utils/
│   ├── otp.js             # OTP generation & email sending
│   └── jwt.js             # JWT sign & verify
├── .env.example           # Environment variables template
├── server.js              # Entry point
└── package.json
```

---

## ⚙️ Setup

### 1. Install dependencies
```bash
npm install
```

### 2. Configure environment
```bash
cp .env.example .env
# Fill in your MongoDB URI, JWT secret, and email credentials
```

### 3. Gmail Setup (for sending OTPs)
- Enable 2-Step Verification on your Google account
- Go to **Google Account → Security → App Passwords**
- Generate a password for "Mail" and use it as `EMAIL_PASS`

### 4. Start the server
```bash
npm start       # production
npm run dev     # development (requires nodemon)
```

---

## 🔗 API Endpoints

### Base URL: `http://localhost:3000/api/auth`

---

### 1. Sign Up — `POST /signup`

Registers a new user and sends an OTP to their email.

**Request Body:**
```json
{
  "name": "John Doe",
  "email": "john@example.com",
  "password": "secret123"
}
```

**Response (201):**
```json
{
  "success": true,
  "message": "OTP sent to john@example.com. Please verify to complete registration."
}
```

---

### 2. Verify OTP — `POST /verify-otp`

Verifies the OTP after signup. Returns a JWT on success.

**Request Body:**
```json
{
  "email": "john@example.com",
  "otp": "482910"
}
```

**Response (200):**
```json
{
  "success": true,
  "message": "Email verified! Welcome aboard.",
  "token": "<JWT>",
  "user": { "name": "John Doe", "email": "john@example.com" }
}
```

---

### 3. Sign In — `POST /signin`

Logs in a verified user.

**Request Body:**
```json
{
  "email": "john@example.com",
  "password": "secret123"
}
```

**Response (200):**
```json
{
  "success": true,
  "message": "Signed in successfully.",
  "token": "<JWT>",
  "user": { "name": "John Doe", "email": "john@example.com" }
}
```

---

### 4. Resend OTP — `POST /resend-otp`

Resends a new OTP to an unverified email.

**Request Body:**
```json
{ "email": "john@example.com" }
```

---

### 5. Forgot Password — `POST /forgot-password`

Sends a password-reset OTP.

**Request Body:**
```json
{ "email": "john@example.com" }
```

---

### 6. Reset Password — `POST /reset-password`

Resets the password using the OTP.

**Request Body:**
```json
{
  "email": "john@example.com",
  "otp": "739201",
  "newPassword": "newSecret456"
}
```

---

### 7. Get Current User — `GET /me` 🔒

Returns the logged-in user's profile. Requires `Authorization: Bearer <token>` header.

**Response (200):**
```json
{
  "success": true,
  "user": { "name": "John Doe", "email": "john@example.com", "isVerified": true }
}
```

---

## 🔒 Using JWT on Protected Routes

Include the token in the Authorization header:

```
Authorization: Bearer <your_jwt_token>
```

---

## 🛡️ Security Features

| Feature | Detail |
|---------|--------|
| Password hashing | bcryptjs (salt rounds: 12) |
| JWT auth | 7-day expiry by default |
| OTP expiry | 10 minutes (configurable) |
| Rate limiting | 20 requests / 15 min per IP |
| Email enumeration protection | Forgot password always returns 200 |
| OTP cleared after use | Prevents replay attacks |
| Password not returned | `select: false` on schema |

---

## 🔄 User Flow

```
Signup ──→ OTP sent ──→ Verify OTP ──→ Verified ──→ Signin ──→ JWT
                          ↑
                    Resend if needed

Forgot Password ──→ OTP sent ──→ Reset Password ──→ Signin
```
