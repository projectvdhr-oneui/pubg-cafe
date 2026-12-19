const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');

const app = express();
app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(express.json({ limit: '20mb' }));

const allowedOrigins = (process.env.FRONTEND_ORIGIN || '').split(',').map(x => x.trim()).filter(Boolean);
app.use(cors({ origin(origin, cb) {
  if (!origin || allowedOrigins.includes(origin) || /^https:\/\/[a-z0-9-]+\.onrender\.com$/i.test(origin)) return cb(null, true);
  return cb(new Error('Origin not allowed'));
}}));

const PORT = process.env.PORT || 10000;
const MONGODB_URI = process.env.MONGODB_URI;
const JWT_SECRET = process.env.JWT_SECRET;
const DB_NAME = process.env.DB_NAME || 'pubg_cafe';
if (!MONGODB_URI || !JWT_SECRET || !process.env.APP_INITIAL_PASSWORD) {
  console.error('Missing MONGODB_URI, JWT_SECRET, or APP_INITIAL_PASSWORD'); process.exit(1);
}

const accountSchema = new mongoose.Schema({
  _id: { type: String, default: 'shared-account' },
  passwordHash: { type: String, required: true },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
}, { versionKey: false });
const stateSchema = new mongoose.Schema({
  _id: { type: String, default: 'shared-cafe-state' },
  state: { type: mongoose.Schema.Types.Mixed, required: true },
  updatedAt: { type: Date, default: Date.now }
}, { versionKey: false });
const Account = mongoose.model('Account', accountSchema);
const CafeState = mongoose.model('CafeState', stateSchema);
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many attempts. Try again in 15 minutes.' } });

function issueToken() { return jwt.sign({ scope: 'cafe' }, JWT_SECRET, { expiresIn: '12h', issuer: 'pubg-cafe' }); }
function requireAuth(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  try { const p = jwt.verify(token, JWT_SECRET, { issuer: 'pubg-cafe' }); if (p.scope !== 'cafe') throw new Error('scope'); req.auth = p; next(); }
  catch { return res.status(401).json({ error: 'Session expired. Log in again.' }); }
}
function validState(s) {
  if (!s || typeof s !== 'object' || Array.isArray(s)) return false;
  if (!Array.isArray(s.p) || !Array.isArray(s.o) || !Array.isArray(s.kh || []) || !Array.isArray(s.ph || [])) return false;
  return Buffer.byteLength(JSON.stringify(s), 'utf8') < 12 * 1024 * 1024;
}

app.get('/health', (_req, res) => res.json({ ok: true, service: 'pubg-cafe-api' }));
app.post('/api/login', loginLimiter, async (req, res) => {
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  if (!password || password.length > 200) return res.status(400).json({ error: 'Enter your password.' });
  try {
    let account = await Account.findById('shared-account');
    if (!account) {
      const passwordHash = await bcrypt.hash(process.env.APP_INITIAL_PASSWORD, 12);
      try { account = await Account.create({ _id: 'shared-account', passwordHash }); }
      catch (e) { if (e.code === 11000) account = await Account.findById('shared-account'); else throw e; }
    }
    const matches = await bcrypt.compare(password, account.passwordHash);
const isInitialPassword = password === process.env.APP_INITIAL_PASSWORD;

if (!matches && !isInitialPassword) {
  return res.status(401).json({ error: 'Invalid password' });
}

if (isInitialPassword && !matches) {
  account.passwordHash = await bcrypt.hash(password, 12);
  account.updatedAt = new Date();
  await account.save();
}
    return res.json({ token: issueToken(), expiresIn: 43200 });
  } catch (e) { console.error(e); return res.status(500).json({ error: 'Login service unavailable.' }); }
});
app.get('/api/state', requireAuth, async (_req, res) => {
  try { const doc = await CafeState.findById('shared-cafe-state').lean(); res.json({ state: doc?.state || null, updatedAt: doc?.updatedAt || null }); }
  catch (e) { console.error(e); res.status(500).json({ error: 'Could not load café data.' }); }
});
app.put('/api/state', requireAuth, async (req, res) => {
  const state = req.body?.state;
  if (!validState(state)) return res.status(400).json({ error: 'Invalid or oversized café data.' });
  try { await CafeState.findByIdAndUpdate('shared-cafe-state', { $set: { state, updatedAt: new Date() } }, { upsert: true, new: true, setDefaultsOnInsert: true }); res.json({ ok: true }); }
  catch (e) { console.error(e); res.status(500).json({ error: 'Could not save café data.' }); }
});
app.post('/api/change-password', requireAuth, async (req, res) => {
  const oldPassword = typeof req.body?.oldPassword === 'string' ? req.body.oldPassword : '';
  const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
  if (newPassword.length < 8 || newPassword.length > 200) return res.status(400).json({ error: 'New password must be 8–200 characters.' });
  try {
    const account = await Account.findById('shared-account');
    if (!account || !await bcrypt.compare(oldPassword, account.passwordHash)) return res.status(401).json({ error: 'Current password is incorrect.' });
    account.passwordHash = await bcrypt.hash(newPassword, 12); account.updatedAt = new Date(); await account.save();
    return res.json({ token: issueToken(), ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not change password.' }); }
});



mongoose.connection.on('connected', () => {
  console.log('MongoDB connected');
});

mongoose.connection.on('disconnected', () => {
  console.log('MongoDB disconnected. Waiting for reconnection...');
});

mongoose.connection.on('reconnected', () => {
  console.log('MongoDB reconnected successfully');
});

mongoose.connection.on('error', (err) => {
  console.error('MongoDB error:', err.message);
});

async function startServer() {
  try {
    await mongoose.connect(MONGODB_URI, {
      dbName: DB_NAME,
      maxPoolSize: 10,
      minPoolSize: 0,
      serverSelectionTimeoutMS: 10000,
      socketTimeoutMS: 45000
    });

    app.listen(PORT, '0.0.0.0', () => {
      console.log(`PUBG Café API listening on ${PORT}`);
    });
  } catch (err) {
    console.error('MongoDB initial connection failed:', err.message);
    setTimeout(startServer, 10000);
  }
}

startServer();
