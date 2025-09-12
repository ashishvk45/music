/*
Music site backend - single-file Express server
Filename: music-backend-server.js

What this provides:
- User auth (register/login) with JWT
- Search endpoint using YouTube Data API (LEGAL: uses Data API to search & return metadata; DOES NOT download content)
- Feedback (ratings + comments) stored in MongoDB
- Playlists CRUD (user-specific)
- File upload for user-uploaded media (Multer) and secure download/serve of uploaded files
- Safe /download endpoint that only serves files uploaded to the server

Important legal note (read before using):
- This project DOES NOT implement or enable downloading/converting YouTube videos to MP3. Downloading YouTube content often violates YouTube's Terms of Service and copyright law. The /api/search endpoint returns metadata (and video IDs) so the frontend can embed or link to YouTube streams using official embeds. If you want to allow downloads, implement only for user-uploaded or rights-cleared files.

Setup:
1. Create a folder, copy this file as server.js
2. npm init -y
3. npm install express mongoose dotenv bcryptjs jsonwebtoken multer cors axios
4. Create a .env file with:
   MONGODB_URI=mongodb+srv://<user>:<pass>@cluster/...   (or mongodb://localhost:27017/musicapp)
   JWT_SECRET=some_secret_here
   YT_API_KEY=YOUR_YOUTUBE_DATA_API_KEY  (optional for search)
   PORT=4000
5. Run: node server.js

You can change storage for uploads to S3 or other cloud storage if needed.

*/

const express = require('express');
const mongoose = require('mongoose');
const dotenv = require('dotenv');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const cors = require('cors');
const axios = require('axios');

dotenv.config();

const app = express();
app.use(express.json());
app.use(cors());

const PORT = process.env.PORT || 4000;
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/musicapp';
const JWT_SECRET = process.env.JWT_SECRET || 'change_this_secret';
const YT_API_KEY = process.env.YT_API_KEY || '';

// ====== MongoDB Schemas ======
mongoose.connect(MONGODB_URI, { useNewUrlParser: true, useUnifiedTopology: true })
  .then(() => console.log('MongoDB connected'))
  .catch(err => console.error('MongoDB connection error:', err));

const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true },
  passwordHash: String,
  createdAt: { type: Date, default: Date.now }
});

const feedbackSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: false },
  songId: String, // can be YouTube videoId or internal id
  rating: { type: Number, min: 1, max: 5 },
  comment: String,
  createdAt: { type: Date, default: Date.now }
});

const playlistSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  title: String,
  items: [{ songId: String, title: String, meta: Object }],
  createdAt: { type: Date, default: Date.now }
});

const uploadSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  filename: String,
  originalName: String,
  mimeType: String,
  size: Number,
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', userSchema);
const Feedback = mongoose.model('Feedback', feedbackSchema);
const Playlist = mongoose.model('Playlist', playlistSchema);
const Upload = mongoose.model('Upload', uploadSchema);

// ====== Middleware ======
function authMiddleware(req, res, next) {
  const token = req.headers.authorization && req.headers.authorization.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Not authenticated' });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload; // { id, email }
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// ====== Multer setup for uploads ======
const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);

const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, UPLOAD_DIR);
  },
  filename: function (req, file, cb) {
    const unique = Date.now() + '-' + Math.round(Math.random() * 1e9);
    cb(null, unique + path.extname(file.originalname));
  }
});

const upload = multer({ storage, limits: { fileSize: 50 * 1024 * 1024 } }); // 50MB limit

// ====== Auth routes ======
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email & password required' });
    const existing = await User.findOne({ email });
    if (existing) return res.status(400).json({ error: 'Email already registered' });
    const salt = await bcrypt.genSalt(10);
    const hash = await bcrypt.hash(password, salt);
    const user = new User({ name, email, passwordHash: hash });
    await user.save();
    const token = jwt.sign({ id: user._id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user._id, name: user.name, email: user.email } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ error: 'Invalid credentials' });
    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) return res.status(400).json({ error: 'Invalid credentials' });
    const token = jwt.sign({ id: user._id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user._id, name: user.name, email: user.email } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ====== YouTube search (metadata only) ======
app.get('/api/search', async (req, res) => {
  try {
    const q = req.query.q;
    if (!q) return res.status(400).json({ error: 'q parameter required' });
    if (!YT_API_KEY) return res.status(500).json({ error: 'YT_API_KEY not configured on server' });

    const url = 'https://www.googleapis.com/youtube/v3/search';
    const params = {
      key: YT_API_KEY,
      part: 'snippet',
      q,
      maxResults: 12,
      type: 'video'
    };
    const r = await axios.get(url, { params });
    // return items directly so frontend can embed via videoId
    res.json({ items: r.data.items });
  } catch (err) {
    console.error('YT search error', err?.response?.data || err.message || err);
    res.status(500).json({ error: 'Search failed' });
  }
});

// ====== Feedback ======
app.post('/api/feedback', authMiddleware, async (req, res) => {
  try {
    const { songId, rating, comment } = req.body;
    if (!songId || !rating) return res.status(400).json({ error: 'songId and rating required' });
    const fb = new Feedback({ userId: req.user.id, songId, rating, comment });
    await fb.save();
    res.json({ success: true, feedback: fb });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/feedback/:songId', async (req, res) => {
  try {
    const songId = req.params.songId;
    const list = await Feedback.find({ songId }).sort({ createdAt: -1 }).limit(100);
    res.json({ items: list });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ====== Playlists ======
app.post('/api/playlists', authMiddleware, async (req, res) => {
  try {
    const { title, items } = req.body;
    const p = new Playlist({ userId: req.user.id, title, items: items || [] });
    await p.save();
    res.json({ playlist: p });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/playlists', authMiddleware, async (req, res) => {
  try {
    const list = await Playlist.find({ userId: req.user.id }).sort({ createdAt: -1 });
    res.json({ items: list });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/playlists/:id', authMiddleware, async (req, res) => {
  try {
    const p = await Playlist.findById(req.params.id);
    if (!p) return res.status(404).json({ error: 'Not found' });
    if (p.userId.toString() !== req.user.id) return res.status(403).json({ error: 'Forbidden' });
    res.json({ playlist: p });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/playlists/:id', authMiddleware, async (req, res) => {
  try {
    const p = await Playlist.findById(req.params.id);
    if (!p) return res.status(404).json({ error: 'Not found' });
    if (p.userId.toString() !== req.user.id) return res.status(403).json({ error: 'Forbidden' });
    p.title = req.body.title ?? p.title;
    p.items = req.body.items ?? p.items;
    await p.save();
    res.json({ playlist: p });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/playlists/:id', authMiddleware, async (req, res) => {
  try {
    const p = await Playlist.findById(req.params.id);
    if (!p) return res.status(404).json({ error: 'Not found' });
    if (p.userId.toString() !== req.user.id) return res.status(403).json({ error: 'Forbidden' });
    await p.remove();
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ====== Uploads ======
app.post('/api/upload', authMiddleware, upload.single('file'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
    const u = new Upload({
      userId: req.user.id,
      filename: req.file.filename,
      originalName: req.file.originalname,
      mimeType: req.file.mimetype,
      size: req.file.size
    });
    await u.save();
    res.json({ success: true, upload: u, url: `/uploads/${u.filename}` });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Upload failed' });
  }
});

// serve uploaded files (public)
app.use('/uploads', express.static(UPLOAD_DIR));

// secure download endpoint - only serves files that exist in Uploads collection
app.get('/api/download/:id', authMiddleware, async (req, res) => {
  try {
    const id = req.params.id;
    const record = await Upload.findById(id);
    if (!record) return res.status(404).json({ error: 'File not found' });
    // Optional: restrict that only owner or admins can download
    if (record.userId.toString() !== req.user.id) return res.status(403).json({ error: 'Forbidden' });
    const filePath = path.join(UPLOAD_DIR, record.filename);
    if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'File missing on server' });
    res.download(filePath, record.originalName);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ====== Simple health check ======
app.get('/api/ping', (req, res) => res.json({ ping: 'pong' }));

// ====== Start server ======
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));

// ====== Notes for extending ======
// - Add rate limiting, input validation, and stricter CORS in production.
// - Use cloud storage (S3, GCP) for large files; keep only metadata in DB.
// - For payments or subscriptions, integrate Stripe/Google Pay server-side SDKs.
// - To support social login (Google), implement OAuth2 (passport.js or google-auth-library).
// - To deploy, consider Render, Railway, Heroku (if still available), or a VPS.

           
