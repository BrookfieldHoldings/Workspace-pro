const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProd = process.env.NODE_ENV === 'production';
const dataDir = path.join(__dirname, 'data');
const uploadDir = path.join(__dirname, 'uploads');
fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(uploadDir, { recursive: true });
const db = new Database(path.join(dataDir, 'workspace.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 subject TEXT NOT NULL,
 body TEXT NOT NULL,
 read_at TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS files (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 original_name TEXT NOT NULL,
 stored_name TEXT NOT NULL,
 mime_type TEXT NOT NULL,
 size INTEGER NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS documents (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 title TEXT NOT NULL,
 content TEXT NOT NULL DEFAULT '',
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 title TEXT NOT NULL,
 event_date TEXT NOT NULL,
 event_time TEXT NOT NULL,
 location TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS contacts (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 name TEXT NOT NULL,
 email TEXT NOT NULL,
 note TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));
app.use(session({
  store: new SQLiteStore({ db: 'sessions.sqlite', dir: dataDir }),
  secret: process.env.SESSION_SECRET || 'CHANGE_THIS_DEMO_SECRET_BEFORE_DEPLOYMENT',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: isProd, maxAge: 1000 * 60 * 60 * 8 }
}));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false });
const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, uploadDir),
    filename: (_req, file, cb) => cb(null, crypto.randomUUID() + path.extname(file.originalname).slice(0, 12))
  }),
  limits: { fileSize: 10 * 1024 * 1024, files: 1 }
});

function cleanText(value, max = 5000) {
  return typeof value === 'string' ? value.trim().slice(0, max) : '';
}
function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Please sign in to continue.' });
  next();
}
function currentUser(req) {
  return db.prepare('SELECT id, name, email, created_at FROM users WHERE id = ?').get(req.session.userId);
}
app.use('/api/auth', authLimiter);

app.post('/api/auth/register', async (req, res) => {
  const name = cleanText(req.body.name, 80);
  const email = cleanText(req.body.email, 160).toLowerCase();
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (name.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 10) {
    return res.status(400).json({ error: 'Enter a name, valid email, and password of at least 10 characters.' });
  }
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare('INSERT INTO users (name,email,password_hash) VALUES (?,?,?)').run(name, email, hash);
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'Could not start your session.' });
      req.session.userId = Number(result.lastInsertRowid);
      res.status(201).json({ user: currentUser(req) });
    });
  } catch (err) {
    if (String(err.code).includes('SQLITE_CONSTRAINT')) return res.status(409).json({ error: 'An account with that email already exists.' });
    res.status(500).json({ error: 'Registration failed.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const email = cleanText(req.body.email, 160).toLowerCase();
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: 'Email or password is incorrect.' });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Could not start your session.' });
    req.session.userId = user.id;
    res.json({ user: currentUser(req) });
  });
});
app.post('/api/auth/logout', requireAuth, (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get('/api/auth/me', (req, res) => res.json({ user: req.session.userId ? currentUser(req) : null }));

app.get('/api/overview', requireAuth, (req, res) => {
  const id = req.session.userId;
  res.json({
    unread: db.prepare('SELECT COUNT(*) n FROM messages WHERE recipient_id=? AND read_at IS NULL').get(id).n,
    files: db.prepare('SELECT COUNT(*) n FROM files WHERE owner_id=?').get(id).n,
    documents: db.prepare('SELECT COUNT(*) n FROM documents WHERE owner_id=?').get(id).n,
    events: db.prepare("SELECT COUNT(*) n FROM events WHERE owner_id=? AND event_date >= date('now')").get(id).n,
    contacts: db.prepare('SELECT COUNT(*) n FROM contacts WHERE owner_id=?').get(id).n
  });
});

app.get('/api/users', requireAuth, (req, res) => {
  const q = '%' + cleanText(req.query.q, 80) + '%';
  res.json(db.prepare('SELECT id,name,email FROM users WHERE id != ? AND (name LIKE ? OR email LIKE ?) ORDER BY name LIMIT 50').all(req.session.userId, q, q));
});

app.get('/api/messages', requireAuth, (req, res) => {
  const id = req.session.userId;
  const rows = db.prepare(`SELECT m.id,m.subject,m.body,m.read_at,m.created_at,
    u.id AS other_id,u.name AS other_name,u.email AS other_email,
    CASE WHEN m.sender_id=? THEN 'sent' ELSE 'inbox' END AS folder
    FROM messages m JOIN users u ON u.id=CASE WHEN m.sender_id=? THEN m.recipient_id ELSE m.sender_id END
    WHERE m.sender_id=? OR m.recipient_id=? ORDER BY m.created_at DESC`).all(id,id,id,id);
  res.json(rows);
});
app.post('/api/messages', requireAuth, (req, res) => {
  const to = Number(req.body.recipientId);
  const subject = cleanText(req.body.subject, 160);
  const body = cleanText(req.body.body, 10000);
  if (!Number.isInteger(to) || to === req.session.userId || !subject || !body) return res.status(400).json({ error: 'Choose a recipient and enter a subject and message.' });
  if (!db.prepare('SELECT id FROM users WHERE id=?').get(to)) return res.status(404).json({ error: 'Recipient not found.' });
  const result = db.prepare('INSERT INTO messages(sender_id,recipient_id,subject,body) VALUES(?,?,?,?)').run(req.session.userId,to,subject,body);
  res.status(201).json({ id: Number(result.lastInsertRowid) });
});
app.patch('/api/messages/:id/read', requireAuth, (req, res) => {
  const result = db.prepare('UPDATE messages SET read_at=CURRENT_TIMESTAMP WHERE id=? AND recipient_id=?').run(Number(req.params.id),req.session.userId);
  if (!result.changes) return res.status(404).json({ error: 'Message not found.' });
  res.json({ ok: true });
});

app.get('/api/files', requireAuth, (req, res) => res.json(db.prepare('SELECT id,original_name,mime_type,size,created_at FROM files WHERE owner_id=? ORDER BY created_at DESC').all(req.session.userId)));
app.post('/api/files', requireAuth, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Choose a file first.' });
  const result = db.prepare('INSERT INTO files(owner_id,original_name,stored_name,mime_type,size) VALUES(?,?,?,?,?)')
    .run(req.session.userId, path.basename(req.file.originalname).slice(0,255), req.file.filename, req.file.mimetype, req.file.size);
  res.status(201).json({ id: Number(result.lastInsertRowid), name: req.file.originalname });
});
app.get('/api/files/:id/download', requireAuth, (req, res) => {
  const file = db.prepare('SELECT * FROM files WHERE id=? AND owner_id=?').get(Number(req.params.id),req.session.userId);
  if (!file) return res.status(404).json({ error: 'File not found.' });
  res.download(path.join(uploadDir,file.stored_name), file.original_name);
});
app.delete('/api/files/:id', requireAuth, (req, res) => {
  const file = db.prepare('SELECT * FROM files WHERE id=? AND owner_id=?').get(Number(req.params.id),req.session.userId);
  if (!file) return res.status(404).json({ error: 'File not found.' });
  try { fs.unlinkSync(path.join(uploadDir,file.stored_name)); } catch {}
  db.prepare('DELETE FROM files WHERE id=?').run(file.id);
  res.json({ ok: true });
});

app.get('/api/documents', requireAuth, (req, res) => res.json(db.prepare('SELECT id,title,updated_at FROM documents WHERE owner_id=? ORDER BY updated_at DESC').all(req.session.userId)));
app.post('/api/documents', requireAuth, (req, res) => {
  const title = cleanText(req.body.title,160) || 'Untitled document';
  const content = cleanText(req.body.content,50000);
  const result = db.prepare('INSERT INTO documents(owner_id,title,content) VALUES(?,?,?)').run(req.session.userId,title,content);
  res.status(201).json({ id: Number(result.lastInsertRowid) });
});
app.get('/api/documents/:id', requireAuth, (req, res) => {
  const doc = db.prepare('SELECT id,title,content,updated_at FROM documents WHERE id=? AND owner_id=?').get(Number(req.params.id),req.session.userId);
  if (!doc) return res.status(404).json({ error: 'Document not found.' });
  res.json(doc);
});
app.put('/api/documents/:id', requireAuth, (req, res) => {
  const title = cleanText(req.body.title,160) || 'Untitled document';
  const content = cleanText(req.body.content,50000);
  const result = db.prepare('UPDATE documents SET title=?,content=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND owner_id=?').run(title,content,Number(req.params.id),req.session.userId);
  if (!result.changes) return res.status(404).json({ error: 'Document not found.' });
  res.json({ ok: true });
});
app.delete('/api/documents/:id', requireAuth, (req, res) => {
  const result = db.prepare('DELETE FROM documents WHERE id=? AND owner_id=?').run(Number(req.params.id),req.session.userId);
  if (!result.changes) return res.status(404).json({ error: 'Document not found.' });
  res.json({ ok: true });
});

app.get('/api/events', requireAuth, (req, res) => res.json(db.prepare('SELECT id,title,event_date,event_time,location FROM events WHERE owner_id=? ORDER BY event_date,event_time').all(req.session.userId)));
app.post('/api/events', requireAuth, (req, res) => {
  const title = cleanText(req.body.title,160), date = cleanText(req.body.date,10), time = cleanText(req.body.time,40), location = cleanText(req.body.location,200);
  if (!title || !/^\d{4}-\d{2}-\d{2}$/.test(date) || !time) return res.status(400).json({ error: 'Enter an event title, date and time.' });
  const result = db.prepare('INSERT INTO events(owner_id,title,event_date,event_time,location) VALUES(?,?,?,?,?)').run(req.session.userId,title,date,time,location);
  res.status(201).json({ id: Number(result.lastInsertRowid) });
});
app.delete('/api/events/:id', requireAuth, (req, res) => {
  const result = db.prepare('DELETE FROM events WHERE id=? AND owner_id=?').run(Number(req.params.id),req.session.userId);
  if (!result.changes) return res.status(404).json({ error: 'Event not found.' });
  res.json({ ok: true });
});

app.get('/api/contacts', requireAuth, (req, res) => res.json(db.prepare('SELECT id,name,email,note FROM contacts WHERE owner_id=? ORDER BY name').all(req.session.userId)));
app.post('/api/contacts', requireAuth, (req, res) => {
  const name = cleanText(req.body.name,100), email = cleanText(req.body.email,160), note = cleanText(req.body.note,500);
  if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Enter a name and valid email.' });
  const result = db.prepare('INSERT INTO contacts(owner_id,name,email,note) VALUES(?,?,?,?)').run(req.session.userId,name,email,note);
  res.status(201).json({ id: Number(result.lastInsertRowid) });
});
app.delete('/api/contacts/:id', requireAuth, (req, res) => {
  const result = db.prepare('DELETE FROM contacts WHERE id=? AND owner_id=?').run(Number(req.params.id),req.session.userId);
  if (!result.changes) return res.status(404).json({ error: 'Contact not found.' });
  res.json({ ok: true });
});

app.use(express.static(path.join(__dirname,'public')));
app.get('*', (_req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.use((err,req,res,next)=>{
  if (err instanceof multer.MulterError) return res.status(400).json({ error: err.code === 'LIMIT_FILE_SIZE' ? 'Maximum file size is 10 MB.' : 'Upload rejected.' });
  console.error(err);
  res.status(500).json({ error: 'Something went wrong.' });
});
app.listen(PORT,()=>console.log(`WorkSpace Pro running at http://localhost:${PORT}`));
