/**
 * ╔═══════════════════════════════════════════════╗
 * ║        DeskTime Backend API  v2.0             ║
 * ║    Node.js + Express + bcryptjs + JWT         ║
 * ╚═══════════════════════════════════════════════╝
 *
 *  SETUP:
 *    npm install
 *    node server.js          → http://localhost:3001
 *    npm run dev             → with auto-reload (nodemon)
 *
 *  ENV VARIABLES (optional):
 *    PORT=3001
 *    JWT_SECRET=your_secret_here
 */

const express  = require('express');
const cors     = require('cors');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const { v4: uuid } = require('uuid');

const app  = express();
const PORT = process.env.PORT || 3001;
const SECRET = process.env.JWT_SECRET || 'desktime_jwt_secret_change_in_production';

app.use(cors({ origin: '*', credentials: true }));
app.use(express.json({ limit: '2mb' }));

// ═════════════════════════════════════════
// SIMPLE IN-MEMORY STORE
// Replace with PostgreSQL / MongoDB in prod
// ═════════════════════════════════════════
const DB = {
  users:     [],   // [{id, name, email, password(hashed), role, color, createdAt}]
  events:    [],   // [{id, userId, …tracking fields…}]
  snapshots: [],   // [{id, userId, date, screenMins, deskMins, prodMins, efficiency}]
};

// ─── Seed demo users ───────────────────
(async () => {
  const h = async pw => bcrypt.hash(pw, 10);
  DB.users.push(
    { id:'admin',   name:'Admin User', email:'admin@desktime.app', password:await h('admin123'), role:'Admin',     color:'#22c55e', createdAt:new Date() },
    { id:'dev1',    name:'Alex Chen',  email:'alex@company.com',   password:await h('pass123'),  role:'Developer', color:'#3b82f6', createdAt:new Date() },
    { id:'design1', name:'Sara Kim',   email:'sara@company.com',   password:await h('pass123'),  role:'Designer',  color:'#8b5cf6', createdAt:new Date() },
  );
  console.log('✅  Demo users seeded: admin/admin123 · dev1/pass123');
})();

// ═════════════════════════════════════════
// HELPERS
// ═════════════════════════════════════════
const safeUser = u => { const { password, ...rest } = u; return rest; };
const today    = () => new Date().toISOString().split('T')[0];
const minOf60  = n  => Math.min(60, parseFloat((n || 0).toFixed(1)));

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token  = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    const { userId } = jwt.verify(token, SECRET);
    req.user = DB.users.find(u => u.id === userId);
    if (!req.user) return res.status(401).json({ error: 'User not found' });
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== 'Admin') return res.status(403).json({ error: 'Admin only' });
  next();
}

// ═════════════════════════════════════════
// AUTH  /api/auth/*
// ═════════════════════════════════════════

/**
 * POST /api/auth/register
 * Body: { id, name, email, password, role? }
 */
app.post('/api/auth/register', async (req, res) => {
  const { id, name, email, password, role } = req.body;
  if (!id || !name || !email || !password)
    return res.status(400).json({ error: 'id, name, email, password required' });
  if (password.length < 6)
    return res.status(400).json({ error: 'Password must be ≥ 6 chars' });
  if (DB.users.find(u => u.id === id))
    return res.status(409).json({ error: 'User ID already taken' });
  if (DB.users.find(u => u.email === email))
    return res.status(409).json({ error: 'Email already registered' });

  const colors = ['#22c55e','#3b82f6','#8b5cf6','#f59e0b','#ef4444','#06b6d4','#ec4899'];
  const user = {
    id, name, email,
    password: await bcrypt.hash(password, 10),
    role: role || 'Member',
    color: colors[Math.floor(Math.random() * colors.length)],
    createdAt: new Date(),
  };
  DB.users.push(user);
  res.status(201).json({ user: safeUser(user) });
});

/**
 * POST /api/auth/login
 * Body: { id, password }
 * Returns: { token, user, expiresIn }
 */
app.post('/api/auth/login', async (req, res) => {
  const { id, password } = req.body;
  const user = DB.users.find(u => u.id === id);
  if (!user || !(await bcrypt.compare(password, user.password)))
    return res.status(401).json({ error: 'Invalid credentials' });

  const token = jwt.sign({ userId: user.id }, SECRET, { expiresIn: '7d' });
  res.json({ token, expiresIn: '7d', user: safeUser(user) });
});

/** GET /api/auth/me */
app.get('/api/auth/me', authMiddleware, (req, res) => {
  res.json({ user: safeUser(req.user) });
});

// ═════════════════════════════════════════
// USERS  /api/users/*
// ═════════════════════════════════════════

/** GET /api/users  (admin) */
app.get('/api/users', authMiddleware, adminOnly, (req, res) => {
  res.json({ users: DB.users.map(safeUser) });
});

/** GET /api/users/:id */
app.get('/api/users/:id', authMiddleware, (req, res) => {
  const u = DB.users.find(u => u.id === req.params.id);
  if (!u) return res.status(404).json({ error: 'Not found' });
  if (req.user.role !== 'Admin' && req.user.id !== req.params.id)
    return res.status(403).json({ error: 'Forbidden' });
  res.json({ user: safeUser(u) });
});

/** PUT /api/users/:id */
app.put('/api/users/:id', authMiddleware, async (req, res) => {
  if (req.user.role !== 'Admin' && req.user.id !== req.params.id)
    return res.status(403).json({ error: 'Forbidden' });
  const idx = DB.users.findIndex(u => u.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Not found' });
  const { name, email, password, color, role } = req.body;
  if (name)  DB.users[idx].name  = name;
  if (email) DB.users[idx].email = email;
  if (color) DB.users[idx].color = color;
  if (role && req.user.role === 'Admin') DB.users[idx].role = role;
  if (password) DB.users[idx].password = await bcrypt.hash(password, 10);
  res.json({ user: safeUser(DB.users[idx]) });
});

/** DELETE /api/users/:id  (admin) */
app.delete('/api/users/:id', authMiddleware, adminOnly, (req, res) => {
  const idx = DB.users.findIndex(u => u.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Not found' });
  DB.users.splice(idx, 1);
  res.json({ deleted: req.params.id });
});

// ═════════════════════════════════════════
// EVENTS  /api/events/*
// ═════════════════════════════════════════
/**
 * POST /api/events
 *
 * Body schema:
 * {
 *   type:         'app' | 'browser_tab',   REQUIRED
 *   app:          string,                  e.g. "VS Code"
 *   url:          string | null,           full URL for browser_tab
 *   domain:       string | null,           e.g. "github.com"
 *   title:        string | null,           window/tab title
 *   startAt:      ISO 8601 string,         REQUIRED
 *   endAt:        ISO 8601 string,         REQUIRED
 *   keystrokes:   number,                  default 0
 *   mediaActive:  boolean,                 video/audio playing
 *   mouseEvents:  number,                  default 0
 * }
 *
 * Server-side logic:
 *   isGap       = gap >10s since last event for this user
 *   productive  = (keystrokes>0 || mediaActive) && !idleOver5Min
 *   idleOver5   = duration>5min && keystrokes=0 && !mediaActive && mouseEvents<5
 */
app.post('/api/events', authMiddleware, (req, res) => {
  const {
    type, app, url, domain, title,
    startAt, endAt,
    keystrokes = 0, mediaActive = false, mouseEvents = 0,
  } = req.body;

  if (!type || !startAt || !endAt)
    return res.status(400).json({ error: 'type, startAt, endAt required' });

  const start = new Date(startAt);
  const end   = new Date(endAt);
  if (isNaN(start) || isNaN(end))
    return res.status(400).json({ error: 'Invalid date format' });

  const durMins = (end - start) / 60000;

  // Idle detection
  const idleOver5 = durMins > 5 && keystrokes === 0 && !mediaActive && mouseEvents < 5;

  // Gap detection
  const lastEvent = DB.events
    .filter(e => e.userId === req.user.id)
    .sort((a, b) => new Date(b.endAt) - new Date(a.endAt))[0];
  const gapSecs = lastEvent ? (start - new Date(lastEvent.endAt)) / 1000 : 0;
  const isGap   = gapSecs > 10;

  const productive = (keystrokes > 0 || mediaActive) && !idleOver5;

  const event = {
    id:           uuid(),
    userId:       req.user.id,
    type,
    app:          app    || null,
    url:          url    || null,
    domain:       domain || null,
    title:        title  || null,
    startAt,
    endAt,
    durationMins: parseFloat(durMins.toFixed(2)),
    keystrokes,
    mediaActive,
    mouseEvents,
    productive,
    idleDetected: idleOver5,
    isGap,
    gapSecsBefore: Math.round(gapSecs),
    createdAt:    new Date(),
  };

  DB.events.push(event);
  res.status(201).json({ event });
});

/**
 * GET /api/events
 * Query: ?date=YYYY-MM-DD  &type=app|browser_tab  &limit=100  &offset=0
 */
app.get('/api/events', authMiddleware, (req, res) => {
  let events = DB.events.filter(e => e.userId === req.user.id);
  if (req.query.date) events = events.filter(e => e.startAt.startsWith(req.query.date));
  if (req.query.type) events = events.filter(e => e.type === req.query.type);

  events.sort((a, b) => new Date(b.startAt) - new Date(a.startAt));

  const limit  = Math.min(parseInt(req.query.limit)  || 100, 500);
  const offset = parseInt(req.query.offset) || 0;
  const total  = events.length;

  res.json({ events: events.slice(offset, offset + limit), total, limit, offset });
});

/** DELETE /api/events/:id */
app.delete('/api/events/:id', authMiddleware, (req, res) => {
  const idx = DB.events.findIndex(e => e.id === req.params.id && e.userId === req.user.id);
  if (idx === -1) return res.status(404).json({ error: 'Event not found' });
  DB.events.splice(idx, 1);
  res.json({ deleted: req.params.id });
});

// ═════════════════════════════════════════
// STATS  /api/stats/*
// ═════════════════════════════════════════

/**
 * GET /api/stats/summary?date=YYYY-MM-DD
 * Returns: { screenMins, deskMins, productiveMins, efficiency, gaps[], topApps[], topDomains[] }
 */
app.get('/api/stats/summary', authMiddleware, (req, res) => {
  const date   = req.query.date || today();
  const events = DB.events
    .filter(e => e.userId === req.user.id && e.startAt.startsWith(date))
    .sort((a, b) => new Date(a.startAt) - new Date(b.startAt));

  let screenMins = 0, deskMins = 0, prodMins = 0;
  const gaps = [], appMap = {}, domainMap = {};

  events.forEach((e, i) => {
    screenMins += e.durationMins;
    if (!e.isGap)            deskMins += e.durationMins;
    if (e.productive)        prodMins += e.durationMins;
    if (e.isGap && i > 0)   gaps.push({ from: events[i-1].endAt, to: e.startAt, secs: e.gapSecsBefore });
    if (e.app)    appMap[e.app]       = (appMap[e.app]       || 0) + e.durationMins;
    if (e.domain) domainMap[e.domain] = (domainMap[e.domain] || 0) + e.durationMins;
  });

  res.json({
    date,
    screenMins:    parseFloat(screenMins.toFixed(1)),
    deskMins:      parseFloat(deskMins.toFixed(1)),
    productiveMins:parseFloat(prodMins.toFixed(1)),
    efficiency:    deskMins > 0 ? Math.round(prodMins / deskMins * 100) : 0,
    eventCount:    events.length,
    gaps,
    topApps:     Object.entries(appMap).map(([a,m])=>({app:a,mins:parseFloat(m.toFixed(1))})).sort((a,b)=>b.mins-a.mins),
    topDomains:  Object.entries(domainMap).map(([d,m])=>({domain:d,mins:parseFloat(m.toFixed(1))})).sort((a,b)=>b.mins-a.mins),
  });
});

/**
 * GET /api/stats/hourly?date=YYYY-MM-DD
 * Returns 24-bucket breakdown with gap flags
 */
app.get('/api/stats/hourly', authMiddleware, (req, res) => {
  const date   = req.query.date || today();
  const events = DB.events.filter(e => e.userId === req.user.id && e.startAt.startsWith(date));

  const hours = Array.from({ length: 24 }, (_, h) => ({
    hour:      h,
    label:     `${h % 12 || 12}${h < 12 ? 'am' : 'pm'}`,
    screenMins:    0,
    deskMins:      0,
    productiveMins:0,
    idleMins:      0,
    isGap:     true,
    keystrokeTotal:0,
  }));

  events.forEach(e => {
    const h = new Date(e.startAt).getHours();
    if (h < 0 || h > 23) return;
    hours[h].isGap       = false;
    hours[h].screenMins  += e.durationMins;
    hours[h].keystrokeTotal += e.keystrokes || 0;
    if (!e.isGap)   hours[h].deskMins      += e.durationMins;
    if (e.productive) hours[h].productiveMins += e.durationMins;
    else              hours[h].idleMins       += e.durationMins;
  });

  hours.forEach(h => {
    h.screenMins     = minOf60(h.screenMins);
    h.deskMins       = minOf60(h.deskMins);
    h.productiveMins = minOf60(h.productiveMins);
    h.idleMins       = minOf60(h.idleMins);
  });

  res.json({ date, hours });
});

/**
 * GET /api/stats/weekly?from=YYYY-MM-DD
 * Returns 7-day breakdown
 */
app.get('/api/stats/weekly', authMiddleware, (req, res) => {
  const from = req.query.from
    ? new Date(req.query.from)
    : (() => { const d = new Date(); d.setDate(d.getDate() - d.getDay()); return d; })();

  const days = Array.from({ length: 7 }, (_, i) => {
    const d = new Date(from);
    d.setDate(from.getDate() + i);
    return d.toISOString().split('T')[0];
  });

  const result = days.map(date => {
    const ev = DB.events.filter(e => e.userId === req.user.id && e.startAt.startsWith(date));
    const screen = ev.reduce((s,e) => s+e.durationMins, 0);
    const desk   = ev.filter(e=>!e.isGap).reduce((s,e) => s+e.durationMins, 0);
    const prod   = ev.filter(e=>e.productive).reduce((s,e) => s+e.durationMins, 0);
    return {
      date,
      day:           ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'][new Date(date).getDay()],
      screenMins:    parseFloat(screen.toFixed(1)),
      deskMins:      parseFloat(desk.toFixed(1)),
      productiveMins:parseFloat(prod.toFixed(1)),
      efficiency:    desk > 0 ? Math.round(prod/desk*100) : 0,
      totalKeystrokes: ev.reduce((s,e) => s+(e.keystrokes||0), 0),
    };
  });

  res.json({ from: days[0], to: days[6], days: result });
});

/** GET /api/stats/apps?date=YYYY-MM-DD */
app.get('/api/stats/apps', authMiddleware, (req, res) => {
  const date   = req.query.date || today();
  const events = DB.events.filter(e => e.userId===req.user.id && e.startAt.startsWith(date) && e.app);

  const map = {};
  events.forEach(e => {
    if (!map[e.app]) map[e.app] = { app:e.app, totalMins:0, productiveMins:0, sessions:0, keystrokes:0 };
    map[e.app].totalMins     += e.durationMins;
    map[e.app].keystrokes    += e.keystrokes || 0;
    if (e.productive) map[e.app].productiveMins += e.durationMins;
    map[e.app].sessions++;
  });

  const apps = Object.values(map)
    .map(a => ({ ...a, totalMins:parseFloat(a.totalMins.toFixed(1)), productiveMins:parseFloat(a.productiveMins.toFixed(1)) }))
    .sort((a,b) => b.totalMins - a.totalMins);

  res.json({ date, apps });
});

/** GET /api/stats/browser?date=YYYY-MM-DD */
app.get('/api/stats/browser', authMiddleware, (req, res) => {
  const date   = req.query.date || today();
  const events = DB.events.filter(e => e.userId===req.user.id && e.startAt.startsWith(date) && e.type==='browser_tab');

  const map = {};
  events.forEach(e => {
    const key = e.domain || e.url || 'unknown';
    if (!map[key]) map[key] = { domain:key, title:e.title, totalMins:0, productiveMins:0, visits:0 };
    map[key].totalMins += e.durationMins;
    if (e.productive) map[key].productiveMins += e.durationMins;
    map[key].visits++;
  });

  const tabs = Object.values(map)
    .map(t => ({ ...t, totalMins:parseFloat(t.totalMins.toFixed(1)), productiveMins:parseFloat(t.productiveMins.toFixed(1)) }))
    .sort((a,b) => b.totalMins - a.totalMins);

  res.json({ date, tabs });
});

// ═════════════════════════════════════════
// SNAPSHOTS  (daily summaries)
// ═════════════════════════════════════════

/** POST /api/snapshots  — save end-of-day snapshot */
app.post('/api/snapshots', authMiddleware, (req, res) => {
  const { date, screenMins, deskMins, productiveMins } = req.body;
  if (!date) return res.status(400).json({ error: 'date required' });
  const snap = {
    id: uuid(),
    userId: req.user.id,
    date,
    screenMins:     screenMins || 0,
    deskMins:       deskMins   || 0,
    productiveMins: productiveMins || 0,
    efficiency:     deskMins > 0 ? Math.round(productiveMins / deskMins * 100) : 0,
    savedAt: new Date(),
  };
  DB.snapshots.push(snap);
  res.status(201).json({ snapshot: snap });
});

/** GET /api/snapshots?limit=30 */
app.get('/api/snapshots', authMiddleware, (req, res) => {
  const limit = parseInt(req.query.limit) || 30;
  const snaps = DB.snapshots
    .filter(s => s.userId === req.user.id)
    .sort((a,b) => new Date(b.date) - new Date(a.date))
    .slice(0, limit);
  res.json({ snapshots: snaps });
});

// ═════════════════════════════════════════
// TEAM  /api/team/*
// ═════════════════════════════════════════

/** GET /api/team/overview  (admin) — all users today */
app.get('/api/team/overview', authMiddleware, adminOnly, (req, res) => {
  const date = req.query.date || today();
  const team = DB.users.map(user => {
    const ev = DB.events.filter(e => e.userId===user.id && e.startAt.startsWith(date));
    const screen = ev.reduce((s,e)=>s+e.durationMins,0);
    const desk   = ev.filter(e=>!e.isGap).reduce((s,e)=>s+e.durationMins,0);
    const prod   = ev.filter(e=>e.productive).reduce((s,e)=>s+e.durationMins,0);
    const lastSeen = ev.length ? ev.sort((a,b)=>new Date(b.endAt)-new Date(a.endAt))[0].endAt : null;
    const onlineNow = lastSeen && (Date.now() - new Date(lastSeen)) < 10*60*1000;
    return {
      user:          safeUser(user),
      screenMins:    parseFloat(screen.toFixed(1)),
      deskMins:      parseFloat(desk.toFixed(1)),
      productiveMins:parseFloat(prod.toFixed(1)),
      efficiency:    desk>0?Math.round(prod/desk*100):0,
      online:        onlineNow,
      lastSeen,
    };
  });
  res.json({ date, team });
});

// ═════════════════════════════════════════
// HEALTH
// ═════════════════════════════════════════
app.get('/api/health', (_, res) => {
  res.json({
    status:  'ok',
    version: '2.0.0',
    uptime:  Math.round(process.uptime()),
    users:   DB.users.length,
    events:  DB.events.length,
    time:    new Date().toISOString(),
  });
});

// ═════════════════════════════════════════
// START
// ═════════════════════════════════════════
app.listen(PORT, () => {
  console.log('\n╔═══════════════════════════════════╗');
  console.log(`║  DeskTime API  →  :${PORT}           ║`);
  console.log('╚═══════════════════════════════════╝');
  console.log('\n  AUTH');
  console.log('  POST  /api/auth/register');
  console.log('  POST  /api/auth/login');
  console.log('  GET   /api/auth/me');
  console.log('\n  USERS (protected)');
  console.log('  GET   /api/users              (admin)');
  console.log('  GET   /api/users/:id');
  console.log('  PUT   /api/users/:id');
  console.log('  DELETE /api/users/:id         (admin)');
  console.log('\n  TRACKING EVENTS');
  console.log('  POST  /api/events');
  console.log('  GET   /api/events?date=&type=');
  console.log('  DELETE /api/events/:id');
  console.log('\n  STATS');
  console.log('  GET   /api/stats/summary?date=');
  console.log('  GET   /api/stats/hourly?date=');
  console.log('  GET   /api/stats/weekly?from=');
  console.log('  GET   /api/stats/apps?date=');
  console.log('  GET   /api/stats/browser?date=');
  console.log('\n  SNAPSHOTS');
  console.log('  POST  /api/snapshots');
  console.log('  GET   /api/snapshots?limit=');
  console.log('\n  TEAM (admin)');
  console.log('  GET   /api/team/overview?date=');
  console.log('\n  GET   /api/health\n');
});
