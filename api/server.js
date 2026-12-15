const express = require('express');
const crypto = require('crypto');
const { spawn, execSync } = require('child_process');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ==========================================
// IN-MEMORY MAP & SET DATABASE
// ==========================================
const usersDB = new Map();             // username -> { passwordHash }
const sessionsDB = new Map();          // sessionToken -> username
const loggedOutTokensSet = new Set();  // Set of logged-out session tokens
const phonesDB = new Map();            // phoneId -> PhoneObject
const revokedPhonesSet = new Set();    // Set of revoked phoneId strings

function hashPassword(pwd) {
  return crypto.createHash('sha256').update(pwd).digest('hex');
}

// Seed default admin account (can also register new accounts at /register)
usersDB.set('admin', { passwordHash: hashPassword('admin123') });

function generateSimNumber() {
  const bytes = crypto.randomBytes(6);
  const num = parseInt(bytes.toString('hex'), 16).toString().slice(0, 10).padEnd(10, '0');
  const iccid = '8901' + crypto.randomBytes(8).toString('hex').toUpperCase().slice(0, 15);
  return {
    phoneNumber: `+1-${num.slice(0, 3)}-${num.slice(3, 6)}-${num.slice(6, 10)}`,
    iccid
  };
}

function isPhoneRevoked(phone) {
  return revokedPhonesSet.has(phone.id) || phone.revoked === true || phone.status === 'revoked';
}

function createCloudPhoneRecord(owner, { name, model, androidVersion } = {}) {
  const id = 'cp-' + crypto.randomBytes(4).toString('hex');
  const phone = {
    id,
    owner,
    name: name || `CloudPhone-${id.slice(3)}`,
    model: model || 'Google Pixel 9 Pro',
    androidVersion: androidVersion || 'Android 15',
    status: 'stopped', // 'running' | 'stopped' | 'revoked'
    revoked: false,
    revokedAt: null,
    wifi: {
      enabled: true,
      connectedNetwork: 'CloudNet-5G',
      availableNetworks: ['CloudNet-5G', 'AndroidVirt-WiFi', 'Starlink-Guest', 'Lab-Mesh']
    },
    mobileData: {
      enabled: false
    },
    sim: null,
    installedApps: ['YouTube', 'Browser', 'Termux'],
    createdAt: new Date().toISOString()
  };
  phonesDB.set(id, phone);
  return phone;
}

function setPhoneRevoked(phone) {
  revokedPhonesSet.add(phone.id);
  phone.status = 'revoked';
  phone.revoked = true;
  phone.revokedAt = new Date().toISOString();
  phone.wifi.enabled = false;
  phone.wifi.connectedNetwork = null;
  phone.mobileData.enabled = false;
  phonesDB.set(phone.id, phone);
  return phone;
}

function clearPhoneRevoked(phone) {
  revokedPhonesSet.delete(phone.id);
  phone.revoked = false;
  phone.revokedAt = null;
  if (phone.status === 'revoked') {
    phone.status = 'stopped';
  }
  phonesDB.set(phone.id, phone);
  return phone;
}

// ==========================================
// AUTHENTICATION ROUTES (/register, /login, /logout)
// ==========================================
function extractSessionToken(req) {
  const cookieHeader = req.headers.cookie || '';
  const match = cookieHeader.match(/session_token=([a-f0-9]+)/);
  return match ? match[1] : null;
}

function getSessionUser(req) {
  const token = extractSessionToken(req);
  if (!token || loggedOutTokensSet.has(token)) return null;
  return sessionsDB.get(token) || null;
}

function requireAuth(req, res, next) {
  const user = getSessionUser(req);
  if (!user) return res.status(401).json({ error: 'Unauthorized. Please log in.' });
  req.user = user;
  next();
}

// GET /register - HTML prompt for username & password
app.get('/register', (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html>
    <head>
      <title>Register - Cloud Phone OS</title>
      <style>
        body { font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .card { background: #1e293b; padding: 2rem; border-radius: 12px; width: 320px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }
        input { width: 100%; padding: 10px; margin: 8px 0 16px; border-radius: 6px; border: 1px solid #334155; background: #0f172a; color: white; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background: #3b82f6; color: white; border: none; border-radius: 6px; font-weight: bold; cursor: pointer; }
        button:hover { background: #2563eb; }
        a { color: #94a3b8; font-size: 0.9rem; display: block; text-align: center; margin-top: 12px; }
      </style>
    </head>
    <body>
      <div class="card">
        <h2>Create Account</h2>
        <form method="POST" action="/register">
          <label>Username</label>
          <input type="text" name="username" placeholder="Enter username" required />
          <label>Password</label>
          <input type="password" name="password" placeholder="Enter password" required />
          <button type="submit">Register</button>
        </form>
        <a href="/login">Already have an account? Login</a>
      </div>
    </body>
    </html>
  `);
});

app.post('/register', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).send('Username and password required.');
  if (usersDB.has(username)) return res.status(400).send('Username already exists. <a href="/register">Try again</a>');

  usersDB.set(username, { passwordHash: hashPassword(password) });
  res.redirect('/login');
});

// GET /login - HTML prompt for username & password
app.get('/login', (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html>
    <head>
      <title>Login - Cloud Phone OS</title>
      <style>
        body { font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .card { background: #1e293b; padding: 2rem; border-radius: 12px; width: 320px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }
        input { width: 100%; padding: 10px; margin: 8px 0 16px; border-radius: 6px; border: 1px solid #334155; background: #0f172a; color: white; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background: #10b981; color: white; border: none; border-radius: 6px; font-weight: bold; cursor: pointer; }
        button:hover { background: #059669; }
        a { color: #94a3b8; font-size: 0.9rem; display: block; text-align: center; margin-top: 12px; }
      </style>
    </head>
    <body>
      <div class="card">
        <h2>Cloud Phone Login</h2>
        <form method="POST" action="/login">
          <label>Username</label>
          <input type="text" name="username" placeholder="Enter username" required />
          <label>Password</label>
          <input type="password" name="password" placeholder="Enter password" required />
          <button type="submit">Login</button>
        </form>
        <a href="/register">Need an account? Register</a>
      </div>
    </body>
    </html>
  `);
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const user = usersDB.get(username);
  if (!user || user.passwordHash !== hashPassword(password)) {
    return res.status(401).send('Invalid credentials. <a href="/login">Back to login</a>');
  }
  const token = crypto.randomBytes(24).toString('hex');
  loggedOutTokensSet.delete(token);
  sessionsDB.set(token, username);
  res.setHeader('Set-Cookie', `session_token=${token}; HttpOnly; Path=/`);
  res.redirect('/');
});

// POST /logout - Record token in loggedOutTokensSet and clear session
app.post('/logout', (req, res) => {
  const token = extractSessionToken(req);
  if (token) {
    loggedOutTokensSet.add(token);
    sessionsDB.delete(token);
  }
  res.setHeader('Set-Cookie', 'session_token=; Max-Age=0; HttpOnly; Path=/');
  res.redirect('/login');
});

// ==========================================
// CLOUD PHONE API ROUTES
// ==========================================

// List all cloud phones for logged-in user
app.get('/api/phones', requireAuth, (req, res) => {
  const list = Array.from(phonesDB.values())
    .filter(p => p.owner === req.user)
    .map(p => ({ ...p, revoked: isPhoneRevoked(p) }));
  res.json(list);
});

// GET /api/revoked/phones - Inspect revokedPhonesSet for logged-in user
app.get('/api/revoked/phones', requireAuth, (req, res) => {
  const userRevokedIds = Array.from(revokedPhonesSet).filter(id => {
    const phone = phonesDB.get(id);
    return phone && phone.owner === req.user;
  });

  const phones = userRevokedIds
    .map(id => phonesDB.get(id))
    .filter(Boolean)
    .map(p => ({ ...p, revoked: true }));

  res.json({
    count: userRevokedIds.length,
    totalSetSize: revokedPhonesSet.size,
    revokedIds: userRevokedIds,
    phones
  });
});

// Create a new cloud phone
app.post('/api/phones', requireAuth, (req, res) => {
  const { name, model, androidVersion } = req.body;
  const phone = createCloudPhoneRecord(req.user, { name, model, androidVersion });
  res.json(phone);
});

// POST /api/revoke/phone - Add phoneId to revokedPhonesSet and optionally create a new cloud phone
app.post('/api/revoke/phone', requireAuth, (req, res) => {
  const phoneId = req.body.phoneId || req.body.id || req.query.phoneId;
  if (!phoneId) {
    return res.status(400).json({ error: 'phoneId is required.' });
  }
  const phone = phonesDB.get(phoneId);
  if (!phone || phone.owner !== req.user) {
    return res.status(404).json({ error: 'Phone not found.' });
  }

  setPhoneRevoked(phone);

  let replacementPhone = null;
  if (req.body.createNew) {
    replacementPhone = createCloudPhoneRecord(req.user, req.body.newPhone || {});
  }

  res.json({
    success: true,
    revokedCount: revokedPhonesSet.size,
    message: replacementPhone
      ? `Cloud phone ${phone.id} added to revoked Set and new phone ${replacementPhone.id} created.`
      : `Cloud phone ${phone.id} added to revoked Set.`,
    phone,
    replacementPhone
  });
});

// POST /api/unrevoke/phone - Remove phoneId from revokedPhonesSet
app.post('/api/unrevoke/phone', requireAuth, (req, res) => {
  const phoneId = req.body.phoneId || req.body.id || req.query.phoneId;
  if (!phoneId) {
    return res.status(400).json({ error: 'phoneId is required.' });
  }
  const phone = phonesDB.get(phoneId);
  if (!phone || phone.owner !== req.user) {
    return res.status(404).json({ error: 'Phone not found.' });
  }

  clearPhoneRevoked(phone);

  res.json({
    success: true,
    revokedCount: revokedPhonesSet.size,
    message: `Cloud phone ${phone.id} removed from revoked Set.`,
    phone
  });
});

// Update phone state (Start, Stop, Revoke, Wi-Fi, Mobile Data, SIM Insert, Install App)
app.post('/api/phones/:id/action', requireAuth, (req, res) => {
  const phone = phonesDB.get(req.params.id);
  if (!phone || phone.owner !== req.user) return res.status(404).json({ error: 'Phone not found' });

  const { action, payload } = req.body;

  if (isPhoneRevoked(phone) && action !== 'delete' && action !== 'unrevoke') {
    return res.status(403).json({ error: 'This cloud phone is in the revoked Set and cannot be modified.' });
  }

  switch (action) {
    case 'start':
      phone.status = 'running';
      break;
    case 'stop':
      phone.status = 'stopped';
      break;
    case 'revoke':
      setPhoneRevoked(phone);
      return res.json(phone);
    case 'unrevoke':
      clearPhoneRevoked(phone);
      return res.json(phone);
    case 'toggleWifi':
      phone.wifi.enabled = !phone.wifi.enabled;
      if (!phone.wifi.enabled) phone.wifi.connectedNetwork = null;
      else if (!phone.wifi.connectedNetwork) phone.wifi.connectedNetwork = phone.wifi.availableNetworks[0];
      break;
    case 'connectWifi':
      phone.wifi.enabled = true;
      phone.wifi.connectedNetwork = payload.network;
      break;
    case 'toggleMobileData':
      if (!phone.sim) return res.status(400).json({ error: 'Insert a SIM card first!' });
      phone.mobileData.enabled = !phone.mobileData.enabled;
      break;
    case 'insertSim':
      const simData = generateSimNumber();
      phone.sim = {
        carrier: payload?.carrier || 'CloudMobile 5G',
        number: simData.phoneNumber,
        iccid: simData.iccid
      };
      break;
    case 'ejectSim':
      phone.sim = null;
      phone.mobileData.enabled = false;
      break;
    case 'installApp':
      if (payload?.appName && !phone.installedApps.includes(payload.appName)) {
        phone.installedApps.push(payload.appName);
      }
      break;
    default:
      return res.status(400).json({ error: 'Unknown action' });
  }

  phonesDB.set(phone.id, phone);
  res.json(phone);
});

// Delete a cloud phone
app.delete('/api/phones/:id', requireAuth, (req, res) => {
  const phone = phonesDB.get(req.params.id);
  if (!phone || phone.owner !== req.user) return res.status(404).json({ error: 'Phone not found' });
  revokedPhonesSet.delete(phone.id);
  phonesDB.delete(req.params.id);
  res.json({ success: true });
});

// ==========================================
// VIRTUAL APP BACKENDS (YouTube & Termux)
// ==========================================

// Fetch YouTube videos WITHOUT an API Key
app.get('/api/phones/:id/youtube', requireAuth, async (req, res) => {
  const phone = phonesDB.get(req.params.id);
  if (!phone || phone.owner !== req.user) return res.status(404).json({ error: 'Phone not found' });
  if (isPhoneRevoked(phone)) return res.status(403).json({ error: 'Device revoked' });

  const hasInternet = phone.wifi.enabled || (phone.sim && phone.mobileData.enabled);
  if (!hasInternet) {
    return res.status(503).json({ error: 'NO_INTERNET', message: 'No Internet Connection. Enable Wi-Fi or Mobile Data.' });
  }

  const query = req.query.q || 'lofi hip hop';
  try {
    const searchUrl = `https://www.youtube.com/results?search_query=${encodeURIComponent(query)}`;
    const response = await fetch(searchUrl, {
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36'
      }
    });
    const html = await response.text();

    const match = html.match(/var ytInitialData = ({.*?});<\/script>/);
    const videos = [];

    if (match && match[1]) {
      const data = JSON.parse(match[1]);
      const contents = data?.contents?.twoColumnSearchResultsRenderer?.primaryContents?.sectionListRenderer?.contents?.[0]?.itemSectionRenderer?.contents || [];

      for (const item of contents) {
        if (item.videoRenderer) {
          const v = item.videoRenderer;
          videos.push({
            videoId: v.videoId,
            title: v.title?.runs?.[0]?.text || 'Untitled Video',
            channel: v.ownerText?.runs?.[0]?.text || 'Unknown Channel',
            duration: v.lengthText?.simpleText || 'LIVE',
            views: v.viewCountText?.simpleText || '',
            thumbnail: v.thumbnail?.thumbnails?.[0]?.url || ''
          });
        }
        if (videos.length >= 8) break;
      }
    }

    res.json({ query, videos });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch YouTube results: ' + err.message });
  }
});

// Termux Command Execution (supports both spawn and execSync)
app.post('/api/phones/:id/termux', requireAuth, (req, res) => {
  const phone = phonesDB.get(req.params.id);
  if (!phone || phone.owner !== req.user) return res.status(404).json({ error: 'Phone not found' });
  if (isPhoneRevoked(phone)) return res.status(403).json({ error: 'Device revoked' });
  if (phone.status !== 'running') return res.status(400).json({ error: 'Phone must be running to use Termux.' });

  const { command, mode } = req.body; // mode: 'execSync' | 'spawn'
  if (!command || !command.trim()) return res.status(400).json({ error: 'Empty command' });

  const netCommands = ['curl', 'wget', 'ping', 'apt', 'pkg', 'npm', 'git'];
  const baseCmd = command.trim().split(/\s+/)[0];
  const hasInternet = phone.wifi.enabled || (phone.sim && phone.mobileData.enabled);

  if (netCommands.includes(baseCmd) && !hasInternet) {
    return res.json({
      output: `termux: ${baseCmd}: Temporary failure in name resolution (No Internet Connection)\n`
    });
  }

  if (mode === 'execSync') {
    try {
      const stdout = execSync(command, { timeout: 5000, encoding: 'utf8' });
      return res.json({ mode: 'execSync', output: stdout || '(Command executed with no output)' });
    } catch (err) {
      return res.json({
        mode: 'execSync',
        output: (err.stdout || '') + (err.stderr || err.message)
      });
    }
  } else {
    const child = spawn(command, { shell: true });
    let output = '';

    const timer = setTimeout(() => {
      child.kill();
      output += '\n[Process terminated: 5s timeout]';
    }, 5000);

    child.stdout.on('data', (data) => { output += data.toString(); });
    child.stderr.on('data', (data) => { output += data.toString(); });

    child.on('close', (code) => {
      clearTimeout(timer);
      res.json({
        mode: 'spawn',
        exitCode: code,
        output: output || `(Process exited with code ${code})`
      });
    });

    child.on('error', (err) => {
      clearTimeout(timer);
      res.json({ mode: 'spawn', output: `Spawn error: ${err.message}` });
    });
  }
});

// ==========================================
// MAIN DASHBOARD HTML (Requires Login)
// ==========================================
app.get('/', (req, res) => {
  const user = getSessionUser(req);
  if (!user) return res.redirect('/login');

  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Cloud Android OS Dashboard</title>
  <style>
    :root {
      --bg: #0b0f19;
      --panel: #131b2e;
      --border: #23304d;
      --primary: #3b82f6;
      --success: #10b981;
      --danger: #ef4444;
      --warning: #f59e0b;
      --text: #f1f5f9;
      --muted: #94a3b8;
    }
    * { box-sizing: border-box; font-family: 'Segoe UI', system-ui, sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); display: flex; flex-direction: column; height: 100vh; }
    header {
      background: var(--panel); border-bottom: 1px solid var(--border);
      padding: 12px 24px; display: flex; justify-content: space-between; align-items: center;
    }
    .main-grid {
      display: grid; grid-template-columns: 340px 1fr 410px; gap: 16px;
      padding: 16px; flex: 1; overflow: hidden;
    }
    .card {
      background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
      padding: 16px; display: flex; flex-direction: column; overflow-y: auto;
    }
    h2, h3 { margin-top: 0; font-size: 1.05rem; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
    label { font-size: 0.85rem; color: var(--muted); display: block; margin-top: 10px; }
    input, select {
      width: 100%; padding: 8px 10px; margin-top: 4px; border-radius: 6px;
      border: 1px solid var(--border); background: #0b0f19; color: white;
    }
    button {
      padding: 8px 12px; border: none; border-radius: 6px; cursor: pointer;
      font-weight: 600; font-size: 0.85rem; transition: 0.15s;
    }
    .btn-primary { background: var(--primary); color: white; }
    .btn-success { background: var(--success); color: white; }
    .btn-danger { background: var(--danger); color: white; }
    .btn-warning { background: var(--warning); color: #000; }
    .btn-ghost { background: #1e293b; color: var(--text); border: 1px solid var(--border); }
    button:disabled { opacity: 0.4; cursor: not-allowed; }

    /* Phone List Items */
    .phone-item {
      background: #0f1626; border: 1px solid var(--border); border-radius: 8px;
      padding: 12px; margin-bottom: 10px; cursor: pointer;
    }
    .phone-item.active { border-color: var(--primary); background: #17233d; }
    .badge {
      font-size: 0.72rem; padding: 2px 8px; border-radius: 99px; font-weight: bold; text-transform: uppercase;
      display: inline-block;
    }
    .badge-running { background: rgba(16,185,129,0.2); color: #34d399; }
    .badge-stopped { background: rgba(148,163,184,0.2); color: #cbd5e1; }
    .badge-revoked { background: rgba(239,68,68,0.2); color: #f87171; border: 1px solid rgba(239,68,68,0.4); }

    /* Hardware Controls */
    .control-row {
      display: flex; justify-content: space-between; align-items: center;
      padding: 10px 0; border-bottom: 1px solid var(--border);
    }

    /* Android Emulator Frame */
    .phone-chassis {
      width: 350px; height: 660px; margin: auto; background: #000;
      border: 10px solid #27324a; border-radius: 36px; display: flex;
      flex-direction: column; overflow: hidden; box-shadow: 0 20px 50px rgba(0,0,0,0.7);
      position: relative;
    }
    .status-bar {
      background: #090d16; padding: 6px 16px; font-size: 0.75rem;
      display: flex; justify-content: space-between; color: #cbd5e1;
    }
    .phone-screen {
      flex: 1; background: linear-gradient(135deg, #1e293b, #0f172a);
      display: flex; flex-direction: column; overflow: hidden; position: relative;
    }
    .nav-bar {
      background: #090d16; padding: 8px; display: flex; justify-content: space-around;
      border-top: 1px solid #1e293b;
    }
    .nav-bar button { background: transparent; color: #94a3b8; font-size: 1rem; }

    /* Home Screen App Grid */
    .app-grid {
      display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; padding: 24px;
    }
    .app-icon {
      display: flex; flex-direction: column; align-items: center; cursor: pointer; text-align: center;
    }
    .app-icon-box {
      width: 54px; height: 54px; border-radius: 14px; display: flex;
      align-items: center; justify-content: center; font-size: 1.5rem; margin-bottom: 6px;
    }
    .app-icon span { font-size: 0.78rem; }

    /* App Views inside Phone */
    .app-view { flex: 1; display: flex; flex-direction: column; background: #0f172a; overflow-y: auto; }
    .app-header { padding: 10px; background: #1e293b; font-weight: bold; display: flex; gap: 6px; align-items: center; }
    .no-net-banner {
      flex: 1; display: flex; flex-direction: column; align-items: center;
      justify-content: center; text-align: center; padding: 20px; color: var(--muted);
    }

    /* Termux UI */
    .termux-screen {
      background: #000; color: #22c55e; font-family: 'Courier New', monospace;
      padding: 10px; flex: 1; overflow-y: auto; font-size: 0.8rem; white-space: pre-wrap;
    }
    .termux-input-bar { display: flex; background: #111; padding: 6px; gap: 4px; border-top: 1px solid #222; }
    .termux-input-bar input { margin: 0; font-family: monospace; font-size: 0.8rem; }

    /* YouTube Cards */
    .yt-card {
      display: flex; gap: 8px; padding: 8px; border-bottom: 1px solid #1e293b; cursor: pointer;
    }
    .yt-card:hover { background: #1e293b; }
    .yt-card img { width: 100px; height: 56px; object-fit: cover; border-radius: 4px; }
    .yt-meta { font-size: 0.75rem; }
  </style>
</head>
<body>
  <header>
    <div>
      <strong>☁️ Cloud Android OS</strong>
      <span style="color:var(--muted); font-size:0.85rem;">| Map + Set Store</span>
      <span id="revokedSetBadge" class="badge badge-revoked" style="margin-left:10px; cursor:pointer;" onclick="inspectRevokedSet()" title="Click to inspect revokedPhonesSet">Revoked Set: 0</span>
    </div>
    <div style="display:flex; align-items:center; gap:16px;">
      <span style="font-size:0.9rem;">User: <strong>${user}</strong></span>
      <form method="POST" action="/logout" style="margin:0;">
        <button type="submit" class="btn-danger">Logout</button>
      </form>
    </div>
  </header>

  <div class="main-grid">
    <!-- LEFT COLUMN: CREATE & LIST CLOUD PHONES -->
    <div class="card">
      <h2>Create Cloud Phone</h2>
      <label>Device Name</label>
      <input type="text" id="newPhoneName" placeholder="e.g. Dev-Device-01" />

      <label>Generate Device Model</label>
      <select id="newPhoneModel">
        <option value="Google Pixel 9 Pro">Google Pixel 9 Pro</option>
        <option value="Samsung Galaxy S25 Ultra">Samsung Galaxy S25 Ultra</option>
        <option value="OnePlus 13">OnePlus 13</option>
        <option value="Xiaomi 15 Pro">Xiaomi 15 Pro</option>
        <option value="ROG Phone 9">ASUS ROG Phone 9</option>
      </select>

      <label>Android OS Version</label>
      <select id="newPhoneOS">
        <option value="Android 15">Android 15 (Vanilla Ice Cream)</option>
        <option value="Android 14">Android 14 (Upside Down Cake)</option>
        <option value="Android 13">Android 13 (Tiramisu)</option>
      </select>

      <button class="btn-primary" style="margin-top:12px; width:100%;" onclick="createPhone()">+ Generate Cloud Phone</button>

      <h2 style="margin-top:24px;">Cloud Phone Instances</h2>
      <div id="phoneList"></div>
    </div>

    <!-- MIDDLE COLUMN: HARDWARE, NETWORK, SIM & APP MANAGER -->
    <div class="card" id="hardwarePanel">
      <h2>Device Controls & Network</h2>
      <div id="noPhoneSelected" style="color:var(--muted); text-align:center; margin-top:40px;">
        Select or create a Cloud Phone to manage hardware, SIM, Wi-Fi, and apps.
      </div>
      <div id="deviceControls" style="display:none;">
        <div class="control-row">
          <div>
            <strong id="ctrlTitle">Device</strong>
            <span id="ctrlRevokedBadge" class="badge badge-revoked" style="display:none; margin-left:6px;">IN REVOKED SET</span><br/>
            <small id="ctrlSubtitle" style="color:var(--muted);"></small>
          </div>
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <button id="btnStart" class="btn-success" onclick="phoneAction('start')">▶ Start</button>
            <button id="btnStop" class="btn-warning" onclick="phoneAction('stop')">⏹ Stop</button>
            <button id="btnRevoke" class="btn-danger" onclick="revokeCurrentPhone(false)">🚫 Revoke</button>
            <button id="btnRevokeNew" class="btn-primary" onclick="revokeCurrentPhone(true)">↻ Revoke & Set New</button>
            <button id="btnUnrevoke" class="btn-success" style="display:none;" onclick="unrevokeCurrentPhone()">🔓 Unrevoke</button>
          </div>
        </div>

        <!-- SIM CARD & MOBILE DATA -->
        <div class="control-row">
          <div>
            <strong>SIM Card (Crypto ICCID)</strong><br/>
            <small id="simStatus" style="color:var(--muted);">No SIM Inserted</small>
          </div>
          <div style="display:flex; gap:6px;">
            <button class="btn-primary" onclick="phoneAction('insertSim')">Insert SIM</button>
            <button class="btn-ghost" onclick="phoneAction('ejectSim')">Eject</button>
          </div>
        </div>

        <div class="control-row">
          <div>
            <strong>Mobile Data (5G)</strong><br/>
            <small id="mobileDataStatus" style="color:var(--muted);">Off</small>
          </div>
          <button class="btn-ghost" onclick="phoneAction('toggleMobileData')">Toggle Mobile Data</button>
        </div>

        <!-- WIFI OPTIONS -->
        <div class="control-row">
          <div>
            <strong>Wi-Fi Radio</strong><br/>
            <small id="wifiStatus" style="color:var(--muted);">Off</small>
          </div>
          <button class="btn-ghost" onclick="phoneAction('toggleWifi')">On / Off Wi-Fi</button>
        </div>

        <div style="margin-top:10px;">
          <label>Connected / Available Wi-Fi Networks</label>
          <div style="display:flex; gap:8px; margin-top:4px;">
            <select id="wifiSelect"></select>
            <button class="btn-primary" onclick="connectSelectedWifi()">Connect</button>
          </div>
        </div>

        <!-- GENERATE / INSTALL CUSTOM APP -->
        <div style="margin-top:20px;">
          <h3>Generate & Install App</h3>
          <div style="display:flex; gap:8px;">
            <input type="text" id="customAppName" placeholder="App Name (e.g. Notes, Calculator)" />
            <button class="btn-success" onclick="installCustomApp()">+ Add App</button>
          </div>
        </div>

        <div style="margin-top:24px; text-align:right;">
          <button class="btn-danger" onclick="deleteCurrentPhone()">🗑 Delete Cloud Phone</button>
        </div>
      </div>
    </div>

    <!-- RIGHT COLUMN: LIVE ANDROID PHONE PREVIEW -->
    <div class="card" style="background:#080c14;">
      <div class="phone-chassis">
        <div class="status-bar">
          <span id="sbCarrier">No SIM</span>
          <span>
            <span id="sbData"></span>
            <span id="sbWifi">Wi-Fi Off</span>
            🔋 100%
          </span>
        </div>

        <div class="phone-screen" id="phoneScreen"></div>

        <div class="nav-bar">
          <button onclick="goHome()">◁ Back</button>
          <button onclick="goHome()">◯ Home</button>
          <button onclick="goHome()">▢ Apps</button>
        </div>
      </div>
    </div>
  </div>

  <script>
    let phones = [];
    let selectedPhoneId = null;
    let activeApp = 'home';
    let termuxHistory = 'Welcome to Termux (Node.js child_process shell)\\nType a command below and choose spawn or execSync.\\n\\n';

    async function loadPhones() {
      const [phonesRes, revokedRes] = await Promise.all([
        fetch('/api/phones'),
        fetch('/api/revoked/phones')
      ]);
      phones = await phonesRes.json();
      const revokedData = await revokedRes.json();

      const badgeEl = document.getElementById('revokedSetBadge');
      badgeEl.textContent = \`Revoked Set: \${revokedData.count ?? 0}\`;

      renderPhoneList();
      if (selectedPhoneId) {
        const updated = phones.find(p => p.id === selectedPhoneId);
        if (updated) renderSelectedPhone(updated);
        else {
          selectedPhoneId = null;
          document.getElementById('deviceControls').style.display = 'none';
          document.getElementById('noPhoneSelected').style.display = 'block';
          renderScreen(null);
        }
      } else {
        renderScreen(null);
      }
    }

    async function inspectRevokedSet() {
      const res = await fetch('/api/revoked/phones');
      const data = await res.json();
      if (!data.revokedIds || data.revokedIds.length === 0) {
        alert('revokedPhonesSet is empty (0 revoked cloud phones).');
        return;
      }
      alert(\`revokedPhonesSet (\${data.count}):\\n- \${data.revokedIds.join('\\n- ')}\`);
    }

    async function createPhone() {
      const name = document.getElementById('newPhoneName').value;
      const model = document.getElementById('newPhoneModel').value;
      const androidVersion = document.getElementById('newPhoneOS').value;

      const res = await fetch('/api/phones', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, model, androidVersion })
      });
      const phone = await res.json();
      document.getElementById('newPhoneName').value = '';
      selectedPhoneId = phone.id;
      activeApp = 'home';
      await loadPhones();
    }

    function selectPhone(id) {
      selectedPhoneId = id;
      activeApp = 'home';
      loadPhones();
    }

    async function revokeCurrentPhone(createNew = false) {
      if (!selectedPhoneId) return;
      const newPhone = createNew ? {
        name: document.getElementById('newPhoneName').value || undefined,
        model: document.getElementById('newPhoneModel').value,
        androidVersion: document.getElementById('newPhoneOS').value
      } : undefined;

      const res = await fetch('/api/revoke/phone', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ phoneId: selectedPhoneId, createNew, newPhone })
      });
      const data = await res.json();
      if (!res.ok) {
        alert(data.error || 'Failed to revoke phone');
        return;
      }
      if (createNew && data.replacementPhone) {
        selectedPhoneId = data.replacementPhone.id;
        activeApp = 'home';
        document.getElementById('newPhoneName').value = '';
      }
      await loadPhones();
    }

    async function unrevokeCurrentPhone() {
      if (!selectedPhoneId) return;
      const res = await fetch('/api/unrevoke/phone', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ phoneId: selectedPhoneId })
      });
      const data = await res.json();
      if (!res.ok) {
        alert(data.error || 'Failed to unrevoke phone');
        return;
      }
      await loadPhones();
    }

    async function phoneAction(action, payload = {}) {
      if (!selectedPhoneId) return;
      const res = await fetch(\`/api/phones/\${selectedPhoneId}/action\`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, payload })
      });
      const data = await res.json();
      if (!res.ok) alert(data.error || 'Action failed');
      await loadPhones();
    }

    function connectSelectedWifi() {
      const network = document.getElementById('wifiSelect').value;
      phoneAction('connectWifi', { network });
    }

    function installCustomApp() {
      const appName = document.getElementById('customAppName').value.trim();
      if (!appName) return;
      document.getElementById('customAppName').value = '';
      phoneAction('installApp', { appName });
    }

    async function deleteCurrentPhone() {
      if (!selectedPhoneId) return;
      if (!confirm('Permanently delete this cloud phone?')) return;
      await fetch(\`/api/phones/\${selectedPhoneId}\`, { method: 'DELETE' });
      selectedPhoneId = null;
      await loadPhones();
    }

    function renderPhoneList() {
      const container = document.getElementById('phoneList');
      if (phones.length === 0) {
        container.innerHTML = '<p style="color:var(--muted); font-size:0.85rem;">No cloud phones created yet.</p>';
        return;
      }
      container.innerHTML = phones.map(p => \`
        <div class="phone-item \${p.id === selectedPhoneId ? 'active' : ''}" onclick="selectPhone('\${p.id}')">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:6px;">
            <strong>\${p.name}</strong>
            <span class="badge badge-\${p.status}">\${p.status}</span>
          </div>
          <div style="font-size:0.8rem; color:var(--muted); margin-top:4px;">
            \${p.model} • \${p.androidVersion}
          </div>
        </div>
      \`).join('');
    }

    function renderSelectedPhone(phone) {
      document.getElementById('noPhoneSelected').style.display = 'none';
      document.getElementById('deviceControls').style.display = 'block';

      document.getElementById('ctrlTitle').textContent = \`\${phone.name} (\${phone.model})\`;
      document.getElementById('ctrlSubtitle').textContent = \`ID: \${phone.id} | OS: \${phone.androidVersion} | Status: \${phone.status.toUpperCase()}\`;

      const isRevoked = Boolean(phone.revoked);
      document.getElementById('ctrlRevokedBadge').style.display = isRevoked ? 'inline-block' : 'none';
      document.getElementById('btnUnrevoke').style.display = isRevoked ? 'inline-block' : 'none';
      document.getElementById('btnStart').disabled = isRevoked;
      document.getElementById('btnStop').disabled = isRevoked;
      document.getElementById('btnRevoke').disabled = isRevoked;
      document.getElementById('btnRevokeNew').disabled = isRevoked;

      document.getElementById('simStatus').textContent = phone.sim
        ? \`\${phone.sim.number} (ICCID: \${phone.sim.iccid})\`
        : 'No SIM Inserted';
      document.getElementById('mobileDataStatus').textContent = phone.mobileData.enabled ? 'Connected (5G)' : 'Off';

      document.getElementById('wifiStatus').textContent = phone.wifi.enabled
        ? \`ON — Connected to \${phone.wifi.connectedNetwork || 'None'}\`
        : 'OFF';

      const wifiSelect = document.getElementById('wifiSelect');
      wifiSelect.innerHTML = phone.wifi.availableNetworks.map(net =>
        \`<option value="\${net}" \${net === phone.wifi.connectedNetwork ? 'selected' : ''}>\${net}</option>\`
      ).join('');

      document.getElementById('sbCarrier').textContent = phone.sim ? phone.sim.carrier : 'No SIM';
      document.getElementById('sbData').textContent = phone.mobileData.enabled ? '5G ' : '';
      document.getElementById('sbWifi').textContent = phone.wifi.enabled ? \`📶 \${phone.wifi.connectedNetwork || 'Wi-Fi'}\` : '📵 No Wi-Fi';

      renderScreen(phone);
    }

    function hasInternet(phone) {
      return phone.wifi.enabled || (phone.sim && phone.mobileData.enabled);
    }

    function openApp(appName) {
      activeApp = appName;
      const phone = phones.find(p => p.id === selectedPhoneId);
      renderScreen(phone);
    }

    function goHome() {
      activeApp = 'home';
      const phone = phones.find(p => p.id === selectedPhoneId);
      renderScreen(phone);
    }

    function renderScreen(phone) {
      const screen = document.getElementById('phoneScreen');

      if (!phone) {
        screen.innerHTML = '<div class="no-net-banner">No Cloud Phone Selected</div>';
        return;
      }

      if (phone.revoked) {
        screen.innerHTML = \`
          <div class="no-net-banner" style="color:#f87171;">
            <div style="font-size:2.5rem;">🚫</div>
            <h3>DEVICE REVOKED</h3>
            <p>Access to this cloud instance has been permanently revoked by administrator.</p>
          </div>\`;
        return;
      }

      if (phone.status !== 'running') {
        screen.innerHTML = \`
          <div class="no-net-banner">
            <div style="font-size:2.5rem;">⏻</div>
            <h3>Device Powered Off</h3>
            <p>Click <strong>Start</strong> in Device Controls to boot \${phone.model}.</p>
          </div>\`;
        return;
      }

      if (activeApp === 'home') {
        const iconColors = {
          YouTube: '#ef4444',
          Browser: '#3b82f6',
          Termux: '#10b981'
        };
        const iconEmojis = {
          YouTube: '▶️',
          Browser: '🌐',
          Termux: '>_ '
        };

        screen.innerHTML = \`
          <div style="padding:16px 20px 0; font-size:0.8rem; color:#94a3b8;">
            \${phone.model} • \${phone.androidVersion}
          </div>
          <div class="app-grid">
            \${phone.installedApps.map(app => \`
              <div class="app-icon" onclick="openApp('\${app}')">
                <div class="app-icon-box" style="background:\${iconColors[app] || '#6366f1'};">
                  \${iconEmojis[app] || '📱'}
                </div>
                <span>\${app}</span>
              </div>
            \`).join('')}
          </div>
        \`;
        return;
      }

      if (activeApp === 'YouTube') {
        if (!hasInternet(phone)) {
          screen.innerHTML = \`
            <div class="app-header">▶️ YouTube</div>
            <div class="no-net-banner">
              <div style="font-size:2rem;">📡</div>
              <h4>No Internet Connection</h4>
              <p>Turn on Wi-Fi or Insert SIM + enable Mobile Data to search YouTube.</p>
            </div>\`;
          return;
        }

        screen.innerHTML = \`
          <div class="app-header">
            <input type="text" id="ytQuery" placeholder="Enter video name..." style="margin:0; padding:6px;" />
            <button class="btn-danger" onclick="searchYouTube()">Search</button>
          </div>
          <div id="ytPlayerArea"></div>
          <div id="ytResults" style="flex:1; overflow-y:auto;">
            <p style="padding:16px; color:var(--muted); font-size:0.85rem;">Enter a video name above to search YouTube without an API key.</p>
          </div>
        \`;
        return;
      }

      if (activeApp === 'Browser') {
        if (!hasInternet(phone)) {
          screen.innerHTML = \`
            <div class="app-header">🌐 Browser</div>
            <div class="no-net-banner">
              <div style="font-size:2rem;">🦖</div>
              <h4>No Internet Connection</h4>
              <p>ERR_INTERNET_DISCONNECTED — Enable Wi-Fi or Mobile Data.</p>
            </div>\`;
          return;
        }

        screen.innerHTML = \`
          <div class="app-header">
            <input type="text" id="browserUrl" value="https://example.com" placeholder="Enter URL..." style="margin:0; padding:6px;" />
            <button class="btn-primary" onclick="loadBrowserUrl()">Go</button>
          </div>
          <iframe id="browserFrame" src="https://example.com" style="flex:1; border:none; background:white;"></iframe>
        \`;
        return;
      }

      if (activeApp === 'Termux') {
        screen.innerHTML = \`
          <div class="app-header" style="background:#111; color:#22c55e;">
            <span>>_ Termux Shell</span>
            <span style="margin-left:auto; font-size:0.7rem; color:#94a3b8;">
              Net: \${hasInternet(phone) ? 'ONLINE' : 'OFFLINE'}
            </span>
          </div>
          <div class="termux-screen" id="termuxOutput">\${escapeHtml(termuxHistory)}</div>
          <div class="termux-input-bar">
            <input type="text" id="termuxCmd" placeholder="ls, pwd, node -v..." onkeydown="if(event.key==='Enter') runTermux('spawn')" />
            <button class="btn-success" onclick="runTermux('spawn')" title="Run using child_process.spawn">spawn</button>
            <button class="btn-warning" onclick="runTermux('execSync')" title="Run using child_process.execSync">execSync</button>
          </div>
        \`;
        const outEl = document.getElementById('termuxOutput');
        outEl.scrollTop = outEl.scrollHeight;
        return;
      }

      screen.innerHTML = \`
        <div class="app-header">📱 \${activeApp}</div>
        <div class="no-net-banner">
          <h3>\${activeApp}</h3>
          <p>Running inside \${phone.model} (\${phone.androidVersion})</p>
        </div>
      \`;
    }

    async function searchYouTube() {
      const q = document.getElementById('ytQuery').value.trim();
      if (!q) return;
      const resultsDiv = document.getElementById('ytResults');
      resultsDiv.innerHTML = '<p style="padding:16px;">Searching YouTube...</p>';

      const res = await fetch(\`/api/phones/\${selectedPhoneId}/youtube?q=\${encodeURIComponent(q)}\`);
      const data = await res.json();

      if (data.error === 'NO_INTERNET') {
        loadPhones();
        return;
      }

      if (!data.videos || data.videos.length === 0) {
        resultsDiv.innerHTML = '<p style="padding:16px;">No videos found.</p>';
        return;
      }

      resultsDiv.innerHTML = data.videos.map(v => \`
        <div class="yt-card" onclick="playYouTubeVideo('\${v.videoId}')">
          <img src="\${v.thumbnail}" />
          <div class="yt-meta">
            <strong>\${escapeHtml(v.title)}</strong><br/>
            <span style="color:#94a3b8;">\${escapeHtml(v.channel)} • \${v.duration}</span>
          </div>
        </div>
      \`).join('');
    }

    function playYouTubeVideo(videoId) {
      const playerArea = document.getElementById('ytPlayerArea');
      playerArea.innerHTML = \`
        <iframe width="100%" height="185"
          src="https://www.youtube.com/embed/\${videoId}?autoplay=1"
          frameborder="0" allow="autoplay; encrypted-media" allowfullscreen>
        </iframe>
      \`;
    }

    function loadBrowserUrl() {
      let url = document.getElementById('browserUrl').value.trim();
      if (!url) return;
      if (!url.startsWith('http://') && !url.startsWith('https://')) {
        url = 'https://' + url;
        document.getElementById('browserUrl').value = url;
      }
      document.getElementById('browserFrame').src = url;
    }

    async function runTermux(mode) {
      const input = document.getElementById('termuxCmd');
      const command = input.value.trim();
      if (!command) return;
      input.value = '';

      termuxHistory += \`$ [\${mode}] \${command}\\n\`;
      const outEl = document.getElementById('termuxOutput');
      outEl.textContent = termuxHistory + 'Running...\\n';

      const res = await fetch(\`/api/phones/\${selectedPhoneId}/termux\`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command, mode })
      });
      const data = await res.json();
      termuxHistory += (data.output || data.error) + '\\n\\n';
      outEl.textContent = termuxHistory;
      outEl.scrollTop = outEl.scrollHeight;
    }

    function escapeHtml(str) {
      return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
    }

    loadPhones();
  </script>
</body>
</html>`);
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Cloud Phone OS running at http://localhost:${PORT}`);
    console.log(`Default login -> username: admin | password: admin123 (or register at /register)`);
  });
}

module.exports = app;
