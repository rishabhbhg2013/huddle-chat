const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const sqlite3 = require('sqlite3');
const { open } = require('sqlite');
const bcrypt = require('bcrypt');
const session = require('express-session');
const crypto = require('crypto');
const path = require('path');
const multer = require('multer');
const fs = require('fs');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

// ==========================================================================
// 1. SYSTEM MIDDLEWARE SETUP (Crucial for reading POST request bodies)
// ==========================================================================
app.use(express.urlencoded({ extended: true })); 
app.use(express.json());                         
app.use(session({
    secret: 'huddle-slack-super-secret',
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 24 * 60 * 60 * 1000 } // Keep user session alive for 24 hours
}));

// Relaxed Content Security Policy for Dev Tools and Avatar placeholders
app.use((req, res, next) => {
    res.setHeader(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws://localhost:3000 http://localhost:3000; img-src 'self' data: https://ui-avatars.com;"
    );
    next();
});

// Create upload storage directory for profile images
const uploadDir = './public/uploads';
if (!fs.existsSync(uploadDir)){
    fs.mkdirSync(uploadDir, { recursive: true });
}

const storage = multer.diskStorage({
    destination: uploadDir,
    filename: (req, file, cb) => {
        cb(null, `avatar-${req.session.userId}${path.extname(file.originalname)}`);
    }
});
const upload = multer({ storage: storage });

let db;
// Connect and apply robust database structural layouts
(async () => {
    db = await open({ filename: './huddle.db', driver: sqlite3.Database });
    
    await db.exec(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password TEXT)`);
    await db.exec(`CREATE TABLE IF NOT EXISTS workspaces (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, owner_id INTEGER)`);
    await db.exec(`CREATE TABLE IF NOT EXISTS workspace_members (workspace_id INTEGER, user_id INTEGER, PRIMARY KEY(workspace_id, user_id))`);
    await db.exec(`CREATE TABLE IF NOT EXISTS channels (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, workspace_id INTEGER)`);
    await db.exec(`CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER, channel_id INTEGER, username TEXT, text TEXT, timestamp INTEGER)`);

    // Schema column migrations
    try { await db.exec(`ALTER TABLE users ADD COLUMN reset_token TEXT`); } catch (e) {}
    try { await db.exec(`ALTER TABLE users ADD COLUMN token_expires INTEGER`); } catch (e) {}
    try { await db.exec(`ALTER TABLE users ADD COLUMN avatar_url TEXT DEFAULT ''`); } catch (e) {}
    try { await db.exec(`ALTER TABLE users ADD COLUMN display_name TEXT DEFAULT ''`); } catch (e) {}
    try { await db.exec(`ALTER TABLE users ADD COLUMN job_title TEXT DEFAULT ''`); } catch (e) {}
    try { await db.exec(`ALTER TABLE users ADD COLUMN custom_status TEXT DEFAULT ''`); } catch (e) {}
    
    console.log("📊 SQLite engine connected and full schema tables verified.");
})();

// Route Protection Enforcer
const redirectLogin = (req, res, next) => { 
    if (!req.session.userId) {
        res.redirect('/login.html'); 
    } else {
        next(); 
    }
};

app.get('/', redirectLogin, (req, res) => {
    res.sendFile(__dirname + '/public/index.html');
});

// ==========================================================================
// 2. DATA UTILITIES & USER CONFIGURATION REST APIS
// ==========================================================================

app.get('/api/init-workspace', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    
    const user = await db.get('SELECT display_name, job_title, custom_status, avatar_url FROM users WHERE id = ?', [req.session.userId]);
    const workspaces = await db.all(`
        SELECT w.* FROM workspaces w 
        JOIN workspace_members wm ON w.id = wm.workspace_id 
        WHERE wm.user_id = ?`, [req.session.userId]);
        
    res.json({ 
        username: req.session.username, 
        userId: req.session.userId, 
        displayName: user.display_name || req.session.username,
        jobTitle: user.job_title || 'Member',
        customStatus: user.custom_status || '',
        avatarUrl: user.avatar_url || `https://ui-avatars.com/api/?name=${req.session.username}`,
        workspaces 
    });
});

app.post('/api/user/profile', async (req, res) => {
    if (!req.session.userId) return res.status(401).send('Unauthorized');
    const { displayName, jobTitle, customStatus } = req.body;
    await db.run(
        'UPDATE users SET display_name = ?, job_title = ?, custom_status = ? WHERE id = ?',
        [displayName, jobTitle, customStatus, req.session.userId]
    );
    res.sendStatus(200);
});

app.post('/api/user/avatar', upload.single('avatar'), async (req, res) => {
    if (!req.session.userId) return res.status(401).send('Unauthorized');
    if (!req.file) return res.status(400).send('No file sent.');
    const avatarUrl = `/uploads/${req.file.filename}`;
    await db.run('UPDATE users SET avatar_url = ? WHERE id = ?', [avatarUrl, req.session.userId]);
    res.json({ avatarUrl });
});

app.get('/api/channels/:workspaceId', async (req, res) => {
    const channels = await db.all('SELECT * FROM channels WHERE workspace_id = ?', [req.params.workspaceId]);
    res.json(channels);
});

app.get('/api/messages/:workspaceId/:channelId', async (req, res) => {
    const { workspaceId, channelId } = req.params;
    const history = await db.all(`
        SELECT m.*, u.display_name, u.avatar_url, u.job_title, u.custom_status
        FROM messages m
        LEFT JOIN users u ON m.username = u.username
        WHERE m.workspace_id = ? AND m.channel_id = ? 
        ORDER BY m.timestamp ASC`, 
        [workspaceId, channelId]
    );
    res.json(history);
});

app.post('/api/workspaces', async (req, res) => {
    const { name } = req.body;
    try {
        const result = await db.run('INSERT INTO workspaces (name, owner_id) VALUES (?, ?)', [name, req.session.userId]);
        const workspaceId = result.lastID;
        await db.run('INSERT INTO workspace_members (workspace_id, user_id) VALUES (?, ?)', [workspaceId, req.session.userId]);
        await db.run('INSERT INTO channels (name, workspace_id) VALUES (?, ?)', ['general', workspaceId]);
        res.redirect('/');
    } catch (e) { res.status(400).send('Workspace title taken. <a href="/">Go back</a>'); }
});

app.post('/api/workspaces/:workspaceId/members', async (req, res) => {
    const { username } = req.body;
    const user = await db.get('SELECT id FROM users WHERE username = ?', [username]);
    if (!user) return res.status(404).send('User not found.');
    try {
        await db.run('INSERT INTO workspace_members (workspace_id, user_id) VALUES (?, ?)', [req.params.workspaceId, user.id]);
        res.sendStatus(200);
    } catch (e) { res.status(400).send('User is already a member.'); }
});

app.post('/api/workspaces/:workspaceId/channels', async (req, res) => {
    const { channelName } = req.body;
    await db.run('INSERT INTO channels (name, workspace_id) VALUES (?, ?)', [channelName.toLowerCase().replace(/\s+/g, '-'), req.params.workspaceId]);
    res.sendStatus(200);
});

// ==========================================================================
// 3. CORE GATEWAY REGISTRATION & LOGIN PIPELINES
// ==========================================================================

app.post('/register', async (req, res) => {
    try {
        if (!req.body.username || !req.body.password) {
            return res.status(400).send('Missing username or password fields. <a href="/register.html">Back</a>');
        }
        const hashedPassword = await bcrypt.hash(req.body.password, 10);
        await db.run('INSERT INTO users (username, password) VALUES (?, ?)', [req.body.username, hashedPassword]);
        res.send('Registration successful! <a href="/login.html">Click here to sign in</a>');
    } catch (e) { 
        res.status(400).send(`Registration failed: User may already exist. <a href="/register.html">Try another</a>`); 
    }
});

app.post('/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        console.log(`➡️ Attempting login validation for user: "${username}"`);
        
        const user = await db.get('SELECT * FROM users WHERE username = ?', [username]);
        if (!user) {
            return res.status(400).send('Username not found. <a href="/login.html">Try again</a> or <a href="/register.html">Register</a>');
        }

        const match = await bcrypt.compare(password, user.password);
        if (match) {
            req.session.userId = user.id; 
            req.session.username = user.username;
            console.log(`✅ Session bound for ${user.username}. Redirecting to dashboard.`);
            return res.redirect('/');
        } else {
            return res.status(400).send('Incorrect password. <a href="/login.html">Try again</a>');
        }
    } catch(err) {
        console.error("❌ Critical login operational failure:", err);
        res.status(500).send(`Server Database Error: ${err.message}`);
    }
});

app.post('/forgot-password', async (req, res) => {
    const { username } = req.body;
    const user = await db.get('SELECT * FROM users WHERE username = ?', [username]);
    if (!user) return res.status(404).send('Username not found.');
    const token = crypto.randomBytes(20).toString('hex');
    const expires = Date.now() + 3600000;
    await db.run('UPDATE users SET reset_token = ?, token_expires = ? WHERE username = ?', [token, expires, username]);
    console.log(`\n🔗 RESET LINK FOR ${username}: http://localhost:3000/reset.html?token=${token}\n`);
    res.send('Check your system terminal console for your password link!');
});

app.post('/reset-password', async (req, res) => {
    const { token, password } = req.body;
    const user = await db.get('SELECT * FROM users WHERE reset_token = ? AND token_expires > ?', [token, Date.now()]);
    if (!user) return res.status(400).send('Invalid or expired token.');
    const hashedPassword = await bcrypt.hash(password, 10);
    await db.run('UPDATE users SET password = ?, reset_token = NULL, token_expires = NULL WHERE id = ?', [hashedPassword, user.id]);
    res.send('Updated! <a href="/login.html">Sign in here</a>');
});

app.get('/logout', (req, res) => { req.session.destroy(() => res.redirect('/login.html')); });
app.use(express.static('public'));

// ==========================================================================
// 4. REAL-TIME EVENT STREAM CONTROLLER
// ==========================================================================
io.on('connection', (socket) => {
    let currentScope = '';
    let currentWsId = null;
    let currentChId = null;

    socket.on('join scope', ({ workspaceId, channelId }) => {
        socket.leave(currentScope);
        currentScope = `ws-${workspaceId}-ch-${channelId}`;
        socket.join(currentScope);
        currentWsId = workspaceId;
        currentChId = channelId;
    });

    socket.on('chat message', async (data) => {
        const timestamp = Date.now();
        await db.run('INSERT INTO messages (workspace_id, channel_id, username, text, timestamp) VALUES (?, ?, ?, ?, ?)', [currentWsId, currentChId, data.user, data.text, timestamp]);
        
        const u = await db.get('SELECT display_name, avatar_url, job_title, custom_status FROM users WHERE username = ?', [data.user]);
        io.to(currentScope).emit('chat message', { 
            user: data.user, 
            text: data.text, 
            timestamp, 
            displayName: u.display_name || data.user,
            avatar_url: u.avatar_url || '',
            jobTitle: u.job_title || 'Member',
            customStatus: u.custom_status || ''
        });
    });
});

server.listen(3000, () => console.log(`Huddle running perfectly at http://localhost:3000`));