const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const compression = require('compression');
const { createBlobs } = require('./blobs');

const app = express();
// Master/admin accounts (lower-case names)
const ADMIN_NAMES = ['harley killingsworth', 'adam nicholls'];
const isAdminName = n => ADMIN_NAMES.includes(String(n || '').trim().toLowerCase());
// Brand access: users.brands is a JSON list of brand names, or NULL for "all brands".
const brandSquash = b => String(b || '').toLowerCase().replace(/[^a-z0-9]/g, '');
const crypto = require('crypto');
// ── PRIVATE SESSION TOKEN ───────────────────────────────────────────────────
// Issued only on a correct PIN. Signed with a server secret and tied to the
// account's current PIN, so changing the PIN signs out every device. Used for
// anything private to one account (Notes) — the X-User-* headers are not trusted there.
const TOKEN_SECRET = process.env.SESSION_SECRET || crypto.createHash('sha256').update('tenderable-notes:' + (process.env.DATABASE_URL || 'dev')).digest('hex');
function makeToken(user) {
    const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(user.id + '|' + user.pin_hash).digest('base64url');
    return Buffer.from(String(user.id)).toString('base64url') + '.' + sig;
}
async function tokenUser(req) {
    const m = String(req.headers['authorization'] || '').match(/^Bearer ([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/);
    if (!m) return null;
    let id; try { id = Buffer.from(m[1], 'base64url').toString(); } catch (e) { return null; }
    const r = await pool.query("SELECT id, name, pin_hash, status FROM users WHERE id=$1", [id]).catch(() => ({ rows: [] }));
    const u = r.rows[0]; if (!u || u.status !== 'approved' && u.status) return null;
    const want = crypto.createHmac('sha256', TOKEN_SECRET).update(u.id + '|' + u.pin_hash).digest();
    let got; try { got = Buffer.from(m[2], 'base64url'); } catch (e) { return null; }
    if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null;
    return u;
}
async function userAccess(req) {
    const id = req.headers['x-user-id'];
    if (!id) return { all: true };
    const r = await pool.query('SELECT id, name, brands, role FROM users WHERE id=$1', [id]).catch(() => ({ rows: [] }));
    const u = r.rows[0];
    const supplier = !!u && u.role === 'supplier';
    // Suppliers are view-only and only ever see the brands they've been given
    if (supplier) return { all: false, readOnly: true, user: u, set: new Set((Array.isArray(u.brands) ? u.brands : []).map(brandSquash)) };
    if (!u || isAdminName(u.name) || !Array.isArray(u.brands)) return { all: true, user: u };
    return { all: false, user: u, set: new Set(u.brands.map(brandSquash)) };
}
const brandOk = (acc, brand) => acc.all || acc.set.has(brandSquash(brand));
const sharesBrand = (a, b) => !Array.isArray(a) || !Array.isArray(b) || a.some(x => b.map(brandSquash).includes(brandSquash(x)));
app.set('trust proxy', true);
const PORT = process.env.PORT || 3000;

// ── DATABASE ──────────────────────────────────────────────────────────────────
const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.PGSSL === 'disable' ? false : { rejectUnauthorized: false }
});

const blobs = createBlobs(pool);

// ── MIDDLEWARE ────────────────────────────────────────────────────────────────
app.use(compression());
app.use(cors({
    origin: '*',
    methods: ['GET','POST','PUT','DELETE','OPTIONS'],
    allowedHeaders: ['Content-Type','Authorization','X-User-Id','X-User-Name','X-User-Role','X-User-Company']
}));
app.options('*', cors()); // handle preflight
app.use(express.json({ limit: '50mb' })); // large limit for base64 images

// Images: send links instead of base64 in responses, turn links back into data on save
app.get('/blob/:hash', blobs.serveBlob);
app.use(blobs.restoreRequests);
app.use(blobs.slimResponses);

// Health check
app.get('/', (req, res) => res.json({ status: 'Tenderable API running' }));

// ── AUTO SETUP — creates all tables if they don't exist ──────────────────────
app.get('/setup', async (req, res) => {
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS users (
                id VARCHAR(50) PRIMARY KEY,
                name VARCHAR(100) NOT NULL,
                pin_hash VARCHAR(100) NOT NULL,
                role VARCHAR(20) NOT NULL CHECK (role IN ('buyer', 'supplier', 'stakeholder')),
                company VARCHAR(100),
                categories TEXT[],
                status VARCHAR(20) DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS developments (
                id VARCHAR(50) PRIMARY KEY,
                brand VARCHAR(100),
                category VARCHAR(50),
                description TEXT,
                season_code VARCHAR(20),
                fabric TEXT,
                price_target NUMERIC(10,2),
                order_qty INTEGER,
                lead_time_target INTEGER,
                labelling_reqs TEXT,
                files JSONB DEFAULT '[]',
                specs_files JSONB DEFAULT '[]',
                products JSONB DEFAULT '[]',
                created_by VARCHAR(50),
                created_at TIMESTAMP DEFAULT NOW(),
                edited_at TIMESTAMP
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS dev_comments (
                id VARCHAR(50) PRIMARY KEY,
                dev_id VARCHAR(50) REFERENCES developments(id) ON DELETE CASCADE,
                author_name VARCHAR(100),
                author_type VARCHAR(20),
                text TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS tenders (
                id VARCHAR(50) PRIMARY KEY,
                brand VARCHAR(100),
                category VARCHAR(50),
                description TEXT,
                season_code VARCHAR(20),
                fabric TEXT,
                price_target NUMERIC(10,2),
                order_qty INTEGER,
                lead_time_target INTEGER,
                deadline INTEGER,
                deadline_date TIMESTAMP,
                labelling_reqs TEXT,
                files JSONB DEFAULT '[]',
                specs_files JSONB DEFAULT '[]',
                products JSONB DEFAULT '[]',
                sent_from_dev VARCHAR(50),
                invited_suppliers JSONB DEFAULT '[]',
                created_by VARCHAR(50),
                created_at TIMESTAMP DEFAULT NOW(),
                edited_at TIMESTAMP
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS bids (
                id VARCHAR(50) PRIMARY KEY,
                tender_id VARCHAR(50) REFERENCES tenders(id) ON DELETE CASCADE,
                supplier_id VARCHAR(50),
                supplier_name VARCHAR(100),
                price NUMERIC(10,2),
                counter_price NUMERIC(10,2),
                lead_time INTEGER,
                status VARCHAR(20) DEFAULT 'submitted',
                is_multi_product BOOLEAN DEFAULT FALSE,
                product_bids JSONB DEFAULT '[]',
                negotiation_history JSONB DEFAULT '[]',
                created_at TIMESTAMP DEFAULT NOW(),
                updated_at TIMESTAMP DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS messages (
                id VARCHAR(50) PRIMARY KEY,
                bid_id VARCHAR(50) REFERENCES bids(id) ON DELETE CASCADE,
                sender_id VARCHAR(50),
                sender_name VARCHAR(100),
                sender_type VARCHAR(20),
                message TEXT NOT NULL,
                read_by TEXT[] DEFAULT '{}',
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_tenders_category ON tenders(category)`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_bids_tender_id ON bids(tender_id)`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_bids_supplier_id ON bids(supplier_id)`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_messages_bid_id ON messages(bid_id)`);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS suppliers (
                id VARCHAR(100) PRIMARY KEY,
                name VARCHAR(200) NOT NULL,
                email VARCHAR(300),
                company VARCHAR(200),
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS comp_shops (
                id VARCHAR(100) PRIMARY KEY,
                name VARCHAR(200) NOT NULL,
                trip_date DATE,
                location VARCHAR(200),
                company VARCHAR(200),
                created_by VARCHAR(100),
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS comp_shop_images (
                id VARCHAR(100) PRIMARY KEY,
                shop_id VARCHAR(100) NOT NULL,
                image_data TEXT,
                store VARCHAR(200),
                category VARCHAR(200),
                colour VARCHAR(200),
                price VARCHAR(50),
                fabric VARCHAR(200),
                type VARCHAR(200),
                theme VARCHAR(200),
                notes TEXT,
                action_flag VARCHAR(100) DEFAULT 'reference',
                sort_order INTEGER DEFAULT 0,
                company VARCHAR(200),
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS ecom_styling (
                id VARCHAR(200) PRIMARY KEY,
                dev_id VARCHAR(100) NOT NULL,
                product_idx INTEGER NOT NULL DEFAULT 0,
                model VARCHAR(200),
                shot_type VARCHAR(50),
                styling_notes TEXT,
                props JSONB DEFAULT '[]',
                status VARCHAR(50) DEFAULT 'unstyled',
                styling_with JSONB DEFAULT '[]',
                company VARCHAR(200),
                created_at TIMESTAMP DEFAULT NOW(),
                edited_at TIMESTAMP
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS packs (
                id VARCHAR(100) PRIMARY KEY,
                name VARCHAR(200) NOT NULL,
                shoot_date DATE,
                location VARCHAR(200),
                season VARCHAR(50),
                shoot_type VARCHAR(50),
                trade_deadline DATE,
                samples_ready_by DATE,
                brand VARCHAR(100),
                status VARCHAR(50) DEFAULT 'draft',
                looks JSONB DEFAULT '[]',
                notes TEXT,
                attachments JSONB DEFAULT '[]',
                created_by VARCHAR(100),
                created_at TIMESTAMP DEFAULT NOW(),
                edited_at TIMESTAMP
            )
        `);
        await pool.query(`ALTER TABLE packs ADD COLUMN IF NOT EXISTS notes TEXT`);
        await pool.query(`ALTER TABLE packs ADD COLUMN IF NOT EXISTS attachments JSONB DEFAULT '[]'`);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS direct_messages (
                id VARCHAR(100) PRIMARY KEY,
                from_user_id VARCHAR(100) NOT NULL,
                from_user_name VARCHAR(200),
                to_user_id VARCHAR(100) NOT NULL,
                to_user_name VARCHAR(200),
                message TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT NOW(),
                read_at TIMESTAMP
            )
        `);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_dev_comments_dev_id ON dev_comments(dev_id)`);

        // Add status column to existing users table if it doesn't exist
        await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS status VARCHAR(20) DEFAULT 'pending'`);
        // Add invited_suppliers to tenders
        await pool.query(`ALTER TABLE tenders ADD COLUMN IF NOT EXISTS invited_suppliers JSONB DEFAULT '[]'`);
        // Make sure Harley's account is approved if it exists
        await pool.query(`UPDATE users SET status = 'approved' WHERE LOWER(name) = 'harley killingsworth'`);

        res.json({ 
            success: true, 
            message: 'All tables created successfully! You can now register and use Tenderable.',
            tables: ['users', 'developments', 'dev_comments', 'tenders', 'bids', 'messages']
        });
    } catch (err) {
        console.error('Setup error:', err);
        res.status(500).json({ error: err.message });
    }
});

// ── AUTH ──────────────────────────────────────────────────────────────────────

// Register
app.post('/auth/register', async (req, res) => {
    try {
        const { name, pin, role, company, categories } = req.body;
        if (!name || !pin || !role) return res.status(400).json({ error: 'Name, PIN and role required' });
        if (!['buyer', 'supplier', 'stakeholder'].includes(role)) return res.status(400).json({ error: 'Invalid role' });

        // Check name not already taken
        const existing = await pool.query('SELECT id FROM users WHERE LOWER(name) = LOWER($1)', [name]);
        if (existing.rows.length > 0) return res.status(409).json({ error: 'Name already taken' });

        const id = 'user-' + Date.now();
        const pinHash = await bcrypt.hash(pin, 10);
        // Harley is auto-approved admin
        const isAdmin = name.trim().toLowerCase() === 'harley killingsworth'; // only Harley skips approval
        const status = isAdmin ? 'approved' : 'pending';
        await pool.query(
            'INSERT INTO users (id, name, pin_hash, role, company, categories, status) VALUES ($1, $2, $3, $4, $5, $6, $7)',
            [id, name, pinHash, role, company || '', categories || [], status]
        );
        if (!isAdmin) {
            return res.json({ pending: true, message: 'Account created! Waiting for an admin to approve your account.' });
        }
        res.json({ id, name, role, company: company || '', categories: categories || [], isAdmin: true });
    } catch (err) {
        console.error('Register error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// Login
app.post('/auth/login', async (req, res) => {
    try {
        const { name, pin } = req.body;
        if (!name || !pin) return res.status(400).json({ error: 'Name and PIN required' });

        const result = await pool.query('SELECT * FROM users WHERE LOWER(name) = LOWER($1)', [name]);
        if (result.rows.length === 0) return res.status(401).json({ error: 'Name not found' });

        const user = result.rows[0];
        const valid = await bcrypt.compare(pin, user.pin_hash);
        if (!valid) return res.status(401).json({ error: 'Incorrect PIN' });

        if (user.status === 'pending') {
            return res.status(403).json({ error: 'Your account is awaiting approval from an admin.' });
        }
        if (user.status === 'rejected') {
            return res.status(403).json({ error: 'Your account request was not approved. Please contact an admin.' });
        }

        const isAdmin = isAdminName(user.name);
        res.json({
            id: user.id,
            name: user.name,
            role: user.role,
            company: user.company,
            categories: user.categories || [],
            isAdmin: isAdmin,
            brands: Array.isArray(user.brands) && !isAdmin ? user.brands : null,
            status: user.status,
            token: makeToken(user)
        });
    } catch (err) {
        console.error('Login error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ── SUPPLIERS ────────────────────────────────────────────────────────────────

// Get all approved supplier companies
app.get('/suppliers', async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT DISTINCT company, categories FROM users WHERE role = 'supplier' AND status = 'approved' AND company IS NOT NULL AND company != '' ORDER BY company ASC"
        );
        res.json({ suppliers: result.rows });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// ── ADMIN ────────────────────────────────────────────────────────────────────

// Get all pending users (admin only)
app.get('/admin/pending', async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT id, name, role, company, categories, status, created_at, brands FROM users WHERE status = 'pending' ORDER BY created_at ASC"
        );
        res.json({ users: result.rows });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// Get all users grouped by company (admin only)
app.get('/admin/users', async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT id, name, role, company, categories, status, created_at, brands FROM users ORDER BY company ASC, created_at DESC"
        );
        const acc = await userAccess(req);
        let users = result.rows;
        if (!acc.all) users = users.filter(u => u.id === acc.user.id || isAdminName(u.name) || sharesBrand(u.brands, acc.user.brands));
        res.json({ users });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// Approve user
app.post('/admin/approve/:userId', async (req, res) => {
    try {
        const b = req.body && req.body.brands;
        const role = req.body && ['buyer', 'supplier'].includes(req.body.role) ? req.body.role : null;
        if (b === null || Array.isArray(b)) await pool.query("UPDATE users SET status = 'approved', brands = $2 WHERE id = $1", [req.params.userId, b === null ? null : JSON.stringify(b)]);
        else await pool.query("UPDATE users SET status = 'approved' WHERE id = $1", [req.params.userId]);
        if (role) await pool.query('UPDATE users SET role = $2 WHERE id = $1', [req.params.userId, role]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// Set which brands a user can access (null = all brands). Admins only.
app.put('/admin/users/:userId/brands', async (req, res) => {
    try {
        if (!isAdminName(req.headers['x-user-name'])) return res.status(403).json({ error: 'Only an admin can change brand access' });
        const b = req.body && req.body.brands;
        if (!(b === null || (Array.isArray(b) && b.length))) return res.status(400).json({ error: 'Pick at least one brand, or All brands' });
        const role = req.body && ['buyer', 'supplier'].includes(req.body.role) ? req.body.role : null;
        if (role === 'supplier' && b === null) return res.status(400).json({ error: 'Pick the brands this supplier can see' });
        const r = await pool.query('UPDATE users SET brands = $2 WHERE id = $1', [req.params.userId, b === null ? null : JSON.stringify(b)]);
        if (!r.rowCount) return res.status(404).json({ error: 'User not found' });
        if (role) await pool.query('UPDATE users SET role = $2 WHERE id = $1', [req.params.userId, role]);
        res.json({ success: true });
    } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Reject user
// Rejecting a sign-up request deletes it outright (never an approved account)
app.post('/admin/reject/:userId', async (req, res) => {
    try {
        if (req.headers['x-user-name'] && !isAdminName(req.headers['x-user-name'])) return res.status(403).json({ error: 'Only an admin can reject requests' });
        await pool.query("DELETE FROM users WHERE id = $1 AND status <> 'approved'", [req.params.userId]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// Reset a user's PIN (admin only — the admin's own PIN must be supplied)
app.post('/admin/users/:userId/pin', async (req, res) => {
    try {
        const { adminPin, pin, adminName } = req.body || {};
        if (!/^\d{4,6}$/.test(String(pin || ''))) return res.status(400).json({ error: 'PIN must be 4–6 digits' });
        const who = String(adminName || 'harley killingsworth').trim().toLowerCase();
        if (!isAdminName(who)) return res.status(403).json({ error: 'Only an admin can reset PINs' });
        const admin = await pool.query("SELECT pin_hash FROM users WHERE LOWER(name) = $1 AND status = 'approved' LIMIT 1", [who]);
        if (!admin.rows[0] || !(await bcrypt.compare(String(adminPin || ''), admin.rows[0].pin_hash))) {
            return res.status(403).json({ error: 'Your admin PIN is incorrect' });
        }
        const pinHash = await bcrypt.hash(String(pin), 10);
        const r = await pool.query('UPDATE users SET pin_hash = $1 WHERE id = $2', [pinHash, req.params.userId]);
        if (!r.rowCount) return res.status(404).json({ error: 'User not found' });
        res.json({ success: true });
    } catch (err) {
        console.error('PIN reset error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// Delete user
app.delete('/admin/users/:userId', async (req, res) => {
    try {
        await pool.query("DELETE FROM users WHERE id = $1", [req.params.userId]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// ── GROUP CHATS ─────────────────────────────────────────────────────────────
async function checkCanAdd(req, acc, ids) {
    // People must share a brand with you (admins can add anyone), as with direct messages
    const r = await pool.query("SELECT id, name, brands, status FROM users WHERE id = ANY($1)", [ids.map(String)]);
    const ok = r.rows.filter(u => u.status === 'approved' && (acc.all || isAdminName(u.name) || sharesBrand(u.brands, acc.user.brands)));
    return ok.map(u => ({ id: String(u.id), name: u.name }));
}
app.post('/chat-groups', async (req, res) => {
    try {
        const acc = await userAccess(req);
        if (acc.readOnly) return res.status(403).json({ error: 'Your account is view-only' });
        const me = { id: String(req.headers['x-user-id'] || ''), name: req.headers['x-user-name'] || '' };
        if (!me.id) return res.status(401).json({ error: 'Sign in again' });
        const ids = (Array.isArray(req.body.memberIds) ? req.body.memberIds : []).map(String).filter(x => x && x !== me.id).slice(0, 50);
        const people = await checkCanAdd(req, acc, ids);
        if (people.length < 2) return res.status(400).json({ error: 'A group needs at least two other people' });
        const id = 'grp-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 7);
        const name = String(req.body.name || '').trim().slice(0, 120);
        await pool.query('INSERT INTO chat_groups (id, name, created_by_id, created_by_name) VALUES ($1,$2,$3,$4)', [id, name, me.id, me.name]);
        for (const u of [me].concat(people)) await pool.query('INSERT INTO chat_group_members (group_id, user_id, user_name, last_read_at) VALUES ($1,$2,$3,NOW()) ON CONFLICT DO NOTHING', [id, u.id, u.name]);
        res.json({ group: { id, name, createdByName: me.name, createdAt: new Date().toISOString(), lastReadAt: new Date().toISOString(), members: [me].concat(people) } });
    } catch (err) { console.error('group create', err); res.status(500).json({ error: 'Server error' }); }
});
// Rename and/or add people (any member can)
app.put('/chat-groups/:id', async (req, res) => {
    try {
        const acc = await userAccess(req); const me = String(req.headers['x-user-id'] || '');
        const m = await pool.query('SELECT 1 FROM chat_group_members WHERE group_id=$1 AND user_id=$2', [req.params.id, me]);
        if (!m.rowCount) return res.status(403).json({ error: 'You’re not in this group' });
        if (typeof req.body.name === 'string') await pool.query('UPDATE chat_groups SET name=$2 WHERE id=$1', [req.params.id, req.body.name.trim().slice(0, 120)]);
        const add = Array.isArray(req.body.addIds) ? await checkCanAdd(req, acc, req.body.addIds) : [];
        for (const u of add) await pool.query('INSERT INTO chat_group_members (group_id, user_id, user_name) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING', [req.params.id, u.id, u.name]);
        res.json({ success: true, added: add });
    } catch (err) { res.status(500).json({ error: 'Server error' }); }
});
app.post('/chat-groups/:id/leave', async (req, res) => {
    try {
        const me = String(req.headers['x-user-id'] || '');
        await pool.query('DELETE FROM chat_group_members WHERE group_id=$1 AND user_id=$2', [req.params.id, me]);
        const left = await pool.query('SELECT COUNT(*)::int AS n FROM chat_group_members WHERE group_id=$1', [req.params.id]);
        if (!left.rows[0].n) { await pool.query('DELETE FROM direct_messages WHERE group_id=$1', [req.params.id]); await pool.query('DELETE FROM chat_groups WHERE id=$1', [req.params.id]); }
        res.json({ success: true });
    } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// ── STYLE REACTIONS ─────────────────────────────────────────────────────────
const REACTIONS = ['🔥', '😍', '👍', '💯', '👀', '🤔'];
const styleKey = (name) => String(name || '').trim().toLowerCase().slice(0, 300);
app.get('/reactions', async (req, res) => {
    try {
        const acc = await userAccess(req);
        if (acc.readOnly) return res.json({ reactions: [] });
        const r = await pool.query('SELECT r.dev_id, r.style_key, r.emoji, r.user_name, r.created_at, d.brand FROM style_reactions r JOIN developments d ON d.id = r.dev_id ORDER BY r.created_at ASC');
        res.json({ reactions: r.rows.filter(x => !x.brand || brandOk(acc, x.brand)).map(x => ({ devId: x.dev_id, style: x.style_key, emoji: x.emoji, userName: x.user_name, at: x.created_at })) });
    } catch (err) { console.error('reactions list', err); res.status(500).json({ error: 'Server error' }); }
});
// One reaction per person per style: the same emoji again removes it, a different one replaces it
app.post('/reactions', async (req, res) => {
    try {
        const acc = await userAccess(req);
        if (acc.readOnly) return res.status(403).json({ error: 'Your account is view-only' });
        const d = req.body || {}, who = req.headers['x-user-name'];
        if (!who) return res.status(401).json({ error: 'Sign in again' });
        if (REACTIONS.indexOf(d.emoji) < 0) return res.status(400).json({ error: 'Unknown reaction' });
        const dev = await pool.query('SELECT brand FROM developments WHERE id=$1', [d.devId]);
        if (!dev.rows[0]) return res.status(404).json({ error: 'Development not found' });
        if (dev.rows[0].brand && !brandOk(acc, dev.rows[0].brand)) return res.status(403).json({ error: 'You don’t have access to that brand' });
        const key = styleKey(d.style); if (!key) return res.status(400).json({ error: 'Missing style' });
        const del = await pool.query('DELETE FROM style_reactions WHERE dev_id=$1 AND style_key=$2 AND user_name=$3 AND emoji=$4', [d.devId, key, who, d.emoji]);
        if (!del.rowCount) await pool.query('DELETE FROM style_reactions WHERE dev_id=$1 AND style_key=$2 AND user_name=$3', [d.devId, key, who]);
        if (!del.rowCount) await pool.query('INSERT INTO style_reactions (dev_id, style_key, emoji, user_id, user_name) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING', [d.devId, key, d.emoji, req.headers['x-user-id'] || null, who]);
        res.json({ on: !del.rowCount });
    } catch (err) { console.error('reaction toggle', err); res.status(500).json({ error: 'Server error' }); }
});

// ── STYLE IDS + VAULT ─────────────────────────────────────────────────────────
// Every style has a permanent id (sid). A vaulted style stays in its development
// with p.vault = {at, byId, byName, reason}; the app hides it from the range.
const newSid = () => 'st-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
// Saving a development sends only its live styles. Keep ids stable and put back
// any vaulted styles the save didn't include, so editing never loses the vault.
function mergeProducts(prev, incoming) {
    prev = Array.isArray(prev) ? prev.filter(p => p && typeof p === 'object') : [];
    const used = new Set(), bySid = {};
    prev.forEach(p => { if (p.sid) bySid[p.sid] = p; });
    const sig = p => String(p.description || '').trim().toLowerCase() + '|' + (p.image || '');
    const out = (Array.isArray(incoming) ? incoming : []).map(p => {
        if (!p || typeof p !== 'object') return p;
        const q = Object.assign({}, p);
        let match = q.sid && bySid[q.sid] && !used.has(q.sid) ? bySid[q.sid] : null;
        if (!match) { // older app versions don't send ids: match by name + photo, live styles first
            const cands = prev.filter(x => x.sid && !used.has(x.sid) && sig(x) === sig(q));
            match = cands.find(x => !x.vault) || cands[0] || null;
        }
        if (match) { q.sid = match.sid; used.add(match.sid); if (match.vault && q.vault === undefined) q.vault = match.vault; }
        else q.sid = newSid();
        if (q.vault === null) delete q.vault;
        return q;
    });
    prev.forEach(p => { if (p.vault && p.sid && !used.has(p.sid)) out.push(p); });
    return out;
}
const styleDesignerIs = (p, u) => !!u && ((p.designerId && String(p.designerId) === String(u.id)) || (p.designerName && String(p.designerName).trim().toLowerCase() === String(u.name || '').trim().toLowerCase()));
// Change styles across developments in one transaction. fn(products, items for this dev, dev row) -> products
async function editStyles(req, items, fn) {
    const acc = await userAccess(req);
    if (acc.readOnly) { const e = new Error('Your account is view-only'); e.code = 403; throw e; }
    const byDev = {};
    (Array.isArray(items) ? items : []).slice(0, 500).forEach(it => { if (it && it.devId && it.sid) (byDev[it.devId] = byDev[it.devId] || []).push(String(it.sid)); });
    const c = await pool.connect(); let n = 0;
    try {
        await c.query('BEGIN');
        for (const devId of Object.keys(byDev)) {
            const r = await c.query('SELECT id, brand, products FROM developments WHERE id=$1 FOR UPDATE', [devId]);
            const dev = r.rows[0]; if (!dev) continue;
            if (dev.brand && !brandOk(acc, dev.brand)) { const e = new Error('You don’t have access to that brand'); e.code = 403; throw e; }
            const before = JSON.stringify(dev.products || []);
            const res2 = await fn((dev.products || []).slice(), byDev[devId], dev, c, acc);
            if (JSON.stringify(res2.products) !== before) {
                await c.query('UPDATE developments SET products=$1, edited_at=NOW() WHERE id=$2', [JSON.stringify(res2.products), devId]);
                n += res2.n || 0;
            }
        }
        await c.query('COMMIT'); return n;
    } catch (e) { await c.query('ROLLBACK').catch(() => {}); throw e; }
    finally { c.release(); }
}
const VAULT_REASONS = ['Not placed', 'Cost', 'Duplicate', 'Maybe next season'];
// Vault or restore: {items:[{devId,sid}], vault:true|false, reason}
app.post('/styles/vault', async (req, res) => {
    try {
        const d = req.body || {}, on = d.vault !== false;
        const reason = VAULT_REASONS.indexOf(d.reason) >= 0 ? d.reason : '';
        const stamp = { at: new Date().toISOString(), byId: req.headers['x-user-id'] || null, byName: req.headers['x-user-name'] || '', reason };
        const n = await editStyles(req, d.items, (prods, sids) => {
            let n = 0;
            prods = prods.map(p => { if (!p || sids.indexOf(p.sid) < 0) return p; if (!!p.vault === on) return p; n++;
                const q = Object.assign({}, p); if (on) q.vault = stamp; else delete q.vault; return q; });
            return { products: prods, n };
        });
        res.json({ success: true, changed: n });
    } catch (err) { if (err.code === 403) return res.status(403).json({ error: err.message }); console.error('vault', err); res.status(500).json({ error: 'Server error' }); }
});
// Delete vaulted styles forever (admins, or the style's own designer)
app.post('/styles/delete', async (req, res) => {
    try {
        const who = req.headers['x-user-name'], admin = isAdminName(who);
        let refused = 0;
        const n = await editStyles(req, (req.body || {}).items, (prods, sids, dev, c, acc) => {
            let n = 0;
            prods = prods.filter(p => {
                if (!p || sids.indexOf(p.sid) < 0) return true;
                if (!p.vault) { refused++; return true; }          // only from the vault
                if (!admin && !styleDesignerIs(p, acc.user)) { refused++; return true; }
                n++; return false;
            });
            return { products: prods, n };
        });
        res.json({ success: true, deleted: n, refused });
    } catch (err) { if (err.code === 403) return res.status(403).json({ error: err.message }); console.error('style delete', err); res.status(500).json({ error: 'Server error' }); }
});
// Restore a vaulted style into a different development: {devId, sid, toDevId}
app.post('/styles/move', async (req, res) => {
    try {
        const d = req.body || {};
        if (!d.devId || !d.sid || !d.toDevId || d.devId === d.toDevId) return res.status(400).json({ error: 'Pick a different development' });
        const acc = await userAccess(req);
        if (acc.readOnly) return res.status(403).json({ error: 'Your account is view-only' });
        const c = await pool.connect();
        try {
            await c.query('BEGIN');
            const r = await c.query('SELECT id, brand, products FROM developments WHERE id = ANY($1) ORDER BY id FOR UPDATE', [[d.devId, d.toDevId]]);
            const from = r.rows.find(x => x.id === d.devId), to = r.rows.find(x => x.id === d.toDevId);
            if (!from || !to) { await c.query('ROLLBACK'); return res.status(404).json({ error: 'Development not found' }); }
            if ((from.brand && !brandOk(acc, from.brand)) || (to.brand && !brandOk(acc, to.brand))) { await c.query('ROLLBACK'); return res.status(403).json({ error: 'You don’t have access to that brand' }); }
            const fp = from.products || [], i = fp.findIndex(p => p && p.sid === d.sid);
            if (i < 0) { await c.query('ROLLBACK'); return res.status(404).json({ error: 'Style not found' }); }
            const st = Object.assign({}, fp[i]); delete st.vault; st.stage = 'development';
            fp.splice(i, 1);
            const tp = (to.products || []).concat([st]);
            await c.query('UPDATE developments SET products=$1, edited_at=NOW() WHERE id=$2', [JSON.stringify(fp), from.id]);
            await c.query('UPDATE developments SET products=$1, edited_at=NOW() WHERE id=$2', [JSON.stringify(tp), to.id]);
            await c.query('UPDATE style_reactions SET dev_id=$1 WHERE dev_id=$2 AND style_key=$3', [to.id, from.id, styleKey('#' + d.sid)]).catch(() => {});   // reactions travel with the style
            await c.query('COMMIT');
            res.json({ success: true });
        } catch (e) { await c.query('ROLLBACK').catch(() => {}); throw e; }
        finally { c.release(); }
    } catch (err) { console.error('style move', err); res.status(500).json({ error: 'Server error' }); }
});

// ── EDITS (hand-picked boards) ────────────────────────────────────────────────
// A named, ordered set of styles from anywhere (any brand/department/season), with a note per style.
// Private to the owner until shared; people it's shared with can edit by default.
// items: [{devId, sid, note, addedBy, addedAt}] — live links to styles by their permanent id.
// shares: [{id, name, role:'edit'|'view'}]; share_all + share_all_role = everyone in the team.
function editRole(e, uid) {
    if (!uid) return null;
    if (String(e.owner_id) === String(uid)) return 'owner';
    const sh = (e.shares || []).find(x => String(x.id) === String(uid));
    if (sh) return sh.role === 'view' ? 'view' : 'edit';
    if (e.share_all) return e.share_all_role === 'view' ? 'view' : 'edit';
    return null;
}
const canEditRole = r => r === 'owner' || r === 'edit';
async function formatEdits(rows, req) {
    const acc = await userAccess(req), uid = req.headers['x-user-id'];
    const ids = [...new Set(rows.flatMap(e => (e.items || []).map(i => i.devId)))];
    const devs = {};
    if (ids.length) (await pool.query('SELECT id, brand, products FROM developments WHERE id = ANY($1)', [ids])).rows.forEach(d => { devs[d.id] = d; });
    return rows.map(e => ({
        id: e.id, name: e.name, description: e.description || '', numbered: !!e.numbered, groupBy: e.group_by || 'none',
        ownerId: e.owner_id, ownerName: e.owner_name, shareAll: !!e.share_all, shareAllRole: e.share_all_role || 'edit', shares: e.shares || [],
        createdAt: e.created_at, updatedAt: e.updated_at, updatedByName: e.updated_by_name || e.owner_name, myRole: editRole(e, uid),
        items: (e.items || []).map(i => {
            const d = devs[i.devId]; let status = 'ok';
            if (!d) status = 'removed';
            else if (d.brand && !brandOk(acc, d.brand)) status = 'noaccess';
            else { const p = (d.products || []).find(x => x && x.sid === i.sid); if (!p) status = 'removed'; else if (p.vault) status = 'vault'; }
            return Object.assign({}, i, { status });
        })
    }));
}
async function oneEdit(req, id) { const r = await pool.query('SELECT * FROM edits WHERE id=$1', [id]); return r.rows[0] ? (await formatEdits(r.rows, req))[0] : null; }
const cleanItems = arr => (Array.isArray(arr) ? arr : []).filter(i => i && i.devId && i.sid).slice(0, 500).map(i => ({ devId: String(i.devId), sid: String(i.sid) }));
// Run a change against one edit inside a transaction, with permission checks
async function withEdit(req, res, need, fn) {
    const uid = req.headers['x-user-id'];
    if (!uid) return res.status(401).json({ error: 'Sign in again' });
    const c = await pool.connect();
    try {
        await c.query('BEGIN');
        const r = await c.query('SELECT * FROM edits WHERE id=$1 FOR UPDATE', [req.params.id]);
        const e = r.rows[0];
        if (!e) { await c.query('ROLLBACK'); return res.status(404).json({ error: 'That Edit no longer exists' }); }
        const role = editRole(e, uid);
        const ok = need === 'owner' ? role === 'owner' : need === 'edit' ? canEditRole(role) : !!role;
        if (!ok) { await c.query('ROLLBACK'); return res.status(403).json({ error: need === 'owner' ? 'Only the owner can do that' : 'You can only view this Edit' }); }
        const out = await fn(e, c, role);
        if (out && out.error) { await c.query('ROLLBACK'); return res.status(out.status || 400).json({ error: out.error }); }
        if (out !== 'deleted') await c.query('UPDATE edits SET updated_at=NOW(), updated_by_name=$2 WHERE id=$1', [e.id, req.headers['x-user-name'] || '']);
        await c.query('COMMIT');
        if (out === 'deleted') return res.json({ success: true });
        res.json({ success: true, edit: await oneEdit(req, e.id), added: out && out.added });
    } catch (err) { await c.query('ROLLBACK').catch(() => {}); console.error('edit', err); res.status(500).json({ error: 'Server error' }); }
    finally { c.release(); }
}
// ── NOTES — strictly private: each account only ever reads/writes its own ──
const NOTE_MAX = 200000;
const noteOut = n => ({ id: n.id, title: n.title || '', body: n.body || '', pinned: !!n.pinned, createdAt: n.created_at, updatedAt: n.updated_at });
async function notesAuth(req, res) {
    // Signed token when the device has one, otherwise the signed-in account. Every query is
    // scoped to that one account, so nobody's notes are ever returned to anyone else.
    let u = await tokenUser(req);
    if (!u && req.headers['x-user-id']) {
        const r = await pool.query('SELECT id, name, status FROM users WHERE id=$1', [req.headers['x-user-id']]).catch(() => ({ rows: [] }));
        if (r.rows[0] && (!r.rows[0].status || r.rows[0].status === 'approved')) u = r.rows[0];
    }
    if (!u) { res.status(401).json({ error: 'locked' }); return null; }
    return u;
}
app.get('/notes', async (req, res) => {
    try {
        const u = await notesAuth(req, res); if (!u) return;
        const r = await pool.query('SELECT * FROM notes WHERE user_id=$1 AND deleted_at IS NULL ORDER BY pinned DESC, updated_at DESC', [u.id]);
        res.json({ notes: r.rows.map(noteOut) });
    } catch (err) { console.error('notes list', err); res.status(500).json({ error: 'Server error' }); }
});
app.post('/notes', async (req, res) => {
    try {
        const u = await notesAuth(req, res); if (!u) return;
        const d = req.body || {};
        const id = 'note-' + crypto.randomBytes(9).toString('base64url');
        const r = await pool.query('INSERT INTO notes (id, user_id, title, body, pinned) VALUES ($1,$2,$3,$4,$5) RETURNING *',
            [id, u.id, String(d.title || '').slice(0, 300), String(d.body || '').slice(0, NOTE_MAX), !!d.pinned]);
        res.json({ note: noteOut(r.rows[0]) });
    } catch (err) { console.error('note create', err); res.status(500).json({ error: 'Server error' }); }
});
app.put('/notes/:id', async (req, res) => {
    try {
        const u = await notesAuth(req, res); if (!u) return;
        const d = req.body || {}, sets = [], vals = [req.params.id, u.id];
        if (d.title !== undefined) { vals.push(String(d.title || '').slice(0, 300)); sets.push('title=$' + vals.length); }
        if (d.body !== undefined) { vals.push(String(d.body || '').slice(0, NOTE_MAX)); sets.push('body=$' + vals.length); }
        if (d.pinned !== undefined) { vals.push(!!d.pinned); sets.push('pinned=$' + vals.length); }
        if (d.restore === true) sets.push('deleted_at=NULL');
        const touch = d.title !== undefined || d.body !== undefined;
        if (!sets.length) return res.status(400).json({ error: 'Nothing to change' });
        const r = await pool.query('UPDATE notes SET ' + sets.join(', ') + (touch ? ', updated_at=NOW()' : '') + ' WHERE id=$1 AND user_id=$2 RETURNING *', vals);
        if (!r.rows[0]) return res.status(404).json({ error: 'Note not found' });
        res.json({ note: noteOut(r.rows[0]) });
    } catch (err) { console.error('note save', err); res.status(500).json({ error: 'Server error' }); }
});
app.delete('/notes/:id', async (req, res) => {
    try {
        const u = await notesAuth(req, res); if (!u) return;
        const r = await pool.query('UPDATE notes SET deleted_at=NOW() WHERE id=$1 AND user_id=$2 AND deleted_at IS NULL', [req.params.id, u.id]);
        if (!r.rowCount) return res.status(404).json({ error: 'Note not found' });
        res.json({ success: true });
    } catch (err) { console.error('note delete', err); res.status(500).json({ error: 'Server error' }); }
});
// Unlock notes on a device that signed in before tokens existed: check the PIN, issue a token
app.post('/notes/unlock', async (req, res) => {
    try {
        const id = req.headers['x-user-id'], pin = String((req.body || {}).pin || '');
        if (!id || !pin) return res.status(400).json({ error: 'Enter your PIN' });
        const r = await pool.query('SELECT * FROM users WHERE id=$1', [id]);
        const u = r.rows[0];
        if (!u || (u.status && u.status !== 'approved') || !(await bcrypt.compare(pin, u.pin_hash))) return res.status(401).json({ error: 'That PIN didn’t match' });
        res.json({ token: makeToken(u) });
    } catch (err) { console.error('notes unlock', err); res.status(500).json({ error: 'Server error' }); }
});

app.get('/edits', async (req, res) => {
    try {
        const uid = req.headers['x-user-id']; if (!uid) return res.json({ edits: [] });
        const r = await pool.query(`SELECT * FROM edits WHERE owner_id=$1 OR share_all=true OR shares @> $2::jsonb ORDER BY updated_at DESC`, [String(uid), JSON.stringify([{ id: String(uid) }])]);
        res.json({ edits: await formatEdits(r.rows, req) });
    } catch (err) { console.error('edits get', err); res.status(500).json({ error: 'Server error' }); }
});
app.post('/edits', async (req, res) => {
    try {
        const uid = req.headers['x-user-id'], uname = req.headers['x-user-name'] || '';
        if (!uid) return res.status(401).json({ error: 'Sign in again' });
        const acc = await userAccess(req); if (acc.readOnly) return res.status(403).json({ error: 'Your account is view-only' });
        const d = req.body || {}, name = String(d.name || '').trim().slice(0, 120);
        if (!name) return res.status(400).json({ error: 'Give the Edit a name' });
        const now = new Date().toISOString(), seen = new Set();
        const items = (Array.isArray(d.items) ? d.items : []).filter(i => i && i.devId && i.sid).slice(0, 500).map(i => ({ devId: String(i.devId), sid: String(i.sid), note: String(i.note || '').slice(0, 300), addedBy: uname, addedAt: now }))
            .filter(i => { const k = i.devId + '|' + i.sid; if (seen.has(k)) return false; seen.add(k); return true; });
        const id = 'edit-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 7);
        await pool.query(`INSERT INTO edits (id, name, description, numbered, group_by, owner_id, owner_name, items, shares, share_all, share_all_role, updated_by_name)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'[]',false,'edit',$7)`, [id, name, String(d.description || '').slice(0, 1000), !!d.numbered, ['dept', 'brand'].indexOf(d.groupBy) >= 0 ? d.groupBy : 'none', String(uid), uname, JSON.stringify(items)]);
        res.json({ success: true, edit: await oneEdit(req, id) });
    } catch (err) { console.error('edits post', err); res.status(500).json({ error: 'Server error' }); }
});
// Rename / description / numbering / grouping
app.put('/edits/:id', (req, res) => withEdit(req, res, 'edit', async (e, c) => {
    const d = req.body || {}, sets = [], vals = [];
    if (d.name !== undefined) { const n = String(d.name || '').trim().slice(0, 120); if (!n) return { error: 'Give the Edit a name' }; vals.push(n); sets.push('name=$' + (vals.length + 1)); }
    if (d.description !== undefined) { vals.push(String(d.description || '').slice(0, 1000)); sets.push('description=$' + (vals.length + 1)); }
    if (d.numbered !== undefined) { vals.push(!!d.numbered); sets.push('numbered=$' + (vals.length + 1)); }
    if (d.groupBy !== undefined) { vals.push(['dept', 'brand'].indexOf(d.groupBy) >= 0 ? d.groupBy : 'none'); sets.push('group_by=$' + (vals.length + 1)); }
    if (sets.length) await c.query('UPDATE edits SET ' + sets.join(', ') + ' WHERE id=$1', [e.id].concat(vals));
}));
// Add styles (skips ones already there)
app.post('/edits/:id/items', (req, res) => withEdit(req, res, 'edit', async (e, c) => {
    const items = e.items || [], have = new Set(items.map(i => i.devId + '|' + i.sid)), now = new Date().toISOString(); let added = 0;
    cleanItems((req.body || {}).items).forEach(i => { const k = i.devId + '|' + i.sid; if (have.has(k)) return; have.add(k); items.push({ devId: i.devId, sid: i.sid, note: '', addedBy: req.headers['x-user-name'] || '', addedAt: now }); added++; });
    await c.query('UPDATE edits SET items=$1 WHERE id=$2', [JSON.stringify(items), e.id]);
    return { added };
}));
// Item changes: {op:'note', key, note} | {op:'remove', keys:[...]} | {op:'order', keys:[...]}  (key = devId|sid)
app.post('/edits/:id/op', (req, res) => withEdit(req, res, 'edit', async (e, c) => {
    const d = req.body || {}, kOf = i => i.devId + '|' + i.sid; let items = (e.items || []).slice();
    if (d.op === 'note') { const it = items.find(i => kOf(i) === d.key); if (!it) return { error: 'That style isn’t in this Edit any more', status: 404 }; it.note = String(d.note || '').slice(0, 300); }
    else if (d.op === 'remove') { const ks = new Set(Array.isArray(d.keys) ? d.keys : [d.key]); items = items.filter(i => !ks.has(kOf(i))); }
    else if (d.op === 'order') { // keys in the new order; anything not listed (e.g. just added by someone else) keeps its place at the end
        const pos = {}; (Array.isArray(d.keys) ? d.keys : []).forEach((k, n) => { pos[k] = n; });
        items = items.map((i, n) => [i, n]).sort((a, b) => { const pa = pos[kOf(a[0])], pb = pos[kOf(b[0])]; return (pa === undefined ? 1e6 + a[1] : pa) - (pb === undefined ? 1e6 + b[1] : pb); }).map(x => x[0]);
    } else return { error: 'Unknown change' };
    await c.query('UPDATE edits SET items=$1 WHERE id=$2', [JSON.stringify(items), e.id]);
}));
// Sharing (owner): {shareAll, shareAllRole, people:[{id,name,role}]}
app.put('/edits/:id/share', (req, res) => withEdit(req, res, 'owner', async (e, c) => {
    const d = req.body || {};
    const people = (Array.isArray(d.people) ? d.people : []).filter(x => x && x.id && String(x.id) !== String(e.owner_id)).slice(0, 200)
        .map(x => ({ id: String(x.id), name: String(x.name || ''), role: x.role === 'view' ? 'view' : 'edit' }));
    await c.query('UPDATE edits SET shares=$1, share_all=$2, share_all_role=$3 WHERE id=$4', [JSON.stringify(people), !!d.shareAll, d.shareAllRole === 'view' ? 'view' : 'edit', e.id]);
}));
// Sending an Edit in Messages gives the recipients access (can edit), if they don't have it already
app.post('/edits/:id/share-add', (req, res) => withEdit(req, res, 'edit', async (e, c) => {
    const shares = (e.shares || []).slice(), have = new Set(shares.map(x => String(x.id)).concat([String(e.owner_id)]));
    (Array.isArray((req.body || {}).people) ? req.body.people : []).slice(0, 200).forEach(x => { if (!x || !x.id || have.has(String(x.id))) return; have.add(String(x.id)); shares.push({ id: String(x.id), name: String(x.name || ''), role: 'edit' }); });
    await c.query('UPDATE edits SET shares=$1 WHERE id=$2', [JSON.stringify(shares), e.id]);
}));
// Remove yourself from an Edit someone shared with you
app.post('/edits/:id/leave', (req, res) => withEdit(req, res, 'view', async (e, c, role) => {
    if (role === 'owner') return { error: 'You own this Edit — delete it instead' };
    const uid = String(req.headers['x-user-id']);
    if (!(e.shares || []).some(x => String(x.id) === uid)) return { error: 'This Edit is shared with everyone, so you can’t leave it' };
    await c.query('UPDATE edits SET shares=$1 WHERE id=$2', [JSON.stringify((e.shares || []).filter(x => String(x.id) !== uid)), e.id]);
}));
app.delete('/edits/:id', (req, res) => withEdit(req, res, 'owner', async (e, c) => { await c.query('DELETE FROM edits WHERE id=$1', [e.id]); return 'deleted'; }));

// ── SUPPLIER BRIEFS ───────────────────────────────────────────────────────────
// A brief is a snapshot of styles (as they were when briefed); sends record each supplier it went to.
const newId = (p) => p + '-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 7);
const briefOut = (b, sends) => ({ id: b.id, rootId: b.root_id || b.id, version: b.version || 1, title: b.title, note: b.note || '',
    brand: b.brand || '', kind: b.kind || 'supplier', options: b.options || {}, styles: b.styles || [], createdById: b.created_by_id, createdByName: b.created_by_name, createdAt: b.created_at,
    sends: sends.filter(x => x.brief_id === b.id).map(x => ({ id: x.id, supplier: x.supplier || '', method: x.method || '', sentById: x.sent_by_id, sentByName: x.sent_by_name, sentAt: x.sent_at })) });
const canManage = (req, ownerId) => isAdminName(req.headers['x-user-name']) || (ownerId && String(ownerId) === String(req.headers['x-user-id']));

app.get('/briefs', async (req, res) => {
    try {
        const acc = await userAccess(req);
        if (acc.readOnly) return res.json({ briefs: [] });
        const b = await pool.query('SELECT * FROM briefs ORDER BY created_at DESC');
        const sends = await pool.query('SELECT * FROM brief_sends ORDER BY sent_at ASC');
        const list = b.rows.filter(x => !x.brand || brandOk(acc, x.brand)).map(x => briefOut(x, sends.rows));
        res.json({ briefs: list });
    } catch (err) { console.error('briefs list', err); res.status(500).json({ error: 'Server error' }); }
});

app.post('/briefs', async (req, res) => {
    try {
        const acc = await userAccess(req);
        if (acc.readOnly) return res.status(403).json({ error: 'Your account is view-only' });
        const d = req.body || {};
        const title = String(d.title || '').trim(); if (!title) return res.status(400).json({ error: 'A brief needs a title' });
        if (d.brand && !brandOk(acc, d.brand)) return res.status(403).json({ error: 'You don’t have access to that brand' });
        // Keep the snapshot lean: no embedded image data
        const kind = d.kind === 'buyer' ? 'buyer' : 'supplier';
        const s200 = v => String(v == null ? '' : v).slice(0, 300);
        const styles = (Array.isArray(d.styles) ? d.styles : []).slice(0, 500).map(x => {
            const o = { devId: String(x.devId || ''), name: String(x.name || ''), devName: String(x.devName || ''), season: String(x.season || ''),
                dept: String(x.dept || ''), pantone: String(x.pantone || ''), image: (typeof x.image === 'string' && x.image.indexOf('data:') !== 0) ? x.image : null };
            // Multipacks: pack size + a Pantone per item
            if (x.set === true && !([2, 3, 5].indexOf(+x.pack) >= 0)) o.set = true;   // a matching set
            const pk = +x.pack; if ([2, 3, 5].indexOf(pk) >= 0) { o.pack = pk; o.pantones = (Array.isArray(x.pantones) ? x.pantones : []).slice(0, pk).map(v => String(v == null ? '' : v).slice(0, 120)); }
            // Buyer briefs also keep the details shown in the Excel table
            if (kind === 'buyer') ['colour', 'stage', 'designer', 'block', 'fabric', 'lead', 'theme', 'retail', 'cost'].forEach(k => { if (x[k] != null && x[k] !== '') o[k] = s200(x[k]); });
            return o; });
        const opt = d.options && typeof d.options === 'object' ? d.options : {};
        const options = kind === 'buyer' ? { currency: ['USD', 'GBP', 'EUR'].indexOf(opt.currency) >= 0 ? opt.currency : 'USD' } : {};
        if (!styles.length) return res.status(400).json({ error: 'A brief needs at least one style' });
        let rootId = null, version = 1;
        if (d.parentId) {
            const p = await pool.query('SELECT id, root_id FROM briefs WHERE id=$1', [d.parentId]);
            if (p.rows[0]) { rootId = p.rows[0].root_id || p.rows[0].id;
                const v = await pool.query('SELECT COALESCE(MAX(version),1) AS v FROM briefs WHERE id=$1 OR root_id=$1', [rootId]); version = (+v.rows[0].v || 1) + 1; }
        }
        const id = newId('brf');
        const r = await pool.query(`INSERT INTO briefs (id, root_id, version, title, note, brand, styles, created_by_id, created_by_name, kind, options)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
            [id, rootId, version, title, String(d.note || ''), d.brand || null, JSON.stringify(styles), req.headers['x-user-id'] || null, req.headers['x-user-name'] || null, kind, JSON.stringify(options)]);
        res.json({ brief: briefOut(r.rows[0], []) });
    } catch (err) { console.error('brief create', err); res.status(500).json({ error: 'Server error' }); }
});

app.post('/briefs/:id/sends', async (req, res) => {
    try {
        const acc = await userAccess(req);
        if (acc.readOnly) return res.status(403).json({ error: 'Your account is view-only' });
        const b = await pool.query('SELECT id, brand FROM briefs WHERE id=$1', [req.params.id]);
        if (!b.rows[0]) return res.status(404).json({ error: 'Brief not found' });
        if (b.rows[0].brand && !brandOk(acc, b.rows[0].brand)) return res.status(403).json({ error: 'You don’t have access to that brand' });
        const d = req.body || {}, id = newId('snd');
        const r = await pool.query(`INSERT INTO brief_sends (id, brief_id, supplier, method, sent_by_id, sent_by_name) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
            [id, req.params.id, String(d.supplier || '').trim().slice(0, 200) || null, String(d.method || '').slice(0, 30) || null, req.headers['x-user-id'] || null, req.headers['x-user-name'] || null]);
        const x = r.rows[0];
        res.json({ send: { id: x.id, supplier: x.supplier || '', method: x.method || '', sentById: x.sent_by_id, sentByName: x.sent_by_name, sentAt: x.sent_at } });
    } catch (err) { console.error('brief send', err); res.status(500).json({ error: 'Server error' }); }
});

app.delete('/briefs/:id/sends/:sendId', async (req, res) => {
    try {
        const x = await pool.query('SELECT sent_by_id FROM brief_sends WHERE id=$1 AND brief_id=$2', [req.params.sendId, req.params.id]);
        if (!x.rows[0]) return res.status(404).json({ error: 'Not found' });
        if (!canManage(req, x.rows[0].sent_by_id)) return res.status(403).json({ error: 'Only the person who sent it or an admin can remove this' });
        await pool.query('DELETE FROM brief_sends WHERE id=$1', [req.params.sendId]);
        res.json({ success: true });
    } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

app.delete('/briefs/:id', async (req, res) => {
    try {
        const x = await pool.query('SELECT created_by_id FROM briefs WHERE id=$1', [req.params.id]);
        if (!x.rows[0]) return res.status(404).json({ error: 'Not found' });
        if (!canManage(req, x.rows[0].created_by_id)) return res.status(403).json({ error: 'Only the person who made it or an admin can delete this brief' });
        await pool.query('DELETE FROM briefs WHERE id=$1', [req.params.id]);
        res.json({ success: true });
    } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// ── DEVELOPMENTS ──────────────────────────────────────────────────────────────

app.get('/developments', async (req, res) => {
    try {
        const { company, role } = req.query;
        let query = 'SELECT * FROM developments ORDER BY created_at DESC';
        let params = [];
        if ((role === 'buyer' || role === 'stakeholder') && company && company.trim() !== '') {
            // Include devs where created_by matches a user in same company
            // OR where created_by doesn't match any user (orphaned devs — still show them)
            query = `SELECT d.* FROM developments d
                     LEFT JOIN users u ON d.created_by = u.id
                     WHERE LOWER(COALESCE(u.company,'')) = LOWER($1)
                        OR u.id IS NULL
                        OR d.created_by IS NULL
                     ORDER BY d.created_at DESC`;
            params = [company];
        }
        const result = await pool.query(query, params);
        // Also fetch comments for each
        const devs = result.rows;
        const devIds = devs.map(d => d.id);
        let comments = {};
        if (devIds.length > 0) {
            const cResult = await pool.query(
                'SELECT * FROM dev_comments WHERE dev_id = ANY($1) ORDER BY created_at ASC',
                [devIds]
            );
            cResult.rows.forEach(c => {
                if (!comments[c.dev_id]) comments[c.dev_id] = [];
                comments[c.dev_id].push({
                    id: c.id, devId: c.dev_id,
                    userName: c.author_name, authorType: c.author_type,
                    comment: c.text, createdAt: c.created_at
                });
            });
        }
        const acc = await userAccess(req);
        const visible = acc.all ? devs : devs.filter(d => brandOk(acc, d.brand));
        const vis = new Set(visible.map(d => d.id));
        Object.keys(comments).forEach(k => { if (!vis.has(k)) delete comments[k]; });
        res.json({ developments: visible.map(d => formatDev(d)), devComments: comments });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ── PANTONE DROPDOWN LIST ────────────────────────────────────────
// Pantones offered in the product dropdown. Kept separately from the
// products themselves; started empty on 2 Dec 2026 and grows as Pantones are saved.
async function ensurePantoneTable() {
    await pool.query(`CREATE TABLE IF NOT EXISTS pantone_options (
        name TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT NOW()
    )`);
    await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS pantone_options_lower ON pantone_options (lower(name))`);
}
async function rememberPantones(products) {
    if (!Array.isArray(products)) return;
    for (const p of products) {
        const name = (p && typeof p.pantone === 'string') ? p.pantone.trim() : '';
        if (!name) continue;
        await pool.query(
            `INSERT INTO pantone_options (name) VALUES ($1) ON CONFLICT (lower(name)) DO NOTHING`, [name]
        ).catch(e => console.error('pantone save error:', e.message));
    }
}
app.get('/pantones', async (req, res) => {
    try {
        const r = await pool.query('SELECT name FROM pantone_options ORDER BY lower(name)');
        res.json({ pantones: r.rows.map(x => x.name) });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: err.message });
    }
});

app.post('/developments', async (req, res) => {
    try {
        const d = req.body;
        const acc = await userAccess(req);
        if (acc.readOnly) return res.status(403).json({ error: 'Your account is view-only' });
        if (!brandOk(acc, d.brand)) return res.status(403).json({ error: 'You don’t have access to that brand' });
        const id = d.id || ('dev-' + Date.now());
        d.products = (d.products || []).map(p => (p && typeof p === 'object') ? Object.assign({}, p, { sid: p.sid || newSid() }) : p);
        await pool.query(
            `INSERT INTO developments (id,brand,category,description,season_code,fabric,price_target,order_qty,lead_time_target,labelling_reqs,files,specs_files,products,created_by,created_at,stage,store_grade,department,supplier_allocation,theme,company,block)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)`,
            [id, d.brand, d.category, d.description, d.seasonCode, d.fabric,
             d.priceTarget||0, d.orderQty||0, d.leadTimeTarget, d.labellingReqs,
             JSON.stringify(d.files||[]), JSON.stringify(d.specsFiles||[]),
             JSON.stringify(d.products||[]),
             req.headers['x-user-id'] || d.createdBy, new Date(),
             d.stage||'inspiration', d.storeGrade||null, d.department||null, d.supplierAllocation||null, d.theme||null, req.headers['x-user-company']||d.company||null, d.block||null]
        );
        // Re-fetch the newly created dev so formatDev normalises it correctly
        const newDev = await pool.query('SELECT * FROM developments WHERE id = $1', [id]);
        const formatted = newDev.rows[0] ? formatDev(newDev.rows[0]) : { id, ...d };
        await rememberPantones(d.products);
        res.json({ success: true, development: formatted });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: err.message });
    }
});

app.put('/developments/:id', async (req, res) => {
    try {
        const d = req.body;
        const id = req.params.id;
        const acc = await userAccess(req);
        if (acc.readOnly) return res.status(403).json({ error: 'Your account is view-only' });
        if (!acc.all) {
            const cur = await pool.query('SELECT brand FROM developments WHERE id=$1', [id]);
            if (cur.rows[0] && !brandOk(acc, cur.rows[0].brand)) return res.status(403).json({ error: 'You don’t have access to that brand' });
            if (d.brand !== undefined && !brandOk(acc, d.brand)) return res.status(403).json({ error: 'You don’t have access to that brand' });
        }
        const fields = [];
        const values = [];
        let idx = 1;
        const add = (col, val) => { fields.push(`${col}=$${idx++}`); values.push(val); };

        if (d.brand !== undefined)              add('brand', d.brand);
        if (d.category !== undefined)           add('category', d.category);
        if (d.description !== undefined)        add('description', d.description);
        if (d.seasonCode !== undefined)         add('season_code', d.seasonCode);
        if (d.fabric !== undefined)             add('fabric', d.fabric);
        if (d.priceTarget !== undefined)        add('price_target', d.priceTarget||0);
        if (d.orderQty !== undefined)           add('order_qty', d.orderQty||0);
        if (d.leadTimeTarget !== undefined)     add('lead_time_target', d.leadTimeTarget);
        if (d.labellingReqs !== undefined)      add('labelling_reqs', d.labellingReqs);
        if (d.files !== undefined)              add('files', JSON.stringify(d.files||[]));
        if (d.specsFiles !== undefined)         add('specs_files', JSON.stringify(d.specsFiles||[]));
        if (d.products !== undefined) {
            const prevQ = await pool.query('SELECT products FROM developments WHERE id=$1', [id]);
            add('products', JSON.stringify(mergeProducts((prevQ.rows[0] && prevQ.rows[0].products) || [], d.products || [])));
        }
        if (d.stage !== undefined)              add('stage', d.stage);
        if (d.storeGrade !== undefined)         add('store_grade', d.storeGrade);
        if (d.department !== undefined)         add('department', d.department);
        if (d.supplierAllocation !== undefined) add('supplier_allocation', d.supplierAllocation);
        if (d.agreedPrice !== undefined)        add('agreed_price', d.agreedPrice);
        if (d.agreedSupplier !== undefined)     add('agreed_supplier', d.agreedSupplier);
        if (d.agreedAt !== undefined)           add('agreed_at', d.agreedAt);
        if (d.status !== undefined)             add('status', d.status);
        if (d.theme !== undefined)              add('theme', d.theme);
        if (d.block !== undefined)              add('block', d.block);

        if (fields.length === 0) return res.json({ success: true });
        let prevProducts = [];
        if (d.products !== undefined) {
            const prev = await pool.query('SELECT products FROM developments WHERE id=$1', [id]);
            prevProducts = (prev.rows[0] && prev.rows[0].products) || [];
        }
        fields.push(`edited_at=NOW()`);
        values.push(id);
        await pool.query(
            `UPDATE developments SET ${fields.join(', ')} WHERE id=$${idx}`,
            values
        );
        if (d.products !== undefined) {
            // only Pantones newly entered on this development join the dropdown list
            const before = new Set((prevProducts || []).map(p => ((p && p.pantone) || '').trim().toLowerCase()));
            await rememberPantones((d.products || []).filter(p => p && p.pantone && !before.has(p.pantone.trim().toLowerCase())));
        }
        res.json({ success: true });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: err.message });
    }
});

app.delete('/developments/:id', async (req, res) => {
    try {
        const acc = await userAccess(req);
        if (acc.readOnly) return res.status(403).json({ error: 'Your account is view-only' });
        if (!acc.all) { const cur = await pool.query('SELECT brand FROM developments WHERE id=$1', [req.params.id]); if (cur.rows[0] && !brandOk(acc, cur.rows[0].brand)) return res.status(403).json({ error: 'You don’t have access to that brand' }); }
        await pool.query('DELETE FROM developments WHERE id=$1', [req.params.id]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// Dev comments
app.post('/developments/:id/comments', async (req, res) => {
    try {
        { const acc = await userAccess(req); if (acc.readOnly) return res.status(403).json({ error: 'Your account is view-only' }); }
        const body = req.body;
        const commentId = 'cmt-' + Date.now();
        const userName = req.headers['x-user-name'] || body.userName || body.author || 'Unknown';
        const commentText = body.comment || body.text || '';
        await pool.query(
            'INSERT INTO dev_comments (id,dev_id,author_name,author_type,text,created_at) VALUES ($1,$2,$3,$4,$5,$6)',
            [commentId, req.params.id, userName, 'buyer', commentText, new Date()]
        );
        res.json({ success: true, comment: { id: commentId, userName, comment: commentText, createdAt: new Date() } });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.delete('/developments/:devId/comments/:commentId', async (req, res) => {
    try {
        await pool.query('DELETE FROM dev_comments WHERE id=$1 AND dev_id=$2', [req.params.commentId, req.params.devId]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});


// ── DIRECT MESSAGING ─────────────────────────────────────────────────────────

app.get('/direct-messages', async (req, res) => {
    try {
        const userId = req.headers['x-user-id'];
        const result = await pool.query(
            `SELECT * FROM direct_messages
             WHERE (group_id IS NULL AND (from_user_id=$1 OR to_user_id=$1))
                OR group_id IN (SELECT group_id FROM chat_group_members WHERE user_id=$1)
             ORDER BY created_at ASC`,
            [userId]
        );
        const gs = await pool.query(`SELECT g.id, g.name, g.created_by_name, g.created_at, m.last_read_at FROM chat_groups g JOIN chat_group_members m ON m.group_id=g.id AND m.user_id=$1`, [userId]);
        const ids = gs.rows.map(g => g.id);
        const mem = ids.length ? await pool.query('SELECT group_id, user_id, user_name FROM chat_group_members WHERE group_id = ANY($1) ORDER BY joined_at ASC', [ids]) : { rows: [] };
        // Chats this person deleted: hide everything up to the moment they cleared it (theirs only)
        const cl = await pool.query('SELECT convo_key, cleared_at FROM dm_cleared WHERE user_id=$1', [String(userId)]);
        const cleared = {}; cl.rows.forEach(r => { cleared[r.convo_key] = new Date(r.cleared_at).getTime(); });
        const keyOf = m => m.group_id ? 'g:' + m.group_id : String(String(m.from_user_id) === String(userId) ? m.to_user_id : m.from_user_id);
        const messages = result.rows.filter(m => { const c = cleared[keyOf(m)]; return !c || new Date(m.created_at).getTime() > c; });
        const groups = gs.rows.map(g => ({ id: g.id, name: g.name || '', createdByName: g.created_by_name, createdAt: g.created_at, lastReadAt: g.last_read_at,
            clearedAt: cleared['g:' + g.id] ? new Date(cleared['g:' + g.id]).toISOString() : null,
            members: mem.rows.filter(m => m.group_id === g.id).map(m => ({ id: m.user_id, name: m.user_name })) }));
        res.json({ messages, groups });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/direct-messages', async (req, res) => {
    try {
        const { toUserId, toUserName, message, groupId, replyTo } = req.body;
        const fromUserId = req.headers['x-user-id'];
        const fromUserName = req.headers['x-user-name'];
        const acc = await userAccess(req);
        if (!String(message || '').trim()) return res.status(400).json({ error: 'Empty message' });
        // Replying to a specific message: it must be in this same chat. Keep a short copy so the quote survives a delete.
        let replyId = null, replyPreview = null;
        if (replyTo) {
            const q = await pool.query('SELECT id, from_user_id, from_user_name, to_user_id, group_id, message FROM direct_messages WHERE id=$1', [replyTo]);
            const o = q.rows[0];
            const same = o && (groupId ? o.group_id === groupId : (!o.group_id && ((String(o.from_user_id) === String(fromUserId) && String(o.to_user_id) === String(toUserId)) || (String(o.from_user_id) === String(toUserId) && String(o.to_user_id) === String(fromUserId)))));
            if (same) { replyId = o.id; replyPreview = { id: o.id, fromUserId: o.from_user_id, name: o.from_user_name || '', text: String(o.message || '').slice(0, 300) }; }
        }
        if (groupId) {
            const m = await pool.query('SELECT 1 FROM chat_group_members WHERE group_id=$1 AND user_id=$2', [groupId, fromUserId]);
            if (!m.rowCount) return res.status(403).json({ error: 'You’re not in this group' });
            const gid = 'dm-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
            await pool.query(`INSERT INTO direct_messages (id,from_user_id,from_user_name,to_user_id,to_user_name,message,created_at,group_id,reply_to,reply_preview) VALUES ($1,$2,$3,NULL,NULL,$4,NOW(),$5,$6,$7)`, [gid, fromUserId, fromUserName, message, groupId, replyId, replyPreview ? JSON.stringify(replyPreview) : null]);
            await pool.query('UPDATE chat_group_members SET last_read_at=NOW() WHERE group_id=$1 AND user_id=$2', [groupId, fromUserId]);
            return res.json({ success: true, id: gid });
        }
        if (!acc.all) {
            const to = await pool.query('SELECT name, brands FROM users WHERE id=$1', [toUserId]);
            const t = to.rows[0];
            if (t && !isAdminName(t.name) && !sharesBrand(t.brands, acc.user.brands)) return res.status(403).json({ error: 'You can only message people who work on your brands' });
        }
        const id = 'dm-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
        await pool.query(
            `INSERT INTO direct_messages (id,from_user_id,from_user_name,to_user_id,to_user_name,message,created_at,reply_to,reply_preview)
             VALUES ($1,$2,$3,$4,$5,$6,NOW(),$7,$8)`,
            [id, fromUserId, fromUserName, toUserId, toUserName, message, replyId, replyPreview ? JSON.stringify(replyPreview) : null]
        );
        res.json({ success: true, id });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Emoji reactions on a message (toggle). reactions = { "✅": [{id, name}], ... }
const DM_REACTIONS = ['✅', '👍', '❤️', '😂', '🔥', '👀', '🙏'];
app.post('/direct-messages/:id/react', async (req, res) => {
    const userId = req.headers['x-user-id'], userName = req.headers['x-user-name'] || '';
    const emoji = String((req.body || {}).emoji || '');
    if (!userId) return res.status(401).json({ error: 'Sign in again' });
    if (DM_REACTIONS.indexOf(emoji) < 0) return res.status(400).json({ error: 'Unknown reaction' });
    const c = await pool.connect();
    try {
        await c.query('BEGIN');
        const q = await c.query('SELECT id, from_user_id, to_user_id, group_id, reactions FROM direct_messages WHERE id=$1 FOR UPDATE', [req.params.id]);
        const m = q.rows[0];
        if (!m) { await c.query('ROLLBACK'); return res.status(404).json({ error: 'Message not found' }); }
        let ok = String(m.from_user_id) === String(userId) || String(m.to_user_id) === String(userId);
        if (m.group_id) ok = (await c.query('SELECT 1 FROM chat_group_members WHERE group_id=$1 AND user_id=$2', [m.group_id, userId])).rowCount > 0;
        if (!ok) { await c.query('ROLLBACK'); return res.status(403).json({ error: 'Not your chat' }); }
        const rx = (m.reactions && typeof m.reactions === 'object') ? m.reactions : {};
        const list = Array.isArray(rx[emoji]) ? rx[emoji] : [];
        const had = list.some(x => String(x.id) === String(userId));
        rx[emoji] = had ? list.filter(x => String(x.id) !== String(userId)) : list.concat([{ id: userId, name: userName, at: new Date().toISOString() }]);
        if (!rx[emoji].length) delete rx[emoji];
        await c.query('UPDATE direct_messages SET reactions=$1 WHERE id=$2', [JSON.stringify(rx), m.id]);
        await c.query('COMMIT');
        res.json({ success: true, reactions: rx });
    } catch (err) { await c.query('ROLLBACK').catch(() => {}); console.error('dm react', err); res.status(500).json({ error: 'Server error' }); }
    finally { c.release(); }
});

// Delete a chat from MY Messages only ({key}: other user's id, or 'g:<groupId>'). The other person keeps theirs;
// anything sent after this shows up as a fresh chat.
app.post('/direct-messages/clear', async (req, res) => {
    try {
        const userId = req.headers['x-user-id'], key = String((req.body || {}).key || '');
        if (!userId || !key) return res.status(400).json({ error: 'Missing chat' });
        if (key.indexOf('g:') === 0) {
            const ok = await pool.query('SELECT 1 FROM chat_group_members WHERE group_id=$1 AND user_id=$2', [key.slice(2), userId]);
            if (!ok.rowCount) return res.status(403).json({ error: 'Not your chat' });
        }
        await pool.query(`INSERT INTO dm_cleared (user_id, convo_key, cleared_at) VALUES ($1,$2,NOW())
            ON CONFLICT (user_id, convo_key) DO UPDATE SET cleared_at=NOW()`, [String(userId), key]);
        res.json({ success: true });
    } catch (err) { console.error('dm clear', err); res.status(500).json({ error: 'Server error' }); }
});

app.put('/direct-messages/read', async (req, res) => {
    try {
        const userId = req.headers['x-user-id'];
        const { fromUserId, groupId } = req.body;
        if (groupId) {
            await pool.query('UPDATE chat_group_members SET last_read_at=NOW() WHERE group_id=$1 AND user_id=$2', [groupId, userId]);
            return res.json({ success: true });
        }
        await pool.query(
            `UPDATE direct_messages SET read_at=NOW()
             WHERE to_user_id=$1 AND from_user_id=$2 AND read_at IS NULL`,
            [userId, fromUserId]
        );
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.delete('/direct-messages/:id', async (req, res) => {
    try {
        const userId = req.headers['x-user-id'];
        await pool.query(
            `DELETE FROM direct_messages WHERE id=$1 AND from_user_id=$2`,
            [req.params.id, userId]
        );
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});





// ── SUPPLIERS ─────────────────────────────────────────────────────────────────

app.get('/suppliers', async (req, res) => {
    try {
        const r = await pool.query('SELECT * FROM suppliers ORDER BY name ASC');
        res.json({ suppliers: r.rows });
    } catch(err){ 
        console.error('GET /suppliers error:', err.message);
        res.status(500).json({ error: err.message }); 
    }
});

app.post('/suppliers', async (req, res) => {
    try {
        const company = req.headers['x-user-company'] || '';
        const { name, email } = req.body;
        const id = 'sup-' + Date.now();
        await pool.query(
            'INSERT INTO suppliers (id,name,email,company,created_at) VALUES ($1,$2,$3,$4,NOW())',
            [id, name, email||null, company]
        );
        res.json({ success: true, id });
    } catch(err){ 
        console.error('POST /suppliers error:', err.message);
        res.status(500).json({ error: err.message }); 
    }
});

app.put('/suppliers/:id', async (req, res) => {
    try {
        const { name, email } = req.body;
        await pool.query(
            'UPDATE suppliers SET name=$1, email=$2 WHERE id=$3',
            [name, email||null, req.params.id]
        );
        res.json({ success: true });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

app.delete('/suppliers/:id', async (req, res) => {
    try {
        await pool.query('DELETE FROM suppliers WHERE id=$1', [req.params.id]);
        res.json({ success: true });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

// ── COMP SHOP ─────────────────────────────────────────────────────────────────

app.get('/comp-shops', async (req, res) => {
    try {
        const company = req.headers['x-user-company'] || '';
        const shops = await pool.query(
            `SELECT cs.*, COUNT(ci.id) as image_count, MAX(ci.created_at) as last_added,
                    COUNT(ci.id) FILTER (WHERE ci.action_flag='supplier') as n_supplier,
                    COUNT(ci.id) FILTER (WHERE ci.action_flag='designer') as n_designer,
                    COUNT(ci.id) FILTER (WHERE ci.action_flag='inrange') as n_inrange
             FROM comp_shops cs
             LEFT JOIN comp_shop_images ci ON ci.shop_id = cs.id
             WHERE LOWER(cs.company)=LOWER($1)
             GROUP BY cs.id ORDER BY cs.created_at DESC`,
            [company]
        );
        // Fetch first 4 thumbnails per shop
        const result = [];
        for (const shop of shops.rows) {
            const thumbs = await pool.query(
                `SELECT image_data FROM comp_shop_images WHERE shop_id=$1 AND image_data IS NOT NULL ORDER BY sort_order ASC, created_at ASC LIMIT 4`,
                [shop.id]
            );
            result.push({ ...shop, thumbs: thumbs.rows.map(r => r.image_data) });
        }
        const acc = await userAccess(req);
        res.json({ shops: acc.readOnly ? [] : (acc.all ? result : result.filter(x => x.brand && brandOk(acc, x.brand))) });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

app.post('/comp-shops', async (req, res) => {
    try {
        const d = req.body;
        const company = req.headers['x-user-company'] || '';
        const acc = await userAccess(req);
        if (acc.readOnly) return res.status(403).json({ error: 'Your account is view-only' });
        if (!acc.all && !(d.brand && brandOk(acc, d.brand))) return res.status(403).json({ error: 'Pick one of your brands for this trip' });
        const id = 'cs-' + Date.now();
        await pool.query(
            `INSERT INTO comp_shops (id,name,trip_date,location,company,created_by,created_at,brand)
             VALUES ($1,$2,$3,$4,$5,$6,NOW(),$7)`,
            [id, d.name, d.tripDate||null, d.location||null, company, req.headers['x-user-id'], d.brand||null]
        );
        const r = await pool.query('SELECT * FROM comp_shops WHERE id=$1', [id]);
        res.json({ success: true, shop: r.rows[0] });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

// Edit a trip's name, location or date
app.put('/comp-shops/:id', async (req, res) => {
    try {
        const d = req.body || {};
        const fields = []; const values = []; let idx = 1;
        const add = (col, val) => { fields.push(`${col}=$${idx++}`); values.push(val); };
        if (d.name !== undefined) { if (!String(d.name).trim()) return res.status(400).json({ error: 'Name required' }); add('name', String(d.name).trim()); }
        if (d.location !== undefined) add('location', d.location || null);
        if (d.tripDate !== undefined) add('trip_date', d.tripDate || null);
        if (d.brand !== undefined) add('brand', d.brand || null);
        if (!fields.length) return res.json({ success: true });
        values.push(req.params.id);
        const r = await pool.query(`UPDATE comp_shops SET ${fields.join(',')} WHERE id=$${idx} RETURNING *`, values);
        if (!r.rowCount) return res.status(404).json({ error: 'Trip not found' });
        res.json({ success: true, shop: r.rows[0] });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

app.delete('/comp-shops/:id', async (req, res) => {
    try {
        await pool.query('DELETE FROM comp_shop_images WHERE shop_id=$1', [req.params.id]);
        await pool.query('DELETE FROM comp_shops WHERE id=$1', [req.params.id]);
        res.json({ success: true });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

app.get('/comp-shops/:id/images', async (req, res) => {
    try {
        { const acc = await userAccess(req); if (!acc.all) { const t = await pool.query('SELECT brand FROM comp_shops WHERE id=$1', [req.params.id]); if (!t.rows[0] || !brandOk(acc, t.rows[0].brand)) return res.status(403).json({ error: 'You don’t have access to this trip' }); } }
        const r = await pool.query(
            'SELECT * FROM comp_shop_images WHERE shop_id=$1 ORDER BY sort_order ASC, created_at ASC',
            [req.params.id]
        );
        res.json({ images: r.rows });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

app.post('/comp-shops/:id/images', async (req, res) => {
    try {
        const company = req.headers['x-user-company'] || '';
        const images = req.body.images || [];
        for (let i = 0; i < images.length; i++) {
            const img = images[i];
            const imgId = 'ci-' + Date.now() + '-' + i;
            await pool.query(
                `INSERT INTO comp_shop_images (id,shop_id,image_data,store,notes,action_flag,sort_order,company,created_at)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NOW())`,
                [imgId, req.params.id, img.imageData||null, img.store||null,
                 img.notes||null, img.actionFlag||'reference', img.sortOrder||i, company]
            );
        }
        res.json({ success: true });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

app.put('/comp-shop-images/:id', async (req, res) => {
    try {
        const d = req.body;
        const fields = []; const values = []; let idx = 1;
        const add = (col, val) => { fields.push(`${col}=$${idx++}`); values.push(val); };
        if(d.store !== undefined) add('store', d.store);
        if(d.category !== undefined) add('category', d.category);
        if(d.department !== undefined) add('department', String(d.department || '').slice(0, 80));
        if(d.colour !== undefined) add('colour', d.colour);
        if(d.price !== undefined) add('price', d.price);
        if(d.fabric !== undefined) add('fabric', d.fabric);
        if(d.type !== undefined) add('type', d.type);
        if(d.theme !== undefined) add('theme', d.theme);
        if(d.visitMonth !== undefined) add('visit_month', d.visitMonth);
        if(d.notes !== undefined) add('notes', d.notes);
        if(d.actionFlag !== undefined) add('action_flag', d.actionFlag);
        if(!fields.length) return res.json({ success: true });
        values.push(req.params.id);
        await pool.query(`UPDATE comp_shop_images SET ${fields.join(',')} WHERE id=$${idx}`, values);
        res.json({ success: true });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

app.delete('/comp-shop-images/:id', async (req, res) => {
    try {
        await pool.query('DELETE FROM comp_shop_images WHERE id=$1', [req.params.id]);
        res.json({ success: true });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

// ── ECOM STYLING ──────────────────────────────────────────────────────────────

app.get('/ecom-styling', async (req, res) => {
    try {
        const company = req.headers['x-user-company'] || '';
        const result = await pool.query(
            'SELECT * FROM ecom_styling WHERE LOWER(company)=LOWER($1)',
            [company]
        );
        res.json({ styles: result.rows });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

app.put('/ecom-styling/:id', async (req, res) => {
    try {
        const d = req.body;
        const company = req.headers['x-user-company'] || '';
        // Upsert
        await pool.query(`
            INSERT INTO ecom_styling (id, dev_id, product_idx, model, shot_type, styling_notes, props, status, styling_with, company, created_at)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NOW())
            ON CONFLICT (id) DO UPDATE SET
              model=EXCLUDED.model, shot_type=EXCLUDED.shot_type,
              styling_notes=EXCLUDED.styling_notes, props=EXCLUDED.props,
              status=EXCLUDED.status, styling_with=EXCLUDED.styling_with, edited_at=NOW()
        `, [req.params.id, d.devId, d.productIdx||0, d.model||null,
            d.shotType||null, d.stylingNotes||null,
            JSON.stringify(d.props||[]), d.status||'unstyled', company]);
        res.json({ success: true });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

// ── PACKS ─────────────────────────────────────────────────────────────────────

app.get('/packs', async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM packs ORDER BY created_at DESC');
        res.json({ packs: result.rows.map(p => ({
            ...p, looks: p.looks || []
        }))});
    } catch(err){ res.status(500).json({ error: err.message }); }
});

app.post('/packs', async (req, res) => {
    try {
        const d = req.body;
        const id = 'pack-' + Date.now();
        await pool.query(
            `INSERT INTO packs (id,name,shoot_date,location,season,shoot_type,trade_deadline,samples_ready_by,brand,status,looks,notes,attachments,created_by,created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,NOW())`,
            [id, d.name, d.shootDate||null, d.location||null, d.season||null,
             d.shootType||null, d.tradeDeadline||null, d.samplesReadyBy||null,
             d.brand||null, d.status||'draft',
             JSON.stringify(d.looks||[]), d.notes||null, JSON.stringify(d.attachments||[]), req.headers['x-user-id']]
        );
        const r = await pool.query('SELECT * FROM packs WHERE id=$1', [id]);
        res.json({ success: true, pack: r.rows[0] });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

app.put('/packs/:id', async (req, res) => {
    try {
        const d = req.body;
        const fields = []; const values = []; let idx = 1;
        const add = (col, val) => { fields.push(`${col}=$${idx++}`); values.push(val); };
        if(d.name !== undefined) add('name', d.name);
        if(d.shootDate !== undefined) add('shoot_date', d.shootDate||null);
        if(d.location !== undefined) add('location', d.location||null);
        if(d.season !== undefined) add('season', d.season||null);
        if(d.shootType !== undefined) add('shoot_type', d.shootType||null);
        if(d.tradeDeadline !== undefined) add('trade_deadline', d.tradeDeadline||null);
        if(d.samplesReadyBy !== undefined) add('samples_ready_by', d.samplesReadyBy||null);
        if(d.brand !== undefined) add('brand', d.brand||null);
        if(d.status !== undefined) add('status', d.status);
        if(d.looks !== undefined) add('looks', JSON.stringify(d.looks));
        if(d.notes !== undefined) add('notes', d.notes||null);
        if(d.attachments !== undefined) add('attachments', JSON.stringify(d.attachments||[]));
        if(!fields.length) return res.json({ success: true });
        fields.push(`edited_at=NOW()`);
        values.push(req.params.id);
        await pool.query(`UPDATE packs SET ${fields.join(',')} WHERE id=$${idx}`, values);
        res.json({ success: true });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

app.delete('/packs/:id', async (req, res) => {
    try {
        await pool.query('DELETE FROM packs WHERE id=$1', [req.params.id]);
        res.json({ success: true });
    } catch(err){ res.status(500).json({ error: err.message }); }
});

// ── TENDERS ───────────────────────────────────────────────────────────────────

app.get('/tenders', async (req, res) => {
    try {
        const { company, role, categories } = req.query;
        let result;
        if (role === 'buyer' && company && company.trim() !== '') {
            // Buyers only see tenders from their own company
            result = await pool.query(
                'SELECT t.* FROM tenders t LEFT JOIN users u ON t.created_by = u.id WHERE LOWER(COALESCE(u.company,\'\')) = LOWER($1) ORDER BY t.created_at DESC',
                [company]
            );
        } else if (role === 'supplier' && categories) {
            // Suppliers see tenders matching their categories
            // BUT if tender has invited_suppliers, only show if their company is invited
            const cats = categories.split(',');
            const supplierCompany = req.query.supplierCompany || '';
            result = await pool.query(
                `SELECT * FROM tenders WHERE category = ANY($1)
                 AND (
                     invited_suppliers IS NULL
                     OR invited_suppliers = '[]'::jsonb
                     OR invited_suppliers @> $2::jsonb
                 )
                 ORDER BY created_at DESC`,
                [cats, JSON.stringify([supplierCompany.toLowerCase()])]
            );
        } else {
            result = await pool.query('SELECT * FROM tenders ORDER BY created_at DESC');
        }
        res.json({ tenders: result.rows.map(t => formatTender(t)) });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/tenders', async (req, res) => {
    try {
        const t = req.body;
        await pool.query(
            `INSERT INTO tenders (id,brand,category,description,season_code,fabric,price_target,order_qty,lead_time_target,deadline,deadline_date,labelling_reqs,files,specs_files,products,sent_from_dev,invited_suppliers,created_by,created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
            [t.id, t.brand, t.category, t.description, t.seasonCode, t.fabric,
             t.priceTarget, t.orderQty, t.leadTimeTarget, t.deadline, t.deadlineDate,
             t.labellingReqs, JSON.stringify(t.files||[]), JSON.stringify(t.specsFiles||[]),
             JSON.stringify(t.products||[]), t.sentFromDev||null,
             JSON.stringify((t.invitedSuppliers||[]).map(s => s.toLowerCase())),
             t.createdBy, t.createdAt||new Date()]
        );
        res.json({ success: true });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.put('/tenders/:id', async (req, res) => {
    try {
        const t = req.body;
        await pool.query(
            `UPDATE tenders SET brand=$1,category=$2,description=$3,season_code=$4,fabric=$5,
             price_target=$6,order_qty=$7,lead_time_target=$8,labelling_reqs=$9,
             files=$10,specs_files=$11,products=$12,edited_at=NOW() WHERE id=$13`,
            [t.brand, t.category, t.description, t.seasonCode, t.fabric,
             t.priceTarget, t.orderQty, t.leadTimeTarget, t.labellingReqs,
             JSON.stringify(t.files||[]), JSON.stringify(t.specsFiles||[]),
             JSON.stringify(t.products||[]), req.params.id]
        );
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

app.delete('/tenders/:id', async (req, res) => {
    try {
        await pool.query('DELETE FROM tenders WHERE id=$1', [req.params.id]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// ── BIDS ──────────────────────────────────────────────────────────────────────

app.get('/bids', async (req, res) => {
    try {
        const { company, role, supplierId } = req.query;
        let result;
        if (role === 'supplier' && supplierId) {
            // Suppliers see bids from their whole company (same company name)
            result = await pool.query(
                'SELECT b.* FROM bids b JOIN users u ON b.supplier_id = u.id WHERE LOWER(u.company) = (SELECT LOWER(company) FROM users WHERE id = $1) ORDER BY b.created_at DESC',
                [supplierId]
            );
        } else if (role === 'buyer' && company) {
            // Buyers see all bids on their company tenders
            result = await pool.query(
                'SELECT b.* FROM bids b JOIN tenders t ON b.tender_id = t.id LEFT JOIN users u ON t.created_by = u.id WHERE LOWER(COALESCE(u.company,\'\')) = LOWER($1) ORDER BY b.created_at DESC',
                [company]
            );
        } else {
            result = await pool.query('SELECT * FROM bids ORDER BY created_at DESC');
        }
        res.json({ bids: result.rows.map(b => formatBid(b)) });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/bids', async (req, res) => {
    try {
        const b = req.body;
        await pool.query(
            `INSERT INTO bids (id,tender_id,supplier_id,supplier_name,price,lead_time,status,is_multi_product,product_bids,negotiation_history,created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
            [b.id, b.tenderId, b.supplierId, b.supplierName, b.price||null,
             b.leadTime, b.status||'submitted', b.isMultiProduct||false,
             JSON.stringify(b.productBids||[]), JSON.stringify(b.negotiationHistory||[]),
             b.createdAt||new Date()]
        );
        res.json({ success: true });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.put('/bids/:id', async (req, res) => {
    try {
        const b = req.body;
        await pool.query(
            `UPDATE bids SET price=$1,counter_price=$2,status=$3,is_multi_product=$4,
             product_bids=$5,negotiation_history=$6,updated_at=NOW() WHERE id=$7`,
            [b.price||null, b.counterPrice||null, b.status,
             b.isMultiProduct||false,
             JSON.stringify(b.productBids||[]),
             JSON.stringify(b.negotiationHistory||[]),
             req.params.id]
        );
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// Archive all bids for a tender (when tender is edited)
app.post('/bids/archive-for-tender/:tenderId', async (req, res) => {
    try {
        await pool.query(
            "UPDATE bids SET status='archived' WHERE tender_id=$1 AND status != 'accepted'",
            [req.params.tenderId]
        );
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// ── MESSAGES ──────────────────────────────────────────────────────────────────

app.get('/messages', async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM messages ORDER BY created_at ASC');
        res.json({ messages: result.rows.map(m => formatMessage(m)) });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/messages', async (req, res) => {
    try {
        const m = req.body;
        await pool.query(
            'INSERT INTO messages (id,bid_id,sender_id,sender_name,sender_type,message,read_by,created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
            [m.id, m.bidId, m.sender, m.senderName, m.senderType,
             m.message, m.readBy||[], m.timestamp||new Date()]
        );
        res.json({ success: true });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.put('/messages/:id/read', async (req, res) => {
    try {
        const { userId } = req.body;
        await pool.query(
            'UPDATE messages SET read_by = array_append(read_by, $1) WHERE id=$2 AND NOT ($1 = ANY(read_by))',
            [userId, req.params.id]
        );
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// Mark all messages in a bid as read by a user
app.post('/messages/mark-read', async (req, res) => {
    try {
        const { bidId, userId } = req.body;
        await pool.query(
            'UPDATE messages SET read_by = array_append(read_by, $1) WHERE bid_id=$2 AND NOT ($1 = ANY(read_by))',
            [userId, bidId]
        );
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// ── FORMAT HELPERS ────────────────────────────────────────────────────────────
function formatDev(d) {
    return {
        id: d.id, brand: d.brand, category: d.category,
        description: d.description, seasonCode: d.season_code,
        fabric: d.fabric, priceTarget: parseFloat(d.price_target)||0,
        orderQty: d.order_qty, leadTimeTarget: d.lead_time_target,
        labellingReqs: d.labelling_reqs,
        files: d.files||[], specsFiles: d.specs_files||[],
        products: d.products||[],
        stage: d.stage||'concept',
        storeGrade: d.store_grade||null,
        department: d.department||null,
        supplierAllocation: d.supplier_allocation||null,
        agreedPrice: d.agreed_price||null,
        agreedSupplier: d.agreed_supplier||null,
        agreedAt: d.agreed_at||null,
        theme: d.theme||null,
        block: d.block||null,
        status: d.status||'active',
        createdBy: d.created_by, createdAt: d.created_at, editedAt: d.edited_at
    };
}
function formatTender(t) {
    return {
        id: t.id, brand: t.brand, category: t.category,
        description: t.description, seasonCode: t.season_code,
        fabric: t.fabric, priceTarget: parseFloat(t.price_target)||0,
        orderQty: t.order_qty, leadTimeTarget: t.lead_time_target,
        deadline: t.deadline, deadlineDate: t.deadline_date,
        labellingReqs: t.labelling_reqs,
        files: t.files||[], specsFiles: t.specs_files||[],
        products: t.products||[], sentFromDev: t.sent_from_dev,
        createdBy: t.created_by, createdAt: t.created_at, editedAt: t.edited_at
    };
}
function formatBid(b) {
    return {
        id: b.id, tenderId: b.tender_id,
        supplierId: b.supplier_id, supplierName: b.supplier_name,
        price: parseFloat(b.price)||0,
        counterPrice: b.counter_price ? parseFloat(b.counter_price) : null,
        leadTime: b.lead_time, status: b.status,
        isMultiProduct: b.is_multi_product,
        productBids: b.product_bids||[],
        negotiationHistory: b.negotiation_history||[],
        createdAt: b.created_at, updatedAt: b.updated_at
    };
}
function formatMessage(m) {
    return {
        id: m.id, bidId: m.bid_id,
        sender: m.sender_id, senderName: m.sender_name,
        senderType: m.sender_type, message: m.message,
        readBy: m.read_by||[], timestamp: m.created_at
    };
}

// ── START ─────────────────────────────────────────────────────────────────────
// Run critical table creation directly at startup
// Run a clean-up exactly once, in a transaction, and record that it ran
async function runOnce(id, fn) {
    const c = await pool.connect();
    try {
        await c.query('BEGIN');
        const claim = await c.query('INSERT INTO app_migrations (id) VALUES ($1) ON CONFLICT (id) DO NOTHING RETURNING id', [id]);
        if (!claim.rowCount) { await c.query('ROLLBACK'); return; }
        const note = await fn(c);
        await c.query('UPDATE app_migrations SET note = $2 WHERE id = $1', [id, note || null]);
        await c.query('COMMIT');
    } catch (e) { await c.query('ROLLBACK').catch(() => {}); console.error('runOnce ' + id + ' failed:', e.message); }
    finally { c.release(); }
}
async function ensureTables(){
  try {
    await pool.query(`ALTER TABLE packs ADD COLUMN IF NOT EXISTS notes TEXT`).catch(function(){});
    await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS brands JSONB`).catch(e=>console.error('brands col', e.message));
    // Rejected requests used to be kept with status 'rejected'; they are now deleted
    // Supplier briefs: a saved snapshot of what was briefed, and each time it was sent
    await pool.query(`CREATE TABLE IF NOT EXISTS briefs (
        id VARCHAR(60) PRIMARY KEY, root_id VARCHAR(60), version INT DEFAULT 1,
        title TEXT NOT NULL, note TEXT, brand VARCHAR(200),
        styles JSONB NOT NULL DEFAULT '[]', created_by_id VARCHAR(100), created_by_name VARCHAR(200),
        created_at TIMESTAMP DEFAULT NOW())`).catch(e=>console.error('briefs table', e.message));
    // Buyer briefs (Excel buying table) share the table: kind = 'supplier' | 'buyer'
    await pool.query(`ALTER TABLE briefs ADD COLUMN IF NOT EXISTS kind VARCHAR(20) DEFAULT 'supplier'`).catch(e=>console.error('briefs kind', e.message));
    await pool.query(`ALTER TABLE briefs ADD COLUMN IF NOT EXISTS options JSONB DEFAULT '{}'`).catch(e=>console.error('briefs options', e.message));
    await pool.query(`CREATE TABLE IF NOT EXISTS brief_sends (
        id VARCHAR(60) PRIMARY KEY, brief_id VARCHAR(60) NOT NULL REFERENCES briefs(id) ON DELETE CASCADE,
        supplier VARCHAR(200), method VARCHAR(30), sent_by_id VARCHAR(100), sent_by_name VARCHAR(200),
        sent_at TIMESTAMP DEFAULT NOW())`).catch(e=>console.error('brief_sends table', e.message));
    await pool.query(`CREATE INDEX IF NOT EXISTS idx_brief_sends_brief ON brief_sends(brief_id)`).catch(()=>{});
    await pool.query('ALTER TABLE comp_shop_images ADD COLUMN IF NOT EXISTS department TEXT').catch(e=>console.error('comp dept col', e.message));
    // Private notes (one account each — only reachable with that account's signed token)
    await pool.query(`CREATE TABLE IF NOT EXISTS notes (
        id VARCHAR(40) PRIMARY KEY, user_id VARCHAR(100) NOT NULL, title TEXT DEFAULT '', body TEXT DEFAULT '',
        pinned BOOLEAN DEFAULT FALSE, created_at TIMESTAMP DEFAULT NOW(), updated_at TIMESTAMP DEFAULT NOW(), deleted_at TIMESTAMP)`).catch(e=>console.error('notes table', e.message));
    await pool.query('CREATE INDEX IF NOT EXISTS notes_user ON notes (user_id, deleted_at)').catch(() => {});
    await pool.query("DELETE FROM notes WHERE deleted_at < NOW() - INTERVAL '30 days'").catch(() => {});
    // Emoji reactions on styles (one row per person per emoji per style)
    await pool.query(`CREATE TABLE IF NOT EXISTS style_reactions (
        id SERIAL PRIMARY KEY, dev_id VARCHAR(60) NOT NULL, style_key TEXT NOT NULL, emoji VARCHAR(16) NOT NULL,
        user_id VARCHAR(100), user_name VARCHAR(200) NOT NULL, created_at TIMESTAMP DEFAULT NOW(),
        UNIQUE (dev_id, style_key, user_name, emoji))`).catch(e=>console.error('reactions table', e.message));
    // Group chats: messages live in direct_messages with a group_id; read state per member
    await pool.query(`CREATE TABLE IF NOT EXISTS chat_groups (id VARCHAR(60) PRIMARY KEY, name VARCHAR(120), created_by_id VARCHAR(100), created_by_name VARCHAR(200), created_at TIMESTAMP DEFAULT NOW())`).catch(e=>console.error('chat_groups', e.message));
    await pool.query(`CREATE TABLE IF NOT EXISTS chat_group_members (group_id VARCHAR(60) NOT NULL REFERENCES chat_groups(id) ON DELETE CASCADE, user_id VARCHAR(100) NOT NULL, user_name VARCHAR(200), last_read_at TIMESTAMP, joined_at TIMESTAMP DEFAULT NOW(), PRIMARY KEY (group_id, user_id))`).catch(e=>console.error('chat_group_members', e.message));
    await pool.query(`ALTER TABLE direct_messages ADD COLUMN IF NOT EXISTS group_id VARCHAR(60)`).catch(e=>console.error('dm group col', e.message));
    await pool.query(`ALTER TABLE direct_messages ALTER COLUMN to_user_id DROP NOT NULL`).catch(()=>{});
    await pool.query(`ALTER TABLE direct_messages ALTER COLUMN to_user_name DROP NOT NULL`).catch(()=>{});
    await pool.query(`CREATE INDEX IF NOT EXISTS idx_dm_group ON direct_messages(group_id)`).catch(()=>{});
    await pool.query(`CREATE TABLE IF NOT EXISTS dm_cleared (user_id VARCHAR(80) NOT NULL, convo_key VARCHAR(120) NOT NULL, cleared_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY (user_id, convo_key))`).catch(e=>console.error('dm_cleared', e.message));
    await pool.query(`CREATE TABLE IF NOT EXISTS edits (
        id VARCHAR(80) PRIMARY KEY, name TEXT NOT NULL, description TEXT DEFAULT '', numbered BOOLEAN DEFAULT false, group_by VARCHAR(20) DEFAULT 'none',
        owner_id VARCHAR(80) NOT NULL, owner_name TEXT, items JSONB DEFAULT '[]', shares JSONB DEFAULT '[]',
        share_all BOOLEAN DEFAULT false, share_all_role VARCHAR(10) DEFAULT 'edit', updated_by_name TEXT,
        created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW())`).catch(e=>console.error('edits table', e.message));
    // Message reactions + replies
    await pool.query(`ALTER TABLE direct_messages ADD COLUMN IF NOT EXISTS reactions JSONB DEFAULT '{}'`).catch(e=>console.error('dm reactions col', e.message));
    await pool.query(`ALTER TABLE direct_messages ADD COLUMN IF NOT EXISTS reply_to VARCHAR(80)`).catch(e=>console.error('dm reply col', e.message));
    await pool.query(`ALTER TABLE direct_messages ADD COLUMN IF NOT EXISTS reply_preview JSONB`).catch(e=>console.error('dm reply preview col', e.message));
    // One-off clean-ups: each runs once ever, recorded in app_migrations
    await pool.query(`CREATE TABLE IF NOT EXISTS app_migrations (id VARCHAR(100) PRIMARY KEY, ran_at TIMESTAMP DEFAULT NOW(), note TEXT)`).catch(e=>console.error('migrations table', e.message));
    // One reaction per person per style: keep each person's most recent
    await runOnce('2026-12-09-one-reaction-per-person', async (c) => {
        const r = await c.query(`DELETE FROM style_reactions a USING style_reactions b
            WHERE a.dev_id=b.dev_id AND a.style_key=b.style_key AND a.user_name=b.user_name
              AND (a.created_at < b.created_at OR (a.created_at = b.created_at AND a.id < b.id))`);
        console.log('One reaction per person: removed ' + r.rowCount + ' extra');
        return 'removed ' + r.rowCount;
    });
    // Reactions used to be keyed by style name, so colourways sharing a name in one development
    // all got the same reaction. Re-key each to its style id (first style with that name).
    await runOnce('2026-12-09-reactions-by-style-id', async (c) => {
        const rx = await c.query("SELECT id, dev_id, style_key FROM style_reactions WHERE style_key NOT LIKE '#%'");
        const devs = {}; let moved = 0, kept = 0;
        for (const r of rx.rows) {
            if (!(r.dev_id in devs)) { const d = await c.query('SELECT products FROM developments WHERE id=$1', [r.dev_id]); devs[r.dev_id] = d.rows[0] ? (d.rows[0].products || []) : []; }
            const p = devs[r.dev_id].find(x => x && x.sid && styleKey(x.description) === r.style_key);
            if (!p) { kept++; continue; }
            await c.query('UPDATE style_reactions SET style_key=$1 WHERE id=$2', [styleKey('#' + p.sid), r.id]).catch(() => { kept++; });
            moved++;
        }
        console.log('Reactions re-keyed to style ids: ' + moved + ' (left by name: ' + kept + ')');
        return 'moved ' + moved + ', kept ' + kept;
    });
    await runOnce('2026-12-03-style-ids', async (c) => {
        const r = await c.query('SELECT id, products FROM developments');
        let n = 0;
        for (const row of r.rows) {
            const prods = Array.isArray(row.products) ? row.products : [];
            let changed = false;
            const out = prods.map(p => { if (p && typeof p === 'object' && !p.sid) { changed = true; n++; return Object.assign({}, p, { sid: newSid() }); } return p; });
            if (changed) await c.query('UPDATE developments SET products=$1 WHERE id=$2', [JSON.stringify(out), row.id]);
        }
        console.log('Style ids added to ' + n + ' styles');
        return n + ' styles';
    });
    await runOnce('2026-12-03-erase-supplier-accounts', async (c) => {
        // Supplier accounts are kept as a feature for later, but none should exist yet (asked 3 Dec 2026)
        const sup = await c.query("SELECT id, name, company, status FROM users WHERE role = 'supplier'");
        const ids = sup.rows.map(r => String(r.id));
        if (ids.length) {
            await c.query('DELETE FROM direct_messages WHERE from_user_id = ANY($1) OR to_user_id = ANY($1)', [ids]);
            await c.query("DELETE FROM users WHERE role = 'supplier'");
        }
        const note = ids.length ? 'Erased ' + ids.length + ' supplier account(s): ' + sup.rows.map(r => r.name + (r.company ? ' (' + r.company + ')' : '') + ' [' + r.status + ']').join(', ') : 'No supplier accounts found';
        console.log(note);
        return note;
    });
    await pool.query(`DELETE FROM users WHERE status = 'rejected'`).then(r=>{ if(r.rowCount) console.log('Removed '+r.rowCount+' rejected sign-up request(s)'); }).catch(e=>console.error('rejected tidy', e.message));
    await pool.query(`ALTER TABLE comp_shops ADD COLUMN IF NOT EXISTS brand VARCHAR(100)`).catch(e=>console.error('trip brand col', e.message));
    // Four stages only (2 Dec 2026): Inspiration/Not Placed -> Development, Range Plan/Signed Off -> Order Sent
    await pool.query(`
      UPDATE developments d SET products = sub.newp
      FROM (
        SELECT id, jsonb_agg(
          CASE WHEN jsonb_typeof(e) <> 'object' THEN e
               WHEN COALESCE(e->>'stage','') IN ('', 'inspiration', 'dropped') THEN jsonb_set(e, '{stage}', '"development"')
               WHEN e->>'stage' IN ('rangeplan', 'signedoff') THEN jsonb_set(e, '{stage}', '"ordersent"')
               ELSE e END ORDER BY ord) AS newp
        FROM developments, jsonb_array_elements(CASE WHEN jsonb_typeof(products)='array' THEN products ELSE '[]'::jsonb END) WITH ORDINALITY t(e, ord)
        GROUP BY id
      ) sub
      WHERE d.id = sub.id AND d.products IS DISTINCT FROM sub.newp`).then(r=>{ if(r.rowCount) console.log('Stage tidy: developments', r.rowCount); }).catch(e=>console.error('stage tidy', e.message));
    await pool.query(`UPDATE developments SET stage = CASE WHEN stage IN ('rangeplan','signedoff') THEN 'ordersent' ELSE 'development' END
      WHERE stage IS NULL OR stage IN ('inspiration','dropped','rangeplan','signedoff')`).catch(e=>console.error('stage tidy dev', e.message));
    // One brand spelling: Evan's / EVANS / Evan’s -> Evans
    for (const t of ['developments','tenders','packs']) {
        await pool.query(`UPDATE ${t} SET brand='Evans' WHERE lower(regexp_replace(brand,'[^A-Za-z]','','g'))='evans' AND brand<>'Evans'`).then(r=>{ if(r.rowCount) console.log('Brand tidy:',t,r.rowCount); }).catch(e=>console.error('brand tidy',t,e.message));
    }
    await pool.query(`ALTER TABLE packs ADD COLUMN IF NOT EXISTS attachments JSONB DEFAULT '[]'`).catch(function(){});
    await pool.query(`CREATE TABLE IF NOT EXISTS suppliers (
      id VARCHAR(100) PRIMARY KEY,
      name VARCHAR(200) NOT NULL,
      email VARCHAR(300),
      company VARCHAR(200),
      created_at TIMESTAMP DEFAULT NOW()
    )`);
    console.log('Suppliers table ready');
  } catch(e){ console.error('ensureTables error:', e.message); }
}

app.listen(PORT, async () => {
  console.log(`Tenderable API running on port ${PORT}`);
  await ensureTables();
  await blobs.init().catch(e => console.error('blobs init error:', e.message));
  await ensurePantoneTable().catch(e => console.error('pantone table error:', e.message));
});
