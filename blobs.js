// ── IMAGE / FILE BLOBS ───────────────────────────────────────────────────────
// Images and files are stored inside JSON columns as base64 data URLs.
// Sending them in every list response made each poll tens of MB.
//
// This module:
//  • rewrites large data URLs in GET responses into links: <api>/blob/<sha256>
//    (the bytes are copied into the `blobs` table the first time they're seen)
//  • serves /blob/<hash> with a year-long immutable cache header, plus
//    optional ?w= thumbnails for images
//  • turns those links back into the original data URLs in POST/PUT bodies,
//    so what is stored in the existing tables is unchanged.

const crypto = require('crypto');

let sharp = null;
try { sharp = require('sharp'); } catch (e) { console.warn('sharp not available — thumbnails disabled'); }
if (sharp) {
    sharp.cache(false);      // don't keep libvips' own working cache — we keep finished thumbnails ourselves
    sharp.concurrency(1);    // one thread per resize: keeps memory flat, thumbnails are small anyway
}

const MIN_BLOB_CHARS = 16 * 1024;                 // smaller data URLs stay inline
const BLOB_RE = /^https?:\/\/[^\s"']+\/blob\/([a-f0-9]{64})(?:\?[^\s"']*)?$/;
const HASH_RE = /^[a-f0-9]{64}$/;
const THUMB_WIDTHS = [160, 320, 480, 800];
const THUMB_CACHE_MAX = 100;                  // finished thumbnails kept ready (browsers cache them for a year)
const THUMB_CACHE_BYTES = 12 * 1024 * 1024;     // and never more than ~12 MB of them

function createBlobs(pool) {
    const known = new Set();
    const thumbCache = new Map();
    let thumbBytes = 0;
    let ready = false;

    async function init() {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS blobs (
                hash VARCHAR(64) PRIMARY KEY,
                prefix TEXT NOT NULL,
                data BYTEA NOT NULL,
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);
        const r = await pool.query('SELECT hash FROM blobs');
        r.rows.forEach(row => known.add(row.hash));
        ready = true;
        console.log(`Blobs ready (${known.size} stored)`);
    }

    const sha = s => crypto.createHash('sha256').update(s).digest('hex');

    function splitDataUrl(s) {
        const comma = s.indexOf(',');
        if (comma < 6 || comma > 500) return null;
        const prefix = s.slice(0, comma);          // e.g. data:image/jpeg;base64
        const body = s.slice(comma + 1);
        const isB64 = /;base64$/i.test(prefix);
        return { prefix, data: isB64 ? Buffer.from(body, 'base64') : Buffer.from(body, 'utf8') };
    }
    function joinDataUrl(prefix, buf) {
        const isB64 = /;base64$/i.test(prefix);
        return prefix + ',' + (isB64 ? buf.toString('base64') : buf.toString('utf8'));
    }

    // Replace large data URLs with links. Collects unseen blobs in `pending`.
    function slim(v, base, pending) {
        if (typeof v === 'string') {
            if (v.length >= MIN_BLOB_CHARS && v.startsWith('data:')) {
                const h = sha(v);
                if (!known.has(h) && !pending.has(h)) {
                    const sp = splitDataUrl(v);
                    if (!sp) return v;
                    // Only base64 data must round-trip exactly; verify before linking
                    if (joinDataUrl(sp.prefix, sp.data) !== v) return v;
                    pending.set(h, sp);
                }
                return base + '/blob/' + h;
            }
            return v;
        }
        if (Array.isArray(v)) return v.map(x => slim(x, base, pending));
        if (v && typeof v === 'object' && !(v instanceof Date) && !Buffer.isBuffer(v)) {
            const o = {};
            for (const k of Object.keys(v)) o[k] = slim(v[k], base, pending);
            return o;
        }
        return v;
    }

    async function storePending(pending) {
        for (const [h, sp] of pending) {
            await pool.query(
                'INSERT INTO blobs (hash, prefix, data) VALUES ($1,$2,$3) ON CONFLICT (hash) DO NOTHING',
                [h, sp.prefix, sp.data]
            );
            known.add(h);
        }
    }

    function baseUrl(req) {
        const proto = (req.headers['x-forwarded-proto'] || req.protocol || 'https').split(',')[0].trim();
        return proto + '://' + req.get('host');
    }

    // GET middleware: slim whatever the route passes to res.json
    function slimResponses(req, res, next) {
        if (req.method !== 'GET' || req.path.startsWith('/blob/')) return next();
        const original = res.json.bind(res);
        res.json = function (body) {
            if (!ready) return original(body);
            const pending = new Map();
            let out;
            try { out = slim(body, baseUrl(req), pending); }
            catch (e) { console.error('slim error:', e.message); return original(body); }
            if (pending.size === 0) return original(out);
            storePending(pending)
                .then(() => original(out))
                .catch(e => { console.error('blob store error:', e.message); original(body); });
            return res;
        };
        next();
    }

    // Collect blob hashes referenced by links inside a request body
    function collect(v, set) {
        if (typeof v === 'string') { const m = BLOB_RE.exec(v); if (m) set.add(m[1]); return; }
        if (Array.isArray(v)) { v.forEach(x => collect(x, set)); return; }
        if (v && typeof v === 'object') Object.keys(v).forEach(k => collect(v[k], set));
    }
    function expand(v, map) {
        if (typeof v === 'string') { const m = BLOB_RE.exec(v); return m ? map.get(m[1]) : v; }
        if (Array.isArray(v)) return v.map(x => expand(x, map));
        if (v && typeof v === 'object') { const o = {}; Object.keys(v).forEach(k => { o[k] = expand(v[k], map); }); return o; }
        return v;
    }

    // POST/PUT middleware: turn blob links back into the original data URLs
    async function restoreRequests(req, res, next) {
        if ((req.method !== 'POST' && req.method !== 'PUT') || !req.body || typeof req.body !== 'object') return next();
        try {
            const hashes = new Set();
            collect(req.body, hashes);
            if (hashes.size === 0) return next();
            const r = await pool.query('SELECT hash, prefix, data FROM blobs WHERE hash = ANY($1)', [[...hashes]]);
            const map = new Map(r.rows.map(row => [row.hash, joinDataUrl(row.prefix, row.data)]));
            const missing = [...hashes].filter(h => !map.has(h));
            if (missing.length) {
                // Never save a broken link over real image data
                return res.status(409).json({ error: 'Some images could not be found — please refresh and try again' });
            }
            req.body = expand(req.body, map);
            next();
        } catch (e) {
            console.error('blob restore error:', e.message);
            res.status(500).json({ error: 'Server error' });
        }
    }

    async function serveBlob(req, res) {
        const h = req.params.hash;
        if (!HASH_RE.test(h)) return res.status(400).end();
        try {
            const r = await pool.query('SELECT prefix, data FROM blobs WHERE hash=$1', [h]);
            if (!r.rows[0]) return res.status(404).end();
            const { prefix, data } = r.rows[0];
            const isB64 = /;base64$/i.test(prefix);
            let mime = (prefix.slice(5).split(';')[0] || 'application/octet-stream').toLowerCase();
            let buf = data;
            if (!isB64) { try { buf = Buffer.from(decodeURIComponent(data.toString('utf8')), 'utf8'); } catch (e) {} }

            const w = parseInt(req.query.w, 10);
            if (sharp && THUMB_WIDTHS.includes(w) && /^image\/(jpeg|jpg|png|webp)$/.test(mime)) {
                const key = h + ':' + w;
                let thumb = thumbCache.get(key);
                if (thumb) { thumbCache.delete(key); thumbCache.set(key, thumb); }   // most recently used stays longest
                else {
                    try {
                        thumb = await sharp(buf).rotate().resize({ width: w, withoutEnlargement: true }).flatten({ background: '#ffffff' }).jpeg({ quality: 72 }).toBuffer(); // transparent PNGs get a white background, not black
                        thumbCache.set(key, thumb); thumbBytes += thumb.length;
                        while (thumbCache.size > THUMB_CACHE_MAX || thumbBytes > THUMB_CACHE_BYTES) {
                            const oldest = thumbCache.keys().next().value;
                            thumbBytes -= thumbCache.get(oldest).length; thumbCache.delete(oldest);
                        }
                    } catch (e) { thumb = null; }
                }
                if (thumb) { buf = thumb; mime = 'image/jpeg'; }
            }
            res.set('Content-Type', mime);
            res.set('Cache-Control', 'public, max-age=31536000, immutable');
            res.set('ETag', '"' + h + (req.query.w ? '-' + w : '') + '"');
            res.end(buf);
        } catch (e) {
            console.error('serve blob error:', e.message);
            res.status(500).end();
        }
    }

    return { init, slimResponses, restoreRequests, serveBlob };
}

module.exports = { createBlobs };
