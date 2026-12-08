const crypto = require('crypto');
const { neon } = require('@neondatabase/serverless');

const COOKIE_NAME = 'pet_member_session';

function getSql() {
  if (!process.env.DATABASE_URL) {
    throw new Error('DATABASE_URL environment variable is not set');
  }
  return neon(process.env.DATABASE_URL);
}

function getSigningSecret() {
  return process.env.SESSION_SECRET || process.env.DATABASE_URL;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = String(stored).split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  return keyBuf.length === derived.length && crypto.timingSafeEqual(keyBuf, derived);
}

function signToken(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', getSigningSecret()).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', getSigningSecret()).update(data).digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    return JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function getSessionUser(req) {
  const cookieHeader = req.headers.cookie || '';
  const match = cookieHeader.split(';').map(s => s.trim()).find(s => s.startsWith(`${COOKIE_NAME}=`));
  if (!match) return null;
  const token = decodeURIComponent(match.slice(COOKIE_NAME.length + 1));
  return verifyToken(token);
}

function setSessionCookie(res, user) {
  const token = signToken({ id: user.id, username: user.username });
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800`);
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
}

async function ensureTables(sql) {
  await sql`
    CREATE TABLE IF NOT EXISTS members (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `;
  await sql`
    CREATE TABLE IF NOT EXISTS pets (
      id SERIAL PRIMARY KEY,
      member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      species TEXT NOT NULL,
      size TEXT NOT NULL,
      notes TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `;
}

module.exports = async function handler(req, res) {
  try {
    const sql = getSql();
    await ensureTables(sql);

    const action = (req.query && req.query.action) || '';

    if (req.method === 'GET' && action === 'me') {
      const user = getSessionUser(req);
      if (!user) {
        return res.status(200).json({ loggedIn: false, user: null, pets: [] });
      }
      const pets = await sql`
        SELECT id, name, species, size, notes, created_at
        FROM pets
        WHERE member_id = ${user.id}
        ORDER BY id DESC
      `;
      return res.status(200).json({ loggedIn: true, user, pets });
    }

    if (req.method !== 'POST') {
      return res.status(405).json({ error: 'Method not allowed' });
    }

    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});

    if (action === 'register') {
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      if (!username || password.length < 4) {
        return res.status(400).json({ error: '帳號不可空白，且密碼至少需要 4 個字元' });
      }
      const existing = await sql`SELECT id FROM members WHERE username = ${username}`;
      if (existing.length > 0) {
        return res.status(409).json({ error: '這個帳號已經被註冊過了' });
      }
      const passwordHash = hashPassword(password);
      const inserted = await sql`
        INSERT INTO members (username, password_hash)
        VALUES (${username}, ${passwordHash})
        RETURNING id, username
      `;
      const user = inserted[0];
      setSessionCookie(res, user);
      return res.status(201).json({ ok: true, user });
    }

    if (action === 'login') {
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      const rows = await sql`SELECT id, username, password_hash FROM members WHERE username = ${username}`;
      if (rows.length === 0 || !verifyPassword(password, rows[0].password_hash)) {
        return res.status(401).json({ error: '帳號或密碼錯誤' });
      }
      const user = { id: rows[0].id, username: rows[0].username };
      setSessionCookie(res, user);
      return res.status(200).json({ ok: true, user });
    }

    if (action === 'logout') {
      clearSessionCookie(res);
      return res.status(200).json({ ok: true });
    }

    const user = getSessionUser(req);
    if (!user) {
      return res.status(401).json({ error: '請先登入會員' });
    }

    if (action === 'addPet') {
      const name = String(body.name || '').trim();
      const species = String(body.species || '').trim();
      const size = String(body.size || '').trim();
      const notes = String(body.notes || '').trim();
      if (!name || !species || !size) {
        return res.status(400).json({ error: '請填寫毛孩名字、種類與體型' });
      }
      const inserted = await sql`
        INSERT INTO pets (member_id, name, species, size, notes)
        VALUES (${user.id}, ${name}, ${species}, ${size}, ${notes})
        RETURNING id, name, species, size, notes, created_at
      `;
      return res.status(201).json({ ok: true, pet: inserted[0] });
    }

    if (action === 'deletePet') {
      const petId = Number(body.id);
      if (!Number.isInteger(petId)) {
        return res.status(400).json({ error: '無效的毛孩編號' });
      }
      await sql`DELETE FROM pets WHERE id = ${petId} AND member_id = ${user.id}`;
      return res.status(200).json({ ok: true });
    }

    return res.status(400).json({ error: '未知的操作' });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: '伺服器發生錯誤，請稍後再試' });
  }
};
