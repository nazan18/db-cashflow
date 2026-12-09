import { neon } from '@neondatabase/serverless';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

const sql = neon(process.env.DATABASE_URL || 'postgres://invalid');
const SECRET = process.env.JWT_SECRET;

const UUID = /^[0-9a-f-]{36}$/i;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const USERNAME = /^[a-z0-9_.-]{3,30}$/;
const MAX_AMOUNT = 9_999_999_999_999;
const MAX_PROOF = 600_000; // karakter base64 (~450KB)

/* ---------- Skema + admin awal (jalan sekali per instance) ---------- */
let ready;
function init() {
  if (!ready) {
    ready = (async () => {
      await sql`CREATE TABLE IF NOT EXISTS users(
        id SERIAL PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('admin','user')),
        pass_hash TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now())`;
      await sql`CREATE TABLE IF NOT EXISTS transactions(
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        owner TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE ON UPDATE CASCADE,
        type TEXT NOT NULL CHECK (type IN ('income','expense')),
        date DATE NOT NULL,
        name TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT '',
        amount NUMERIC(15,2) NOT NULL CHECK (amount > 0),
        note TEXT NOT NULL DEFAULT '',
        created_at TIMESTAMPTZ NOT NULL DEFAULT now())`;
      await sql`CREATE INDEX IF NOT EXISTS idx_tx_owner_date ON transactions(owner, date DESC)`;
      await sql`CREATE TABLE IF NOT EXISTS reimbursements(
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        owner TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE ON UPDATE CASCADE,
        date DATE NOT NULL,
        description TEXT NOT NULL,
        amount NUMERIC(15,2) NOT NULL CHECK (amount > 0),
        proof TEXT NOT NULL DEFAULT '',
        note TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending','Disetujui','Ditolak')),
        reason TEXT NOT NULL DEFAULT '',
        created_at TIMESTAMPTZ NOT NULL DEFAULT now())`;
      for (const t of ['transactions', 'reimbursements']) {
        const [c] = await sql`SELECT data_type FROM information_schema.columns
          WHERE table_schema = current_schema() AND table_name = ${t} AND column_name = 'amount'`;
        if (c && c.data_type === 'bigint') {
          if (t === 'transactions') await sql`ALTER TABLE transactions ALTER COLUMN amount TYPE NUMERIC(15,2) USING amount::numeric`;
          else await sql`ALTER TABLE reimbursements ALTER COLUMN amount TYPE NUMERIC(15,2) USING amount::numeric`;
        }
      }
      // Saldo yang di-set admin (penyesuaian per user) + tautan pengeluaran <-> reimbursement
      await sql`ALTER TABLE users ADD COLUMN IF NOT EXISTS balance_adj NUMERIC(15,2) NOT NULL DEFAULT 0`;
      await sql`ALTER TABLE transactions ADD COLUMN IF NOT EXISTS reimb_id UUID REFERENCES reimbursements(id) ON DELETE CASCADE`;
      await sql`CREATE UNIQUE INDEX IF NOT EXISTS uq_tx_reimb ON transactions(reimb_id) WHERE reimb_id IS NOT NULL`;
      // Reimbursement yang sudah Disetujui sebelum fitur ini ikut dicatat sebagai pengeluaran (sekali, idempoten)
      await sql`INSERT INTO transactions(owner,type,date,name,category,amount,note,reimb_id)
        SELECT r.owner,'expense',r.date,r.description,'Reimbursement',r.amount,left('Reimbursement disetujui' || CASE WHEN r.note <> '' THEN ' — ' || r.note ELSE '' END, 500),r.id
        FROM reimbursements r WHERE r.status='Disetujui'
        ON CONFLICT DO NOTHING`;
      const [{ n }] = await sql`SELECT count(*)::int AS n FROM users`;
      if (n === 0) {
        const au = (process.env.ADMIN_USERNAME || 'admin').toLowerCase();
        const ap = process.env.ADMIN_PASSWORD;
        if (!ap || ap.length < 8) throw new Error('Set ADMIN_PASSWORD (min. 8 karakter) di Environment Variables.');
        await sql`INSERT INTO users(username,name,role,pass_hash)
                  VALUES(${au},'Kepala Biro','admin',${await bcrypt.hash(ap, 10)})`;
      }
    })().catch(e => { ready = null; throw e; });
  }
  return ready;
}

/* ---------- Helpers ---------- */
class HttpError extends Error { constructor(code, msg) { super(msg); this.code = code; } }
const bad = (msg, code = 400) => { throw new HttpError(code, msg); };

function readCookie(req, name) {
  const m = (req.headers.cookie || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? m[1] : null;
}
function setSession(res, user) {
  const token = jwt.sign({ u: user.username }, SECRET, { expiresIn: '7d' });
  res.setHeader('Set-Cookie', `session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`);
}
function clearSession(res) {
  res.setHeader('Set-Cookie', 'session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0');
}
async function currentUser(req) {
  const t = readCookie(req, 'session');
  if (!t) return null;
  try {
    const { u } = jwt.verify(t, SECRET);
    const [user] = await sql`SELECT username,name,role FROM users WHERE username=${u}`;
    return user || null;
  } catch { return null; }
}
const str = (v, max = 200) => String(v ?? '').trim().slice(0, max);
function checkAmount(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0 || n > MAX_AMOUNT || Math.abs(n * 100 - Math.round(n * 100)) > 1e-6)
    bad('Jumlah harus lebih dari 0 dengan maksimal 2 angka desimal.');
  return Math.round(n * 100) / 100;
}
function checkDate(v) {
  if (!DATE.test(String(v)) || isNaN(Date.parse(v))) bad('Tanggal tidak valid.');
  return String(v);
}
function checkPassword(p) {
  if (typeof p !== 'string' || p.length < 8) bad('Password minimal 8 karakter.');
  return p;
}

/* ---------- Router ---------- */
export default async function handler(req, res) {
  try {
    if (!process.env.DATABASE_URL || !SECRET) bad('Server belum dikonfigurasi: set DATABASE_URL dan JWT_SECRET.', 500);
    await init();

    const url = new URL(req.url, 'http://x');
    const r0 = url.pathname.replace(/^\/api\/?/, '').split('/').filter(Boolean)[0];
    const id = url.searchParams.get('id'), op = url.searchParams.get('op'), uname = url.searchParams.get('u');
    const m = req.method;
    const body = (req.body && typeof req.body === 'object') ? req.body : {};

    /* --- Auth --- */
    if (r0 === 'login' && m === 'POST') {
      const username = str(body.username, 50).toLowerCase();
      const [u] = await sql`SELECT * FROM users WHERE username=${username}`;
      const ok = u && await bcrypt.compare(String(body.password ?? ''), u.pass_hash);
      if (!ok) bad('Username atau password salah. Coba lagi, Detektif.', 401);
      setSession(res, u);
      return res.json({ username: u.username, name: u.name, role: u.role });
    }
    if (r0 === 'logout' && m === 'POST') { clearSession(res); return res.json({ ok: true }); }

    const me = await currentUser(req);
    if (!me) bad('Belum login.', 401);
    const isAdmin = me.role === 'admin';
    const adminOnly = () => { if (!isAdmin) bad('Khusus admin.', 403); };

    if (r0 === 'me' && m === 'GET') return res.json(me);

    if (r0 === 'password' && m === 'POST') {
      const [u] = await sql`SELECT pass_hash FROM users WHERE username=${me.username}`;
      if (!await bcrypt.compare(String(body.oldPassword ?? ''), u.pass_hash)) bad('Password lama salah.', 403);
      const np = checkPassword(body.newPassword);
      await sql`UPDATE users SET pass_hash=${await bcrypt.hash(np, 10)} WHERE username=${me.username}`;
      return res.json({ ok: true });
    }

    /* --- Penyesuaian saldo milik sendiri (di-set admin) --- */
    if (r0 === 'balance' && m === 'GET') {
      const [u] = await sql`SELECT balance_adj::float8 AS adj FROM users WHERE username=${me.username}`;
      return res.json({ adj: u ? u.adj : 0 });
    }

    /* --- Transaksi (pemasukan / pengeluaran) --- */
    if (r0 === 'transactions') {
      if (!id && !uname && m === 'GET') {
        const all = isAdmin && url.searchParams.get('all') === '1';
        const rows = all
          ? await sql`SELECT id, owner, type, to_char(date,'YYYY-MM-DD') AS date, name, category, amount::float8 AS amount, note, reimb_id, created_at FROM transactions ORDER BY date DESC, created_at DESC`
          : await sql`SELECT id, owner, type, to_char(date,'YYYY-MM-DD') AS date, name, category, amount::float8 AS amount, note, reimb_id, created_at FROM transactions WHERE owner=${me.username} ORDER BY date DESC, created_at DESC`;
        return res.json(rows);
      }
      if (!id && !uname && m === 'POST') {
        const type = body.type;
        if (!['income', 'expense'].includes(type)) bad('Tipe tidak valid.');
        const name = str(body.name); if (!name) bad('Nama wajib diisi.');
        const [row] = await sql`INSERT INTO transactions(owner,type,date,name,category,amount,note)
          VALUES(${me.username},${type},${checkDate(body.date)},${name},${str(body.category, 60)},${checkAmount(body.amount)},${str(body.note, 500)})
          RETURNING id`;
        return res.status(201).json(row);
      }
      if (id && UUID.test(id) && m === 'PUT') {
        const name = str(body.name); if (!name) bad('Nama wajib diisi.');
        const rows = await sql`UPDATE transactions SET date=${checkDate(body.date)}, name=${name},
          category=${str(body.category, 60)}, amount=${checkAmount(body.amount)}, note=${str(body.note, 500)}
          WHERE id=${id} AND owner=${me.username} AND reimb_id IS NULL RETURNING id`;
        if (!rows.length) bad('Data tidak ditemukan atau terkunci (berasal dari reimbursement).', 404);
        return res.json({ ok: true });
      }
      if (id && UUID.test(id) && m === 'DELETE') {
        const rows = await sql`DELETE FROM transactions WHERE id=${id} AND owner=${me.username} AND reimb_id IS NULL RETURNING id`;
        if (!rows.length) bad('Data tidak ditemukan atau terkunci (berasal dari reimbursement).', 404);
        return res.json({ ok: true });
      }
    }

    /* --- Reimbursement --- */
    if (r0 === 'reimb') {
      if (!id && !uname && m === 'GET') {
        const all = isAdmin && url.searchParams.get('all') === '1';
        const rows = all
          ? await sql`SELECT id, owner, to_char(date,'YYYY-MM-DD') AS date, description, amount::float8 AS amount, proof, note, status, reason, created_at FROM reimbursements ORDER BY date DESC, created_at DESC`
          : await sql`SELECT id, owner, to_char(date,'YYYY-MM-DD') AS date, description, amount::float8 AS amount, proof, note, status, reason, created_at FROM reimbursements WHERE owner=${me.username} ORDER BY date DESC, created_at DESC`;
        return res.json(rows);
      }
      if (!id && !uname && m === 'POST') {
        const desc = str(body.description); if (!desc) bad('Deskripsi wajib diisi.');
        const proof = String(body.proof || '');
        if (proof && (!proof.startsWith('data:image/') || proof.length > MAX_PROOF)) bad('Bukti harus berupa gambar (maks. ±450KB).');
        const [row] = await sql`INSERT INTO reimbursements(owner,date,description,amount,proof,note)
          VALUES(${me.username},${checkDate(body.date)},${desc},${checkAmount(body.amount)},${proof},${str(body.note, 500)})
          RETURNING id`;
        return res.status(201).json(row);
      }
      if (id && UUID.test(id) && op === 'decision' && m === 'POST') {
        adminOnly();
        if (body.action === 'approve') {
          // Satu statement = atomik: status berubah DAN pengeluaran tercatat, atau tidak sama sekali.
          await sql`WITH upd AS (
              UPDATE reimbursements SET status='Disetujui', reason='' WHERE id=${id} AND status='Pending' RETURNING *)
            INSERT INTO transactions(owner,type,date,name,category,amount,note,reimb_id)
            SELECT owner,'expense',date,description,'Reimbursement',amount,
              left('Reimbursement disetujui' || CASE WHEN note <> '' THEN ' — ' || note ELSE '' END, 500), id
            FROM upd`;
        } else if (body.action === 'reject') {
          await sql`UPDATE reimbursements SET status='Ditolak', reason=${str(body.reason, 300) || 'Tidak disebutkan'} WHERE id=${id} AND status='Pending'`;
        } else bad('Aksi tidak valid.');
        return res.json({ ok: true });
      }
    }

    /* --- Kelola user (admin) --- */
    if (r0 === 'users') {
      adminOnly();
      if (!id && !uname && m === 'GET') {
        return res.json(await sql`SELECT username,name,role,balance_adj::float8 AS balance_adj FROM users ORDER BY created_at`);
      }
      if (!id && !uname && m === 'POST') {
        const username = str(body.username, 30).toLowerCase();
        if (!USERNAME.test(username)) bad('Username 3–30 karakter: huruf kecil, angka, titik, strip, underscore.');
        const role = body.role === 'admin' ? 'admin' : 'user';
        const hash = await bcrypt.hash(checkPassword(body.password), 10);
        try {
          await sql`INSERT INTO users(username,name,role,pass_hash) VALUES(${username},${str(body.name, 80) || username},${role},${hash})`;
        } catch (e) { if (String(e.message).includes('unique')) bad('Username sudah digunakan.', 409); throw e; }
        return res.status(201).json({ ok: true });
      }
      if (uname && USERNAME.test(uname) && op === 'balance' && m === 'POST') {
        // Set Saldo: admin menentukan saldo akhir yang diinginkan; selisihnya disimpan sebagai penyesuaian.
        const target = Number(body.balance);
        if (!Number.isFinite(target) || Math.abs(target) > MAX_AMOUNT || Math.abs(target * 100 - Math.round(target * 100)) > 1e-6)
          bad('Saldo tidak valid (maksimal 2 angka desimal).');
        const t = Math.round(target * 100) / 100;
        const rows = await sql`UPDATE users SET balance_adj = ${t}::numeric - COALESCE((
            SELECT SUM(CASE WHEN type='income' THEN amount ELSE -amount END) FROM transactions WHERE owner=users.username), 0)
          WHERE username=${uname} RETURNING balance_adj::float8 AS balance_adj`;
        if (!rows.length) bad('User tidak ditemukan.', 404);
        return res.json({ ok: true, balance: t, adj: rows[0].balance_adj });
      }
      if (uname && USERNAME.test(uname) && op === 'reset' && m === 'POST') {
        const hash = await bcrypt.hash(checkPassword(body.password), 10);
        const rows = await sql`UPDATE users SET pass_hash=${hash} WHERE username=${uname} RETURNING id`;
        if (!rows.length) bad('User tidak ditemukan.', 404);
        return res.json({ ok: true });
      }
      if (uname && USERNAME.test(uname) && m === 'DELETE') {
        if (uname === me.username) bad('Tidak bisa hapus akun sendiri.');
        await sql`DELETE FROM users WHERE username=${uname}`;
        return res.json({ ok: true });
      }
    }

    /* --- Impor data lama dari localStorage --- */
    if (r0 === 'import' && m === 'POST') {
      const rows = [];
      for (const type of ['income', 'expense']) {
        for (const x of (Array.isArray(body[type]) ? body[type] : []).slice(0, 2000)) {
          let amount; try { amount = checkAmount(x.amount); } catch { continue; }
          if (!DATE.test(String(x.date)) || !x.name) continue;
          rows.push([type, String(x.date), str(x.name), str(x.cat, 60), amount, str(x.note, 500)]);
        }
      }
      if (rows.length) {
        await sql`INSERT INTO transactions(owner,type,date,name,category,amount,note)
          SELECT ${me.username}, t, d::date, n, c, a, o
          FROM unnest(${rows.map(r => r[0])}::text[], ${rows.map(r => r[1])}::text[], ${rows.map(r => r[2])}::text[],
                      ${rows.map(r => r[3])}::text[], ${rows.map(r => r[4])}::numeric[], ${rows.map(r => r[5])}::text[]) AS x(t,d,n,c,a,o)`;
      }
      return res.json({ imported: rows.length });
    }

    bad('Endpoint tidak ditemukan.', 404);
  } catch (e) {
    if (e instanceof HttpError) return res.status(e.code).json({ error: e.message });
    console.error(e);
    return res.status(500).json({ error: e.message?.startsWith('Set ADMIN') ? e.message : 'Kesalahan server.' });
  }
}
