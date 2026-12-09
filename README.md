# Detective Bureau Cashflow

Frontend statis (`index.html`) + API serverless (`api/[...path].js`) + Postgres (Neon).

## Deploy ke Vercel
1. Upload folder ini ke GitHub (repo baru), lalu di vercel.com: **Add New → Project → Import** repo tersebut.
2. Di project Vercel: **Storage → Create Database → Neon (Postgres)** → hubungkan ke project. `DATABASE_URL` terisi otomatis.
3. **Settings → Environment Variables**, tambahkan:
   - `JWT_SECRET` = string acak panjang (`openssl rand -hex 32`)
   - `ADMIN_PASSWORD` = password admin pertama (min. 8 karakter)
   - (opsional) `ADMIN_USERNAME` (default `admin`)
4. **Deployments → Redeploy**. Tabel dibuat otomatis dan akun admin dibuat saat request pertama.
5. Buka situs, login sebagai admin, buat akun user dari menu **Kelola User**.

## Memindahkan data lama
Login sebagai user di **browser yang sama** dengan versi lama; di Dashboard muncul panel
"Data Lama Ditemukan" → klik **Pindahkan ke Database** (pemasukan & pengeluaran).
Reimbursement lama tidak ikut dipindah.
