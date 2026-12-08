# Hostel Canteen Attendance Management Portal

A full-stack, single-page hostel canteen attendance management application supporting **Breakfast**, **Lunch**, and **Dinner** with server-enforced `Asia/Kolkata` (IST) meal windows, gender-separated Dinner slots, 10-minute server-authoritative active dining sessions, real-time live dashboards, and automated PDF attendance reports.

## Architecture

This repository ships in a ready-to-run dual architecture:

1. **Built-in Full-Stack Server (`server.ts` + SQLite + WebSockets + `node-cron`)**: Runs immediately on port `3000` with `npm run dev` or `npm start`. Uses `node:sqlite`, `scrypt` password hashing, HMAC Bearer tokens, WebSocket live broadcasting (`/ws`), server-side `jsPDF` + `jsPDF-AutoTable` PDF generation, and IST cron scheduling.
2. **Production Supabase Backend (`/supabase`)**: Complete PostgreSQL schema (`supabase/migrations/001_init_schema.sql`), Row Level Security policies, atomic check-in RPC (`perform_student_checkin`), Deno Edge Functions (`checkin`, `admin-students`, `generate-daily-report`), and `pg_cron` jobs (`supabase/cron.sql`).

## Local Setup & Development

1. Install dependencies:
   ```bash
   npm install
   ```
2. Start the full-stack server and Vite middleware on port 3000:
   ```bash
   npm run dev
   ```
3. On first visit, open **Admin Console** in the header and claim the initial Admin password (or set `ADMIN_PASSCODE` in your environment).
4. In the Admin Console, import `sample-students.csv` or add students directly (e.g., `rahul_102`, `aman_105`, `priya_201`, `neha_205`).

## Supabase Setup & Edge Functions

1. Create a new Supabase project and run `supabase/migrations/001_init_schema.sql` in the SQL Editor.
2. Create an Admin user in Supabase Auth, then insert their `auth.users.id` into `public.admin_users`:
   ```sql
   INSERT INTO public.admin_users (auth_user_id, role)
   VALUES ('<ADMIN_AUTH_UUID>', 'admin');
   ```
3. Deploy the Edge Functions:
   ```bash
   supabase functions deploy checkin
   supabase functions deploy admin-students
   supabase functions deploy generate-daily-report
   ```
4. Set `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` in your frontend environment (never expose `SUPABASE_SERVICE_ROLE_KEY` to Vite).

## Supabase Cron Setup

1. Open the Supabase SQL Editor and run `supabase/cron.sql` after replacing `<PROJECT_REF>` and `<SERVICE_ROLE_KEY>`.
2. The jobs trigger automatically at:
   - **09:00 AM IST** (`30 3 * * *` UTC) — Breakfast PDF Report
   - **02:00 PM IST** (`30 8 * * *` UTC) — Lunch PDF Report
   - **09:00 PM IST** (`30 15 * * *` UTC) — Dinner PDF Report

## GitHub Pages Deployment

1. Push your repository to GitHub (the included `.github/workflows/deploy-pages.yml` builds `dist/` automatically).
2. In your GitHub repository, open **Settings → Secrets and variables → Actions → Variables** and add:
   - `VITE_SUPABASE_URL`: `https://<PROJECT_REF>.supabase.co`
   - `VITE_SUPABASE_ANON_KEY`: your Supabase publishable key
3. Open **Settings → Pages → Build and deployment → Source** and choose **GitHub Actions** (do not choose "Deploy from a branch", which causes a 404 on Vite apps).
4. Re-run the **Deploy to GitHub Pages** workflow under **Actions** (or push to `main`).

## Cloudflare Pages Deployment

1. Connect your repository to **Cloudflare Pages**.
2. Set **Build command** to `npm run build` and **Build output directory** to `dist`.
3. Add `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` under Cloudflare Pages **Environment Variables**.
4. Deploy. All frontend routes work within a single SPA page (`/`).

## Automated Integration Testing

Run the end-to-end integration suite covering all 20 requirements (student/admin auth, meal window validation, gender dinner slots, simultaneous check-ins, duplicate rejection, 10-minute expiry, role restrictions, CSV import, and PDF report generation/download):

```bash
npm run test:e2e
```
