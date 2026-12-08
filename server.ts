import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import express from 'express';
import cron from 'node-cron';
import { WebSocket, WebSocketServer } from 'ws';
import {
  db,
  getHostelSettings,
  getLiveDashboardSnapshot,
  listReports,
  mapStudentRow,
  REPORTS_DIR,
} from './server/db.ts';
import {
  hasClaimedAdmin,
  hashPassword,
  isEnvAdminConfigured,
  requireAdmin,
  requireStudent,
  signToken,
  verifyEnvPasscode,
  verifyPassword,
  type AuthedRequest,
} from './server/auth.ts';
import { generateCombinedDailyPdfBuffer, generateMealReportPdf } from './server/pdfGenerator.ts';
import { checkStudentMealEligibility, getIstParts, normalizeHm } from './src/shared/istTime.ts';
import type { Gender, MealType } from './src/shared/types.ts';

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

export function createCanteenServer() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  const server = http.createServer(app);
  const wss = new WebSocketServer({ server, path: '/ws' });

  function broadcastEvent(type: string, payload?: unknown): void {
    const msg = JSON.stringify({
      type,
      payload,
      server_now: new Date().toISOString(),
    });
    for (const client of wss.clients) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(msg);
      }
    }
  }

  wss.on('connection', (ws) => {
    ws.send(
      JSON.stringify({
        type: 'snapshot:init',
        payload: getLiveDashboardSnapshot(),
        server_now: new Date().toISOString(),
      }),
    );
  });

  // Periodic server-side expiry broadcast when active sessions expire
  let lastActiveCount = -1;
  const expiryMonitor = setInterval(() => {
    const snap = getLiveDashboardSnapshot();
    if (snap.total_eating_now !== lastActiveCount) {
      lastActiveCount = snap.total_eating_now;
      broadcastEvent('snapshot:updated', snap);
    }
  }, 5000);
  expiryMonitor.unref();

  // ================= PUBLIC / LIVE DASHBOARD =================
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, server_now: new Date().toISOString() });
  });

  app.get('/api/dashboard/live', (_req, res) => {
    res.json(getLiveDashboardSnapshot());
  });

  // ================= AUTHENTICATION =================
  app.get('/api/auth/admin-status', (_req, res) => {
    const envManaged = isEnvAdminConfigured();
    const claimed = hasClaimedAdmin();
    res.json({
      needsSetup: !envManaged && !claimed,
      envManaged,
    });
  });

  app.post('/api/auth/admin-claim', (req, res) => {
    if (isEnvAdminConfigured()) {
      res.status(409).json({ error: 'Admin passcode is managed via server environment.' });
      return;
    }
    const { password } = req.body ?? {};
    if (typeof password !== 'string' || password.length < 6) {
      res.status(400).json({ error: 'Admin password must be at least 6 characters.' });
      return;
    }

    try {
      db.exec('BEGIN IMMEDIATE');
      const existing = db.prepare('SELECT id FROM admin_users LIMIT 1').get();
      if (existing) {
        db.exec('ROLLBACK');
        res.status(409).json({ error: 'Admin account has already been claimed.' });
        return;
      }

      const id = crypto.randomUUID();
      const hash = hashPassword(password);
      db.prepare('INSERT INTO admin_users (id, role, password_hash, created_at) VALUES (?, ?, ?, ?)').run(
        id,
        'admin',
        hash,
        new Date().toISOString(),
      );
      db.exec('COMMIT');

      const token = signToken({ role: 'admin', sub: id });
      res.json({ token, role: 'admin' });
    } catch (err) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // ignore
      }
      res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post('/api/auth/admin-login', (req, res) => {
    const { password } = req.body ?? {};
    if (typeof password !== 'string' || !password) {
      res.status(400).json({ error: 'Password is required.' });
      return;
    }

    const envPasscode = process.env.ADMIN_PASSCODE?.trim();
    if (envPasscode) {
      if (!verifyEnvPasscode(password, envPasscode)) {
        res.status(401).json({ error: 'Invalid admin credentials.' });
        return;
      }
      const token = signToken({ role: 'admin', sub: 'env-admin' });
      res.json({ token, role: 'admin' });
      return;
    }

    const adminRow = db
      .prepare('SELECT id, password_hash FROM admin_users LIMIT 1')
      .get() as { id: string; password_hash: string } | undefined;

    if (!adminRow) {
      res.status(403).json({ error: 'Admin account not yet initialized. Complete setup first.' });
      return;
    }

    if (!verifyPassword(password, adminRow.password_hash)) {
      res.status(401).json({ error: 'Invalid admin credentials.' });
      return;
    }

    const token = signToken({ role: 'admin', sub: adminRow.id });
    res.json({ token, role: 'admin' });
  });

  app.post('/api/auth/student-login', (req, res) => {
    const { user_id, password } = req.body ?? {};
    const cleanUserId = String(user_id || '').trim().toLowerCase();
    const rawPassword = String(password || '');

    if (!cleanUserId || !rawPassword) {
      res.status(400).json({ error: 'User ID and Password/PIN are required.' });
      return;
    }

    const row = db
      .prepare('SELECT * FROM students WHERE user_id = ?')
      .get(cleanUserId) as Record<string, unknown> | undefined;

    if (!row || !verifyPassword(rawPassword, String(row.password_hash))) {
      res.status(401).json({ error: 'Invalid Student User ID or Password/PIN.' });
      return;
    }

    if (!row.is_active) {
      res.status(403).json({ error: 'This student account is disabled. Contact the Hostel Admin.' });
      return;
    }

    const student = mapStudentRow(row);
    const token = signToken({ role: 'student', sub: student.id, userId: student.user_id });
    res.json({ token, role: 'student', student });
  });

  // ================= STUDENT PROTECTED ROUTES =================
  app.get('/api/student/me', requireStudent, (req: AuthedRequest, res) => {
    const nowMs = Date.now();
    const settings = getHostelSettings();
    const { istDate } = getIstParts(nowMs);

    const row = db
      .prepare('SELECT * FROM students WHERE id = ?')
      .get(req.auth!.sub) as Record<string, unknown>;
    const student = mapStudentRow(row);

    const todayAttendance = db
      .prepare(
        `SELECT a.*, s.full_name, s.user_id, s.gender
         FROM attendance a
         JOIN students s ON s.id = a.student_id
         WHERE a.student_id = ? AND a.attendance_date = ?`,
      )
      .all(student.id, istDate) as Array<Record<string, unknown>>;

    const mapped = todayAttendance.map((r) => ({
      id: String(r.id),
      student_id: String(r.student_id),
      full_name: String(r.full_name),
      user_id: String(r.user_id),
      gender: r.gender as Gender,
      meal_type: r.meal_type as MealType,
      attendance_date: String(r.attendance_date),
      checkin_at: String(r.checkin_at),
      expires_at: String(r.expires_at),
      is_active: new Date(String(r.expires_at)).getTime() > nowMs,
    }));

    const meals: MealType[] = ['breakfast', 'lunch', 'dinner'];
    const eligibility = Object.fromEntries(
      meals.map((meal) => {
        const rec = mapped.find((m) => m.meal_type === meal);
        return [
          meal,
          checkStudentMealEligibility(
            settings,
            nowMs,
            meal,
            student.gender,
            Boolean(rec),
            student.is_active,
          ),
        ];
      }),
    );

    res.json({
      server_now: new Date(nowMs).toISOString(),
      ist_date: istDate,
      student,
      today_attendance: mapped,
      eligibility,
    });
  });

  app.post('/api/attendance/checkin', requireStudent, (req: AuthedRequest, res) => {
    const mealType = req.body?.meal_type as MealType;
    if (!['breakfast', 'lunch', 'dinner'].includes(mealType)) {
      res.status(400).json({ error: 'Invalid meal type. Expected breakfast, lunch, or dinner.' });
      return;
    }

    const nowMs = Date.now();
    const settings = getHostelSettings();
    const { istDate } = getIstParts(nowMs);

    const studentRow = db
      .prepare('SELECT * FROM students WHERE id = ?')
      .get(req.auth!.sub) as Record<string, unknown> | undefined;

    if (!studentRow) {
      res.status(401).json({ error: 'Authenticated student not found.' });
      return;
    }
    const student = mapStudentRow(studentRow);

    const eligibility = checkStudentMealEligibility(
      settings,
      nowMs,
      mealType,
      student.gender,
      false,
      student.is_active,
    );

    if (!eligibility.eligible) {
      res.status(400).json({ error: eligibility.reason });
      return;
    }

    const checkinIso = new Date(nowMs).toISOString();
    const expiresIso = new Date(nowMs + settings.session_duration_minutes * 60_000).toISOString();
    const id = crypto.randomUUID();

    try {
      db.exec('BEGIN IMMEDIATE');
      db.prepare(
        `INSERT INTO attendance (
          id, student_id, meal_type, attendance_date, checkin_at, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      ).run(id, student.id, mealType, istDate, checkinIso, expiresIso, checkinIso);
      db.exec('COMMIT');

      const record = {
        id,
        student_id: student.id,
        full_name: student.full_name,
        user_id: student.user_id,
        gender: student.gender,
        meal_type: mealType,
        attendance_date: istDate,
        checkin_at: checkinIso,
        expires_at: expiresIso,
        is_active: true,
      };

      const snapshot = getLiveDashboardSnapshot(nowMs);
      broadcastEvent('snapshot:updated', snapshot);

      res.status(201).json({
        record,
        server_now: checkinIso,
      });
    } catch (err) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // ignore
      }
      const message = (err as Error).message || '';
      if (message.includes('UNIQUE constraint failed')) {
        res.status(409).json({
          error: `Duplicate attendance rejected: already checked in for ${mealType} on ${istDate}.`,
        });
        return;
      }
      res.status(500).json({ error: message });
    }
  });

  // ================= ADMIN PROTECTED ROUTES =================
  app.get('/api/admin/students', requireAdmin, (req, res) => {
    const q = String(req.query.q || '').trim().toLowerCase();
    const gender = String(req.query.gender || 'All');
    const status = String(req.query.status || 'All');

    let sql = 'SELECT * FROM students WHERE 1=1';
    const params: (string | number)[] = [];

    if (q) {
      sql += ' AND (LOWER(full_name) LIKE ? OR LOWER(user_id) LIKE ?)';
      params.push(`%${q}%`, `%${q}%`);
    }
    if (gender === 'Boys' || gender === 'Girls') {
      sql += ' AND gender = ?';
      params.push(gender);
    }
    if (status === 'Active') {
      sql += ' AND is_active = 1';
    } else if (status === 'Disabled') {
      sql += ' AND is_active = 0';
    }

    sql += ' ORDER BY created_at DESC';
    const rows = db.prepare(sql).all(...params) as Array<Record<string, unknown>>;
    res.json({ students: rows.map(mapStudentRow) });
  });

  app.post('/api/admin/students', requireAdmin, (req, res) => {
    const { full_name, user_id, gender, password } = req.body ?? {};
    const cleanName = String(full_name || '').trim();
    const cleanUserId = String(user_id || '').trim().toLowerCase();
    const cleanPassword = String(password || '');

    if (cleanName.length < 2) {
      res.status(400).json({ error: 'Student Full Name must be at least 2 characters.' });
      return;
    }
    if (!/^[a-z0-9_]{3,32}$/.test(cleanUserId)) {
      res.status(400).json({
        error: 'User ID must be 3–32 characters using lowercase letters, numbers, or underscores.',
      });
      return;
    }
    if (!['Boys', 'Girls'].includes(String(gender))) {
      res.status(400).json({ error: 'Gender must be Boys or Girls.' });
      return;
    }
    if (cleanPassword.length < 4) {
      res.status(400).json({ error: 'Temporary Password/PIN must be at least 4 characters.' });
      return;
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    try {
      db.prepare(
        `INSERT INTO students (id, full_name, user_id, password_hash, gender, is_active, created_at)
         VALUES (?, ?, ?, ?, ?, 1, ?)`,
      ).run(id, cleanName, cleanUserId, hashPassword(cleanPassword), gender, nowIso);

      const created = db
        .prepare('SELECT * FROM students WHERE id = ?')
        .get(id) as Record<string, unknown>;
      broadcastEvent('snapshot:updated', getLiveDashboardSnapshot());
      res.status(201).json({ student: mapStudentRow(created) });
    } catch (err) {
      const msg = (err as Error).message || '';
      if (msg.includes('UNIQUE constraint failed')) {
        res.status(409).json({ error: `User ID "${cleanUserId}" is already registered.` });
        return;
      }
      res.status(500).json({ error: msg });
    }
  });

  app.post('/api/admin/students/import-csv', requireAdmin, (req, res) => {
    const rows = req.body?.rows;
    if (!Array.isArray(rows) || rows.length === 0) {
      res.status(400).json({ error: 'CSV rows array is required.' });
      return;
    }

    const results: Array<{ user_id: string; ok: boolean; error?: string }> = [];
    const seenIds = new Set<string>();

    for (const item of rows) {
      const cleanName = String(item?.full_name || '').trim();
      const cleanUserId = String(item?.user_id || '').trim().toLowerCase();
      const gender = String(item?.gender || '').trim();
      const password = String(item?.password || '');

      if (cleanName.length < 2) {
        results.push({ user_id: cleanUserId || '(empty)', ok: false, error: 'Invalid full name' });
        continue;
      }
      if (!/^[a-z0-9_]{3,32}$/.test(cleanUserId)) {
        results.push({ user_id: cleanUserId || '(empty)', ok: false, error: 'Invalid user_id format' });
        continue;
      }
      if (!['Boys', 'Girls'].includes(gender)) {
        results.push({ user_id: cleanUserId, ok: false, error: 'Gender must be Boys or Girls' });
        continue;
      }
      if (password.length < 4) {
        results.push({ user_id: cleanUserId, ok: false, error: 'Password must be >= 4 chars' });
        continue;
      }
      if (seenIds.has(cleanUserId)) {
        results.push({ user_id: cleanUserId, ok: false, error: 'Duplicate user_id in CSV' });
        continue;
      }
      seenIds.add(cleanUserId);

      try {
        db.prepare(
          `INSERT INTO students (id, full_name, user_id, password_hash, gender, is_active, created_at)
           VALUES (?, ?, ?, ?, ?, 1, ?)`,
        ).run(
          crypto.randomUUID(),
          cleanName,
          cleanUserId,
          hashPassword(password),
          gender,
          new Date().toISOString(),
        );
        results.push({ user_id: cleanUserId, ok: true });
      } catch (err) {
        const msg = (err as Error).message || '';
        results.push({
          user_id: cleanUserId,
          ok: false,
          error: msg.includes('UNIQUE') ? 'User ID already exists' : msg,
        });
      }
    }

    broadcastEvent('snapshot:updated', getLiveDashboardSnapshot());
    res.json({
      imported: results.filter((r) => r.ok).length,
      failed: results.filter((r) => !r.ok).length,
      results,
    });
  });

  app.patch('/api/admin/students/:id', requireAdmin, (req, res) => {
    const id = req.params.id;
    const existing = db.prepare('SELECT * FROM students WHERE id = ?').get(id) as
      | Record<string, unknown>
      | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Student not found.' });
      return;
    }

    const fullName =
      req.body?.full_name !== undefined ? String(req.body.full_name).trim() : String(existing.full_name);
    const userId =
      req.body?.user_id !== undefined
        ? String(req.body.user_id).trim().toLowerCase()
        : String(existing.user_id);
    const gender =
      req.body?.gender !== undefined ? String(req.body.gender) : String(existing.gender);
    const isActive =
      req.body?.is_active !== undefined ? (req.body.is_active ? 1 : 0) : Number(existing.is_active);

    if (fullName.length < 2) {
      res.status(400).json({ error: 'Full Name must be at least 2 characters.' });
      return;
    }
    if (!/^[a-z0-9_]{3,32}$/.test(userId)) {
      res.status(400).json({ error: 'Invalid User ID format.' });
      return;
    }
    if (!['Boys', 'Girls'].includes(gender)) {
      res.status(400).json({ error: 'Gender must be Boys or Girls.' });
      return;
    }

    try {
      db.prepare(
        'UPDATE students SET full_name = ?, user_id = ?, gender = ?, is_active = ? WHERE id = ?',
      ).run(fullName, userId, gender, isActive, id);

      const updated = db.prepare('SELECT * FROM students WHERE id = ?').get(id) as Record<string, unknown>;
      broadcastEvent('snapshot:updated', getLiveDashboardSnapshot());
      res.json({ student: mapStudentRow(updated) });
    } catch (err) {
      const msg = (err as Error).message || '';
      if (msg.includes('UNIQUE')) {
        res.status(409).json({ error: `User ID "${userId}" already exists.` });
        return;
      }
      res.status(500).json({ error: msg });
    }
  });

  app.post('/api/admin/students/:id/reset-password', requireAdmin, (req, res) => {
    const id = req.params.id;
    const newPassword = String(req.body?.new_password || '');
    if (newPassword.length < 4) {
      res.status(400).json({ error: 'New Password/PIN must be at least 4 characters.' });
      return;
    }
    const result = db
      .prepare('UPDATE students SET password_hash = ? WHERE id = ?')
      .run(hashPassword(newPassword), id);
    if (result.changes === 0) {
      res.status(404).json({ error: 'Student not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.get('/api/admin/attendance', requireAdmin, (req, res) => {
    const date = req.query.date ? String(req.query.date) : undefined;
    const month = req.query.month ? String(req.query.month) : undefined;
    const mealType = req.query.meal_type ? String(req.query.meal_type) : undefined;
    const gender = req.query.gender ? String(req.query.gender) : undefined;
    const nowMs = Date.now();

    let sql = `
      SELECT a.*, s.full_name, s.user_id, s.gender
      FROM attendance a
      JOIN students s ON s.id = a.student_id
      WHERE 1=1
    `;
    const params: string[] = [];

    if (date) {
      sql += ' AND a.attendance_date = ?';
      params.push(date);
    } else if (month) {
      sql += ' AND substr(a.attendance_date, 1, 7) = ?';
      params.push(month);
    }

    if (mealType && ['breakfast', 'lunch', 'dinner'].includes(mealType)) {
      sql += ' AND a.meal_type = ?';
      params.push(mealType);
    }
    if (gender && ['Boys', 'Girls'].includes(gender)) {
      sql += ' AND s.gender = ?';
      params.push(gender);
    }

    sql += ' ORDER BY a.attendance_date DESC, a.checkin_at DESC';
    const rows = db.prepare(sql).all(...params) as Array<Record<string, unknown>>;

    const records = rows.map((r) => ({
      id: String(r.id),
      student_id: String(r.student_id),
      full_name: String(r.full_name),
      user_id: String(r.user_id),
      gender: r.gender as Gender,
      meal_type: r.meal_type as MealType,
      attendance_date: String(r.attendance_date),
      checkin_at: String(r.checkin_at),
      expires_at: String(r.expires_at),
      is_active: new Date(String(r.expires_at)).getTime() > nowMs,
    }));

    res.json({ records, server_now: new Date(nowMs).toISOString() });
  });

  app.get('/api/admin/reports/monthly-summary', requireAdmin, (req, res) => {
    const month = String(req.query.month || getIstParts(Date.now()).istDate.slice(0, 7));
    if (!/^\d{4}-\d{2}$/.test(month)) {
      res.status(400).json({ error: 'Invalid month format (expected YYYY-MM).' });
      return;
    }

    const dailyRows = db
      .prepare(
        `SELECT
          a.attendance_date,
          SUM(CASE WHEN a.meal_type = 'breakfast' THEN 1 ELSE 0 END) AS breakfast_count,
          SUM(CASE WHEN a.meal_type = 'lunch' THEN 1 ELSE 0 END) AS lunch_count,
          SUM(CASE WHEN a.meal_type = 'dinner' THEN 1 ELSE 0 END) AS dinner_count,
          SUM(CASE WHEN s.gender = 'Boys' THEN 1 ELSE 0 END) AS boys_count,
          SUM(CASE WHEN s.gender = 'Girls' THEN 1 ELSE 0 END) AS girls_count,
          COUNT(*) AS total_count
        FROM attendance a
        JOIN students s ON s.id = a.student_id
        WHERE substr(a.attendance_date, 1, 7) = ?
        GROUP BY a.attendance_date
        ORDER BY a.attendance_date DESC`,
      )
      .all(month);

    res.json({ month, days: dailyRows });
  });

  app.get('/api/admin/reports', requireAdmin, (req, res) => {
    const date = req.query.date ? String(req.query.date) : undefined;
    res.json({ reports: listReports(date) });
  });

  app.post('/api/admin/reports/generate', requireAdmin, (req, res) => {
    const mealType = String(req.body?.meal_type || '') as MealType;
    const reportDate = String(req.body?.report_date || getIstParts(Date.now()).istDate);

    if (!['breakfast', 'lunch', 'dinner'].includes(mealType)) {
      res.status(400).json({ error: 'meal_type must be breakfast, lunch, or dinner.' });
      return;
    }
    if (!/^\d{4}-\d{2}-\d{2}$/.test(reportDate)) {
      res.status(400).json({ error: 'report_date must be YYYY-MM-DD.' });
      return;
    }

    try {
      const report = generateMealReportPdf(reportDate, mealType);
      res.json({ report });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  app.get('/api/admin/reports/combined/download', requireAdmin, (req, res) => {
    const reportDate = String(req.query.date || getIstParts(Date.now()).istDate);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(reportDate)) {
      res.status(400).json({ error: 'Invalid date format (YYYY-MM-DD).' });
      return;
    }
    const pdfBuf = generateCombinedDailyPdfBuffer(reportDate);
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="hostel-canteen-combined-${reportDate}.pdf"`,
    );
    res.send(pdfBuf);
  });

  app.get('/api/admin/reports/:id/download', requireAdmin, (req, res) => {
    const row = db.prepare('SELECT * FROM reports WHERE id = ?').get(req.params.id) as
      | Record<string, unknown>
      | undefined;

    if (!row || !row.pdf_storage_path) {
      res.status(404).json({ error: 'Generated PDF report not found.' });
      return;
    }

    const absPath = path.resolve(REPORTS_DIR, String(row.pdf_storage_path));
    if (!absPath.startsWith(REPORTS_DIR + path.sep) || !fs.existsSync(absPath)) {
      res.status(404).json({ error: 'PDF file unavailable on disk.' });
      return;
    }

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="canteen-${row.meal_type}-${row.report_date}.pdf"`,
    );
    res.sendFile(absPath);
  });

  app.patch('/api/admin/settings', requireAdmin, (req, res) => {
    const current = getHostelSettings();
    const body = req.body ?? {};
    const timeRegex = /^\d{1,2}:\d{2}$/;

    const next = {
      hostel_name: String(body.hostel_name ?? current.hostel_name).trim() || current.hostel_name,
      breakfast_start: normalizeHm(body.breakfast_start ?? current.breakfast_start),
      breakfast_end: normalizeHm(body.breakfast_end ?? current.breakfast_end),
      lunch_start: normalizeHm(body.lunch_start ?? current.lunch_start),
      lunch_end: normalizeHm(body.lunch_end ?? current.lunch_end),
      dinner_opening: normalizeHm(body.dinner_opening ?? current.dinner_opening),
      dinner_closing: normalizeHm(body.dinner_closing ?? current.dinner_closing),
      girls_dinner_start: normalizeHm(body.girls_dinner_start ?? current.girls_dinner_start),
      girls_dinner_end: normalizeHm(body.girls_dinner_end ?? current.girls_dinner_end),
      boys_dinner_start: normalizeHm(body.boys_dinner_start ?? current.boys_dinner_start),
      boys_dinner_end: normalizeHm(body.boys_dinner_end ?? current.boys_dinner_end),
      session_duration_minutes: Math.max(
        1,
        Math.min(120, Number(body.session_duration_minutes ?? current.session_duration_minutes) || 10),
      ),
    };

    const timeFields = [
      next.breakfast_start,
      next.breakfast_end,
      next.lunch_start,
      next.lunch_end,
      next.dinner_opening,
      next.dinner_closing,
      next.girls_dinner_start,
      next.girls_dinner_end,
      next.boys_dinner_start,
      next.boys_dinner_end,
    ];
    if (timeFields.some((t) => !timeRegex.test(t))) {
      res.status(400).json({ error: 'All time fields must use HH:MM format.' });
      return;
    }

    db.prepare(
      `UPDATE hostel_settings SET
        hostel_name = ?,
        breakfast_start = ?,
        breakfast_end = ?,
        lunch_start = ?,
        lunch_end = ?,
        dinner_opening = ?,
        dinner_closing = ?,
        girls_dinner_start = ?,
        girls_dinner_end = ?,
        boys_dinner_start = ?,
        boys_dinner_end = ?,
        session_duration_minutes = ?
      WHERE id = ?`,
    ).run(
      next.hostel_name,
      next.breakfast_start,
      next.breakfast_end,
      next.lunch_start,
      next.lunch_end,
      next.dinner_opening,
      next.dinner_closing,
      next.girls_dinner_start,
      next.girls_dinner_end,
      next.boys_dinner_start,
      next.boys_dinner_end,
      next.session_duration_minutes,
      current.id,
    );

    const snap = getLiveDashboardSnapshot();
    broadcastEvent('snapshot:updated', snap);
    res.json({ settings: snap.settings, window_state: snap.window_state });
  });

  // ================= SCHEDULED IST PDF JOBS =================
  // 09:00 AM IST -> Breakfast report
  // 02:00 PM IST -> Lunch report
  // 09:00 PM IST -> Dinner report
  const scheduleTasks = [
    cron.schedule(
      '0 9 * * *',
      () => {
        const { istDate } = getIstParts(Date.now());
        try {
          generateMealReportPdf(istDate, 'breakfast');
        } catch (err) {
          console.error('Scheduled breakfast PDF failed:', err);
        }
      },
      { timezone: 'Asia/Kolkata' },
    ),
    cron.schedule(
      '0 14 * * *',
      () => {
        const { istDate } = getIstParts(Date.now());
        try {
          generateMealReportPdf(istDate, 'lunch');
        } catch (err) {
          console.error('Scheduled lunch PDF failed:', err);
        }
      },
      { timezone: 'Asia/Kolkata' },
    ),
    cron.schedule(
      '0 21 * * *',
      () => {
        const { istDate } = getIstParts(Date.now());
        try {
          generateMealReportPdf(istDate, 'dinner');
        } catch (err) {
          console.error('Scheduled dinner PDF failed:', err);
        }
      },
      { timezone: 'Asia/Kolkata' },
    ),
  ];

  async function attachFrontend() {
    if (!isProduction) {
      const { createServer: createViteServer } = await import('vite');
      const vite = await createViteServer({
        server: { middlewareMode: true },
        appType: 'spa',
      });
      app.use(vite.middlewares);
    } else {
      const distDir = path.resolve(process.cwd(), 'dist');
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  return {
    app,
    server,
    wss,
    attachFrontend,
    stopSchedulers: () => {
      clearInterval(expiryMonitor);
      scheduleTasks.forEach((t) => t.stop());
    },
  };
}

// Start server when run as entry point
const isMainModule =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isMainModule) {
  const { server, attachFrontend } = createCanteenServer();
  attachFrontend()
    .then(() => {
      server.listen(PORT, '0.0.0.0', () => {
        console.log(`Hostel Canteen server listening on http://0.0.0.0:${PORT}`);
      });
    })
    .catch((err) => {
      console.error('Failed to start server:', err);
      process.exit(1);
    });
}
