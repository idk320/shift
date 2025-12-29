// server.js
import express from "express";
import cookieParser from "cookie-parser";
import rateLimit from "express-rate-limit";
import bcrypt from "bcrypt";
import path from "path";
import { fileURLToPath } from "url";
import { db, getUserByEmail, getUserById, listUsers, listUsersAdmin, getPolicy } from "./db.js";

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(cookieParser());
app.use(rateLimit({ windowMs: 60 * 1000, limit: 120 }));

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

app.use(express.static(path.join(__dirname, "public")));

// --- cookie auth (simple demo)
function setAuth(res, user) {
  res.cookie("auth", `${user.id}.${user.role}`, {
    httpOnly: true,
    sameSite: "lax",
    secure: false
  });
}
function clearAuth(res) {
  res.clearCookie("auth");
}
function parseAuth(req) {
  const raw = req.cookies?.auth;
  if (!raw) return null;
  const [idStr, role] = raw.split(".");
  const id = Number(idStr);
  if (!id || !role) return null;
  return { id, role };
}
function requireAuth(req, res, next) {
  const auth = parseAuth(req);
  if (!auth) return res.status(401).json({ error: "Not authenticated" });

  const user = getUserById(auth.id);
  if (!user) return res.status(401).json({ error: "Invalid session" });

  if (user.is_active === 0) return res.status(403).json({ error: "Account disabled" });

  req.user = { ...user, role: auth.role };
  next();
}
function requireAdmin(req, res, next) {
  if (req.user?.role !== "admin") return res.status(403).json({ error: "Admin only" });
  next();
}

// Default admin if none exists (change these after first login)
(function ensureAdmin() {
  const admin = db.prepare("SELECT * FROM users WHERE role='admin' LIMIT 1").get();
  if (!admin) {
    const email = "admin@company.local";
    const password = "Admin123!";
    const hash = bcrypt.hashSync(password, 12);
    db.prepare("INSERT INTO users (email, password_hash, role, is_active) VALUES (?, ?, 'admin', 1)").run(email, hash);
    console.log("Created default admin:", email, "password:", password);
  }
})();

// ===== Helpers: hours worked + balances =====
function hoursBetween(isoStart, isoEnd) {
  const a = new Date(isoStart).getTime();
  const b = new Date(isoEnd).getTime();
  return Math.max(0, (b - a) / 36e5);
}

function getTotalWorkedHours(userId) {
  const shifts = db.prepare("SELECT start, end FROM shifts WHERE user_id = ?").all(userId);
  return shifts.reduce((sum, s) => sum + hoursBetween(s.start, s.end), 0);
}

function getApprovedTimeOffHours(userId, type) {
  const row = db
    .prepare(
      `SELECT COALESCE(SUM(hours_requested), 0) AS used
       FROM time_off_requests
       WHERE user_id = ? AND type = ? AND status = 'approved'`
    )
    .get(userId, type);
  return Number(row?.used || 0);
}

function getAdjustmentsHours(userId, type) {
  const row = db
    .prepare(
      `SELECT COALESCE(SUM(hours), 0) AS adj
       FROM time_off_adjustments
       WHERE user_id = ? AND type = ?`
    )
    .get(userId, type);
  return Number(row?.adj || 0);
}

function computeBalances(userId) {
  const policy = getPolicy();
  const worked = getTotalWorkedHours(userId);

  const types = [
    { type: "holiday", cap: policy.holiday_cap_hours, accrual: policy.holiday_accrual_per_work_hour },
    { type: "sick", cap: policy.sick_cap_hours, accrual: policy.sick_accrual_per_work_hour },
    { type: "family_emergency", cap: policy.family_cap_hours, accrual: policy.family_accrual_per_work_hour }
  ];

  return types.map((t) => {
    const earned = worked * t.accrual;
    const adjusted = earned + getAdjustmentsHours(userId, t.type);
    const used = getApprovedTimeOffHours(userId, t.type);
    const available = Math.max(0, Math.min(t.cap, adjusted) - used);

    return {
      type: t.type,
      cap_hours: Number(t.cap),
      worked_hours: Number(worked.toFixed(2)),
      earned_hours: Number(earned.toFixed(2)),
      adjustment_hours: Number(getAdjustmentsHours(userId, t.type).toFixed(2)),
      used_hours: Number(used.toFixed(2)),
      available_hours: Number(available.toFixed(2))
    };
  });
}

// ===== Auth =====
app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: "Email and password required" });

  const user = getUserByEmail(email.toLowerCase().trim());
  if (!user) return res.status(401).json({ error: "Invalid credentials" });

  if (user.is_active === 0) return res.status(403).json({ error: "Account disabled" });

  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) return res.status(401).json({ error: "Invalid credentials" });

  res.cookie("auth", `${user.id}.${user.role}`, { httpOnly: true, sameSite: "lax", secure: false });
  res.json({ id: user.id, email: user.email, role: user.role });
});

app.post("/api/auth/logout", (req, res) => {
  res.clearCookie("auth");
  res.json({ ok: true });
});

app.get("/api/me", requireAuth, (req, res) => res.json(req.user));

// ===== Admin: users =====
app.get("/api/admin/users", requireAuth, requireAdmin, (req, res) => res.json(listUsers()));
app.get("/api/admin/users/details", requireAuth, requireAdmin, (req, res) => res.json(listUsersAdmin()));

app.post("/api/admin/users", requireAuth, requireAdmin, async (req, res) => {
  const { email, password, role } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: "Email and password required" });
  if (password.length < 8) return res.status(400).json({ error: "Password must be at least 8 chars" });

  const cleanEmail = email.toLowerCase().trim();
  const hash = await bcrypt.hash(password, 12);

  try {
    const info = db.prepare("INSERT INTO users (email, password_hash, role, is_active) VALUES (?, ?, ?, 1)")
      .run(cleanEmail, hash, role === "admin" ? "admin" : "staff");
    res.json({ id: info.lastInsertRowid, email: cleanEmail, role: role === "admin" ? "admin" : "staff" });
  } catch (e) {
    if (String(e).includes("UNIQUE")) return res.status(409).json({ error: "Email already exists" });
    res.status(500).json({ error: "Failed to create user" });
  }
});

app.patch("/api/admin/users/:id/status", requireAuth, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const { is_active } = req.body || {};
  if (!id) return res.status(400).json({ error: "Invalid user id" });

  const active = Number(is_active) === 1 ? 1 : 0;
  if (id === req.user.id && active === 0) return res.status(400).json({ error: "You can't disable your own admin account." });

  const info = db.prepare("UPDATE users SET is_active=? WHERE id=?").run(active, id);
  if (info.changes === 0) return res.status(404).json({ error: "User not found" });
  res.json({ ok: true });
});

app.delete("/api/admin/users/:id", requireAuth, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid user id" });
  if (id === req.user.id) return res.status(400).json({ error: "You can't delete your own admin account." });

  const tx = db.transaction(() => {
    db.prepare("DELETE FROM shifts WHERE user_id=?").run(id);
    db.prepare("DELETE FROM time_off_requests WHERE user_id=?").run(id);
    db.prepare("DELETE FROM time_off_adjustments WHERE user_id=?").run(id);
    const info = db.prepare("DELETE FROM users WHERE id=?").run(id);
    if (info.changes === 0) throw new Error("User not found");
  });

  try { tx(); res.json({ ok: true }); }
  catch (e) {
    if (String(e.message).includes("User not found")) return res.status(404).json({ error: "User not found" });
    res.status(500).json({ error: "Failed to delete user" });
  }
});

// ===== Admin: shifts (only delete) =====
app.get("/api/admin/shifts", requireAuth, requireAdmin, (req, res) => {
  const userId = Number(req.query.user_id);
  const weekStart = String(req.query.weekStart || "");
  if (!userId || !weekStart) return res.status(400).json({ error: "user_id and weekStart required" });

  const start = `${weekStart}T00:00:00.000Z`;
  const rows = db.prepare(`
      SELECT id, user_id, start, end, title, location, notes
      FROM shifts
      WHERE user_id = ?
        AND start >= ?
        AND start < datetime(?, '+7 days')
      ORDER BY start ASC
  `).all(userId, start, start);

  res.json(rows);
});

app.delete("/api/admin/shifts/:id", requireAuth, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid shift id" });
  const info = db.prepare("DELETE FROM shifts WHERE id=?").run(id);
  if (info.changes === 0) return res.status(404).json({ error: "Shift not found" });
  res.json({ ok: true });
});

// Block shift create/move
app.post("/api/admin/shifts", requireAuth, requireAdmin, (req, res) => res.status(403).json({ error: "Admins can only delete shifts in this version." }));
app.patch("/api/admin/shifts/:id", requireAuth, requireAdmin, (req, res) => res.status(403).json({ error: "Admins can only delete shifts in this version." }));

// ===== Staff: shifts =====
app.get("/api/shifts/week", requireAuth, (req, res) => {
  const { weekStart } = req.query;
  if (!weekStart) return res.status(400).json({ error: "weekStart required" });

  const start = `${weekStart}T00:00:00.000Z`;
  const rows = db.prepare(`
      SELECT id, start, end, title, location, notes
      FROM shifts
      WHERE user_id = ?
        AND start >= ?
        AND start < datetime(?, '+7 days')
      ORDER BY start ASC
  `).all(req.user.id, start, start);

  res.json(rows);
});

app.get("/api/shifts/today", requireAuth, (req, res) => {
  const { date } = req.query;
  if (!date) return res.status(400).json({ error: "date required" });

  const start = `${date}T00:00:00.000Z`;
  const row = db.prepare(`
      SELECT id, start, end, title, location, notes
      FROM shifts
      WHERE user_id = ?
        AND start >= ?
        AND start < datetime(?, '+1 day')
      ORDER BY start ASC
      LIMIT 1
  `).get(req.user.id, start, start);

  res.json(row || null);
});

// ===== Policy + balances =====
app.get("/api/timeoff/policy", requireAuth, (req, res) => res.json(getPolicy()));
app.get("/api/timeoff/balances", requireAuth, (req, res) => res.json(computeBalances(req.user.id)));

// ===== Staff: request time off =====
app.post("/api/timeoff", requireAuth, (req, res) => {
  const { type, start_date, end_date, hours_requested, reason } = req.body || {};
  const allowed = new Set(["holiday", "sick", "family_emergency"]);
  if (!allowed.has(type)) return res.status(400).json({ error: "Invalid type" });
  if (!start_date || !end_date) return res.status(400).json({ error: "start_date and end_date required" });

  const hrs = Number(hours_requested);
  if (!Number.isFinite(hrs) || hrs <= 0) return res.status(400).json({ error: "hours_requested must be > 0" });

  const balances = computeBalances(req.user.id);
  const bal = balances.find((b) => b.type === type);
  if (!bal) return res.status(500).json({ error: "Balance error" });
  if (hrs > bal.available_hours) return res.status(400).json({ error: `Not enough ${type} hours. Available: ${bal.available_hours}` });

  const info = db.prepare(`
    INSERT INTO time_off_requests (user_id, type, start_date, end_date, hours_requested, reason)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(req.user.id, type, start_date, end_date, hrs, reason || null);

  res.json({ id: info.lastInsertRowid, status: "pending" });
});

app.get("/api/timeoff", requireAuth, (req, res) => {
  const rows = db.prepare(`
      SELECT id, type, start_date, end_date, hours_requested, reason, status, created_at
      FROM time_off_requests
      WHERE user_id = ?
      ORDER BY created_at DESC
  `).all(req.user.id);
  res.json(rows);
});

// ===== Admin: set policy =====
app.post("/api/admin/timeoff/policy", requireAuth, requireAdmin, (req, res) => {
  const p = req.body || {};
  const fields = ["holiday_cap_hours","sick_cap_hours","family_cap_hours","holiday_accrual_per_work_hour","sick_accrual_per_work_hour","family_accrual_per_work_hour"];
  for (const f of fields) {
    if (p[f] == null || !Number.isFinite(Number(p[f])) || Number(p[f]) < 0) return res.status(400).json({ error: `Invalid ${f}` });
  }

  db.prepare(`
    UPDATE time_off_policy SET
      holiday_cap_hours=?,
      sick_cap_hours=?,
      family_cap_hours=?,
      holiday_accrual_per_work_hour=?,
      sick_accrual_per_work_hour=?,
      family_accrual_per_work_hour=?
    WHERE id=1
  `).run(
    Number(p.holiday_cap_hours),
    Number(p.sick_cap_hours),
    Number(p.family_cap_hours),
    Number(p.holiday_accrual_per_work_hour),
    Number(p.sick_accrual_per_work_hour),
    Number(p.family_accrual_per_work_hour)
  );

  res.json({ ok: true });
});

// ===== Admin: view + approve/deny =====
app.get("/api/admin/timeoff", requireAuth, requireAdmin, (req, res) => {
  const rows = db.prepare(`
      SELECT r.id, u.email, r.type, r.start_date, r.end_date, r.hours_requested, r.reason, r.status, r.created_at
      FROM time_off_requests r
      JOIN users u ON u.id = r.user_id
      ORDER BY r.created_at DESC
  `).all();
  res.json(rows);
});

app.post("/api/admin/timeoff/:id", requireAuth, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const { status } = req.body || {};
  if (!["approved", "denied", "pending"].includes(status)) return res.status(400).json({ error: "Invalid status" });
  db.prepare("UPDATE time_off_requests SET status = ? WHERE id = ?").run(status, id);
  res.json({ ok: true });
});

// Make "/" always work
app.get("/", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
