// db.js
import Database from "better-sqlite3";

export const db = new Database("shifts.db");
db.pragma("journal_mode = WAL");

// Create tables (first run)
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'staff', -- 'admin' or 'staff'
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS shifts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  start TEXT NOT NULL, -- ISO datetime (UTC)
  end TEXT NOT NULL,   -- ISO datetime (UTC)
  title TEXT NOT NULL DEFAULT 'Shift',
  location TEXT,
  notes TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS time_off_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  type TEXT NOT NULL, -- holiday | sick | family_emergency
  start_date TEXT NOT NULL, -- YYYY-MM-DD
  end_date TEXT NOT NULL,   -- YYYY-MM-DD
  hours_requested REAL NOT NULL,
  reason TEXT,
  status TEXT NOT NULL DEFAULT 'pending', -- pending | approved | denied
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS time_off_policy (
  id INTEGER PRIMARY KEY CHECK (id = 1),

  holiday_cap_hours REAL NOT NULL DEFAULT 80,
  sick_cap_hours REAL NOT NULL DEFAULT 40,
  family_cap_hours REAL NOT NULL DEFAULT 24,

  holiday_accrual_per_work_hour REAL NOT NULL DEFAULT 0.0385,
  sick_accrual_per_work_hour REAL NOT NULL DEFAULT 0.0192,
  family_accrual_per_work_hour REAL NOT NULL DEFAULT 0.0096
);

CREATE TABLE IF NOT EXISTS time_off_adjustments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  type TEXT NOT NULL,
  hours REAL NOT NULL,
  note TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (user_id) REFERENCES users(id)
);

INSERT OR IGNORE INTO time_off_policy (id) VALUES (1);
`);

// Migration for existing databases: add is_active column if missing
try {
  db.prepare("ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1").run();
} catch (e) {
  // Ignore if it already exists
}

export function getUserByEmail(email) {
  return db.prepare("SELECT * FROM users WHERE email = ?").get(email);
}

export function getUserById(id) {
  return db.prepare("SELECT id, email, role, created_at, is_active FROM users WHERE id = ?").get(id);
}

export function listUsers() {
  return db.prepare("SELECT id, email, role FROM users ORDER BY email ASC").all();
}

export function listUsersAdmin() {
  return db.prepare("SELECT id, email, role, created_at, is_active FROM users ORDER BY created_at DESC").all();
}

export function getPolicy() {
  return db.prepare("SELECT * FROM time_off_policy WHERE id=1").get();
}
