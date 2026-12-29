CREATE TABLE companies (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE users (
  id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL REFERENCES companies(id),
  email TEXT NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'technician',
  password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE customers (
  id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL REFERENCES companies(id),
  name TEXT NOT NULL, phone TEXT, address TEXT
);
CREATE TABLE work_orders (
  id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL REFERENCES companies(id),
  customer_id INTEGER NOT NULL, assignee_id INTEGER, title TEXT NOT NULL, note TEXT,
  status TEXT NOT NULL DEFAULT 'open', done_at TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
