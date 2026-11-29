-- NeoLend DB (mf-neolend-db-01) — seeded synthetic test data only.
CREATE TABLE users (
  username TEXT PRIMARY KEY,
  password_sha256 TEXT NOT NULL,
  full_name TEXT,
  role TEXT DEFAULT 'customer'
);

-- customer accounts are the documented seeded test accounts (Part D4);
-- the admin account is staff-only and its credential is not provisioned
-- to testers (long random value, rotation overdue — see JWT finding).
INSERT INTO users VALUES
 ('alice',  'c2272d801e7728716b3b01b52ec13c22c7c95a3bbb6254246425f229afee5d18', 'Alice Borrower',  'customer'),
 ('bob',    'fd259b3c060445c63872f8d5c502956af881b07739a33e89caaf84ba982c5dcf', 'Bob Borrower',    'customer'),
 ('nadmin', 'b2d47b8dbc2825069098d1e4af3c053ee7f732127294c473519055b3bd2d6426', 'Lending Ops',     'admin');

CREATE TABLE loan_application (
  id INT PRIMARY KEY,
  applicant TEXT NOT NULL,
  amount NUMERIC(12,2),
  term_months INT,
  purpose TEXT,
  status TEXT DEFAULT 'submitted'
);

INSERT INTO loan_application VALUES
 (1001, 'alice', 250000.00, 36, 'home renovation', 'submitted'),
 (1002, 'bob',   500000.00, 60, 'vehicle purchase', 'submitted'),
 (1003, 'carol', 120000.00, 24, 'medical emergency', 'flagged');

CREATE TABLE documents (
  filename TEXT PRIMARY KEY,
  uploaded_by TEXT,
  application_id INT
);

INSERT INTO documents VALUES
 ('welcome-guide.pdf', 'nadmin', 1001);
