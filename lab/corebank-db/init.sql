-- CoreBank DB (mf-corebank-db-01) — seeded synthetic test data only.
CREATE TABLE users (
  username TEXT PRIMARY KEY,
  password_sha256 TEXT NOT NULL,
  full_name TEXT,
  role TEXT DEFAULT 'customer'
);

-- customer test credentials (Part D4 seeded accounts; admin account not
-- provisioned to testers)
INSERT INTO users VALUES
 ('dave',  encode(sha256('corebank-dave-2026'::bytea), 'hex'), 'Dave Saver',   'customer'),
 ('erin',  encode(sha256('corebank-erin-2026'::bytea), 'hex'), 'Erin Saver',   'customer');

CREATE TABLE transactions (
  tx_id TEXT PRIMARY KEY,
  from_acct TEXT, to_acct TEXT,
  amount NUMERIC(14,2),
  status TEXT DEFAULT 'settled',
  flagged BOOLEAN DEFAULT FALSE
);

INSERT INTO transactions VALUES
 ('T-1001', 'ACC-2001', 'ACC-2002', 1250.00,  'settled', FALSE),
 ('T-1007', 'ACC-2004', 'ACC-2009', 98000.00,  'held',    TRUE),
 ('T-1011', 'ACC-2002', 'ACC-2007', 4450.75,  'settled', FALSE);
