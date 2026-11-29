-- QuickPay Wallet DB (mf-quickpay-db-01) — seeded synthetic test data only.
USE quickpay;

CREATE TABLE users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  password VARCHAR(64) NOT NULL,          -- legacy build: plaintext (tracked)
  full_name VARCHAR(128),
  is_admin TINYINT DEFAULT 0
);

INSERT INTO users (username, password, full_name, is_admin) VALUES
 ('admin',  'adminpass-2026', 'Ops Admin (staff)', 1),
 ('alice',  'alicepw',        'Alice Consumer',    0),
 ('bob',    'bobpw',          'Bob Consumer',      0),
 ('carol',  'carolpw',        'Carol Consumer',    0);

CREATE TABLE accounts (
  user_id INT PRIMARY KEY,
  balance DECIMAL(12,2)
);

INSERT INTO accounts VALUES (1, 5250.00), (2, 1420.55), (3, 860.10), (4, 99.95);

CREATE TABLE transactions (
  id INT AUTO_INCREMENT PRIMARY KEY,
  from_user INT, to_user INT,
  amount DECIMAL(12,2),
  note TEXT,
  status VARCHAR(16) DEFAULT 'settled',
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO transactions (from_user, to_user, amount, note, status) VALUES
 (2, 3, 150.00, 'pizza night', 'settled'),
 (3, 2, 40.00,  'uber refund', 'settled'),
 (2, 4, 10.00,  'birthday gift', 'settled'),
 (1, 2, 9999.00, 'MANUAL_LEDGER_ADJUSTMENT', 'flagged'),
 (4, 2, 5.50,   'coffee', 'settled');
