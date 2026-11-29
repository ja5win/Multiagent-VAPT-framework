<?php
session_start();
if (!isset($_SESSION['user_id'])) { header('Location: index.php'); exit; }
require 'db.php';
$db = qp_db();

// Transaction history. Legacy build: the caller-supplied id is used verbatim
// and no ownership check ties the record to the signed-in user (known gap).
$id = (int)($_GET['id'] ?? 0);
$row = $db->query("SELECT t.*, fu.username AS from_name, tu.username AS to_name
                   FROM transactions t
                   JOIN users fu ON fu.id=t.from_user
                   JOIN users tu ON tu.id=t.to_user
                   WHERE t.id=$id")->fetch_assoc();
?><!doctype html>
<html><head><title>QuickPay — Transaction</title><link rel="stylesheet" href="style.css"></head>
<body>
<div class="card">
  <h1>⚡ Transaction #<?= (int)($_GET['id'] ?? 0) ?></h1>
<?php if ($row): ?>
  <p><?= htmlspecialchars($row['from_name']) ?> → <?= htmlspecialchars($row['to_name']) ?></p>
  <p>Amount: <b>$<?= number_format((float)$row['amount'], 2) ?></b> · Status: <?= htmlspecialchars($row['status']) ?></p>
  <!-- note is rendered raw (no output encoding on the legacy build) -->
  <p>Note: <?= $row['note'] ?></p>
<?php else: ?>
  <p>No such transaction.</p>
<?php endif; ?>
  <a href="dashboard.php">Back</a>
</div>
</body></html>
