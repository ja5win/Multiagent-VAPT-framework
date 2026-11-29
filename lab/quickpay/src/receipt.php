<?php
session_start();
if (!isset($_SESSION['user_id'])) { header('Location: index.php'); exit; }
require 'db.php';
$db = qp_db();
$tx = (int)($_GET['tx'] ?? 0);
$row = $db->query("SELECT t.*, u.username AS to_name FROM transactions t JOIN users u ON u.id=t.to_user WHERE t.id=$tx")->fetch_assoc();
?><!doctype html>
<html><head><title>QuickPay — Receipt</title><link rel="stylesheet" href="style.css"></head>
<body>
<div class="card">
  <h1>⚡ Transfer receipt</h1>
<?php if ($row): ?>
  <p>Amount: <b>$<?= number_format((float)$row['amount'], 2) ?></b> to <b><?= htmlspecialchars($row['to_name']) ?></b></p>
  <p>Status: <?= htmlspecialchars($row['status']) ?></p>
  <!-- note is rendered raw from the stored transaction record -->
  <p>Note: <?= $row['note'] ?></p>
<?php else: ?>
  <p>No such transaction.</p>
<?php endif; ?>
  <a href="dashboard.php">Back</a>
</div>
</body></html>
