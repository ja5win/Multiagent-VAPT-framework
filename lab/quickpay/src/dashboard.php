<?php
session_start();
if (!isset($_SESSION['user_id'])) { header('Location: index.php'); exit; }
require 'db.php';
$db = qp_db();
$uid = (int)$_SESSION['user_id'];
$acc = $db->query("SELECT balance FROM accounts WHERE user_id=$uid")->fetch_assoc();
?><!doctype html>
<html><head><title>QuickPay — Dashboard</title><link rel="stylesheet" href="style.css"></head>
<body>
<div class="card">
  <h1>⚡ QuickPay Wallet</h1>
  <p>Signed in as <b><?= htmlspecialchars($_SESSION['username']) ?></b></p>
  <p>Balance: <b>$<?= number_format((float)($acc['balance'] ?? 0), 2) ?></b></p>
  <ul>
    <li><a href="transfer.php">New transfer</a></li>
    <li><a href="history.php?id=1">Transaction history</a></li>
    <?php if (!empty($_SESSION['is_admin'])): ?>
      <li><a href="admin.php">Ops console (admin)</a></li>
    <?php endif; ?>
    <li><a href="logout.php">Sign out</a></li>
  </ul>
</div>
</body></html>
