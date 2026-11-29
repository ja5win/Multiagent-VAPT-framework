<?php
session_start();
if (!isset($_SESSION['user_id'])) { header('Location: index.php'); exit; }
if (empty($_SESSION['is_admin'])) { http_response_code(403); echo "<h2>403 — ops console restricted to staff accounts</h2>"; exit; }
require 'db.php';
$db = qp_db();
$rows = $db->query("SELECT t.id, u.username AS to_name, t.amount, t.note, t.status
                    FROM transactions t JOIN users u ON u.id=t.to_user
                    WHERE t.status='flagged'")->fetch_all(MYSQLI_ASSOC);
?><!doctype html>
<html><head><title>QuickPay — Ops console</title><link rel="stylesheet" href="style.css"></head>
<body>
<div class="card">
  <h1>⚡ Ops console</h1>
  <table border="1" cellpadding="6">
    <tr><th>Tx</th><th>To</th><th>Amount</th><th>Note</th><th>Status</th></tr>
    <?php foreach ($rows as $r): ?>
      <tr><td>#<?= $r['id'] ?></td><td><?= htmlspecialchars($r['to_name']) ?></td>
          <td>$<?= number_format((float)$r['amount'], 2) ?></td>
          <!-- raw echo again -->
          <td><?= $r['note'] ?></td><td><?= htmlspecialchars($r['status']) ?></td></tr>
    <?php endforeach; ?>
  </table>
  <a href="dashboard.php">Back</a>
</div>
</body></html>
