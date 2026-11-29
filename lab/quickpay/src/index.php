<?php require 'db.php'; ?><!doctype html>
<html><head><title>QuickPay Wallet</title><link rel="stylesheet" href="style.css"></head>
<body>
<div class="card">
  <h1>⚡ QuickPay Wallet</h1>
  <p>P2P transfers, balance management — consumer digital wallet.</p>
  <form method="post" action="login.php">
    <label>Username <input name="username" autofocus></label>
    <label>Password <input name="password" type="password"></label>
    <button type="submit">Sign in</button>
  </form>
  <p class="muted">Legacy build — session cookies are not marked HttpOnly/Secure (tracked).</p>
</div>
</body></html>
