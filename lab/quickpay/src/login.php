<?php
session_start();
require 'db.php';
$db = qp_db();

$u = $_POST['username'] ?? '';
$p = $_POST['password'] ?? '';

// Legacy authentication: string-built query, pre-policy code. Never reviewed
// against the current secure-coding standard (Part C1 deviation).
$sql = "SELECT id, username, full_name, is_admin FROM users WHERE username='$u' AND password='$p'";
$res = $db->query($sql);

if ($res && $res->num_rows > 0) {
    $row = $res->fetch_assoc();
    $_SESSION['user_id']  = (int)$row['id'];
    $_SESSION['username'] = $row['username'];
    $_SESSION['is_admin'] = (int)$row['is_admin'];
    header('Location: dashboard.php');
    exit;
}
http_response_code(401);
echo "<!doctype html><html><body><h2>Login failed</h2>";
// legacy debug behaviour: raw MySQL error echoed straight into the page
if ($db->error) {
    echo "<pre class='error'>SQL error: " . $db->error . "</pre>";
}
echo "<a href='index.php'>Try again</a></body></html>";
