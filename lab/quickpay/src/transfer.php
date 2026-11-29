<?php
session_start();
if (!isset($_SESSION['user_id'])) { header('Location: index.php'); exit; }
require 'db.php';
$db = qp_db();

$to_user = $_POST['to_user'] ?? '';
$amount  = $_POST['amount'] ?? '';
$note    = $_POST['note'] ?? '';

$me = (int)$_SESSION['user_id'];
$toRow = $db->query("SELECT id FROM users WHERE username='" . $to_user . "'")->fetch_assoc();
if (!$toRow) { http_response_code(400); echo "Unknown recipient"; exit; }
if (!is_numeric($amount) || $amount <= 0) { http_response_code(400); echo "Invalid amount"; exit; }

$stmt = $db->prepare('INSERT INTO transactions (from_user, to_user, amount, note, status) VALUES (?, ?, ?, ?, "settled")');
$stmt->bind_param('iids', $me, $toRow['id'], $amount, $note);
$stmt->execute();
$tx = $db->insert_id;

header('Location: receipt.php?tx=' . $tx);
exit;
