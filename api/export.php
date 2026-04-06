<?php
/**
 * JSON export endpoint for a scan result token.
 * GET /api/export.php?t=<token>
 */

require_once __DIR__ . '/../lib/ScanResults.php';

header('Content-Type: application/json; charset=utf-8');

$token = isset($_GET['t']) ? trim((string) $_GET['t']) : '';
if ($token === '') {
    http_response_code(400);
    echo json_encode(['error' => 'missing_token']);
    exit;
}

$row = ScanResults::loadByToken($token);
if (!$row) {
    http_response_code(404);
    echo json_encode(['error' => 'not_found_or_expired']);
    exit;
}

echo json_encode([
    'token' => $row['token'],
    'url' => $row['url'],
    'created_at' => $row['created_at'],
    'expires_at' => $row['expires_at'],
    'result' => $row['result'],
], JSON_PRETTY_PRINT);

