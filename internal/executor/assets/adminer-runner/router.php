<?php
declare(strict_types=1);

$secret = getenv('OLS_WPANEL_ADMINER_PROXY_SECRET');
if (!is_string($secret) || $secret === '') {
    http_response_code(503);
    return;
}

$challenge = $_SERVER['HTTP_X_OLS_ADMINER_READY'] ?? '';
if (preg_match('/^[a-f0-9]{64}$/D', $challenge) === 1) {
    header('X-OLS-Adminer-Proof: ' . hash_hmac('sha256', 'ready:' . $challenge, $secret));
    http_response_code(204);
    return;
}

$nonce = $_SERVER['HTTP_X_OLS_ADMINER_NONCE'] ?? '';
$auth = $_SERVER['HTTP_X_OLS_ADMINER_PROXY'] ?? '';
if (preg_match('/^[a-f0-9]{64}$/D', $nonce) !== 1 || !hash_equals(hash_hmac('sha256', 'request:' . $nonce, $secret), $auth)) {
    http_response_code(403);
    return;
}

header('X-OLS-Adminer-Proof: ' . hash_hmac('sha256', 'response:' . $nonce, $secret));
require __DIR__ . '/index.php';
