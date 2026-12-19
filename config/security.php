<?php
declare(strict_types=1);

/**
 * تهيئة الجلسة بشكل آمن وتطبيق رؤوس الحماية الأساسية.
 *
 * @return void
 */
function initSecuritySession(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    $projectRoot = dirname(__DIR__);
    $envPath = $projectRoot . DIRECTORY_SEPARATOR . '.env';
    if (function_exists('loadEnvFile')) {
        loadEnvFile($envPath);
    }

    $sessionName = (string) (getenv('SESSION_NAME') ?: 'GUARDRAILS_SESSID');
    $lifetime = (int) (getenv('SESSION_LIFETIME') ?: 3600);
    if ($lifetime < 300) {
        $lifetime = 3600;
    }

    $isHttps = (
        (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') ||
        (isset($_SERVER['SERVER_PORT']) && (int) $_SERVER['SERVER_PORT'] === 443)
    );

    session_name($sessionName);
    ini_set('session.gc_maxlifetime', (string) $lifetime);
    ini_set('session.use_strict_mode', '1');

    if (PHP_VERSION_ID >= 70300) {
        session_set_cookie_params([
            'lifetime' => $lifetime,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $isHttps,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    } else {
        session_set_cookie_params($lifetime, '/; samesite=Lax', '', $isHttps, true);
    }

    if (!headers_sent()) {
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: SAMEORIGIN');
        header('Referrer-Policy: strict-origin-when-cross-origin');
    }

    session_start();

    // تجديد معرف الجلسة دورياً لمنع اختطاف الجلسات
    $now = time();
    if (!isset($_SESSION['_created_at'])) {
        $_SESSION['_created_at'] = $now;
    } elseif ($now - (int) $_SESSION['_created_at'] > 900) {
        session_regenerate_id(true);
        $_SESSION['_created_at'] = $now;
    }
}

/**
 * توليد أو استرجاع رمز الحماية من CSRF للجلسة الحالية.
 *
 * @return string
 */
function getCsrfToken(): string
{
    initSecuritySession();

    if (empty($_SESSION['_csrf_token']) || !is_string($_SESSION['_csrf_token'])) {
        $_SESSION['_csrf_token'] = bin2hex(random_bytes(32));
    }

    return $_SESSION['_csrf_token'];
}

/**
 * التحقق من صحة رمز CSRF المرسل في طلبات POST.
 *
 * @param string|null $submittedToken
 * @return bool
 */
function verifyCsrfToken(?string $submittedToken): bool
{
    initSecuritySession();

    if (empty($_SESSION['_csrf_token']) || !is_string($_SESSION['_csrf_token'])) {
        return false;
    }

    if ($submittedToken === null || $submittedToken === '') {
        return false;
    }

    return hash_equals($_SESSION['_csrf_token'], $submittedToken);
}

/**
 * الحصول على عنوان IP الخاص بالعميل بأمان.
 *
 * @return string
 */
function getClientIpAddress(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    $ip = is_string($ip) ? trim($ip) : '0.0.0.0';

    if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
        return '0.0.0.0';
    }

    return $ip;
}