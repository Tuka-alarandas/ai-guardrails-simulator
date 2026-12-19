<?php
declare(strict_types=1);

/**
 * تحميل متغيرات البيئة من ملف .env إن وُجد (دون الاعتماد على مكتبات خارجية).
 *
 * @param string $envPath
 * @return void
 */
function loadEnvFile(string $envPath): void
{
    if (!is_file($envPath) || !is_readable($envPath)) {
        return;
    }

    $lines = file($envPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if ($lines === false) {
        return;
    }

    foreach ($lines as $line) {
        $trimmed = trim($line);
        if ($trimmed === '' || strpos($trimmed, '#') === 0) {
            continue;
        }

        $parts = explode('=', $trimmed, 2);
        if (count($parts) !== 2) {
            continue;
        }

        $key = trim($parts[0]);
        $value = trim($parts[1]);

        // إزالة علامات التنصيص المحيطة إن وجدت
        if (
            (strlen($value) >= 2 && $value[0] === '"' && substr($value, -1) === '"') ||
            (strlen($value) >= 2 && $value[0] === "'" && substr($value, -1) === "'")
        ) {
            $value = substr($value, 1, -1);
        }

        if (getenv($key) === false) {
            putenv($key . '=' . $value);
            $_ENV[$key] = $value;
        }
    }
}

/**
 * الحصول على كائن اتصال PDO وحيد (Singleton) لقاعدة البيانات.
 *
 * @return PDO
 * @throws RuntimeException
 */
function getDatabaseConnection(): PDO
{
    static $pdo = null;

    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $projectRoot = dirname(__DIR__);
    loadEnvFile($projectRoot . DIRECTORY_SEPARATOR . '.env');

    $host = (string) (getenv('DB_HOST') ?: '127.0.0.1');
    $port = (string) (getenv('DB_PORT') ?: '3306');
    $dbName = (string) (getenv('DB_NAME') ?: 'ai_guardrails_db');
    $username = (string) (getenv('DB_USER') ?: 'root');
    $password = (string) (getenv('DB_PASS') ?: '');
    $charset = (string) (getenv('DB_CHARSET') ?: 'utf8mb4');

    $dsn = sprintf(
        'mysql:host=%s;port=%s;dbname=%s;charset=%s',
        $host,
        $port,
        $dbName,
        $charset
    );

    $options = [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ];

    if (defined('PDO::MYSQL_ATTR_INIT_COMMAND')) {
        $options[PDO::MYSQL_ATTR_INIT_COMMAND] = 'SET NAMES ' . $charset . ' COLLATE utf8mb4_unicode_ci';
    }

    try {
        $pdo = new PDO($dsn, $username, $password, $options);
    } catch (PDOException $exception) {
        error_log('فشل الاتصال بقاعدة البيانات: ' . $exception->getMessage());
        throw new RuntimeException('تعذر الاتصال بقاعدة البيانات حالياً. يرجى التحقق من إعدادات البيئة.');
    }

    return $pdo;
}