<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/config/database.php';
require_once dirname(__DIR__) . '/config/security.php';
require_once dirname(__DIR__) . '/src/Auth/AuthService.php';

use App\Auth\AuthService;

initSecuritySession();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrfToken = $_POST['csrf_token'] ?? null;
    if (verifyCsrfToken(is_string($csrfToken) ? $csrfToken : null)) {
        $auth = new AuthService(getDatabaseConnection());
        $auth->logout();
    }
}

header('Location: login.php');
exit;