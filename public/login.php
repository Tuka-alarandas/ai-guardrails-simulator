<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/config/database.php';
require_once dirname(__DIR__) . '/config/security.php';
require_once dirname(__DIR__) . '/src/Helpers/Sanitizer.php';
require_once dirname(__DIR__) . '/src/Auth/AuthService.php';

use App\Auth\AuthService;
use App\Helpers\Sanitizer;

initSecuritySession();

$error = '';
$emailValue = '';

try {
    $pdo = getDatabaseConnection();
    $auth = new AuthService($pdo);

    if ($auth->currentUser() !== null) {
        header('Location: index.php');
        exit;
    }

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $csrfToken = $_POST['csrf_token'] ?? null;
        if (!verifyCsrfToken(is_string($csrfToken) ? $csrfToken : null)) {
            $error = 'رمز التحقق الأمني (CSRF) غير صالح. يرجى تحديث الصفحة والمحاولة.';
        } else {
            $emailValue = Sanitizer::cleanEmail((string) ($_POST['email'] ?? ''));
            $password = (string) ($_POST['password'] ?? '');

            $result = $auth->login($emailValue, $password);
            if ($result['success']) {
                header('Location: index.php');
                exit;
            }
            $error = $result['message'];
        }
    }
} catch (Throwable $exception) {
    error_log('خطأ في صفحة تسجيل الدخول: ' . $exception->getMessage());
    $error = 'تعذر إتمام عملية تسجيل الدخول حالياً. تأكد من تشغيل MySQL وصحة ملف .env.';
}

$csrf = getCsrfToken();
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>تسجيل الدخول — محاكي بوابة الأمان</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<header class="topbar">
    <div class="brand">محاكي بوابة الأمان للأنظمة التعليمية</div>
    <nav class="nav-links">
        <a href="index.php">شاشة المحاكاة</a>
        <a href="login.php">تسجيل الدخول</a>
    </nav>
</header>

<main class="container" style="max-width: 560px;">
    <section class="card">
        <h1>تسجيل الدخول</h1>
        <p>سجّل دخولك لاختبار طبقة الصلاحيات (RBAC) وملكية سجلات الطلاب أو الوصول إلى سجل التدقيق.</p>

        <?php if ($error !== ''): ?>
            <div class="alert alert-error"><?= Sanitizer::escape($error) ?></div>
        <?php endif; ?>

        <form method="post" action="login.php" autocomplete="off">
            <input type="hidden" name="csrf_token" value="<?= Sanitizer::escape($csrf) ?>">

            <label for="email">البريد الإلكتروني</label>
            <input type="email" id="email" name="email" value="<?= Sanitizer::escape($emailValue) ?>" required>

            <label for="password" style="margin-top: 12px;">كلمة المرور</label>
            <input type="password" id="password" name="password" required>

            <div class="actions">
                <button type="submit" class="btn">دخول</button>
            </div>
        </form>

        <div class="demo-accounts">
            <strong>حسابات تجريبية (تأكد من مطابقة تجزئة <code>Password@123</code> في جدول <code>users</code>):</strong>
            <div class="actions" style="margin: 10px 0;">
                <button type="button" class="btn btn-secondary fill-email" data-email="admin@edu.local">مشرف (admin)</button>
                <button type="button" class="btn btn-secondary fill-email" data-email="teacher@edu.local">معلمة (teacher)</button>
                <button type="button" class="btn btn-secondary fill-email" data-email="student1@edu.local">طالب STD-1001</button>
                <button type="button" class="btn btn-secondary fill-email" data-email="student2@edu.local">طالبة STD-1002</button>
            </div>
            <ul>
                <li>مشرف النظام: <code>admin@edu.local</code></li>
                <li>معلمة: <code>teacher@edu.local</code></li>
                <li>طالب (سجل STD-1001): <code>student1@edu.local</code></li>
                <li>طالبة (سجل STD-1002): <code>student2@edu.local</code></li>
            </ul>
        </div>
    </section>
</main>

<script>
document.querySelectorAll('.fill-email').forEach(function (btn) {
    btn.addEventListener('click', function () {
        const emailInput = document.getElementById('email');
        if (emailInput) {
            emailInput.value = btn.getAttribute('data-email') || '';
            emailInput.focus();
        }
    });
});
</script>
</body>
</html>