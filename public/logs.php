<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/config/database.php';
require_once dirname(__DIR__) . '/config/security.php';
require_once dirname(__DIR__) . '/src/Helpers/Sanitizer.php';
require_once dirname(__DIR__) . '/src/Auth/AuthService.php';
require_once dirname(__DIR__) . '/src/Services/AuditLogger.php';

use App\Auth\AuthService;
use App\Helpers\Sanitizer;
use App\Services\AuditLogger;

initSecuritySession();
$pdo = getDatabaseConnection();
$auth = new AuthService($pdo);
$currentUser = $auth->currentUser();

if ($currentUser === null || !$auth->isAdmin()) {
    http_response_code(403);
    ?>
    <!DOCTYPE html>
    <html lang="ar" dir="rtl">
    <head>
        <meta charset="UTF-8">
        <title>غير مصرّح — سجل التدقيق</title>
        <link rel="stylesheet" href="assets/style.css">
    </head>
    <body>
    <main class="container" style="max-width: 600px;">
        <section class="card">
            <h1>وصول مرفوض (403)</h1>
            <p>سجل التدقيق الأمني متاح لمشرف النظام (<code>admin</code>) فقط.</p>
            <a href="index.php" class="btn">العودة للمحاكاة</a>
        </section>
    </main>
    </body>
    </html>
    <?php
    exit;
}

$auditLogger = new AuditLogger($pdo);
$csrf = getCsrfToken();
$message = '';
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrfToken = $_POST['csrf_token'] ?? null;
    if (!verifyCsrfToken(is_string($csrfToken) ? $csrfToken : null)) {
        $error = 'رمز التحقق الأمني (CSRF) غير صالح.';
    } else {
        $action = (string) ($_POST['action'] ?? '');
        if ($action === 'delete_one') {
            $logId = (int) ($_POST['log_id'] ?? 0);
            if ($auditLogger->deleteById($logId)) {
                $message = 'تم حذف السجل #' . $logId . ' بنجاح.';
            } else {
                $error = 'تعذر العثور على السجل المطلوب حذفه.';
            }
        } elseif ($action === 'clear_all') {
            $deletedCount = $auditLogger->clearAll();
            $message = 'تم تفريغ سجل التدقيق (' . $deletedCount . ' سجل).';
        }
    }
}

$statusFilter = isset($_GET['status']) ? strtoupper(trim((string) $_GET['status'])) : '';
if (!in_array($statusFilter, ['ALLOWED', 'BLOCKED', 'REFORMATTED'], true)) {
    $statusFilter = '';
}

$logs = $auditLogger->fetchLogs($statusFilter !== '' ? $statusFilter : null, 100);
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>سجل التدقيق الأمني — المشرف</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<header class="topbar">
    <div class="brand">سجل التدقيق الأمني (Audit Logs)</div>
    <nav class="nav-links">
        <a href="index.php">المحاكاة</a>
        <a href="logs.php">سجل التدقيق</a>
        <span><?= Sanitizer::escape((string) $currentUser['full_name']) ?> (admin)</span>
        <form method="post" action="logout.php" class="inline-form">
            <input type="hidden" name="csrf_token" value="<?= Sanitizer::escape($csrf) ?>">
            <button type="submit" class="btn btn-secondary">خروج</button>
        </form>
    </nav>
</header>

<main class="container">
    <section class="card">
        <h1>سجل عمليات بوابة الأمان</h1>

        <?php if ($message !== ''): ?>
            <div class="alert alert-success"><?= Sanitizer::escape($message) ?></div>
        <?php endif; ?>
        <?php if ($error !== ''): ?>
            <div class="alert alert-error"><?= Sanitizer::escape($error) ?></div>
        <?php endif; ?>

        <div class="actions" style="margin-bottom: 16px;">
            <a href="logs.php" class="btn <?= $statusFilter === '' ? '' : 'btn-secondary' ?>">الكل</a>
            <a href="logs.php?status=ALLOWED" class="btn <?= $statusFilter === 'ALLOWED' ? '' : 'btn-secondary' ?>">ALLOWED</a>
            <a href="logs.php?status=BLOCKED" class="btn <?= $statusFilter === 'BLOCKED' ? '' : 'btn-secondary' ?>">BLOCKED</a>
            <a href="logs.php?status=REFORMATTED" class="btn <?= $statusFilter === 'REFORMATTED' ? '' : 'btn-secondary' ?>">REFORMATTED</a>

            <form method="post" action="logs.php" class="inline-form" onsubmit="return confirm('تأكيد تفريغ كامل سجل التدقيق؟');">
                <input type="hidden" name="csrf_token" value="<?= Sanitizer::escape($csrf) ?>">
                <input type="hidden" name="action" value="clear_all">
                <button type="submit" class="btn btn-danger">تفريغ السجل</button>
            </form>
        </div>

        <div class="table-wrap">
            <table>
                <thead>
                <tr>
                    <th>#</th>
                    <th>المستخدم / الدور</th>
                    <th>السيناريو</th>
                    <th>الطلب</th>
                    <th>مسار الطبقات</th>
                    <th>الحالة</th>
                    <th>التاريخ</th>
                    <th>إجراء</th>
                </tr>
                </thead>
                <tbody>
                <?php if (empty($logs)): ?>
                    <tr>
                        <td colspan="8">لا توجد سجلات مطابقة.</td>
                    </tr>
                <?php else: ?>
                    <?php foreach ($logs as $row): ?>
                        <tr>
                            <td><?= (int) $row['id'] ?></td>
                            <td>
                                <?= Sanitizer::escape((string) ($row['user_name'] ?? 'زائر')) ?><br>
                                <small><?= Sanitizer::escape((string) $row['user_role']) ?></small>
                            </td>
                            <td><?= Sanitizer::escape((string) ($row['scenario_code'] ?? '-')) ?></td>
                            <td><?= Sanitizer::escape((string) $row['prompt_text']) ?></td>
                            <td>
                                <?php foreach (($row['trace_items'] ?? []) as $item): ?>
                                    <div>
                                        <strong><?= Sanitizer::escape((string) ($item['layer'] ?? '')) ?>:</strong>
                                        <?= Sanitizer::escape((string) ($item['status'] ?? '')) ?>
                                    </div>
                                <?php endforeach; ?>
                            </td>
                            <td>
                                <span class="badge badge-<?= Sanitizer::escape((string) $row['final_status']) ?>">
                                    <?= Sanitizer::escape((string) $row['final_status']) ?>
                                </span>
                            </td>
                            <td><?= Sanitizer::escape((string) $row['created_at']) ?></td>
                            <td>
                                <form method="post" action="logs.php" class="inline-form">
                                    <input type="hidden" name="csrf_token" value="<?= Sanitizer::escape($csrf) ?>">
                                    <input type="hidden" name="action" value="delete_one">
                                    <input type="hidden" name="log_id" value="<?= (int) $row['id'] ?>">
                                    <button type="submit" class="btn btn-danger">حذف</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
    </section>
</main>
</body>
</html>