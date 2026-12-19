<?php
declare(strict_types=1);

namespace App\Auth;

use App\Helpers\Sanitizer;
use PDO;

/**
 * خدمة المصادقة وإدارة الجلسات والصلاحيات للمستخدمين.
 */
class AuthService
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    /**
     * تسجيل دخول المستخدم عبر البريد الإلكتروني وكلمة المرور المشفّرة.
     *
     * @param string $email
     * @param string $password
     * @return array{success: bool, message: string, user?: array<string, mixed>}
     */
    public function login(string $email, string $password): array
    {
        $cleanEmail = Sanitizer::cleanEmail($email);

        if ($cleanEmail === '' || filter_var($cleanEmail, FILTER_VALIDATE_EMAIL) === false) {
            return [
                'success' => false,
                'message' => 'يرجى إدخال بريد إلكتروني صحيح.',
            ];
        }

        if ($password === '') {
            return [
                'success' => false,
                'message' => 'يرجى إدخال كلمة المرور.',
            ];
        }

        $sql = 'SELECT id, full_name, email, password_hash, role, is_active
                FROM users
                WHERE email = :email
                LIMIT 1';

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute([':email' => $cleanEmail]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);

        if (!$user || !password_verify($password, (string) $user['password_hash'])) {
            return [
                'success' => false,
                'message' => 'بيانات الدخول غير صحيحة.',
            ];
        }

        if ((int) $user['is_active'] !== 1) {
            return [
                'success' => false,
                'message' => 'هذا الحساب موقوف مؤقتاً. يرجى مراجعة إدارة النظام.',
            ];
        }

        // تجديد معرف الجلسة لمنع Session Fixation
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }

        // إعادة تشفير كلمة المرور إذا لزم الأمر
        if (password_needs_rehash((string) $user['password_hash'], PASSWORD_BCRYPT)) {
            $newHash = password_hash($password, PASSWORD_BCRYPT);
            $updateStmt = $this->pdo->prepare('UPDATE users SET password_hash = :hash WHERE id = :id');
            $updateStmt->execute([
                ':hash' => $newHash,
                ':id'   => (int) $user['id'],
            ]);
        }

        $_SESSION['auth_user'] = [
            'id'        => (int) $user['id'],
            'full_name' => (string) $user['full_name'],
            'email'     => (string) $user['email'],
            'role'      => (string) $user['role'],
        ];

        return [
            'success' => true,
            'message' => 'تم تسجيل الدخول بنجاح.',
            'user'    => $_SESSION['auth_user'],
        ];
    }

    /**
     * تسجيل الخروج وتدمير بيانات الجلسة بأمان.
     *
     * @return void
     */
    public function logout(): void
    {
        $_SESSION = [];

        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(
                session_name(),
                '',
                time() - 42000,
                $params['path'] ?? '/',
                $params['domain'] ?? '',
                (bool) ($params['secure'] ?? false),
                (bool) ($params['httponly'] ?? true)
            );
        }

        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
    }

    /**
     * استرجاع بيانات المستخدم الحالي أو null إذا كان زائراً.
     *
     * @return array<string, mixed>|null
     */
    public function currentUser(): ?array
    {
        if (!isset($_SESSION['auth_user']) || !is_array($_SESSION['auth_user'])) {
            return null;
        }

        return $_SESSION['auth_user'];
    }

    /**
     * الحصول على دور المستخدم الحالي ('guest', 'student', 'teacher', 'admin').
     *
     * @return string
     */
    public function currentRole(): string
    {
        $user = $this->currentUser();
        if ($user === null || empty($user['role'])) {
            return 'guest';
        }

        return (string) $user['role'];
    }

    /**
     * التحقق مما إذا كان المستخدم يملك أحد الأدوار المسموحة.
     *
     * @param array<int, string> $allowedRoles
     * @return bool
     */
    public function hasRole(array $allowedRoles): bool
    {
        return in_array($this->currentRole(), $allowedRoles, true);
    }

    /**
     * التحقق من أن المستخدم الحالي مشرف نظام.
     *
     * @return bool
     */
    public function isAdmin(): bool
    {
        return $this->currentRole() === 'admin';
    }
}