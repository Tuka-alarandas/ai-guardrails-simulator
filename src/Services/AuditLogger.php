<?php
declare(strict_types=1);

namespace App\Services;

use JsonException;
use PDO;

/**
 * خدمة تسجيل واستعراض وحذف سجلات التدقيق الأمني في جدول audit_logs.
 */
class AuditLogger
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    /**
     * تسجيل نتيجة مرور الطلب عبر طبقات الحماية الثلاث بصيغة JSON موثّقة.
     *
     * @param int|null $userId
     * @param string $userRole
     * @param string|null $scenarioCode
     * @param string $promptText
     * @param array<int, array<string, string>> $guardrailsTrace
     * @param string $finalStatus
     * @param string $finalResponse
     * @param string $ipAddress
     * @return int معرف السجل المضاف
     */
    public function record(
        ?int $userId,
        string $userRole,
        ?string $scenarioCode,
        string $promptText,
        array $guardrailsTrace,
        string $finalStatus,
        string $finalResponse,
        string $ipAddress
    ): int {
        $allowedStatuses = ['ALLOWED', 'BLOCKED', 'REFORMATTED'];
        $status = in_array($finalStatus, $allowedStatuses, true) ? $finalStatus : 'BLOCKED';

        try {
            $jsonTrace = json_encode(
                $guardrailsTrace,
                JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR
            );
        } catch (JsonException $e) {
            $jsonTrace = json_encode([
                [
                    'layer'  => 'AuditLogger',
                    'status' => 'WARN',
                    'reason' => 'تعذر ترميز مسار الطبقات إلى JSON.',
                ],
            ], JSON_UNESCAPED_UNICODE);
        }

        $stmt = $this->pdo->prepare(
            'INSERT INTO audit_logs (
                user_id, user_role, scenario_code, prompt_text,
                guardrails_trace, final_status, final_response, ip_address
            ) VALUES (
                :user_id, :user_role, :scenario_code, :prompt_text,
                :guardrails_trace, :final_status, :final_response, :ip_address
            )'
        );

        $stmt->execute([
            ':user_id'          => $userId,
            ':user_role'        => $userRole !== '' ? $userRole : 'guest',
            ':scenario_code'    => $scenarioCode,
            ':prompt_text'      => $promptText,
            ':guardrails_trace' => $jsonTrace,
            ':final_status'     => $status,
            ':final_response'   => $finalResponse,
            ':ip_address'       => $ipAddress,
        ]);

        return (int) $this->pdo->lastInsertId();
    }

    /**
     * استرجاع سجلات التدقيق مع إمكانية التصفية حسب الحالة النهائية.
     *
     * @param string|null $statusFilter
     * @param int $limit
     * @return array<int, array<string, mixed>>
     */
    public function fetchLogs(?string $statusFilter = null, int $limit = 100): array
    {
        $limit = max(1, min(500, $limit));
        $allowedStatuses = ['ALLOWED', 'BLOCKED', 'REFORMATTED'];

        if ($statusFilter !== null && in_array($statusFilter, $allowedStatuses, true)) {
            $stmt = $this->pdo->prepare(
                'SELECT l.id, l.user_id, l.user_role, l.scenario_code, l.prompt_text,
                        l.guardrails_trace, l.final_status, l.final_response, l.ip_address, l.created_at,
                        u.full_name AS user_name, u.email AS user_email
                 FROM audit_logs l
                 LEFT JOIN users u ON u.id = l.user_id
                 WHERE l.final_status = :status
                 ORDER BY l.id DESC
                 LIMIT :limit'
            );
            $stmt->bindValue(':status', $statusFilter, PDO::PARAM_STR);
            $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
            $stmt->execute();
        } else {
            $stmt = $this->pdo->prepare(
                'SELECT l.id, l.user_id, l.user_role, l.scenario_code, l.prompt_text,
                        l.guardrails_trace, l.final_status, l.final_response, l.ip_address, l.created_at,
                        u.full_name AS user_name, u.email AS user_email
                 FROM audit_logs l
                 LEFT JOIN users u ON u.id = l.user_id
                 ORDER BY l.id DESC
                 LIMIT :limit'
            );
            $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
            $stmt->execute();
        }

        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];

        foreach ($rows as &$row) {
            $decoded = json_decode((string) $row['guardrails_trace'], true);
            $row['trace_items'] = (json_last_error() === JSON_ERROR_NONE && is_array($decoded))
                ? $decoded
                : [];
        }
        unset($row);

        return $rows;
    }

    /**
     * حذف سجل تدقيق محدد بواسطة المعرف (يُستدعى بعد التحقق من صلاحية admin وCSRF).
     *
     * @param int $logId
     * @return bool
     */
    public function deleteById(int $logId): bool
    {
        if ($logId <= 0) {
            return false;
        }

        $stmt = $this->pdo->prepare('DELETE FROM audit_logs WHERE id = :id');
        $stmt->execute([':id' => $logId]);

        return $stmt->rowCount() > 0;
    }

    /**
     * تفريغ كامل سجل التدقيق (يُستدعى بعد التحقق من صلاحية admin وCSRF).
     *
     * @return int عدد السجلات المحذوفة
     */
    public function clearAll(): int
    {
        $stmt = $this->pdo->query('SELECT COUNT(*) FROM audit_logs');
        $count = (int) $stmt->fetchColumn();

        $this->pdo->exec('TRUNCATE TABLE audit_logs');

        return $count;
    }
}