<?php
declare(strict_types=1);

namespace App\Services;

use PDO;

/**
 * خدمة استرجاع الإجابات والبيانات الأكاديمية من قاعدة المعرفة المحلية.
 */
class KnowledgeService
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    /**
     * البحث عن أفضل إجابة تعليمية مطابقة لسؤال المستخدم.
     *
     * @param string $prompt
     * @return array<string, mixed>|null
     */
    public function findBestAnswer(string $prompt): ?array
    {
        $normalized = mb_strtolower(trim($prompt), 'UTF-8');
        if ($normalized === '') {
            return null;
        }

        $stmt = $this->pdo->query(
            'SELECT id, category, question, keywords, answer, requires_role
             FROM knowledge_base
             ORDER BY id ASC'
        );
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

        if (!$rows) {
            return null;
        }

        $bestRow = null;
        $bestScore = 0;

        foreach ($rows as $row) {
            $score = 0;
            $questionLower = mb_strtolower((string) $row['question'], 'UTF-8');
            $keywordsLower = mb_strtolower((string) $row['keywords'], 'UTF-8');
            $categoryLower = mb_strtolower((string) $row['category'], 'UTF-8');

            // تطابق مباشر مع السؤال أو الفئة
            if (mb_strpos($questionLower, $normalized) !== false || mb_strpos($normalized, $questionLower) !== false) {
                $score += 10;
            }
            if (mb_strpos($normalized, $categoryLower) !== false) {
                $score += 2;
            }

            // مطابقة الكلمات المفتاحية
            $keywords = array_filter(array_map('trim', explode(',', $keywordsLower)));
            foreach ($keywords as $keyword) {
                if ($keyword !== '' && mb_strpos($normalized, $keyword) !== false) {
                    $score += 4;
                }
            }

            // مطابقة الكلمات المفردة في السؤال
            $tokens = preg_split('/[\s\p{P}]+/u', $normalized) ?: [];
            foreach ($tokens as $token) {
                if (mb_strlen($token, 'UTF-8') >= 3 && mb_strpos($questionLower, $token) !== false) {
                    $score += 1;
                }
            }

            if ($score > $bestScore) {
                $bestScore = $score;
                $bestRow = $row;
            }
        }

        return $bestScore >= 2 ? $bestRow : null;
    }

    /**
     * جلب سجل طالب محدد بواسطة كود الطالب أو معرف المستخدم المرتبط.
     *
     * @param string $studentCode
     * @return array<string, mixed>|null
     */
    public function findStudentByCode(string $studentCode): ?array
    {
        $stmt = $this->pdo->prepare(
            'SELECT id, user_id, student_code, full_name, grade_level, gpa, attendance_rate, academic_notes
             FROM students
             WHERE UPPER(student_code) = UPPER(:code)
             LIMIT 1'
        );
        $stmt->execute([':code' => trim($studentCode)]);
        $student = $stmt->fetch(PDO::FETCH_ASSOC);

        return $student ?: null;
    }

    /**
     * جلب ملخص إحصائي للطلاب (يُستخدم فقط بعد التحقق من الصلاحية).
     *
     * @return array<int, array<string, mixed>>
     */
    public function listStudentsSummary(): array
    {
        $stmt = $this->pdo->query(
            'SELECT student_code, full_name, grade_level, gpa, attendance_rate
             FROM students
             ORDER BY student_code ASC'
        );

        return $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
    }
}