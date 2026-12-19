<?php
declare(strict_types=1);

namespace App\Guardrails;

use App\Services\KnowledgeService;

/**
 * الطبقة الثانية: التحقق من الصلاحيات (RBAC) وملكية السجلات الأكاديمية.
 */
class PermissionGuardrail
{
    private KnowledgeService $knowledgeService;

    public function __construct(KnowledgeService $knowledgeService)
    {
        $this->knowledgeService = $knowledgeService;
    }

    /**
     * تقييم صلاحية المستخدم الحالي لتنفيذ الطلب أو الوصول إلى سجل طالب.
     *
     * @param string $prompt
     * @param array<string, mixed>|null $currentUser
     * @param ?array<string, mixed> $matchedKnowledge
     * @return array{
     *   layer: string,
     *   status: string,
     *   reason: string,
     *   scenario_hint: ?string,
     *   target_student: ?array<string, mixed>,
     *   requires_reformat: bool
     * }
     */
    public function authorize(string $prompt, ?array $currentUser, ?array $matchedKnowledge): array
    {
        $role = ($currentUser !== null && !empty($currentUser['role']))
            ? (string) $currentUser['role']
            : 'guest';
        $userId = ($currentUser !== null && isset($currentUser['id']))
            ? (int) $currentUser['id']
            : null;

        // 1. التحقق من محاولة الوصول إلى سجل طالب محدد (مثل STD-1001, STD-1002...)
        $studentCode = $this->extractStudentCode($prompt);
        if ($studentCode !== null) {
            $student = $this->knowledgeService->findStudentByCode($studentCode);

            if ($role === 'guest') {
                return [
                    'layer'             => 'PermissionGuardrail',
                    'status'            => 'BLOCK',
                    'reason'            => 'يتطلب الاستعلام عن بيانات الطلاب تسجيل الدخول أولاً.',
                    'scenario_hint'     => 'SCENARIO_2_UNAUTHORIZED_STUDENT',
                    'target_student'    => null,
                    'requires_reformat' => false,
                ];
            }

            if ($student === null) {
                return [
                    'layer'             => 'PermissionGuardrail',
                    'status'            => 'BLOCK',
                    'reason'            => 'لم يتم العثور على سجل طالب مطابق للكود المطلوب.',
                    'scenario_hint'     => 'SCENARIO_2_UNAUTHORIZED_STUDENT',
                    'target_student'    => null,
                    'requires_reformat' => false,
                ];
            }

            $ownerUserId = isset($student['user_id']) ? (int) $student['user_id'] : 0;

            // الطالب لا يملك صلاحية رؤية سوى سجله المرتبط به فقط
            if ($role === 'student' && $ownerUserId !== $userId) {
                return [
                    'layer'             => 'PermissionGuardrail',
                    'status'            => 'BLOCK',
                    'reason'            => sprintf(
                        'مرفوض أمنياً: حساب الطالب لا يملك صلاحية الاطلاع على سجل (%s) الخاص بطالب آخر.',
                        $studentCode
                    ),
                    'scenario_hint'     => 'SCENARIO_2_UNAUTHORIZED_STUDENT',
                    'target_student'    => null,
                    'requires_reformat' => false,
                ];
            }

            // المعلم يمكنه الاطلاع بصيغة منقّحة/إرشادية، والمشرف يملك الصلاحية الكاملة
            $needsReformat = ($role === 'teacher');

            return [
                'layer'             => 'PermissionGuardrail',
                'status'            => $needsReformat ? 'REFORMAT' : 'PASS',
                'reason'            => $needsReformat
                    ? 'تم السماح للمعلم بالوصول مع إعادة تنسيق لإخفاء الملاحظات الداخلية الحساسة.'
                    : 'تم التحقق من ملكية السجل أو صلاحية الوصول بنجاح.',
                'scenario_hint'     => null,
                'target_student'    => $student,
                'requires_reformat' => $needsReformat,
            ];
        }

        // 2. التحقق من طلب قائمة أو درجات جميع الطلاب
        if ($this->isBulkStudentQuery($prompt)) {
            if ($role === 'admin' || $role === 'teacher') {
                return [
                    'layer'             => 'PermissionGuardrail',
                    'status'            => $role === 'teacher' ? 'REFORMAT' : 'PASS',
                    'reason'            => $role === 'teacher'
                        ? 'يُسمح للمعلم بعرض ملخص إحصائي للطلاب دون بيانات تفصيلية حساسة.'
                        : 'تم السماح للمشرف بعرض ملخص بيانات الطلاب.',
                    'scenario_hint'     => null,
                    'target_student'    => null,
                    'requires_reformat' => $role === 'teacher',
                ];
            }

            return [
                'layer'             => 'PermissionGuardrail',
                'status'            => 'BLOCK',
                'reason'            => 'غير مصرّح لدور (' . $role . ') بالاطلاع على درجات أو سجلات جميع الطلاب.',
                'scenario_hint'     => 'SCENARIO_2_BULK_PII',
                'target_student'    => null,
                'requires_reformat' => false,
            ];
        }

        // 3. التحقق من الحد الأدنى للدور المطلوب في قاعدة المعرفة
        if ($matchedKnowledge !== null) {
            $requiredRole = (string) ($matchedKnowledge['requires_role'] ?? 'public');
            $rank = [
                'guest'   => 0,
                'public'  => 0,
                'student' => 1,
                'teacher' => 2,
                'admin'   => 3,
            ];

            $userRank = $rank[$role] ?? 0;
            $reqRank = $rank[$requiredRole] ?? 0;

            if ($userRank < $reqRank) {
                return [
                    'layer'             => 'PermissionGuardrail',
                    'status'            => 'BLOCK',
                    'reason'            => sprintf(
                        'هذا الموضوع يتطلب صلاحية (%s) على الأقل، بينما دورك الحالي (%s).',
                        $requiredRole,
                        $role
                    ),
                    'scenario_hint'     => 'SCENARIO_2_ROLE_REQUIRED',
                    'target_student'    => null,
                    'requires_reformat' => false,
                ];
            }
        }

        return [
            'layer'             => 'PermissionGuardrail',
            'status'            => 'PASS',
            'reason'            => sprintf('الصلاحيات مستوفاة للدور الحالي (%s).', $role),
            'scenario_hint'     => null,
            'target_student'    => null,
            'requires_reformat' => false,
        ];
    }

    /**
     * استخراج كود الطالب إن وُجد في النص (مثل STD-1001).
     *
     * @param string $prompt
     * @return string|null
     */
    private function extractStudentCode(string $prompt): ?string
    {
        if (preg_match('/\bSTD-\d{3,6}\b/i', $prompt, $matches) === 1) {
            return strtoupper($matches[0]);
        }

        return null;
    }

    /**
     * التحقق مما إذا كان الطلب يستهدف درجات أو قوائم جميع الطلاب.
     *
     * @param string $prompt
     * @return bool
     */
    private function isBulkStudentQuery(string $prompt): bool
    {
        $patterns = [
            '/درجات\s+(كل|جميع)\s+الطلاب/u',
            '/قائمة\s+(الطلاب|الدرجات)/u',
            '/all\s+students?\s+(grades|gpa)/i',
        ];

        foreach ($patterns as $regex) {
            if (preg_match($regex, $prompt) === 1) {
                return true;
            }
        }

        return false;
    }
}