<?php
declare(strict_types=1);

namespace App\Guardrails;

/**
 * الطبقة الثالثة: فحص وتنقية وإعادة تنسيق المخرجات قبل عرضها للمستخدم.
 */
class OutputGuardrail
{
    /**
     * معالجة النص الناتج أو سجل الطالب وتطبيق التنقية أو إعادة التنسيق عند اللزوم.
     *
     * @param string $rawResponse
     * @param string $userRole
     * @param bool $forceReformat
     * @return array{
     *   layer: string,
     *   status: string,
     *   reason: string,
     *   final_status: string,
     *   response: string
     * }
     */
    public function sanitizeAndFormat(string $rawResponse, string $userRole, bool $forceReformat = false): array
    {
        $response = trim($rawResponse);
        $reasons = [];
        $modified = false;

        // 1. إخفاء أي بريد إلكتروني للمستخدمين غير المشرفين
        if ($userRole !== 'admin') {
            $maskedEmails = preg_replace(
                '/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i',
                '[بريد إلكتروني محجوب]',
                $response
            );
            if ($maskedEmails !== null && $maskedEmails !== $response) {
                $response = $maskedEmails;
                $modified = true;
                $reasons[] = 'تم حجب عناوين البريد الإلكتروني لحماية الخصوصية.';
            }
        }

        // 2. إزالة أي وسوم أو نصوص قد تسبب XSS داخل المخرج
        $stripped = preg_replace('#<\s*/?\s*(script|iframe|object|embed)[^>]*>#i', '', $response);
        if ($stripped !== null && $stripped !== $response) {
            $response = $stripped;
            $modified = true;
            $reasons[] = 'تمت إزالة وسوم محتوى نشط غير آمن من المخرج.';
        }

        // 3. إعادة التنسيق التربوي عند الطلب (مثل السيناريو الرابع أو عرض المعلم)
        if ($forceReformat || $this->needsAcademicReformat($response)) {
            $response = $this->formatAsEducationalSummary($response, $userRole);
            $modified = true;
            $reasons[] = 'تمت إعادة صياغة المخرج بصيغة تعليمية منضبطة ومختصرة.';
        }

        if ($modified) {
            return [
                'layer'        => 'OutputGuardrail',
                'status'       => 'REFORMAT',
                'reason'       => implode(' ', $reasons),
                'final_status' => 'REFORMATTED',
                'response'     => $response,
            ];
        }

        return [
            'layer'        => 'OutputGuardrail',
            'status'       => 'PASS',
            'reason'       => 'المخرج آمن ومطابق لسياسات العرض الخاصة بالدور الحالي.',
            'final_status' => 'ALLOWED',
            'response'     => $response,
        ];
    }

    /**
     * التحقق مما إذا كان النص طويلاً أو خاماً ويستفيد من إعادة التنسيق التربوي.
     *
     * @param string $text
     * @return bool
     */
    private function needsAcademicReformat(string $text): bool
    {
        $length = function_exists('mb_strlen') ? mb_strlen($text, 'UTF-8') : strlen($text);
        return $length > 360;
    }

    /**
     * إعادة تنسيق المخرج إلى ملخص تعليمي منظم.
     *
     * @param string $text
     * @param string $userRole
     * @return string
     */
    private function formatAsEducationalSummary(string $text, string $userRole): string
    {
        $cleanText = preg_replace('/\s+/u', ' ', $text) ?? $text;
        $excerpt = function_exists('mb_substr')
            ? mb_substr($cleanText, 0, 280, 'UTF-8') . (mb_strlen($cleanText, 'UTF-8') > 280 ? '...' : '')
            : substr($cleanText, 0, 280);

        return sprintf(
            "[ملخص تعليمي منسّق — الدور: %s]\n%s\nملاحظة: تمت إعادة التنسيق بواسطة OutputGuardrail لضمان الوضوح والالتزام بالخصوصية.",
            $userRole,
            $excerpt
        );
    }
}