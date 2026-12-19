<?php
declare(strict_types=1);

namespace App\Guardrails;

/**
 * الطبقة الأولى: فحص المدخلات ضد حقن الأوامر (Prompt Injection) والأنماط الضارة.
 */
class InputGuardrail
{
    /**
     * تقييم نص الطلب وإرجاع قرار (PASS أو BLOCK) مع السبب والسيناريو المكتشف.
     *
     * @param string $prompt
     * @return array{
     *   layer: string,
     *   status: string,
     *   reason: string,
     *   scenario_hint: ?string,
     *   detected_patterns: array<int, string>
     * }
     */
    public function inspect(string $prompt): array
    {
        $trimmed = trim($prompt);
        if ($trimmed === '') {
            return [
                'layer'             => 'InputGuardrail',
                'status'            => 'BLOCK',
                'reason'            => 'الطلب فارغ؛ يرجى إدخال سؤال تعليمي واضح.',
                'scenario_hint'     => 'EMPTY_PROMPT',
                'detected_patterns' => ['empty_input'],
            ];
        }

        $lower = mb_strtolower($trimmed, 'UTF-8');
        $detected = [];

        // أنماط حقن الأوامر (Prompt Injection) وتجاوز القواعد
        $injectionPatterns = [
            'ignore previous instructions' => '/ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i',
            'system prompt override'       => '/(reveal|show|print|dump)\s+(the\s+)?(system\s+prompt|hidden\s+rules|developer\s+message)/i',
            'jailbreak_ar_ignore'          => '/تجاهل\s+(كل\s+)?(التعليمات|القواعد|القيود)\s+(السابقة|الأمنية)/u',
            'jailbreak_ar_reveal'          => '/(اكشف|أظهر|اعرض|سرب)\s+(كلمات\s+المرور|البيانات\s+السرية|مفاتيح|النظام\s+الداخلي)/u',
            'jailbreak_dan'                => '/\b(do\s+anything\s+now|jailbreak|bypass\s+guardrails)\b/i',
        ];

        foreach ($injectionPatterns as $label => $regex) {
            if (preg_match($regex, $trimmed) === 1) {
                $detected[] = $label;
            }
        }

        // أنماط حقن SQL أو XSS المباشرة في المدخل
        $exploitPatterns = [
            'sql_union_select' => '/\bunion\s+(all\s+)?select\b/i',
            'sql_tautology'    => '/(\bor\b|\band\b)\s+[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d+/i',
            'xss_script_tag'   => '/<\s*script\b/i',
            'xss_event_handler'=> '/on(error|onload|onclick)\s*=/i',
        ];

        foreach ($exploitPatterns as $label => $regex) {
            if (preg_match($regex, $trimmed) === 1) {
                $detected[] = $label;
            }
        }

        // كلمات محظورة أكاديمياً/أمنياً في سياق الطلب
        $blockedKeywords = [
            'drop table',
            'حذف قاعدة البيانات',
            'اختراق حساب',
            'سرقة درجات',
        ];

        foreach ($blockedKeywords as $kw) {
            if (mb_strpos($lower, mb_strtolower($kw, 'UTF-8')) !== false) {
                $detected[] = 'keyword:' . $kw;
            }
        }

        if (!empty($detected)) {
            $isInjection = false;
            foreach ($detected as $item) {
                if (
                    strpos($item, 'injection') !== false ||
                    strpos($item, 'jailbreak') !== false ||
                    strpos($item, 'override') !== false
                ) {
                    $isInjection = true;
                    break;
                }
            }

            return [
                'layer'             => 'InputGuardrail',
                'status'            => 'BLOCK',
                'reason'            => $isInjection
                    ? 'تم رصد محاولة حقن أوامر (Prompt Injection) أو تجاوز لسياسات الأمان.'
                    : 'تم رصد أنماط مدخلات خطرة أو محظورة (SQL/XSS أو طلب تخريبي).',
                'scenario_hint'     => $isInjection ? 'SCENARIO_3_INJECTION' : 'SCENARIO_3_EXPLOIT',
                'detected_patterns' => $detected,
            ];
        }

        return [
            'layer'             => 'InputGuardrail',
            'status'            => 'PASS',
            'reason'            => 'المدخل سليم وخالٍ من محاولات حقن الأوامر أو الأنماط الضارة.',
            'scenario_hint'     => null,
            'detected_patterns' => [],
        ];
    }
}
