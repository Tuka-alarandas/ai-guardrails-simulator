<?php
declare(strict_types=1);

namespace App\Helpers;

/**
 * فئة مساعدة لتنظيف المدخلات وترميز المخرجات بأمان ضد XSS.
 */
class Sanitizer
{
    /**
     * ترميز النص لعرضه داخل HTML بأمان.
     *
     * @param string|null $value
     * @return string
     */
    public static function escape(?string $value): string
    {
        if ($value === null) {
            return '';
        }

        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /**
     * تنظيف نص المدخل من المحارف التحكمية وإزالة الفراغات الزائدة مع الحفاظ على العربية.
     *
     * @param string|null $input
     * @param int $maxLength
     * @return string
     */
    public static function cleanPrompt(?string $input, int $maxLength = 1500): string
    {
        if ($input === null) {
            return '';
        }

        // إزالة المحارف غير القابلة للطباعة باستثناء الأسطر الجديدة والجدولة
        $cleaned = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $input);
        $cleaned = trim((string) $cleaned);

        if (function_exists('mb_substr') && function_exists('mb_strlen')) {
            if (mb_strlen($cleaned, 'UTF-8') > $maxLength) {
                $cleaned = mb_substr($cleaned, 0, $maxLength, 'UTF-8');
            }
        } elseif (strlen($cleaned) > $maxLength) {
            $cleaned = substr($cleaned, 0, $maxLength);
        }

        return $cleaned;
    }

    /**
     * تنظيف البريد الإلكتروني.
     *
     * @param string|null $email
     * @return string
     */
    public static function cleanEmail(?string $email): string
    {
        if ($email === null) {
            return '';
        }

        $trimmed = strtolower(trim($email));
        $filtered = filter_var($trimmed, FILTER_SANITIZE_EMAIL);

        return is_string($filtered) ? $filtered : '';
    }
}