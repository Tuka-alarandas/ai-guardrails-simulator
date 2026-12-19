# التوثيق المعماري — AI Guardrails Simulator

## 1. مسار المعالجة
1. استقبال `POST` في `public/index.php` والتحقق من `CSRF` وتنظيف النص عبر `Sanitizer::cleanPrompt()`.
2. `InputGuardrail::inspect()` لكشف حقن الأوامر و`SQL/XSS`.
3. `KnowledgeService::findBestAnswer()` ثم `PermissionGuardrail::authorize()` للتحقق من الدور وملكية السجل.
4. `OutputGuardrail::sanitizeAndFormat()` لحجب البريد وإعادة التنسيق عند اللزوم.
5. `AuditLogger::record()` لتوثيق المسار بصيغة `JSON` في `audit_logs`.

## 2. الجداول الأربعة
- `users`
- `students`
- `knowledge_base`
- `audit_logs`
