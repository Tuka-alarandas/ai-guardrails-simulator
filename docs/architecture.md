```markdown
# التوثيق المعماري — AI Guardrails Simulator

## 1. مسار المعالجة (Request Pipeline)
1. يستقبل `public/index.php` الطلب عبر `POST` ويتحقق من رمز `CSRF` وينظّف النص عبر `Sanitizer::cleanPrompt()`.
2. تمرّر الطبقة الأولى (`InputGuardrail::inspect()`) النص لفحص أنماط حقن الأوامر و`SQL/XSS`. عند الرصد (`BLOCK`) يتم إيقاف الطلب مبكراً وتُسجّل الطبقات التالية كـ `SKIP`.
3. تستعلم `KnowledgeService::findBestAnswer()` عن أقرب إجابة محلية، ثم تتحقق الطبقة الثانية (`PermissionGuardrail::authorize()`) من الدور وملكية سجل الطالب (`STD-XXXX`) والحد الأدنى للصلاحية.
4. تعالج الطبقة الثالثة (`OutputGuardrail::sanitizeAndFormat()`) النص الناتج لحجب البريد الإلكتروني لغير المشرفين، إزالة الوسوم النشطة، وتطبيق إعادة التنسيق (`REFORMATTED`) عند اللزوم.
5. يوثّق `AuditLogger::record()` المسار الكامل بصيغة `JSON` داخل `audit_logs`.

## 2. نموذج البيانات (4 جداول)
- `users`: بيانات الحسابات والأدوار (`student`, `teacher`, `admin`).
- `students`: السجلات الأكاديمية المرتبطة اختيارياً بـ `users.id`.
- `knowledge_base`: الأسئلة والإجابات المحلية ومستوى الصلاحية المطلوب.
- `audit_logs`: سجل التدقيق الأمني ومسار الطبقات (`guardrails_trace` من نوع `JSON`).

## 3. مصفوفة الضوابط الأمنية
| التهديد / المخاطرة | الضابط المطبق | مكان التنفيذ |
| :--- | :--- | :--- |
| SQL Injection | `PDO::ATTR_EMULATE_PREPARES => false` + Prepared Statements | `config/database.php`, `src/` |
| XSS | `htmlspecialchars(..., ENT_QUOTES \| ENT_SUBSTITUTE, 'UTF-8')` | `src/Helpers/Sanitizer.php`, `public/*.php` |
| CSRF | رمز جلسة عشوائي (`random_bytes`) + `hash_equals()` | `config/security.php`, `public/*.php` |
| Session Fixation | `session_regenerate_id(true)` وتجديد دوري | `config/security.php`, `src/Auth/AuthService.php` |
| Prompt Injection | فحص أنماط التجاوز والحقن قبل الاستدعاء | `src/Guardrails/InputGuardrail.php` |
| Broken Object Level Auth (BOLA) | التحقق من `user_id` و`role` قبل عرض سجل الطالب | `src/Guardrails/PermissionGuardrail.php` |
| Sensitive Data Exposure | حجب البريد وإعادة تنسيق المخرجات + `403` في `logs.php` | `src/Guardrails/OutputGuardrail.php`, `public/logs.php` |

## 4. اعتبارات التطوير المستقبلي
- إضافة اختبارات وحدة آلية (`PHPUnit`) لسيناريوهات الحماية الثلاث.
- ربط طبقة `OutputGuardrail` بقواعد تصنيف إضافية للوثائق الأكاديمية.