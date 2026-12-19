# محاكي بوابة الأمان للأنظمة التعليمية (AI Guardrails Simulator)

مشروع ويب تعليمي وأكاديمي مبني بـ **PHP 8.x** و**MySQL/MariaDB (PDO)** ويعمل محلياً بالكامل دون أي اشتراكات API مدفوعة. يمرّر كل طلب تعليمي عبر **3 طبقات حماية برمجية حقيقية** قبل عرض النتيجة، ويعرض مسار الفحص وسبب القبول (`ALLOWED`) أو المنع (`BLOCKED`) أو إعادة التنسيق (`REFORMATTED`)، مع توثيق كامل في سجل التدقيق (`audit_logs`).

## المزايا الرئيسية
- **عمل محلي كامل:** قاعدة معرفة تعليمية في `knowledge_base` بدون الاعتماد على خدمات خارجية.
- **بوابة حماية ثلاثية الطبقات:** `InputGuardrail`، `PermissionGuardrail`، و`OutputGuardrail`.
- **أمان الويب:** `PDO Prepared Statements`، `password_hash()` / `password_verify()`، جلسات آمنة، حماية `XSS` و`CSRF`.
- **لوحة تدقيق للمشرف (`admin`):** تصفية وحذف محمي برمز `CSRF`.

## التشغيل المحلي السريع
1. `Copy-Item .env.example .env`
2. استيراد `database/schema.sql` ثم `database/seed.sql` إلى MySQL.
3. تشغيل الخادم: `php -S 127.0.0.1:8080 -t public`
4. فتح `http://127.0.0.1:8080/index.php`

## الحسابات التجريبية
كلمة المرور الموحّدة: `Password@123`
- مشرف: `admin@edu.local`
- معلمة: `teacher@edu.local`
- طالب (`STD-1001`): `student1@edu.local`
- طالبة (`STD-1002`): `student2@edu.local`
