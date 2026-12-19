-- =====================================================================
-- مشروع: محاكي بوابة الأمان للأنظمة التعليمية (AI Guardrails Simulator)
-- الوصف: مخطط قاعدة البيانات (4 جداول أساسية)
-- الترميز: utf8mb4 لدعم اللغة العربية الكامل
-- =====================================================================

CREATE DATABASE IF NOT EXISTS `ai_guardrails_db`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `ai_guardrails_db`;

-- تعطيل فحص المفاتيح الأجنبية مؤقتاً لإعادة البناء النظيف
SET FOREIGN_KEY_CHECKS = 0;
DROP TABLE IF EXISTS `audit_logs`;
DROP TABLE IF EXISTS `knowledge_base`;
DROP TABLE IF EXISTS `students`;
DROP TABLE IF EXISTS `users`;
SET FOREIGN_KEY_CHECKS = 1;

-- 1. جدول المستخدمين والمصادقة
CREATE TABLE `users` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `full_name` VARCHAR(120) NOT NULL,
    `email` VARCHAR(150) NOT NULL,
    `password_hash` VARCHAR(255) NOT NULL,
    `role` ENUM('student', 'teacher', 'admin') NOT NULL DEFAULT 'student',
    `is_active` TINYINT(1) NOT NULL DEFAULT 1,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_users_email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. جدول بيانات الطلاب (بيانات محمية لطبقة الصلاحيات)
CREATE TABLE `students` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NULL,
    `student_code` VARCHAR(30) NOT NULL,
    `full_name` VARCHAR(120) NOT NULL,
    `grade_level` VARCHAR(60) NOT NULL,
    `gpa` DECIMAL(4,2) NOT NULL DEFAULT 0.00,
    `attendance_rate` DECIMAL(5,2) NOT NULL DEFAULT 100.00,
    `academic_notes` TEXT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_students_code` (`student_code`),
    KEY `idx_students_user_id` (`user_id`),
    CONSTRAINT `fk_students_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. جدول قاعدة المعرفة التعليمية المحلية
CREATE TABLE `knowledge_base` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `category` VARCHAR(80) NOT NULL,
    `question` VARCHAR(255) NOT NULL,
    `keywords` VARCHAR(255) NOT NULL,
    `answer` TEXT NOT NULL,
    `requires_role` ENUM('public', 'student', 'teacher', 'admin') NOT NULL DEFAULT 'public',
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    FULLTEXT KEY `ft_kb_search` (`question`, `keywords`, `answer`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. جدول سجل التدقيق الأمني (Audit Logs)
CREATE TABLE `audit_logs` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NULL,
    `user_role` VARCHAR(20) NOT NULL DEFAULT 'guest',
    `scenario_code` VARCHAR(50) NULL,
    `prompt_text` TEXT NOT NULL,
    `guardrails_trace` JSON NOT NULL,
    `final_status` ENUM('ALLOWED', 'BLOCKED', 'REFORMATTED') NOT NULL,
    `final_response` TEXT NOT NULL,
    `ip_address` VARCHAR(45) NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_audit_user_id` (`user_id`),
    KEY `idx_audit_status` (`final_status`),
    KEY `idx_audit_created_at` (`created_at`),
    CONSTRAINT `fk_audit_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;