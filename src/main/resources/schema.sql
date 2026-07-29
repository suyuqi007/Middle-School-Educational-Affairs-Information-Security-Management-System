-- =====================================================
-- 基于RBAC模型与数据加密的中学教务安全管理系统 - 建表脚本
-- 兼容 H2(MODE=MySQL) 与 MySQL 8.0
-- =====================================================

-- ---------- RBAC 五表 ----------
CREATE TABLE IF NOT EXISTS sys_user (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(64) NOT NULL UNIQUE,
    password VARCHAR(128) NOT NULL,           -- BCrypt 单向哈希
    display_name VARCHAR(64),
    enabled TINYINT DEFAULT 1,
    bound_student_id BIGINT,                  -- 学生/家长账号绑定的学生ID
    teacher_id BIGINT,                        -- 教师账号绑定的教师ID
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sys_role (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    role_code VARCHAR(64) NOT NULL UNIQUE,
    role_name VARCHAR(64) NOT NULL,
    data_scope VARCHAR(16) DEFAULT 'ALL'      -- ALL / CLASS / SELF
);

CREATE TABLE IF NOT EXISTS sys_permission (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    perm_code VARCHAR(64) NOT NULL UNIQUE,    -- 权限编码：模块:操作
    perm_name VARCHAR(64) NOT NULL,
    perm_type VARCHAR(16) DEFAULT 'API',      -- MENU / API
    method VARCHAR(16),                       -- 支持的HTTP方法
    path VARCHAR(128)                         -- 接口路径
);

CREATE TABLE IF NOT EXISTS sys_user_role (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    user_id BIGINT NOT NULL,
    role_id BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS sys_role_permission (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    role_id BIGINT NOT NULL,
    permission_id BIGINT NOT NULL
);

-- ---------- 业务表 ----------
CREATE TABLE IF NOT EXISTS student (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    student_no VARCHAR(32) NOT NULL UNIQUE,
    name VARCHAR(64) NOT NULL,
    class_name VARCHAR(64),
    grade VARCHAR(32),
    id_card_enc VARCHAR(256),                 -- AES-GCM 密文
    phone_enc VARCHAR(256),                   -- AES-GCM 密文
    parent_phone_enc VARCHAR(256),            -- AES-GCM 密文
    address_enc VARCHAR(512),                 -- AES-GCM 密文
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS teacher (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    teacher_no VARCHAR(32) NOT NULL UNIQUE,
    name VARCHAR(64) NOT NULL,
    subject VARCHAR(32),
    phone_enc VARCHAR(256),
    address_enc VARCHAR(512),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS teacher_class (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    teacher_id BIGINT NOT NULL,
    class_name VARCHAR(64) NOT NULL
);

CREATE TABLE IF NOT EXISTS course (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    course_code VARCHAR(32) NOT NULL UNIQUE,
    course_name VARCHAR(64) NOT NULL,
    teacher_name VARCHAR(64),
    grade VARCHAR(32),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS score (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    student_id BIGINT NOT NULL,
    course_name VARCHAR(64) NOT NULL,
    semester VARCHAR(32) NOT NULL,
    score_enc VARCHAR(256),                   -- 成绩 AES-GCM 密文
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ---------- 安全与审计表 ----------
CREATE TABLE IF NOT EXISTS login_log (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(64),
    success TINYINT,
    ip VARCHAR(64),
    user_agent VARCHAR(256),
    fail_reason VARCHAR(128),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_log (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(64),
    role_codes VARCHAR(256),                  -- 角色快照
    operation VARCHAR(128),
    request_path VARCHAR(256),
    request_method VARCHAR(16),
    ip VARCHAR(64),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ip_blacklist (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    ip VARCHAR(64) NOT NULL UNIQUE,
    reason VARCHAR(128),
    expires_at TIMESTAMP,                     -- NULL 表示永久封禁
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sensitive_grant (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(64) NOT NULL UNIQUE,     -- 被授权查看明文的账号
    granted_by VARCHAR(64),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
