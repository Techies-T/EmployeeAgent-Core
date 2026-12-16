-- ============================================================================
-- 001_zta_foundation.sql
-- EA-Core ZTA 基盤: 拡張機能・NOLOGIN 所有者ロール・NOBYPASSRLS ランタイムロール・
--                  tenants / workspaces / users 拡張
-- 前提: PostgreSQL 15+ (推奨: PostgreSQL 16)
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- DB-4 (B1): TEMP テーブルによる search_path 乗っ取り遮断のため PUBLIC から TEMP 権限を剥奪
DO $$
BEGIN
    EXECUTE format('REVOKE TEMP ON DATABASE %I FROM PUBLIC', current_database());
END $$;

-- 1. NOLOGIN 所有者ロール（テーブル・DEFINER 関数専用、ランタイム接続不可）
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ea_pdp_owner') THEN
        CREATE ROLE ea_pdp_owner NOLOGIN NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ea_auth_owner') THEN
        CREATE ROLE ea_auth_owner NOLOGIN NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ea_audit_owner') THEN
        CREATE ROLE ea_audit_owner NOLOGIN NOBYPASSRLS;
    END IF;
END $$;

-- 2. NOBYPASSRLS 最小権限ランタイムロール群（第5〜7章統一）
-- ※本番環境では外部シークレット管理（AWS Secrets Manager 等）でパスワードをローテーションすること
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ea_app_role') THEN
        CREATE ROLE ea_app_role LOGIN NOBYPASSRLS PASSWORD 'ea_app_role_dev_pw';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ea_pdp_evaluator') THEN
        CREATE ROLE ea_pdp_evaluator LOGIN NOBYPASSRLS PASSWORD 'ea_pdp_evaluator_dev_pw';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ea_pdp_mcp_writer') THEN
        CREATE ROLE ea_pdp_mcp_writer LOGIN NOBYPASSRLS PASSWORD 'ea_pdp_mcp_writer_dev_pw';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ea_pdp_know_writer') THEN
        CREATE ROLE ea_pdp_know_writer LOGIN NOBYPASSRLS PASSWORD 'ea_pdp_know_writer_dev_pw';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ea_pdp_control_writer') THEN
        CREATE ROLE ea_pdp_control_writer LOGIN NOBYPASSRLS PASSWORD 'ea_pdp_control_writer_dev_pw';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ea_audit_reader') THEN
        CREATE ROLE ea_audit_reader LOGIN NOBYPASSRLS PASSWORD 'ea_audit_reader_dev_pw';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ea_auth_scheduler') THEN
        CREATE ROLE ea_auth_scheduler LOGIN NOBYPASSRLS PASSWORD 'ea_auth_scheduler_dev_pw';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ea_audit_scheduler') THEN
        CREATE ROLE ea_audit_scheduler LOGIN NOBYPASSRLS PASSWORD 'ea_audit_scheduler_dev_pw';
    END IF;
END $$;

GRANT USAGE ON SCHEMA public TO
    ea_pdp_owner, ea_auth_owner, ea_audit_owner,
    ea_app_role, ea_pdp_evaluator, ea_pdp_mcp_writer, ea_pdp_know_writer,
    ea_pdp_control_writer, ea_audit_reader, ea_auth_scheduler, ea_audit_scheduler;

-- 3. テナントマスタ（Solo / Enterprise Strict 運用モード管理）
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug            TEXT UNIQUE NOT NULL,
    name            TEXT NOT NULL,
    operation_mode  VARCHAR(32) NOT NULL DEFAULT 'solo'
                    CHECK (operation_mode IN ('solo', 'enterprise_strict')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE tenants OWNER TO ea_pdp_owner;

REVOKE ALL ON TABLE tenants FROM PUBLIC;
GRANT SELECT ON TABLE tenants TO
    ea_pdp_owner, ea_auth_owner, ea_audit_owner,
    ea_app_role, ea_pdp_evaluator, ea_pdp_mcp_writer, ea_pdp_know_writer,
    ea_pdp_control_writer, ea_audit_reader, ea_auth_scheduler, ea_audit_scheduler;
-- M-20: operation_mode の直接 UPDATE を runtime ロールから剥奪（SECURITY DEFINER 関数経由のみ許可）
GRANT INSERT, UPDATE (name, updated_at) ON TABLE tenants TO ea_pdp_control_writer;
GRANT INSERT (tenant_id, slug, name) ON TABLE tenants TO ea_app_role;

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenants_owner_ops ON tenants;
CREATE POLICY tenants_owner_ops ON tenants
    FOR ALL TO ea_pdp_owner, ea_auth_owner, ea_audit_owner USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS tenants_runtime_select ON tenants;
CREATE POLICY tenants_runtime_select ON tenants
    FOR SELECT TO ea_app_role, ea_pdp_evaluator, ea_pdp_mcp_writer, ea_pdp_know_writer,
                  ea_pdp_control_writer, ea_audit_reader, ea_auth_scheduler, ea_audit_scheduler
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
    );

DROP POLICY IF EXISTS tenants_control_write ON tenants;
CREATE POLICY tenants_control_write ON tenants
    FOR UPDATE TO ea_pdp_control_writer
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

INSERT INTO tenants (tenant_id, slug, name, operation_mode)
VALUES ('00000000-0000-4000-8000-000000000001'::UUID, 'default', 'Default Tenant', 'solo')
ON CONFLICT (tenant_id) DO NOTHING;

-- 4. ワークスペースマスタ（特定ワークスペース依存設定の分離境界）
CREATE TABLE IF NOT EXISTS workspaces (
    workspace_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id),
    slug            TEXT NOT NULL,
    name            TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, slug)
);
ALTER TABLE workspaces OWNER TO ea_pdp_owner;

REVOKE ALL ON TABLE workspaces FROM PUBLIC;
GRANT SELECT ON TABLE workspaces TO
    ea_pdp_owner, ea_auth_owner, ea_audit_owner,
    ea_app_role, ea_pdp_evaluator, ea_pdp_mcp_writer, ea_pdp_know_writer,
    ea_pdp_control_writer, ea_audit_reader;
GRANT INSERT, UPDATE (name, updated_at) ON TABLE workspaces TO ea_pdp_control_writer, ea_app_role;

INSERT INTO workspaces (workspace_id, tenant_id, slug, name)
VALUES (
    '00000000-0000-4000-8000-000000000101'::UUID,
    '00000000-0000-4000-8000-000000000001'::UUID,
    'default',
    'Default Workspace'
)
ON CONFLICT (workspace_id) DO NOTHING;

-- 5. users テーブル（既存互換 + ZTA UUID / テナント / ステータス / Permission Boundary 拡張）
CREATE TABLE IF NOT EXISTS users (
    id                       SERIAL PRIMARY KEY,
    user_uuid                UUID UNIQUE NOT NULL DEFAULT gen_random_uuid(),
    tenant_id                UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000001'::UUID
                             REFERENCES tenants(tenant_id),
    google_id                TEXT UNIQUE,
    email                    TEXT,
    name                     TEXT,
    avatar_url               TEXT,
    access_token             TEXT,
    refresh_token            TEXT,
    last_deep_research_at    TIMESTAMP,
    deep_research_date       TEXT,
    deep_research_count      INTEGER DEFAULT 0,
    role                     TEXT DEFAULT 'user',
    status                   VARCHAR(24) NOT NULL DEFAULT 'ACTIVE'
                             CHECK (status IN ('ACTIVE', 'DISABLED', 'OFFBOARDED', 'SUSPENDED')),
    permission_boundary      VARCHAR(64) NOT NULL DEFAULT 'standard-user-boundary',
    is_standing_admin        BOOLEAN NOT NULL DEFAULT false,
    deep_research_enabled    INTEGER DEFAULT 0,
    token_expiry             INTEGER,
    current_room             TEXT DEFAULT 'open-space',
    status_text              TEXT DEFAULT 'Active',
    is_remote                INTEGER DEFAULT 0,
    assistant_work_start     TEXT DEFAULT '09:00',
    assistant_work_end       TEXT DEFAULT '17:30',
    assistant_break_start    TEXT DEFAULT '12:00',
    assistant_break_end      TEXT DEFAULT '13:00',
    assistant_meeting_buffer INTEGER DEFAULT 30,
    assistant_prompt         TEXT,
    native_language          TEXT DEFAULT 'ja',
    last_active_at           TEXT,
    created_at               TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS user_uuid UUID DEFAULT gen_random_uuid();
UPDATE users SET user_uuid = gen_random_uuid() WHERE user_uuid IS NULL;
ALTER TABLE users ALTER COLUMN user_uuid SET NOT NULL;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'uq_users_user_uuid') THEN
        ALTER TABLE users ADD CONSTRAINT uq_users_user_uuid UNIQUE (user_uuid);
    END IF;
END $$;

ALTER TABLE users ADD COLUMN IF NOT EXISTS tenant_id UUID DEFAULT '00000000-0000-4000-8000-000000000001'::UUID;
UPDATE users SET tenant_id = '00000000-0000-4000-8000-000000000001'::UUID WHERE tenant_id IS NULL;
ALTER TABLE users ALTER COLUMN tenant_id SET NOT NULL;

ALTER TABLE users ADD COLUMN IF NOT EXISTS status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE';
ALTER TABLE users ADD COLUMN IF NOT EXISTS permission_boundary VARCHAR(64) NOT NULL DEFAULT 'standard-user-boundary';
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_standing_admin BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE users OWNER TO ea_pdp_owner;
REVOKE ALL ON TABLE users FROM PUBLIC;
-- M-20: runtime ロールから role / is_standing_admin / permission_boundary / tenant_id / status の直接 UPDATE 権限を剥奪
GRANT SELECT, INSERT ON TABLE users TO ea_app_role, ea_pdp_control_writer;
GRANT UPDATE (
    name, avatar_url, access_token, refresh_token,
    last_deep_research_at, deep_research_date, deep_research_count,
    deep_research_enabled, token_expiry, current_room, status_text, is_remote,
    assistant_work_start, assistant_work_end, assistant_break_start,
    assistant_break_end, assistant_meeting_buffer, assistant_prompt,
    native_language, last_active_at
) ON TABLE users TO ea_app_role, ea_pdp_control_writer;
GRANT SELECT ON TABLE users TO ea_pdp_owner, ea_auth_owner, ea_audit_owner, ea_pdp_evaluator, ea_audit_reader;
GRANT USAGE, SELECT ON SEQUENCE users_id_seq TO ea_app_role, ea_pdp_control_writer;

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS users_owner_ops ON users;
CREATE POLICY users_owner_ops ON users
    FOR ALL TO ea_pdp_owner, ea_auth_owner, ea_audit_owner USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS users_tenant_select ON users;
CREATE POLICY users_tenant_select ON users
    FOR SELECT TO ea_app_role, ea_pdp_control_writer, ea_pdp_evaluator, ea_audit_reader
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
    );

DROP POLICY IF EXISTS users_tenant_insert ON users;
CREATE POLICY users_tenant_insert ON users
    FOR INSERT TO ea_app_role, ea_pdp_control_writer
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND role = 'user'
        AND is_standing_admin = false
        AND permission_boundary = 'standard-user-boundary'
    );

DROP POLICY IF EXISTS users_tenant_update ON users;
CREATE POLICY users_tenant_update ON users
    FOR UPDATE TO ea_app_role, ea_pdp_control_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
    );
