-- ============================================================================
-- 003_iam_and_pdp.sql
-- 第5章 ZTA 最小権限・Change Role・JIT リース・PDP 多層防御（FORCE RLS・自動履歴）
-- 前提: 001_zta_foundation.sql, 002_passkey_and_sessions.sql 実行済み（PostgreSQL 15+）
-- ============================================================================

-- 0. 拡張可能ドメインマスタ（将来 plugin / workspace 等を無改修追加可能）
CREATE TABLE IF NOT EXISTS pdp_domains (
    domain_key   VARCHAR(32) PRIMARY KEY,
    scope_type   VARCHAR(16) NOT NULL CHECK (scope_type IN ('tenant', 'workspace')),
    description  TEXT NOT NULL
);
ALTER TABLE pdp_domains OWNER TO ea_pdp_owner;
REVOKE ALL ON TABLE pdp_domains FROM PUBLIC;
GRANT SELECT ON TABLE pdp_domains TO
    ea_pdp_owner, ea_auth_owner, ea_app_role, ea_pdp_evaluator,
    ea_pdp_mcp_writer, ea_pdp_know_writer, ea_pdp_control_writer;

INSERT INTO pdp_domains (domain_key, scope_type, description) VALUES
    ('mcp', 'workspace', 'MCPサーバー接続・ツール権限ポリシー'),
    ('knowledge', 'workspace', 'ナレッジベース・RAG閲覧スコープポリシー'),
    ('iam', 'tenant', 'IAMロール・権限境界統制ポリシー'),
    ('system', 'tenant', 'テナント全体システム統制ポリシー')
ON CONFLICT (domain_key) DO NOTHING;

-- 1. Permission Boundary マスタ
CREATE TABLE IF NOT EXISTS permission_boundaries (
    boundary_id          VARCHAR(64) PRIMARY KEY,
    description          TEXT NOT NULL,
    allowed_roles        TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    denied_actions       TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE permission_boundaries OWNER TO ea_pdp_owner;
REVOKE ALL ON TABLE permission_boundaries FROM PUBLIC;
GRANT SELECT ON TABLE permission_boundaries TO
    ea_pdp_owner, ea_app_role, ea_pdp_evaluator, ea_pdp_control_writer;
GRANT INSERT, UPDATE ON TABLE permission_boundaries TO ea_pdp_control_writer;

INSERT INTO permission_boundaries (boundary_id, description, allowed_roles, denied_actions) VALUES
    ('standard-user-boundary', '一般ユーザー上限（管理系・PDP・Break-Glass 全面拒否）',
        ARRAY['user']::TEXT[], ARRAY['iam:*', 'pdp:*', 'audit:admin:*', 'breakglass:*']::TEXT[]),
    ('domain-admin-boundary', '実務ドメイン Admin 上限（mcp / knowledge 管理＋JIT 編集）',
        ARRAY['user', 'mcp-admin', 'mcp-pdp-editor', 'knowledge-admin', 'knowledge-pdp-editor']::TEXT[],
        ARRAY['iam:*', 'breakglass:*']::TEXT[]),
    ('control-admin-boundary', '統制系管理者上限（IAM / PDP / Audit 統制ロール）',
        ARRAY['user', 'iam-admin', 'pdp-admin', 'audit-admin', 'mcp-admin', 'mcp-pdp-editor', 'knowledge-admin', 'knowledge-pdp-editor']::TEXT[],
        ARRAY['breakglass:*']::TEXT[]),
    ('breakglass-boundary', '緊急 Break-Glass 上限（全統制・緊急復旧）',
        ARRAY['user', 'root-breakglass', 'iam-admin', 'pdp-admin', 'audit-admin', 'mcp-admin', 'mcp-pdp-editor', 'knowledge-admin', 'knowledge-pdp-editor']::TEXT[],
        ARRAY[]::TEXT[])
ON CONFLICT (boundary_id) DO NOTHING;

-- 2. JIT 承認待ち申請テーブル
CREATE TABLE IF NOT EXISTS jit_requests (
    request_id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id              UUID NOT NULL REFERENCES tenants(tenant_id),
    workspace_id           UUID NULL,
    requested_by           UUID NOT NULL,
    grantee_user_id        UUID NOT NULL,
    target_role            VARCHAR(64) NOT NULL,
    domain                 VARCHAR(32) NOT NULL REFERENCES pdp_domains(domain_key),
    requested_ttl_minutes  INTEGER NOT NULL CHECK (requested_ttl_minutes BETWEEN 5 AND 120),
    reason                 TEXT NOT NULL CHECK (char_length(btrim(reason)) >= 10),
    status                 VARCHAR(16) NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')),
    decided_by             UUID NULL,
    decided_at             TIMESTAMPTZ NULL,
    decision_comment       TEXT NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_req_workspace_scope CHECK (
        (domain NOT IN ('iam', 'system') AND workspace_id IS NOT NULL)
        OR (domain IN ('iam', 'system'))
    )
);
ALTER TABLE jit_requests OWNER TO ea_pdp_owner;

-- 3. JIT リース管理テーブル（REQUEST / PUSH 分岐で自己承認・自分宛プッシュ付与を完全禁止）
CREATE TABLE IF NOT EXISTS jit_leases (
    lease_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id       UUID NULL REFERENCES jit_requests(request_id),
    tenant_id        UUID NOT NULL REFERENCES tenants(tenant_id),
    workspace_id     UUID NULL,
    grantee_user_id  UUID NOT NULL,
    target_role      VARCHAR(64) NOT NULL,
    domain           VARCHAR(32) NOT NULL REFERENCES pdp_domains(domain_key),
    grant_type       VARCHAR(16) NOT NULL CHECK (grant_type IN ('REQUEST', 'PUSH')),
    requested_by     UUID NOT NULL,
    approved_by      UUID NOT NULL,
    approval_method  VARCHAR(32) NOT NULL CHECK (approval_method IN ('peer_approval', 'self_reauth', 'push_grant')),
    operation_mode   VARCHAR(32) NOT NULL CHECK (operation_mode IN ('solo', 'enterprise_strict')),
    reason           TEXT NOT NULL CHECK (char_length(btrim(reason)) >= 10),
    status           VARCHAR(16) NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED')),
    issued_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at       TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ NULL,
    CONSTRAINT chk_ttl_bounds CHECK (expires_at > issued_at AND expires_at <= issued_at + INTERVAL '2 hours'),
    CONSTRAINT chk_no_self_approval_strict CHECK (
        (operation_mode = 'solo' AND approval_method = 'self_reauth' AND approved_by = grantee_user_id)
        OR (
            operation_mode = 'enterprise_strict'
            AND (
                (grant_type = 'REQUEST' AND approval_method = 'peer_approval' AND request_id IS NOT NULL
                    AND approved_by <> requested_by AND approved_by <> grantee_user_id)
                OR (grant_type = 'PUSH' AND approval_method = 'push_grant' AND request_id IS NULL
                    AND approved_by <> grantee_user_id)
            )
        )
    ),
    CONSTRAINT chk_workspace_required_for_domain CHECK (
        (domain NOT IN ('iam', 'system') AND workspace_id IS NOT NULL)
        OR (domain IN ('iam', 'system'))
    )
);
ALTER TABLE jit_leases OWNER TO ea_pdp_owner;

-- 3a. BEFORE INSERT トリガー: tenants.operation_mode 強制照合 ＆ REQUEST 型承認済み照合
CREATE OR REPLACE FUNCTION enforce_jit_lease_mode()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_actual_mode VARCHAR(32);
    v_req         jit_requests%ROWTYPE;
BEGIN
    SELECT operation_mode INTO v_actual_mode
    FROM tenants
    WHERE tenant_id = NEW.tenant_id;

    IF v_actual_mode IS NULL THEN
        RAISE EXCEPTION 'Unknown tenant_id in jit_leases' USING ERRCODE = '23503';
    END IF;

    IF NEW.operation_mode <> v_actual_mode THEN
        RAISE EXCEPTION 'operation_mode mismatch: tenant is in % mode', v_actual_mode
            USING ERRCODE = '42501';
    END IF;

    IF v_actual_mode = 'enterprise_strict' AND NEW.grant_type = 'REQUEST' THEN
        SELECT * INTO v_req FROM jit_requests WHERE request_id = NEW.request_id;
        IF NOT FOUND OR v_req.status <> 'APPROVED' THEN
            RAISE EXCEPTION 'REQUEST lease requires an APPROVED jit_requests row' USING ERRCODE = '42501';
        END IF;
        IF v_req.decided_by IS DISTINCT FROM NEW.approved_by
           OR v_req.tenant_id IS DISTINCT FROM NEW.tenant_id
           OR v_req.workspace_id IS DISTINCT FROM NEW.workspace_id
           OR v_req.requested_by IS DISTINCT FROM NEW.requested_by
           OR v_req.grantee_user_id IS DISTINCT FROM NEW.grantee_user_id
           OR v_req.target_role IS DISTINCT FROM NEW.target_role
           OR v_req.domain IS DISTINCT FROM NEW.domain THEN
            RAISE EXCEPTION 'jit_leases attributes do not match approved jit_requests' USING ERRCODE = '42501';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION enforce_jit_lease_mode() OWNER TO ea_pdp_owner;

DROP TRIGGER IF EXISTS trg_jit_leases_enforce_mode ON jit_leases;
CREATE TRIGGER trg_jit_leases_enforce_mode
    BEFORE INSERT ON jit_leases
    FOR EACH ROW EXECUTE FUNCTION enforce_jit_lease_mode();

-- 3b. BEFORE UPDATE / DELETE / TRUNCATE 不変トリガー
CREATE OR REPLACE FUNCTION enforce_jit_lease_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'jit_leases is immutable; % is prohibited', TG_OP USING ERRCODE = '42501';
    END IF;

    IF OLD.status <> 'ACTIVE' OR NEW.status NOT IN ('REVOKED', 'EXPIRED') THEN
        RAISE EXCEPTION 'Invalid jit_leases status transition: % -> %', OLD.status, NEW.status
            USING ERRCODE = '42501';
    END IF;

    IF (NEW.lease_id, NEW.request_id, NEW.tenant_id, NEW.workspace_id, NEW.grantee_user_id,
        NEW.target_role, NEW.domain, NEW.grant_type, NEW.requested_by, NEW.approved_by,
        NEW.approval_method, NEW.operation_mode, NEW.reason, NEW.issued_at, NEW.expires_at)
       IS DISTINCT FROM
       (OLD.lease_id, OLD.request_id, OLD.tenant_id, OLD.workspace_id, OLD.grantee_user_id,
        OLD.target_role, OLD.domain, OLD.grant_type, OLD.requested_by, OLD.approved_by,
        OLD.approval_method, OLD.operation_mode, OLD.reason, OLD.issued_at, OLD.expires_at) THEN
        RAISE EXCEPTION 'Only status and revoked_at may be updated on jit_leases' USING ERRCODE = '42501';
    END IF;

    IF NEW.status = 'REVOKED' AND NEW.revoked_at IS NULL THEN
        NEW.revoked_at := NOW();
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION enforce_jit_lease_immutability() OWNER TO ea_pdp_owner;

DROP TRIGGER IF EXISTS trg_jit_leases_immutable_upd ON jit_leases;
CREATE TRIGGER trg_jit_leases_immutable_upd
    BEFORE UPDATE ON jit_leases
    FOR EACH ROW EXECUTE FUNCTION enforce_jit_lease_immutability();

DROP TRIGGER IF EXISTS trg_jit_leases_no_del ON jit_leases;
CREATE TRIGGER trg_jit_leases_no_del
    BEFORE DELETE ON jit_leases
    FOR EACH ROW EXECUTE FUNCTION enforce_jit_lease_immutability();

DROP TRIGGER IF EXISTS trg_jit_leases_no_trunc ON jit_leases;
CREATE TRIGGER trg_jit_leases_no_trunc
    BEFORE TRUNCATE ON jit_leases
    FOR EACH STATEMENT EXECUTE FUNCTION enforce_jit_lease_immutability();

-- 3c. jit_requests / jit_leases の権限分離 ＆ FORCE RLS
REVOKE ALL ON TABLE jit_requests, jit_leases FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE jit_requests TO ea_app_role;
GRANT SELECT, INSERT, UPDATE ON TABLE jit_requests TO ea_pdp_control_writer;
GRANT SELECT ON TABLE jit_leases TO ea_app_role, ea_pdp_evaluator, ea_pdp_mcp_writer, ea_pdp_know_writer;
GRANT SELECT, INSERT, UPDATE (status, revoked_at) ON TABLE jit_leases TO ea_pdp_control_writer;

ALTER TABLE jit_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE jit_requests FORCE ROW LEVEL SECURITY;
ALTER TABLE jit_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE jit_leases FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS jit_requests_owner_read ON jit_requests;
CREATE POLICY jit_requests_owner_read ON jit_requests
    FOR SELECT TO ea_pdp_owner USING (true);

DROP POLICY IF EXISTS jit_requests_app_select ON jit_requests;
CREATE POLICY jit_requests_app_select ON jit_requests
    FOR SELECT TO ea_app_role
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            requested_by = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
            OR grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        )
    );

DROP POLICY IF EXISTS jit_requests_app_insert ON jit_requests;
CREATE POLICY jit_requests_app_insert ON jit_requests
    FOR INSERT TO ea_app_role
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND requested_by = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        AND status = 'PENDING'
        AND decided_by IS NULL
        AND decided_at IS NULL
    );

DROP POLICY IF EXISTS jit_requests_control_manage ON jit_requests;
CREATE POLICY jit_requests_control_manage ON jit_requests
    FOR ALL TO ea_pdp_control_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND current_setting('app.current_assumed_role', true) IN ('pdp-admin', 'root-breakglass')
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND current_setting('app.current_assumed_role', true) IN ('pdp-admin', 'root-breakglass')
        AND (
            status <> 'APPROVED'
            OR (
                decided_by = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
                AND decided_by <> requested_by
                AND decided_by <> grantee_user_id
            )
        )
    );

DROP POLICY IF EXISTS jit_leases_tenant_isolation ON jit_leases;
CREATE POLICY jit_leases_tenant_isolation ON jit_leases
    FOR SELECT TO ea_app_role, ea_pdp_evaluator, ea_pdp_mcp_writer, ea_pdp_know_writer, ea_pdp_control_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            current_setting('app.current_assumed_role', true) IN ('pdp-admin', 'audit-admin', 'root-breakglass')
            OR grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        )
    );

DROP POLICY IF EXISTS jit_leases_control_write ON jit_leases;
CREATE POLICY jit_leases_control_write ON jit_leases
    FOR ALL TO ea_pdp_control_writer
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

DROP POLICY IF EXISTS jit_leases_owner_ops ON jit_leases;
CREATE POLICY jit_leases_owner_ops ON jit_leases
    FOR ALL TO ea_pdp_owner USING (true) WITH CHECK (true);

-- 4. IAM assumeable_roles 割り当てテーブル ＆ TC-07 自己昇格・4-eyes 統制系付与ガードトリガー
CREATE TABLE IF NOT EXISTS user_assumeable_roles (
    assignment_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id),
    user_id             UUID NOT NULL,
    role_id             VARCHAR(64) NOT NULL,
    assigned_by         UUID NOT NULL,
    second_approved_by  UUID NULL,
    effective_after     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, user_id, role_id)
);
ALTER TABLE user_assumeable_roles OWNER TO ea_pdp_owner;
REVOKE ALL ON TABLE user_assumeable_roles FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE user_assumeable_roles TO ea_app_role, ea_pdp_control_writer;
GRANT SELECT ON TABLE user_assumeable_roles TO ea_auth_owner, ea_pdp_evaluator;

ALTER TABLE user_assumeable_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_assumeable_roles FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS user_assumeable_roles_owner_read ON user_assumeable_roles;
CREATE POLICY user_assumeable_roles_owner_read ON user_assumeable_roles
    FOR SELECT TO ea_pdp_owner USING (true);

DROP POLICY IF EXISTS user_assumeable_roles_auth_owner_read ON user_assumeable_roles;
CREATE POLICY user_assumeable_roles_auth_owner_read ON user_assumeable_roles
    FOR SELECT TO ea_auth_owner USING (true);

CREATE OR REPLACE FUNCTION enforce_iam_sod_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_actor        UUID := NULLIF(current_setting('app.current_actor_id', true), '')::UUID;
    v_actual_mode  VARCHAR(32);
    v_consumed_id  UUID;
BEGIN
    IF v_actor IS NULL OR NEW.assigned_by <> v_actor THEN
        RAISE EXCEPTION 'assigned_by must match authenticated actor_id' USING ERRCODE = '42501';
    END IF;

    IF NEW.user_id = v_actor THEN
        RAISE EXCEPTION 'SoD violation: self role assignment is prohibited' USING ERRCODE = '42501';
    END IF;

    SELECT operation_mode INTO v_actual_mode FROM public.tenants WHERE tenant_id = NEW.tenant_id;
    IF v_actual_mode = 'enterprise_strict'
       AND NEW.role_id IN ('pdp-admin', 'iam-admin', 'audit-admin', 'root-breakglass') THEN
        IF NEW.second_approved_by IS NULL
           OR NEW.second_approved_by = v_actor
           OR NEW.second_approved_by = NEW.user_id THEN
            RAISE EXCEPTION 'SoD violation: control role assignment requires 4-eyes second approval'
                USING ERRCODE = '42501';
        END IF;
        -- DB-3: Atomically consume a fresh APPROVED (unexpired) 4-eyes approval record (no reuse of CONSUMED/expired)
        UPDATE public.approval_requests ar
           SET status = 'CONSUMED',
               consumed_at = NOW()
         WHERE ar.approval_id = (
             SELECT ar2.approval_id
               FROM public.approval_requests ar2
              WHERE ar2.tenant_id = NEW.tenant_id
                AND ar2.intent = 'iam_control_assign'
                AND ar2.target_id = (NEW.user_id::TEXT || ':' || NEW.role_id)
                AND ar2.requested_by = v_actor
                AND ar2.approved_by = NEW.second_approved_by
                AND ar2.status = 'APPROVED'
                AND ar2.expires_at > NOW()
              ORDER BY ar2.created_at DESC
              LIMIT 1
              FOR UPDATE
         )
        RETURNING ar.approval_id INTO v_consumed_id;

        IF v_consumed_id IS NULL THEN
            RAISE EXCEPTION 'SoD violation: fresh APPROVED approval_requests record is required for 4-eyes control role assignment'
                USING ERRCODE = '42501';
        END IF;
        IF NEW.effective_after < NOW() + INTERVAL '15 minutes' THEN
            RAISE EXCEPTION 'SoD violation: control role assignment requires 15-minute cooldown'
                USING ERRCODE = '42501';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION enforce_iam_sod_guard() OWNER TO ea_pdp_owner;

DROP TRIGGER IF EXISTS trg_user_assumeable_roles_sod ON user_assumeable_roles;
CREATE TRIGGER trg_user_assumeable_roles_sod
    BEFORE INSERT OR UPDATE ON user_assumeable_roles
    FOR EACH ROW EXECUTE FUNCTION enforce_iam_sod_guard();

DROP POLICY IF EXISTS user_assumeable_roles_select ON user_assumeable_roles;
CREATE POLICY user_assumeable_roles_select ON user_assumeable_roles
    FOR SELECT TO ea_app_role, ea_pdp_control_writer, ea_pdp_evaluator
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            current_setting('app.current_assumed_role', true) IN ('iam-admin', 'pdp-admin', 'audit-admin', 'root-breakglass')
            OR user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        )
    );

DROP POLICY IF EXISTS user_assumeable_roles_iam_write ON user_assumeable_roles;
CREATE POLICY user_assumeable_roles_iam_write ON user_assumeable_roles
    FOR ALL TO ea_app_role, ea_pdp_control_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND current_setting('app.current_assumed_role', true) IN ('iam-admin', 'root-breakglass')
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND current_setting('app.current_assumed_role', true) IN ('iam-admin', 'root-breakglass')
        AND user_id <> NULLIF(current_setting('app.current_actor_id', true), '')::UUID
    );

-- 5. アクティブ Change Role セッションテーブル ＆ 第7章認証イベント連動の一括失効 DEFINER 関数
CREATE TABLE IF NOT EXISTS active_role_sessions (
    role_session_id  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID NOT NULL REFERENCES tenants(tenant_id),
    workspace_id     UUID NULL,
    actor_id         UUID NOT NULL,
    assumed_role     VARCHAR(64) NOT NULL,
    passkey_id       UUID NULL,
    status           VARCHAR(16) NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED')),
    issued_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at       TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ NULL,
    revoked_reason   TEXT NULL,
    CONSTRAINT chk_role_session_ttl CHECK (expires_at > issued_at AND expires_at <= issued_at + INTERVAL '2 hours')
);
ALTER TABLE active_role_sessions OWNER TO ea_pdp_owner;
REVOKE ALL ON TABLE active_role_sessions FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (status, revoked_at, revoked_reason) ON TABLE active_role_sessions TO ea_app_role;
GRANT SELECT ON TABLE active_role_sessions TO ea_pdp_evaluator;
GRANT SELECT, UPDATE (status, revoked_at, revoked_reason) ON TABLE active_role_sessions TO ea_pdp_control_writer;

ALTER TABLE active_role_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE active_role_sessions FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS active_role_sessions_owner_ops ON active_role_sessions;
CREATE POLICY active_role_sessions_owner_ops ON active_role_sessions
    FOR ALL TO ea_pdp_owner USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS active_role_sessions_select ON active_role_sessions;
CREATE POLICY active_role_sessions_select ON active_role_sessions
    FOR SELECT TO ea_app_role, ea_pdp_evaluator, ea_pdp_control_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            current_setting('app.current_assumed_role', true) IN ('pdp-admin', 'audit-admin', 'root-breakglass')
            OR actor_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        )
    );

DROP POLICY IF EXISTS active_role_sessions_insert ON active_role_sessions;
CREATE POLICY active_role_sessions_insert ON active_role_sessions
    FOR INSERT TO ea_app_role
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND actor_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        AND status = 'ACTIVE'
    );

DROP POLICY IF EXISTS active_role_sessions_update ON active_role_sessions;
CREATE POLICY active_role_sessions_update ON active_role_sessions
    FOR UPDATE TO ea_app_role, ea_pdp_control_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            actor_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
            OR current_setting('app.current_assumed_role', true) IN ('pdp-admin', 'root-breakglass')
        )
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND status IN ('REVOKED', 'EXPIRED')
    );

CREATE OR REPLACE FUNCTION enforce_role_session_assumeable()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM user_assumeable_roles uar
        WHERE uar.tenant_id = NEW.tenant_id
          AND uar.user_id = NEW.actor_id
          AND uar.role_id = NEW.assumed_role
          AND uar.effective_after <= NOW()
    ) AND NOT EXISTS (
        SELECT 1 FROM jit_leases jl
        WHERE jl.tenant_id = NEW.tenant_id
          AND jl.grantee_user_id = NEW.actor_id
          AND jl.target_role = NEW.assumed_role
          AND jl.status = 'ACTIVE'
          AND jl.expires_at > NOW()
    ) THEN
        RAISE EXCEPTION 'Actor does not hold an active assumeable_role or valid JIT lease (%) or cooldown has not elapsed',
            NEW.assumed_role USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION enforce_role_session_assumeable() OWNER TO ea_pdp_owner;

DROP TRIGGER IF EXISTS trg_role_sessions_verify_assumeable ON active_role_sessions;
CREATE TRIGGER trg_role_sessions_verify_assumeable
    BEFORE INSERT ON active_role_sessions
    FOR EACH ROW EXECUTE FUNCTION enforce_role_session_assumeable();

CREATE OR REPLACE FUNCTION enforce_role_session_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'active_role_sessions is immutable; % is prohibited', TG_OP USING ERRCODE = '42501';
    END IF;

    IF OLD.status <> 'ACTIVE' OR NEW.status NOT IN ('REVOKED', 'EXPIRED') THEN
        RAISE EXCEPTION 'Invalid active_role_sessions status transition: % -> %', OLD.status, NEW.status
            USING ERRCODE = '42501';
    END IF;

    IF (NEW.role_session_id, NEW.tenant_id, NEW.workspace_id, NEW.actor_id,
        NEW.assumed_role, NEW.passkey_id, NEW.issued_at, NEW.expires_at)
       IS DISTINCT FROM
       (OLD.role_session_id, OLD.tenant_id, OLD.workspace_id, OLD.actor_id,
        OLD.assumed_role, OLD.passkey_id, OLD.issued_at, OLD.expires_at) THEN
        RAISE EXCEPTION 'Only status, revoked_at, and revoked_reason may be updated on active_role_sessions'
            USING ERRCODE = '42501';
    END IF;

    IF NEW.status = 'REVOKED' AND NEW.revoked_at IS NULL THEN
        NEW.revoked_at := NOW();
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION enforce_role_session_immutability() OWNER TO ea_pdp_owner;

DROP TRIGGER IF EXISTS trg_role_sessions_immutable_upd ON active_role_sessions;
CREATE TRIGGER trg_role_sessions_immutable_upd
    BEFORE UPDATE ON active_role_sessions
    FOR EACH ROW EXECUTE FUNCTION enforce_role_session_immutability();

DROP TRIGGER IF EXISTS trg_role_sessions_no_del ON active_role_sessions;
CREATE TRIGGER trg_role_sessions_no_del
    BEFORE DELETE ON active_role_sessions
    FOR EACH ROW EXECUTE FUNCTION enforce_role_session_immutability();

DROP TRIGGER IF EXISTS trg_role_sessions_no_trunc ON active_role_sessions;
CREATE TRIGGER trg_role_sessions_no_trunc
    BEFORE TRUNCATE ON active_role_sessions
    FOR EACH STATEMENT EXECUTE FUNCTION enforce_role_session_immutability();

CREATE OR REPLACE FUNCTION pdp_revoke_privileged_sessions(
    p_tenant_id  UUID,
    p_user_id    UUID,
    p_passkey_id UUID DEFAULT NULL,
    p_reason     TEXT DEFAULT 'security_revocation'
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant           UUID := NULLIF(current_setting('app.current_tenant_id', true), '')::UUID;
    v_revoked_session_ids  UUID[];
    v_revoked_lease_ids    UUID[];
    v_revoked_sessions     INTEGER := 0;
    v_revoked_leases       INTEGER := 0;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context mismatch in pdp_revoke_privileged_sessions' USING ERRCODE = '42501';
    END IF;

    WITH revoked_s AS (
        UPDATE active_role_sessions
        SET status = 'REVOKED',
            revoked_at = NOW(),
            revoked_reason = COALESCE(NULLIF(btrim(p_reason), ''), 'security_revocation')
        WHERE tenant_id = p_tenant_id
          AND actor_id = p_user_id
          AND status = 'ACTIVE'
          AND (p_passkey_id IS NULL OR passkey_id = p_passkey_id)
        RETURNING role_session_id
    )
    SELECT COALESCE(array_agg(role_session_id), ARRAY[]::UUID[]), COUNT(*)::INTEGER
    INTO v_revoked_session_ids, v_revoked_sessions
    FROM revoked_s;

    WITH revoked_l AS (
        UPDATE jit_leases
        SET status = 'REVOKED',
            revoked_at = NOW()
        WHERE tenant_id = p_tenant_id
          AND grantee_user_id = p_user_id
          AND status = 'ACTIVE'
        RETURNING lease_id
    )
    SELECT COALESCE(array_agg(lease_id), ARRAY[]::UUID[]), COUNT(*)::INTEGER
    INTO v_revoked_lease_ids, v_revoked_leases
    FROM revoked_l;

    RETURN jsonb_build_object(
        'revoked_role_sessions', v_revoked_sessions,
        'revoked_jit_leases', v_revoked_leases,
        'revoked_session_ids', to_jsonb(v_revoked_session_ids),
        'revoked_lease_ids', to_jsonb(v_revoked_lease_ids)
    );
END;
$$;
ALTER FUNCTION pdp_revoke_privileged_sessions(UUID, UUID, UUID, TEXT) OWNER TO ea_pdp_owner;
REVOKE ALL ON FUNCTION pdp_revoke_privileged_sessions(UUID, UUID, UUID, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pdp_revoke_privileged_sessions(UUID, UUID, UUID, TEXT) TO ea_auth_owner;

-- 6. PDP ポリシー本体テーブル（PostgreSQL 15+ NULLS NOT DISTINCT）
CREATE TABLE IF NOT EXISTS pdp_policies (
    policy_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID NOT NULL REFERENCES tenants(tenant_id),
    domain           VARCHAR(32) NOT NULL REFERENCES pdp_domains(domain_key),
    workspace_id     UUID NULL,
    policy_key       VARCHAR(128) NOT NULL,
    policy_document  JSONB NOT NULL,
    version          INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    updated_by       UUID NOT NULL,
    jit_lease_id     UUID NULL REFERENCES jit_leases(lease_id),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE NULLS NOT DISTINCT (tenant_id, domain, workspace_id, policy_key),
    CONSTRAINT chk_policy_workspace_scope CHECK (
        (domain NOT IN ('iam', 'system') AND workspace_id IS NOT NULL)
        OR (domain IN ('iam', 'system'))
    )
);
ALTER TABLE pdp_policies OWNER TO ea_pdp_owner;
REVOKE ALL ON TABLE pdp_policies FROM PUBLIC;
GRANT SELECT ON TABLE pdp_policies TO ea_pdp_evaluator;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE pdp_policies TO ea_pdp_mcp_writer, ea_pdp_know_writer, ea_pdp_control_writer;

CREATE OR REPLACE FUNCTION enforce_pdp_policy_invariants()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_actor UUID := NULLIF(current_setting('app.current_actor_id', true), '')::UUID;
BEGIN
    IF v_actor IS NULL OR NEW.updated_by IS DISTINCT FROM v_actor THEN
        RAISE EXCEPTION 'updated_by must match authenticated app.current_actor_id' USING ERRCODE = '42501';
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.version <> 1 THEN
            RAISE EXCEPTION 'Initial policy version must be 1' USING ERRCODE = '42501';
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        IF (NEW.policy_id, NEW.tenant_id, NEW.domain, NEW.workspace_id)
           IS DISTINCT FROM
           (OLD.policy_id, OLD.tenant_id, OLD.domain, OLD.workspace_id) THEN
            RAISE EXCEPTION 'policy_id, tenant_id, domain, and workspace_id are immutable on UPDATE'
                USING ERRCODE = '42501';
        END IF;
        IF NEW.version <> OLD.version + 1 THEN
            RAISE EXCEPTION 'Policy version must increment monotonically by +1 (expected %, got %)',
                OLD.version + 1, NEW.version USING ERRCODE = '40001';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION enforce_pdp_policy_invariants() OWNER TO ea_pdp_owner;

DROP TRIGGER IF EXISTS trg_pdp_policies_invariants ON pdp_policies;
CREATE TRIGGER trg_pdp_policies_invariants
    BEFORE INSERT OR UPDATE ON pdp_policies
    FOR EACH ROW EXECUTE FUNCTION enforce_pdp_policy_invariants();

-- 7. PDP 変更履歴テーブル（追記専用・直接 INSERT 禁止・トリガー自動生成）
CREATE TABLE IF NOT EXISTS pdp_policy_versions (
    history_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_id        UUID NOT NULL,
    tenant_id        UUID NOT NULL REFERENCES tenants(tenant_id),
    domain           VARCHAR(32) NOT NULL REFERENCES pdp_domains(domain_key),
    workspace_id     UUID NULL,
    version          INTEGER NOT NULL,
    policy_document  JSONB NOT NULL,
    change_type      VARCHAR(16) NOT NULL CHECK (change_type IN ('CREATE', 'UPDATE', 'DELETE', 'ROLLBACK')),
    changed_by       UUID NOT NULL,
    jit_lease_id     UUID NULL REFERENCES jit_leases(lease_id),
    reason           TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (policy_id, version)
);
ALTER TABLE pdp_policy_versions OWNER TO ea_pdp_owner;

CREATE OR REPLACE FUNCTION record_pdp_policy_version()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_change_type VARCHAR(16);
    v_reason      TEXT := COALESCE(NULLIF(current_setting('app.current_change_reason', true), ''), 'policy mutation');
BEGIN
    IF TG_OP = 'INSERT' THEN
        v_change_type := 'CREATE';
        INSERT INTO pdp_policy_versions (
            policy_id, tenant_id, domain, workspace_id, version,
            policy_document, change_type, changed_by, jit_lease_id, reason
        ) VALUES (
            NEW.policy_id, NEW.tenant_id, NEW.domain, NEW.workspace_id, NEW.version,
            NEW.policy_document, v_change_type, NEW.updated_by, NEW.jit_lease_id, v_reason
        );
        RETURN NEW;
    ELSIF TG_OP = 'UPDATE' THEN
        v_change_type := CASE
            WHEN current_setting('app.current_change_type', true) = 'ROLLBACK' THEN 'ROLLBACK'
            ELSE 'UPDATE'
        END;
        INSERT INTO pdp_policy_versions (
            policy_id, tenant_id, domain, workspace_id, version,
            policy_document, change_type, changed_by, jit_lease_id, reason
        ) VALUES (
            NEW.policy_id, NEW.tenant_id, NEW.domain, NEW.workspace_id, NEW.version,
            NEW.policy_document, v_change_type, NEW.updated_by, NEW.jit_lease_id, v_reason
        );
        RETURN NEW;
    ELSIF TG_OP = 'DELETE' THEN
        INSERT INTO pdp_policy_versions (
            policy_id, tenant_id, domain, workspace_id, version,
            policy_document, change_type, changed_by, jit_lease_id, reason
        ) VALUES (
            OLD.policy_id, OLD.tenant_id, OLD.domain, OLD.workspace_id, OLD.version + 1,
            OLD.policy_document, 'DELETE',
            NULLIF(current_setting('app.current_actor_id', true), '')::UUID,
            NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID,
            v_reason
        );
        RETURN OLD;
    END IF;
    RETURN NULL;
END;
$$;
ALTER FUNCTION record_pdp_policy_version() OWNER TO ea_pdp_owner;

DROP TRIGGER IF EXISTS trg_pdp_policies_record_version ON pdp_policies;
CREATE TRIGGER trg_pdp_policies_record_version
    AFTER INSERT OR UPDATE OR DELETE ON pdp_policies
    FOR EACH ROW EXECUTE FUNCTION record_pdp_policy_version();

CREATE OR REPLACE FUNCTION prevent_pdp_history_mutation() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'pdp_policy_versions is append-only; % is prohibited', TG_OP USING ERRCODE = '42501';
END;
$$ LANGUAGE plpgsql;
ALTER FUNCTION prevent_pdp_history_mutation() OWNER TO ea_pdp_owner;

DROP TRIGGER IF EXISTS trg_pdp_history_no_upd_del ON pdp_policy_versions;
CREATE TRIGGER trg_pdp_history_no_upd_del
    BEFORE UPDATE OR DELETE ON pdp_policy_versions
    FOR EACH ROW EXECUTE FUNCTION prevent_pdp_history_mutation();

DROP TRIGGER IF EXISTS trg_pdp_history_no_trunc ON pdp_policy_versions;
CREATE TRIGGER trg_pdp_history_no_trunc
    BEFORE TRUNCATE ON pdp_policy_versions
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_pdp_history_mutation();

REVOKE ALL ON TABLE pdp_policy_versions FROM PUBLIC;
GRANT SELECT ON TABLE pdp_policy_versions TO ea_pdp_evaluator, ea_pdp_mcp_writer, ea_pdp_know_writer, ea_pdp_control_writer;

ALTER TABLE pdp_policy_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE pdp_policy_versions FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pdp_versions_owner_append ON pdp_policy_versions;
CREATE POLICY pdp_versions_owner_append ON pdp_policy_versions
    FOR INSERT TO ea_pdp_owner WITH CHECK (true);

DROP POLICY IF EXISTS pdp_versions_select_global ON pdp_policy_versions;
CREATE POLICY pdp_versions_select_global ON pdp_policy_versions
    FOR SELECT TO ea_pdp_evaluator, ea_pdp_control_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            current_setting('app.current_allow_all_domains', true) = 'true'
            OR domain = current_setting('app.current_allowed_domain', true)
        )
        AND (
            workspace_id IS NULL
            OR current_setting('app.current_allow_all_workspaces', true) = 'true'
            OR workspace_id = CASE
                WHEN current_setting('app.current_allow_all_workspaces', true) = 'true' THEN workspace_id
                ELSE NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
            END
        )
    );

DROP POLICY IF EXISTS pdp_versions_select_mcp ON pdp_policy_versions;
CREATE POLICY pdp_versions_select_mcp ON pdp_policy_versions
    FOR SELECT TO ea_pdp_mcp_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain = 'mcp'
        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
    );

DROP POLICY IF EXISTS pdp_versions_select_know ON pdp_policy_versions;
CREATE POLICY pdp_versions_select_know ON pdp_policy_versions
    FOR SELECT TO ea_pdp_know_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain = 'knowledge'
        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
    );

-- 8. pdp_policies の FORCE RLS（MCP / Knowledge / Control 完全定義）
ALTER TABLE pdp_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE pdp_policies FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pdp_select_global ON pdp_policies;
CREATE POLICY pdp_select_global ON pdp_policies
    FOR SELECT TO ea_pdp_evaluator, ea_pdp_control_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            current_setting('app.current_allow_all_domains', true) = 'true'
            OR domain = current_setting('app.current_allowed_domain', true)
        )
        AND (
            workspace_id IS NULL
            OR current_setting('app.current_allow_all_workspaces', true) = 'true'
            OR workspace_id = CASE
                WHEN current_setting('app.current_allow_all_workspaces', true) = 'true' THEN workspace_id
                ELSE NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
            END
        )
    );

DROP POLICY IF EXISTS pdp_select_mcp ON pdp_policies;
CREATE POLICY pdp_select_mcp ON pdp_policies
    FOR SELECT TO ea_pdp_mcp_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain = 'mcp'
        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
    );

DROP POLICY IF EXISTS pdp_select_know ON pdp_policies;
CREATE POLICY pdp_select_know ON pdp_policies
    FOR SELECT TO ea_pdp_know_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain = 'knowledge'
        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
    );

-- 8a. MCP ドメイン書き込みポリシー
DROP POLICY IF EXISTS pdp_mcp_jit_insert ON pdp_policies;
CREATE POLICY pdp_mcp_jit_insert ON pdp_policies
    FOR INSERT TO ea_pdp_mcp_writer
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain = 'mcp'
        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
        AND jit_lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
        AND EXISTS (
            SELECT 1 FROM jit_leases jl
            WHERE jl.lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
              AND jl.tenant_id = pdp_policies.tenant_id
              AND jl.workspace_id = pdp_policies.workspace_id
              AND jl.domain = 'mcp'
              AND jl.grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
              AND jl.status = 'ACTIVE'
              AND jl.expires_at > NOW()
        )
    );

DROP POLICY IF EXISTS pdp_mcp_jit_modify ON pdp_policies;
CREATE POLICY pdp_mcp_jit_modify ON pdp_policies
    FOR UPDATE TO ea_pdp_mcp_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain = 'mcp'
        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
        AND EXISTS (
            SELECT 1 FROM jit_leases jl
            WHERE jl.lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
              AND jl.tenant_id = pdp_policies.tenant_id
              AND jl.workspace_id = pdp_policies.workspace_id
              AND jl.domain = 'mcp'
              AND jl.grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
              AND jl.status = 'ACTIVE'
              AND jl.expires_at > NOW()
        )
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain = 'mcp'
        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
        AND jit_lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
    );

DROP POLICY IF EXISTS pdp_mcp_jit_delete ON pdp_policies;
CREATE POLICY pdp_mcp_jit_delete ON pdp_policies
    FOR DELETE TO ea_pdp_mcp_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain = 'mcp'
        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
        AND EXISTS (
            SELECT 1 FROM jit_leases jl
            WHERE jl.lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
              AND jl.tenant_id = pdp_policies.tenant_id
              AND jl.workspace_id = pdp_policies.workspace_id
              AND jl.domain = 'mcp'
              AND jl.grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
              AND jl.status = 'ACTIVE'
              AND jl.expires_at > NOW()
        )
    );

-- 8b. Knowledge ドメイン書き込みポリシー（MCP と完全対称定義）
DROP POLICY IF EXISTS pdp_know_jit_insert ON pdp_policies;
CREATE POLICY pdp_know_jit_insert ON pdp_policies
    FOR INSERT TO ea_pdp_know_writer
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain = 'knowledge'
        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
        AND jit_lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
        AND EXISTS (
            SELECT 1 FROM jit_leases jl
            WHERE jl.lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
              AND jl.tenant_id = pdp_policies.tenant_id
              AND jl.workspace_id = pdp_policies.workspace_id
              AND jl.domain = 'knowledge'
              AND jl.grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
              AND jl.status = 'ACTIVE'
              AND jl.expires_at > NOW()
        )
    );

DROP POLICY IF EXISTS pdp_know_jit_modify ON pdp_policies;
CREATE POLICY pdp_know_jit_modify ON pdp_policies
    FOR UPDATE TO ea_pdp_know_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain = 'knowledge'
        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
        AND EXISTS (
            SELECT 1 FROM jit_leases jl
            WHERE jl.lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
              AND jl.tenant_id = pdp_policies.tenant_id
              AND jl.workspace_id = pdp_policies.workspace_id
              AND jl.domain = 'knowledge'
              AND jl.grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
              AND jl.status = 'ACTIVE'
              AND jl.expires_at > NOW()
        )
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain = 'knowledge'
        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
        AND jit_lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
    );

DROP POLICY IF EXISTS pdp_know_jit_delete ON pdp_policies;
CREATE POLICY pdp_know_jit_delete ON pdp_policies
    FOR DELETE TO ea_pdp_know_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain = 'knowledge'
        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
        AND EXISTS (
            SELECT 1 FROM jit_leases jl
            WHERE jl.lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
              AND jl.tenant_id = pdp_policies.tenant_id
              AND jl.workspace_id = pdp_policies.workspace_id
              AND jl.domain = 'knowledge'
              AND jl.grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
              AND jl.status = 'ACTIVE'
              AND jl.expires_at > NOW()
        )
    );

-- 8c. Control 系書き込みポリシー（iam / system 通常変更 ＆ 全ドメイン緊急ロールバック）
DROP POLICY IF EXISTS pdp_control_iam_system_insert ON pdp_policies;
CREATE POLICY pdp_control_iam_system_insert ON pdp_policies
    FOR INSERT TO ea_pdp_control_writer
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain IN ('iam', 'system')
        AND jit_lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
        AND EXISTS (
            SELECT 1 FROM jit_leases jl
            WHERE jl.lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
              AND jl.tenant_id = pdp_policies.tenant_id
              AND jl.domain = pdp_policies.domain
              AND jl.grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
              AND jl.status = 'ACTIVE'
              AND jl.expires_at > NOW()
        )
    );

DROP POLICY IF EXISTS pdp_control_update ON pdp_policies;
CREATE POLICY pdp_control_update ON pdp_policies
    FOR UPDATE TO ea_pdp_control_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            (
                COALESCE(current_setting('app.current_change_type', true), '') <> 'ROLLBACK'
                AND domain IN ('iam', 'system')
                AND EXISTS (
                    SELECT 1 FROM jit_leases jl
                    WHERE jl.lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
                      AND jl.tenant_id = pdp_policies.tenant_id
                      AND jl.domain = pdp_policies.domain
                      AND jl.grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
                      AND jl.status = 'ACTIVE'
                      AND jl.expires_at > NOW()
                )
            )
            OR (
                current_setting('app.current_change_type', true) = 'ROLLBACK'
                AND (
                    current_setting('app.current_assumed_role', true) = 'root-breakglass'
                    OR EXISTS (
                        SELECT 1 FROM jit_leases jl
                        WHERE jl.lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
                          AND jl.tenant_id = pdp_policies.tenant_id
                          AND jl.domain = pdp_policies.domain
                          AND (jl.workspace_id IS NULL OR jl.workspace_id = pdp_policies.workspace_id)
                          AND jl.grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
                          AND jl.status = 'ACTIVE'
                          AND jl.expires_at > NOW()
                    )
                )
            )
        )
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND updated_by = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        AND (
            (
                COALESCE(current_setting('app.current_change_type', true), '') <> 'ROLLBACK'
                AND domain IN ('iam', 'system')
                AND jit_lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
                AND EXISTS (
                    SELECT 1 FROM jit_leases jl
                    WHERE jl.lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
                      AND jl.tenant_id = pdp_policies.tenant_id
                      AND jl.domain = pdp_policies.domain
                      AND jl.grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
                      AND jl.status = 'ACTIVE'
                      AND jl.expires_at > NOW()
                )
            )
            OR (
                current_setting('app.current_change_type', true) = 'ROLLBACK'
                AND (
                    (current_setting('app.current_assumed_role', true) = 'root-breakglass' AND jit_lease_id IS NULL)
                    OR (
                        jit_lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
                        AND EXISTS (
                            SELECT 1 FROM jit_leases jl
                            WHERE jl.lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
                              AND jl.tenant_id = pdp_policies.tenant_id
                              AND jl.domain = pdp_policies.domain
                              AND (jl.workspace_id IS NULL OR jl.workspace_id = pdp_policies.workspace_id)
                              AND jl.grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
                              AND jl.status = 'ACTIVE'
                              AND jl.expires_at > NOW()
                        )
                    )
                )
                AND EXISTS (
                    SELECT 1 FROM pdp_policy_versions pv
                    WHERE pv.policy_id = pdp_policies.policy_id
                      AND pv.tenant_id = pdp_policies.tenant_id
                      AND pv.policy_document = pdp_policies.policy_document
                )
            )
        )
    );

DROP POLICY IF EXISTS pdp_control_iam_system_delete ON pdp_policies;
CREATE POLICY pdp_control_iam_system_delete ON pdp_policies
    FOR DELETE TO ea_pdp_control_writer
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND domain IN ('iam', 'system')
        AND EXISTS (
            SELECT 1 FROM jit_leases jl
            WHERE jl.lease_id = NULLIF(current_setting('app.current_jit_lease_id', true), '')::UUID
              AND jl.tenant_id = pdp_policies.tenant_id
              AND jl.domain = pdp_policies.domain
              AND jl.grantee_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
              AND jl.status = 'ACTIVE'
              AND jl.expires_at > NOW()
        )
    );

-- ============================================================================
-- 8. M-11 & M-20: 4-Eyes 承認レコードテーブル ＆ SECURITY DEFINER 統制変更関数
-- ============================================================================

CREATE TABLE IF NOT EXISTS approval_requests (
    approval_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID NOT NULL REFERENCES tenants(tenant_id),
    intent        VARCHAR(64) NOT NULL,
    target_id     TEXT NOT NULL,
    requested_by  UUID NOT NULL,
    approved_by   UUID NOT NULL,
    approver_role VARCHAR(64) NOT NULL,
    reason        TEXT NOT NULL,
    status        VARCHAR(16) NOT NULL DEFAULT 'APPROVED'
                  CHECK (status IN ('APPROVED', 'CONSUMED', 'REVOKED', 'EXPIRED')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at    TIMESTAMPTZ NOT NULL,
    consumed_at   TIMESTAMPTZ NULL,
    CHECK (requested_by <> approved_by),
    CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '1 hour')
);
ALTER TABLE approval_requests OWNER TO ea_pdp_owner;
REVOKE ALL ON TABLE approval_requests FROM PUBLIC;
-- DB-3 (A5): ea_app_role の UPDATE 権限を完全剥奪（承認状態の巻き戻しを物理遮断）。消費は DEFINER 関数／トリガーのみが実行
GRANT SELECT, INSERT ON TABLE approval_requests TO ea_pdp_control_writer;
GRANT SELECT ON TABLE approval_requests TO ea_app_role, ea_pdp_evaluator, ea_audit_reader;

-- DB-3 (A5): approval_requests の一方向状態遷移＆不変カラム保護トリガー
CREATE OR REPLACE FUNCTION enforce_approval_requests_monotonic()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF OLD.status <> 'APPROVED' THEN
        RAISE EXCEPTION 'approval_requests status transition from % is prohibited (monotonic one-time use)', OLD.status
            USING ERRCODE = '42501';
    END IF;
    IF NEW.status NOT IN ('CONSUMED', 'REVOKED', 'EXPIRED') THEN
        RAISE EXCEPTION 'approval_requests may only transition from APPROVED to CONSUMED/REVOKED/EXPIRED'
            USING ERRCODE = '42501';
    END IF;
    IF NEW.tenant_id <> OLD.tenant_id
       OR NEW.intent <> OLD.intent
       OR NEW.target_id <> OLD.target_id
       OR NEW.requested_by <> OLD.requested_by
       OR NEW.approved_by <> OLD.approved_by
       OR NEW.approver_role <> OLD.approver_role
       OR NEW.expires_at <> OLD.expires_at THEN
        RAISE EXCEPTION 'Immutable columns on approval_requests cannot be modified'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION enforce_approval_requests_monotonic() OWNER TO ea_pdp_owner;

DROP TRIGGER IF EXISTS trg_approval_requests_monotonic ON approval_requests;
CREATE TRIGGER trg_approval_requests_monotonic
    BEFORE UPDATE ON approval_requests
    FOR EACH ROW EXECUTE FUNCTION enforce_approval_requests_monotonic();

ALTER TABLE approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_requests FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS approval_requests_owner_ops ON approval_requests;
CREATE POLICY approval_requests_owner_ops ON approval_requests
    FOR ALL TO ea_pdp_owner USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS approval_requests_select ON approval_requests;
CREATE POLICY approval_requests_select ON approval_requests
    FOR SELECT TO ea_pdp_control_writer, ea_app_role, ea_pdp_evaluator, ea_audit_reader
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

DROP POLICY IF EXISTS approval_requests_insert ON approval_requests;
CREATE POLICY approval_requests_insert ON approval_requests
    FOR INSERT TO ea_pdp_control_writer
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND approved_by = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        AND approved_by <> requested_by
        AND status = 'APPROVED'
        AND consumed_at IS NULL
        AND current_setting('app.current_assumed_role', true) IN ('iam-admin', 'pdp-admin', 'root-breakglass')
    );

DROP POLICY IF EXISTS approval_requests_consume ON approval_requests;

-- DB-1 & DB-3 (A2/A4/B1): tenants.operation_mode 変更は 4 引数 SECURITY DEFINER 関数に厳格統一
-- p_is_breakglass 引数を完全廃止し、GUC 一致＋active_role_sessions 検証＋approval_requests 原子消費を DB 層で強制
DROP FUNCTION IF EXISTS iam_update_tenant_operation_mode(UUID, VARCHAR, UUID, UUID, BOOLEAN);
CREATE OR REPLACE FUNCTION iam_update_tenant_operation_mode(
    p_tenant_id     UUID,
    p_target_mode   VARCHAR(32),
    p_actor_id      UUID,
    p_approval_id   UUID DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant    UUID := NULLIF(current_setting('app.current_tenant_id', true), '')::UUID;
    v_ctx_actor     UUID := NULLIF(current_setting('app.current_actor_id', true), '')::UUID;
    v_current_mode  VARCHAR(32);
    v_is_breakglass BOOLEAN := false;
    v_consumed_id   UUID;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context mismatch in iam_update_tenant_operation_mode' USING ERRCODE = '42501';
    END IF;
    IF v_ctx_actor IS NULL OR v_ctx_actor <> p_actor_id THEN
        RAISE EXCEPTION 'Actor context mismatch in iam_update_tenant_operation_mode' USING ERRCODE = '42501';
    END IF;
    IF p_target_mode NOT IN ('solo', 'enterprise_strict') THEN
        RAISE EXCEPTION 'Invalid operation_mode: %', p_target_mode USING ERRCODE = '22023';
    END IF;

    SELECT operation_mode INTO v_current_mode FROM public.tenants WHERE tenant_id = p_tenant_id FOR UPDATE;
    IF v_current_mode IS NULL THEN
        RAISE EXCEPTION 'Tenant not found' USING ERRCODE = '42501';
    END IF;

    -- Verify breakglass strictly from active_role_sessions (never trust caller boolean)
    SELECT EXISTS (
        SELECT 1
          FROM public.active_role_sessions ars
         WHERE ars.tenant_id = p_tenant_id
           AND ars.actor_id = p_actor_id
           AND ars.assumed_role = 'root-breakglass'
           AND ars.status = 'ACTIVE'
           AND ars.expires_at > NOW()
    ) INTO v_is_breakglass;

    IF v_current_mode = 'enterprise_strict' AND p_target_mode = 'solo' AND NOT v_is_breakglass THEN
        IF p_approval_id IS NULL THEN
            RAISE EXCEPTION 'SoD violation: enterprise_strict -> solo downgrade requires verified 4-eyes approval record'
                USING ERRCODE = '42501';
        END IF;

        -- Atomic one-time consumption of fresh APPROVED approval_requests row
        UPDATE public.approval_requests ar
           SET status = 'CONSUMED',
               consumed_at = NOW()
         WHERE ar.approval_id = p_approval_id
           AND ar.tenant_id = p_tenant_id
           AND ar.intent = 'mode_downgrade'
           AND ar.target_id = 'enterprise_strict->solo'
           AND ar.requested_by = p_actor_id
           AND ar.approved_by <> p_actor_id
           AND ar.approver_role IN ('pdp-admin', 'root-breakglass')
           AND ar.status = 'APPROVED'
           AND ar.expires_at > NOW()
        RETURNING ar.approval_id INTO v_consumed_id;

        IF v_consumed_id IS NULL THEN
            RAISE EXCEPTION 'SoD violation: fresh APPROVED 4-eyes approval record required (expired or already consumed)'
                USING ERRCODE = '42501';
        END IF;
    END IF;

    UPDATE public.tenants
       SET operation_mode = p_target_mode,
           updated_at = NOW()
     WHERE tenant_id = p_tenant_id;
END;
$$;
ALTER FUNCTION iam_update_tenant_operation_mode(UUID, VARCHAR, UUID, UUID) OWNER TO ea_pdp_owner;
REVOKE ALL ON FUNCTION iam_update_tenant_operation_mode(UUID, VARCHAR, UUID, UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iam_update_tenant_operation_mode(UUID, VARCHAR, UUID, UUID) TO ea_pdp_control_writer;

-- DB-1 & DB-3: users.permission_boundary 変更は SECURITY DEFINER 関数経由（GUC 照合＋原子消費）に限定
CREATE OR REPLACE FUNCTION iam_update_user_permission_boundary(
    p_tenant_id      UUID,
    p_target_user_id UUID,
    p_boundary_id    VARCHAR(64),
    p_actor_id       UUID,
    p_approval_id    UUID DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant  UUID := NULLIF(current_setting('app.current_tenant_id', true), '')::UUID;
    v_ctx_actor   UUID := NULLIF(current_setting('app.current_actor_id', true), '')::UUID;
    v_mode        VARCHAR(32);
    v_consumed_id UUID;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context mismatch in iam_update_user_permission_boundary' USING ERRCODE = '42501';
    END IF;
    IF v_ctx_actor IS NULL OR v_ctx_actor <> p_actor_id THEN
        RAISE EXCEPTION 'Actor context mismatch in iam_update_user_permission_boundary' USING ERRCODE = '42501';
    END IF;
    IF p_actor_id = p_target_user_id THEN
        RAISE EXCEPTION 'SoD violation: self permission boundary modification is prohibited' USING ERRCODE = '42501';
    END IF;

    SELECT operation_mode INTO v_mode FROM public.tenants WHERE tenant_id = p_tenant_id;
    IF v_mode = 'enterprise_strict' AND p_boundary_id IN ('control-admin-boundary', 'breakglass-boundary') THEN
        IF p_approval_id IS NULL THEN
            RAISE EXCEPTION 'SoD violation: elevated boundary change requires verified 4-eyes approval record'
                USING ERRCODE = '42501';
        END IF;

        UPDATE public.approval_requests ar
           SET status = 'CONSUMED',
               consumed_at = NOW()
         WHERE ar.approval_id = p_approval_id
           AND ar.tenant_id = p_tenant_id
           AND ar.intent = 'iam_boundary_update'
           AND ar.target_id = (p_target_user_id::TEXT || ':' || p_boundary_id)
           AND ar.requested_by = p_actor_id
           AND ar.approved_by <> p_actor_id
           AND ar.approved_by <> p_target_user_id
           AND ar.status = 'APPROVED'
           AND ar.expires_at > NOW()
        RETURNING ar.approval_id INTO v_consumed_id;

        IF v_consumed_id IS NULL THEN
            RAISE EXCEPTION 'SoD violation: fresh APPROVED 4-eyes approval record required (expired or already consumed)'
                USING ERRCODE = '42501';
        END IF;
    END IF;

    UPDATE public.users
       SET permission_boundary = p_boundary_id
     WHERE tenant_id = p_tenant_id AND user_uuid = p_target_user_id;
END;
$$;
ALTER FUNCTION iam_update_user_permission_boundary(UUID, UUID, VARCHAR, UUID, UUID) OWNER TO ea_pdp_owner;
REVOKE ALL ON FUNCTION iam_update_user_permission_boundary(UUID, UUID, VARCHAR, UUID, UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iam_update_user_permission_boundary(UUID, UUID, VARCHAR, UUID, UUID) TO ea_pdp_control_writer;

-- DB-2 (A3): ブートストラップ移行時の Standing Admin 降格専用 DEFINER 関数
-- GUC テナント一致必須＋許可境界を standard-user-boundary / domain-admin-boundary のみに厳格制限
CREATE OR REPLACE FUNCTION iam_demote_standing_admin(
    p_tenant_id      UUID,
    p_target_user_id UUID,
    p_boundary_id    VARCHAR(64)
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant UUID := NULLIF(current_setting('app.current_tenant_id', true), '')::UUID;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context mismatch in iam_demote_standing_admin' USING ERRCODE = '42501';
    END IF;
    IF p_boundary_id NOT IN ('standard-user-boundary', 'domain-admin-boundary') THEN
        RAISE EXCEPTION 'iam_demote_standing_admin only permits standard-user-boundary or domain-admin-boundary (got %)', p_boundary_id
            USING ERRCODE = '42501';
    END IF;

    UPDATE public.users
       SET role = 'user',
           is_standing_admin = false,
           permission_boundary = p_boundary_id
     WHERE tenant_id = p_tenant_id AND user_uuid = p_target_user_id;
END;
$$;
ALTER FUNCTION iam_demote_standing_admin(UUID, UUID, VARCHAR) OWNER TO ea_pdp_owner;
REVOKE ALL ON FUNCTION iam_demote_standing_admin(UUID, UUID, VARCHAR) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iam_demote_standing_admin(UUID, UUID, VARCHAR) TO ea_pdp_control_writer;
