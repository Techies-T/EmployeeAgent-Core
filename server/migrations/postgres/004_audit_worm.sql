-- ============================================================================
-- 004_audit_worm.sql
-- 第6章 監査ログ再設計・改ざん検知（RFC 8785 JCS SHA-256 ハッシュチェーン）・
--       追記専用（WORM）・FORCE RLS・SECURITY DEFINER audit_append(JSONB)
-- 前提: 001_zta_foundation.sql, 002_passkey_and_sessions.sql, 003_iam_and_pdp.sql 実行済み
-- ============================================================================

-- 1. RFC 8785 JCS 互換 JSON 正規化関数（UTF-8 辞書順キーソート・余白排除）
CREATE OR REPLACE FUNCTION jcs_canonicalize(p_val JSONB)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
STRICT
AS $$
DECLARE
    v_type TEXT := jsonb_typeof(p_val);
    v_res  TEXT;
BEGIN
    IF v_type = 'object' THEN
        SELECT '{' || COALESCE(
            string_agg(to_json(k)::TEXT || ':' || jcs_canonicalize(v), ',' ORDER BY k COLLATE "C"),
            ''
        ) || '}'
          INTO v_res
          FROM jsonb_each(p_val) AS e(k, v);
        RETURN v_res;
    ELSIF v_type = 'array' THEN
        SELECT '[' || COALESCE(
            string_agg(jcs_canonicalize(v), ',' ORDER BY ord),
            ''
        ) || ']'
          INTO v_res
          FROM jsonb_array_elements(p_val) WITH ORDINALITY AS e(v, ord);
        RETURN v_res;
    ELSE
        RETURN p_val::TEXT;
    END IF;
END;
$$;
ALTER FUNCTION jcs_canonicalize(JSONB) OWNER TO ea_audit_owner;

-- 2. テナント別ハッシュチェーン状態管理テーブル
CREATE TABLE IF NOT EXISTS audit_tenant_chains (
    tenant_id   UUID PRIMARY KEY REFERENCES tenants(tenant_id),
    last_seq    BIGINT NOT NULL DEFAULT 0,
    last_hash   CHAR(64) NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE audit_tenant_chains OWNER TO ea_audit_owner;

-- 3. 拡張監査ログテーブル（5W1H + ZTA/JIT コンテキスト・追記専用）
CREATE TABLE IF NOT EXISTS audit_logs (
    event_id        UUID PRIMARY KEY,
    tenant_seq      BIGINT NOT NULL,
    timestamp       TIMESTAMPTZ NOT NULL,
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id),
    workspace_id    UUID NULL,
    actor_id        UUID NOT NULL,
    actor_role      TEXT NOT NULL,
    assumed_role    TEXT NULL,
    role_session_id UUID NULL,
    jit_lease_id    UUID NULL,
    approved_by     UUID NULL,
    approval_method TEXT NULL,
    operation_mode  TEXT NOT NULL CHECK (operation_mode IN ('solo', 'enterprise_strict')),
    reason          TEXT NULL,
    domain          TEXT NOT NULL,
    resource_type   TEXT NOT NULL,
    resource_id     TEXT NULL,
    action          TEXT NOT NULL,
    decision        TEXT NOT NULL CHECK (decision IN ('ALLOW', 'DENY', 'ERROR')),
    policy_version  INTEGER NULL,
    diff_before     JSONB NULL,
    diff_after      JSONB NULL,
    trace_id        TEXT NOT NULL,
    ip_address      INET NOT NULL,
    user_agent      TEXT NOT NULL,
    prev_hash       CHAR(64) NOT NULL,
    integrity_hash  CHAR(64) NOT NULL,
    CONSTRAINT uq_audit_tenant_seq UNIQUE (tenant_id, tenant_seq),
    CONSTRAINT uq_audit_tenant_prev_hash UNIQUE (tenant_id, prev_hash)
);
ALTER TABLE audit_logs OWNER TO ea_audit_owner;

CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_domain_ts ON audit_logs (tenant_id, domain, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_trace_id ON audit_logs (trace_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_ts ON audit_logs (tenant_id, actor_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_jit_lease ON audit_logs (jit_lease_id) WHERE jit_lease_id IS NOT NULL;

-- 4. 外部アンカーチェックポイント参照テーブル（AWS KMS / ローカル署名検証メタデータ）
CREATE TABLE IF NOT EXISTS audit_anchor_checkpoints (
    anchor_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id),
    tenant_seq      BIGINT NOT NULL,
    head_hash       CHAR(64) NOT NULL,
    anchored_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    key_id          TEXT NOT NULL,
    signature_b64   TEXT NOT NULL,
    storage_uri     TEXT NULL,
    UNIQUE (tenant_id, tenant_seq)
);
ALTER TABLE audit_anchor_checkpoints OWNER TO ea_audit_owner;

-- 5. WORM 保護トリガー（UPDATE / DELETE / TRUNCATE を全面拒否）
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'WORM violation: audit_logs table is append-only (% is prohibited)', TG_OP
        USING ERRCODE = '42501';
END;
$$;
ALTER FUNCTION prevent_audit_log_mutation() OWNER TO ea_audit_owner;

DROP TRIGGER IF EXISTS trg_audit_logs_no_update ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_update
    BEFORE UPDATE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_logs_no_delete ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_delete
    BEFORE DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_truncate
    BEFORE TRUNCATE ON audit_logs
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_anchors_no_update ON audit_anchor_checkpoints;
CREATE TRIGGER trg_audit_anchors_no_update
    BEFORE UPDATE ON audit_anchor_checkpoints
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_anchors_no_delete ON audit_anchor_checkpoints;
CREATE TRIGGER trg_audit_anchors_no_delete
    BEFORE DELETE ON audit_anchor_checkpoints
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_anchors_no_truncate ON audit_anchor_checkpoints;
CREATE TRIGGER trg_audit_anchors_no_truncate
    BEFORE TRUNCATE ON audit_anchor_checkpoints
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_audit_log_mutation();

-- 6. 追記専用 SECURITY DEFINER 関数（ロック・採番・DB 格納型正規化・JCS ハッシュ計算を DB 内で完結）
CREATE OR REPLACE FUNCTION audit_append(p_event JSONB)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_tenant_id     UUID := (p_event->>'tenant_id')::UUID;
    v_ctx_tenant    TEXT := NULLIF(current_setting('app.current_tenant_id', true), '');
    v_is_sched      BOOLEAN := (
        session_user IN ('ea_auth_scheduler', 'ea_audit_scheduler')
    );
    v_seq           BIGINT;
    v_prev_hash     CHAR(64);
    v_event_id      UUID := COALESCE(NULLIF(p_event->>'event_id', '')::UUID, gen_random_uuid());
    -- m-2: サーバー側確定時刻を常に使用（クライアントによるバックデート改ざん防止）
    v_ts            TIMESTAMPTZ := clock_timestamp();
    v_workspace_id  UUID := NULLIF(p_event->>'workspace_id', '')::UUID;
    v_ctx_actor     TEXT := NULLIF(current_setting('app.current_actor_id', true), '');
    v_actor_id      UUID := CASE
        WHEN NOT v_is_sched AND v_ctx_actor IS NOT NULL THEN v_ctx_actor::UUID
        ELSE COALESCE(NULLIF(p_event->>'actor_id', '')::UUID, '00000000-0000-0000-0000-000000000000'::UUID)
    END;
    v_role_sess_id  UUID := NULLIF(p_event->>'role_session_id', '')::UUID;
    v_jit_lease_id  UUID := NULLIF(p_event->>'jit_lease_id', '')::UUID;
    v_approved_by   UUID := NULLIF(p_event->>'approved_by', '')::UUID;
    v_policy_ver    INTEGER := NULLIF(p_event->>'policy_version', '')::INTEGER;
    v_diff_before   JSONB := CASE WHEN p_event ? 'diff_before' THEN p_event->'diff_before' ELSE NULL END;
    v_diff_after    JSONB := CASE WHEN p_event ? 'diff_after' THEN p_event->'diff_after' ELSE NULL END;
    v_ip            INET := COALESCE(NULLIF(p_event->>'ip_address', '')::INET, '127.0.0.1'::INET);
    v_ua            TEXT := LEFT(COALESCE(p_event->>'user_agent', 'unknown'), 512);
    v_canonical_obj JSONB;
    v_hash          CHAR(64);
BEGIN
    -- fail-closed: 通常呼出時は app.current_tenant_id 必須・一致検証（スケジューラのみ例外）
    IF NOT v_is_sched THEN
        IF v_ctx_tenant IS NULL OR v_ctx_tenant::UUID <> v_tenant_id THEN
            RAISE EXCEPTION 'Tenant context missing or mismatch in audit_append' USING ERRCODE = '42501';
        END IF;
    END IF;

    INSERT INTO audit_tenant_chains (tenant_id, last_seq, last_hash)
    VALUES (v_tenant_id, 0, encode(digest('EA-AUDIT-GENESIS-V1|' || v_tenant_id::TEXT, 'sha256'), 'hex'))
    ON CONFLICT (tenant_id) DO NOTHING;

    SELECT last_seq + 1, last_hash INTO v_seq, v_prev_hash
    FROM audit_tenant_chains
    WHERE tenant_id = v_tenant_id
    FOR UPDATE;

    v_canonical_obj := jsonb_build_object(
        'event_id', v_event_id,
        'tenant_seq', v_seq,
        'timestamp', to_char(v_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        'tenant_id', v_tenant_id,
        'workspace_id', v_workspace_id,
        'actor_id', v_actor_id,
        'actor_role', COALESCE(p_event->>'actor_role', 'user'),
        'assumed_role', p_event->>'assumed_role',
        'role_session_id', v_role_sess_id,
        'jit_lease_id', v_jit_lease_id,
        'approved_by', v_approved_by,
        'approval_method', p_event->>'approval_method',
        'operation_mode', COALESCE(p_event->>'operation_mode', 'solo'),
        'reason', p_event->>'reason',
        'domain', COALESCE(p_event->>'domain', 'system'),
        'resource_type', COALESCE(p_event->>'resource_type', 'unknown'),
        'resource_id', p_event->>'resource_id',
        'action', COALESCE(p_event->>'action', 'unknown'),
        'decision', COALESCE(p_event->>'decision', 'ALLOW'),
        'policy_version', v_policy_ver,
        'diff_before', v_diff_before,
        'diff_after', v_diff_after,
        'trace_id', COALESCE(p_event->>'trace_id', gen_random_uuid()::TEXT),
        'ip_address', host(v_ip),
        'user_agent', v_ua,
        'prev_hash', v_prev_hash
    );

    v_hash := encode(digest(jcs_canonicalize(v_canonical_obj) || '|' || v_prev_hash, 'sha256'), 'hex');

    INSERT INTO audit_logs (
        event_id, tenant_seq, timestamp, tenant_id, workspace_id,
        actor_id, actor_role, assumed_role, role_session_id, jit_lease_id,
        approved_by, approval_method, operation_mode, reason, domain,
        resource_type, resource_id, action, decision, policy_version,
        diff_before, diff_after, trace_id, ip_address, user_agent,
        prev_hash, integrity_hash
    ) VALUES (
        v_event_id, v_seq, v_ts, v_tenant_id, v_workspace_id,
        v_actor_id, COALESCE(p_event->>'actor_role', 'user'), p_event->>'assumed_role',
        v_role_sess_id, v_jit_lease_id, v_approved_by, p_event->>'approval_method',
        COALESCE(p_event->>'operation_mode', 'solo'), p_event->>'reason',
        COALESCE(p_event->>'domain', 'system'), COALESCE(p_event->>'resource_type', 'unknown'),
        p_event->>'resource_id', COALESCE(p_event->>'action', 'unknown'),
        COALESCE(p_event->>'decision', 'ALLOW'), v_policy_ver,
        v_diff_before, v_diff_after, COALESCE(p_event->>'trace_id', gen_random_uuid()::TEXT),
        v_ip, v_ua, v_prev_hash, v_hash
    );

    UPDATE audit_tenant_chains
       SET last_seq = v_seq, last_hash = v_hash, updated_at = NOW()
     WHERE tenant_id = v_tenant_id;

    RETURN v_event_id;
END;
$$;
ALTER FUNCTION audit_append(JSONB) OWNER TO ea_audit_owner;

-- 7. 全ランタイムロールへの最小権限設定（直接 INSERT/UPDATE/DELETE は完全剥奪）
REVOKE ALL ON TABLE audit_logs, audit_tenant_chains, audit_anchor_checkpoints FROM PUBLIC;
REVOKE ALL ON FUNCTION audit_append(JSONB) FROM PUBLIC;
REVOKE ALL ON FUNCTION jcs_canonicalize(JSONB) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION jcs_canonicalize(JSONB) TO
    ea_audit_owner, ea_audit_reader, ea_app_role, ea_audit_scheduler;
GRANT EXECUTE ON FUNCTION audit_append(JSONB) TO
    ea_app_role, ea_pdp_mcp_writer, ea_pdp_know_writer, ea_pdp_control_writer,
    ea_pdp_evaluator, ea_auth_owner, ea_auth_scheduler, ea_audit_scheduler;
GRANT SELECT ON TABLE audit_logs TO ea_audit_reader, ea_app_role, ea_audit_scheduler;
GRANT SELECT ON TABLE audit_tenant_chains TO ea_audit_reader, ea_app_role, ea_audit_scheduler;
GRANT SELECT, INSERT ON TABLE audit_anchor_checkpoints TO ea_audit_scheduler;
GRANT SELECT ON TABLE audit_anchor_checkpoints TO ea_audit_reader, ea_app_role;

-- 8. FORCE RLS（所有者を含む全ロールに適用。追記は NOLOGIN 所有者経由の audit_append() のみに限定）
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS audit_logs_owner_append ON audit_logs;
CREATE POLICY audit_logs_owner_append ON audit_logs
    FOR INSERT
    TO ea_audit_owner
    WITH CHECK (true);

DROP POLICY IF EXISTS audit_logs_owner_read ON audit_logs;
CREATE POLICY audit_logs_owner_read ON audit_logs
    FOR SELECT
    TO ea_audit_owner, ea_audit_scheduler
    USING (true);

DROP POLICY IF EXISTS audit_logs_scope_isolation ON audit_logs;
CREATE POLICY audit_logs_scope_isolation ON audit_logs
    FOR SELECT
    TO ea_audit_reader, ea_app_role
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            -- audit-admin / pdp-admin は全ドメイン・全ワークスペース閲覧可能
            current_setting('app.current_assumed_role', true) IN ('audit-admin', 'pdp-admin')
            -- iam-admin は iam ドメインおよび自身の role:* 履歴のみ閲覧可能
            OR (
                current_setting('app.current_assumed_role', true) = 'iam-admin'
                AND (
                    domain = 'iam'
                    OR (actor_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID AND action LIKE 'role:%')
                )
            )
            -- mcp-admin / mcp-pdp-editor は自ワークスペースの mcp ドメイン（role:*/jit:* 除外）、または自身の role:*/jit:* 履歴のみ
            OR (
                current_setting('app.current_assumed_role', true) IN ('mcp-admin', 'mcp-pdp-editor')
                AND (
                    (
                        domain = 'mcp'
                        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
                        AND action NOT LIKE 'role:%'
                        AND action NOT LIKE 'jit:%'
                    )
                    OR (
                        actor_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
                        AND (action LIKE 'role:%' OR action LIKE 'jit:%')
                    )
                )
            )
            -- knowledge-admin / knowledge-pdp-editor は自ワークスペースの knowledge ドメイン（role:*/jit:* 除外）、または自身の role:*/jit:* 履歴のみ
            OR (
                current_setting('app.current_assumed_role', true) IN ('knowledge-admin', 'knowledge-pdp-editor')
                AND (
                    (
                        domain = 'knowledge'
                        AND workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::UUID
                        AND action NOT LIKE 'role:%'
                        AND action NOT LIKE 'jit:%'
                    )
                    OR (
                        actor_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
                        AND (action LIKE 'role:%' OR action LIKE 'jit:%')
                    )
                )
            )
        )
    );
