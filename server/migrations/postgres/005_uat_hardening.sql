-- 005_uat_hardening.sql
-- UAT Round 2/3 Hardening:
-- 1. iam_consume_four_eyes_approval (R-P0-1: passkey_policy_update 等を PG 同一トランザクション内で原子消費 + GUC 照合)
-- 2. iam_update_user_business_role (R2-P0-2: 多層防御検証付き・テナント境界付き非特権業務ロール更新)
-- 3. mcp_servers.workspace_id 追加 (R2-P0-3)
-- 4. pdp_policies + pdp_policy_versions 初期シード (R2-P0-1 / R-U7)

CREATE OR REPLACE FUNCTION iam_consume_four_eyes_approval(
    p_tenant_id UUID,
    p_approval_id UUID,
    p_intent VARCHAR,
    p_target_id TEXT,
    p_requester_id UUID
) RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_guc_tenant UUID;
    v_approved_by UUID;
BEGIN
    v_guc_tenant := NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;
    IF v_guc_tenant IS NULL OR v_guc_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context mismatch in iam_consume_four_eyes_approval' USING ERRCODE = '42501';
    END IF;

    UPDATE public.approval_requests ar
       SET status = 'CONSUMED',
           consumed_at = NOW()
     WHERE ar.approval_id = p_approval_id
       AND ar.tenant_id = p_tenant_id
       AND ar.intent = p_intent
       AND ar.target_id = p_target_id
       AND ar.requested_by = p_requester_id
       AND ar.approved_by <> p_requester_id
       AND ar.status = 'APPROVED'
       AND ar.expires_at > NOW()
    RETURNING ar.approved_by INTO v_approved_by;

    RETURN v_approved_by;
END;
$$;

ALTER FUNCTION iam_consume_four_eyes_approval(UUID, UUID, VARCHAR, TEXT, UUID) OWNER TO ea_pdp_owner;
REVOKE ALL ON FUNCTION iam_consume_four_eyes_approval(UUID, UUID, VARCHAR, TEXT, UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iam_consume_four_eyes_approval(UUID, UUID, VARCHAR, TEXT, UUID) TO ea_app_role;

CREATE OR REPLACE FUNCTION iam_update_user_business_role(
    p_tenant_id UUID,
    p_user_id INTEGER,
    p_role VARCHAR
) RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_guc_tenant UUID;
    v_guc_actor UUID;
    v_guc_role TEXT;
    v_target_uuid UUID;
    v_part TEXT;
    v_updated INTEGER;
BEGIN
    v_guc_tenant := NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;
    IF v_guc_tenant IS NULL OR v_guc_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant GUC mismatch in iam_update_user_business_role' USING ERRCODE = '42501';
    END IF;

    v_guc_role := NULLIF(current_setting('app.current_assumed_role', true), '');
    IF v_guc_role IS NULL OR v_guc_role NOT IN ('iam-admin', 'root-breakglass') THEN
        RAISE EXCEPTION 'iam-admin or root-breakglass assumed_role required' USING ERRCODE = '42501';
    END IF;

    v_guc_actor := NULLIF(current_setting('app.current_actor_id', true), '')::uuid;
    SELECT u.user_uuid INTO v_target_uuid
      FROM public.users u
     WHERE u.id = p_user_id
       AND u.tenant_id = p_tenant_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Target user not found in tenant' USING ERRCODE = '42501';
    END IF;

    IF v_guc_actor IS NOT NULL AND v_target_uuid = v_guc_actor THEN
        RAISE EXCEPTION 'Self role modification is prohibited (SoD)' USING ERRCODE = '42501';
    END IF;

    IF p_role IS NULL OR btrim(p_role) = '' THEN
        RAISE EXCEPTION 'Business role cannot be empty' USING ERRCODE = '42501';
    END IF;

    FOREACH v_part IN ARRAY string_to_array(lower(p_role), ',')
    LOOP
        v_part := btrim(v_part);
        IF v_part = '' OR v_part LIKE '%admin%' OR v_part = 'root-breakglass' OR v_part LIKE '%-pdp-editor' THEN
            RAISE EXCEPTION 'Privileged or control role (%) cannot be assigned via business role update', v_part USING ERRCODE = '42501';
        END IF;
    END LOOP;

    UPDATE public.users
       SET role = p_role
     WHERE id = p_user_id
       AND tenant_id = p_tenant_id;
    GET DIAGNOSTICS v_updated = ROW_COUNT;

    IF v_updated <> 1 THEN
        RAISE EXCEPTION 'Expected 1 user row updated, got %', v_updated USING ERRCODE = '42501';
    END IF;

    RETURN v_updated;
END;
$$;

ALTER FUNCTION iam_update_user_business_role(UUID, INTEGER, VARCHAR) OWNER TO ea_pdp_owner;
REVOKE ALL ON FUNCTION iam_update_user_business_role(UUID, INTEGER, VARCHAR) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iam_update_user_business_role(UUID, INTEGER, VARCHAR) TO ea_app_role;

-- R2-P0-3: mcp_servers.workspace_id 列（NOT NULL, DEFAULT DEFAULT_WORKSPACE_ID）
ALTER TABLE IF EXISTS public.mcp_servers
    ADD COLUMN IF NOT EXISTS workspace_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000101';

-- R2-P0-1 / R-U7: PG 初期サンプルポリシーシード + v1 バージョンスナップショット（GUC 設定付き）
DO $$
BEGIN
    PERFORM set_config('app.current_tenant_id', '00000000-0000-4000-8000-000000000001', true);
    PERFORM set_config('app.current_actor_id', '00000000-0000-4000-8000-000000000000', true);
    PERFORM set_config('app.current_change_reason', 'Initial default PDP policy seed', true);

    INSERT INTO public.pdp_policies (
        policy_id, tenant_id, domain, workspace_id, policy_key, policy_document, version, updated_by
    ) VALUES
    (
        '00000000-0000-4000-8000-000000000201',
        '00000000-0000-4000-8000-000000000001',
        'mcp',
        '00000000-0000-4000-8000-000000000101',
        'default-mcp-access',
        '{"effect":"ALLOW","actions":["mcp:tool_invoke","mcp:read"],"resources":["workspace:default/*"],"description":"デフォルトワークスペース向け MCP 基本アクセス制御ポリシー"}'::jsonb,
        1,
        '00000000-0000-4000-8000-000000000000'
    ),
    (
        '00000000-0000-4000-8000-000000000202',
        '00000000-0000-4000-8000-000000000001',
        'knowledge',
        '00000000-0000-4000-8000-000000000101',
        'default-knowledge-access',
        '{"effect":"ALLOW","actions":["knowledge:read","knowledge:search"],"resources":["workspace:default/*"],"description":"デフォルトワークスペース向けナレッジ閲覧ポリシー"}'::jsonb,
        1,
        '00000000-0000-4000-8000-000000000000'
    )
    ON CONFLICT DO NOTHING;

    INSERT INTO public.pdp_policy_versions (
        history_id, policy_id, tenant_id, domain, workspace_id, version, policy_document, change_type, changed_by, reason
    ) VALUES
    (
        '00000000-0000-4000-8000-000000000301',
        '00000000-0000-4000-8000-000000000201',
        '00000000-0000-4000-8000-000000000001',
        'mcp',
        '00000000-0000-4000-8000-000000000101',
        1,
        '{"effect":"ALLOW","actions":["mcp:tool_invoke","mcp:read"],"resources":["workspace:default/*"],"description":"デフォルトワークスペース向け MCP 基本アクセス制御ポリシー"}'::jsonb,
        'CREATE',
        '00000000-0000-4000-8000-000000000000',
        'Initial default MCP PDP policy seed'
    ),
    (
        '00000000-0000-4000-8000-000000000302',
        '00000000-0000-4000-8000-000000000202',
        '00000000-0000-4000-8000-000000000001',
        'knowledge',
        '00000000-0000-4000-8000-000000000101',
        1,
        '{"effect":"ALLOW","actions":["knowledge:read","knowledge:search"],"resources":["workspace:default/*"],"description":"デフォルトワークスペース向けナレッジ閲覧ポリシー"}'::jsonb,
        'CREATE',
        '00000000-0000-4000-8000-000000000000',
        'Initial default Knowledge PDP policy seed'
    )
    ON CONFLICT DO NOTHING;
END $$;

-- =====================================================================
-- 4. R7-M1: ea_app_role への mcp_servers 読み取り権限付与（既にテーブルが存在する場合）
-- =====================================================================
DO $$
BEGIN
    IF to_regclass('public.mcp_servers') IS NOT NULL THEN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ea_app_role') THEN
            EXECUTE 'GRANT SELECT (id, workspace_id) ON public.mcp_servers TO ea_app_role';
        END IF;
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ea_pdp_mcp_writer') THEN
            EXECUTE 'GRANT SELECT (id, workspace_id) ON public.mcp_servers TO ea_pdp_mcp_writer';
        END IF;
    END IF;
END $$;
