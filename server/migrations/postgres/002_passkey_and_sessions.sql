-- ============================================================================
-- 002_passkey_and_sessions.sql
-- 第7章 パスキー端末認証（WebAuthn/FIDO2）・セッションファミリー・
--       Refresh Token Rotation/Reuse Detection・4-eyes Recovery Token
-- 前提: 001_zta_foundation.sql 実行済み（PostgreSQL 15+）
-- ============================================================================

-- 1. テナント全体パスキーポリシーテーブル（テナント管理画面専用・特定ワークスペース非依存）
CREATE TABLE IF NOT EXISTS tenant_passkey_policies (
    tenant_id                          UUID PRIMARY KEY REFERENCES tenants(tenant_id),
    enforce_passkey_login              BOOLEAN NOT NULL DEFAULT false,
    enforce_passkey_reauth             BOOLEAN NOT NULL DEFAULT false,
    allowed_auth_methods               TEXT[] NOT NULL DEFAULT ARRAY['webauthn_passkey', 'totp_mfa', 'password_fallback']::TEXT[]
                                       CHECK (
                                           allowed_auth_methods <@ ARRAY['webauthn_passkey', 'totp_mfa', 'password_fallback']::TEXT[]
                                           AND cardinality(allowed_auth_methods) >= 1
                                       ),
    require_device_bound_control_roles BOOLEAN NOT NULL DEFAULT true,
    require_device_bound_all           BOOLEAN NOT NULL DEFAULT false,
    reauth_ttl_seconds                 INTEGER NOT NULL DEFAULT 60
                                       CHECK (reauth_ttl_seconds BETWEEN 60 AND 120),
    challenge_ttl_seconds              INTEGER NOT NULL DEFAULT 180
                                       CHECK (challenge_ttl_seconds BETWEEN 120 AND 300),
    dormant_revoke_days                INTEGER NOT NULL DEFAULT 90
                                       CHECK (dormant_revoke_days BETWEEN 30 AND 365),
    dormant_notify_before_days         INTEGER NOT NULL DEFAULT 14
                                       CHECK (dormant_notify_before_days BETWEEN 1 AND 30 AND dormant_notify_before_days < dormant_revoke_days),
    recovery_cooldown_minutes          INTEGER NOT NULL DEFAULT 15
                                       CHECK (recovery_cooldown_minutes BETWEEN 0 AND 1440),
    enforce_aaguid_allowlist           BOOLEAN NOT NULL DEFAULT false,
    allowed_aaguids                    UUID[] NOT NULL DEFAULT ARRAY[]::UUID[],
    updated_at                         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by                         UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000'::UUID,
    CONSTRAINT chk_passkey_login_forbids_password CHECK (
        NOT (enforce_passkey_login = true AND 'password_fallback' = ANY(allowed_auth_methods))
    )
);
ALTER TABLE tenant_passkey_policies OWNER TO ea_auth_owner;

-- 1a. Enterprise Strict テナントにおけるダウングレード禁止・パスキー単独固定トリガー（v_mode 未取得時は fail-closed）
CREATE OR REPLACE FUNCTION enforce_passkey_policy_mode_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_mode TEXT;
BEGIN
    SELECT operation_mode INTO v_mode
      FROM tenants
     WHERE tenant_id = NEW.tenant_id;

    IF NOT FOUND OR v_mode IS NULL THEN
        RAISE EXCEPTION 'Tenant operation_mode not found (fail-closed) in enforce_passkey_policy_mode_guard'
            USING ERRCODE = '42501';
    END IF;

    IF v_mode = 'enterprise_strict' THEN
        IF NEW.enforce_passkey_login IS DISTINCT FROM true
           OR NEW.enforce_passkey_reauth IS DISTINCT FROM true
           OR NEW.allowed_auth_methods IS DISTINCT FROM ARRAY['webauthn_passkey']::TEXT[] THEN
            RAISE EXCEPTION 'Enterprise Strict mode requires enforce_passkey_login/reauth = true and allowed_auth_methods = {webauthn_passkey}'
                USING ERRCODE = '23514';
        END IF;

        -- M-06: Strict モードでのポリシー緩和（Device-Bound 解除 / AAGUID 解除・追加 / クールダウン短縮）は 4-eyes 承認 GUC 必須
        IF TG_OP = 'UPDATE' THEN
            IF (OLD.require_device_bound_control_roles = true AND NEW.require_device_bound_control_roles = false)
               OR (OLD.require_device_bound_all = true AND NEW.require_device_bound_all = false)
               OR (OLD.enforce_aaguid_allowlist = true AND NEW.enforce_aaguid_allowlist = false)
               OR (NEW.recovery_cooldown_minutes < OLD.recovery_cooldown_minutes)
               OR (NEW.enforce_aaguid_allowlist = true AND NOT (NEW.allowed_aaguids <@ OLD.allowed_aaguids)) THEN
                IF COALESCE(current_setting('app.current_policy_relax_approved', true), '') <> 'true' THEN
                    RAISE EXCEPTION 'Enterprise Strict passkey policy relaxation requires 4-eyes peer approval (app.current_policy_relax_approved)'
                        USING ERRCODE = '42501';
                END IF;
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION enforce_passkey_policy_mode_guard() OWNER TO ea_auth_owner;

DROP TRIGGER IF EXISTS trg_tenant_passkey_policies_mode_guard ON tenant_passkey_policies;
CREATE TRIGGER trg_tenant_passkey_policies_mode_guard
    BEFORE INSERT OR UPDATE ON tenant_passkey_policies
    FOR EACH ROW EXECUTE FUNCTION enforce_passkey_policy_mode_guard();

-- 1b. tenants.operation_mode が enterprise_strict へ昇格した際の tenant_passkey_policies 自動追随トリガー
CREATE OR REPLACE FUNCTION sync_passkey_policy_on_strict_upgrade()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_actor UUID := COALESCE(
        NULLIF(current_setting('app.current_actor_id', true), '')::UUID,
        '00000000-0000-0000-0000-000000000000'::UUID
    );
BEGIN
    IF NEW.operation_mode = 'enterprise_strict'
       AND OLD.operation_mode IS DISTINCT FROM NEW.operation_mode THEN
        INSERT INTO tenant_passkey_policies (
            tenant_id, enforce_passkey_login, enforce_passkey_reauth,
            allowed_auth_methods, require_device_bound_control_roles,
            updated_at, updated_by
        ) VALUES (
            NEW.tenant_id, true, true,
            ARRAY['webauthn_passkey']::TEXT[], true,
            NOW(), v_actor
        )
        ON CONFLICT (tenant_id) DO UPDATE
           SET enforce_passkey_login              = true,
               enforce_passkey_reauth             = true,
               allowed_auth_methods               = ARRAY['webauthn_passkey']::TEXT[],
               require_device_bound_control_roles = true,
               updated_at                         = NOW(),
               updated_by                         = v_actor;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION sync_passkey_policy_on_strict_upgrade() OWNER TO ea_auth_owner;

DROP TRIGGER IF EXISTS trg_tenants_strict_sync_passkey_policy ON tenants;
CREATE TRIGGER trg_tenants_strict_sync_passkey_policy
    AFTER UPDATE OF operation_mode ON tenants
    FOR EACH ROW EXECUTE FUNCTION sync_passkey_policy_on_strict_upgrade();

-- デフォルトテナント向け初期パスキーポリシー（Solo モード）
INSERT INTO tenant_passkey_policies (tenant_id, updated_by)
VALUES (
    '00000000-0000-4000-8000-000000000001'::UUID,
    '00000000-0000-0000-0000-000000000000'::UUID
)
ON CONFLICT (tenant_id) DO NOTHING;

-- 2. ユーザー登録パスキーテーブル（物理 DELETE 禁止・論理失効／クローン凍結・Attestation 検証結果保護）
CREATE TABLE IF NOT EXISTS user_passkeys (
    passkey_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id             UUID NOT NULL REFERENCES tenants(tenant_id),
    user_id               UUID NOT NULL,
    credential_id         BYTEA NOT NULL,
    credential_id_hash    CHAR(64) NOT NULL,
    public_key_cose       BYTEA NOT NULL,
    cose_alg              INTEGER NOT NULL CHECK (cose_alg IN (-7, -8, -257)),
    sign_count            BIGINT NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    aaguid                UUID NOT NULL,
    transports            TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    backup_eligible       BOOLEAN NOT NULL,
    backup_state          BOOLEAN NOT NULL,
    attestation_format    VARCHAR(32) NOT NULL DEFAULT 'none',
    attestation_verified  BOOLEAN NOT NULL DEFAULT false,
    device_label          VARCHAR(128) NOT NULL,
    os_info               VARCHAR(128) NOT NULL DEFAULT 'unknown',
    is_breakglass_key     BOOLEAN NOT NULL DEFAULT false,
    status                VARCHAR(32) NOT NULL DEFAULT 'ACTIVE'
                          CHECK (status IN ('ACTIVE', 'LOCKED', 'REVOKED', 'FROZEN_CLONE_SUSPECTED')),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at          TIMESTAMPTZ NULL,
    last_used_ip          INET NULL,
    dormant_notified_at   TIMESTAMPTZ NULL,
    frozen_at             TIMESTAMPTZ NULL,
    revoked_at            TIMESTAMPTZ NULL,
    revoked_by            UUID NULL,
    revoke_reason         TEXT NULL,
    CONSTRAINT uq_user_passkeys_tenant_cred UNIQUE (tenant_id, credential_id),
    CONSTRAINT uq_user_passkeys_tenant_hash UNIQUE (tenant_id, credential_id_hash),
    CONSTRAINT chk_be_bs_consistency CHECK (NOT (backup_eligible = false AND backup_state = true)),
    CONSTRAINT chk_attestation_verified_format CHECK (
        NOT (attestation_verified = true AND attestation_format IN ('none', 'self'))
    )
);
ALTER TABLE user_passkeys OWNER TO ea_auth_owner;

CREATE INDEX IF NOT EXISTS idx_user_passkeys_tenant_user_status
    ON user_passkeys (tenant_id, user_id, status);
CREATE INDEX IF NOT EXISTS idx_user_passkeys_dormant_scan
    ON user_passkeys (tenant_id, status, dormant_notified_at, last_used_at, created_at)
    WHERE status = 'ACTIVE' AND is_breakglass_key = false;

-- 2a. user_passkeys の不変・証跡保護・最後の1件自己失効防止トリガー
CREATE OR REPLACE FUNCTION guard_user_passkeys_integrity()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_policy           RECORD;
    v_remaining_active INTEGER;
    v_is_admin_other   BOOLEAN;
    v_rec_token_id     UUID;
    v_is_recovery_tx   BOOLEAN := false;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Physical DELETE on user_passkeys is prohibited; set status = REVOKED instead'
            USING ERRCODE = '42501';
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant_id <> OLD.tenant_id
           OR NEW.user_id <> OLD.user_id
           OR NEW.credential_id <> OLD.credential_id
           OR NEW.credential_id_hash <> OLD.credential_id_hash
           OR NEW.public_key_cose <> OLD.public_key_cose
           OR NEW.cose_alg <> OLD.cose_alg
           OR NEW.aaguid <> OLD.aaguid
           OR NEW.backup_eligible <> OLD.backup_eligible
           OR NEW.attestation_format <> OLD.attestation_format
           OR NEW.attestation_verified <> OLD.attestation_verified THEN
            RAISE EXCEPTION 'Immutable passkey cryptographic/attestation columns cannot be modified'
                USING ERRCODE = '42501';
        END IF;

        IF OLD.status = 'FROZEN_CLONE_SUSPECTED' AND NEW.status = 'ACTIVE' THEN
            RAISE EXCEPTION 'FROZEN_CLONE_SUSPECTED credential cannot be reactivated'
                USING ERRCODE = '42501';
        END IF;

        IF OLD.status = 'REVOKED' AND NEW.status <> 'REVOKED' THEN
            RAISE EXCEPTION 'REVOKED credential cannot be reactivated'
                USING ERRCODE = '42501';
        END IF;

        IF OLD.sign_count > 0 AND NEW.sign_count < OLD.sign_count THEN
            RAISE EXCEPTION 'sign_count cannot decrease once incremented'
                USING ERRCODE = '42501';
        END IF;

        IF OLD.status = 'ACTIVE' AND NEW.status = 'REVOKED' THEN
            v_is_admin_other := (
                COALESCE(current_setting('app.current_assumed_role', true), '') IN ('iam-admin', 'root-breakglass')
                AND OLD.user_id IS DISTINCT FROM NULLIF(current_setting('app.current_actor_id', true), '')::UUID
            );
            v_rec_token_id := NULLIF(current_setting('app.internal_recovery_reset_token_id', true), '')::UUID;
            IF v_rec_token_id IS NOT NULL THEN
                SELECT EXISTS (
                    SELECT 1 FROM passkey_recovery_tokens prt
                     WHERE prt.token_id       = v_rec_token_id
                       AND prt.tenant_id      = OLD.tenant_id
                       AND prt.target_user_id = OLD.user_id
                       AND prt.status         = 'CONSUMED'
                ) INTO v_is_recovery_tx;
            END IF;

            IF NOT v_is_admin_other
               AND NOT v_is_recovery_tx
               AND pg_trigger_depth() = 1
               AND session_user <> 'ea_auth_scheduler' THEN
                SELECT enforce_passkey_login, enforce_passkey_reauth,
                       require_device_bound_control_roles, require_device_bound_all
                  INTO v_policy
                  FROM tenant_passkey_policies
                 WHERE tenant_id = OLD.tenant_id;

                IF FOUND AND (v_policy.enforce_passkey_login OR v_policy.enforce_passkey_reauth) THEN
                    SELECT COUNT(*) INTO v_remaining_active
                      FROM user_passkeys
                     WHERE tenant_id = OLD.tenant_id
                       AND user_id = OLD.user_id
                       AND passkey_id <> OLD.passkey_id
                       AND status = 'ACTIVE'
                       AND (
                           NOT (
                               OLD.backup_eligible = false
                               AND OLD.attestation_verified = true
                               AND (v_policy.require_device_bound_all OR v_policy.require_device_bound_control_roles)
                           )
                           OR (backup_eligible = false AND attestation_verified = true)
                       );

                    IF v_remaining_active = 0 THEN
                        RAISE EXCEPTION 'LAST_COMPLIANT_PASSKEY_PROTECTED: cannot self-revoke the last active compliant passkey'
                            USING ERRCODE = '42501';
                    END IF;
                END IF;
            END IF;
        END IF;
    END IF;

    RETURN NEW;
END;
$$;
ALTER FUNCTION guard_user_passkeys_integrity() OWNER TO ea_auth_owner;

DROP TRIGGER IF EXISTS trg_user_passkeys_integrity ON user_passkeys;
CREATE TRIGGER trg_user_passkeys_integrity
    BEFORE UPDATE OR DELETE ON user_passkeys
    FOR EACH ROW EXECUTE FUNCTION guard_user_passkeys_integrity();

-- 2b. 単体パスキー失効時の通常セッション ＆ 第5章特権セッション連動失効トリガー（連動経路 #5）
CREATE OR REPLACE FUNCTION cascade_revoke_sessions_on_passkey_revoke()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF OLD.status = 'ACTIVE' AND NEW.status = 'REVOKED' AND pg_trigger_depth() = 1 THEN
        UPDATE auth_session_families
           SET status     = 'REVOKED',
               revoked_at = NOW()
         WHERE tenant_id  = NEW.tenant_id
           AND passkey_id = NEW.passkey_id
           AND status     = 'ACTIVE';

        UPDATE auth_refresh_tokens art
           SET status = 'REVOKED'
          FROM auth_session_families asf
         WHERE art.family_id  = asf.family_id
           AND asf.tenant_id  = NEW.tenant_id
           AND asf.passkey_id = NEW.passkey_id
           AND art.status     = 'ACTIVE';

        PERFORM pdp_revoke_privileged_sessions(
            NEW.tenant_id, NEW.user_id, NEW.passkey_id, COALESCE(NEW.revoke_reason, 'passkey_revoked')
        );
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION cascade_revoke_sessions_on_passkey_revoke() OWNER TO ea_auth_owner;

DROP TRIGGER IF EXISTS trg_user_passkeys_cascade_revoke_sessions ON user_passkeys;
CREATE TRIGGER trg_user_passkeys_cascade_revoke_sessions
    AFTER UPDATE OF status ON user_passkeys
    FOR EACH ROW EXECUTE FUNCTION cascade_revoke_sessions_on_passkey_revoke();

-- 2c. アカウント無効化・退職時の全パスキー＆通常セッション＆第5章特権セッション即時失効トリガー（連動経路 #1）
CREATE OR REPLACE FUNCTION revoke_passkeys_on_user_offboard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant TEXT := NULLIF(current_setting('app.current_tenant_id', true), '');
BEGIN
    IF NEW.status IN ('DISABLED', 'OFFBOARDED', 'SUSPENDED')
       AND OLD.status IS DISTINCT FROM NEW.status THEN
        IF v_ctx_tenant IS NULL OR v_ctx_tenant::UUID <> NEW.tenant_id THEN
            RAISE EXCEPTION 'Tenant GUC app.current_tenant_id must be set and match NEW.tenant_id in offboard/SCIM transaction'
                USING ERRCODE = '42501';
        END IF;

        UPDATE user_passkeys
           SET status        = 'REVOKED',
               revoked_at    = NOW(),
               revoked_by    = COALESCE(NULLIF(current_setting('app.current_actor_id', true), '')::UUID,
                                        '00000000-0000-0000-0000-000000000000'::UUID),
               revoke_reason = 'account_' || lower(NEW.status)
         WHERE tenant_id = NEW.tenant_id
           AND user_id   = NEW.user_uuid
           AND status    = 'ACTIVE';

        UPDATE auth_session_families
           SET status     = 'REVOKED',
               revoked_at = NOW()
         WHERE tenant_id = NEW.tenant_id
           AND user_id   = NEW.user_uuid
           AND status    = 'ACTIVE';

        UPDATE auth_refresh_tokens
           SET status = 'REVOKED'
         WHERE tenant_id = NEW.tenant_id
           AND user_id   = NEW.user_uuid
           AND status    = 'ACTIVE';

        PERFORM pdp_revoke_privileged_sessions(
            NEW.tenant_id, NEW.user_uuid, NULL, 'account_' || lower(NEW.status)
        );
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION revoke_passkeys_on_user_offboard() OWNER TO ea_auth_owner;

DROP TRIGGER IF EXISTS trg_users_offboard_revoke_passkeys ON users;
CREATE TRIGGER trg_users_offboard_revoke_passkeys
    AFTER UPDATE OF status ON users
    FOR EACH ROW EXECUTE FUNCTION revoke_passkeys_on_user_offboard();

-- 3. WebAuthn ワンタイムチャレンジテーブル
CREATE TABLE IF NOT EXISTS webauthn_challenges (
    challenge_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES tenants(tenant_id),
    workspace_id            UUID NULL,
    actor_id                UUID NULL,
    preauth_session_hash    CHAR(64) NULL,
    ceremony_type           VARCHAR(32) NOT NULL
                            CHECK (ceremony_type IN ('registration', 'authentication', 'reauth')),
    challenge               TEXT NOT NULL,
    intent                  VARCHAR(64) NULL,
    target_role_or_lease_id TEXT NULL,
    grantee_user_id         UUID NULL,
    context_nonce           TEXT NULL,
    required_device_bound   BOOLEAN NOT NULL DEFAULT false,
    verified_at             TIMESTAMPTZ NULL,
    expires_at              TIMESTAMPTZ NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_reauth_context_required CHECK (
        ceremony_type <> 'reauth'
        OR (actor_id IS NOT NULL AND intent IS NOT NULL AND target_role_or_lease_id IS NOT NULL AND context_nonce IS NOT NULL)
    ),
    CONSTRAINT chk_registration_actor_required CHECK (
        ceremony_type <> 'registration' OR actor_id IS NOT NULL
    ),
    CONSTRAINT chk_auth_preauth_binding CHECK (
        ceremony_type <> 'authentication' OR preauth_session_hash IS NOT NULL
    )
);
ALTER TABLE webauthn_challenges OWNER TO ea_auth_owner;

CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges (expires_at);

-- 4. セッションファミリー ＆ Refresh Token Rotation / Reuse Detection テーブル
CREATE TABLE IF NOT EXISTS auth_session_families (
    family_id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                   UUID NOT NULL REFERENCES tenants(tenant_id),
    user_id                     UUID NOT NULL,
    passkey_id                  UUID NULL REFERENCES user_passkeys(passkey_id),
    bound_device_jwk_thumbprint TEXT NULL,
    ip_subnet                   CIDR NOT NULL,
    asn                         INTEGER NULL,
    user_agent_hash             CHAR(64) NOT NULL,
    status                      VARCHAR(24) NOT NULL DEFAULT 'ACTIVE'
                                CHECK (status IN ('ACTIVE', 'REVOKED', 'COMPROMISED')),
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_rotated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at                  TIMESTAMPTZ NULL
);
ALTER TABLE auth_session_families OWNER TO ea_auth_owner;

CREATE INDEX IF NOT EXISTS idx_auth_session_families_passkey
    ON auth_session_families (tenant_id, passkey_id, status);

CREATE OR REPLACE FUNCTION guard_auth_session_families_integrity()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Physical DELETE on auth_session_families is prohibited; set status = REVOKED instead'
            USING ERRCODE = '42501';
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF NEW.family_id <> OLD.family_id
           OR NEW.tenant_id <> OLD.tenant_id
           OR NEW.user_id <> OLD.user_id
           OR NEW.passkey_id IS DISTINCT FROM OLD.passkey_id
           OR NEW.bound_device_jwk_thumbprint IS DISTINCT FROM OLD.bound_device_jwk_thumbprint
           OR NEW.ip_subnet <> OLD.ip_subnet
           OR NEW.asn IS DISTINCT FROM OLD.asn
           OR NEW.user_agent_hash <> OLD.user_agent_hash THEN
            RAISE EXCEPTION 'Immutable session family binding columns cannot be modified'
                USING ERRCODE = '42501';
        END IF;

        IF OLD.status IN ('REVOKED', 'COMPROMISED') AND NEW.status = 'ACTIVE' THEN
            RAISE EXCEPTION 'REVOKED or COMPROMISED session family cannot be reactivated'
                USING ERRCODE = '42501';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;
ALTER FUNCTION guard_auth_session_families_integrity() OWNER TO ea_auth_owner;

DROP TRIGGER IF EXISTS trg_auth_session_families_integrity ON auth_session_families;
CREATE TRIGGER trg_auth_session_families_integrity
    BEFORE UPDATE OR DELETE ON auth_session_families
    FOR EACH ROW EXECUTE FUNCTION guard_auth_session_families_integrity();

CREATE TABLE IF NOT EXISTS auth_refresh_tokens (
    token_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    family_id        UUID NOT NULL REFERENCES auth_session_families(family_id),
    tenant_id        UUID NOT NULL REFERENCES tenants(tenant_id),
    user_id          UUID NOT NULL,
    token_hash       CHAR(64) NOT NULL UNIQUE,
    parent_token_id  UUID NULL REFERENCES auth_refresh_tokens(token_id),
    status           VARCHAR(24) NOT NULL DEFAULT 'ACTIVE'
                     CHECK (status IN ('ACTIVE', 'ROTATED', 'REVOKED', 'COMPROMISED')),
    expires_at       TIMESTAMPTZ NOT NULL,
    used_at          TIMESTAMPTZ NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE auth_refresh_tokens OWNER TO ea_auth_owner;

CREATE INDEX IF NOT EXISTS idx_auth_refresh_tokens_family ON auth_refresh_tokens (family_id, status);

-- 5. 端末紛失・故障リカバリ用 ワンタイム Recovery Token テーブル
CREATE TABLE IF NOT EXISTS passkey_recovery_tokens (
    token_id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                UUID NOT NULL REFERENCES tenants(tenant_id),
    target_user_id           UUID NOT NULL,
    token_hash               CHAR(64) NOT NULL UNIQUE,
    issued_by                UUID NOT NULL,
    second_approved_by       UUID NULL,
    oob_verification_ticket  VARCHAR(128) NOT NULL,
    bound_client_hash        CHAR(64) NOT NULL,
    status                   VARCHAR(24) NOT NULL DEFAULT 'PENDING_APPROVAL'
                             CHECK (status IN ('PENDING_APPROVAL', 'ACTIVE', 'CONSUMED', 'REVOKED', 'EXPIRED')),
    approval_expires_at      TIMESTAMPTZ NULL,
    usable_after             TIMESTAMPTZ NOT NULL,
    expires_at               TIMESTAMPTZ NOT NULL,
    consumed_at              TIMESTAMPTZ NULL,
    enroll_session_id        UUID NULL UNIQUE,
    enroll_expires_at        TIMESTAMPTZ NULL,
    enroll_consumed_at       TIMESTAMPTZ NULL,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_recovery_no_self_issue CHECK (issued_by <> target_user_id),
    CONSTRAINT chk_recovery_4eyes_distinct CHECK (
        second_approved_by IS NULL
        OR (second_approved_by <> issued_by AND second_approved_by <> target_user_id)
    ),
    CONSTRAINT chk_recovery_pending_expiry CHECK (
        status <> 'PENDING_APPROVAL' OR approval_expires_at IS NOT NULL
    ),
    CONSTRAINT chk_recovery_max_ttl CHECK (expires_at <= usable_after + INTERVAL '15 minutes'),
    CONSTRAINT chk_recovery_enroll_window CHECK (
        enroll_expires_at IS NULL OR enroll_expires_at <= consumed_at + INTERVAL '5 minutes'
    )
);
ALTER TABLE passkey_recovery_tokens OWNER TO ea_auth_owner;

-- 6. FORCE ROW LEVEL SECURITY（全 6 テーブル ＋ NOLOGIN 所有者ポリシー明示定義）
ALTER TABLE tenant_passkey_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_passkey_policies FORCE ROW LEVEL SECURITY;

ALTER TABLE user_passkeys ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_passkeys FORCE ROW LEVEL SECURITY;

ALTER TABLE webauthn_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE webauthn_challenges FORCE ROW LEVEL SECURITY;

ALTER TABLE auth_session_families ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_session_families FORCE ROW LEVEL SECURITY;

ALTER TABLE auth_refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_refresh_tokens FORCE ROW LEVEL SECURITY;

ALTER TABLE passkey_recovery_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE passkey_recovery_tokens FORCE ROW LEVEL SECURITY;

-- 6a. tenant_passkey_policies RLS
DROP POLICY IF EXISTS passkey_policy_owner_ops ON tenant_passkey_policies;
CREATE POLICY passkey_policy_owner_ops ON tenant_passkey_policies
    FOR ALL TO ea_auth_owner USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS passkey_policy_select ON tenant_passkey_policies;
CREATE POLICY passkey_policy_select ON tenant_passkey_policies
    FOR SELECT TO ea_app_role
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

DROP POLICY IF EXISTS passkey_policy_insert ON tenant_passkey_policies;
CREATE POLICY passkey_policy_insert ON tenant_passkey_policies
    FOR INSERT TO ea_app_role
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND current_setting('app.current_assumed_role', true) IN ('iam-admin', 'root-breakglass')
    );

DROP POLICY IF EXISTS passkey_policy_update ON tenant_passkey_policies;
CREATE POLICY passkey_policy_update ON tenant_passkey_policies
    FOR UPDATE TO ea_app_role
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND current_setting('app.current_assumed_role', true) IN ('iam-admin', 'root-breakglass')
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND current_setting('app.current_assumed_role', true) IN ('iam-admin', 'root-breakglass')
    );

-- 6b. user_passkeys RLS
DROP POLICY IF EXISTS user_passkeys_owner_ops ON user_passkeys;
CREATE POLICY user_passkeys_owner_ops ON user_passkeys
    FOR ALL TO ea_auth_owner USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS user_passkeys_select ON user_passkeys;
CREATE POLICY user_passkeys_select ON user_passkeys
    FOR SELECT TO ea_app_role
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
            OR current_setting('app.current_assumed_role', true) IN ('iam-admin', 'root-breakglass')
        )
    );

DROP POLICY IF EXISTS user_passkeys_insert ON user_passkeys;
CREATE POLICY user_passkeys_insert ON user_passkeys
    FOR INSERT TO ea_app_role
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        AND current_setting('app.current_passkey_enroll_verified', true) = 'true'
    );

DROP POLICY IF EXISTS user_passkeys_update ON user_passkeys;
CREATE POLICY user_passkeys_update ON user_passkeys
    FOR UPDATE TO ea_app_role
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
            OR current_setting('app.current_assumed_role', true) IN ('iam-admin', 'root-breakglass')
        )
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
            OR current_setting('app.current_assumed_role', true) IN ('iam-admin', 'root-breakglass')
        )
    );

-- 6c. webauthn_challenges RLS
DROP POLICY IF EXISTS webauthn_challenges_owner_ops ON webauthn_challenges;
CREATE POLICY webauthn_challenges_owner_ops ON webauthn_challenges
    FOR ALL TO ea_auth_owner USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS webauthn_challenges_tenant_actor ON webauthn_challenges;
CREATE POLICY webauthn_challenges_tenant_actor ON webauthn_challenges
    FOR ALL TO ea_app_role
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            (
                ceremony_type = 'authentication'
                AND actor_id IS NULL
                AND preauth_session_hash = NULLIF(current_setting('app.current_preauth_session_hash', true), '')
            )
            OR actor_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        )
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            (
                ceremony_type = 'authentication'
                AND actor_id IS NULL
                AND preauth_session_hash = NULLIF(current_setting('app.current_preauth_session_hash', true), '')
            )
            OR actor_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        )
    );

-- 6d. auth_session_families / auth_refresh_tokens RLS
DROP POLICY IF EXISTS auth_session_families_owner_ops ON auth_session_families;
CREATE POLICY auth_session_families_owner_ops ON auth_session_families
    FOR ALL TO ea_auth_owner USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS auth_session_families_select ON auth_session_families;
CREATE POLICY auth_session_families_select ON auth_session_families
    FOR SELECT TO ea_app_role
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND (
            user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
            OR current_setting('app.current_assumed_role', true) IN ('iam-admin', 'pdp-admin', 'root-breakglass')
        )
    );

DROP POLICY IF EXISTS auth_session_families_insert ON auth_session_families;
CREATE POLICY auth_session_families_insert ON auth_session_families
    FOR INSERT TO ea_app_role
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        AND status = 'ACTIVE'
    );

DROP POLICY IF EXISTS auth_session_families_self_revoke ON auth_session_families;
CREATE POLICY auth_session_families_self_revoke ON auth_session_families
    FOR UPDATE TO ea_app_role
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        AND status = 'ACTIVE'
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
        AND status = 'REVOKED'
    );

DROP POLICY IF EXISTS auth_refresh_tokens_owner_ops ON auth_refresh_tokens;
CREATE POLICY auth_refresh_tokens_owner_ops ON auth_refresh_tokens
    FOR ALL TO ea_auth_owner USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS auth_refresh_tokens_tenant_actor ON auth_refresh_tokens;
CREATE POLICY auth_refresh_tokens_tenant_actor ON auth_refresh_tokens
    FOR SELECT TO ea_app_role
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID
    );

-- 6e. passkey_recovery_tokens RLS
DROP POLICY IF EXISTS passkey_recovery_owner_ops ON passkey_recovery_tokens;
CREATE POLICY passkey_recovery_owner_ops ON passkey_recovery_tokens
    FOR ALL TO ea_auth_owner USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS passkey_recovery_admin_select ON passkey_recovery_tokens;
CREATE POLICY passkey_recovery_admin_select ON passkey_recovery_tokens
    FOR SELECT TO ea_app_role
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID
        AND current_setting('app.current_assumed_role', true) IN ('iam-admin', 'root-breakglass')
    );

-- 7. SECURITY DEFINER 関数群
CREATE OR REPLACE FUNCTION webauthn_lookup_credential_for_login(
    p_tenant_id     UUID,
    p_credential_id BYTEA
)
RETURNS TABLE (
    passkey_id           UUID,
    user_id              UUID,
    public_key_cose      BYTEA,
    cose_alg             INTEGER,
    sign_count           BIGINT,
    aaguid               UUID,
    backup_eligible      BOOLEAN,
    backup_state         BOOLEAN,
    attestation_verified BOOLEAN,
    status               VARCHAR(32)
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant TEXT := NULLIF(current_setting('app.current_tenant_id', true), '');
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant::UUID <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context missing or mismatch in webauthn_lookup_credential_for_login'
            USING ERRCODE = '42501';
    END IF;

    RETURN QUERY
    SELECT up.passkey_id, up.user_id, up.public_key_cose, up.cose_alg,
           up.sign_count, up.aaguid, up.backup_eligible, up.backup_state,
           up.attestation_verified, up.status
      FROM user_passkeys up
     WHERE up.tenant_id = p_tenant_id
       AND up.credential_id = p_credential_id
       FOR UPDATE;
END;
$$;
ALTER FUNCTION webauthn_lookup_credential_for_login(UUID, BYTEA) OWNER TO ea_auth_owner;

CREATE OR REPLACE FUNCTION webauthn_record_login_success(
    p_tenant_id      UUID,
    p_passkey_id     UUID,
    p_new_sign_count BIGINT,
    p_backup_state   BOOLEAN,
    p_client_ip      INET
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant TEXT := NULLIF(current_setting('app.current_tenant_id', true), '');
    v_row_count  INTEGER;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant::UUID <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context missing or mismatch in webauthn_record_login_success'
            USING ERRCODE = '42501';
    END IF;

    UPDATE user_passkeys
       SET sign_count          = p_new_sign_count,
           backup_state        = p_backup_state,
           last_used_at        = NOW(),
           last_used_ip        = p_client_ip,
           dormant_notified_at = NULL
     WHERE tenant_id  = p_tenant_id
       AND passkey_id = p_passkey_id
       AND status     = 'ACTIVE';

    GET DIAGNOSTICS v_row_count = ROW_COUNT;
    IF v_row_count <> 1 THEN
        RAISE EXCEPTION 'Login counter update failed: expected 1 row, got %', v_row_count
            USING ERRCODE = 'P0002';
    END IF;
END;
$$;
ALTER FUNCTION webauthn_record_login_success(UUID, UUID, BIGINT, BOOLEAN, INET) OWNER TO ea_auth_owner;

CREATE OR REPLACE FUNCTION webauthn_freeze_cloned_credential(
    p_tenant_id  UUID,
    p_passkey_id UUID
)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant    TEXT := NULLIF(current_setting('app.current_tenant_id', true), '');
    v_row_count     INTEGER;
    v_user_id       UUID;
    v_revoked_fams  INTEGER;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant::UUID <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context missing or mismatch in webauthn_freeze_cloned_credential'
            USING ERRCODE = '42501';
    END IF;

    UPDATE user_passkeys
       SET status    = 'FROZEN_CLONE_SUSPECTED',
           frozen_at = NOW()
     WHERE tenant_id  = p_tenant_id
       AND passkey_id = p_passkey_id
       AND status     = 'ACTIVE'
    RETURNING user_id INTO v_user_id;

    GET DIAGNOSTICS v_row_count = ROW_COUNT;
    IF v_row_count <> 1 THEN
        RAISE EXCEPTION 'Clone freeze failed: expected 1 updated row, got %', v_row_count
            USING ERRCODE = 'P0002';
    END IF;

    UPDATE auth_session_families
       SET status     = 'COMPROMISED',
           revoked_at = NOW()
     WHERE tenant_id  = p_tenant_id
       AND passkey_id = p_passkey_id
       AND status     = 'ACTIVE';
    GET DIAGNOSTICS v_revoked_fams = ROW_COUNT;

    UPDATE auth_refresh_tokens art
       SET status = 'COMPROMISED'
      FROM auth_session_families asf
     WHERE art.family_id  = asf.family_id
       AND asf.tenant_id  = p_tenant_id
       AND asf.passkey_id = p_passkey_id
       AND art.status     = 'ACTIVE';

    PERFORM pdp_revoke_privileged_sessions(
        p_tenant_id, v_user_id, p_passkey_id, 'passkey_clone_detected'
    );

    RETURN v_revoked_fams;
END;
$$;
ALTER FUNCTION webauthn_freeze_cloned_credential(UUID, UUID) OWNER TO ea_auth_owner;

CREATE OR REPLACE FUNCTION passkey_issue_recovery_token(
    p_tenant_id         UUID,
    p_target_user_id    UUID,
    p_token_hash        CHAR(64),
    p_oob_ticket        VARCHAR(128),
    p_bound_client_hash CHAR(64),
    p_trace_id          TEXT,
    p_ip_address        INET,
    p_user_agent        TEXT
)
RETURNS TABLE (token_id UUID, status VARCHAR(24), usable_after TIMESTAMPTZ, expires_at TIMESTAMPTZ)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant     TEXT := NULLIF(current_setting('app.current_tenant_id', true), '');
    v_role           TEXT := COALESCE(current_setting('app.current_assumed_role', true), '');
    v_issuer         UUID := NULLIF(current_setting('app.current_actor_id', true), '')::UUID;
    v_mode           TEXT;
    v_cooldown_mins  INTEGER;
    v_is_control_tgt BOOLEAN;
    v_needs_4eyes    BOOLEAN;
    v_status         VARCHAR(24);
    v_usable_after   TIMESTAMPTZ;
    v_expires_at     TIMESTAMPTZ;
    v_token_id       UUID;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant::UUID <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context missing or mismatch in passkey_issue_recovery_token'
            USING ERRCODE = '42501';
    END IF;
    IF v_role NOT IN ('iam-admin', 'root-breakglass') OR v_issuer IS NULL OR v_issuer = p_target_user_id THEN
        RAISE EXCEPTION 'Unauthorized or self-issued recovery token prohibited'
            USING ERRCODE = '42501';
    END IF;
    IF p_bound_client_hash IS NULL OR length(p_bound_client_hash) <> 64 THEN
        RAISE EXCEPTION 'bound_client_hash (64-char SHA-256 hex) is required'
            USING ERRCODE = '23514';
    END IF;

    SELECT operation_mode INTO v_mode FROM tenants WHERE tenant_id = p_tenant_id;
    IF NOT FOUND OR v_mode IS NULL THEN
        RAISE EXCEPTION 'Tenant operation_mode not found (fail-closed) in passkey_issue_recovery_token'
            USING ERRCODE = '42501';
    END IF;
    SELECT COALESCE(recovery_cooldown_minutes, 15) INTO v_cooldown_mins
      FROM tenant_passkey_policies WHERE tenant_id = p_tenant_id;

    SELECT EXISTS (
        SELECT 1 FROM user_assumeable_roles uar
         WHERE uar.tenant_id = p_tenant_id
           AND uar.user_id   = p_target_user_id
           AND uar.role_id IN ('root-breakglass', 'pdp-admin', 'iam-admin', 'audit-admin')
    ) INTO v_is_control_tgt;

    v_needs_4eyes := COALESCE(v_mode = 'enterprise_strict' OR v_is_control_tgt, true);
    v_status := CASE WHEN v_needs_4eyes THEN 'PENDING_APPROVAL' ELSE 'ACTIVE' END;
    v_usable_after := NOW() + make_interval(mins => COALESCE(v_cooldown_mins, 15));
    v_expires_at   := v_usable_after + INTERVAL '15 minutes';

    INSERT INTO passkey_recovery_tokens (
        tenant_id, target_user_id, token_hash, issued_by, oob_verification_ticket,
        bound_client_hash, status, approval_expires_at, usable_after, expires_at
    ) VALUES (
        p_tenant_id, p_target_user_id, p_token_hash, v_issuer, p_oob_ticket,
        p_bound_client_hash, v_status,
        CASE WHEN v_status = 'PENDING_APPROVAL' THEN NOW() + INTERVAL '30 minutes' ELSE NULL END,
        v_usable_after, v_expires_at
    )
    RETURNING passkey_recovery_tokens.token_id INTO v_token_id;

    PERFORM audit_append(jsonb_build_object(
        'event_id', gen_random_uuid(), 'timestamp', NOW(),
        'tenant_id', p_tenant_id, 'actor_id', v_issuer, 'actor_role', 'user',
        'assumed_role', v_role, 'operation_mode', v_mode,
        'domain', 'auth', 'resource_type', 'passkey_recovery_token', 'resource_id', v_token_id::TEXT,
        'action', 'auth:recovery_token_issued', 'decision', 'ALLOW',
        'reason', p_oob_ticket, 'trace_id', p_trace_id,
        'ip_address', host(p_ip_address), 'user_agent', p_user_agent,
        'diff_after', jsonb_build_object(
            'target_user_id', p_target_user_id, 'issued_by', v_issuer,
            'approved_by', NULL, 'status', v_status, 'oob_verification_ticket', p_oob_ticket,
            'usable_after', v_usable_after, 'expires_at', v_expires_at
        )
    ));

    RETURN QUERY SELECT v_token_id, v_status, v_usable_after, v_expires_at;
END;
$$;
ALTER FUNCTION passkey_issue_recovery_token(UUID, UUID, CHAR(64), VARCHAR(128), CHAR(64), TEXT, INET, TEXT) OWNER TO ea_auth_owner;

CREATE OR REPLACE FUNCTION passkey_approve_recovery_token(
    p_tenant_id                    UUID,
    p_token_id                     UUID,
    p_approver_reauth_challenge_id UUID,
    p_trace_id                     TEXT,
    p_ip_address                   INET,
    p_user_agent                   TEXT
)
RETURNS TABLE (token_id UUID, usable_after TIMESTAMPTZ, expires_at TIMESTAMPTZ)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant    TEXT := NULLIF(current_setting('app.current_tenant_id', true), '');
    v_role          TEXT := COALESCE(current_setting('app.current_assumed_role', true), '');
    v_approver      UUID := NULLIF(current_setting('app.current_actor_id', true), '')::UUID;
    v_mode          TEXT;
    v_cooldown_mins INTEGER;
    v_usable_after  TIMESTAMPTZ;
    v_expires_at    TIMESTAMPTZ;
    v_rec           RECORD;
    v_chg_count     INTEGER;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant::UUID <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context missing or mismatch in passkey_approve_recovery_token'
            USING ERRCODE = '42501';
    END IF;
    IF v_role NOT IN ('iam-admin', 'pdp-admin', 'root-breakglass') OR v_approver IS NULL THEN
        RAISE EXCEPTION 'Unauthorized 4-eyes approver role'
            USING ERRCODE = '42501';
    END IF;

    DELETE FROM webauthn_challenges
     WHERE challenge_id            = p_approver_reauth_challenge_id
       AND tenant_id               = p_tenant_id
       AND actor_id                = v_approver
       AND ceremony_type           = 'reauth'
       AND intent                  = 'passkey_recovery_approve'
       AND target_role_or_lease_id = p_token_id::TEXT
       AND verified_at             IS NOT NULL
       AND expires_at              > NOW();
    GET DIAGNOSTICS v_chg_count = ROW_COUNT;
    IF v_chg_count <> 1 THEN
        RAISE EXCEPTION 'Approver verified fresh reauth_proof challenge (intent=passkey_recovery_approve) missing, expired, or target mismatch'
            USING ERRCODE = '42501';
    END IF;

    SELECT operation_mode INTO v_mode FROM tenants WHERE tenant_id = p_tenant_id;
    IF NOT FOUND OR v_mode IS NULL THEN
        RAISE EXCEPTION 'Tenant operation_mode not found (fail-closed) in passkey_approve_recovery_token'
            USING ERRCODE = '42501';
    END IF;
    SELECT COALESCE(recovery_cooldown_minutes, 15) INTO v_cooldown_mins
      FROM tenant_passkey_policies WHERE tenant_id = p_tenant_id;

    v_usable_after := NOW() + make_interval(mins => COALESCE(v_cooldown_mins, 15));
    v_expires_at   := v_usable_after + INTERVAL '15 minutes';

    UPDATE passkey_recovery_tokens prt
       SET status             = 'ACTIVE',
           second_approved_by = v_approver,
           usable_after       = v_usable_after,
           expires_at         = v_expires_at
     WHERE prt.token_id            = p_token_id
       AND prt.tenant_id           = p_tenant_id
       AND prt.status              = 'PENDING_APPROVAL'
       AND prt.approval_expires_at > NOW()
       AND prt.issued_by           <> v_approver
       AND prt.target_user_id      <> v_approver
    RETURNING prt.target_user_id, prt.issued_by, prt.oob_verification_ticket INTO v_rec;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Recovery token approval failed (invalid state or 3-party SoD violation)'
            USING ERRCODE = '42501';
    END IF;

    PERFORM audit_append(jsonb_build_object(
        'event_id', gen_random_uuid(), 'timestamp', NOW(),
        'tenant_id', p_tenant_id, 'actor_id', v_approver, 'actor_role', 'user',
        'assumed_role', v_role, 'approved_by', v_approver, 'approval_method', 'peer_approval',
        'operation_mode', v_mode, 'domain', 'auth',
        'resource_type', 'passkey_recovery_token', 'resource_id', p_token_id::TEXT,
        'action', 'auth:recovery_token_issued', 'decision', 'ALLOW',
        'reason', v_rec.oob_verification_ticket, 'trace_id', p_trace_id,
        'ip_address', host(p_ip_address), 'user_agent', p_user_agent,
        'diff_after', jsonb_build_object(
            'target_user_id', v_rec.target_user_id, 'issued_by', v_rec.issued_by,
            'approved_by', v_approver, 'oob_verification_ticket', v_rec.oob_verification_ticket,
            'usable_after', v_usable_after, 'expires_at', v_expires_at
        )
    ));

    RETURN QUERY SELECT p_token_id, v_usable_after, v_expires_at;
END;
$$;
ALTER FUNCTION passkey_approve_recovery_token(UUID, UUID, UUID, TEXT, INET, TEXT) OWNER TO ea_auth_owner;

CREATE OR REPLACE FUNCTION webauthn_consume_recovery_token_and_reset(
    p_tenant_id   UUID,
    p_token_hash  CHAR(64),
    p_client_hash CHAR(64)
)
RETURNS TABLE (
    target_user_id    UUID,
    token_id          UUID,
    enroll_session_id UUID,
    enroll_expires_at TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant     TEXT := NULLIF(current_setting('app.current_tenant_id', true), '');
    v_mode           TEXT;
    v_is_control_tgt BOOLEAN;
    v_enroll_id      UUID := gen_random_uuid();
    v_enroll_exp     TIMESTAMPTZ := NOW() + INTERVAL '5 minutes';
    v_rec            RECORD;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant::UUID <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context missing or mismatch in webauthn_consume_recovery_token_and_reset'
            USING ERRCODE = '42501';
    END IF;
    IF p_client_hash IS NULL OR length(p_client_hash) <> 64 THEN
        RAISE EXCEPTION 'bound_client_hash is required to consume recovery token'
            USING ERRCODE = '42501';
    END IF;

    SELECT operation_mode INTO v_mode FROM tenants WHERE tenant_id = p_tenant_id;
    IF NOT FOUND OR v_mode IS NULL THEN
        RAISE EXCEPTION 'Tenant operation_mode not found (fail-closed) in webauthn_consume_recovery_token_and_reset'
            USING ERRCODE = '42501';
    END IF;

    UPDATE passkey_recovery_tokens prt
       SET status            = 'CONSUMED',
           consumed_at       = NOW(),
           enroll_session_id = v_enroll_id,
           enroll_expires_at = v_enroll_exp
     WHERE prt.tenant_id         = p_tenant_id
       AND prt.token_hash        = p_token_hash
       AND prt.status            = 'ACTIVE'
       AND prt.usable_after     <= NOW()
       AND prt.expires_at        > NOW()
       AND prt.bound_client_hash = p_client_hash
    RETURNING prt.token_id, prt.target_user_id, prt.issued_by, prt.second_approved_by INTO v_rec;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Invalid, expired, cooldown-locked, client-mismatched, or already consumed recovery token'
            USING ERRCODE = '42501';
    END IF;

    SELECT EXISTS (
        SELECT 1 FROM user_assumeable_roles uar
         WHERE uar.tenant_id = p_tenant_id
           AND uar.user_id   = v_rec.target_user_id
           AND uar.role_id IN ('root-breakglass', 'pdp-admin', 'iam-admin', 'audit-admin')
    ) INTO v_is_control_tgt;

    IF COALESCE(v_mode = 'enterprise_strict' OR v_is_control_tgt, true)
       AND (v_rec.second_approved_by IS NULL
            OR v_rec.second_approved_by = v_rec.issued_by
            OR v_rec.second_approved_by = v_rec.target_user_id) THEN
        RAISE EXCEPTION 'Recovery token lacks valid 4-eyes approval for strict/control target'
            USING ERRCODE = '42501';
    END IF;

    UPDATE auth_session_families
       SET status     = 'REVOKED',
           revoked_at = NOW()
     WHERE tenant_id = p_tenant_id
       AND user_id   = v_rec.target_user_id
       AND status    = 'ACTIVE';

    UPDATE auth_refresh_tokens
       SET status = 'REVOKED'
     WHERE tenant_id = p_tenant_id
       AND user_id   = v_rec.target_user_id
       AND status    = 'ACTIVE';

    PERFORM set_config('app.internal_recovery_reset_token_id', v_rec.token_id::TEXT, true);
    UPDATE user_passkeys
       SET status        = 'REVOKED',
           revoked_at    = NOW(),
           revoked_by    = v_rec.target_user_id,
           revoke_reason = 'recovery_reset'
     WHERE tenant_id = p_tenant_id
       AND user_id   = v_rec.target_user_id
       AND status    = 'ACTIVE';
    PERFORM set_config('app.internal_recovery_reset_token_id', '', true);

    PERFORM pdp_revoke_privileged_sessions(
        p_tenant_id, v_rec.target_user_id, NULL, 'recovery_reset'
    );

    -- N-8: Recovery Token 消費と全鍵・全セッションリセットを同一 Tx 内で fail-closed 監査
    PERFORM audit_append(jsonb_build_object(
        'event_id', gen_random_uuid(), 'timestamp', NOW(),
        'tenant_id', p_tenant_id, 'actor_id', v_rec.target_user_id, 'actor_role', 'user',
        'operation_mode', v_mode, 'domain', 'auth',
        'resource_type', 'passkey_recovery_token', 'resource_id', v_rec.token_id::TEXT,
        'action', 'auth:recovery_token_consumed', 'decision', 'ALLOW',
        'reason', 'recovery_reset', 'trace_id', gen_random_uuid()::TEXT,
        'ip_address', '127.0.0.1', 'user_agent', 'recovery-consume',
        'diff_after', jsonb_build_object(
            'target_user_id', v_rec.target_user_id,
            'enroll_session_id', v_enroll_id,
            'enroll_expires_at', v_enroll_exp,
            'all_passkeys_revoked', true,
            'all_sessions_revoked', true
        )
    ));

    RETURN QUERY SELECT v_rec.target_user_id, v_rec.token_id, v_enroll_id, v_enroll_exp;
END;
$$;
ALTER FUNCTION webauthn_consume_recovery_token_and_reset(UUID, CHAR(64), CHAR(64)) OWNER TO ea_auth_owner;

CREATE OR REPLACE FUNCTION auth_admin_revoke_session_family(
    p_tenant_id UUID,
    p_family_id UUID,
    p_reason    TEXT DEFAULT 'admin_remote_revoke'
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant TEXT := NULLIF(current_setting('app.current_tenant_id', true), '');
    v_role       TEXT := COALESCE(current_setting('app.current_assumed_role', true), '');
    v_rec        RECORD;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant::UUID <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context missing or mismatch in auth_admin_revoke_session_family'
            USING ERRCODE = '42501';
    END IF;
    IF v_role NOT IN ('iam-admin', 'pdp-admin', 'root-breakglass') THEN
        RAISE EXCEPTION 'Unauthorized role for admin session family revocation'
            USING ERRCODE = '42501';
    END IF;

    UPDATE auth_session_families
       SET status     = 'REVOKED',
           revoked_at = NOW()
     WHERE tenant_id = p_tenant_id
       AND family_id = p_family_id
       AND status    = 'ACTIVE'
    RETURNING user_id, passkey_id INTO v_rec;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Active session family not found' USING ERRCODE = 'P0002';
    END IF;

    UPDATE auth_refresh_tokens
       SET status = 'REVOKED'
     WHERE family_id = p_family_id
       AND status    = 'ACTIVE';

    PERFORM pdp_revoke_privileged_sessions(p_tenant_id, v_rec.user_id, v_rec.passkey_id, p_reason);
END;
$$;
ALTER FUNCTION auth_admin_revoke_session_family(UUID, UUID, TEXT) OWNER TO ea_auth_owner;

CREATE OR REPLACE FUNCTION webauthn_revoke_dormant_passkeys()
RETURNS TABLE (tenant_id UUID, user_id UUID, passkey_id UUID, credential_id_hash CHAR(64))
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_tp RECORD;
BEGIN
    IF session_user <> 'ea_auth_scheduler' THEN
        RAISE EXCEPTION 'webauthn_revoke_dormant_passkeys may only be invoked by ea_auth_scheduler'
            USING ERRCODE = '42501';
    END IF;

    FOR v_tp IN
        SELECT tp.tenant_id, tp.dormant_revoke_days, tp.dormant_notify_before_days
          FROM tenant_passkey_policies tp
    LOOP
        PERFORM set_config('app.current_tenant_id', v_tp.tenant_id::TEXT, true);

        RETURN QUERY
        UPDATE user_passkeys up
           SET status        = 'REVOKED',
               revoked_at    = NOW(),
               revoked_by    = '00000000-0000-0000-0000-000000000000'::UUID,
               revoke_reason = 'dormant_auto_revoke'
         WHERE up.tenant_id = v_tp.tenant_id
           AND up.status = 'ACTIVE'
           AND up.is_breakglass_key = false
           AND COALESCE(up.last_used_at, up.created_at) < NOW() - make_interval(days => v_tp.dormant_revoke_days)
           AND up.dormant_notified_at IS NOT NULL
           AND up.dormant_notified_at <= NOW() - make_interval(days => v_tp.dormant_notify_before_days)
        RETURNING up.tenant_id, up.user_id, up.passkey_id, up.credential_id_hash;
    END LOOP;

    PERFORM set_config('app.current_tenant_id', '', true);
END;
$$;
ALTER FUNCTION webauthn_revoke_dormant_passkeys() OWNER TO ea_auth_owner;

CREATE OR REPLACE FUNCTION auth_issue_refresh_token(
    p_tenant_id       UUID,
    p_user_id         UUID,
    p_family_id       UUID,
    p_token_hash      CHAR(64),
    p_parent_token_id UUID,
    p_expires_at      TIMESTAMPTZ
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant TEXT := NULLIF(current_setting('app.current_tenant_id', true), '');
    v_token_id   UUID;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant::UUID <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context missing or mismatch in auth_issue_refresh_token'
            USING ERRCODE = '42501';
    END IF;

    PERFORM 1
      FROM auth_session_families asf
     WHERE asf.family_id = p_family_id
       AND asf.tenant_id = p_tenant_id
       AND asf.user_id   = p_user_id
       AND asf.status    = 'ACTIVE'
       FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Active session family mismatch for tenant/user in auth_issue_refresh_token'
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO auth_refresh_tokens (
        family_id, tenant_id, user_id, token_hash, parent_token_id, status, expires_at
    ) VALUES (
        p_family_id, p_tenant_id, p_user_id, p_token_hash, p_parent_token_id, 'ACTIVE', p_expires_at
    )
    RETURNING token_id INTO v_token_id;

    RETURN v_token_id;
END;
$$;
ALTER FUNCTION auth_issue_refresh_token(UUID, UUID, UUID, CHAR(64), UUID, TIMESTAMPTZ) OWNER TO ea_auth_owner;

CREATE OR REPLACE FUNCTION auth_rotate_refresh_token(
    p_tenant_id      UUID,
    p_old_token_hash CHAR(64),
    p_new_token_hash CHAR(64),
    p_new_expires_at TIMESTAMPTZ
)
RETURNS TABLE (
    outcome      VARCHAR(24),
    family_id    UUID,
    user_id      UUID,
    passkey_id   UUID,
    new_token_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant TEXT := NULLIF(current_setting('app.current_tenant_id', true), '');
    v_tok        RECORD;
    v_fam_status VARCHAR(24);
    v_passkey_id UUID;
    v_new_id     UUID;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant::UUID <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context missing or mismatch in auth_rotate_refresh_token'
            USING ERRCODE = '42501';
    END IF;

    SELECT art.token_id, art.family_id, art.user_id, art.status, art.expires_at
      INTO v_tok
      FROM auth_refresh_tokens art
     WHERE art.tenant_id  = p_tenant_id
       AND art.token_hash = p_old_token_hash
       FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'NOT_FOUND'::VARCHAR(24), NULL::UUID, NULL::UUID, NULL::UUID, NULL::UUID;
        RETURN;
    END IF;

    SELECT asf.status, asf.passkey_id
      INTO v_fam_status, v_passkey_id
      FROM auth_session_families asf
     WHERE asf.family_id = v_tok.family_id
       FOR UPDATE;

    IF v_tok.status IN ('ROTATED', 'REVOKED', 'COMPROMISED') OR v_fam_status <> 'ACTIVE' THEN
        UPDATE auth_session_families
           SET status     = 'COMPROMISED',
               revoked_at = COALESCE(revoked_at, NOW())
         WHERE family_id = v_tok.family_id;

        UPDATE auth_refresh_tokens
           SET status = 'COMPROMISED'
         WHERE family_id = v_tok.family_id
           AND status IN ('ACTIVE', 'ROTATED');

        PERFORM pdp_revoke_privileged_sessions(
            p_tenant_id, v_tok.user_id, v_passkey_id, 'refresh_token_reuse_detected'
        );

        RETURN QUERY SELECT 'REUSE_DETECTED'::VARCHAR(24), v_tok.family_id, v_tok.user_id, v_passkey_id, NULL::UUID;
        RETURN;
    END IF;

    IF v_tok.expires_at <= NOW() THEN
        UPDATE auth_refresh_tokens SET status = 'REVOKED' WHERE token_id = v_tok.token_id;
        RETURN QUERY SELECT 'EXPIRED'::VARCHAR(24), v_tok.family_id, v_tok.user_id, v_passkey_id, NULL::UUID;
        RETURN;
    END IF;

    UPDATE auth_refresh_tokens
       SET status  = 'ROTATED',
           used_at = NOW()
     WHERE token_id = v_tok.token_id;

    INSERT INTO auth_refresh_tokens (
        family_id, tenant_id, user_id, token_hash, parent_token_id, status, expires_at
    ) VALUES (
        v_tok.family_id, p_tenant_id, v_tok.user_id, p_new_token_hash, v_tok.token_id, 'ACTIVE', p_new_expires_at
    )
    RETURNING token_id INTO v_new_id;

    UPDATE auth_session_families
       SET last_rotated_at = NOW()
     WHERE family_id = v_tok.family_id;

    RETURN QUERY SELECT 'ROTATED'::VARCHAR(24), v_tok.family_id, v_tok.user_id, v_passkey_id, v_new_id;
END;
$$;
ALTER FUNCTION auth_rotate_refresh_token(UUID, CHAR(64), CHAR(64), TIMESTAMPTZ) OWNER TO ea_auth_owner;

CREATE OR REPLACE FUNCTION auth_compromise_session_family(
    p_tenant_id UUID,
    p_family_id UUID,
    p_reason    TEXT DEFAULT 'dpop_binding_mismatch'
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant TEXT := NULLIF(current_setting('app.current_tenant_id', true), '');
    v_rec        RECORD;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant::UUID <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context missing or mismatch in auth_compromise_session_family'
            USING ERRCODE = '42501';
    END IF;

    UPDATE auth_session_families
       SET status     = 'COMPROMISED',
           revoked_at = COALESCE(revoked_at, NOW())
     WHERE tenant_id = p_tenant_id
       AND family_id = p_family_id
    RETURNING user_id, passkey_id INTO v_rec;

    IF NOT FOUND THEN
        RETURN;
    END IF;

    UPDATE auth_refresh_tokens
       SET status = 'COMPROMISED'
     WHERE family_id = p_family_id
       AND status IN ('ACTIVE', 'ROTATED');

    PERFORM pdp_revoke_privileged_sessions(p_tenant_id, v_rec.user_id, v_rec.passkey_id, p_reason);
END;
$$;
ALTER FUNCTION auth_compromise_session_family(UUID, UUID, TEXT) OWNER TO ea_auth_owner;

CREATE OR REPLACE FUNCTION webauthn_consume_enroll_session(
    p_tenant_id         UUID,
    p_user_id           UUID,
    p_enroll_session_id UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ctx_tenant TEXT := NULLIF(current_setting('app.current_tenant_id', true), '');
    v_row_count  INTEGER;
BEGIN
    IF v_ctx_tenant IS NULL OR v_ctx_tenant::UUID <> p_tenant_id THEN
        RAISE EXCEPTION 'Tenant context missing or mismatch in webauthn_consume_enroll_session'
            USING ERRCODE = '42501';
    END IF;

    UPDATE passkey_recovery_tokens
       SET enroll_consumed_at = NOW()
     WHERE tenant_id          = p_tenant_id
       AND target_user_id     = p_user_id
       AND enroll_session_id  = p_enroll_session_id
       AND status             = 'CONSUMED'
       AND enroll_consumed_at IS NULL
       AND enroll_expires_at  > NOW();

    GET DIAGNOSTICS v_row_count = ROW_COUNT;
    RETURN v_row_count = 1;
END;
$$;
ALTER FUNCTION webauthn_consume_enroll_session(UUID, UUID, UUID) OWNER TO ea_auth_owner;

-- 8. 最小権限 GRANT
REVOKE ALL ON TABLE tenant_passkey_policies, user_passkeys, webauthn_challenges,
                    auth_session_families, auth_refresh_tokens, passkey_recovery_tokens FROM PUBLIC;
REVOKE ALL ON FUNCTION webauthn_lookup_credential_for_login(UUID, BYTEA) FROM PUBLIC;
REVOKE ALL ON FUNCTION webauthn_record_login_success(UUID, UUID, BIGINT, BOOLEAN, INET) FROM PUBLIC;
REVOKE ALL ON FUNCTION webauthn_freeze_cloned_credential(UUID, UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION passkey_issue_recovery_token(UUID, UUID, CHAR(64), VARCHAR(128), CHAR(64), TEXT, INET, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION passkey_approve_recovery_token(UUID, UUID, UUID, TEXT, INET, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION webauthn_consume_recovery_token_and_reset(UUID, CHAR(64), CHAR(64)) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_admin_revoke_session_family(UUID, UUID, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION webauthn_revoke_dormant_passkeys() FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_issue_refresh_token(UUID, UUID, UUID, CHAR(64), UUID, TIMESTAMPTZ) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_rotate_refresh_token(UUID, CHAR(64), CHAR(64), TIMESTAMPTZ) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_compromise_session_family(UUID, UUID, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION webauthn_consume_enroll_session(UUID, UUID, UUID) FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON TABLE tenant_passkey_policies TO ea_app_role;
GRANT SELECT, INSERT ON TABLE user_passkeys TO ea_app_role;
GRANT UPDATE (
    device_label, os_info, status, last_used_at, last_used_ip, dormant_notified_at,
    sign_count, backup_state, frozen_at, revoked_at, revoked_by, revoke_reason
) ON TABLE user_passkeys TO ea_app_role;
GRANT SELECT, INSERT, DELETE ON TABLE webauthn_challenges TO ea_app_role;
GRANT UPDATE (verified_at) ON TABLE webauthn_challenges TO ea_app_role;
GRANT SELECT, INSERT ON TABLE auth_session_families TO ea_app_role;
GRANT UPDATE (status, revoked_at) ON TABLE auth_session_families TO ea_app_role;
GRANT SELECT ON TABLE auth_refresh_tokens TO ea_app_role;
GRANT SELECT (
    token_id, tenant_id, target_user_id, issued_by, second_approved_by,
    oob_verification_ticket, status, approval_expires_at, usable_after, expires_at,
    consumed_at, enroll_session_id, enroll_expires_at, created_at
) ON TABLE passkey_recovery_tokens TO ea_app_role;

GRANT EXECUTE ON FUNCTION webauthn_lookup_credential_for_login(UUID, BYTEA) TO ea_app_role;
GRANT EXECUTE ON FUNCTION webauthn_record_login_success(UUID, UUID, BIGINT, BOOLEAN, INET) TO ea_app_role;
GRANT EXECUTE ON FUNCTION webauthn_freeze_cloned_credential(UUID, UUID) TO ea_app_role;
GRANT EXECUTE ON FUNCTION passkey_issue_recovery_token(UUID, UUID, CHAR(64), VARCHAR(128), CHAR(64), TEXT, INET, TEXT) TO ea_app_role;
GRANT EXECUTE ON FUNCTION passkey_approve_recovery_token(UUID, UUID, UUID, TEXT, INET, TEXT) TO ea_app_role;
GRANT EXECUTE ON FUNCTION webauthn_consume_recovery_token_and_reset(UUID, CHAR(64), CHAR(64)) TO ea_app_role;
GRANT EXECUTE ON FUNCTION auth_admin_revoke_session_family(UUID, UUID, TEXT) TO ea_app_role;
GRANT EXECUTE ON FUNCTION auth_issue_refresh_token(UUID, UUID, UUID, CHAR(64), UUID, TIMESTAMPTZ) TO ea_app_role;
GRANT EXECUTE ON FUNCTION auth_rotate_refresh_token(UUID, CHAR(64), CHAR(64), TIMESTAMPTZ) TO ea_app_role;
GRANT EXECUTE ON FUNCTION auth_compromise_session_family(UUID, UUID, TEXT) TO ea_app_role;
GRANT EXECUTE ON FUNCTION webauthn_consume_enroll_session(UUID, UUID, UUID) TO ea_app_role;
GRANT EXECUTE ON FUNCTION webauthn_revoke_dormant_passkeys() TO ea_auth_scheduler;
