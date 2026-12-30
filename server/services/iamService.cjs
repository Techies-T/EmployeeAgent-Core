'use strict';

const crypto = require('crypto');
const db = require('../db.cjs');

// ============================================================================
// ZTA ロール階層・職務分掌（SoD）・Permission Boundary サービス（第5章準拠）
// ============================================================================

const CONTROL_ROLES = Object.freeze([
    'root-breakglass',
    'iam-admin',
    'pdp-admin',
    'audit-admin'
]);

const DOMAIN_ADMIN_ROLES = Object.freeze([
    'mcp-admin',
    'knowledge-admin'
]);

const JIT_EDITOR_ROLES = Object.freeze([
    'mcp-pdp-editor',
    'knowledge-pdp-editor'
]);

const ROLE_CATALOG = Object.freeze({
    user: {
        role_id: 'user',
        displayName: '一般ユーザー (user)',
        category: 'base',
        scope: 'workspace',
        domains: [],
        maxTtlMinutes: 0
    },
    'root-breakglass': {
        role_id: 'root-breakglass',
        displayName: 'Root (Break-Glass)',
        category: 'control',
        scope: 'tenant',
        domains: ['mcp', 'knowledge', 'iam', 'system'],
        maxTtlMinutes: 30
    },
    'iam-admin': {
        role_id: 'iam-admin',
        displayName: 'IAM Admin',
        category: 'control',
        scope: 'tenant',
        domains: ['iam'],
        maxTtlMinutes: 120
    },
    'pdp-admin': {
        role_id: 'pdp-admin',
        displayName: 'PDP-Admin',
        category: 'control',
        scope: 'tenant',
        domains: ['mcp', 'knowledge', 'iam', 'system'],
        maxTtlMinutes: 120
    },
    'audit-admin': {
        role_id: 'audit-admin',
        displayName: 'Audit Admin',
        category: 'control',
        scope: 'tenant',
        domains: ['mcp', 'knowledge', 'iam', 'system'],
        maxTtlMinutes: 120
    },
    'mcp-admin': {
        role_id: 'mcp-admin',
        displayName: 'mcp-admin',
        category: 'domain_admin',
        scope: 'workspace',
        domains: ['mcp'],
        maxTtlMinutes: 120
    },
    'mcp-pdp-editor': {
        role_id: 'mcp-pdp-editor',
        displayName: 'mcp-pdp-editor',
        category: 'jit_editor',
        scope: 'workspace',
        domains: ['mcp'],
        maxTtlMinutes: 120
    },
    'knowledge-admin': {
        role_id: 'knowledge-admin',
        displayName: 'knowledge-admin',
        category: 'domain_admin',
        scope: 'workspace',
        domains: ['knowledge'],
        maxTtlMinutes: 120
    },
    'knowledge-pdp-editor': {
        role_id: 'knowledge-pdp-editor',
        displayName: 'knowledge-pdp-editor',
        category: 'jit_editor',
        scope: 'workspace',
        domains: ['knowledge'],
        maxTtlMinutes: 120
    }
});

const DEFAULT_BOUNDARIES = Object.freeze({
    'standard-user-boundary': {
        boundary_id: 'standard-user-boundary',
        allowed_roles: ['user'],
        denied_actions: ['iam:*', 'pdp:*', 'audit:admin:*', 'breakglass:*']
    },
    'domain-admin-boundary': {
        boundary_id: 'domain-admin-boundary',
        allowed_roles: ['user', 'mcp-admin', 'mcp-pdp-editor', 'knowledge-admin', 'knowledge-pdp-editor'],
        denied_actions: ['iam:*', 'breakglass:*']
    },
    'control-admin-boundary': {
        boundary_id: 'control-admin-boundary',
        allowed_roles: ['user', 'iam-admin', 'pdp-admin', 'audit-admin', 'mcp-admin', 'mcp-pdp-editor', 'knowledge-admin', 'knowledge-pdp-editor'],
        denied_actions: ['breakglass:*']
    },
    'breakglass-boundary': {
        boundary_id: 'breakglass-boundary',
        allowed_roles: ['user', 'root-breakglass', 'iam-admin', 'pdp-admin', 'audit-admin', 'mcp-admin', 'mcp-pdp-editor', 'knowledge-admin', 'knowledge-pdp-editor'],
        denied_actions: []
    }
});

const SYSTEM_SCHEDULER_ACTOR_ID = '00000000-0000-0000-0000-000000000000';
const CONTROL_ROLE_COOLDOWN_MINUTES = 15;

class ZtaSecurityError extends Error {
    constructor(statusCode, code, message, details = {}) {
        super(message);
        this.name = 'ZtaSecurityError';
        this.statusCode = statusCode;
        this.code = code;
        this.details = details;
    }
}

function isControlRole(roleId) {
    return CONTROL_ROLES.includes(roleId);
}

function isJitEditorRole(roleId) {
    return JIT_EDITOR_ROLES.includes(roleId) || (typeof roleId === 'string' && roleId.endsWith('-pdp-editor'));
}

function getDomainForRole(roleId) {
    if (roleId === 'mcp-admin' || roleId === 'mcp-pdp-editor') return 'mcp';
    if (roleId === 'knowledge-admin' || roleId === 'knowledge-pdp-editor') return 'knowledge';
    if (roleId === 'iam-admin') return 'iam';
    if (roleId === 'pdp-admin' || roleId === 'root-breakglass') return 'system';
    if (typeof roleId === 'string' && roleId.endsWith('-admin')) {
        return roleId.slice(0, -'-admin'.length);
    }
    if (typeof roleId === 'string' && roleId.endsWith('-pdp-editor')) {
        return roleId.slice(0, -'-pdp-editor'.length);
    }
    return null;
}

function isWorkspaceScopedRole(roleId) {
    if (ROLE_CATALOG[roleId]) {
        return ROLE_CATALOG[roleId].scope === 'workspace';
    }
    return Boolean(getDomainForRole(roleId) && !['iam', 'system'].includes(getDomainForRole(roleId)));
}

// ============================================================================
// ハードコード SoD 5 不変条件（PDP ポリシーで上書き不可）
// ============================================================================

function assertNoStandingPrivileges(assumedRole, roleSessionId = null) {
    if (!assumedRole || assumedRole === 'user' || !roleSessionId) {
        throw new ZtaSecurityError(
            403,
            'ZERO_STANDING_PRIVILEGES',
            '常時権限ゼロ（Zero Standing Privileges）により、管理操作の実行には明示的な Change Role（AssumeRole）が必要です。'
        );
    }
}

function assertNoSelfRoleAssignment(actorId, targetUserId) {
    if (!actorId || !targetUserId || String(actorId) === String(targetUserId)) {
        throw new ZtaSecurityError(
            403,
            'SOD_SELF_ESCALATION_BLOCKED',
            '職務分掌（SoD）違反: 自身へのロール割り当ておよび自身の Permission Boundary 変更は全面禁止されています。'
        );
    }
}

function assertNoSelfApproval({ operationMode, grantType = 'REQUEST', requestedBy, granteeUserId, approvedBy }) {
    if (operationMode !== 'enterprise_strict') return;
    if (!approvedBy) {
        throw new ZtaSecurityError(403, 'SOD_APPROVER_REQUIRED', 'Enterprise Strict モードでは他者承認が必須です。');
    }
    if (grantType === 'REQUEST') {
        if (String(approvedBy) === String(requestedBy) || String(approvedBy) === String(granteeUserId)) {
            throw new ZtaSecurityError(
                403,
                'SOD_SELF_APPROVAL_BLOCKED',
                '職務分掌（SoD）違反: Enterprise Strict モードでは自身の JIT 申請に対する自己承認は禁止されています。'
            );
        }
    } else if (grantType === 'PUSH') {
        if (String(approvedBy) === String(granteeUserId)) {
            throw new ZtaSecurityError(
                403,
                'SOD_SELF_PUSH_GRANT_BLOCKED',
                '職務分掌（SoD）違反: Enterprise Strict モードでは自分宛の JIT プッシュ付与は禁止されています。'
            );
        }
    }
}

function matchesWildcardAction(pattern, action) {
    if (pattern === '*' || pattern === action) return true;
    if (pattern.endsWith('*')) {
        return String(action).startsWith(pattern.slice(0, -1));
    }
    return false;
}

function assertPermissionBoundary(boundary, { targetRole = null, action = null } = {}) {
    const effBoundary = boundary || DEFAULT_BOUNDARIES['standard-user-boundary'];
    const allowedRoles = Array.isArray(effBoundary.allowed_roles)
        ? effBoundary.allowed_roles
        : JSON.parse(effBoundary.allowed_roles || '["user"]');
    const deniedActions = Array.isArray(effBoundary.denied_actions)
        ? effBoundary.denied_actions
        : JSON.parse(effBoundary.denied_actions || '[]');

    if (targetRole && !allowedRoles.includes(targetRole)) {
        throw new ZtaSecurityError(
            403,
            'PERMISSION_BOUNDARY_DENIED',
            `Permission Boundary (${effBoundary.boundary_id}) によりロール '${targetRole}' の行使は遮断されました。`,
            { boundaryId: effBoundary.boundary_id, targetRole }
        );
    }
    if (action && deniedActions.some((p) => matchesWildcardAction(p, action))) {
        throw new ZtaSecurityError(
            403,
            'PERMISSION_BOUNDARY_ACTION_DENIED',
            `Permission Boundary (${effBoundary.boundary_id}) により操作 '${action}' は遮断されました。`,
            { boundaryId: effBoundary.boundary_id, action }
        );
    }
}

function assertControlRoleFourEyes({ operationMode, roleId, actorId, targetUserId, secondApprovedBy, cooldownMinutes = CONTROL_ROLE_COOLDOWN_MINUTES }) {
    if (operationMode !== 'enterprise_strict' || !isControlRole(roleId)) {
        return { requiresSecondApproval: false, effectiveAfter: new Date() };
    }
    if (!secondApprovedBy
        || String(secondApprovedBy) === String(actorId)
        || String(secondApprovedBy) === String(targetUserId)) {
        throw new ZtaSecurityError(
            403,
            'SOD_4EYES_REQUIRED',
            `Enterprise Strict モードでの統制系ロール '${roleId}' 付与には、発行者・対象者以外の第二承認者（4-eyes）が必要です。`
        );
    }
    const mins = Math.max(CONTROL_ROLE_COOLDOWN_MINUTES, Number(cooldownMinutes) || CONTROL_ROLE_COOLDOWN_MINUTES);
    return {
        requiresSecondApproval: true,
        effectiveAfter: new Date(Date.now() + mins * 60 * 1000)
    };
}

// ============================================================================
// 疎結合アダプタ（監査 fail-closed 記録 ＆ reauth_proof 検証）
// ============================================================================

function canonicalizeJcs(val) {
    if (val === null || val === undefined) return 'null';
    if (typeof val !== 'object') return JSON.stringify(val);
    if (Array.isArray(val)) {
        return '[' + val.map((item) => canonicalizeJcs(item)).join(',') + ']';
    }
    const keys = Object.keys(val).sort();
    return '{' + keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(val[k])}`).join(',') + '}';
}

function formatUtcMicros(dateInput) {
    const d = dateInput instanceof Date ? dateInput : new Date(dateInput || Date.now());
    const iso = d.toISOString();
    return iso.replace(/\.(\d{3})Z$/, '.$1000Z');
}

async function appendAuditFailClosed(tx, event, deps = {}) {
    let auditService = null;
    try {
        auditService = require('./auditService.cjs');
    } catch (err) {
        if (err.code !== 'MODULE_NOT_FOUND') throw err;
    }

    const genId = () => (auditService && typeof auditService.generateUuidV7 === 'function'
        ? auditService.generateUuidV7()
        : crypto.randomUUID());
    const fmtTs = (d) => (auditService && typeof auditService.formatUtcMicros === 'function'
        ? auditService.formatUtcMicros(d)
        : formatUtcMicros(d));
    const normUuid = (v, fb = null) => {
        if (v === null || v === undefined || v === '') return fb;
        if (auditService && typeof auditService.normalizeUuidOrDeterministic === 'function') {
            return auditService.normalizeUuidOrDeterministic(v, fb);
        }
        return String(v).toLowerCase();
    };
    const sanitize = (v) => (auditService && typeof auditService.sanitizeAuditPayload === 'function'
        ? auditService.sanitizeAuditPayload(v)
        : v);

    const normalizedEvent = {
        event_id: event.event_id || genId(),
        timestamp: fmtTs(event.timestamp || new Date()),
        tenant_id: normUuid(event.tenant_id, db.DEFAULT_TENANT_ID),
        workspace_id: normUuid(event.workspace_id, null),
        actor_id: normUuid(event.actor_id, SYSTEM_SCHEDULER_ACTOR_ID),
        actor_role: event.actor_role || 'user',
        assumed_role: event.assumed_role || null,
        role_session_id: normUuid(event.role_session_id, null),
        jit_lease_id: normUuid(event.jit_lease_id, null),
        approved_by: normUuid(event.approved_by, null),
        approval_method: event.approval_method || null,
        operation_mode: event.operation_mode === 'enterprise_strict' ? 'enterprise_strict' : 'solo',
        reason: event.reason ? String(sanitize(String(event.reason))).slice(0, 1000) : null,
        domain: event.domain || 'system',
        resource_type: event.resource_type || 'unknown',
        resource_id: event.resource_id !== undefined && event.resource_id !== null ? String(event.resource_id) : null,
        action: event.action || 'unknown',
        decision: ['ALLOW', 'DENY', 'ERROR'].includes(String(event.decision || 'ALLOW').toUpperCase())
            ? String(event.decision || 'ALLOW').toUpperCase()
            : 'ALLOW',
        policy_version: event.policy_version !== undefined && event.policy_version !== null
            ? Number.parseInt(event.policy_version, 10)
            : null,
        diff_before: event.diff_before !== undefined && event.diff_before !== null ? sanitize(event.diff_before) : null,
        diff_after: event.diff_after !== undefined && event.diff_after !== null ? sanitize(event.diff_after) : null,
        trace_id: String(event.trace_id || genId()),
        ip_address: String(event.ip_address || '127.0.0.1').replace(/^::ffff:/, ''),
        user_agent: String(event.user_agent || 'ea-core/1.0').slice(0, 512)
    };

    if (typeof deps.appendAuditEvent === 'function') {
        return deps.appendAuditEvent(normalizedEvent, { tx });
    }

    // PostgreSQL path: run audit_append(JSONB) inside the exact same transaction (fail-closed)
    if (tx.dbType === 'postgres') {
        if (auditService && typeof auditService.appendAuditEvent === 'function' && tx.rawClient) {
            const res = await auditService.appendAuditEvent(normalizedEvent, {
                pgClient: tx.rawClient,
                failClosed: true
            });
            return res && res.event_id ? res.event_id : normalizedEvent.event_id;
        }
        const row = await tx.get('SELECT audit_append($1::jsonb) AS event_id', [JSON.stringify(normalizedEvent)]);
        return row ? row.event_id : normalizedEvent.event_id;
    }

    // SQLite path: already inside BEGIN IMMEDIATE via db.withRlsTransaction; write atomically
    // using auditService's canonical JCS hash chain so verifyAuditChain() verifies as VERIFIED.
    const genesis = auditService && typeof auditService.computeGenesisHash === 'function'
        ? auditService.computeGenesisHash(normalizedEvent.tenant_id)
        : crypto.createHash('sha256').update(`EA-AUDIT-GENESIS-V1|${normalizedEvent.tenant_id}`).digest('hex');

    await tx.run(
        `INSERT OR IGNORE INTO audit_tenant_chains (tenant_id, last_seq, last_hash) VALUES (?, 0, ?)`,
        [normalizedEvent.tenant_id, genesis]
    );
    const chain = await tx.get(
        `SELECT last_seq, last_hash FROM audit_tenant_chains WHERE tenant_id = ?`,
        [normalizedEvent.tenant_id]
    );
    const nextSeq = Number(chain.last_seq) + 1;
    const prevHash = chain.last_hash;

    const fullRow = {
        ...normalizedEvent,
        tenant_seq: nextSeq,
        prev_hash: prevHash
    };

    const integrityHash = auditService && typeof auditService.computeIntegrityHash === 'function'
        ? auditService.computeIntegrityHash(fullRow, prevHash)
        : crypto.createHash('sha256').update(`${canonicalizeJcs(fullRow)}|${prevHash}`).digest('hex');

    await tx.run(
        `INSERT INTO audit_logs (
            event_id, tenant_seq, timestamp, tenant_id, workspace_id,
            actor_id, actor_role, assumed_role, role_session_id, jit_lease_id,
            approved_by, approval_method, operation_mode, reason, domain,
            resource_type, resource_id, action, decision, policy_version,
            diff_before, diff_after, trace_id, ip_address, user_agent,
            prev_hash, integrity_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
            normalizedEvent.event_id, nextSeq, normalizedEvent.timestamp,
            normalizedEvent.tenant_id, normalizedEvent.workspace_id,
            normalizedEvent.actor_id, normalizedEvent.actor_role, normalizedEvent.assumed_role,
            normalizedEvent.role_session_id, normalizedEvent.jit_lease_id,
            normalizedEvent.approved_by, normalizedEvent.approval_method,
            normalizedEvent.operation_mode, normalizedEvent.reason, normalizedEvent.domain,
            normalizedEvent.resource_type, normalizedEvent.resource_id, normalizedEvent.action,
            normalizedEvent.decision, normalizedEvent.policy_version,
            normalizedEvent.diff_before !== null ? JSON.stringify(normalizedEvent.diff_before) : null,
            normalizedEvent.diff_after !== null ? JSON.stringify(normalizedEvent.diff_after) : null,
            normalizedEvent.trace_id, normalizedEvent.ip_address, normalizedEvent.user_agent,
            prevHash, integrityHash
        ]
    );
    await tx.run(
        `UPDATE audit_tenant_chains SET last_seq = ?, last_hash = ?, updated_at = ? WHERE tenant_id = ?`,
        [nextSeq, integrityHash, fmtTs(new Date()), normalizedEvent.tenant_id]
    );

    // SQLite 運用時は専用監査コンソールが参照する audit_database.sqlite へもハッシュチェーン付きでミラー追記する
    // （PostgreSQL 運用時は同一 DB の audit_logs へ直接書き込まれるため不要、テスト実行時は一時 DB を汚さないよう除外）
    if (
        process.env.NODE_ENV !== 'test'
        && !process.env.SQLITE_DB_PATH
        && auditService
        && typeof auditService.appendAuditEvent === 'function'
    ) {
        try {
            await auditService.appendAuditEvent({
                ...normalizedEvent,
                event_id: genId()
            }, { failClosed: false });
        } catch (mirrorErr) {
            console.error('[ZTA IAM] Failed to mirror SQLite audit event to audit_database.sqlite:', mirrorErr.message);
        }
    }

    return normalizedEvent.event_id;
}

async function recordDenyEvent(event, deps = {}) {
    try {
        await db.withRlsTransaction('ea_app_role', { tenant_id: event.tenant_id || db.DEFAULT_TENANT_ID }, async (tx) => {
            await appendAuditFailClosed(tx, { ...event, action: event.action || 'authz:deny', decision: 'DENY' }, deps);
        });
    } catch (err) {
        console.error('[ZTA IAM] Failed to persist DENY audit event:', err.message);
    }
}

async function verifyReauthProofAdapter(tx, params, deps = {}) {
    const {
        tenantId,
        workspaceId = null,
        actorId,
        intent,
        targetRoleOrLeaseId,
        granteeUserId = null,
        operationMode = 'solo',
        reauthProof,
        requireDeviceBound = false
    } = params;

    if (!reauthProof || typeof reauthProof !== 'object') {
        throw new ZtaSecurityError(400, 'REAUTH_PROOF_REQUIRED', '再認証証跡（reauth_proof）が必須です。');
    }

    const method = reauthProof.method;
    if (operationMode === 'enterprise_strict' && method !== 'webauthn_passkey') {
        throw new ZtaSecurityError(
            403,
            'PASSKEY_REAUTH_REQUIRED',
            'Enterprise Strict モードではパスキー（webauthn_passkey）による Fresh Assertion 再認証が必須です。'
        );
    }

    if (reauthProof.intent && reauthProof.intent !== intent) {
        throw new ZtaSecurityError(403, 'REAUTH_CONTEXT_MISMATCH', 'reauth_proof の操作種別（intent）が一致しません。');
    }
    if (reauthProof.target_role_or_lease_id && String(reauthProof.target_role_or_lease_id) !== String(targetRoleOrLeaseId)) {
        throw new ZtaSecurityError(403, 'REAUTH_CONTEXT_MISMATCH', 'reauth_proof の対象ロール／リースが一致しません。');
    }

    // Check if user holds any active passkey — enrolled users MUST NOT use fallback methods (C-1)
    if (method !== 'webauthn_passkey') {
        try {
            const activeCred = await tx.get(
                `SELECT passkey_id, credential_id_hash FROM user_passkeys
                  WHERE tenant_id = ? AND user_id = ? AND status = 'ACTIVE' LIMIT 1`,
                [tenantId, actorId]
            );
            if (activeCred) {
                throw new ZtaSecurityError(
                    403,
                    'PASSKEY_REQUIRED_FOR_ENROLLED_USER',
                    '有効なパスキーを保有するユーザーはフォールバック再認証を使用できません。パスキーで再認証してください。'
                );
            }
        } catch (err) {
            if (err instanceof ZtaSecurityError) throw err;
        }
    }

    if (typeof deps.verifyReauthProof === 'function') {
        return deps.verifyReauthProof({
            tx,
            tenantId,
            workspaceId,
            actorId,
            intent,
            targetRoleOrLeaseId,
            granteeUserId,
            operationMode,
            reauthProof,
            requireDeviceBound
        });
    }

    if (method === 'webauthn_passkey') {
        let passkeyService = null;
        try {
            passkeyService = require('./passkeyService.cjs');
        } catch (err) {
            if (err.code !== 'MODULE_NOT_FOUND') throw err;
        }
        if (passkeyService && typeof passkeyService.verifyReauthProof === 'function') {
            return passkeyService.verifyReauthProof({
                tx,
                tenantId,
                workspaceId,
                actorId,
                intent,
                targetRoleOrLeaseId,
                granteeUserId,
                reauthProof,
                requireDeviceBound
            });
        }
        throw new ZtaSecurityError(
            503,
            'PASSKEY_VERIFIER_UNAVAILABLE',
            'パスキー再認証検証サービスが利用できません（fail-closed）。'
        );
    }

    // C-1 Fail-Closed: Unverified Solo fallback methods (totp_mfa / password_fallback) are strictly rejected
    // until a server-side cryptographic challenge & credential verifier is provisioned.
    if (operationMode !== 'solo') {
        throw new ZtaSecurityError(403, 'FALLBACK_FORBIDDEN_IN_STRICT', 'Enterprise Strict モードでのフォールバック再認証は禁止されています。');
    }
    throw new ZtaSecurityError(
        403,
        'PASSKEY_REAUTH_REQUIRED',
        '再認証には検証済みパスキー（webauthn_passkey）による Fresh Assertion が必須です（未検証フォールバックは無効化されています）。'
    );
}

// ============================================================================
// 4-Eyes 承認レコード（M-11: 生 UUID 申告禁止・承認者本人のセッション＆Fresh Reauth 必須）
// ============================================================================

async function ensureSqliteApprovalTable(tx) {
    if (tx.dbType === 'postgres') return;
    await tx.run(`CREATE TABLE IF NOT EXISTS approval_requests (
        approval_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        intent TEXT NOT NULL,
        target_id TEXT NOT NULL,
        requested_by TEXT NOT NULL,
        approved_by TEXT NOT NULL,
        approver_role TEXT NOT NULL,
        reason TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'APPROVED' CHECK (status IN ('APPROVED', 'CONSUMED', 'REVOKED', 'EXPIRED')),
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        expires_at DATETIME NOT NULL,
        consumed_at DATETIME NULL,
        CHECK (requested_by <> approved_by)
    )`);
}

/**
 * 第二承認者本人が自身のセッション＋Fresh Reauth で 4-eyes 承認レコードを作成する（M-11）
 */
async function createFourEyesApproval(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        approverId,
        assumedRole,
        roleSessionId,
        requestedBy,
        intent,
        targetId,
        reason,
        ttlMinutes = 15,
        reauthProof,
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    assertNoStandingPrivileges(assumedRole, roleSessionId);
    if (!['iam-admin', 'pdp-admin', 'root-breakglass'].includes(assumedRole)) {
        throw new ZtaSecurityError(403, 'CONTROL_ROLE_REQUIRED', '4-eyes 承認レコードの作成には統制系ロール（iam-admin / pdp-admin / root-breakglass）が必要です。');
    }
    if (!requestedBy || String(requestedBy) === String(approverId)) {
        throw new ZtaSecurityError(403, 'SOD_SELF_APPROVAL_BLOCKED', '自身の操作に対する 4-eyes 承認レコードは作成できません。');
    }
    if (!intent || !targetId) {
        throw new ZtaSecurityError(400, 'INVALID_APPROVAL_TARGET', '承認対象の intent および target_id が必須です。');
    }
    if (!reason || String(reason).trim().length < 5) {
        throw new ZtaSecurityError(400, 'INVALID_REASON', '承認理由（reason）は 5 文字以上で入力してください。');
    }

    const rlsCtx = { tenant_id: tenantId, actor_id: approverId, assumed_role: assumedRole };
    return db.withRlsTransaction('ea_pdp_control_writer', rlsCtx, async (tx) => {
        await ensureSqliteApprovalTable(tx);
        const operationMode = await getTenantOperationMode(tx, tenantId);

        await verifyReauthProofAdapter(tx, {
            tenantId,
            workspaceId: null,
            actorId: approverId,
            intent: `four_eyes:${intent}`,
            targetRoleOrLeaseId: String(targetId),
            granteeUserId: requestedBy,
            operationMode,
            reauthProof,
            requireDeviceBound: operationMode === 'enterprise_strict'
        }, deps);

        const approvalId = crypto.randomUUID();
        const safeTtl = Math.min(Math.max(Number(ttlMinutes) || 15, 5), 60);
        const now = new Date();
        const expiresAt = new Date(now.getTime() + safeTtl * 60 * 1000);

        await tx.run(
            `INSERT INTO approval_requests (
                approval_id, tenant_id, intent, target_id, requested_by,
                approved_by, approver_role, reason, status, created_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'APPROVED', ?, ?)`,
            [
                approvalId,
                tenantId,
                String(intent),
                String(targetId),
                String(requestedBy),
                String(approverId),
                assumedRole,
                String(reason).trim(),
                now.toISOString(),
                expiresAt.toISOString()
            ]
        );

        await appendAuditFailClosed(tx, {
            tenant_id: tenantId,
            actor_id: approverId,
            actor_role: 'user',
            assumed_role: assumedRole,
            role_session_id: roleSessionId,
            approved_by: approverId,
            approval_method: 'peer_approval',
            operation_mode: operationMode,
            reason: String(reason).trim(),
            domain: 'iam',
            resource_type: 'four_eyes_approval',
            resource_id: approvalId,
            action: 'iam:four_eyes_approve',
            decision: 'ALLOW',
            diff_after: { approval_id: approvalId, intent, target_id: String(targetId), requested_by: requestedBy, expires_at: expiresAt.toISOString() },
            trace_id: traceId,
            ip_address: ipAddress,
            user_agent: userAgent
        }, deps);

        return {
            approval_id: approvalId,
            tenant_id: tenantId,
            intent,
            target_id: String(targetId),
            requested_by: requestedBy,
            approved_by: approverId,
            approver_role: assumedRole,
            status: 'APPROVED',
            expires_at: expiresAt.toISOString()
        };
    });
}

/**
 * DB 上の検証済み 4-eyes 承認レコードを照合・ワンタイム消費する（M-11）
 */
async function consumeFourEyesApproval(tx, {
    tenantId,
    approvalId,
    expectedIntent,
    expectedTargetId,
    requesterId,
    forbiddenUserIds = [],
    requiredApproverRoles = ['iam-admin', 'pdp-admin', 'root-breakglass']
}) {
    await ensureSqliteApprovalTable(tx);
    if (!approvalId) {
        throw new ZtaSecurityError(
            403,
            'SOD_4EYES_APPROVAL_REQUIRED',
            '第二承認者の認証済み承認レコード（approval_id）が必須です。生 UUID の自己申告は禁止されています。'
        );
    }

    const row = await tx.get(
        `SELECT approval_id, tenant_id, intent, target_id, requested_by, approved_by, approver_role, status, expires_at
           FROM approval_requests
          WHERE tenant_id = ? AND approval_id = ?`,
        [tenantId, approvalId]
    );
    if (!row) {
        throw new ZtaSecurityError(403, 'SOD_4EYES_APPROVAL_NOT_FOUND', '指定された 4-eyes 承認レコードが存在しません。');
    }
    if (row.status !== 'APPROVED') {
        throw new ZtaSecurityError(403, 'SOD_4EYES_APPROVAL_ALREADY_USED', `4-eyes 承認レコードは無効または使用済みです (status: ${row.status})。`);
    }
    if (new Date(row.expires_at).getTime() <= Date.now()) {
        // m-1: PG ランタイムロールは approval_requests の UPDATE 権限を持たない（DB-3）ため SQLite のみ明示更新し、PG は即座に 403 を返す
        if (tx.dbType !== 'postgres') {
            await tx.run(`UPDATE approval_requests SET status = 'EXPIRED' WHERE tenant_id = ? AND approval_id = ?`, [tenantId, approvalId]);
        }
        throw new ZtaSecurityError(403, 'SOD_4EYES_APPROVAL_EXPIRED', '4-eyes 承認レコードの有効期限が切れています。');
    }
    if (row.intent !== expectedIntent || String(row.target_id) !== String(expectedTargetId)) {
        throw new ZtaSecurityError(403, 'SOD_4EYES_APPROVAL_MISMATCH', '4-eyes 承認レコードの操作種別または対象が一致しません。');
    }
    if (String(row.requested_by) !== String(requesterId)) {
        throw new ZtaSecurityError(403, 'SOD_4EYES_REQUESTER_MISMATCH', '4-eyes 承認レコードの申請者が現在実行者と一致しません。');
    }
    if (String(row.approved_by) === String(requesterId) || forbiddenUserIds.some((u) => u && String(u) === String(row.approved_by))) {
        throw new ZtaSecurityError(403, 'SOD_SELF_APPROVAL_BLOCKED', '4-eyes 承認者は申請者・対象者以外の第三者である必要があります。');
    }
    if (!requiredApproverRoles.includes(row.approver_role)) {
        throw new ZtaSecurityError(403, 'SOD_4EYES_APPROVER_ROLE_INVALID', `承認者の行使ロール '${row.approver_role}' はこの操作の承認資格を満たしません。`);
    }

    // Verify approver still holds an assumeable control role
    const stillEligible = await tx.get(
        `SELECT assignment_id FROM user_assumeable_roles
          WHERE tenant_id = ? AND user_id = ? AND role_id = ?`,
        [tenantId, row.approved_by, row.approver_role]
    );
    if (!stillEligible && row.approver_role !== 'root-breakglass') {
        throw new ZtaSecurityError(403, 'SOD_4EYES_APPROVER_REVOKED', '第二承認者の統制系ロール資格が失効しています。');
    }

    // On PostgreSQL, SECURITY DEFINER functions / triggers atomically consume approval_requests (UPDATE ... RETURNING)
    // because runtime roles intentionally do NOT have UPDATE privileges on approval_requests (DB-3).
    if (tx.dbType !== 'postgres') {
        const res = await tx.run(
            `UPDATE approval_requests
                SET status = 'CONSUMED', consumed_at = CURRENT_TIMESTAMP
              WHERE tenant_id = ? AND approval_id = ? AND status = 'APPROVED'`,
            [tenantId, approvalId]
        );
        if (!res || res.changes !== 1) {
            throw new ZtaSecurityError(409, 'SOD_4EYES_APPROVAL_CONFLICT', '4-eyes 承認レコードは既に消費されました。');
        }
    }

    return row;
}

// ============================================================================
// DB 照会・IAM ロール管理・Permission Boundary・レガシー Admin 安全移行
// ============================================================================

async function getTenantOperationMode(tx, tenantId) {
    const row = await tx.get('SELECT operation_mode FROM tenants WHERE tenant_id = ?', [tenantId]);
    if (!row || !row.operation_mode) {
        throw new ZtaSecurityError(403, 'TENANT_NOT_FOUND', 'テナントの運用モードを取得できません（fail-closed）。');
    }
    return row.operation_mode;
}

async function getUserPermissionBoundary(tx, tenantId, userUuid) {
    const userRow = await tx.get(
        'SELECT permission_boundary FROM users WHERE tenant_id = ? AND user_uuid = ?',
        [tenantId, userUuid]
    );
    const boundaryId = userRow?.permission_boundary || 'standard-user-boundary';
    const bRow = await tx.get(
        'SELECT boundary_id, description, allowed_roles, denied_actions FROM permission_boundaries WHERE boundary_id = ?',
        [boundaryId]
    );
    if (!bRow) {
        return DEFAULT_BOUNDARIES[boundaryId] || DEFAULT_BOUNDARIES['standard-user-boundary'];
    }
    return {
        boundary_id: bRow.boundary_id,
        description: bRow.description,
        allowed_roles: Array.isArray(bRow.allowed_roles) ? bRow.allowed_roles : JSON.parse(bRow.allowed_roles || '["user"]'),
        denied_actions: Array.isArray(bRow.denied_actions) ? bRow.denied_actions : JSON.parse(bRow.denied_actions || '[]')
    };
}

async function getUserAssumeableRoles(tenantId, userUuid, { assumedRole = null, actorId = null } = {}) {
    const ctx = {
        tenant_id: tenantId,
        actor_id: actorId || userUuid,
        assumed_role: assumedRole || 'user'
    };
    return db.withRlsTransaction('ea_app_role', ctx, async (tx) => {
        const rows = await tx.all(
            `SELECT assignment_id, tenant_id, user_id, role_id, assigned_by, second_approved_by, effective_after, created_at
               FROM user_assumeable_roles
              WHERE tenant_id = ? AND user_id = ?
              ORDER BY created_at ASC`,
            [tenantId, userUuid]
        );
        return rows;
    });
}

async function assignAssumeableRole(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        actorId,
        assumedRole,
        roleSessionId,
        targetUserId,
        roleId,
        approvalId = null,
        secondApprovedBy = null,
        reason = '',
        reauthProof = null,
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    try {
        assertNoStandingPrivileges(assumedRole, roleSessionId);
        if (!['iam-admin', 'root-breakglass'].includes(assumedRole)) {
            throw new ZtaSecurityError(403, 'IAM_ADMIN_REQUIRED', 'ロール割り当てには iam-admin または root-breakglass の Change Role が必要です。');
        }
        assertNoSelfRoleAssignment(actorId, targetUserId);
        if (!ROLE_CATALOG[roleId] && !roleId.endsWith('-admin') && !roleId.endsWith('-pdp-editor')) {
            throw new ZtaSecurityError(400, 'INVALID_ROLE_ID', `未定義のロール識別子です: ${roleId}`);
        }
        if (roleId === 'user') {
            throw new ZtaSecurityError(400, 'INVALID_ROLE_ID', 'ベースロール user は assumeable_roles に付与する必要はありません。');
        }

        const rlsCtx = {
            tenant_id: tenantId,
            actor_id: actorId,
            assumed_role: assumedRole
        };

        return await db.withRlsTransaction('ea_app_role', rlsCtx, async (tx) => {
            const operationMode = await getTenantOperationMode(tx, tenantId);
            const targetBoundary = await getUserPermissionBoundary(tx, tenantId, targetUserId);
            assertPermissionBoundary(targetBoundary, { targetRole: roleId });

            // M-11: Enterprise Strict 統制系ロール付与は DB 上の検証済み 4-eyes 承認レコード（approval_id）を必須化
            let verifiedSecondApprover = null;
            let effectiveAfter = new Date();
            let requiresSecondApproval = false;
            if (operationMode === 'enterprise_strict' && isControlRole(roleId)) {
                requiresSecondApproval = true;
                const approval = await consumeFourEyesApproval(tx, {
                    tenantId,
                    approvalId,
                    expectedIntent: 'iam_control_assign',
                    expectedTargetId: `${targetUserId}:${roleId}`,
                    requesterId: actorId,
                    forbiddenUserIds: [targetUserId],
                    requiredApproverRoles: ['iam-admin', 'pdp-admin', 'root-breakglass']
                });
                verifiedSecondApprover = approval.approved_by;
                effectiveAfter = new Date(Date.now() + CONTROL_ROLE_COOLDOWN_MINUTES * 60 * 1000);
            }
            const fourEyes = { requiresSecondApproval, effectiveAfter };

            if (isControlRole(roleId) && operationMode === 'enterprise_strict') {
                await verifyReauthProofAdapter(tx, {
                    tenantId,
                    workspaceId: null,
                    actorId,
                    intent: 'iam_control_assign',
                    targetRoleOrLeaseId: `${targetUserId}:${roleId}`,
                    granteeUserId: targetUserId,
                    operationMode,
                    reauthProof,
                    requireDeviceBound: true
                }, deps);
            }

            const assignmentId = crypto.randomUUID();
            const effectiveAfterIso = fourEyes.effectiveAfter.toISOString();

            await tx.run(
                `INSERT INTO user_assumeable_roles (
                    assignment_id, tenant_id, user_id, role_id, assigned_by, second_approved_by, effective_after
                ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
                [
                    assignmentId,
                    tenantId,
                    targetUserId,
                    roleId,
                    actorId,
                    fourEyes.requiresSecondApproval ? verifiedSecondApprover : null,
                    effectiveAfterIso
                ]
            );

            await appendAuditFailClosed(tx, {
                tenant_id: tenantId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole,
                role_session_id: roleSessionId,
                approved_by: fourEyes.requiresSecondApproval ? verifiedSecondApprover : actorId,
                approval_method: fourEyes.requiresSecondApproval ? 'peer_approval' : 'self_reauth',
                operation_mode: operationMode,
                reason: reason || `Assign assumeable role ${roleId}`,
                domain: 'iam',
                resource_type: 'role_assignment',
                resource_id: assignmentId,
                action: 'iam:role_assign',
                decision: 'ALLOW',
                diff_after: {
                    target_user_id: targetUserId,
                    role_id: roleId,
                    approval_id: approvalId || null,
                    second_approved_by: fourEyes.requiresSecondApproval ? verifiedSecondApprover : null,
                    effective_after: effectiveAfterIso,
                    high_priority_alert: isControlRole(roleId)
                },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);

            return {
                assignment_id: assignmentId,
                tenant_id: tenantId,
                user_id: targetUserId,
                role_id: roleId,
                assigned_by: actorId,
                second_approved_by: fourEyes.requiresSecondApproval ? verifiedSecondApprover : null,
                effective_after: effectiveAfterIso
            };
        });
    } catch (err) {
        if (err instanceof ZtaSecurityError && err.statusCode === 403) {
            await recordDenyEvent({
                tenant_id: tenantId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole || null,
                role_session_id: roleSessionId || null,
                domain: 'iam',
                resource_type: 'role_assignment',
                resource_id: `${targetUserId}:${roleId}`,
                action: 'authz:deny',
                reason: err.code,
                diff_after: { error: err.message, code: err.code },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);
        }
        throw err;
    }
}

async function unassignAssumeableRole(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        actorId,
        assumedRole,
        roleSessionId,
        targetUserId,
        roleId,
        reauthProof = null,
        reason = '',
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    assertNoStandingPrivileges(assumedRole, roleSessionId);
    if (!['iam-admin', 'root-breakglass'].includes(assumedRole)) {
        throw new ZtaSecurityError(403, 'IAM_ADMIN_REQUIRED', 'ロール剥奪には iam-admin または root-breakglass の Change Role が必要です。');
    }
    assertNoSelfRoleAssignment(actorId, targetUserId);

    const rlsCtx = { tenant_id: tenantId, actor_id: actorId, assumed_role: assumedRole };
    return db.withRlsTransaction('ea_app_role', rlsCtx, async (tx) => {
        const operationMode = await getTenantOperationMode(tx, tenantId);
        if (reauthProof || operationMode === 'enterprise_strict' || isControlRole(roleId)) {
            await verifyReauthProofAdapter(tx, {
                tenantId,
                workspaceId: null,
                actorId,
                intent: 'iam_role_unassign',
                targetRoleOrLeaseId: `${targetUserId}:${roleId}`,
                granteeUserId: targetUserId,
                operationMode,
                reauthProof,
                requireDeviceBound: operationMode === 'enterprise_strict' && isControlRole(roleId)
            }, deps);
        }
        const existing = await tx.get(
            'SELECT assignment_id, role_id FROM user_assumeable_roles WHERE tenant_id = ? AND user_id = ? AND role_id = ?',
            [tenantId, targetUserId, roleId]
        );
        if (!existing) {
            throw new ZtaSecurityError(404, 'ROLE_ASSIGNMENT_NOT_FOUND', '対象のロール割り当てが見つかりません。');
        }
        await tx.run(
            'DELETE FROM user_assumeable_roles WHERE tenant_id = ? AND user_id = ? AND role_id = ?',
            [tenantId, targetUserId, roleId]
        );
        await appendAuditFailClosed(tx, {
            tenant_id: tenantId,
            actor_id: actorId,
            actor_role: 'user',
            assumed_role: assumedRole,
            role_session_id: roleSessionId,
            operation_mode: operationMode,
            reason: reason || `Unassign assumeable role ${roleId}`,
            domain: 'iam',
            resource_type: 'role_assignment',
            resource_id: existing.assignment_id,
            action: 'iam:role_unassign',
            decision: 'ALLOW',
            diff_before: { target_user_id: targetUserId, role_id: roleId },
            trace_id: traceId,
            ip_address: ipAddress,
            user_agent: userAgent
        }, deps);
        return { unassigned: true, assignment_id: existing.assignment_id, user_id: targetUserId, role_id: roleId };
    });
}

async function updateUserPermissionBoundary(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        actorId,
        assumedRole,
        roleSessionId,
        targetUserId,
        boundaryId,
        approvalId = null,
        reauthProof = null,
        reason = '',
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    try {
        assertNoStandingPrivileges(assumedRole, roleSessionId);
        if (!['iam-admin', 'root-breakglass'].includes(assumedRole)) {
            throw new ZtaSecurityError(403, 'IAM_ADMIN_REQUIRED', 'Permission Boundary 変更には iam-admin または root-breakglass が必要です。');
        }
        assertNoSelfRoleAssignment(actorId, targetUserId);
        if (!DEFAULT_BOUNDARIES[boundaryId]) {
            throw new ZtaSecurityError(400, 'INVALID_BOUNDARY', `未定義の Permission Boundary です: ${boundaryId}`);
        }

        const rlsCtx = { tenant_id: tenantId, actor_id: actorId, assumed_role: assumedRole };
        return await db.withRlsTransaction('ea_pdp_control_writer', rlsCtx, async (tx) => {
            const operationMode = await getTenantOperationMode(tx, tenantId);
            let verifiedSecondApprover = null;
            if (operationMode === 'enterprise_strict'
                && ['control-admin-boundary', 'breakglass-boundary'].includes(boundaryId)) {
                const approval = await consumeFourEyesApproval(tx, {
                    tenantId,
                    approvalId,
                    expectedIntent: 'iam_boundary_update',
                    expectedTargetId: `${targetUserId}:${boundaryId}`,
                    requesterId: actorId,
                    forbiddenUserIds: [targetUserId],
                    requiredApproverRoles: ['iam-admin', 'pdp-admin', 'root-breakglass']
                });
                verifiedSecondApprover = approval.approved_by;
                await verifyReauthProofAdapter(tx, {
                    tenantId,
                    workspaceId: null,
                    actorId,
                    intent: 'iam_boundary_update',
                    targetRoleOrLeaseId: `${targetUserId}:${boundaryId}`,
                    granteeUserId: targetUserId,
                    operationMode,
                    reauthProof,
                    requireDeviceBound: true
                }, deps);
            }
            const before = await tx.get(
                'SELECT permission_boundary FROM users WHERE tenant_id = ? AND user_uuid = ?',
                [tenantId, targetUserId]
            );
            if (!before) {
                throw new ZtaSecurityError(404, 'USER_NOT_FOUND', '対象ユーザーが見つかりません。');
            }
            if (tx.dbType === 'postgres') {
                await tx.query(
                    'SELECT iam_update_user_permission_boundary($1::uuid, $2::uuid, $3::varchar, $4::uuid, $5::uuid)',
                    [tenantId, targetUserId, boundaryId, actorId, approvalId || null]
                );
            } else {
                await tx.run(
                    'UPDATE users SET permission_boundary = ? WHERE tenant_id = ? AND user_uuid = ?',
                    [boundaryId, tenantId, targetUserId]
                );
            }
            await appendAuditFailClosed(tx, {
                tenant_id: tenantId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole,
                role_session_id: roleSessionId,
                approved_by: verifiedSecondApprover || actorId,
                approval_method: verifiedSecondApprover ? 'peer_approval' : 'self_reauth',
                operation_mode: operationMode,
                reason: reason || `Update permission boundary to ${boundaryId}`,
                domain: 'iam',
                resource_type: 'permission_boundary',
                resource_id: targetUserId,
                action: 'iam:boundary_update',
                decision: 'ALLOW',
                diff_before: { permission_boundary: before.permission_boundary },
                diff_after: { permission_boundary: boundaryId, approval_id: approvalId || null },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);
            return { user_id: targetUserId, permission_boundary: boundaryId };
        });
    } catch (err) {
        if (err instanceof ZtaSecurityError && err.statusCode === 403) {
            await recordDenyEvent({
                tenant_id: tenantId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole || null,
                role_session_id: roleSessionId || null,
                domain: 'iam',
                resource_type: 'permission_boundary',
                resource_id: targetUserId,
                action: 'authz:deny',
                reason: err.code,
                diff_after: { error: err.message, boundaryId },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);
        }
        throw err;
    }
}

/**
 * 第5章 §5: 既存単一 Standing Admin からの安全な段階マイグレーション（CLI / ブートストラップ専用・M-12）
 * - HTTP API からは公開しない（ブートストラップ専用）
 * - 既に enterprise_strict のテナントまたは移行済み（user_assumeable_roles 存在）の再実行を厳格禁止
 * - 監査上の実行者は実際の actorId を記録（SYSTEM_SCHEDULER への匿名化禁止）
 */
async function migrateLegacySingleAdmin(params = {}, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        actorId = null,
        targetMode = 'solo',
        roleMapping = null,
        dryRun = false,
        bootstrapToken = null,
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core-migrator/1.0'
    } = params;

    if (!['solo', 'enterprise_strict'].includes(targetMode)) {
        throw new ZtaSecurityError(400, 'INVALID_MODE', `不正な移行モードです: ${targetMode}`);
    }
    if (process.env.NODE_ENV === 'production' && (!bootstrapToken || bootstrapToken !== process.env.EA_BOOTSTRAP_TOKEN)) {
        throw new ZtaSecurityError(403, 'BOOTSTRAP_TOKEN_REQUIRED', '本番環境でのマイグレーション実行には EA_BOOTSTRAP_TOKEN が必須です。');
    }

    const effectiveActorId = actorId || SYSTEM_SCHEDULER_ACTOR_ID;
    const rlsCtx = {
        tenant_id: tenantId,
        actor_id: effectiveActorId,
        assumed_role: 'root-breakglass',
        is_system_scheduler: true
    };

    return db.withRlsTransaction('ea_pdp_control_writer', rlsCtx, async (tx) => {
        const currentMode = await getTenantOperationMode(tx, tenantId);
        if (currentMode === 'enterprise_strict') {
            throw new ZtaSecurityError(
                403,
                'MIGRATION_FORBIDDEN_IN_STRICT',
                '既に enterprise_strict モードで稼働中のテナントに対してレガシー移行は実行できません（ダウングレード禁止）。'
            );
        }

        const existingAssignments = await tx.get(
            'SELECT COUNT(*) AS cnt FROM user_assumeable_roles WHERE tenant_id = ?',
            [tenantId]
        );
        if (existingAssignments && Number(existingAssignments.cnt) > 0) {
            throw new ZtaSecurityError(
                409,
                'MIGRATION_ALREADY_COMPLETED',
                '既に Zero Standing Privileges（user_assumeable_roles）へ移行済みのため再実行できません。'
            );
        }

        const legacyAdmins = await tx.all(
            `SELECT id, user_uuid, email, role, is_standing_admin
               FROM users
              WHERE tenant_id = ? AND (role LIKE '%admin%' OR is_standing_admin = 1 OR is_standing_admin = true)
              ORDER BY id ASC`,
            [tenantId]
        );

        if (legacyAdmins.length === 0) {
            throw new ZtaSecurityError(409, 'PREFLIGHT_NO_LEGACY_ADMIN', '事前確認失敗: 移行対象となる有効な既存 Admin が存在しません（ロックアウト防止のため中断）。');
        }

        if (targetMode === 'enterprise_strict' && (!roleMapping || Object.keys(roleMapping).length === 0)) {
            throw new ZtaSecurityError(400, 'PREFLIGHT_MAPPING_REQUIRED', 'Enterprise Strict 移行には担当者別の roleMapping 指定が必須です。');
        }

        const plan = [];
        for (const admin of legacyAdmins) {
            const rolesToGrant = targetMode === 'solo'
                ? ['iam-admin', 'pdp-admin', 'mcp-admin', 'knowledge-admin', 'audit-admin']
                : (roleMapping[admin.user_uuid] || roleMapping[admin.email] || []);
            const boundary = rolesToGrant.some(isControlRole) ? 'control-admin-boundary' : 'domain-admin-boundary';
            plan.push({
                user_uuid: admin.user_uuid,
                email: admin.email,
                roles_to_grant: rolesToGrant,
                boundary
            });
        }

        if (dryRun) {
            return { dry_run: true, target_mode: targetMode, migrated_admins: plan };
        }

        if (tx.dbType === 'postgres') {
            await tx.query(
                'SELECT iam_update_tenant_operation_mode($1::uuid, $2::varchar, $3::uuid, NULL::uuid)',
                [tenantId, targetMode, effectiveActorId]
            );
        } else {
            await tx.run(
                'UPDATE tenants SET operation_mode = ?, updated_at = CURRENT_TIMESTAMP WHERE tenant_id = ?',
                [targetMode, tenantId]
            );
        }

        for (const item of plan) {
            // DB-2: iam_demote_standing_admin only permits standard-user-boundary / domain-admin-boundary
            const safeDemoteBoundary = item.boundary === 'domain-admin-boundary' ? 'domain-admin-boundary' : 'standard-user-boundary';
            if (tx.dbType === 'postgres') {
                await tx.query(
                    'SELECT iam_demote_standing_admin($1::uuid, $2::uuid, $3::varchar)',
                    [tenantId, item.user_uuid, safeDemoteBoundary]
                );
            } else {
                await tx.run(
                    `UPDATE users
                        SET role = 'user',
                            is_standing_admin = 0,
                            permission_boundary = ?
                      WHERE tenant_id = ? AND user_uuid = ?`,
                    [item.boundary, tenantId, item.user_uuid]
                );
            }

            for (const rId of item.roles_to_grant) {
                const exists = await tx.get(
                    'SELECT assignment_id FROM user_assumeable_roles WHERE tenant_id = ? AND user_id = ? AND role_id = ?',
                    [tenantId, item.user_uuid, rId]
                );
                if (!exists) {
                    const granter = String(effectiveActorId) !== String(item.user_uuid)
                        ? effectiveActorId
                        : SYSTEM_SCHEDULER_ACTOR_ID;
                    await tx.run(
                        `INSERT INTO user_assumeable_roles (
                            assignment_id, tenant_id, user_id, role_id, assigned_by, second_approved_by, effective_after
                        ) VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
                        [
                            crypto.randomUUID(),
                            tenantId,
                            item.user_uuid,
                            rId,
                            granter,
                            null
                        ]
                    );
                }
            }
        }

        // C-3: Mark activation completed so first-admin fallback can never re-trigger
        try {
            await tx.run(
                `INSERT INTO settings (key, value) VALUES ('ACTIVATION_COMPLETED', 'true')
                 ON CONFLICT(key) DO UPDATE SET value = 'true'`
            );
        } catch (_) {}

        await appendAuditFailClosed(tx, {
            tenant_id: tenantId,
            actor_id: effectiveActorId,
            actor_role: actorId ? 'user' : 'system',
            assumed_role: 'root-breakglass',
            approval_method: 'bootstrap_cli',
            operation_mode: targetMode,
            reason: 'Legacy standing admin cutover to Zero Standing Privileges',
            domain: 'system',
            resource_type: 'tenant_governance',
            resource_id: tenantId,
            action: 'system:migration_cutover',
            decision: 'ALLOW',
            diff_after: { target_mode: targetMode, executed_by: effectiveActorId, migrated_count: plan.length, migrated_admins: plan },
            trace_id: traceId,
            ip_address: ipAddress,
            user_agent: userAgent
        }, deps);

        return { dry_run: false, target_mode: targetMode, migrated_admins: plan };
    });
}

module.exports = {
    CONTROL_ROLES,
    DOMAIN_ADMIN_ROLES,
    JIT_EDITOR_ROLES,
    ROLE_CATALOG,
    DEFAULT_BOUNDARIES,
    SYSTEM_SCHEDULER_ACTOR_ID,
    CONTROL_ROLE_COOLDOWN_MINUTES,
    ZtaSecurityError,
    isControlRole,
    isJitEditorRole,
    getDomainForRole,
    isWorkspaceScopedRole,
    assertNoStandingPrivileges,
    assertNoSelfRoleAssignment,
    assertNoSelfApproval,
    assertPermissionBoundary,
    assertControlRoleFourEyes,
    canonicalizeJcs,
    formatUtcMicros,
    appendAuditFailClosed,
    recordDenyEvent,
    verifyReauthProofAdapter,
    ensureSqliteApprovalTable,
    createFourEyesApproval,
    consumeFourEyesApproval,
    getTenantOperationMode,
    getUserPermissionBoundary,
    getUserAssumeableRoles,
    assignAssumeableRole,
    unassignAssumeableRole,
    updateUserPermissionBoundary,
    migrateLegacySingleAdmin
};
