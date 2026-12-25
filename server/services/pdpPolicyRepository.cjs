'use strict';

const crypto = require('crypto');
const db = require('../db.cjs');
const {
    ZtaSecurityError,
    assertNoStandingPrivileges,
    appendAuditFailClosed,
    recordDenyEvent,
    getTenantOperationMode
} = require('./iamService.cjs');

// ============================================================================
// PDP ポリシー多層防御リポジトリ（名前空間分離・最小権限 DB ロール・RLS・
// 楽観的ロック・Dry-Run プレビュー・自動バージョニング・前方適用ロールバック）
// 第5章 §4 準拠
// ============================================================================

const VALID_DOMAINS = new Set(['mcp', 'knowledge', 'iam', 'system']);

const MATRIX_DOMAIN_RESOURCE_MAP = {
    mcp: 'mcp_server',
    knowledge: 'knowledge_space'
};

async function getWorkspaceMcpServerIds(workspaceId) {
    if (!workspaceId) return new Set();
    const rows = await db.withRlsTransaction('ea_app_role', { tenant_id: db.DEFAULT_TENANT_ID }, async (tx) => {
        return tx.all('SELECT id FROM mcp_servers WHERE workspace_id = ?', [workspaceId]);
    });
    return new Set((rows || []).map((r) => String(r.id)));
}

async function assertMatrixDomainGrants(domain, policyDocument, workspaceId = null) {
    if (!policyDocument || !policyDocument.matrix || typeof policyDocument.matrix !== 'object') {
        return;
    }
    const allowedResourceType = MATRIX_DOMAIN_RESOURCE_MAP[domain];
    if (!allowedResourceType) return;

    const mcpIdsToCheck = new Set();
    for (const [roleKey, roleObj] of Object.entries(policyDocument.matrix)) {
        const grants = Array.isArray(roleObj?.grants) ? roleObj.grants : [];
        for (const g of grants) {
            if (g && g.resource_type && g.resource_type !== allowedResourceType) {
                throw new ZtaSecurityError(
                    403,
                    'PDP_DOMAIN_BOUNDARY_VIOLATION',
                    `ドメイン '${domain}' のマトリクスにドメイン外リソース (${g.resource_type}) は指定できません（role: ${roleKey}）。`
                );
            }
            if (g && String(g.resource_id || '').trim() === '*') {
                throw new ZtaSecurityError(403, 'PDP_WILDCARD_FORBIDDEN', `マトリクス内でワイルドカード resource_id ('*') は禁止されています（role: ${roleKey}）。`);
            }
            if (domain === 'mcp' && g?.resource_id) {
                mcpIdsToCheck.add(String(g.resource_id));
            }
        }
        if (domain === 'mcp' && Array.isArray(roleObj?.mcp_scopes)) {
            for (const s of roleObj.mcp_scopes) {
                if (String(s).trim() === '*') {
                    throw new ZtaSecurityError(403, 'PDP_WILDCARD_FORBIDDEN', `マトリクス内でワイルドカード mcp_scopes ('*') は禁止されています（role: ${roleKey}）。`);
                }
                mcpIdsToCheck.add(String(s));
            }
        }
        if (domain === 'knowledge' && Array.isArray(roleObj?.allowed_rag_folders)) {
            for (const f of roleObj.allowed_rag_folders) {
                if (String(f).trim() === '*') {
                    throw new ZtaSecurityError(403, 'PDP_WILDCARD_FORBIDDEN', `マトリクス内でワイルドカード allowed_rag_folders ('*') は禁止されています（role: ${roleKey}）。`);
                }
            }
        }
    }

    // R6-M1 / R7-M1: MCP ドメインのマトリクスは workspace_id 必須（NULL/空は fail-closed で 403 WORKSPACE_REQUIRED）
    if (domain === 'mcp' && !String(workspaceId || '').trim()) {
        throw new ZtaSecurityError(403, 'WORKSPACE_REQUIRED', 'MCP マトリクス更新には workspace_id が必須です。');
    }
    // R6-M1: writer tx 外（ea_app_role）で厳格照合し、行なし・WS NULL・別 WS をすべて 403 fail-closed 拒否
    if (domain === 'mcp' && mcpIdsToCheck.size > 0) {
        await db.withRlsTransaction('ea_app_role', { tenant_id: db.DEFAULT_TENANT_ID }, async (appTx) => {
            for (const sid of mcpIdsToCheck) {
                const numId = Number.parseInt(sid, 10);
                if (!Number.isFinite(numId)) {
                    throw new ZtaSecurityError(403, 'PDP_WORKSPACE_BOUNDARY_VIOLATION', `不正な MCP サーバー ID (${sid}) です。`);
                }
                const row = await appTx.get('SELECT id, workspace_id FROM mcp_servers WHERE id = ?', [numId]);
                if (!row || !row.workspace_id || String(row.workspace_id) !== String(workspaceId)) {
                    throw new ZtaSecurityError(
                        403,
                        'PDP_WORKSPACE_BOUNDARY_VIOLATION',
                        `MCP サーバー #${numId} は存在しないか、セッションのワークスペース (${workspaceId}) に属していません。`
                    );
                }
            }
        });
    }
}

async function syncMatrixDomainToRuntimePep(domain, policyDocument, { isDelete = false, workspaceId = null } = {}) {
    if (!policyDocument || !policyDocument.matrix || typeof policyDocument.matrix !== 'object') {
        return;
    }
    const allowedResourceType = MATRIX_DOMAIN_RESOURCE_MAP[domain];
    if (!allowedResourceType || typeof db.getSetting !== 'function' || typeof db.setSetting !== 'function') {
        return;
    }
    if (domain === 'mcp' && !String(workspaceId || '').trim()) {
        throw new ZtaSecurityError(403, 'WORKSPACE_REQUIRED', 'MCP マトリクス同期には workspace_id が必須です。');
    }
    const wsServerIds = domain === 'mcp' ? await getWorkspaceMcpServerIds(workspaceId) : null;
    const raw = await db.getSetting('RBAC_POLICIES');
    const currentRbac = raw ? JSON.parse(raw) : {};
    for (const [roleKey, roleObj] of Object.entries(policyDocument.matrix)) {
        if (!roleObj || typeof roleObj !== 'object') continue;
        const target = currentRbac[roleKey] || { name: roleObj.name || roleKey, allowed_actions: [], allowed_widgets: [] };
        if (isDelete) {
            if (domain === 'mcp') {
                if (wsServerIds) {
                    target.mcp_scopes = (Array.isArray(target.mcp_scopes) ? target.mcp_scopes : []).filter((s) => !wsServerIds.has(String(s)));
                    const nextRules = {};
                    for (const [k, v] of Object.entries(target.mcp_rules || {})) {
                        if (!wsServerIds.has(String(k))) nextRules[k] = v;
                    }
                    target.mcp_rules = nextRules;
                } else {
                    target.mcp_scopes = [];
                    target.mcp_rules = {};
                }
            } else if (domain === 'knowledge') {
                target.allowed_rag_folders = [];
            }
            target.grants = (Array.isArray(target.grants) ? target.grants : []).filter((g) => {
                if (g?.resource_type !== allowedResourceType) return true;
                if (domain === 'mcp' && wsServerIds) {
                    return !wsServerIds.has(String(g.resource_id));
                }
                return false;
            });
        } else {
            if (domain === 'mcp') {
                if (Array.isArray(roleObj.mcp_scopes)) {
                    const otherWsScopes = wsServerIds
                        ? (Array.isArray(target.mcp_scopes) ? target.mcp_scopes : []).filter((s) => !wsServerIds.has(String(s)))
                        : [];
                    target.mcp_scopes = Array.from(new Set([...otherWsScopes, ...roleObj.mcp_scopes.map(String)]));
                }
                if (roleObj.mcp_rules && typeof roleObj.mcp_rules === 'object') {
                    const otherWsRules = {};
                    if (wsServerIds) {
                        for (const [k, v] of Object.entries(target.mcp_rules || {})) {
                            if (!wsServerIds.has(String(k))) otherWsRules[k] = v;
                        }
                    }
                    target.mcp_rules = { ...otherWsRules, ...roleObj.mcp_rules };
                }
            } else if (domain === 'knowledge') {
                if (Array.isArray(roleObj.allowed_rag_folders)) {
                    target.allowed_rag_folders = roleObj.allowed_rag_folders;
                }
            }
            if (roleObj.widget_levels && typeof roleObj.widget_levels === 'object') {
                target.widget_levels = { ...(target.widget_levels || {}), ...roleObj.widget_levels };
                const currentWidgets = new Set(Array.isArray(target.allowed_widgets) ? target.allowed_widgets : []);
                for (const [wId, lvl] of Object.entries(roleObj.widget_levels)) {
                    const key = String(wId).startsWith('app:') ? String(wId) : `app:${wId}`;
                    if (lvl && lvl !== 'none') {
                        currentWidgets.add(key);
                    } else {
                        currentWidgets.delete(key);
                        currentWidgets.delete(String(wId));
                    }
                }
                target.allowed_widgets = Array.from(currentWidgets);
            }
            if (domain === 'mcp' && Array.isArray(roleObj.allowed_models) && roleObj.allowed_models.length > 0) {
                target.allowed_models = roleObj.allowed_models.filter((m) => typeof m === 'string' && m !== '*');
            }
            const preservedGrants = (Array.isArray(target.grants) ? target.grants : []).filter((g) => {
                if (g?.resource_type !== allowedResourceType) return true;
                if (domain === 'mcp' && wsServerIds) {
                    return !wsServerIds.has(String(g.resource_id));
                }
                return false;
            });
            const nextDomainGrants = Array.isArray(roleObj.grants)
                ? roleObj.grants.filter((g) => g?.resource_type === allowedResourceType)
                : [];
            target.grants = [...preservedGrants, ...nextDomainGrants];
        }
        currentRbac[roleKey] = target;
    }
    await db.setSetting('RBAC_POLICIES', JSON.stringify(currentRbac));
}

function resolveWriterPoolRole(domain, assumedRole, isRollback = false) {
    if (isRollback && ['pdp-admin', 'root-breakglass'].includes(assumedRole)) {
        return 'ea_pdp_control_writer';
    }
    if (domain === 'mcp') return 'ea_pdp_mcp_writer';
    if (domain === 'knowledge') return 'ea_pdp_know_writer';
    if (domain === 'iam' || domain === 'system') return 'ea_pdp_control_writer';
    return 'ea_pdp_control_writer';
}

function parseJsonDoc(raw) {
    if (raw === null || raw === undefined) return null;
    if (typeof raw === 'object') return raw;
    try {
        return JSON.parse(raw);
    } catch (_) {
        return raw;
    }
}

/**
 * 変更前プレビュー用の簡易差分およびワイルドカード昇格警告の算出
 */
function computePolicyDiffAndWarnings(beforeDoc, afterDoc) {
    const before = beforeDoc || {};
    const after = afterDoc || {};
    const allKeys = Array.from(new Set([...Object.keys(before), ...Object.keys(after)])).sort();
    const changes = [];
    for (const k of allKeys) {
        const bStr = JSON.stringify(before[k]);
        const aStr = JSON.stringify(after[k]);
        if (bStr !== aStr) {
            changes.push({
                path: `/${k}`,
                op: before[k] === undefined ? 'add' : (after[k] === undefined ? 'remove' : 'replace'),
                before: before[k] !== undefined ? before[k] : null,
                after: after[k] !== undefined ? after[k] : null
            });
        }
    }

    const warnings = [];
    const serializedAfter = JSON.stringify(after);
    if (/"action"\s*:\s*"\*"/.test(serializedAfter)
        || /"(?:allowed_)?actions"\s*:\s*\[[^\]]*"\*"/.test(serializedAfter)) {
        warnings.push({
            severity: 'HIGH',
            code: 'WILDCARD_ACTION_DETECTED',
            message: 'ワイルドカード許可（"*"）が含まれています。最小権限原則に適合しているか明示的に確認してください。'
        });
    }
    if (/"effect"\s*:\s*"ALLOW"/i.test(serializedAfter)
        && (/"resource"\s*:\s*"\*"/.test(serializedAfter) || /"resources"\s*:\s*\[[^\]]*"\*"/.test(serializedAfter))) {
        warnings.push({
            severity: 'HIGH',
            code: 'WILDCARD_RESOURCE_ALLOW',
            message: '全リソース（"*"）への ALLOW ルールが検出されました。対象サーバー・ツール・Pod を限定することを推奨します。'
        });
    }

    return { changes, warnings };
}

/**
 * 第2層（PDP エンジン層）書き込み認可チェック（TC-03 / TC-04 / TC-05 / TC-06 / TC-08）
 */
async function assertPdpWriteAuthorized(tx, {
    tenantId,
    workspaceId,
    domain,
    actorId,
    assumedRole,
    roleSessionId,
    jitLeaseId,
    isRollback = false
}) {
    assertNoStandingPrivileges(assumedRole, roleSessionId);

    if (!domain || !VALID_DOMAINS.has(domain)) {
        const domRow = await tx.get('SELECT domain_key FROM pdp_domains WHERE domain_key = ?', [domain]);
        if (!domRow) {
            throw new ZtaSecurityError(400, 'INVALID_PDP_DOMAIN', `未定義の PDP 名前空間ドメインです: ${domain}`);
        }
    }

    // 1. 通常ドメイン Admin（mcp-admin / knowledge-admin）は PDP Read-Only（TC-03）
    if (assumedRole === 'mcp-admin' || assumedRole === 'knowledge-admin' || assumedRole === 'audit-admin' || assumedRole === 'iam-admin') {
        throw new ZtaSecurityError(
            403,
            'JIT_EDITOR_ROLE_REQUIRED',
            `ロール '${assumedRole}' は PDP Read-Only です。PDP の変更には対応する JIT 一時編集ロール（*-pdp-editor）への切替が必要です。`
        );
    }

    // 2. Break-Glass 緊急ロールバックは既存履歴スナップショット復元のみ許可（任意編集は不可）
    if (assumedRole === 'root-breakglass' && isRollback) {
        return { lease: null, isBreakGlassRollback: true };
    }

    // 3. ドメインと行使ロールの一致検証（越境ブロック: TC-05）
    if (assumedRole === 'mcp-pdp-editor' && domain !== 'mcp') {
        throw new ZtaSecurityError(403, 'PDP_DOMAIN_BOUNDARY_VIOLATION', `mcp-pdp-editor は '${domain}' ドメインの PDP を変更できません。`);
    }
    if (assumedRole === 'knowledge-pdp-editor' && domain !== 'knowledge') {
        throw new ZtaSecurityError(403, 'PDP_DOMAIN_BOUNDARY_VIOLATION', `knowledge-pdp-editor は '${domain}' ドメインの PDP を変更できません。`);
    }
    if (assumedRole === 'pdp-admin' && !['iam', 'system'].includes(domain) && !isRollback) {
        throw new ZtaSecurityError(403, 'PDP_DOMAIN_BOUNDARY_VIOLATION', `pdp-admin は '${domain}' ドメインの新規任意編集はできません（障害時の緊急ロールバックのみ許可）。`);
    }

    // 4. 有効な JIT リースの存在・有効期限・名前空間・所有者検証（TC-04 / TC-05 / TC-06 / TC-08）
    if (!jitLeaseId) {
        throw new ZtaSecurityError(403, 'JIT_LEASE_REQUIRED', 'PDP ポリシーの変更には有効な jit_lease_id が必須です。');
    }

    const lease = await tx.get(
        `SELECT lease_id, tenant_id, workspace_id, grantee_user_id, target_role, domain,
                approved_by, requested_by, approval_method, operation_mode, status, expires_at
           FROM jit_leases
          WHERE tenant_id = ? AND lease_id = ?`,
        [tenantId, jitLeaseId]
    );

    if (!lease || lease.status !== 'ACTIVE' || new Date(lease.expires_at).getTime() <= Date.now()) {
        throw new ZtaSecurityError(403, 'JIT_LEASE_EXPIRED_OR_REVOKED', '指定された JIT リースは失効済みまたは期限切れです。');
    }
    if (String(lease.grantee_user_id) !== String(actorId)) {
        throw new ZtaSecurityError(403, 'JIT_LEASE_OWNER_MISMATCH', '他者の JIT リースは使用できません。');
    }
    if (lease.domain !== domain) {
        throw new ZtaSecurityError(403, 'PDP_DOMAIN_BOUNDARY_VIOLATION', `JIT リースの対象ドメイン (${lease.domain}) と操作先 (${domain}) が一致しません。`);
    }
    if (!['iam', 'system'].includes(domain)) {
        if (!workspaceId || String(lease.workspace_id) !== String(workspaceId)) {
            throw new ZtaSecurityError(403, 'PDP_WORKSPACE_BOUNDARY_VIOLATION', 'JIT リースの対象ワークスペースと操作先ワークスペースが一致しません。');
        }
    }

    // Enterprise Strict モードで iam/system を変更する場合は他者 pdp-admin 承認（peer_approval）を強制（TC-08）
    const opMode = await getTenantOperationMode(tx, tenantId);
    if (opMode === 'enterprise_strict' && ['iam', 'system'].includes(domain)) {
        if (String(lease.approved_by) === String(actorId) || String(lease.approved_by) === String(lease.requested_by)) {
            throw new ZtaSecurityError(403, 'SOD_SELF_APPROVAL_BLOCKED', 'Enterprise Strict モードでの iam/system PDP 変更には他者 pdp-admin の承認が必須です。');
        }
    }

    return { lease, isBreakGlassRollback: false };
}

/**
 * 読み取り認可＆スコープ検証（M-15: ZSP として assumedRole 必須・ドメイン＆ワークスペースをセッションに厳格固定）
 */
function assertPdpReadAuthorized({ assumedRole, domain = null, workspaceId = null, sessionWorkspaceId = null }) {
    if (!assumedRole || assumedRole === 'user') {
        throw new ZtaSecurityError(
            403,
            'ZERO_STANDING_PRIVILEGES',
            'PDP ポリシー・履歴・プレビューの閲覧には明示的な Change Role（AssumeRole）が必要です。'
        );
    }
    const isGlobal = ['pdp-admin', 'audit-admin', 'root-breakglass'].includes(assumedRole);
    if (isGlobal) {
        return { isGlobal: true, effectiveDomain: domain || null, effectiveWorkspaceId: workspaceId || null };
    }
    const expectedDomain = assumedRole.startsWith('mcp-') ? 'mcp'
        : assumedRole.startsWith('knowledge-') ? 'knowledge'
        : null;
    if (!expectedDomain) {
        throw new ZtaSecurityError(403, 'PDP_READ_FORBIDDEN', `ロール '${assumedRole}' には PDP ポリシーの閲覧権限がありません。`);
    }
    if (domain && domain !== expectedDomain) {
        throw new ZtaSecurityError(403, 'PDP_DOMAIN_BOUNDARY_VIOLATION', `ロール '${assumedRole}' は '${domain}' ドメインを参照できません。`);
    }
    const pinnedWorkspace = sessionWorkspaceId || workspaceId;
    if (!pinnedWorkspace) {
        throw new ZtaSecurityError(403, 'PDP_WORKSPACE_REQUIRED', 'ワークスペーススコープのロールでは workspace_id が必須です。');
    }
    if (sessionWorkspaceId && workspaceId && String(workspaceId) !== String(sessionWorkspaceId)) {
        throw new ZtaSecurityError(403, 'PDP_WORKSPACE_BOUNDARY_VIOLATION', '他ワークスペースの PDP ポリシーは参照できません。');
    }
    return { isGlobal: false, effectiveDomain: expectedDomain, effectiveWorkspaceId: pinnedWorkspace };
}

function buildReadRlsContext({ tenantId, workspaceId, domain, actorId, assumedRole }) {
    const isGlobal = ['pdp-admin', 'audit-admin', 'root-breakglass'].includes(assumedRole);
    return {
        tenant_id: tenantId,
        workspace_id: isGlobal ? null : workspaceId,
        actor_id: actorId,
        assumed_role: assumedRole || 'user',
        allowed_domain: isGlobal ? null : domain,
        allow_all_domains: isGlobal,
        allow_all_workspaces: isGlobal
    };
}

async function listPolicies({ tenantId = db.DEFAULT_TENANT_ID, workspaceId = null, sessionWorkspaceId = null, domain = null, actorId, assumedRole }) {
    const { isGlobal, effectiveDomain, effectiveWorkspaceId } = assertPdpReadAuthorized({
        assumedRole,
        domain,
        workspaceId,
        sessionWorkspaceId
    });

    const rlsCtx = buildReadRlsContext({ tenantId, workspaceId: effectiveWorkspaceId, domain: effectiveDomain, actorId, assumedRole });
    return db.withRlsTransaction('ea_pdp_evaluator', rlsCtx, async (tx) => {
        const conds = ['tenant_id = ?'];
        const params = [tenantId];
        if (effectiveDomain) {
            conds.push('domain = ?');
            params.push(effectiveDomain);
        }
        if (effectiveWorkspaceId) {
            conds.push('workspace_id = ?');
            params.push(effectiveWorkspaceId);
        }
        const rows = await tx.all(
            `SELECT policy_id, tenant_id, domain, workspace_id, policy_key, policy_document,
                    version, updated_by, jit_lease_id, updated_at
               FROM pdp_policies
              WHERE ${conds.join(' AND ')}
              ORDER BY domain ASC, policy_key ASC`,
            params
        );
        return rows.map((r) => ({ ...r, policy_document: parseJsonDoc(r.policy_document) }));
    });
}

async function getPolicyVersions({ tenantId = db.DEFAULT_TENANT_ID, workspaceId = null, sessionWorkspaceId = null, domain = null, policyId, actorId, assumedRole }) {
    const { isGlobal, effectiveDomain, effectiveWorkspaceId } = assertPdpReadAuthorized({
        assumedRole,
        domain,
        workspaceId,
        sessionWorkspaceId
    });

    const rlsCtx = buildReadRlsContext({ tenantId, workspaceId: effectiveWorkspaceId, domain: effectiveDomain, actorId, assumedRole });
    return db.withRlsTransaction('ea_pdp_evaluator', rlsCtx, async (tx) => {
        const conds = ['tenant_id = ?', 'policy_id = ?'];
        const params = [tenantId, policyId];
        if (!isGlobal) {
            conds.push('domain = ?', 'workspace_id = ?');
            params.push(effectiveDomain, effectiveWorkspaceId);
        }
        const rows = await tx.all(
            `SELECT history_id, policy_id, tenant_id, domain, workspace_id, version,
                    policy_document, change_type, changed_by, jit_lease_id, reason, created_at
               FROM pdp_policy_versions
              WHERE ${conds.join(' AND ')}
              ORDER BY version DESC`,
            params
        );
        return rows.map((r) => ({ ...r, policy_document: parseJsonDoc(r.policy_document) }));
    });
}

/**
 * POST /api/pdp/policies/preview（Dry-Run / Diff プレビュー・DB 書き込みゼロ・M-15 認可強制）
 */
async function previewPolicyChange({
    tenantId = db.DEFAULT_TENANT_ID,
    workspaceId = null,
    sessionWorkspaceId = null,
    domain,
    policyId = null,
    policyKey = null,
    proposedDocument,
    actorId,
    assumedRole
}) {
    if (!proposedDocument || typeof proposedDocument !== 'object') {
        throw new ZtaSecurityError(400, 'INVALID_POLICY_DOCUMENT', 'policy_document は有効な JSON オブジェクトである必要があります。');
    }
    const { isGlobal, effectiveDomain, effectiveWorkspaceId } = assertPdpReadAuthorized({
        assumedRole,
        domain,
        workspaceId,
        sessionWorkspaceId
    });

    const rlsCtx = buildReadRlsContext({ tenantId, workspaceId: effectiveWorkspaceId, domain: effectiveDomain, actorId, assumedRole });
    return db.withRlsTransaction('ea_pdp_evaluator', rlsCtx, async (tx) => {
        let existing = null;
        if (policyId) {
            const conds = ['tenant_id = ?', 'policy_id = ?'];
            const params = [tenantId, policyId];
            if (!isGlobal) {
                conds.push('domain = ?', 'workspace_id = ?');
                params.push(effectiveDomain, effectiveWorkspaceId);
            }
            existing = await tx.get(
                `SELECT policy_id, domain, workspace_id, policy_key, policy_document, version
                   FROM pdp_policies
                  WHERE ${conds.join(' AND ')}`,
                params
            );
        } else if (policyKey) {
            existing = await tx.get(
                `SELECT policy_id, domain, workspace_id, policy_key, policy_document, version
                   FROM pdp_policies
                  WHERE tenant_id = ? AND domain = ? AND policy_key = ?
                    AND (workspace_id = ? OR (? IS NULL AND workspace_id IS NULL))`,
                [tenantId, effectiveDomain || domain, policyKey, effectiveWorkspaceId, effectiveWorkspaceId]
            );
        }

        const beforeDoc = existing ? parseJsonDoc(existing.policy_document) : null;
        const { changes, warnings } = computePolicyDiffAndWarnings(beforeDoc, proposedDocument);

        return {
            dry_run: true,
            operation: existing ? 'UPDATE' : 'CREATE',
            current_version: existing ? existing.version : 0,
            next_version: existing ? existing.version + 1 : 1,
            diff_before: beforeDoc,
            diff_after: proposedDocument,
            changes,
            warnings,
            requires_explicit_confirmation: warnings.length > 0
        };
    });
}

/**
 * PDP ポリシー新規作成（version = 1 ＋ 自動履歴 ＋ fail-closed audit_append）
 */
async function createPolicy(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        workspaceId = null,
        domain,
        policyKey,
        policyDocument,
        reason = 'PDP policy creation',
        actorId,
        assumedRole,
        roleSessionId,
        jitLeaseId = null,
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    if (!policyKey || typeof policyKey !== 'string') {
        throw new ZtaSecurityError(400, 'INVALID_POLICY_KEY', 'policy_key が必須です。');
    }
    if (!policyDocument || typeof policyDocument !== 'object') {
        throw new ZtaSecurityError(400, 'INVALID_POLICY_DOCUMENT', 'policy_document は有効な JSON オブジェクトである必要があります。');
    }

    const effectiveWorkspaceId = ['iam', 'system'].includes(domain) ? null : workspaceId;
    const poolRole = resolveWriterPoolRole(domain, assumedRole, false);
    const rlsCtx = {
        tenant_id: tenantId,
        workspace_id: effectiveWorkspaceId,
        actor_id: actorId,
        assumed_role: assumedRole || 'user',
        allowed_domain: domain,
        jit_lease_id: jitLeaseId,
        change_type: 'CREATE',
        change_reason: reason
    };

    await assertMatrixDomainGrants(domain, policyDocument, effectiveWorkspaceId);

    try {
        const created = await db.withRlsTransaction(poolRole, rlsCtx, async (tx) => {
            await assertPdpWriteAuthorized(tx, {
                tenantId,
                workspaceId: effectiveWorkspaceId,
                domain,
                actorId,
                assumedRole,
                roleSessionId,
                jitLeaseId,
                isRollback: false
            });

            const operationMode = await getTenantOperationMode(tx, tenantId);
            const policyId = crypto.randomUUID();
            const nowIso = new Date().toISOString();
            const docJson = JSON.stringify(policyDocument);

            await tx.run(
                `INSERT INTO pdp_policies (
                    policy_id, tenant_id, domain, workspace_id, policy_key,
                    policy_document, version, updated_by, jit_lease_id, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`,
                [policyId, tenantId, domain, effectiveWorkspaceId, policyKey, docJson, actorId, jitLeaseId, nowIso]
            );

            // PostgreSQL は trg_pdp_policies_record_version が自動追記。SQLite は同一 Tx 内で追記
            if (tx.dbType === 'sqlite') {
                await tx.run(
                    `INSERT INTO pdp_policy_versions (
                        history_id, policy_id, tenant_id, domain, workspace_id,
                        version, policy_document, change_type, changed_by, jit_lease_id, reason, created_at
                    ) VALUES (?, ?, ?, ?, ?, 1, ?, 'CREATE', ?, ?, ?, ?)`,
                    [crypto.randomUUID(), policyId, tenantId, domain, effectiveWorkspaceId, docJson, actorId, jitLeaseId, reason, nowIso]
                );
            }

            await appendAuditFailClosed(tx, {
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole,
                role_session_id: roleSessionId,
                jit_lease_id: jitLeaseId,
                operation_mode: operationMode,
                reason,
                domain,
                resource_type: 'pdp_policy',
                resource_id: policyId,
                action: 'policy:create',
                decision: 'ALLOW',
                policy_version: 1,
                diff_before: null,
                diff_after: policyDocument,
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);

            return {
                policy_id: policyId,
                tenant_id: tenantId,
                domain,
                workspace_id: effectiveWorkspaceId,
                policy_key: policyKey,
                policy_document: policyDocument,
                version: 1,
                updated_by: actorId,
                jit_lease_id: jitLeaseId,
                updated_at: nowIso
            };
        });
        await syncMatrixDomainToRuntimePep(domain, policyDocument, { workspaceId: effectiveWorkspaceId });
        return created;
    } catch (err) {
        if (err instanceof ZtaSecurityError && err.statusCode === 403) {
            await recordDenyEvent({
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole || null,
                role_session_id: roleSessionId || null,
                jit_lease_id: jitLeaseId || null,
                domain: domain || 'system',
                resource_type: 'pdp_policy',
                resource_id: policyKey,
                action: 'authz:deny',
                reason: err.code,
                diff_after: { error: err.message },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);
        }
        throw err;
    }
}

/**
 * PDP ポリシー更新（楽観的ロック expectedVersion ＋ version+1 ＋ 自動履歴 ＋ fail-closed audit_append）
 */
async function updatePolicy(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        workspaceId = null,
        domain,
        policyId,
        policyDocument,
        expectedVersion,
        reason = 'PDP policy update',
        actorId,
        assumedRole,
        roleSessionId,
        jitLeaseId = null,
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    if (!policyDocument || typeof policyDocument !== 'object') {
        throw new ZtaSecurityError(400, 'INVALID_POLICY_DOCUMENT', 'policy_document は有効な JSON オブジェクトである必要があります。');
    }

    if (!Number.isInteger(Number(expectedVersion)) || Number(expectedVersion) < 1) {
        throw new ZtaSecurityError(400, 'EXPECTED_VERSION_REQUIRED', '楽観的ロックのため expected_version（1 以上の整数）が必須です。');
    }

    const effectiveWorkspaceId = ['iam', 'system'].includes(domain) ? null : workspaceId;
    const poolRole = resolveWriterPoolRole(domain, assumedRole, false);
    const rlsCtx = {
        tenant_id: tenantId,
        workspace_id: effectiveWorkspaceId,
        actor_id: actorId,
        assumed_role: assumedRole || 'user',
        allowed_domain: domain,
        jit_lease_id: jitLeaseId,
        change_type: 'UPDATE',
        change_reason: reason
    };

    await assertMatrixDomainGrants(domain, policyDocument, effectiveWorkspaceId);

    try {
        const updated = await db.withRlsTransaction(poolRole, rlsCtx, async (tx) => {
            await assertPdpWriteAuthorized(tx, {
                tenantId,
                workspaceId: effectiveWorkspaceId,
                domain,
                actorId,
                assumedRole,
                roleSessionId,
                jitLeaseId,
                isRollback: false
            });

            const operationMode = await getTenantOperationMode(tx, tenantId);
            const current = await tx.get(
                `SELECT policy_id, tenant_id, domain, workspace_id, policy_key, policy_document, version
                   FROM pdp_policies
                  WHERE tenant_id = ? AND policy_id = ?`,
                [tenantId, policyId]
            );
            if (!current) {
                throw new ZtaSecurityError(404, 'POLICY_NOT_FOUND', '対象の PDP ポリシーが見つかりません。');
            }
            if (current.domain !== domain) {
                throw new ZtaSecurityError(403, 'PDP_DOMAIN_BOUNDARY_VIOLATION', `ポリシーの名前空間 (${current.domain}) と要求ドメイン (${domain}) が一致しません。`);
            }
            if (!['iam', 'system'].includes(current.domain) && String(current.workspace_id) !== String(effectiveWorkspaceId)) {
                throw new ZtaSecurityError(403, 'PDP_WORKSPACE_BOUNDARY_VIOLATION', '対象ポリシーのワークスペースが一致しません。');
            }
            if (Number(current.version) !== Number(expectedVersion)) {
                throw new ZtaSecurityError(
                    409,
                    'OPTIMISTIC_LOCK_CONFLICT',
                    `バージョン競合が検出されました（現在: v${current.version}, 指定: v${expectedVersion}）。最新状態を再取得してください。`,
                    { current_version: current.version, expected_version: Number(expectedVersion) }
                );
            }

            const nextVersion = Number(current.version) + 1;
            const nowIso = new Date().toISOString();
            const beforeDoc = parseJsonDoc(current.policy_document);
            const docJson = JSON.stringify(policyDocument);

            const res = await tx.run(
                `UPDATE pdp_policies
                    SET policy_document = ?, version = ?, updated_by = ?, jit_lease_id = ?, updated_at = ?
                  WHERE tenant_id = ? AND policy_id = ? AND version = ?`,
                [docJson, nextVersion, actorId, jitLeaseId, nowIso, tenantId, policyId, Number(expectedVersion)]
            );
            if (!res || res.changes !== 1) {
                throw new ZtaSecurityError(409, 'OPTIMISTIC_LOCK_CONFLICT', '並行更新により更新が競合しました。');
            }

            if (tx.dbType === 'sqlite') {
                await tx.run(
                    `INSERT INTO pdp_policy_versions (
                        history_id, policy_id, tenant_id, domain, workspace_id,
                        version, policy_document, change_type, changed_by, jit_lease_id, reason, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'UPDATE', ?, ?, ?, ?)`,
                    [crypto.randomUUID(), policyId, tenantId, current.domain, current.workspace_id, nextVersion, docJson, actorId, jitLeaseId, reason, nowIso]
                );
            }

            await appendAuditFailClosed(tx, {
                tenant_id: tenantId,
                workspace_id: current.workspace_id,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole,
                role_session_id: roleSessionId,
                jit_lease_id: jitLeaseId,
                operation_mode: operationMode,
                reason,
                domain: current.domain,
                resource_type: 'pdp_policy',
                resource_id: policyId,
                action: 'policy:update',
                decision: 'ALLOW',
                policy_version: nextVersion,
                diff_before: beforeDoc,
                diff_after: policyDocument,
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);

            return {
                policy_id: policyId,
                tenant_id: tenantId,
                domain: current.domain,
                workspace_id: current.workspace_id,
                policy_key: current.policy_key,
                policy_document: policyDocument,
                version: nextVersion,
                updated_by: actorId,
                jit_lease_id: jitLeaseId,
                updated_at: nowIso
            };
        });
        await syncMatrixDomainToRuntimePep(updated.domain, policyDocument, { workspaceId: updated.workspace_id });
        return updated;
    } catch (err) {
        if (err instanceof ZtaSecurityError && err.statusCode === 403) {
            await recordDenyEvent({
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole || null,
                role_session_id: roleSessionId || null,
                jit_lease_id: jitLeaseId || null,
                domain: domain || 'system',
                resource_type: 'pdp_policy',
                resource_id: policyId,
                action: 'authz:deny',
                reason: err.code,
                diff_after: { error: err.message },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);
        }
        throw err;
    }
}

/**
 * PDP ポリシー削除（fail-closed 履歴＋監査記録）
 */
async function deletePolicy(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        workspaceId = null,
        domain,
        policyId,
        reason = 'PDP policy deletion',
        actorId,
        assumedRole,
        roleSessionId,
        jitLeaseId = null,
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    const effectiveWorkspaceId = ['iam', 'system'].includes(domain) ? null : workspaceId;
    const poolRole = resolveWriterPoolRole(domain, assumedRole, false);
    const rlsCtx = {
        tenant_id: tenantId,
        workspace_id: effectiveWorkspaceId,
        actor_id: actorId,
        assumed_role: assumedRole || 'user',
        allowed_domain: domain,
        jit_lease_id: jitLeaseId,
        change_type: 'DELETE',
        change_reason: reason
    };

    try {
        const deletedRes = await db.withRlsTransaction(poolRole, rlsCtx, async (tx) => {
            await assertPdpWriteAuthorized(tx, {
                tenantId,
                workspaceId: effectiveWorkspaceId,
                domain,
                actorId,
                assumedRole,
                roleSessionId,
                jitLeaseId,
                isRollback: false
            });
            const operationMode = await getTenantOperationMode(tx, tenantId);
            const current = await tx.get(
                'SELECT policy_id, domain, workspace_id, policy_key, policy_document, version FROM pdp_policies WHERE tenant_id = ? AND policy_id = ?',
                [tenantId, policyId]
            );
            if (!current) throw new ZtaSecurityError(404, 'POLICY_NOT_FOUND', '対象の PDP ポリシーが見つかりません。');
            if (!domain || current.domain !== domain) throw new ZtaSecurityError(403, 'PDP_DOMAIN_BOUNDARY_VIOLATION', 'ドメイン境界違反です。');
            // M-16: delete でも workspace_id 境界一致を厳格検証
            if (!['iam', 'system'].includes(current.domain) && String(current.workspace_id || '') !== String(effectiveWorkspaceId || '')) {
                throw new ZtaSecurityError(403, 'PDP_WORKSPACE_BOUNDARY_VIOLATION', 'ワークスペース境界違反です。');
            }

            const beforeDoc = parseJsonDoc(current.policy_document);
            const delVer = Number(current.version) + 1;
            const nowIso = new Date().toISOString();

            await tx.run('DELETE FROM pdp_policies WHERE tenant_id = ? AND policy_id = ?', [tenantId, policyId]);

            if (tx.dbType === 'sqlite') {
                await tx.run(
                    `INSERT INTO pdp_policy_versions (
                        history_id, policy_id, tenant_id, domain, workspace_id,
                        version, policy_document, change_type, changed_by, jit_lease_id, reason, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'DELETE', ?, ?, ?, ?)`,
                    [crypto.randomUUID(), policyId, tenantId, current.domain, current.workspace_id, delVer, JSON.stringify(beforeDoc), actorId, jitLeaseId, reason, nowIso]
                );
            }

            await appendAuditFailClosed(tx, {
                tenant_id: tenantId,
                workspace_id: current.workspace_id,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole,
                role_session_id: roleSessionId,
                jit_lease_id: jitLeaseId,
                operation_mode: operationMode,
                reason,
                domain: current.domain,
                resource_type: 'pdp_policy',
                resource_id: policyId,
                action: 'policy:delete',
                decision: 'ALLOW',
                policy_version: delVer,
                diff_before: beforeDoc,
                diff_after: null,
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);

            return { deleted: true, policy_id: policyId, version: delVer, domain: current.domain, workspace_id: current.workspace_id, _beforeDoc: beforeDoc };
        });
        if (deletedRes._beforeDoc?.matrix) {
            await syncMatrixDomainToRuntimePep(deletedRes.domain, deletedRes._beforeDoc, { isDelete: true, workspaceId: deletedRes.workspace_id });
        }
        return { deleted: deletedRes.deleted, policy_id: deletedRes.policy_id, version: deletedRes.version };
    } catch (err) {
        if (err instanceof ZtaSecurityError && err.statusCode === 403) {
            await recordDenyEvent({
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole || null,
                role_session_id: roleSessionId || null,
                jit_lease_id: jitLeaseId || null,
                domain: domain || 'system',
                resource_type: 'pdp_policy',
                resource_id: policyId,
                action: 'authz:deny',
                reason: err.code,
                diff_after: { error: err.message },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);
        }
        throw err;
    }
}

/**
 * POST /api/pdp/policies/:policyId/rollback（前方適用ロールバック・履歴改変なし）
 */
async function rollbackPolicy(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        workspaceId = null,
        domain,
        policyId,
        targetVersion,
        reason,
        actorId,
        assumedRole,
        roleSessionId,
        jitLeaseId = null,
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    if (!Number.isInteger(Number(targetVersion)) || Number(targetVersion) < 1) {
        throw new ZtaSecurityError(400, 'INVALID_TARGET_VERSION', 'target_version は 1 以上の整数で指定してください。');
    }
    const cleanReason = typeof reason === 'string' && reason.trim().length >= 5
        ? reason.trim()
        : null;
    if (!cleanReason) {
        throw new ZtaSecurityError(400, 'INVALID_REASON', 'ロールバック理由（reason）は 5 文字以上で入力してください。');
    }

    const effectiveWorkspaceId = ['iam', 'system'].includes(domain) ? null : workspaceId;
    const isGlobalControl = ['pdp-admin', 'root-breakglass'].includes(assumedRole);
    const poolRole = resolveWriterPoolRole(domain, assumedRole, true);
    const rlsCtx = {
        tenant_id: tenantId,
        workspace_id: isGlobalControl ? null : effectiveWorkspaceId,
        actor_id: actorId,
        assumed_role: assumedRole || 'user',
        allowed_domain: isGlobalControl ? null : domain,
        allow_all_domains: isGlobalControl,
        allow_all_workspaces: isGlobalControl,
        jit_lease_id: assumedRole === 'root-breakglass' ? null : jitLeaseId,
        change_type: 'ROLLBACK',
        change_reason: cleanReason
    };

    try {
        const rolledBack = await db.withRlsTransaction(poolRole, rlsCtx, async (tx) => {
            await assertPdpWriteAuthorized(tx, {
                tenantId,
                workspaceId: effectiveWorkspaceId,
                domain,
                actorId,
                assumedRole,
                roleSessionId,
                jitLeaseId,
                isRollback: true
            });

            const operationMode = await getTenantOperationMode(tx, tenantId);
            const current = await tx.get(
                'SELECT policy_id, domain, workspace_id, policy_key, policy_document, version FROM pdp_policies WHERE tenant_id = ? AND policy_id = ?',
                [tenantId, policyId]
            );
            if (!current) throw new ZtaSecurityError(404, 'POLICY_NOT_FOUND', '対象の PDP ポリシーが見つかりません。');
            if (!domain || current.domain !== domain) {
                throw new ZtaSecurityError(403, 'PDP_DOMAIN_BOUNDARY_VIOLATION', 'ロールバック対象ポリシーのドメインが一致しません。');
            }
            // M-16: rollback でも workspace_id 境界一致を厳格検証（pdp-admin / root-breakglass の明示指定除く）
            if (!isGlobalControl && !['iam', 'system'].includes(current.domain)
                && String(current.workspace_id || '') !== String(effectiveWorkspaceId || '')) {
                throw new ZtaSecurityError(403, 'PDP_WORKSPACE_BOUNDARY_VIOLATION', 'ロールバック対象ポリシーのワークスペースが一致しません。');
            }

            const snapshot = await tx.get(
                `SELECT version, policy_document
                   FROM pdp_policy_versions
                  WHERE tenant_id = ? AND policy_id = ? AND version = ?`,
                [tenantId, policyId, Number(targetVersion)]
            );
            if (!snapshot) {
                throw new ZtaSecurityError(404, 'VERSION_SNAPSHOT_NOT_FOUND', `指定されたバージョン v${targetVersion} の履歴スナップショットが見つかりません。`);
            }

            const beforeDoc = parseJsonDoc(current.policy_document);
            const restoredDoc = parseJsonDoc(snapshot.policy_document);
            const nextVersion = Number(current.version) + 1;
            const nowIso = new Date().toISOString();
            const docJson = JSON.stringify(restoredDoc);
            const effectiveLeaseId = assumedRole === 'root-breakglass' ? null : jitLeaseId;

            await tx.run(
                `UPDATE pdp_policies
                    SET policy_document = ?, version = ?, updated_by = ?, jit_lease_id = ?, updated_at = ?
                  WHERE tenant_id = ? AND policy_id = ? AND version = ?`,
                [docJson, nextVersion, actorId, effectiveLeaseId, nowIso, tenantId, policyId, Number(current.version)]
            );

            if (tx.dbType === 'sqlite') {
                await tx.run(
                    `INSERT INTO pdp_policy_versions (
                        history_id, policy_id, tenant_id, domain, workspace_id,
                        version, policy_document, change_type, changed_by, jit_lease_id, reason, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'ROLLBACK', ?, ?, ?, ?)`,
                    [crypto.randomUUID(), policyId, tenantId, current.domain, current.workspace_id, nextVersion, docJson, actorId, effectiveLeaseId, cleanReason, nowIso]
                );
            }

            await appendAuditFailClosed(tx, {
                tenant_id: tenantId,
                workspace_id: current.workspace_id,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole,
                role_session_id: roleSessionId,
                jit_lease_id: effectiveLeaseId,
                operation_mode: operationMode,
                reason: cleanReason,
                domain: current.domain,
                resource_type: 'pdp_policy',
                resource_id: policyId,
                action: 'policy:rollback',
                decision: 'ALLOW',
                policy_version: nextVersion,
                diff_before: beforeDoc,
                diff_after: restoredDoc,
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);

            return {
                rolled_back: true,
                policy_id: policyId,
                domain: current.domain,
                workspace_id: current.workspace_id,
                rolled_back_from_version: Number(current.version),
                restored_from_version: Number(targetVersion),
                new_version: nextVersion,
                policy_document: restoredDoc,
                updated_at: nowIso
            };
        });
        await syncMatrixDomainToRuntimePep(rolledBack.domain, rolledBack.policy_document, { workspaceId: rolledBack.workspace_id });
        return rolledBack;
    } catch (err) {
        if (err instanceof ZtaSecurityError && err.statusCode === 403) {
            await recordDenyEvent({
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole || null,
                role_session_id: roleSessionId || null,
                jit_lease_id: jitLeaseId || null,
                domain: domain || 'system',
                resource_type: 'pdp_policy',
                resource_id: policyId,
                action: 'authz:deny',
                reason: err.code,
                diff_after: { error: err.message, target_version: targetVersion },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);
        }
        throw err;
    }
}

module.exports = {
    VALID_DOMAINS,
    computePolicyDiffAndWarnings,
    listPolicies,
    getPolicyVersions,
    previewPolicyChange,
    createPolicy,
    updatePolicy,
    deletePolicy,
    rollbackPolicy,
    assertMatrixDomainGrants,
    syncMatrixDomainToRuntimePep
};
