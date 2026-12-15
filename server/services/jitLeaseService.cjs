'use strict';

const crypto = require('crypto');
const db = require('../db.cjs');
const {
    ZtaSecurityError,
    getDomainForRole,
    assertNoStandingPrivileges,
    assertNoSelfApproval,
    assertPermissionBoundary,
    appendAuditFailClosed,
    recordDenyEvent,
    verifyReauthProofAdapter,
    getTenantOperationMode,
    getUserPermissionBoundary,
    consumeFourEyesApproval
} = require('./iamService.cjs');

// ============================================================================
// JIT 権限委任（申請・承認・却下・プッシュ付与・強制失効）＆
// テナント運用モード統制サービス（第5章 §3.2〜§3.4 準拠）
// ============================================================================

const DEFAULT_JIT_TTL_MINUTES = 30;
const MIN_JIT_TTL_MINUTES = 5;
const MAX_JIT_TTL_MINUTES = 120;
const MIN_REASON_LENGTH = 10;

function validateJitReason(reason) {
    const clean = typeof reason === 'string' ? reason.trim() : '';
    if (clean.length < MIN_REASON_LENGTH || clean.length > 500) {
        throw new ZtaSecurityError(400, 'INVALID_REASON', '作業理由（reason）は 10 文字以上 500 文字以内で指定してください。');
    }
    return clean;
}

function validateJitTtl(ttlMinutes) {
    const parsed = ttlMinutes === undefined || ttlMinutes === null ? DEFAULT_JIT_TTL_MINUTES : Number(ttlMinutes);
    if (!Number.isInteger(parsed) || parsed < MIN_JIT_TTL_MINUTES || parsed > MAX_JIT_TTL_MINUTES) {
        throw new ZtaSecurityError(400, 'INVALID_TTL', `JIT TTL は ${MIN_JIT_TTL_MINUTES}〜${MAX_JIT_TTL_MINUTES} 分の整数で指定してください。`);
    }
    return parsed;
}

async function assertDomainValid(tx, domain, workspaceId) {
    const row = await tx.get('SELECT domain_key, scope_type FROM pdp_domains WHERE domain_key = ?', [domain]);
    if (!row) {
        throw new ZtaSecurityError(400, 'INVALID_DOMAIN', `未登録の PDP ドメインです: ${domain}`);
    }
    if (row.scope_type === 'workspace' && !workspaceId) {
        throw new ZtaSecurityError(400, 'WORKSPACE_REQUIRED', `ドメイン '${domain}' には workspace_id が必須です。`);
    }
    return row;
}

/**
 * POST /api/pdp/jit/requests
 * - Solo モード: 新鮮な reauth_proof 検証後、即座に ACTIVE な JIT リースを発行
 * - Enterprise Strict モード: PENDING 申請レコードを作成（他者 pdp-admin 承認待ち）
 */
async function createJitRequest(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        workspaceId = null,
        actorId,
        assumedRole,
        roleSessionId,
        targetRole,
        domain,
        ttlMinutes = DEFAULT_JIT_TTL_MINUTES,
        reason,
        reauthProof = null,
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    try {
        assertNoStandingPrivileges(assumedRole, roleSessionId);
        const cleanReason = validateJitReason(reason);
        const validTtl = validateJitTtl(ttlMinutes);
        const targetDomainFromRole = getDomainForRole(targetRole);
        const expectedDomain = domain || targetDomainFromRole;
        if (!expectedDomain) {
            throw new ZtaSecurityError(400, 'INVALID_DOMAIN', '対象ドメイン（domain）を特定できません。');
        }
        // M-14: target_role と domain の厳格対応検証
        if (!targetDomainFromRole || targetDomainFromRole !== expectedDomain) {
            throw new ZtaSecurityError(
                403,
                'JIT_ROLE_DOMAIN_MISMATCH',
                `対象ロール '${targetRole}' はドメイン '${expectedDomain}' と整合しません。`
            );
        }

        // M-14: 行使中ロール（assumed_role）と申請対象（target_role / domain / workspace_id）の厳格対応検証
        const isGlobalControlRequester = ['pdp-admin', 'root-breakglass'].includes(assumedRole);
        if (!isGlobalControlRequester) {
            const expectedRequesterRole = `${expectedDomain}-admin`;
            if (assumedRole !== expectedRequesterRole) {
                throw new ZtaSecurityError(
                    403,
                    'JIT_REQUESTER_ROLE_MISMATCH',
                    `ドメイン '${expectedDomain}' の JIT 編集権限申請には '${expectedRequesterRole}'（または pdp-admin）の行使が必要です（現在: '${assumedRole}'）。`
                );
            }
        }

        const effectiveWorkspaceId = ['iam', 'system'].includes(expectedDomain) ? null : (workspaceId || null);

        // 先にテナントモード・アクティブセッションの workspace_id 一致確認
        const modeCheck = await db.withRlsTransaction('ea_app_role', {
            tenant_id: tenantId,
            actor_id: actorId,
            assumed_role: assumedRole
        }, async (tx) => {
            const operationMode = await getTenantOperationMode(tx, tenantId);
            await assertDomainValid(tx, expectedDomain, effectiveWorkspaceId);
            const boundary = await getUserPermissionBoundary(tx, tenantId, actorId);
            assertPermissionBoundary(boundary, { targetRole });

            // M-14: アクティブなロールセッションの workspace_id と申請 workspace_id の厳格一致を強制
            const activeSession = await tx.get(
                `SELECT role_session_id, workspace_id, assumed_role, status, expires_at
                   FROM active_role_sessions
                  WHERE tenant_id = ? AND role_session_id = ? AND actor_id = ?`,
                [tenantId, roleSessionId, actorId]
            );
            if (!activeSession || activeSession.status !== 'ACTIVE' || new Date(activeSession.expires_at).getTime() <= Date.now()) {
                throw new ZtaSecurityError(403, 'ROLE_SESSION_INVALID', '有効な Change Role セッションが確認できません。');
            }
            if (!isGlobalControlRequester) {
                if (!effectiveWorkspaceId || !activeSession.workspace_id || String(activeSession.workspace_id) !== String(effectiveWorkspaceId)) {
                    throw new ZtaSecurityError(
                        403,
                        'JIT_WORKSPACE_MISMATCH',
                        'JIT 申請の workspace_id は現在行使中のロールセッションのワークスペースと一致している必要があります。'
                    );
                }
            }
            return { operationMode };
        });

        const { operationMode } = modeCheck;

        if (operationMode === 'solo') {
            // Solo モードでも必ず再認証＋理由＋短期 TTL＋監査記録を強制
            return await db.withRlsTransaction('ea_pdp_control_writer', {
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                actor_id: actorId,
                assumed_role: assumedRole
            }, async (tx) => {
                await verifyReauthProofAdapter(tx, {
                    tenantId,
                    workspaceId: effectiveWorkspaceId,
                    actorId,
                    intent: 'jit_request',
                    targetRoleOrLeaseId: targetRole,
                    granteeUserId: null,
                    operationMode: 'solo',
                    reauthProof,
                    requireDeviceBound: false
                }, deps);

                const leaseId = crypto.randomUUID();
                const now = new Date();
                const expiresAt = new Date(now.getTime() + validTtl * 60 * 1000);

                await tx.run(
                    `INSERT INTO jit_leases (
                        lease_id, request_id, tenant_id, workspace_id, grantee_user_id,
                        target_role, domain, grant_type, requested_by, approved_by,
                        approval_method, operation_mode, reason, status, issued_at, expires_at
                    ) VALUES (?, NULL, ?, ?, ?, ?, ?, 'REQUEST', ?, ?, 'self_reauth', 'solo', ?, 'ACTIVE', ?, ?)`,
                    [
                        leaseId,
                        tenantId,
                        effectiveWorkspaceId,
                        actorId,
                        targetRole,
                        expectedDomain,
                        actorId,
                        actorId,
                        cleanReason,
                        now.toISOString(),
                        expiresAt.toISOString()
                    ]
                );

                await appendAuditFailClosed(tx, {
                    tenant_id: tenantId,
                    workspace_id: effectiveWorkspaceId,
                    actor_id: actorId,
                    actor_role: 'user',
                    assumed_role: assumedRole,
                    role_session_id: roleSessionId,
                    jit_lease_id: leaseId,
                    approved_by: actorId,
                    approval_method: 'self_reauth',
                    operation_mode: 'solo',
                    reason: cleanReason,
                    domain: expectedDomain,
                    resource_type: 'jit_lease',
                    resource_id: leaseId,
                    action: 'jit:request',
                    decision: 'ALLOW',
                    diff_after: {
                        target_role: targetRole,
                        domain: expectedDomain,
                        workspace_id: effectiveWorkspaceId,
                        expires_at: expiresAt.toISOString()
                    },
                    trace_id: traceId,
                    ip_address: ipAddress,
                    user_agent: userAgent
                }, deps);

                return {
                    mode: 'solo',
                    jit_lease_id: leaseId,
                    grant_type: 'REQUEST',
                    approval_method: 'self_reauth',
                    grantee_user_id: actorId,
                    target_role: targetRole,
                    domain: expectedDomain,
                    tenant_id: tenantId,
                    workspace_id: effectiveWorkspaceId,
                    approved_by: actorId,
                    status: 'ACTIVE',
                    issued_at: now.toISOString(),
                    expires_at: expiresAt.toISOString()
                };
            });
        }

        // Enterprise Strict モード: PENDING 申請作成（他者 pdp-admin 承認必須）
        return await db.withRlsTransaction('ea_app_role', {
            tenant_id: tenantId,
            workspace_id: effectiveWorkspaceId,
            actor_id: actorId,
            assumed_role: assumedRole
        }, async (tx) => {
            const requestId = crypto.randomUUID();
            const nowIso = new Date().toISOString();

            await tx.run(
                `INSERT INTO jit_requests (
                    request_id, tenant_id, workspace_id, requested_by, grantee_user_id,
                    target_role, domain, requested_ttl_minutes, reason, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)`,
                [
                    requestId,
                    tenantId,
                    effectiveWorkspaceId,
                    actorId,
                    actorId,
                    targetRole,
                    expectedDomain,
                    validTtl,
                    cleanReason,
                    nowIso
                ]
            );

            await appendAuditFailClosed(tx, {
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole,
                role_session_id: roleSessionId,
                operation_mode: 'enterprise_strict',
                reason: cleanReason,
                domain: expectedDomain,
                resource_type: 'jit_request',
                resource_id: requestId,
                action: 'jit:request',
                decision: 'ALLOW',
                diff_after: {
                    request_id: requestId,
                    target_role: targetRole,
                    domain: expectedDomain,
                    workspace_id: effectiveWorkspaceId,
                    requested_ttl_minutes: validTtl,
                    status: 'PENDING'
                },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);

            return {
                mode: 'enterprise_strict',
                request_id: requestId,
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                requested_by: actorId,
                grantee_user_id: actorId,
                target_role: targetRole,
                domain: expectedDomain,
                requested_ttl_minutes: validTtl,
                reason: cleanReason,
                status: 'PENDING',
                created_at: nowIso
            };
        });
    } catch (err) {
        if (err instanceof ZtaSecurityError && err.statusCode === 403) {
            await recordDenyEvent({
                tenant_id: tenantId,
                workspace_id: workspaceId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole || null,
                role_session_id: roleSessionId || null,
                domain: domain || 'system',
                resource_type: 'jit_request',
                resource_id: targetRole || null,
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
 * POST /api/pdp/jit/requests/:requestId/approve（他者 pdp-admin のみ、自己承認厳格禁止: TC-08）
 */
async function approveJitRequest(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        approverId,
        assumedRole,
        roleSessionId,
        requestId,
        approvedTtlMinutes,
        comment = '',
        reauthProof,
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    try {
        assertNoStandingPrivileges(assumedRole, roleSessionId);
        if (!['pdp-admin', 'root-breakglass'].includes(assumedRole)) {
            throw new ZtaSecurityError(403, 'PDP_ADMIN_REQUIRED', 'JIT 申請の承認には pdp-admin または root-breakglass が必要です。');
        }

        const rlsCtx = {
            tenant_id: tenantId,
            actor_id: approverId,
            assumed_role: assumedRole
        };

        return await db.withRlsTransaction('ea_pdp_control_writer', rlsCtx, async (tx) => {
            const operationMode = await getTenantOperationMode(tx, tenantId);
            const reqRow = await tx.get(
                `SELECT request_id, tenant_id, workspace_id, requested_by, grantee_user_id,
                        target_role, domain, requested_ttl_minutes, reason, status
                   FROM jit_requests
                  WHERE tenant_id = ? AND request_id = ?`,
                [tenantId, requestId]
            );
            if (!reqRow) {
                throw new ZtaSecurityError(404, 'JIT_REQUEST_NOT_FOUND', '指定された JIT 申請が見つかりません。');
            }
            if (reqRow.status !== 'PENDING') {
                throw new ZtaSecurityError(409, 'JIT_REQUEST_NOT_PENDING', `申請はすでに処理済みです (status: ${reqRow.status})。`);
            }

            // ハードコード SoD 自己承認禁止（TC-08）
            assertNoSelfApproval({
                operationMode,
                grantType: 'REQUEST',
                requestedBy: reqRow.requested_by,
                granteeUserId: reqRow.grantee_user_id,
                approvedBy: approverId
            });

            // XSS / CSRF / AiTM 対策: 承認者側の新鮮な reauth_proof 検証
            await verifyReauthProofAdapter(tx, {
                tenantId,
                workspaceId: reqRow.workspace_id,
                actorId: approverId,
                intent: 'jit_approve',
                targetRoleOrLeaseId: requestId,
                granteeUserId: reqRow.grantee_user_id,
                operationMode,
                reauthProof,
                requireDeviceBound: operationMode === 'enterprise_strict'
            }, deps);

            const validTtl = validateJitTtl(approvedTtlMinutes !== undefined ? approvedTtlMinutes : reqRow.requested_ttl_minutes);
            const now = new Date();
            const expiresAt = new Date(now.getTime() + validTtl * 60 * 1000);
            const leaseId = crypto.randomUUID();
            const approvalMethod = operationMode === 'enterprise_strict' ? 'peer_approval' : 'self_reauth';

            await tx.run(
                `UPDATE jit_requests
                    SET status = 'APPROVED', decided_by = ?, decided_at = ?, decision_comment = ?
                  WHERE tenant_id = ? AND request_id = ? AND status = 'PENDING'`,
                [approverId, now.toISOString(), comment || null, tenantId, requestId]
            );

            await tx.run(
                `INSERT INTO jit_leases (
                    lease_id, request_id, tenant_id, workspace_id, grantee_user_id,
                    target_role, domain, grant_type, requested_by, approved_by,
                    approval_method, operation_mode, reason, status, issued_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'REQUEST', ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)`,
                [
                    leaseId,
                    requestId,
                    tenantId,
                    reqRow.workspace_id,
                    reqRow.grantee_user_id,
                    reqRow.target_role,
                    reqRow.domain,
                    reqRow.requested_by,
                    approverId,
                    approvalMethod,
                    operationMode,
                    reqRow.reason,
                    now.toISOString(),
                    expiresAt.toISOString()
                ]
            );

            await appendAuditFailClosed(tx, {
                tenant_id: tenantId,
                workspace_id: reqRow.workspace_id,
                actor_id: approverId,
                actor_role: 'user',
                assumed_role: assumedRole,
                role_session_id: roleSessionId,
                jit_lease_id: leaseId,
                approved_by: approverId,
                approval_method: approvalMethod,
                operation_mode: operationMode,
                reason: comment || reqRow.reason,
                domain: reqRow.domain,
                resource_type: 'jit_lease',
                resource_id: leaseId,
                action: 'jit:approve',
                decision: 'ALLOW',
                diff_after: {
                    request_id: requestId,
                    grantee_user_id: reqRow.grantee_user_id,
                    target_role: reqRow.target_role,
                    domain: reqRow.domain,
                    expires_at: expiresAt.toISOString()
                },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);

            return {
                jit_lease_id: leaseId,
                request_id: requestId,
                grant_type: 'REQUEST',
                approval_method: approvalMethod,
                grantee_user_id: reqRow.grantee_user_id,
                target_role: reqRow.target_role,
                domain: reqRow.domain,
                tenant_id: tenantId,
                workspace_id: reqRow.workspace_id,
                approved_by: approverId,
                status: 'ACTIVE',
                issued_at: now.toISOString(),
                expires_at: expiresAt.toISOString()
            };
        });
    } catch (err) {
        if (err instanceof ZtaSecurityError && err.statusCode === 403) {
            await recordDenyEvent({
                tenant_id: tenantId,
                actor_id: approverId,
                actor_role: 'user',
                assumed_role: assumedRole || null,
                role_session_id: roleSessionId || null,
                domain: 'system',
                resource_type: 'jit_request',
                resource_id: requestId,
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
 * POST /api/pdp/jit/requests/:requestId/reject
 */
async function rejectJitRequest(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        approverId,
        assumedRole,
        roleSessionId,
        requestId,
        comment = '',
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    assertNoStandingPrivileges(assumedRole, roleSessionId);
    if (!['pdp-admin', 'root-breakglass'].includes(assumedRole)) {
        throw new ZtaSecurityError(403, 'PDP_ADMIN_REQUIRED', 'JIT 申請の却下には pdp-admin または root-breakglass が必要です。');
    }

    return db.withRlsTransaction('ea_pdp_control_writer', {
        tenant_id: tenantId,
        actor_id: approverId,
        assumed_role: assumedRole
    }, async (tx) => {
        const operationMode = await getTenantOperationMode(tx, tenantId);
        const reqRow = await tx.get(
            'SELECT request_id, workspace_id, domain, status FROM jit_requests WHERE tenant_id = ? AND request_id = ?',
            [tenantId, requestId]
        );
        if (!reqRow) throw new ZtaSecurityError(404, 'JIT_REQUEST_NOT_FOUND', '対象申請が見つかりません。');
        if (reqRow.status !== 'PENDING') throw new ZtaSecurityError(409, 'JIT_REQUEST_NOT_PENDING', '申請は既に処理済みです。');

        const nowIso = new Date().toISOString();
        await tx.run(
            `UPDATE jit_requests SET status = 'REJECTED', decided_by = ?, decided_at = ?, decision_comment = ?
              WHERE tenant_id = ? AND request_id = ? AND status = 'PENDING'`,
            [approverId, nowIso, comment || null, tenantId, requestId]
        );

        await appendAuditFailClosed(tx, {
            tenant_id: tenantId,
            workspace_id: reqRow.workspace_id,
            actor_id: approverId,
            actor_role: 'user',
            assumed_role: assumedRole,
            role_session_id: roleSessionId,
            operation_mode: operationMode,
            reason: comment || 'JIT request rejected',
            domain: reqRow.domain,
            resource_type: 'jit_request',
            resource_id: requestId,
            action: 'jit:reject',
            decision: 'ALLOW',
            trace_id: traceId,
            ip_address: ipAddress,
            user_agent: userAgent
        }, deps);

        return { request_id: requestId, status: 'REJECTED', decided_by: approverId, decided_at: nowIso };
    });
}

/**
 * POST /api/pdp/jit/grants（pdp-admin による他者向け直接プッシュ付与、自分宛禁止: TC-08）
 */
async function pushGrantJitLease(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        approverId,
        assumedRole,
        roleSessionId,
        granteeUserId,
        targetRole,
        domain,
        workspaceId = null,
        ttlMinutes = DEFAULT_JIT_TTL_MINUTES,
        reason,
        reauthProof,
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    try {
        assertNoStandingPrivileges(assumedRole, roleSessionId);
        if (!['pdp-admin', 'root-breakglass'].includes(assumedRole)) {
            throw new ZtaSecurityError(403, 'PDP_ADMIN_REQUIRED', 'JIT プッシュ付与には pdp-admin または root-breakglass が必要です。');
        }
        const cleanReason = validateJitReason(reason);
        const validTtl = validateJitTtl(ttlMinutes);
        const expectedDomain = domain || getDomainForRole(targetRole);
        const effectiveWorkspaceId = ['iam', 'system'].includes(expectedDomain) ? null : (workspaceId || null);

        return await db.withRlsTransaction('ea_pdp_control_writer', {
            tenant_id: tenantId,
            workspace_id: effectiveWorkspaceId,
            actor_id: approverId,
            assumed_role: assumedRole
        }, async (tx) => {
            const operationMode = await getTenantOperationMode(tx, tenantId);
            await assertDomainValid(tx, expectedDomain, effectiveWorkspaceId);

            // ハードコード SoD: 自分宛プッシュ付与禁止（TC-08）
            assertNoSelfApproval({
                operationMode,
                grantType: 'PUSH',
                requestedBy: approverId,
                granteeUserId,
                approvedBy: approverId
            });

            const granteeBoundary = await getUserPermissionBoundary(tx, tenantId, granteeUserId);
            assertPermissionBoundary(granteeBoundary, { targetRole });

            await verifyReauthProofAdapter(tx, {
                tenantId,
                workspaceId: effectiveWorkspaceId,
                actorId: approverId,
                intent: 'jit_push_grant',
                targetRoleOrLeaseId: targetRole,
                granteeUserId,
                operationMode,
                reauthProof,
                requireDeviceBound: operationMode === 'enterprise_strict'
            }, deps);

            const now = new Date();
            const expiresAt = new Date(now.getTime() + validTtl * 60 * 1000);
            const leaseId = crypto.randomUUID();
            const approvalMethod = operationMode === 'enterprise_strict' ? 'push_grant' : 'self_reauth';

            await tx.run(
                `INSERT INTO jit_leases (
                    lease_id, request_id, tenant_id, workspace_id, grantee_user_id,
                    target_role, domain, grant_type, requested_by, approved_by,
                    approval_method, operation_mode, reason, status, issued_at, expires_at
                ) VALUES (?, NULL, ?, ?, ?, ?, ?, 'PUSH', ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)`,
                [
                    leaseId,
                    tenantId,
                    effectiveWorkspaceId,
                    granteeUserId,
                    targetRole,
                    expectedDomain,
                    approverId,
                    approverId,
                    approvalMethod,
                    operationMode,
                    cleanReason,
                    now.toISOString(),
                    expiresAt.toISOString()
                ]
            );

            await appendAuditFailClosed(tx, {
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                actor_id: approverId,
                actor_role: 'user',
                assumed_role: assumedRole,
                role_session_id: roleSessionId,
                jit_lease_id: leaseId,
                approved_by: approverId,
                approval_method: 'push_grant',
                operation_mode: operationMode,
                reason: cleanReason,
                domain: expectedDomain,
                resource_type: 'jit_lease',
                resource_id: leaseId,
                action: 'jit:push_grant',
                decision: 'ALLOW',
                diff_after: {
                    grantee_user_id: granteeUserId,
                    target_role: targetRole,
                    domain: expectedDomain,
                    workspace_id: effectiveWorkspaceId,
                    expires_at: expiresAt.toISOString()
                },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);

            return {
                jit_lease_id: leaseId,
                grant_type: 'PUSH',
                approval_method: approvalMethod,
                grantee_user_id: granteeUserId,
                target_role: targetRole,
                domain: expectedDomain,
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                approved_by: approverId,
                status: 'ACTIVE',
                issued_at: now.toISOString(),
                expires_at: expiresAt.toISOString()
            };
        });
    } catch (err) {
        if (err instanceof ZtaSecurityError && err.statusCode === 403) {
            await recordDenyEvent({
                tenant_id: tenantId,
                workspace_id: workspaceId,
                actor_id: approverId,
                actor_role: 'user',
                assumed_role: assumedRole || null,
                role_session_id: roleSessionId || null,
                domain: domain || 'system',
                resource_type: 'jit_lease',
                resource_id: `${granteeUserId}:${targetRole}`,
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
 * POST /api/pdp/jit/leases/:leaseId/revoke（本人返却: jit:revoke / 管理者強制失効: jit:force_revoke）
 */
async function revokeJitLease(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        actorId,
        assumedRole,
        roleSessionId,
        leaseId,
        reason = 'JIT リース失効',
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    return db.withRlsTransaction('ea_pdp_control_writer', {
        tenant_id: tenantId,
        actor_id: actorId,
        assumed_role: assumedRole || 'user'
    }, async (tx) => {
        const operationMode = await getTenantOperationMode(tx, tenantId);
        const lease = await tx.get(
            `SELECT lease_id, workspace_id, grantee_user_id, target_role, domain, status
               FROM jit_leases
              WHERE tenant_id = ? AND lease_id = ?`,
            [tenantId, leaseId]
        );
        if (!lease) {
            throw new ZtaSecurityError(404, 'JIT_LEASE_NOT_FOUND', '対象の JIT リースが見つかりません。');
        }

        const isSelf = String(lease.grantee_user_id) === String(actorId);
        const isForceAdmin = ['pdp-admin', 'root-breakglass'].includes(assumedRole);
        if (!isSelf && !isForceAdmin) {
            throw new ZtaSecurityError(403, 'JIT_REVOKE_FORBIDDEN', '他者の JIT リースを失効する権限がありません。');
        }

        const nowIso = new Date().toISOString();
        if (lease.status === 'ACTIVE') {
            await tx.run(
                `UPDATE jit_leases SET status = 'REVOKED', revoked_at = ?
                  WHERE tenant_id = ? AND lease_id = ? AND status = 'ACTIVE'`,
                [nowIso, tenantId, leaseId]
            );
        }

        const action = isSelf ? 'jit:revoke' : 'jit:force_revoke';
        await appendAuditFailClosed(tx, {
            tenant_id: tenantId,
            workspace_id: lease.workspace_id,
            actor_id: actorId,
            actor_role: 'user',
            assumed_role: assumedRole || null,
            role_session_id: roleSessionId || null,
            jit_lease_id: leaseId,
            operation_mode: operationMode,
            reason,
            domain: lease.domain,
            resource_type: 'jit_lease',
            resource_id: leaseId,
            action,
            decision: 'ALLOW',
            diff_after: { forced: !isSelf, grantee_user_id: lease.grantee_user_id, revoked_at: nowIso },
            trace_id: traceId,
            ip_address: ipAddress,
            user_agent: userAgent
        }, deps);

        return { revoked: true, jit_lease_id: leaseId, action, revoked_at: nowIso };
    });
}

/**
 * テナント運用モード切替（enterprise_strict -> solo ダウングレードは二重承認または Break-Glass 必須）
 */
async function changeTenantGovernanceMode(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        actorId,
        assumedRole,
        roleSessionId,
        targetMode,
        approvalId = null,
        secondApproverId = null,
        reason,
        reauthProof,
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    try {
        assertNoStandingPrivileges(assumedRole, roleSessionId);
        if (!['pdp-admin', 'root-breakglass'].includes(assumedRole)) {
            throw new ZtaSecurityError(403, 'PDP_ADMIN_REQUIRED', 'テナント運用モードの変更には pdp-admin または root-breakglass が必要です。');
        }
        if (!['solo', 'enterprise_strict'].includes(targetMode)) {
            throw new ZtaSecurityError(400, 'INVALID_MODE', `不正な運用モードです: ${targetMode}`);
        }
        const cleanReason = validateJitReason(reason);

        return await db.withRlsTransaction('ea_pdp_control_writer', {
            tenant_id: tenantId,
            actor_id: actorId,
            assumed_role: assumedRole
        }, async (tx) => {
            const currentMode = await getTenantOperationMode(tx, tenantId);
            if (currentMode === targetMode) {
                return { tenant_id: tenantId, operation_mode: targetMode, changed: false };
            }

            const isDowngrade = currentMode === 'enterprise_strict' && targetMode === 'solo';
            let verifiedSecondApprover = null;
            if (isDowngrade) {
                const isBreakGlass = assumedRole === 'root-breakglass';
                if (!isBreakGlass) {
                    // M-11: 生 UUID 申告禁止 — DB 上の承認者本人 Fresh Reauth 済み approval_requests レコードを消費
                    const approval = await consumeFourEyesApproval(tx, {
                        tenantId,
                        approvalId,
                        expectedIntent: 'mode_downgrade',
                        expectedTargetId: 'enterprise_strict->solo',
                        requesterId: actorId,
                        requiredApproverRoles: ['pdp-admin', 'root-breakglass']
                    });
                    verifiedSecondApprover = approval.approved_by;
                }
                await verifyReauthProofAdapter(tx, {
                    tenantId,
                    workspaceId: null,
                    actorId,
                    intent: 'mode_downgrade',
                    targetRoleOrLeaseId: 'enterprise_strict->solo',
                    granteeUserId: null,
                    operationMode: currentMode,
                    reauthProof,
                    requireDeviceBound: true
                }, deps);
            }

            if (tx.dbType === 'postgres') {
                await tx.query(
                    'SELECT iam_update_tenant_operation_mode($1::uuid, $2::varchar, $3::uuid, $4::uuid)',
                    [tenantId, targetMode, actorId, approvalId || null]
                );
            } else {
                await tx.run(
                    'UPDATE tenants SET operation_mode = ?, updated_at = CURRENT_TIMESTAMP WHERE tenant_id = ?',
                    [targetMode, tenantId]
                );
            }

            // SQLite 互換: Strict 昇格時に tenant_passkey_policies を自動追随（PG はトリガーでも実施）
            if (tx.dbType === 'sqlite' && targetMode === 'enterprise_strict') {
                await tx.run(
                    `INSERT INTO tenant_passkey_policies (
                        tenant_id, enforce_passkey_login, enforce_passkey_reauth,
                        allowed_auth_methods, require_device_bound_control_roles, updated_by
                    ) VALUES (?, 1, 1, '["webauthn_passkey"]', 1, ?)
                    ON CONFLICT(tenant_id) DO UPDATE SET
                        enforce_passkey_login = 1,
                        enforce_passkey_reauth = 1,
                        allowed_auth_methods = '["webauthn_passkey"]',
                        require_device_bound_control_roles = 1,
                        updated_at = CURRENT_TIMESTAMP,
                        updated_by = excluded.updated_by`,
                    [tenantId, actorId]
                );
            }

            await appendAuditFailClosed(tx, {
                tenant_id: tenantId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: assumedRole,
                role_session_id: roleSessionId,
                approved_by: isDowngrade ? (verifiedSecondApprover || actorId) : actorId,
                approval_method: isDowngrade
                    ? (assumedRole === 'root-breakglass' ? 'breakglass' : 'peer_approval')
                    : 'self_reauth',
                operation_mode: targetMode,
                reason: cleanReason,
                domain: 'system',
                resource_type: 'tenant_governance',
                resource_id: tenantId,
                action: 'governance:mode_change',
                decision: 'ALLOW',
                diff_before: { operation_mode: currentMode },
                diff_after: {
                    operation_mode: targetMode,
                    is_downgrade: isDowngrade,
                    approval_id: approvalId || null,
                    second_approver_id: verifiedSecondApprover || null,
                    high_priority_alert: isDowngrade
                },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);

            return {
                tenant_id: tenantId,
                previous_mode: currentMode,
                operation_mode: targetMode,
                changed: true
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
                domain: 'system',
                resource_type: 'tenant_governance',
                resource_id: tenantId,
                action: 'authz:deny',
                reason: err.code,
                diff_after: { target_mode: targetMode, error: err.message },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);
        }
        throw err;
    }
}

async function listJitRequests({ tenantId = db.DEFAULT_TENANT_ID, actorId, assumedRole, status = null }) {
    const isApprover = ['pdp-admin', 'root-breakglass'].includes(assumedRole);
    const poolRole = isApprover ? 'ea_pdp_control_writer' : 'ea_app_role';
    return db.withRlsTransaction(poolRole, { tenant_id: tenantId, actor_id: actorId, assumed_role: assumedRole || 'user' }, async (tx) => {
        const conds = ['tenant_id = ?'];
        const params = [tenantId];
        if (!isApprover) {
            conds.push('(requested_by = ? OR grantee_user_id = ?)');
            params.push(actorId, actorId);
        }
        if (status) {
            conds.push('status = ?');
            params.push(status);
        }
        return tx.all(
            `SELECT request_id, tenant_id, workspace_id, requested_by, grantee_user_id,
                    target_role, domain, requested_ttl_minutes, reason, status,
                    decided_by, decided_at, decision_comment, created_at
               FROM jit_requests
              WHERE ${conds.join(' AND ')}
              ORDER BY created_at DESC`,
            params
        );
    });
}

async function listJitLeases({ tenantId = db.DEFAULT_TENANT_ID, actorId, assumedRole, status = null }) {
    const isGlobal = ['pdp-admin', 'audit-admin', 'root-breakglass'].includes(assumedRole);
    return db.withRlsTransaction('ea_pdp_evaluator', { tenant_id: tenantId, actor_id: actorId, assumed_role: assumedRole || 'user' }, async (tx) => {
        const conds = ['tenant_id = ?'];
        const params = [tenantId];
        if (!isGlobal) {
            conds.push('grantee_user_id = ?');
            params.push(actorId);
        }
        if (status) {
            conds.push('status = ?');
            params.push(status);
        }
        return tx.all(
            `SELECT lease_id, request_id, tenant_id, workspace_id, grantee_user_id,
                    target_role, domain, grant_type, requested_by, approved_by,
                    approval_method, operation_mode, reason, status, issued_at, expires_at, revoked_at
               FROM jit_leases
              WHERE ${conds.join(' AND ')}
              ORDER BY issued_at DESC`,
            params
        );
    });
}

module.exports = {
    DEFAULT_JIT_TTL_MINUTES,
    MIN_JIT_TTL_MINUTES,
    MAX_JIT_TTL_MINUTES,
    createJitRequest,
    approveJitRequest,
    rejectJitRequest,
    pushGrantJitLease,
    revokeJitLease,
    changeTenantGovernanceMode,
    listJitRequests,
    listJitLeases
};
