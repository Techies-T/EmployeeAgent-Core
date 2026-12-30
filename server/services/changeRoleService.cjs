'use strict';

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const db = require('../db.cjs');
const {
    ROLE_CATALOG,
    SYSTEM_SCHEDULER_ACTOR_ID,
    ZtaSecurityError,
    isControlRole,
    isJitEditorRole,
    getDomainForRole,
    isWorkspaceScopedRole,
    assertPermissionBoundary,
    appendAuditFailClosed,
    recordDenyEvent,
    verifyReauthProofAdapter,
    getTenantOperationMode,
    getUserPermissionBoundary
} = require('./iamService.cjs');

// ============================================================================
// Change Role (AssumeRole) ＆ セッション TTL ライフサイクル管理サービス（第5章 §3 準拠）
// ============================================================================

const DEFAULT_TTL_MINUTES = 30;
const MIN_TTL_MINUTES = 5;
const MAX_TTL_MINUTES = 120;
const MAX_BREAKGLASS_TTL_MINUTES = 30;
const MIN_REASON_LENGTH = 10;
const MAX_REASON_LENGTH = 500;
const ASSUMED_ROLE_AUDIENCE = 'ea-core-admin-api';

// 即時失効を保証するための短命セッションキャッシュ（TTL + 上限サイズでメモリリーク防止）
const REVOKED_CACHE_DEFAULT_TTL_MS = (MAX_TTL_MINUTES + 15) * 60 * 1000;
const REVOKED_CACHE_MAX_ENTRIES = 10000;
const revokedSessionIds = new Map();

function pruneRevokedSessionCache(nowMs = Date.now()) {
    for (const [sid, expMs] of revokedSessionIds.entries()) {
        if (expMs <= nowMs) {
            revokedSessionIds.delete(sid);
        }
    }
    if (revokedSessionIds.size > REVOKED_CACHE_MAX_ENTRIES) {
        const overflow = revokedSessionIds.size - REVOKED_CACHE_MAX_ENTRIES;
        let removed = 0;
        for (const sid of revokedSessionIds.keys()) {
            revokedSessionIds.delete(sid);
            removed++;
            if (removed >= overflow) break;
        }
    }
}

function markSessionRevoked(roleSessionId, expiresAtIso = null) {
    if (!roleSessionId) return;
    const nowMs = Date.now();
    if (revokedSessionIds.size >= REVOKED_CACHE_MAX_ENTRIES) {
        pruneRevokedSessionCache(nowMs);
    }
    let expMs = nowMs + REVOKED_CACHE_DEFAULT_TTL_MS;
    if (expiresAtIso) {
        const parsed = new Date(expiresAtIso).getTime();
        if (Number.isFinite(parsed)) {
            expMs = Math.max(nowMs + 5 * 60 * 1000, parsed + 15 * 60 * 1000);
        }
    }
    revokedSessionIds.set(roleSessionId, expMs);
}

function isSessionRevokedInCache(roleSessionId) {
    if (!roleSessionId) return false;
    const expMs = revokedSessionIds.get(roleSessionId);
    if (expMs === undefined) return false;
    if (expMs <= Date.now()) {
        revokedSessionIds.delete(roleSessionId);
        return false;
    }
    return true;
}

function resolveJwtSecret(deps = {}) {
    if (typeof deps.getJwtSecret === 'function') {
        return deps.getJwtSecret();
    }
    try {
        const sessionService = require('./sessionService.cjs');
        if (sessionService && typeof sessionService.getJwtSecret === 'function') {
            return sessionService.getJwtSecret();
        }
    } catch (err) {
        if (err.code !== 'MODULE_NOT_FOUND') throw err;
    }
    const secret = process.env.JWT_SECRET;
    if (process.env.NODE_ENV === 'production') {
        if (!secret || secret === 'secret' || secret.length < 32) {
            throw new Error('FATAL ZTA CONFIG: JWT_SECRET must be set (>=32 chars, non-default) in production.');
        }
    }
    return secret || 'dev-only-change-role-jwt-secret-not-for-prod';
}

function validateReason(reason) {
    const trimmed = typeof reason === 'string' ? reason.trim() : '';
    if (trimmed.length < MIN_REASON_LENGTH || trimmed.length > MAX_REASON_LENGTH) {
        throw new ZtaSecurityError(
            400,
            'INVALID_REASON',
            `作業理由（reason）は ${MIN_REASON_LENGTH} 文字以上 ${MAX_REASON_LENGTH} 文字以内で入力してください。`
        );
    }
    return trimmed;
}

function validateTtlMinutes(ttlMinutes, targetRole) {
    const parsed = ttlMinutes === undefined || ttlMinutes === null ? DEFAULT_TTL_MINUTES : Number(ttlMinutes);
    const maxAllowed = targetRole === 'root-breakglass' ? MAX_BREAKGLASS_TTL_MINUTES : MAX_TTL_MINUTES;
    if (!Number.isInteger(parsed) || parsed < MIN_TTL_MINUTES || parsed > maxAllowed) {
        throw new ZtaSecurityError(
            400,
            'INVALID_TTL',
            `TTL（ttl_minutes）は ${MIN_TTL_MINUTES}〜${maxAllowed} 分の整数で指定してください。`
        );
    }
    return parsed;
}

function buildDomainScope(targetRole) {
    if (ROLE_CATALOG[targetRole]) {
        return ROLE_CATALOG[targetRole].domains;
    }
    const d = getDomainForRole(targetRole);
    return d ? [d] : [];
}

/**
 * POST /api/auth/assume-role
 */
async function assumeRole(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        workspaceId = null,
        actorId,
        targetRole,
        ttlMinutes = DEFAULT_TTL_MINUTES,
        reason,
        reauthProof,
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    if (!actorId) {
        throw new ZtaSecurityError(401, 'UNAUTHENTICATED', '認証済みセッションが必要です。');
    }
    if (!targetRole || targetRole === 'user') {
        throw new ZtaSecurityError(400, 'INVALID_TARGET_ROLE', '切替先の管理ロール（target_role）を指定してください。');
    }

    const cleanReason = validateReason(reason);
    const validTtl = validateTtlMinutes(ttlMinutes, targetRole);
    const needsWorkspace = isWorkspaceScopedRole(targetRole);
    const effectiveWorkspaceId = needsWorkspace ? (workspaceId || null) : null;
    if (needsWorkspace && !effectiveWorkspaceId) {
        throw new ZtaSecurityError(400, 'WORKSPACE_REQUIRED', `ロール '${targetRole}' への Change Role には workspace_id が必須です。`);
    }

    const rlsCtx = {
        tenant_id: tenantId,
        workspace_id: effectiveWorkspaceId,
        actor_id: actorId,
        assumed_role: 'user'
    };

    try {
        return await db.withRlsTransaction('ea_app_role', rlsCtx, async (tx) => {
            const operationMode = await getTenantOperationMode(tx, tenantId);

            // 1. Permission Boundary 検証（一般ユーザー→Admin 構造的遮断: TC-01）
            const boundary = await getUserPermissionBoundary(tx, tenantId, actorId);
            assertPermissionBoundary(boundary, { targetRole });

            // 1b. rv-2 N-7: ワークスペーススコープのロール切替時は対象ワークスペースが自テナントに実在することを検証（クロス／架空 WS 遮断）
            if (needsWorkspace) {
                const wsRow = await tx.get(
                    `SELECT workspace_id FROM workspaces WHERE tenant_id = ? AND workspace_id = ?`,
                    [tenantId, effectiveWorkspaceId]
                );
                if (!wsRow) {
                    throw new ZtaSecurityError(
                        403,
                        'WORKSPACE_ACCESS_DENIED',
                        `指定されたワークスペース（${effectiveWorkspaceId}）は自テナント内に存在しないかアクセス権限がありません。`
                    );
                }
            }

            // 2. assumeable_roles（クールダウン経過済み）または有効 JIT リース保有検証
            let matchedLease = null;
            if (isJitEditorRole(targetRole)) {
                const domain = getDomainForRole(targetRole);
                matchedLease = await tx.get(
                    `SELECT lease_id, domain, workspace_id, approved_by, approval_method, expires_at
                       FROM jit_leases
                      WHERE tenant_id = ?
                        AND grantee_user_id = ?
                        AND target_role = ?
                        AND domain = ?
                        AND (? IS NULL OR workspace_id = ?)
                        AND status = 'ACTIVE'
                      ORDER BY expires_at DESC
                      LIMIT 1`,
                    [tenantId, actorId, targetRole, domain, effectiveWorkspaceId, effectiveWorkspaceId]
                );
                if (!matchedLease || new Date(matchedLease.expires_at).getTime() <= Date.now()) {
                    throw new ZtaSecurityError(
                        403,
                        'JIT_LEASE_REQUIRED',
                        `JIT 一時編集ロール '${targetRole}' への切替には有効な JIT リースが必要です。`
                    );
                }
            } else {
                const assignment = await tx.get(
                    `SELECT assignment_id, effective_after
                       FROM user_assumeable_roles
                      WHERE tenant_id = ? AND user_id = ? AND role_id = ?`,
                    [tenantId, actorId, targetRole]
                );
                if (!assignment) {
                    throw new ZtaSecurityError(
                        403,
                        'ROLE_NOT_ASSUMEABLE',
                        `ロール '${targetRole}' を引き受ける権限（assumeable_roles）が付与されていません。`
                    );
                }
                if (new Date(assignment.effective_after).getTime() > Date.now()) {
                    throw new ZtaSecurityError(
                        403,
                        'ROLE_COOLDOWN_ACTIVE',
                        `統制系ロール '${targetRole}' は付与直後のクールダウン期間中のため行使できません（解除時刻: ${assignment.effective_after}）。`
                    );
                }
            }

            // 3. reauth_proof 検証（Solo: 再認証必須 / Enterprise Strict: パスキー Fresh Assertion 必須）
            const intent = targetRole === 'root-breakglass' ? 'breakglass' : 'assume_role';
            const reauthResult = await verifyReauthProofAdapter(tx, {
                tenantId,
                workspaceId: effectiveWorkspaceId,
                actorId,
                intent,
                targetRoleOrLeaseId: targetRole,
                granteeUserId: null,
                operationMode,
                reauthProof,
                requireDeviceBound: operationMode === 'enterprise_strict' && isControlRole(targetRole)
            }, deps);

            // 4. 既存 ACTIVE セッションを同一トランザクション内で REVOKED に失効させ、role:revoke 監査を記録 (U-11)
            const now = new Date();
            const nowIso = now.toISOString();
            const existingActiveSessions = await tx.all(
                `SELECT role_session_id, assumed_role, workspace_id
                   FROM active_role_sessions
                  WHERE tenant_id = ? AND actor_id = ? AND status = 'ACTIVE'`,
                [tenantId, actorId]
            );
            for (const oldSess of existingActiveSessions) {
                await tx.run(
                    `UPDATE active_role_sessions
                        SET status = 'REVOKED', revoked_at = ?, revoked_reason = ?
                      WHERE tenant_id = ? AND role_session_id = ? AND status = 'ACTIVE'`,
                    [nowIso, `Superseded by new assume-role (${targetRole})`, tenantId, oldSess.role_session_id]
                );
                markSessionRevoked(oldSess.role_session_id);
                await appendAuditFailClosed(tx, {
                    tenant_id: tenantId,
                    workspace_id: oldSess.workspace_id,
                    actor_id: actorId,
                    actor_role: 'user',
                    assumed_role: oldSess.assumed_role,
                    role_session_id: oldSess.role_session_id,
                    operation_mode: operationMode,
                    reason: `Superseded by new assume-role (${targetRole})`,
                    domain: 'auth',
                    resource_type: 'role_session',
                    resource_id: oldSess.role_session_id,
                    action: 'role:revoke',
                    decision: 'ALLOW',
                    trace_id: traceId,
                    ip_address: ipAddress,
                    user_agent: userAgent
                }, deps);
            }

            // 5. セッション発行（JIT リースの残り期限を超えないよう TTL をクリップ）
            let expiresAt = new Date(now.getTime() + validTtl * 60 * 1000);
            if (matchedLease) {
                const leaseExp = new Date(matchedLease.expires_at);
                if (leaseExp.getTime() < expiresAt.getTime()) {
                    expiresAt = leaseExp;
                }
            }
            const roleSessionId = crypto.randomUUID();
            const domainScope = buildDomainScope(targetRole);

            await tx.run(
                `INSERT INTO active_role_sessions (
                    role_session_id, tenant_id, workspace_id, actor_id, assumed_role,
                    passkey_id, status, issued_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)`,
                [
                    roleSessionId,
                    tenantId,
                    effectiveWorkspaceId,
                    actorId,
                    targetRole,
                    reauthResult?.passkey_id || null,
                    now.toISOString(),
                    expiresAt.toISOString()
                ]
            );

            // 5. 短期 Assumed-Role JWT 発行（サイレントリフレッシュ禁止・用途専用 aud/iss/typ/HS256）
            const ttlSeconds = Math.max(1, Math.floor((expiresAt.getTime() - now.getTime()) / 1000));
            const jwtPayload = {
                sub: actorId,
                iss: 'ea-core',
                aud: ASSUMED_ROLE_AUDIENCE,
                typ: 'assumed_role',
                token_type: 'assumed_role',
                jti: crypto.randomUUID(),
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                base_role: 'user',
                assumed_role: targetRole,
                role_session_id: roleSessionId,
                jit_lease_id: matchedLease ? matchedLease.lease_id : null,
                domain_scope: domainScope
            };
            const accessToken = jwt.sign(jwtPayload, resolveJwtSecret(deps), {
                algorithm: 'HS256',
                expiresIn: ttlSeconds
            });

            // 6. 監査ログ記録（fail-closed）
            const isBreakGlass = targetRole === 'root-breakglass';
            const approvalMethod = isBreakGlass
                ? 'breakglass'
                : (matchedLease ? matchedLease.approval_method : 'self_reauth');
            const approvedBy = matchedLease ? matchedLease.approved_by : actorId;

            await appendAuditFailClosed(tx, {
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: targetRole,
                role_session_id: roleSessionId,
                jit_lease_id: matchedLease ? matchedLease.lease_id : null,
                approved_by: approvedBy,
                approval_method: approvalMethod,
                operation_mode: operationMode,
                reason: cleanReason,
                domain: isBreakGlass ? 'system' : 'auth',
                resource_type: 'role_session',
                resource_id: roleSessionId,
                action: isBreakGlass ? 'breakglass:used' : 'role:assume',
                decision: 'ALLOW',
                diff_after: {
                    assumed_role: targetRole,
                    domain_scope: domainScope,
                    expires_at: expiresAt.toISOString(),
                    auth_method: reauthResult?.auth_method || 'webauthn_passkey',
                    fallback_used: Boolean(reauthResult?.fallback_used),
                    high_priority_alert: isBreakGlass
                },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);

            return {
                role_session_id: roleSessionId,
                assumed_role: targetRole,
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                jit_lease_id: matchedLease ? matchedLease.lease_id : null,
                domain_scope: domainScope,
                issued_at: now.toISOString(),
                expires_at: expiresAt.toISOString(),
                access_token: accessToken,
                trace_id: traceId
            };
        });
    } catch (err) {
        if (err instanceof ZtaSecurityError && (err.statusCode === 403 || err.statusCode === 400)) {
            await recordDenyEvent({
                tenant_id: tenantId,
                workspace_id: effectiveWorkspaceId,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: null,
                domain: targetRole === 'root-breakglass' ? 'system' : 'auth',
                resource_type: 'role_session',
                resource_id: targetRole,
                action: 'authz:deny',
                reason: err.code,
                diff_after: { target_role: targetRole, error: err.message },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);
        }
        throw err;
    }
}

/**
 * POST /api/auth/revoke-role（本人による即時復帰 ＋ 紐付き JIT リース自動失効）
 */
async function revokeRole(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        actorId,
        roleSessionId,
        reason = '作業完了のため通常ロールへ復帰',
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    if (!actorId || !roleSessionId) {
        throw new ZtaSecurityError(400, 'INVALID_REVOKE_REQUEST', 'role_session_id が必要です。');
    }

    const rlsCtx = { tenant_id: tenantId, actor_id: actorId, assumed_role: 'user' };
    try {
        return await db.withRlsTransaction('ea_pdp_control_writer', rlsCtx, async (tx) => {
            const operationMode = await getTenantOperationMode(tx, tenantId);
            const session = await tx.get(
                `SELECT role_session_id, tenant_id, workspace_id, actor_id, assumed_role, status
                   FROM active_role_sessions
                  WHERE tenant_id = ? AND role_session_id = ?`,
                [tenantId, roleSessionId]
            );
            if (!session) {
                throw new ZtaSecurityError(403, 'SESSION_NOT_FOUND_OR_FORBIDDEN', '指定されたロールセッションの操作権限がありません。');
            }
            if (String(session.actor_id) !== String(actorId)) {
                throw new ZtaSecurityError(403, 'SESSION_OWNER_MISMATCH', '他者のロールセッションは revoke-role できません。');
            }
            if (session.status !== 'ACTIVE') {
                return {
                    revoked: true,
                    role_session_id: roleSessionId,
                    revoked_jit_lease_ids: [],
                    current_role: 'user',
                    revoked_at: new Date().toISOString()
                };
            }

            const nowIso = new Date().toISOString();
            await tx.run(
                `UPDATE active_role_sessions
                    SET status = 'REVOKED', revoked_at = ?, revoked_reason = ?
                  WHERE tenant_id = ? AND role_session_id = ? AND status = 'ACTIVE'`,
                [nowIso, reason, tenantId, roleSessionId]
            );

            // R2-S3: 当該セッション（session.assumed_role / workspace_id）に紐づくアクティブ JIT リースのみ失効させ、他リースや未行使の承認済みリースは保護
            const revokedLeaseIds = [];
            if (['mcp-pdp-editor', 'knowledge-pdp-editor'].includes(session.assumed_role)) {
                const matchingLeases = await tx.all(
                    `SELECT lease_id, domain, workspace_id
                       FROM jit_leases
                      WHERE tenant_id = ? AND grantee_user_id = ? AND target_role = ? AND status = 'ACTIVE'`,
                    [tenantId, actorId, session.assumed_role]
                );
                for (const lease of matchingLeases) {
                    if (!session.workspace_id || !lease.workspace_id || String(lease.workspace_id) === String(session.workspace_id)) {
                        await tx.run(
                            `UPDATE jit_leases SET status = 'REVOKED', revoked_at = ?
                              WHERE tenant_id = ? AND lease_id = ? AND status = 'ACTIVE'`,
                            [nowIso, tenantId, lease.lease_id]
                        );
                        revokedLeaseIds.push(lease.lease_id);
                    }
                }
            }

            markSessionRevoked(roleSessionId);

            await appendAuditFailClosed(tx, {
                tenant_id: tenantId,
                workspace_id: session.workspace_id,
                actor_id: actorId,
                actor_role: 'user',
                assumed_role: session.assumed_role,
                role_session_id: roleSessionId,
                operation_mode: operationMode,
                reason,
                domain: 'auth',
                resource_type: 'role_session',
                resource_id: roleSessionId,
                action: 'role:revoke',
                decision: 'ALLOW',
                diff_after: { revoked_jit_lease_ids: revokedLeaseIds },
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);

            return {
                revoked: true,
                role_session_id: roleSessionId,
                revoked_jit_lease_ids: revokedLeaseIds,
                current_role: 'user',
                revoked_at: nowIso
            };
        });
    } catch (err) {
        if (err instanceof ZtaSecurityError && err.statusCode === 403) {
            await recordDenyEvent({
                tenant_id: tenantId,
                actor_id: actorId,
                actor_role: 'user',
                domain: 'auth',
                resource_type: 'role_session',
                resource_id: roleSessionId,
                action: 'authz:deny',
                reason: err.code,
                trace_id: traceId,
                ip_address: ipAddress,
                user_agent: userAgent
            }, deps);
        }
        throw err;
    }
}

/**
 * POST /api/auth/sessions/:roleSessionId/force-revoke（pdp-admin / root-breakglass 専用）
 */
async function forceRevokeRoleSession(params, deps = {}) {
    const {
        tenantId = db.DEFAULT_TENANT_ID,
        actorId,
        assumedRole,
        actorRoleSessionId,
        targetRoleSessionId,
        reason = '管理者による強制失効',
        traceId = crypto.randomUUID(),
        ipAddress = '127.0.0.1',
        userAgent = 'ea-core/1.0'
    } = params;

    if (!['pdp-admin', 'root-breakglass'].includes(assumedRole) || !actorRoleSessionId) {
        throw new ZtaSecurityError(403, 'FORCE_REVOKE_FORBIDDEN', '他者セッションの強制失効には pdp-admin または root-breakglass が必要です。');
    }

    const rlsCtx = { tenant_id: tenantId, actor_id: actorId, assumed_role: assumedRole };
    return db.withRlsTransaction('ea_pdp_control_writer', rlsCtx, async (tx) => {
        const operationMode = await getTenantOperationMode(tx, tenantId);
        const target = await tx.get(
            `SELECT role_session_id, tenant_id, workspace_id, actor_id, assumed_role, status
               FROM active_role_sessions
              WHERE tenant_id = ? AND role_session_id = ?`,
            [tenantId, targetRoleSessionId]
        );
        if (!target) {
            throw new ZtaSecurityError(404, 'SESSION_NOT_FOUND', '対象セッションが見つかりません。');
        }
        const nowIso = new Date().toISOString();
        if (target.status === 'ACTIVE') {
            await tx.run(
                `UPDATE active_role_sessions SET status = 'REVOKED', revoked_at = ?, revoked_reason = ?
                  WHERE tenant_id = ? AND role_session_id = ? AND status = 'ACTIVE'`,
                [nowIso, reason, tenantId, targetRoleSessionId]
            );
        }
        const leases = await tx.all(
            `SELECT lease_id FROM jit_leases WHERE tenant_id = ? AND grantee_user_id = ? AND status = 'ACTIVE'`,
            [tenantId, target.actor_id]
        );
        for (const l of leases) {
            await tx.run(
                `UPDATE jit_leases SET status = 'REVOKED', revoked_at = ? WHERE tenant_id = ? AND lease_id = ? AND status = 'ACTIVE'`,
                [nowIso, tenantId, l.lease_id]
            );
        }
        markSessionRevoked(targetRoleSessionId);

        await appendAuditFailClosed(tx, {
            tenant_id: tenantId,
            workspace_id: target.workspace_id,
            actor_id: actorId,
            actor_role: 'user',
            assumed_role: assumedRole,
            role_session_id: actorRoleSessionId,
            operation_mode: operationMode,
            reason,
            domain: 'auth',
            resource_type: 'role_session',
            resource_id: targetRoleSessionId,
            action: 'role:revoke',
            decision: 'ALLOW',
            diff_after: { forced: true, target_user_id: target.actor_id, revoked_jit_lease_ids: leases.map((l) => l.lease_id) },
            trace_id: traceId,
            ip_address: ipAddress,
            user_agent: userAgent
        }, deps);

        return {
            revoked: true,
            forced: true,
            role_session_id: targetRoleSessionId,
            revoked_jit_lease_ids: leases.map((l) => l.lease_id),
            revoked_at: nowIso
        };
    });
}

/**
 * サーバー側権威検証付き Assumed-Role JWT 検証（TC-06 / Red Team JWT 改ざん・Confused Deputy 対策）
 */
async function verifyAssumedRoleToken(token, expectedUserUuid = null, deps = {}) {
    if (!token) return null;
    let decoded;
    try {
        decoded = jwt.verify(token, resolveJwtSecret(deps), {
            algorithms: ['HS256'],
            audience: ASSUMED_ROLE_AUDIENCE,
            issuer: 'ea-core'
        });
        if (decoded.typ !== 'assumed_role' && decoded.token_type !== 'assumed_role') {
            throw new Error('Invalid token type');
        }
    } catch (err) {
        const isExpired = err && err.name === 'TokenExpiredError';
        const secErr = new ZtaSecurityError(
            401,
            'INVALID_ASSUMED_ROLE_TOKEN',
            `Assumed-Role トークンが無効または期限切れです: ${err.message}`,
            { assumed_role_status: isExpired ? 'expired' : 'invalid' }
        );
        secErr.assumedRoleStatus = isExpired ? 'expired' : 'invalid';
        throw secErr;
    }

    if (expectedUserUuid && String(decoded.sub) !== String(expectedUserUuid)) {
        const secErr = new ZtaSecurityError(
            403,
            'TOKEN_SUBJECT_MISMATCH',
            'Assumed-Role トークンの主体が現在セッションと一致しません。',
            { assumed_role_status: 'invalid' }
        );
        secErr.assumedRoleStatus = 'invalid';
        throw secErr;
    }
    if (!decoded.role_session_id || isSessionRevokedInCache(decoded.role_session_id)) {
        const secErr = new ZtaSecurityError(
            403,
            'ROLE_SESSION_REVOKED',
            'ロールセッションは既に失効しています。',
            { assumed_role_status: 'revoked' }
        );
        secErr.assumedRoleStatus = 'revoked';
        throw secErr;
    }

    const rlsCtx = {
        tenant_id: decoded.tenant_id,
        actor_id: decoded.sub,
        assumed_role: decoded.assumed_role
    };

    const verified = await db.withRlsTransaction('ea_pdp_evaluator', rlsCtx, async (tx) => {
        const session = await tx.get(
            `SELECT role_session_id, tenant_id, workspace_id, actor_id, assumed_role, status, expires_at
               FROM active_role_sessions
              WHERE tenant_id = ? AND role_session_id = ?`,
            [decoded.tenant_id, decoded.role_session_id]
        );
        if (!session
            || session.status !== 'ACTIVE'
            || new Date(session.expires_at).getTime() <= Date.now()
            || String(session.actor_id) !== String(decoded.sub)
            || session.assumed_role !== decoded.assumed_role) {
            let reasonStatus = 'expired';
            if (session && session.status === 'REVOKED') {
                reasonStatus = 'revoked';
            } else if (!session || String(session.actor_id) !== String(decoded.sub) || session.assumed_role !== decoded.assumed_role) {
                reasonStatus = 'invalid';
            }
            const secErr = new ZtaSecurityError(
                403,
                'ROLE_SESSION_EXPIRED_OR_INVALID',
                'ロールセッションが失効しているか、クレーム改ざんが検出されました。',
                { assumed_role_status: reasonStatus }
            );
            secErr.assumedRoleStatus = reasonStatus;
            throw secErr;
        }

        let activeLease = null;
        if (decoded.jit_lease_id) {
            const lease = await tx.get(
                `SELECT lease_id, tenant_id, workspace_id, grantee_user_id, target_role, domain, status, expires_at
                   FROM jit_leases
                  WHERE tenant_id = ? AND lease_id = ?`,
                [decoded.tenant_id, decoded.jit_lease_id]
            );
            if (!lease
                || lease.status !== 'ACTIVE'
                || new Date(lease.expires_at).getTime() <= Date.now()
                || String(lease.grantee_user_id) !== String(decoded.sub)
                || lease.target_role !== session.assumed_role) {
                const reasonStatus = lease && lease.status === 'REVOKED' ? 'revoked' : 'expired';
                const secErr = new ZtaSecurityError(
                    403,
                    'JIT_LEASE_EXPIRED_OR_REVOKED',
                    'JIT リースが失効または無効です。',
                    { assumed_role_status: reasonStatus }
                );
                secErr.assumedRoleStatus = reasonStatus;
                throw secErr;
            }
            activeLease = lease;
        }

        return {
            actor_id: session.actor_id,
            tenant_id: session.tenant_id,
            workspace_id: session.workspace_id,
            assumed_role: session.assumed_role,
            role_session_id: session.role_session_id,
            jit_lease_id: activeLease ? activeLease.lease_id : null,
            domain_scope: buildDomainScope(session.assumed_role),
            expires_at: session.expires_at,
            remaining_seconds: Math.max(0, Math.floor((new Date(session.expires_at).getTime() - Date.now()) / 1000))
        };
    });

    return verified;
}

/**
 * GET /api/auth/active-role
 */
async function getActiveRoleStatus({
    tenantId = db.DEFAULT_TENANT_ID,
    actorId,
    assumedRoleToken = null,
    preVerifiedSession = undefined,
    preExpiredStatus = null
}, deps = {}) {
    let activeSession = null;
    let expired = false;
    let expiredReason = null;

    if (preVerifiedSession !== undefined) {
        activeSession = preVerifiedSession;
        if (!activeSession && preExpiredStatus) {
            expired = true;
            expiredReason = preExpiredStatus;
        }
    } else if (assumedRoleToken) {
        try {
            activeSession = await verifyAssumedRoleToken(assumedRoleToken, actorId, deps);
        } catch (err) {
            activeSession = null;
            expired = true;
            expiredReason = err?.assumedRoleStatus || err?.details?.assumed_role_status || 'expired';
        }
    }

    const rlsCtx = { tenant_id: tenantId, actor_id: actorId, assumed_role: activeSession?.assumed_role || 'user' };
    return db.withRlsTransaction('ea_app_role', rlsCtx, async (tx) => {
        const operationMode = await getTenantOperationMode(tx, tenantId);
        const assumeableRoles = await tx.all(
            `SELECT role_id, effective_after FROM user_assumeable_roles WHERE tenant_id = ? AND user_id = ?`,
            [tenantId, actorId]
        );
        const activeLeases = await tx.all(
            `SELECT lease_id, target_role, domain, workspace_id, expires_at
               FROM jit_leases
              WHERE tenant_id = ? AND grantee_user_id = ? AND status = 'ACTIVE'`,
            [tenantId, actorId]
        );
        const nowMs = Date.now();
        // R-U4: メモリトークンが無い（リロード直後等）場合でも DB 上に ACTIVE セッションがあれば返し、フロントで孤児セッション自動 revoke できるようにする
        // ただし期限切れ／失効済みトークンが明示送信された場合は、古いセッションを再返却せず期限切れ通知を優先
        let resolvedActiveSession = activeSession;
        if (!resolvedActiveSession && !expired) {
            const dbActive = await tx.get(
                `SELECT role_session_id, tenant_id, workspace_id, actor_id, assumed_role, expires_at
                   FROM active_role_sessions
                  WHERE tenant_id = ? AND actor_id = ? AND status = 'ACTIVE'
                  ORDER BY issued_at DESC LIMIT 1`,
                [tenantId, actorId]
            );
            if (dbActive && new Date(dbActive.expires_at).getTime() > nowMs) {
                resolvedActiveSession = {
                    actor_id: dbActive.actor_id,
                    tenant_id: dbActive.tenant_id,
                    workspace_id: dbActive.workspace_id,
                    assumed_role: dbActive.assumed_role,
                    role_session_id: dbActive.role_session_id,
                    domain_scope: buildDomainScope(dbActive.assumed_role),
                    expires_at: dbActive.expires_at,
                    token_missing: true
                };
            }
        }
        return {
            tenant_id: tenantId,
            operation_mode: operationMode,
            base_role: 'user',
            active_session: resolvedActiveSession,
            expired,
            expired_reason: expired ? expiredReason : null,
            assumeable_roles: assumeableRoles.map((r) => ({
                role_id: r.role_id,
                effective_after: r.effective_after,
                ready: new Date(r.effective_after).getTime() <= nowMs
            })),
            active_jit_leases: activeLeases.filter((l) => new Date(l.expires_at).getTime() > nowMs)
        };
    });
}

/**
 * TTL 満了セッション・リースの自動失効スイープ（system:scheduler 主体で監査記録）
 */
async function expireStaleSessionsAndLeases(tenantId = db.DEFAULT_TENANT_ID, deps = {}) {
    pruneRevokedSessionCache();
    const rlsCtx = {
        tenant_id: tenantId,
        actor_id: SYSTEM_SCHEDULER_ACTOR_ID,
        assumed_role: 'root-breakglass',
        is_system_scheduler: true
    };
    return db.withRlsTransaction('ea_pdp_control_writer', rlsCtx, async (tx) => {
        const operationMode = await getTenantOperationMode(tx, tenantId);
        const nowIso = new Date().toISOString();

        const expiredSessions = await tx.all(
            `SELECT role_session_id, workspace_id, actor_id, assumed_role, expires_at
               FROM active_role_sessions
              WHERE tenant_id = ? AND status = 'ACTIVE'`,
            [tenantId]
        );
        let expiredSessionCount = 0;
        for (const s of expiredSessions) {
            if (new Date(s.expires_at).getTime() <= Date.now()) {
                await tx.run(
                    `UPDATE active_role_sessions SET status = 'EXPIRED', revoked_at = ?, revoked_reason = 'ttl_expired'
                      WHERE tenant_id = ? AND role_session_id = ? AND status = 'ACTIVE'`,
                    [nowIso, tenantId, s.role_session_id]
                );
                markSessionRevoked(s.role_session_id, s.expires_at);
                await appendAuditFailClosed(tx, {
                    tenant_id: tenantId,
                    workspace_id: s.workspace_id,
                    actor_id: SYSTEM_SCHEDULER_ACTOR_ID,
                    actor_role: 'system',
                    assumed_role: s.assumed_role,
                    role_session_id: s.role_session_id,
                    approval_method: 'system',
                    operation_mode: operationMode,
                    reason: 'Role session TTL expired',
                    domain: 'auth',
                    resource_type: 'role_session',
                    resource_id: s.role_session_id,
                    action: 'role:expired',
                    decision: 'ALLOW',
                    diff_after: { original_actor_id: s.actor_id, expires_at: s.expires_at }
                }, deps);
                expiredSessionCount++;
            }
        }

        const expiredLeases = await tx.all(
            `SELECT lease_id, workspace_id, grantee_user_id, target_role, domain, expires_at
               FROM jit_leases
              WHERE tenant_id = ? AND status = 'ACTIVE'`,
            [tenantId]
        );
        let expiredLeaseCount = 0;
        for (const l of expiredLeases) {
            if (new Date(l.expires_at).getTime() <= Date.now()) {
                await tx.run(
                    `UPDATE jit_leases SET status = 'EXPIRED', revoked_at = ?
                      WHERE tenant_id = ? AND lease_id = ? AND status = 'ACTIVE'`,
                    [nowIso, tenantId, l.lease_id]
                );
                await appendAuditFailClosed(tx, {
                    tenant_id: tenantId,
                    workspace_id: l.workspace_id,
                    actor_id: SYSTEM_SCHEDULER_ACTOR_ID,
                    actor_role: 'system',
                    assumed_role: l.target_role,
                    jit_lease_id: l.lease_id,
                    approval_method: 'system',
                    operation_mode: operationMode,
                    reason: 'JIT lease TTL expired',
                    domain: l.domain,
                    resource_type: 'jit_lease',
                    resource_id: l.lease_id,
                    action: 'jit:expired',
                    decision: 'ALLOW',
                    diff_after: { grantee_user_id: l.grantee_user_id, expires_at: l.expires_at }
                }, deps);
                expiredLeaseCount++;
            }
        }

        return { expired_sessions: expiredSessionCount, expired_leases: expiredLeaseCount };
    });
}

/**
 * 全アクティブテナントを対象に TTL 満了セッション・リースを一括スイープ
 */
async function expireStaleSessionsAndLeasesForAllTenants(deps = {}) {
    pruneRevokedSessionCache();
    let tenantIds = [];
    try {
        const rows = await new Promise((resolve, reject) => {
            db.all(`SELECT tenant_id FROM tenants`, [], (err, res) => {
                if (err) reject(err);
                else resolve(res || []);
            });
        });
        tenantIds = rows.map((r) => r.tenant_id).filter(Boolean);
    } catch (_) {
        tenantIds = [];
    }
    if (tenantIds.length === 0) {
        tenantIds = [db.DEFAULT_TENANT_ID];
    }

    let totalSessions = 0;
    let totalLeases = 0;
    for (const tid of tenantIds) {
        try {
            const res = await expireStaleSessionsAndLeases(tid, deps);
            totalSessions += res.expired_sessions || 0;
            totalLeases += res.expired_leases || 0;
        } catch (_) {
            // 1 テナントの失敗で他テナントのスイープを止めない
        }
    }
    return {
        tenants_checked: tenantIds.length,
        expired_sessions: totalSessions,
        expired_leases: totalLeases
    };
}

/**
 * 第5章 pdp_revoke_privileged_sessions() 連携ヘルパー（第7章 5 経路・ソフトロック・強制ログアウトからの特権セッション一括失効）
 */
async function revokePrivilegedSessionsForUser({
    tenantId,
    userId,
    passkeyId = null,
    reason = 'security_revocation',
    emitAudit = false,
    ipAddress = '127.0.0.1',
    userAgent = 'ea-core/1.0',
    traceId = null
}, txOverride = null, deps = {}) {
    const runInTx = async (tx) => {
        const nowIso = new Date().toISOString();
        const operationMode = emitAudit ? await getTenantOperationMode(tx, tenantId) : 'solo';
        const sessions = await tx.all(
            `SELECT role_session_id, assumed_role, workspace_id, expires_at FROM active_role_sessions
              WHERE tenant_id = ? AND actor_id = ? AND status = 'ACTIVE'
                AND (? IS NULL OR passkey_id = ?)`,
            [tenantId, userId, passkeyId, passkeyId]
        );
        for (const s of sessions) {
            await tx.run(
                `UPDATE active_role_sessions SET status = 'REVOKED', revoked_at = ?, revoked_reason = ?
                  WHERE tenant_id = ? AND role_session_id = ? AND status = 'ACTIVE'`,
                [nowIso, reason, tenantId, s.role_session_id]
            );
            markSessionRevoked(s.role_session_id, s.expires_at);
        }
        const leases = await tx.all(
            `SELECT lease_id, target_role, domain, workspace_id FROM jit_leases
              WHERE tenant_id = ? AND grantee_user_id = ? AND status = 'ACTIVE'`,
            [tenantId, userId]
        );
        for (const l of leases) {
            await tx.run(
                `UPDATE jit_leases SET status = 'REVOKED', revoked_at = ?
                  WHERE tenant_id = ? AND lease_id = ? AND status = 'ACTIVE'`,
                [nowIso, tenantId, l.lease_id]
            );
        }
        if (emitAudit && sessions.length > 0) {
            const effectiveTraceId = traceId || crypto.randomUUID();
            for (const s of sessions) {
                await appendAuditFailClosed(tx, {
                    tenant_id: tenantId,
                    workspace_id: s.workspace_id || null,
                    actor_id: userId,
                    actor_role: 'user',
                    assumed_role: s.assumed_role,
                    role_session_id: s.role_session_id,
                    operation_mode: operationMode,
                    reason,
                    domain: 'auth',
                    resource_type: 'role_session',
                    resource_id: s.role_session_id,
                    action: 'role:revoke',
                    decision: 'ALLOW',
                    diff_after: {
                        trigger: reason,
                        revoked_jit_lease_ids: leases.map((l) => l.lease_id)
                    },
                    trace_id: effectiveTraceId,
                    ip_address: ipAddress,
                    user_agent: userAgent
                }, deps);
            }
        }
        const revokedRoles = sessions.map((s) => s.assumed_role).filter(Boolean);
        return {
            revoked_role_sessions: sessions.length,
            revoked_jit_leases: leases.length,
            revoked_session_ids: sessions.map((s) => s.role_session_id),
            revoked_lease_ids: leases.map((l) => l.lease_id),
            revoked_roles: revokedRoles,
            revoked_role: revokedRoles[0] || null
        };
    };

    if (txOverride) {
        return runInTx(txOverride);
    }
    return db.withRlsTransaction('ea_pdp_control_writer', {
        tenant_id: tenantId,
        actor_id: SYSTEM_SCHEDULER_ACTOR_ID,
        assumed_role: 'root-breakglass',
        is_system_scheduler: true
    }, runInTx);
}

module.exports = {
    DEFAULT_TTL_MINUTES,
    MIN_TTL_MINUTES,
    MAX_TTL_MINUTES,
    MAX_BREAKGLASS_TTL_MINUTES,
    ASSUMED_ROLE_AUDIENCE,
    assumeRole,
    revokeRole,
    forceRevokeRoleSession,
    verifyAssumedRoleToken,
    getActiveRoleStatus,
    expireStaleSessionsAndLeases,
    expireStaleSessionsAndLeasesForAllTenants,
    revokePrivilegedSessionsForUser,
    pruneRevokedSessionCache,
    _revokedSessionIds: revokedSessionIds
};
