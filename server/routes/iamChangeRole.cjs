'use strict';

const express = require('express');
const crypto = require('crypto');
const net = require('net');
const db = require('../db.cjs');
const iamService = require('../services/iamService.cjs');
const changeRoleService = require('../services/changeRoleService.cjs');

// ============================================================================
// Change Role (AssumeRole) ＆ IAM 管理 API ルーター（第5章 §2〜§3 準拠）
// マウント先: /api （または /api/auth・/api/iam を一括提供）
// ============================================================================

function getClientMeta(req) {
    // M-26: X-Forwarded-For を無条件信頼せず Express の req.ip（trust proxy 設定済み）＋ net.isIP で検証
    const rawIp = String(req.ip || req.socket?.remoteAddress || '127.0.0.1').replace(/^::ffff:/, '').trim();
    const ipAddress = net.isIP(rawIp) ? rawIp : '127.0.0.1';
    const userAgent = String(req.headers['user-agent'] || 'ea-core-client/1.0').slice(0, 512);
    const traceId = String(req.headers['x-trace-id'] || crypto.randomUUID());
    return { ipAddress, userAgent, traceId };
}

function extractAssumedRoleToken(req) {
    const explicit = req.headers['x-assumed-role-token'];
    if (explicit && typeof explicit === 'string') return explicit.trim();
    const auth = req.headers.authorization || '';
    if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
    return null;
}

function resolveAuthenticatedUser(req) {
    if (!req.user) {
        throw new iamService.ZtaSecurityError(401, 'UNAUTHENTICATED', '認証済みユーザーセッションが必要です。');
    }
    const actorId = req.user.user_uuid || req.user.sub;
    const tenantId = req.user.tenant_id || db.DEFAULT_TENANT_ID;
    if (!actorId) {
        throw new iamService.ZtaSecurityError(401, 'MISSING_USER_UUID', 'ユーザーの UUID 識別子がセッションに設定されていません。');
    }
    return { actorId, tenantId };
}

function createAssumedRoleMiddleware(deps = {}) {
    return async function attachAssumedRole(req, res, next) {
        const token = extractAssumedRoleToken(req);
        if (!token) {
            req.assumedRole = null;
            return next();
        }
        try {
            const expectedSub = req.user ? (req.user.user_uuid || req.user.sub || null) : null;
            req.assumedRole = await changeRoleService.verifyAssumedRoleToken(token, expectedSub, deps);
            return next();
        } catch (err) {
            const status = err.statusCode || 401;
            return res.status(status).json({ error: err.message, code: err.code || 'INVALID_ASSUMED_ROLE_TOKEN' });
        }
    };
}

function handleZtaError(res, err) {
    if (err instanceof iamService.ZtaSecurityError) {
        return res.status(err.statusCode).json({
            error: err.message,
            code: err.code,
            ...(err.details && Object.keys(err.details).length > 0 ? { details: err.details } : {})
        });
    }
    if (err && err.code === '42501') {
        return res.status(403).json({ error: err.message || 'Database security policy rejected this operation', code: 'DB_POLICY_DENIED' });
    }
    if (err && err.code === '23505') {
        return res.status(409).json({ error: 'Duplicate record conflict', code: 'CONFLICT' });
    }
    console.error('[IAM/ChangeRole Router] Unexpected error:', err);
    return res.status(500).json({ error: 'Internal server error', code: 'INTERNAL_ERROR' });
}

function createIamChangeRoleRouter(deps = {}) {
    const router = express.Router();
    const requireAuthMw = typeof deps.requireAuth === 'function' ? deps.requireAuth : null;
    const attachAssumedRole = createAssumedRoleMiddleware(deps);

    if (requireAuthMw) {
        router.use(
            ['/auth/assume-role', '/auth/revoke-role', '/auth/active-role', '/auth/sessions', '/iam', '/workspaces'],
            requireAuthMw
        );
    }
    router.use(
        ['/auth/assume-role', '/auth/revoke-role', '/auth/active-role', '/auth/sessions', '/iam', '/workspaces'],
        attachAssumedRole
    );

    // 1. POST /api/auth/assume-role
    router.post('/auth/assume-role', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const { target_role, workspace_id, ttl_minutes, reason, reauth_proof } = req.body || {};

            const result = await changeRoleService.assumeRole({
                tenantId,
                workspaceId: workspace_id || null,
                actorId,
                targetRole: target_role,
                ttlMinutes: ttl_minutes,
                reason,
                reauthProof: reauth_proof,
                traceId,
                ipAddress,
                userAgent
            }, deps);

            return res.status(200).json(result);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // 2. POST /api/auth/revoke-role
    router.post('/auth/revoke-role', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const roleSessionId = req.body?.role_session_id || req.assumedRole?.role_session_id;
            const reason = req.body?.reason || '作業完了のため通常ロールへ復帰';

            const result = await changeRoleService.revokeRole({
                tenantId,
                actorId,
                roleSessionId,
                reason,
                traceId,
                ipAddress,
                userAgent
            }, deps);

            return res.status(200).json(result);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // 3. GET /api/auth/active-role
    router.get('/auth/active-role', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const token = extractAssumedRoleToken(req);
            const status = await changeRoleService.getActiveRoleStatus({
                tenantId,
                actorId,
                assumedRoleToken: token
            }, deps);
            return res.status(200).json(status);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // 4. POST /api/auth/sessions/:roleSessionId/force-revoke
    router.post('/auth/sessions/:roleSessionId/force-revoke', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const result = await changeRoleService.forceRevokeRoleSession({
                tenantId,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                actorRoleSessionId: req.assumedRole?.role_session_id || null,
                targetRoleSessionId: req.params.roleSessionId,
                reason: req.body?.reason || '管理者による強制失効',
                traceId,
                ipAddress,
                userAgent
            }, deps);
            return res.status(200).json(result);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // 5. GET /api/workspaces（利用可能ワークスペース一覧）
    router.get('/workspaces', async (req, res) => {
        try {
            const { tenantId } = resolveAuthenticatedUser(req);
            const rows = await db.withRlsTransaction('ea_app_role', { tenant_id: tenantId }, async (tx) => {
                return tx.all(
                    `SELECT workspace_id, slug, name FROM workspaces WHERE tenant_id = ? ORDER BY created_at ASC`,
                    [tenantId]
                );
            });
            return res.status(200).json({ workspaces: rows || [] });
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // 5b. GET /api/iam/roles（ロールカタログ ＆ Permission Boundary 一覧）
    router.get('/iam/roles', (req, res) => {
        try {
            resolveAuthenticatedUser(req);
            return res.status(200).json({
                roles: iamService.ROLE_CATALOG,
                boundaries: iamService.DEFAULT_BOUNDARIES
            });
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // 6. GET /api/iam/users/:userUuid/assumeable-roles
    router.get('/iam/users/:userUuid/assumeable-roles', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const targetUserId = req.params.userUuid;
            const assumedRole = req.assumedRole?.assumed_role || null;
            const isSelf = String(actorId) === String(targetUserId);
            if (!isSelf && !['iam-admin', 'pdp-admin', 'audit-admin', 'root-breakglass'].includes(assumedRole)) {
                throw new iamService.ZtaSecurityError(403, 'IAM_READ_FORBIDDEN', '他ユーザーの assumeable_roles を閲覧する権限がありません。');
            }
            const roles = await iamService.getUserAssumeableRoles(tenantId, targetUserId, { assumedRole, actorId });
            return res.status(200).json({ user_id: targetUserId, assumeable_roles: roles });
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // 7. POST /api/iam/users/:userUuid/assumeable-roles
    router.post('/iam/users/:userUuid/assumeable-roles', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const { role_id, approval_id, reason, reauth_proof } = req.body || {};

            const result = await iamService.assignAssumeableRole({
                tenantId,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                targetUserId: req.params.userUuid,
                roleId: role_id,
                approvalId: approval_id || null,
                reason,
                reauthProof: reauth_proof || null,
                traceId,
                ipAddress,
                userAgent
            }, deps);
            return res.status(201).json(result);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // 8. DELETE /api/iam/users/:userUuid/assumeable-roles/:roleId
    router.delete('/iam/users/:userUuid/assumeable-roles/:roleId', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const result = await iamService.unassignAssumeableRole({
                tenantId,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                targetUserId: req.params.userUuid,
                roleId: req.params.roleId,
                reauthProof: req.body?.reauth_proof || null,
                reason: req.body?.reason || '',
                traceId,
                ipAddress,
                userAgent
            }, deps);
            return res.status(200).json(result);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // 9. PUT /api/iam/users/:userUuid/permission-boundary
    router.put('/iam/users/:userUuid/permission-boundary', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const { boundary_id, approval_id, reauth_proof, reason } = req.body || {};

            const result = await iamService.updateUserPermissionBoundary({
                tenantId,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                targetUserId: req.params.userUuid,
                boundaryId: boundary_id,
                approvalId: approval_id || null,
                reauthProof: reauth_proof || null,
                reason,
                traceId,
                ipAddress,
                userAgent
            }, deps);
            return res.status(200).json(result);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // 10. POST /api/iam/approvals（M-11: 第二承認者本人のセッション＋Fresh Reauth で 4-eyes 承認レコード作成）
    router.post('/iam/approvals', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const { requested_by, intent, target_id, reason, ttl_minutes, reauth_proof } = req.body || {};

            const result = await iamService.createFourEyesApproval({
                tenantId,
                approverId: actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                requestedBy: requested_by,
                intent,
                targetId: target_id,
                reason,
                ttlMinutes: ttl_minutes,
                reauthProof: reauth_proof || null,
                traceId,
                ipAddress,
                userAgent
            }, deps);
            return res.status(201).json(result);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // M-12: POST /api/iam/migrate-legacy-admins は HTTP API から完全除外（CLI ブートストラップ専用）
    router.post('/iam/migrate-legacy-admins', (req, res) => {
        return res.status(403).json({
            error: 'レガシー Admin 移行は HTTP API からは実行できません。ブートストラップ CLI から実行してください。',
            code: 'MIGRATION_HTTP_DISABLED'
        });
    });

    return router;
}

const defaultRouter = createIamChangeRoleRouter();
defaultRouter.createIamChangeRoleRouter = createIamChangeRoleRouter;
defaultRouter.createAssumedRoleMiddleware = createAssumedRoleMiddleware;
defaultRouter.extractAssumedRoleToken = extractAssumedRoleToken;
defaultRouter.getClientMeta = getClientMeta;
defaultRouter.handleZtaError = handleZtaError;

module.exports = defaultRouter;
