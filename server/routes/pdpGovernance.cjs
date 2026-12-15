'use strict';

const express = require('express');
const db = require('../db.cjs');
const iamService = require('../services/iamService.cjs');
const jitLeaseService = require('../services/jitLeaseService.cjs');
const pdpPolicyRepository = require('../services/pdpPolicyRepository.cjs');
const {
    createAssumedRoleMiddleware,
    getClientMeta,
    handleZtaError
} = require('./iamChangeRole.cjs');

// ============================================================================
// PDP 統制・JIT 権限委任・テナント運用モード API ルーター（第5章 §3.4 / §4 準拠）
// マウント先: /api
// ============================================================================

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

function createPdpGovernanceRouter(deps = {}) {
    const router = express.Router();
    const requireAuthMw = typeof deps.requireAuth === 'function' ? deps.requireAuth : null;
    const attachAssumedRole = createAssumedRoleMiddleware(deps);

    if (requireAuthMw) {
        router.use(['/pdp', '/tenant/governance-mode'], requireAuthMw);
    }
    router.use(['/pdp', '/tenant/governance-mode'], attachAssumedRole);

    // ========================================================================
    // JIT 申請・承認・却下・プッシュ付与・失効 API
    // ========================================================================

    // GET /api/pdp/jit/requests
    router.get('/pdp/jit/requests', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const requests = await jitLeaseService.listJitRequests({
                tenantId,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                status: req.query.status || null
            });
            return res.status(200).json({ requests });
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // POST /api/pdp/jit/requests
    router.post('/pdp/jit/requests', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const { target_role, domain, workspace_id, ttl_minutes, reason, reauth_proof } = req.body || {};

            const result = await jitLeaseService.createJitRequest({
                tenantId,
                workspaceId: workspace_id || req.assumedRole?.workspace_id || null,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                targetRole: target_role,
                domain,
                ttlMinutes: ttl_minutes,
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

    // POST /api/pdp/jit/requests/:requestId/approve
    router.post('/pdp/jit/requests/:requestId/approve', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const { approved_ttl_minutes, comment, reauth_proof } = req.body || {};

            const result = await jitLeaseService.approveJitRequest({
                tenantId,
                approverId: actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                requestId: req.params.requestId,
                approvedTtlMinutes: approved_ttl_minutes,
                comment,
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

    // POST /api/pdp/jit/requests/:requestId/reject
    router.post('/pdp/jit/requests/:requestId/reject', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const result = await jitLeaseService.rejectJitRequest({
                tenantId,
                approverId: actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                requestId: req.params.requestId,
                comment: req.body?.comment || '',
                traceId,
                ipAddress,
                userAgent
            }, deps);
            return res.status(200).json(result);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // GET /api/pdp/jit/leases
    router.get('/pdp/jit/leases', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const leases = await jitLeaseService.listJitLeases({
                tenantId,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                status: req.query.status || null
            });
            return res.status(200).json({ leases });
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // POST /api/pdp/jit/grants（pdp-admin によるプッシュ付与）
    router.post('/pdp/jit/grants', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const { grantee_user_id, target_role, domain, workspace_id, ttl_minutes, reason, reauth_proof } = req.body || {};

            const result = await jitLeaseService.pushGrantJitLease({
                tenantId,
                approverId: actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                granteeUserId: grantee_user_id,
                targetRole: target_role,
                domain,
                workspaceId: workspace_id || null,
                ttlMinutes: ttl_minutes,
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

    // POST /api/pdp/jit/leases/:leaseId/revoke
    router.post('/pdp/jit/leases/:leaseId/revoke', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const result = await jitLeaseService.revokeJitLease({
                tenantId,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                leaseId: req.params.leaseId,
                reason: req.body?.reason || 'JIT リース失効',
                traceId,
                ipAddress,
                userAgent
            }, deps);
            return res.status(200).json(result);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // ========================================================================
    // PDP ポリシー CRUD・プレビュー・バージョニング・ロールバック API
    // ========================================================================

    // GET /api/pdp/policies
    router.get('/pdp/policies', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const policies = await pdpPolicyRepository.listPolicies({
                tenantId,
                workspaceId: req.query.workspace_id || req.assumedRole?.workspace_id || null,
                sessionWorkspaceId: req.assumedRole?.workspace_id || null,
                domain: req.query.domain || null,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null
            });
            return res.status(200).json({ policies });
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // POST /api/pdp/policies/preview（Dry-Run / Diff）
    router.post('/pdp/policies/preview', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { domain, workspace_id, policy_id, policy_key, policy_document } = req.body || {};
            const preview = await pdpPolicyRepository.previewPolicyChange({
                tenantId,
                workspaceId: workspace_id || req.assumedRole?.workspace_id || null,
                sessionWorkspaceId: req.assumedRole?.workspace_id || null,
                domain,
                policyId: policy_id || null,
                policyKey: policy_key || null,
                proposedDocument: policy_document,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null
            });
            return res.status(200).json(preview);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // POST /api/pdp/policies
    router.post('/pdp/policies', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const { domain, workspace_id, policy_key, policy_document, reason, jit_lease_id } = req.body || {};

            const created = await pdpPolicyRepository.createPolicy({
                tenantId,
                workspaceId: workspace_id || req.assumedRole?.workspace_id || null,
                domain,
                policyKey: policy_key,
                policyDocument: policy_document,
                reason,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                jitLeaseId: req.assumedRole?.jit_lease_id || jit_lease_id || null,
                traceId,
                ipAddress,
                userAgent
            }, deps);
            return res.status(201).json(created);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // PUT /api/pdp/policies/:policyId
    router.put('/pdp/policies/:policyId', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const { domain, workspace_id, policy_document, expected_version, reason, jit_lease_id } = req.body || {};

            const updated = await pdpPolicyRepository.updatePolicy({
                tenantId,
                workspaceId: workspace_id || req.assumedRole?.workspace_id || null,
                domain,
                policyId: req.params.policyId,
                policyDocument: policy_document,
                expectedVersion: expected_version,
                reason,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                jitLeaseId: req.assumedRole?.jit_lease_id || jit_lease_id || null,
                traceId,
                ipAddress,
                userAgent
            }, deps);
            return res.status(200).json(updated);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // DELETE /api/pdp/policies/:policyId
    router.delete('/pdp/policies/:policyId', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const domain = req.body?.domain || req.query.domain;
            const workspaceId = req.body?.workspace_id || req.query.workspace_id || req.assumedRole?.workspace_id || null;

            const result = await pdpPolicyRepository.deletePolicy({
                tenantId,
                workspaceId,
                domain,
                policyId: req.params.policyId,
                reason: req.body?.reason || 'PDP policy deletion',
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                jitLeaseId: req.assumedRole?.jit_lease_id || req.body?.jit_lease_id || null,
                traceId,
                ipAddress,
                userAgent
            }, deps);
            return res.status(200).json(result);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // GET /api/pdp/policies/:policyId/versions
    router.get('/pdp/policies/:policyId/versions', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const versions = await pdpPolicyRepository.getPolicyVersions({
                tenantId,
                workspaceId: req.query.workspace_id || req.assumedRole?.workspace_id || null,
                sessionWorkspaceId: req.assumedRole?.workspace_id || null,
                domain: req.query.domain || null,
                policyId: req.params.policyId,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null
            });
            return res.status(200).json({ policy_id: req.params.policyId, versions });
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // POST /api/pdp/policies/:policyId/rollback
    router.post('/pdp/policies/:policyId/rollback', async (req, res) => {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const { domain, workspace_id, target_version, reason, jit_lease_id } = req.body || {};

            const result = await pdpPolicyRepository.rollbackPolicy({
                tenantId,
                workspaceId: workspace_id || req.assumedRole?.workspace_id || null,
                domain,
                policyId: req.params.policyId,
                targetVersion: target_version,
                reason,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                jitLeaseId: req.assumedRole?.jit_lease_id || jit_lease_id || null,
                traceId,
                ipAddress,
                userAgent
            }, deps);
            return res.status(200).json(result);
        } catch (err) {
            return handleZtaError(res, err);
        }
    });

    // ========================================================================
    // テナント運用モード管理 API（テナント管理画面専用）
    // ========================================================================

    // GET /api/tenant/governance-mode & /api/pdp/governance/mode
    async function handleGetGovernanceMode(req, res) {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const mode = await db.withRlsTransaction('ea_app_role', {
                tenant_id: tenantId,
                actor_id: actorId,
                assumed_role: req.assumedRole?.assumed_role || 'user'
            }, async (tx) => iamService.getTenantOperationMode(tx, tenantId));
            return res.status(200).json({ tenant_id: tenantId, operation_mode: mode });
        } catch (err) {
            return handleZtaError(res, err);
        }
    }
    router.get('/tenant/governance-mode', handleGetGovernanceMode);
    router.get('/pdp/governance/mode', handleGetGovernanceMode);

    // PUT /api/tenant/governance-mode & /api/pdp/governance/mode
    async function handlePutGovernanceMode(req, res) {
        try {
            const { actorId, tenantId } = resolveAuthenticatedUser(req);
            const { ipAddress, userAgent, traceId } = getClientMeta(req);
            const { operation_mode, approval_id, reason, reauth_proof } = req.body || {};

            const result = await jitLeaseService.changeTenantGovernanceMode({
                tenantId,
                actorId,
                assumedRole: req.assumedRole?.assumed_role || null,
                roleSessionId: req.assumedRole?.role_session_id || null,
                targetMode: operation_mode,
                approvalId: approval_id || null,
                reason,
                reauthProof: reauth_proof || null,
                traceId,
                ipAddress,
                userAgent
            }, deps);
            return res.status(200).json(result);
        } catch (err) {
            return handleZtaError(res, err);
        }
    }
    router.put('/tenant/governance-mode', handlePutGovernanceMode);
    router.put('/pdp/governance/mode', handlePutGovernanceMode);

    return router;
}

const defaultRouter = createPdpGovernanceRouter();
defaultRouter.createPdpGovernanceRouter = createPdpGovernanceRouter;

module.exports = defaultRouter;
