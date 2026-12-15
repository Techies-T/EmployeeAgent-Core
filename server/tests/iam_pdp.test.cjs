'use strict';

/**
 * 第5章 ZTA 最小権限・Change Role (AssumeRole)・JIT 権限委任・PDP 多層防御 自動テストスイート
 *
 * 検証範囲:
 * - TC-01: 一般ユーザーからの Admin 昇格・Permission Boundary 突破遮断・自己ロール付与禁止
 * - TC-02: Zero Standing Privileges（通常ログイン時は最小権限・Change Role 未実施の管理操作全面拒否）
 * - TC-03: 名前空間（domain / tenant_id / workspace_id）越境遮断（mcp-admin → knowledge / 他 WS 拒否）
 * - TC-04: ドメイン Admin の PDP 直接編集禁止（JIT リース未取得時の 403 拒否）
 * - TC-05: JIT リース TTL 自動失効による編集権限の自動剥奪
 * - TC-06: 手動即時 Revoke（POST /api/auth/revoke-role）によるロールセッション＆紐付き JIT リース即時無効化
 * - TC-07: Solo モード自己再認証 Change Role ＆ JIT 自動承認・Enterprise Strict 昇格・単独ダウングレード遮断
 * - TC-08: Enterprise Strict モード SoD（自己承認・自分宛プッシュ付与の厳格禁止、他者 pdp-admin 承認成功）
 * - TC-09: 変更前 Dry-Run プレビュー（ワイルドカード警告）・楽観的ロック（409）・バージョニング・
 *          履歴非破壊前方適用ロールバック（v1→v2→v3）・fail-closed 監査ハッシュチェーン VERIFIED 検証
 * - PG16 Suite: PostgreSQL 16 コンテナ稼働時、全 PDP / IAM テーブルの FORCE RLS ＆ NOBYPASSRLS 直接検証
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const {
    DEFAULT_TENANT_ID,
    DEFAULT_WORKSPACE_ID,
    SECONDARY_WORKSPACE_ID,
    setupSqliteTestEnv,
    isPostgresTestAvailable,
    setupPostgresTestEnv,
    startExpressTestServer,
} = require('./helpers/testDb.cjs');

const SERVER_DIR = path.resolve(__dirname, '..');

const U_NORMAL = '11111111-1111-4111-8111-111111111111';
const U_MCP    = '22222222-2222-4222-8222-222222222222';
const U_KNOW   = '33333333-3333-4333-8333-333333333333';
const U_PDP    = '44444444-4444-4444-8444-444444444444';
const U_IAM    = '55555555-5555-4555-8555-555555555555';
const U_PDP2   = '66666666-6666-4666-8666-666666666666';

const mockPasskeyProof = {
    method: 'webauthn_passkey',
    challenge_id: 'chg-test-001',
    assertion_response: { id: 'cred-test-001' },
};

const mockDeps = {
    verifyReauthProof: async (params) => {
        if (!params.reauthProof || !params.reauthProof.method) {
            const err = new Error('Missing reauth proof');
            err.statusCode = 400;
            throw err;
        }
        return {
            verified: true,
            method: params.reauthProof.method,
            credentialIdHash: 'deadbeef0123456789',
        };
    },
};

describe('Chapter 5 IAM / Change Role / JIT / PDP Multi-Layer Defense (TC-01..TC-09)', () => {
    let env;
    let db;
    let iamService;
    let changeRoleService;
    let jitLeaseService;
    let pdpRepo;
    let auditService;
    let httpServer;

    before(async () => {
        env = await setupSqliteTestEnv();
        db = env.db;
        iamService = require(path.join(SERVER_DIR, 'services/iamService.cjs'));
        changeRoleService = require(path.join(SERVER_DIR, 'services/changeRoleService.cjs'));
        jitLeaseService = require(path.join(SERVER_DIR, 'services/jitLeaseService.cjs'));
        pdpRepo = require(path.join(SERVER_DIR, 'services/pdpPolicyRepository.cjs'));
        auditService = require(path.join(SERVER_DIR, 'services/auditService.cjs'));
        const { createIamChangeRoleRouter } = require(path.join(SERVER_DIR, 'routes/iamChangeRole.cjs'));
        const { createPdpGovernanceRouter } = require(path.join(SERVER_DIR, 'routes/pdpGovernance.cjs'));

        await env.seedTenant({ tenantId: DEFAULT_TENANT_ID, operationMode: 'solo' });
        await env.seedWorkspace({ workspaceId: DEFAULT_WORKSPACE_ID, tenantId: DEFAULT_TENANT_ID, slug: 'ws-alpha', name: 'WS-Alpha' });
        await env.seedWorkspace({ workspaceId: SECONDARY_WORKSPACE_ID, tenantId: DEFAULT_TENANT_ID, slug: 'ws-beta', name: 'WS-Beta' });

        await db.withTransaction(async (tx) => {
            const users = [
                [U_NORMAL, 'normal@example.com', 'Normal User', 'standard-user-boundary'],
                [U_MCP,    'mcp@example.com',    'MCP Admin',   'domain-admin-boundary'],
                [U_KNOW,   'know@example.com',   'Know Admin',  'domain-admin-boundary'],
                [U_PDP,    'pdp1@example.com',   'PDP Admin 1', 'control-admin-boundary'],
                [U_IAM,    'iam@example.com',    'IAM Admin',   'control-admin-boundary'],
                [U_PDP2,   'pdp2@example.com',   'PDP Admin 2', 'control-admin-boundary'],
            ];
            for (const [uuid, email, name, boundary] of users) {
                await tx.run(
                    `INSERT INTO users (email, name, role, user_uuid, tenant_id, permission_boundary)
                     VALUES (?, ?, 'user', ?, ?, ?)`,
                    [email, name, uuid, DEFAULT_TENANT_ID, boundary]
                );
            }

            const past = new Date(Date.now() - 60_000).toISOString();
            const assignments = [
                [U_MCP,  'mcp-admin',       U_IAM],
                [U_KNOW, 'knowledge-admin', U_IAM],
                [U_PDP,  'pdp-admin',       U_IAM],
                [U_PDP2, 'pdp-admin',       U_IAM],
                [U_IAM,  'iam-admin',       U_PDP],
            ];
            for (const [userId, roleId, assignedBy] of assignments) {
                await tx.run(
                    `INSERT INTO user_assumeable_roles
                     (assignment_id, tenant_id, user_id, role_id, assigned_by, effective_after)
                     VALUES (?, ?, ?, ?, ?, ?)`,
                    [crypto.randomUUID(), DEFAULT_TENANT_ID, userId, roleId, assignedBy, past]
                );
            }
        });

        httpServer = await startExpressTestServer((app) => {
            // Test auth injector via x-test-user-uuid header (simulates verified base 'user' session)
            app.use((req, res, next) => {
                const testUuid = req.headers['x-test-user-uuid'];
                if (testUuid) {
                    req.user = {
                        user_uuid: String(testUuid),
                        sub: String(testUuid),
                        tenant_id: DEFAULT_TENANT_ID,
                        role: 'user',
                        base_role: 'user',
                    };
                }
                next();
            });
            app.use('/api', createIamChangeRoleRouter(mockDeps));
            app.use('/api', createPdpGovernanceRouter(mockDeps));
        });
    });

    after(async () => {
        if (httpServer) await httpServer.close();
        if (env) await env.cleanup();
    });

    it('TC-01: General user cannot assume admin role (Permission Boundary) and self-assignment is blocked', async () => {
        const agent = httpServer.createAgent({ 'x-test-user-uuid': U_NORMAL });
        const assumeRes = await agent.post('/api/auth/assume-role', {
            target_role: 'mcp-admin',
            workspace_id: DEFAULT_WORKSPACE_ID,
            ttl_minutes: 30,
            reason: 'Unauthorized escalation attempt',
            reauth_proof: mockPasskeyProof,
        });
        assert.equal(assumeRes.status, 403);
        assert.equal(assumeRes.body.code, 'PERMISSION_BOUNDARY_DENIED');

        // Even an assumed iam-admin cannot assign roles to themselves (SoD self-escalation block)
        const iamSession = await changeRoleService.assumeRole({
            tenantId: DEFAULT_TENANT_ID,
            actorId: U_IAM,
            targetRole: 'iam-admin',
            workspaceId: null,
            ttlMinutes: 30,
            reason: 'IAM self-escalation regression test',
            reauthProof: mockPasskeyProof,
        }, mockDeps);

        await assert.rejects(
            () => iamService.assignAssumeableRole({
                tenantId: DEFAULT_TENANT_ID,
                actorId: U_IAM,
                assumedRole: 'iam-admin',
                roleSessionId: iamSession.role_session_id,
                targetUserId: U_IAM,
                roleId: 'pdp-admin',
                reason: 'Attempt self-grant',
                reauthProof: mockPasskeyProof,
            }, mockDeps),
            (err) => err.statusCode === 403 && err.code === 'SOD_SELF_ESCALATION_BLOCKED'
        );
    });

    it('TC-02: Zero Standing Privileges — admin candidate has no admin access without Change Role & server/index.cjs blocks /api/config rbacPolicies bypass', async () => {
        const agent = httpServer.createAgent({ 'x-test-user-uuid': U_MCP });

        // Calling PDP write API without x-assumed-role-token must fail with 403 ZERO_STANDING_PRIVILEGES
        const createRes = await agent.post('/api/pdp/policies', {
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            policy_key: 'standing-priv-attempt',
            policy_document: { effect: 'ALLOW', actions: ['mcp:read'] },
            reason: 'Attempt without Change Role',
        });
        assert.equal(createRes.status, 403);
        assert.equal(createRes.body.code, 'ZERO_STANDING_PRIVILEGES');

        // Verify server/index.cjs statically enforces production hardening and blocks /api/config rbacPolicies bypass
        const indexSource = fs.readFileSync(path.join(SERVER_DIR, 'index.cjs'), 'utf8');
        assert.match(indexSource, /assertProductionAuthSafety/);
        assert.match(indexSource, /assertNoProductionAuthBackdoors/);
        assert.match(indexSource, /PDP_GOVERNANCE_REQUIRED/);
        assert.match(indexSource, /LOCAL_DEV_LOGIN_DISABLED/);
        assert.doesNotMatch(indexSource, /process\.env\.JWT_SECRET\s*\|\|\s*['"]secret['"]/);
        assert.match(indexSource, /frame-ancestors 'none'/);
    });

    it('TC-03 & TC-04: Domain/Workspace isolation and prohibition of direct PDP edits without JIT lease', async () => {
        const agent = httpServer.createAgent({ 'x-test-user-uuid': U_MCP });

        const assumeRes = await agent.post('/api/auth/assume-role', {
            target_role: 'mcp-admin',
            workspace_id: DEFAULT_WORKSPACE_ID,
            ttl_minutes: 30,
            reason: 'Routine MCP inspection for WS-Alpha',
            reauth_proof: mockPasskeyProof,
        });
        assert.equal(assumeRes.status, 200);
        const mcpToken = assumeRes.body.access_token;
        assert.ok(mcpToken);

        // TC-03a: Cross-domain (mcp-admin -> knowledge) blocked
        const crossDomainRes = await agent.post('/api/pdp/policies', {
            domain: 'knowledge',
            workspace_id: DEFAULT_WORKSPACE_ID,
            policy_key: 'illegal-know-policy',
            policy_document: { effect: 'ALLOW' },
            reason: 'Cross-domain write attempt',
        }, { headers: { 'x-assumed-role-token': mcpToken } });
        assert.equal(crossDomainRes.status, 403);

        // TC-03b: Cross-workspace (WS-Alpha -> WS-Beta) blocked
        const crossWsRes = await agent.post('/api/pdp/policies', {
            domain: 'mcp',
            workspace_id: SECONDARY_WORKSPACE_ID,
            policy_key: 'illegal-ws-beta-policy',
            policy_document: { effect: 'ALLOW' },
            reason: 'Cross-workspace write attempt',
        }, { headers: { 'x-assumed-role-token': mcpToken } });
        assert.equal(crossWsRes.status, 403);

        // TC-04: Same domain/workspace PDP edit without JIT mcp-pdp-editor lease blocked
        const noJitRes = await agent.post('/api/pdp/policies', {
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            policy_key: 'mcp-no-jit-policy',
            policy_document: { effect: 'ALLOW' },
            reason: 'Direct PDP write without JIT',
        }, { headers: { 'x-assumed-role-token': mcpToken } });
        assert.equal(noJitRes.status, 403);
    });

    it('TC-05, TC-06 & TC-09: Solo JIT auto-approval, Dry-Run warnings, Versioning, Optimistic Lock, Rollback, TTL expiry & Immediate Revoke', async () => {
        const agent = httpServer.createAgent({ 'x-test-user-uuid': U_MCP });

        const mcpAssume = await agent.post('/api/auth/assume-role', {
            target_role: 'mcp-admin',
            workspace_id: DEFAULT_WORKSPACE_ID,
            ttl_minutes: 30,
            reason: 'Prepare JIT request for MCP SSE policy update',
            reauth_proof: mockPasskeyProof,
        });
        assert.equal(mcpAssume.status, 200);

        // Solo mode JIT request auto-approves immediately with fresh reauth_proof
        const jitRes = await agent.post('/api/pdp/jit/requests', {
            target_role: 'mcp-pdp-editor',
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            ttl_minutes: 30,
            reason: 'Configure ZTA MCP SSE OAuth policy',
            reauth_proof: mockPasskeyProof,
        }, { headers: { 'x-assumed-role-token': mcpAssume.body.access_token } });
        assert.equal(jitRes.status, 201);
        const leaseId = jitRes.body.jit_lease_id;
        assert.ok(leaseId);

        // Assume JIT mcp-pdp-editor role
        const editorAssume = await agent.post('/api/auth/assume-role', {
            target_role: 'mcp-pdp-editor',
            workspace_id: DEFAULT_WORKSPACE_ID,
            jit_lease_id: leaseId,
            ttl_minutes: 30,
            reason: 'Execute MCP PDP policy update',
            reauth_proof: mockPasskeyProof,
        });
        assert.equal(editorAssume.status, 200);
        const editorToken = editorAssume.body.access_token;

        // TC-09a: Dry-run preview detects wildcard ALLOW risks without mutating DB
        const previewRes = await agent.post('/api/pdp/policies/preview', {
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            policy_key: 'mcp-sse-zta',
            policy_document: { effect: 'ALLOW', actions: ['*'], resources: ['*'] },
        }, { headers: { 'x-assumed-role-token': editorToken } });
        assert.equal(previewRes.status, 200);
        assert.equal(previewRes.body.dry_run, true);
        assert.ok(previewRes.body.warnings.length >= 2);

        // TC-09b: Create v1 -> Update v2 -> Stale version 409 -> Rollback to v1 (creates v3)
        const v1Res = await agent.post('/api/pdp/policies', {
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            policy_key: 'mcp-sse-zta',
            policy_document: { effect: 'ALLOW', transport: 'sse', auth: 'oauth-jwt-a2a' },
            reason: 'Initial MCP ZTA policy v1',
        }, { headers: { 'x-assumed-role-token': editorToken } });
        assert.equal(v1Res.status, 201);
        assert.equal(v1Res.body.version, 1);
        const policyId = v1Res.body.policy_id;

        const v2Res = await agent.put(`/api/pdp/policies/${policyId}`, {
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            expected_version: 1,
            policy_document: { effect: 'ALLOW', transport: 'sse', auth: 'oauth-jwt-a2a', silent_refresh: true },
            reason: 'Enable background silent refresh for A2A JWT',
        }, { headers: { 'x-assumed-role-token': editorToken } });
        assert.equal(v2Res.status, 200);
        assert.equal(v2Res.body.version, 2);

        const conflictRes = await agent.put(`/api/pdp/policies/${policyId}`, {
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            expected_version: 1,
            policy_document: { effect: 'DENY' },
            reason: 'Stale optimistic lock update',
        }, { headers: { 'x-assumed-role-token': editorToken } });
        assert.equal(conflictRes.status, 409);

        const v3Res = await agent.post(`/api/pdp/policies/${policyId}/rollback`, {
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            target_version: 1,
            reason: 'Rollback to v1 after test',
        }, { headers: { 'x-assumed-role-token': editorToken } });
        assert.equal(v3Res.status, 200);
        assert.equal(v3Res.body.new_version, 3);

        const versionsRes = await agent.get(
            `/api/pdp/policies/${policyId}/versions?domain=mcp&workspace_id=${DEFAULT_WORKSPACE_ID}`,
            { headers: { 'x-assumed-role-token': editorToken } }
        );
        assert.equal(versionsRes.status, 200);
        assert.equal(versionsRes.body.versions.length, 3);

        // TC-06: Immediate Revoke invalidates role session and linked JIT lease immediately
        const revokeRes = await agent.post('/api/auth/revoke-role', {
            role_session_id: editorAssume.body.role_session_id,
            reason: 'Maintenance completed',
        }, { headers: { 'x-assumed-role-token': editorToken } });
        assert.equal(revokeRes.status, 200);

        const postRevokeWrite = await agent.put(`/api/pdp/policies/${policyId}`, {
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            expected_version: 3,
            policy_document: { effect: 'ALLOW', post_revoke: true },
            reason: 'Should fail after revoke',
        }, { headers: { 'x-assumed-role-token': editorToken } });
        assert.ok([401, 403].includes(postRevokeWrite.status));

        // TC-05: TTL expiry automatically revokes JIT edit capability
        const mcpAssume2 = await changeRoleService.assumeRole({
            tenantId: DEFAULT_TENANT_ID,
            actorId: U_MCP,
            targetRole: 'mcp-admin',
            workspaceId: DEFAULT_WORKSPACE_ID,
            ttlMinutes: 15,
            reason: 'Re-assume mcp-admin for TTL expiry simulation',
            reauthProof: mockPasskeyProof,
        }, mockDeps);
        const expiringJit = await jitLeaseService.createJitRequest({
            tenantId: DEFAULT_TENANT_ID,
            workspaceId: DEFAULT_WORKSPACE_ID,
            actorId: U_MCP,
            assumedRole: 'mcp-admin',
            roleSessionId: mcpAssume2.role_session_id,
            targetRole: 'mcp-pdp-editor',
            targetDomain: 'mcp',
            ttlMinutes: 15,
            reason: 'TTL expiry simulation',
            reauthProof: mockPasskeyProof,
        }, mockDeps);
        const expEditor = await changeRoleService.assumeRole({
            tenantId: DEFAULT_TENANT_ID,
            actorId: U_MCP,
            targetRole: 'mcp-pdp-editor',
            workspaceId: DEFAULT_WORKSPACE_ID,
            jitLeaseId: expiringJit.jit_lease_id,
            ttlMinutes: 15,
            reason: 'Activate editor before simulated expiry',
            reauthProof: mockPasskeyProof,
        }, mockDeps);

        // Verify immutability trigger blocks tampering with jit_leases.expires_at
        const expiredIso = new Date(Date.now() - 10_000).toISOString();
        await assert.rejects(
            () => db.withTransaction(async (tx) => {
                await tx.run('UPDATE jit_leases SET expires_at = ? WHERE lease_id = ?', [expiredIso, expiringJit.jit_lease_id]);
            }),
            (err) => err && /Only status and revoked_at may be updated/i.test(err.message)
        );

        // Simulate TTL expiry by inserting an expired lease + running expiry sweep
        const expiredLeaseId = crypto.randomUUID();
        const issuedPastIso = new Date(Date.now() - 3600_000).toISOString();
        await db.withTransaction(async (tx) => {
            await tx.run(
                `INSERT INTO jit_leases
                 (lease_id, request_id, tenant_id, workspace_id, requested_by, grantee_user_id, target_role, domain,
                  grant_type, approved_by, approval_method, operation_mode, reason, status, issued_at, expires_at)
                 VALUES (?, NULL, ?, ?, ?, ?, 'mcp-pdp-editor', 'mcp', 'REQUEST', ?, 'self_reauth', 'solo',
                         'TTL expiry verification lease', 'ACTIVE', ?, ?)`,
                [expiredLeaseId, DEFAULT_TENANT_ID, DEFAULT_WORKSPACE_ID, U_MCP, U_MCP, U_MCP, issuedPastIso, expiredIso]
            );
        });
        await changeRoleService.expireStaleSessionsAndLeases(DEFAULT_TENANT_ID, mockDeps);

        await assert.rejects(
            () => pdpRepo.updatePolicy({
                tenantId: DEFAULT_TENANT_ID,
                workspaceId: DEFAULT_WORKSPACE_ID,
                actorId: U_MCP,
                assumedRole: 'mcp-pdp-editor',
                roleSessionId: expEditor.role_session_id,
                jitLeaseId: expiredLeaseId,
                domain: 'mcp',
                policyId,
                expectedVersion: 3,
                policyDocument: { effect: 'ALLOW', after_ttl: true },
                reason: 'Attempt write after JIT TTL expiry',
            }),
            (err) => err.statusCode === 403
        );
    });

    it('TC-07 & TC-08: Enterprise Strict mode promotion, SoD self-approval / self-push block, peer approval & downgrade guard', async () => {
        const pdpAgent = httpServer.createAgent({ 'x-test-user-uuid': U_PDP });
        const mcpAgent = httpServer.createAgent({ 'x-test-user-uuid': U_MCP });

        const pdpAssume = await pdpAgent.post('/api/auth/assume-role', {
            target_role: 'pdp-admin',
            ttl_minutes: 30,
            reason: 'Promote tenant to Enterprise Strict governance mode',
            reauth_proof: mockPasskeyProof,
        });
        assert.equal(pdpAssume.status, 200);
        const pdpToken = pdpAssume.body.access_token;

        // Promote to enterprise_strict via /api/pdp/governance/mode (also aliased at /api/tenant/governance-mode)
        const promoteRes = await pdpAgent.put('/api/pdp/governance/mode', {
            operation_mode: 'enterprise_strict',
            reason: 'Organization onboarding completed',
            reauth_proof: mockPasskeyProof,
        }, { headers: { 'x-assumed-role-token': pdpToken } });
        assert.equal(promoteRes.status, 200);
        assert.equal(promoteRes.body.operation_mode, 'enterprise_strict');

        // Downgrading enterprise_strict -> solo by a single admin without second_approver_id MUST fail
        const singleDowngradeRes = await pdpAgent.put('/api/tenant/governance-mode', {
            operation_mode: 'solo',
            reason: 'Attempt unauthorized single-admin downgrade',
            reauth_proof: mockPasskeyProof,
        }, { headers: { 'x-assumed-role-token': pdpToken } });
        assert.equal(singleDowngradeRes.status, 403);

        // TC-08a: Self-approval of own JIT request MUST be rejected
        const selfReqRes = await pdpAgent.post('/api/pdp/jit/requests', {
            target_role: 'mcp-pdp-editor',
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            ttl_minutes: 30,
            reason: 'Self-approval SoD test',
        }, { headers: { 'x-assumed-role-token': pdpToken } });
        assert.equal(selfReqRes.status, 201);
        assert.equal(selfReqRes.body.status, 'PENDING');

        const selfApproveRes = await pdpAgent.post(`/api/pdp/jit/requests/${selfReqRes.body.request_id}/approve`, {
            reauth_proof: mockPasskeyProof,
        }, { headers: { 'x-assumed-role-token': pdpToken } });
        assert.equal(selfApproveRes.status, 403);
        assert.equal(selfApproveRes.body.code, 'SOD_SELF_APPROVAL_BLOCKED');

        // TC-08b: Self push-grant in Enterprise Strict MUST be rejected
        const selfPushRes = await pdpAgent.post('/api/pdp/jit/grants', {
            grantee_user_id: U_PDP,
            target_role: 'mcp-pdp-editor',
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            ttl_minutes: 30,
            reason: 'Self push-grant SoD test',
            reauth_proof: mockPasskeyProof,
        }, { headers: { 'x-assumed-role-token': pdpToken } });
        assert.equal(selfPushRes.status, 403);
        assert.equal(selfPushRes.body.code, 'SOD_SELF_PUSH_GRANT_BLOCKED');

        // TC-08c: Peer approval (U_MCP requests -> U_PDP approves) succeeds
        const mcpAssume = await mcpAgent.post('/api/auth/assume-role', {
            target_role: 'mcp-admin',
            workspace_id: DEFAULT_WORKSPACE_ID,
            ttl_minutes: 30,
            reason: 'Submit Enterprise Strict JIT request',
            reauth_proof: mockPasskeyProof,
        });
        const peerReqRes = await mcpAgent.post('/api/pdp/jit/requests', {
            target_role: 'mcp-pdp-editor',
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            ttl_minutes: 30,
            reason: 'Need peer-approved MCP PDP edit window',
        }, { headers: { 'x-assumed-role-token': mcpAssume.body.access_token } });
        assert.equal(peerReqRes.status, 201);
        assert.equal(peerReqRes.body.status, 'PENDING');

        const peerApproveRes = await pdpAgent.post(`/api/pdp/jit/requests/${peerReqRes.body.request_id}/approve`, {
            reauth_proof: mockPasskeyProof,
        }, { headers: { 'x-assumed-role-token': pdpToken } });
        assert.equal(peerApproveRes.status, 201);
        assert.ok(peerApproveRes.body.jit_lease_id);

        // Final integrity check: every IAM/JIT/PDP ALLOW & DENY audit event forms an unbroken JCS SHA-256 chain
        const verifyRes = await auditService.verifyAuditChain({
            tenantId: DEFAULT_TENANT_ID,
            sqliteDb: db,
            anchor: null,
        });
        assert.equal(verifyRes.status, 'VERIFIED');
        assert.ok(verifyRes.checked_count >= 15, `Expected >= 15 audited events, got ${verifyRes.checked_count}`);
    });

    it('Phase 4 SAST Regression (C-1 / M-11 / M-12 / M-14 / M-15 / M-16 / M-17): Real production-deps negative security tests', async () => {
        // C-1: Production path (NO mock verifyReauthProof!) MUST reject forged Solo fallback proof
        await assert.rejects(
            () => changeRoleService.assumeRole({
                tenantId: DEFAULT_TENANT_ID,
                actorId: U_MCP,
                targetRole: 'mcp-admin',
                workspaceId: DEFAULT_WORKSPACE_ID,
                ttlMinutes: 30,
                reason: 'Forged Solo fallback attack',
                reauthProof: {
                    method: 'totp_mfa',
                    challenge_id: 'forged-challenge',
                    verification_token: 'forged-token',
                },
            }), // <-- real production deps (no mockDeps!)
            (err) => err.statusCode === 403
        );

        // M-12: HTTP POST /api/iam/migrate-legacy-admins MUST be disabled (403 MIGRATION_HTTP_DISABLED)
        const iamAgent = httpServer.createAgent({ 'x-test-user-uuid': U_IAM });
        const iamAssume = await iamAgent.post('/api/auth/assume-role', {
            target_role: 'iam-admin',
            ttl_minutes: 30,
            reason: 'Test M-12 HTTP block',
            reauth_proof: mockPasskeyProof,
        });
        assert.equal(iamAssume.status, 200);
        const migrateHttpRes = await iamAgent.post('/api/iam/migrate-legacy-admins', {
            target_mode: 'solo',
        }, { headers: { 'x-assumed-role-token': iamAssume.body.access_token } });
        assert.equal(migrateHttpRes.status, 403);
        assert.equal(migrateHttpRes.body.code, 'MIGRATION_HTTP_DISABLED');

        // M-12: Calling migrateLegacySingleAdmin directly in enterprise_strict MUST fail
        await assert.rejects(
            () => iamService.migrateLegacySingleAdmin({
                tenantId: DEFAULT_TENANT_ID,
                actorId: U_IAM,
                targetMode: 'solo',
            }),
            (err) => err.statusCode === 403 && err.code === 'MIGRATION_FORBIDDEN_IN_STRICT'
        );

        // M-11: Forged second_approved_by / second_approver_id UUID without DB approval_requests row MUST fail
        const pdpAgent = httpServer.createAgent({ 'x-test-user-uuid': U_PDP });
        const pdp2Agent = httpServer.createAgent({ 'x-test-user-uuid': U_PDP2 });
        const pdpAssume = await pdpAgent.post('/api/auth/assume-role', {
            target_role: 'pdp-admin',
            ttl_minutes: 30,
            reason: 'Test M-11 real 4-eyes approval',
            reauth_proof: mockPasskeyProof,
        });
        const pdp2Assume = await pdp2Agent.post('/api/auth/assume-role', {
            target_role: 'pdp-admin',
            ttl_minutes: 30,
            reason: 'Second approver session for M-11',
            reauth_proof: mockPasskeyProof,
        });
        assert.equal(pdpAssume.status, 200);
        assert.equal(pdp2Assume.status, 200);

        const forgedDowngrade = await pdpAgent.put('/api/pdp/governance/mode', {
            operation_mode: 'solo',
            second_approver_id: U_PDP2, // forged raw UUID without approval_id
            reason: 'Attempt forged UUID downgrade',
            reauth_proof: mockPasskeyProof,
        }, { headers: { 'x-assumed-role-token': pdpAssume.body.access_token } });
        assert.equal(forgedDowngrade.status, 403);
        assert.equal(forgedDowngrade.body.code, 'SOD_4EYES_APPROVAL_REQUIRED');

        // Valid 4-eyes approval record created by U_PDP2's own session + reauth allows downgrade ONCE, then replay fails
        const approvalRes = await pdp2Agent.post('/api/iam/approvals', {
            requested_by: U_PDP,
            intent: 'mode_downgrade',
            target_id: 'enterprise_strict->solo',
            reason: 'Peer-verified emergency maintenance downgrade',
            reauth_proof: mockPasskeyProof,
        }, { headers: { 'x-assumed-role-token': pdp2Assume.body.access_token } });
        assert.equal(approvalRes.status, 201);
        const realApprovalId = approvalRes.body.approval_id;
        assert.ok(realApprovalId);

        const legitDowngrade = await pdpAgent.put('/api/pdp/governance/mode', {
            operation_mode: 'solo',
            approval_id: realApprovalId,
            reason: 'Verified 4-eyes downgrade to solo',
            reauth_proof: mockPasskeyProof,
        }, { headers: { 'x-assumed-role-token': pdpAssume.body.access_token } });
        assert.equal(legitDowngrade.status, 200);
        assert.equal(legitDowngrade.body.operation_mode, 'solo');

        // Promote back to enterprise_strict & confirm consumed approval_id cannot be replayed
        await pdpAgent.put('/api/pdp/governance/mode', {
            operation_mode: 'enterprise_strict',
            reason: 'Restore strict mode',
            reauth_proof: mockPasskeyProof,
        }, { headers: { 'x-assumed-role-token': pdpAssume.body.access_token } });

        const replayDowngrade = await pdpAgent.put('/api/pdp/governance/mode', {
            operation_mode: 'solo',
            approval_id: realApprovalId,
            reason: 'Replay consumed approval_id',
            reauth_proof: mockPasskeyProof,
        }, { headers: { 'x-assumed-role-token': pdpAssume.body.access_token } });
        assert.equal(replayDowngrade.status, 403);
        assert.equal(replayDowngrade.body.code, 'SOD_4EYES_APPROVAL_ALREADY_USED');

        // M-14: Cross-domain & cross-workspace JIT request blocked
        const mcpAgent = httpServer.createAgent({ 'x-test-user-uuid': U_MCP });
        const mcpAssume = await mcpAgent.post('/api/auth/assume-role', {
            target_role: 'mcp-admin',
            workspace_id: DEFAULT_WORKSPACE_ID,
            ttl_minutes: 30,
            reason: 'M-14 negative boundary test',
            reauth_proof: mockPasskeyProof,
        });
        const crossDomainJit = await mcpAgent.post('/api/pdp/jit/requests', {
            target_role: 'knowledge-pdp-editor',
            domain: 'knowledge',
            workspace_id: DEFAULT_WORKSPACE_ID,
            ttl_minutes: 30,
            reason: 'Attempt cross-domain JIT request',
        }, { headers: { 'x-assumed-role-token': mcpAssume.body.access_token } });
        assert.equal(crossDomainJit.status, 403);
        assert.equal(crossDomainJit.body.code, 'JIT_REQUESTER_ROLE_MISMATCH');

        const crossWsJit = await mcpAgent.post('/api/pdp/jit/requests', {
            target_role: 'mcp-pdp-editor',
            domain: 'mcp',
            workspace_id: SECONDARY_WORKSPACE_ID,
            ttl_minutes: 30,
            reason: 'Attempt cross-workspace JIT request',
        }, { headers: { 'x-assumed-role-token': mcpAssume.body.access_token } });
        assert.equal(crossWsJit.status, 403);
        assert.equal(crossWsJit.body.code, 'JIT_WORKSPACE_MISMATCH');

        // M-15: Un-assumed user cannot call preview, versions, or listPolicies; WS override rejected
        const normalAgent = httpServer.createAgent({ 'x-test-user-uuid': U_NORMAL });
        const unassumedPreview = await normalAgent.post('/api/pdp/policies/preview', {
            domain: 'iam',
            policy_key: 'any',
            policy_document: { effect: 'ALLOW' },
        });
        assert.equal(unassumedPreview.status, 403);
        assert.equal(unassumedPreview.body.code, 'ZERO_STANDING_PRIVILEGES');

        const unassumedVersions = await normalAgent.get('/api/pdp/policies/00000000-0000-4000-8000-000000000099/versions?domain=iam');
        assert.equal(unassumedVersions.status, 403);
        assert.equal(unassumedVersions.body.code, 'ZERO_STANDING_PRIVILEGES');

        const crossWsList = await mcpAgent.get(
            `/api/pdp/policies?domain=mcp&workspace_id=${SECONDARY_WORKSPACE_ID}`,
            { headers: { 'x-assumed-role-token': mcpAssume.body.access_token } }
        );
        assert.equal(crossWsList.status, 403);
        assert.equal(crossWsList.body.code, 'PDP_WORKSPACE_BOUNDARY_VIOLATION');

        // M-16: Cross-workspace delete & rollback blocked even on SQLite
        const existingPolicies = await pdpRepo.listPolicies({
            tenantId: DEFAULT_TENANT_ID,
            domain: 'mcp',
            workspaceId: DEFAULT_WORKSPACE_ID,
            sessionWorkspaceId: DEFAULT_WORKSPACE_ID,
            actorId: U_MCP,
            assumedRole: 'mcp-admin',
        });
        assert.ok(existingPolicies.length >= 1);
        const ws1PolicyId = existingPolicies[0].policy_id;

        const crossWsDelete = await mcpAgent.delete(`/api/pdp/policies/${ws1PolicyId}`, {
            domain: 'mcp',
            workspace_id: SECONDARY_WORKSPACE_ID,
            reason: 'Cross-WS delete attempt',
        }, { headers: { 'x-assumed-role-token': mcpAssume.body.access_token } });
        assert.equal(crossWsDelete.status, 403);

        const crossWsRollback = await mcpAgent.post(`/api/pdp/policies/${ws1PolicyId}/rollback`, {
            domain: 'mcp',
            workspace_id: SECONDARY_WORKSPACE_ID,
            target_version: 1,
            reason: 'Cross-WS rollback attempt',
        }, { headers: { 'x-assumed-role-token': mcpAssume.body.access_token } });
        assert.equal(crossWsRollback.status, 403);

        // rv-2 N-7: Assuming a workspace-scoped role for a nonexistent / cross-tenant workspace_id MUST fail
        const nonexistentWsAssume = await mcpAgent.post('/api/auth/assume-role', {
            target_role: 'mcp-admin',
            workspace_id: '00000000-0000-4000-8000-999999999999',
            ttl_minutes: 30,
            reason: 'Attempt assume-role on nonexistent workspace',
            reauth_proof: mockPasskeyProof,
        });
        assert.equal(nonexistentWsAssume.status, 403);
        assert.equal(nonexistentWsAssume.body.code, 'WORKSPACE_ACCESS_DENIED');
    });

    it('B4-1 & B4-2: knowledge-pdp-editor GET /api/core/pdp is domain-scoped & rbac-matrix rejects cross-domain grants while syncing valid grants to RBAC_POLICIES', async () => {
        // B4-2: mcp-pdp-editor in solo mode
        const agent = httpServer.createAgent({ 'x-test-user-uuid': U_MCP });
        const mcpAdminSess = await agent.post('/api/auth/assume-role', {
            target_role: 'mcp-admin',
            workspace_id: DEFAULT_WORKSPACE_ID,
            ttl_minutes: 30,
            reason: 'B4-2 prepare JIT request for matrix test',
            reauth_proof: mockPasskeyProof,
        });
        assert.equal(mcpAdminSess.status, 200);

        const jitRes = await agent.post('/api/pdp/jit/requests', {
            target_role: 'mcp-pdp-editor',
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            ttl_minutes: 30,
            reason: 'B4-2 matrix domain enforcement test',
            reauth_proof: mockPasskeyProof,
        }, { headers: { 'x-assumed-role-token': mcpAdminSess.body.access_token } });
        assert.equal(jitRes.status, 201);

        const editorSess = await agent.post('/api/auth/assume-role', {
            target_role: 'mcp-pdp-editor',
            workspace_id: DEFAULT_WORKSPACE_ID,
            jit_lease_id: jitRes.body.jit_lease_id,
            ttl_minutes: 30,
            reason: 'B4-2 assume editor for matrix test',
            reauth_proof: mockPasskeyProof,
        });
        assert.equal(editorSess.status, 200);
        const editorTok = editorSess.body.access_token;

        // Cross-domain grant (knowledge_space inside mcp matrix) MUST fail 403
        const crossDomainMatrixRes = await agent.post('/api/pdp/policies', {
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            policy_key: 'rbac-matrix-mcp-cross-test',
            reason: 'Attempt cross-domain grant',
            policy_document: {
                matrix: {
                    researcher: {
                        name: 'Researcher',
                        grants: [{ id: 'g1', resource_type: 'knowledge_space', resource_id: '*', operation_level: 'read_only' }]
                    }
                }
            }
        }, { headers: { 'x-assumed-role-token': editorTok } });
        assert.equal(crossDomainMatrixRes.status, 403);
        assert.equal(crossDomainMatrixRes.body.code, 'PDP_DOMAIN_BOUNDARY_VIOLATION');

        // Valid mcp_server grant inside mcp matrix MUST succeed 201 and sync to RBAC_POLICIES without wiping other WS scopes (R6-M2)
        const preRbac = JSON.parse((await db.getSetting('RBAC_POLICIES')) || '{}');
        preRbac.researcher = preRbac.researcher || { name: 'Researcher', allowed_actions: [], allowed_widgets: [] };
        preRbac.researcher.mcp_scopes = ['999'];
        preRbac.researcher.grants = [{ id: 'g_other_ws', resource_type: 'mcp_server', resource_id: '999', operation_level: 'read_only' }];
        await db.setSetting('RBAC_POLICIES', JSON.stringify(preRbac));

        // R6-M1: Nonexistent / cross-WS MCP server ID MUST fail 403
        const missingServerRes = await agent.post('/api/pdp/policies', {
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            policy_key: 'rbac-matrix-mcp-missing-test',
            reason: 'Attempt nonexistent server ID',
            policy_document: {
                matrix: {
                    researcher: {
                        name: 'Researcher',
                        mcp_scopes: ['99999'],
                        grants: [{ id: 'g_missing', resource_type: 'mcp_server', resource_id: '99999', operation_level: 'read_only' }]
                    }
                }
            }
        }, { headers: { 'x-assumed-role-token': editorTok } });
        assert.equal(missingServerRes.status, 403);
        assert.equal(missingServerRes.body.code, 'PDP_WORKSPACE_BOUNDARY_VIOLATION');

        const validMatrixRes = await agent.post('/api/pdp/policies', {
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            policy_key: 'rbac-matrix-mcp-valid-test',
            reason: 'Valid MCP domain grant',
            policy_document: {
                matrix: {
                    researcher: {
                        name: 'Researcher',
                        mcp_scopes: ['5'],
                        grants: [{ id: 'g_mcp_5', resource_type: 'mcp_server', resource_id: '5', operation_level: 'read_only' }]
                    }
                }
            }
        }, { headers: { 'x-assumed-role-token': editorTok } });
        assert.equal(validMatrixRes.status, 201);
        const updatedRbac = JSON.parse((await db.getSetting('RBAC_POLICIES')) || '{}');
        assert.ok(Array.isArray(updatedRbac.researcher?.grants));
        assert.ok(updatedRbac.researcher.grants.some((g) => g.id === 'g_mcp_5' && g.resource_type === 'mcp_server'));
        assert.ok(updatedRbac.researcher.grants.some((g) => g.id === 'g_other_ws'), 'R6-M2: other workspace grant must be preserved');
        assert.ok(updatedRbac.researcher.mcp_scopes.includes('999'), 'R6-M2: other workspace mcp_scope must be preserved');

        // R7-M1 Minor: syncMatrixDomainToRuntimePep / assertMatrixDomainGrants MUST reject domain='mcp' without workspaceId (403 WORKSPACE_REQUIRED)
        const pdpRepo = require('../services/pdpPolicyRepository.cjs');
        await assert.rejects(
            () => pdpRepo.syncMatrixDomainToRuntimePep('mcp', { matrix: { researcher: { mcp_scopes: [] } } }, { workspaceId: null }),
            (err) => err && err.statusCode === 403 && err.code === 'WORKSPACE_REQUIRED'
        );
        await assert.rejects(
            () => pdpRepo.assertMatrixDomainGrants('mcp', { matrix: { researcher: { mcp_scopes: [] } } }, ''),
            (err) => err && err.statusCode === 403 && err.code === 'WORKSPACE_REQUIRED'
        );

        // R5-M1: Wildcard mcp_scopes ('*') inside matrix MUST fail 403
        const wildcardMatrixRes = await agent.post('/api/pdp/policies', {
            domain: 'mcp',
            workspace_id: DEFAULT_WORKSPACE_ID,
            policy_key: 'rbac-matrix-mcp-wildcard-test',
            reason: 'Attempt wildcard scope',
            policy_document: {
                matrix: {
                    researcher: {
                        name: 'Researcher',
                        mcp_scopes: ['*'],
                        grants: []
                    }
                }
            }
        }, { headers: { 'x-assumed-role-token': editorTok } });
        assert.equal(wildcardMatrixRes.status, 403);
        assert.equal(wildcardMatrixRes.body.code, 'PDP_WILDCARD_FORBIDDEN');

        // B4-1 & R5-P0-1: corePlugins GET /api/core/pdp, GET /api/core/plugins, POST /api/core/ai-routing smoke test
        const corePluginsRouter = require('../routes/corePlugins.cjs');
        const coreServer = await startExpressTestServer((app) => {
            app.use((req, _res, next) => {
                req.user = {
                    assumed_role: 'knowledge-pdp-editor',
                    workspace_id: DEFAULT_WORKSPACE_ID,
                    allowed_actions: ['action:manage_knowledge', 'action:manage_system_settings']
                };
                next();
            });
            app.use('/api/core', corePluginsRouter);
        });
        try {
            const coreAgent = coreServer.createAgent({});
            const resp = await coreAgent.get('/api/core/pdp');
            assert.equal(resp.status, 200);
            const body = resp.body;
            assert.equal(body.mcpServers, undefined, 'knowledge-pdp-editor must not receive mcpServers');
            assert.equal(body.pods, undefined, 'knowledge-pdp-editor must not receive pods');
            assert.ok(Array.isArray(body.ragFolders), 'knowledge-pdp-editor must receive ragFolders');
            const firstRole = Object.values(body.pdp || {})[0];
            if (firstRole && Array.isArray(firstRole.grants)) {
                assert.ok(firstRole.grants.every((g) => g.resource_type === 'knowledge_space'));
            }

            // R5-P0-1: /plugins and /ai-routing must not throw ReferenceError
            const pluginsResp = await coreAgent.get('/api/core/plugins');
            assert.equal(pluginsResp.status, 200);
            const routingResp = await coreAgent.post('/api/core/ai-routing', {
                widgetId: 'gemini',
                provider: 'gemini',
                model: 'gemini-2.5-flash'
            });
            assert.equal(routingResp.status, 200);
        } finally {
            await coreServer.close();
        }
    });
});

describe('PostgreSQL 16 Chapter 5 FORCE RLS & Least-Privilege DB Role Verification', () => {
    it('PG16: pdp_policies / jit_leases / active_role_sessions enforce FORCE RLS, positive+negative domain isolation & DB-1..DB-5 hardening', async (t) => {
        const available = await isPostgresTestAvailable();
        if (!available) {
            t.skip('PostgreSQL 16 test container (localhost:55432) is not running');
            return;
        }

        const pgEnv = await setupPostgresTestEnv();
        try {
            const adminPool = pgEnv.getPool('postgres');

            // 1. Verify FORCE RLS enabled on all Chapter 5 critical tables (including tenants, users, approval_requests)
            const rlsTables = [
                'tenants',
                'users',
                'approval_requests',
                'pdp_policies',
                'pdp_policy_versions',
                'jit_requests',
                'jit_leases',
                'user_assumeable_roles',
                'active_role_sessions',
            ];
            const { rows: relRows } = await adminPool.query(
                `SELECT relname, relrowsecurity, relforcerowsecurity
                   FROM pg_class
                  WHERE relname = ANY($1::text[])`,
                [rlsTables]
            );
            assert.equal(relRows.length, rlsTables.length);
            for (const r of relRows) {
                assert.equal(r.relrowsecurity, true, `${r.relname} must have RLS enabled`);
                assert.equal(r.relforcerowsecurity, true, `${r.relname} must have FORCE ROW LEVEL SECURITY`);
            }

            // 2. Verify PDP runtime DB roles are NOBYPASSRLS and non-superuser
            const { rows: roleRows } = await adminPool.query(
                `SELECT rolname, rolsuper, rolbypassrls
                   FROM pg_roles
                  WHERE rolname IN ('ea_app_role', 'ea_pdp_mcp_writer', 'ea_pdp_know_writer', 'ea_pdp_control_writer', 'ea_pdp_evaluator')`
            );
            assert.equal(roleRows.length, 5);
            for (const rr of roleRows) {
                assert.equal(rr.rolsuper, false, `${rr.rolname} must not be SUPERUSER`);
                assert.equal(rr.rolbypassrls, false, `${rr.rolname} must have NOBYPASSRLS`);
            }

            // Seed Tenant A, Tenant B, Workspace A, Users & active MCP JIT Lease for real positive/negative verification
            const TENANT_B = '00000000-0000-4000-8000-000000000099';
            const LEASE_ID = crypto.randomUUID();
            await adminPool.query(
                `INSERT INTO tenants (tenant_id, slug, name, operation_mode)
                 VALUES ($1, 'tenant-a', 'Tenant A', 'enterprise_strict'),
                        ($2, 'tenant-b', 'Tenant B', 'enterprise_strict')
                 ON CONFLICT (tenant_id) DO UPDATE SET operation_mode = EXCLUDED.operation_mode`,
                [DEFAULT_TENANT_ID, TENANT_B]
            );
            await adminPool.query(
                `INSERT INTO workspaces (workspace_id, tenant_id, slug, name)
                 VALUES ($1, $2, 'ws-alpha', 'WS-Alpha')
                 ON CONFLICT (workspace_id) DO NOTHING`,
                [DEFAULT_WORKSPACE_ID, DEFAULT_TENANT_ID]
            );
            await adminPool.query(
                `INSERT INTO users (user_uuid, tenant_id, email, name, role, permission_boundary)
                 VALUES ($1, $3, 'pg-mcp@example.com', 'PG MCP Admin', 'user', 'domain-admin-boundary'),
                        ($2, $3, 'pg-pdp@example.com', 'PG PDP Admin', 'user', 'control-admin-boundary')
                 ON CONFLICT (user_uuid) DO NOTHING`,
                [U_MCP, U_PDP, DEFAULT_TENANT_ID]
            );
            await adminPool.query(
                `INSERT INTO jit_leases
                 (lease_id, request_id, tenant_id, workspace_id, requested_by, grantee_user_id, target_role, domain,
                  grant_type, approved_by, approval_method, operation_mode, reason, status, issued_at, expires_at)
                 VALUES ($1, NULL, $2, $3, $4, $4, 'mcp-pdp-editor', 'mcp', 'PUSH', $5, 'push_grant',
                         'enterprise_strict', 'PG16 positive+negative RLS verification lease', 'ACTIVE',
                         NOW(), NOW() + INTERVAL '30 minutes')`,
                [LEASE_ID, DEFAULT_TENANT_ID, DEFAULT_WORKSPACE_ID, U_MCP, U_PDP]
            );

            // 3. M-20: ea_app_role MUST NOT be able to directly UPDATE tenants.operation_mode or users.role / permission_boundary
            await assert.rejects(
                () => pgEnv.withRoleContext('ea_app_role', { 'app.current_tenant_id': DEFAULT_TENANT_ID }, async (client) => {
                    await client.query(`UPDATE tenants SET operation_mode = 'solo' WHERE tenant_id = $1`, [DEFAULT_TENANT_ID]);
                }),
                (err) => err && err.code === '42501'
            );
            await assert.rejects(
                () => pgEnv.withRoleContext('ea_app_role', { 'app.current_tenant_id': DEFAULT_TENANT_ID }, async (client) => {
                    await client.query(`UPDATE users SET role = 'admin' WHERE tenant_id = $1`, [DEFAULT_TENANT_ID]);
                }),
                (err) => err && err.code === '42501'
            );

            // 4. Positive + Negative pair with valid app.current_* GUCs & active JIT lease:
            // 4a. POSITIVE: ea_pdp_mcp_writer writing to domain='mcp' with valid active JIT lease MUST SUCCEED
            const validMcpGucs = {
                'app.current_tenant_id': DEFAULT_TENANT_ID,
                'app.current_workspace_id': DEFAULT_WORKSPACE_ID,
                'app.current_actor_id': U_MCP,
                'app.current_assumed_role': 'mcp-pdp-editor',
                'app.current_jit_lease_id': LEASE_ID,
            };
            const insertedPolicyId = crypto.randomUUID();
            const uniquePolicyKey = `pg-rls-positive-${insertedPolicyId.slice(0, 8)}`;
            await pgEnv.withRoleContext('ea_pdp_mcp_writer', validMcpGucs, async (client) => {
                const res = await client.query(
                    `INSERT INTO pdp_policies (policy_id, tenant_id, workspace_id, domain, policy_key, policy_document, version, updated_by, jit_lease_id)
                     VALUES ($1, $2, $3, 'mcp', $4, '{"effect":"ALLOW"}'::jsonb, 1, $5, $6)
                     RETURNING policy_id`,
                    [insertedPolicyId, DEFAULT_TENANT_ID, DEFAULT_WORKSPACE_ID, uniquePolicyKey, U_MCP, LEASE_ID]
                );
                assert.equal(res.rowCount, 1, 'ea_pdp_mcp_writer must succeed writing to domain=mcp with active lease');
            });

            // 4b. NEGATIVE: Same role, same valid GUCs & active lease writing to domain='knowledge' MUST FAIL (42501)
            await assert.rejects(
                () => pgEnv.withRoleContext('ea_pdp_mcp_writer', validMcpGucs, async (client) => {
                    await client.query(
                        `INSERT INTO pdp_policies (policy_id, tenant_id, workspace_id, domain, policy_key, policy_document, version, updated_by, jit_lease_id)
                         VALUES ($1, $2, $3, 'knowledge', 'pg-rls-breach-test', '{}'::jsonb, 1, $4, $5)`,
                        [crypto.randomUUID(), DEFAULT_TENANT_ID, DEFAULT_WORKSPACE_ID, U_MCP, LEASE_ID]
                    );
                }),
                (err) => err && err.code === '42501'
            );

            // 5. DB-1 (A2): Cross-tenant or unapproved downgrade via iam_update_tenant_operation_mode MUST FAIL
            await assert.rejects(
                () => pgEnv.withRoleContext('ea_pdp_control_writer', {
                    'app.current_tenant_id': DEFAULT_TENANT_ID,
                    'app.current_actor_id': U_PDP,
                    'app.current_assumed_role': 'pdp-admin',
                }, async (client) => {
                    await client.query(
                        `SELECT iam_update_tenant_operation_mode($1, 'solo', $2, NULL)`,
                        [TENANT_B, U_PDP]
                    );
                }),
                (err) => err && /tenant context mismatch|4-eyes|breakglass/i.test(err.message)
            );

            // 6. DB-2 (A3): iam_demote_standing_admin MUST reject 'breakglass-boundary' escalation
            await assert.rejects(
                () => pgEnv.withRoleContext('ea_pdp_control_writer', {
                    'app.current_tenant_id': DEFAULT_TENANT_ID,
                    'app.current_actor_id': U_PDP,
                    'app.current_assumed_role': 'iam-admin',
                }, async (client) => {
                    await client.query(
                        `SELECT iam_demote_standing_admin($1, $2, 'breakglass-boundary')`,
                        [DEFAULT_TENANT_ID, U_MCP]
                    );
                }),
                (err) => err && /only permits standard-user-boundary or domain-admin-boundary|invalid target boundary/i.test(err.message)
            );

            // 7. DB-3 (A5): ea_app_role MUST NOT be able to UPDATE approval_requests
            await assert.rejects(
                () => pgEnv.withRoleContext('ea_app_role', {
                    'app.current_tenant_id': DEFAULT_TENANT_ID,
                    'app.current_actor_id': U_PDP,
                }, async (client) => {
                    await client.query(`UPDATE approval_requests SET status = 'APPROVED' WHERE tenant_id = $1`, [DEFAULT_TENANT_ID]);
                }),
                (err) => err && err.code === '42501'
            );

            // 8. DB-4 (B1): TEMP table creation MUST be revoked from runtime roles (prevents pg_temp shadowing)
            await assert.rejects(
                () => pgEnv.withRoleContext('ea_pdp_control_writer', {
                    'app.current_tenant_id': DEFAULT_TENANT_ID,
                }, async (client) => {
                    await client.query(`CREATE TEMP TABLE approval_requests (approval_id UUID)`);
                }),
                (err) => err && err.code === '42501'
            );

            // 9. DB-5 (A6 & A7): NULL tenant GUC MUST return 0 rows (fail-closed) & INSERT with breakglass-boundary MUST fail (42501)
            await pgEnv.withRoleContext('ea_app_role', {}, async (client) => {
                const uRes = await client.query(`SELECT user_uuid FROM users`);
                const tRes = await client.query(`SELECT tenant_id FROM tenants`);
                assert.equal(uRes.rowCount, 0, 'users RLS must be fail-closed when app.current_tenant_id is NULL');
                assert.equal(tRes.rowCount, 0, 'tenants RLS must be fail-closed when app.current_tenant_id is NULL');
            });
            await assert.rejects(
                () => pgEnv.withRoleContext('ea_app_role', {
                    'app.current_tenant_id': DEFAULT_TENANT_ID,
                }, async (client) => {
                    await client.query(
                        `INSERT INTO users (user_uuid, tenant_id, email, name, role, permission_boundary)
                         VALUES ($1, $2, 'evil-bg@example.com', 'Evil', 'user', 'breakglass-boundary')`,
                        [crypto.randomUUID(), DEFAULT_TENANT_ID]
                    );
                }),
                (err) => err && err.code === '42501'
            );

            // 10. R2-P0-2: iam_update_user_business_role DEFINER function MUST reject missing assumed_role, cross-tenant GUC, and privileged roles (42501)
            await assert.rejects(
                () => pgEnv.withRoleContext('ea_app_role', {
                    'app.current_tenant_id': DEFAULT_TENANT_ID,
                    'app.current_actor_id': U_PDP,
                    'app.current_assumed_role': 'user',
                }, async (client) => {
                    await client.query(`SELECT iam_update_user_business_role($1::uuid, 1, 'admin')`, [DEFAULT_TENANT_ID]);
                }),
                (err) => err && err.code === '42501'
            );
            await assert.rejects(
                () => pgEnv.withRoleContext('ea_app_role', {
                    'app.current_tenant_id': DEFAULT_TENANT_ID,
                    'app.current_actor_id': U_PDP,
                    'app.current_assumed_role': 'iam-admin',
                }, async (client) => {
                    await client.query(`SELECT iam_update_user_business_role($1::uuid, 1, 'admin')`, [DEFAULT_TENANT_ID]);
                }),
                (err) => err && err.code === '42501'
            );
            await assert.rejects(
                () => pgEnv.withRoleContext('ea_app_role', {
                    'app.current_tenant_id': DEFAULT_TENANT_ID,
                    'app.current_actor_id': U_PDP,
                    'app.current_assumed_role': 'iam-admin',
                }, async (client) => {
                    await client.query(`SELECT iam_update_user_business_role($1::uuid, 1, 'researcher')`, [crypto.randomUUID()]);
                }),
                (err) => err && err.code === '42501'
            );

            // 11. R7-M1: mcp_servers column-scoped SELECT (id, workspace_id) for ea_app_role & ea_pdp_mcp_writer
            await adminPool.query(`
                CREATE TABLE IF NOT EXISTS public.mcp_servers (
                    id SERIAL PRIMARY KEY,
                    name TEXT NOT NULL,
                    endpoint_url TEXT NOT NULL,
                    workspace_id UUID NOT NULL DEFAULT '00000000-0000-4000-8000-000000000101'
                );
                GRANT SELECT (id, workspace_id) ON public.mcp_servers TO ea_app_role;
                GRANT SELECT (id, workspace_id) ON public.mcp_servers TO ea_pdp_mcp_writer;
            `);
            const { rows: [insertedSrv] } = await adminPool.query(
                `INSERT INTO public.mcp_servers (name, endpoint_url, workspace_id) VALUES ('pg-mcp-srv', 'http://localhost:9999', $1) RETURNING id`,
                [DEFAULT_WORKSPACE_ID]
            );
            await pgEnv.withRoleContext('ea_app_role', { 'app.current_tenant_id': DEFAULT_TENANT_ID }, async (client) => {
                const srvRes = await client.query(`SELECT id, workspace_id FROM public.mcp_servers WHERE id = $1`, [insertedSrv.id]);
                assert.equal(srvRes.rowCount, 1);
                assert.equal(String(srvRes.rows[0].workspace_id), DEFAULT_WORKSPACE_ID);
            });
            await assert.rejects(
                () => pgEnv.withRoleContext('ea_app_role', { 'app.current_tenant_id': DEFAULT_TENANT_ID }, async (client) => {
                    await client.query(`SELECT endpoint_url FROM public.mcp_servers WHERE id = $1`, [insertedSrv.id]);
                }),
                (err) => err && err.code === '42501'
            );
        } finally {
            await pgEnv.cleanup();
        }
    });
});
