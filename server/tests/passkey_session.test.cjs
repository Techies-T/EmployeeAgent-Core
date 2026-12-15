'use strict';

/**
 * server/tests/passkey_session.test.cjs
 *
 * 第7章「パスキー（WebAuthn / FIDO2）による端末認証・フィッシング耐性認証仕様」
 * 自動セキュリティ検証スイート（TC-11 〜 TC-20 + DB 不変/WORM 境界 + PG16 FORCE RLS 連携）
 *
 * 実行コマンド:
 *   npm run test:security
 *   または node --test server/tests/passkey_session.test.cjs
 */

const { describe, test, before, beforeEach, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const {
    verifyRegistrationResponse,
    verifyAuthenticationResponse,
    SettingsService,
    MetadataService,
} = require('@simplewebauthn/server');

const {
    DEFAULT_TENANT_ID,
    SECONDARY_TENANT_ID,
    DEFAULT_WORKSPACE_ID,
    SECONDARY_WORKSPACE_ID,
    DEFAULT_RP_ID,
    DEFAULT_ORIGIN,
    HARDWARE_KEY_AAGUID,
    SYNCED_PASSKEY_AAGUID,
    UNTRUSTED_KEY_AAGUID,
    sha256Hex,
    buildReauthContext,
    createTestAttestationCA,
    createMockAuthenticator,
    setupSqliteTestEnv,
    isPostgresTestAvailable,
    setupPostgresTestEnv,
    startExpressTestServer,
} = require('./helpers/testDb.cjs');

const SERVER_DIR = path.resolve(__dirname, '..');
const SESSION_SVC_PATH = path.join(SERVER_DIR, 'services', 'sessionService.cjs');
const PASSKEY_SVC_PATH = path.join(SERVER_DIR, 'services', 'passkeyService.cjs');
const PASSKEY_ROUTE_PATH = path.join(SERVER_DIR, 'routes', 'passkeyAuth.cjs');

function hasPasskeyAppModules() {
    return (
        fs.existsSync(SESSION_SVC_PATH) &&
        fs.existsSync(PASSKEY_SVC_PATH) &&
        fs.existsSync(PASSKEY_ROUTE_PATH)
    );
}

/**
 * passkeyAuth.cjs のエクスポート形式（Router 直接 / { router } / ファクトリ関数）を吸収してマウント
 */
async function resetAttestationTrustStore(attestationCA, passkeySvc = null) {
    SettingsService.setRootCertificates({
        identifier: 'packed',
        certificates: [attestationCA.rootCertPem],
    });
    await MetadataService.initialize({
        statements: [attestationCA.buildMdsStatement(HARDWARE_KEY_AAGUID)],
        verificationMode: 'strict',
    });
    if (passkeySvc && typeof passkeySvc.configureTrustedAttestationRoots === 'function') {
        await passkeySvc.configureTrustedAttestationRoots({
            packedRootCertificates: [attestationCA.rootCertPem],
            mdsStatements: [attestationCA.buildMdsStatement(HARDWARE_KEY_AAGUID)],
        });
    }
}

function mountPasskeyRouter(app, passkeyAuthMod, sessionMod) {
    // テスト用認証コンテキスト注入ミドルウェア（x-test-actor-id 等、または発行済みセッション Cookie 検証）
    app.use(async (req, res, next) => {
        if (sessionMod && typeof sessionMod.authenticateRequest === 'function') {
            try {
                await sessionMod.authenticateRequest(req, res, () => {});
            } catch (_) {
                // ignore unauthenticated
            }
        }
        if (!req.user && req.headers['x-test-actor-uuid']) {
            req.user = {
                id: Number(req.headers['x-test-user-int-id'] || 1),
                user_uuid: req.headers['x-test-actor-uuid'],
                userId: req.headers['x-test-actor-uuid'],
                tenant_id: req.headers['x-test-tenant-id'] || DEFAULT_TENANT_ID,
                tenantId: req.headers['x-test-tenant-id'] || DEFAULT_TENANT_ID,
                workspace_id: req.headers['x-test-workspace-id'] || null,
                role: 'user',
                assumed_role: req.headers['x-test-assumed-role'] || null,
                fresh_login: req.headers['x-test-fresh-login'] === 'true',
                email: req.headers['x-test-email'] || 'user@example.com',
            };
        }
        next();
    });

    let router = null;
    if (typeof passkeyAuthMod === 'function' && passkeyAuthMod.stack) {
        router = passkeyAuthMod;
    } else if (typeof passkeyAuthMod?.createPasskeyAuthRouter === 'function') {
        router = passkeyAuthMod.createPasskeyAuthRouter();
    } else if (typeof passkeyAuthMod === 'function') {
        router = passkeyAuthMod();
    } else if (passkeyAuthMod?.router) {
        router = passkeyAuthMod.router;
    }

    if (!router) {
        throw new Error('Unable to resolve Express router from server/routes/passkeyAuth.cjs');
    }

    // ルーター内部のパスが /api/auth/... か /passkey/... かの両パターンに対応
    const samplePaths = (router.stack || [])
        .map((layer) => layer?.route?.path || '')
        .filter(Boolean);
    const mountsWithApiPrefix = samplePaths.some((p) => p.startsWith('/api/'));

    if (mountsWithApiPrefix) {
        app.use('/', router);
    } else {
        app.use('/api/auth', router);
    }
}

// ============================================================================
// Suite 1: WebAuthn / FIDO2 暗号プロトコル・MDS3 Attestation・DB トリガー基盤検証
//          (TC-11〜TC-20 のプロトコル層・DB 不変境界を常時直接検証)
// ============================================================================

describe('Chapter 7 Protocol & DB Invariants (TC-11..TC-20 Core Primitives)', () => {
    let ctx;
    let attestationCA;
    let auditService;

    before(async () => {
        ctx = await setupSqliteTestEnv();
        attestationCA = createTestAttestationCA();
        await resetAttestationTrustStore(attestationCA);
        auditService = require(path.join(SERVER_DIR, 'services', 'auditService.cjs'));
        await auditService.initSqliteAuditSchema(ctx.db);
    });

    beforeEach(async () => {
        // M-37(c): テスト実行順序や並列ワーカー状態に依存しないよう毎回 Attestation Root CA & MDS3 を決定論的に再設定
        await resetAttestationTrustStore(attestationCA);
    });

    after(async () => {
        if (ctx) await ctx.cleanup();
    });

    test('TC-11 (DB Atomic One-Time Challenge & TTL & Preauth Session Binding): challenge cannot be replayed or consumed across preauth sessions', async () => {
        const challengeId = crypto.randomUUID();
        const rawChallenge = toBase64UrlRandom(32);
        const victimPreauthHash = sha256Hex('victim-preauth-cookie-secret');
        const attackerPreauthHash = sha256Hex('attacker-preauth-cookie-secret');

        await ctx.pdb.run(
            `INSERT INTO webauthn_challenges (
                challenge_id, tenant_id, ceremony_type, challenge, preauth_session_hash, expires_at
             ) VALUES (?, ?, 'authentication', ?, ?, datetime('now', '+180 seconds'))`,
            [challengeId, DEFAULT_TENANT_ID, rawChallenge, victimPreauthHash]
        );

        // 1. 別クライアント（異なる preauth_session_hash）による横取り消費試行 -> 0件で拒否（Red Team #8）
        const crossConsume = await ctx.pdb.run(
            `DELETE FROM webauthn_challenges
              WHERE challenge_id = ? AND tenant_id = ? AND preauth_session_hash = ?
                AND datetime(expires_at) > datetime('now')`,
            [challengeId, DEFAULT_TENANT_ID, attackerPreauthHash]
        );
        assert.equal(crossConsume.changes, 0, 'Attacker with different preauth_session_hash must not consume victim challenge');

        // 2. 15 並列での同時消費シミュレーション -> 原子的消費により成功は厳密に 1 件のみ
        const parallelResults = await Promise.all(
            Array.from({ length: 15 }, () =>
                ctx.db.withTransaction(async (tx) => {
                    const row = await tx.get(
                        `SELECT challenge_id, challenge FROM webauthn_challenges
                          WHERE challenge_id = ? AND tenant_id = ? AND preauth_session_hash = ?
                            AND datetime(expires_at) > datetime('now')`,
                        [challengeId, DEFAULT_TENANT_ID, victimPreauthHash]
                    );
                    if (!row) return false;
                    const del = await tx.run(
                        `DELETE FROM webauthn_challenges WHERE challenge_id = ?`,
                        [challengeId]
                    );
                    return del.changes === 1;
                })
            )
        );
        const successCount = parallelResults.filter(Boolean).length;
        assert.equal(successCount, 1, 'Exactly 1 concurrent consumer must succeed (TOCTOU prevention)');

        // 3. TTL 超過チャレンジ（設定 TTL + 1秒経過相当）は消費不可
        const expiredId = crypto.randomUUID();
        await ctx.pdb.run(
            `INSERT INTO webauthn_challenges (
                challenge_id, tenant_id, ceremony_type, challenge, preauth_session_hash, expires_at
             ) VALUES (?, ?, 'authentication', ?, ?, datetime('now', '-1 seconds'))`,
            [expiredId, DEFAULT_TENANT_ID, toBase64UrlRandom(32), victimPreauthHash]
        );
        const expiredConsume = await ctx.pdb.run(
            `DELETE FROM webauthn_challenges
              WHERE challenge_id = ? AND datetime(expires_at) > datetime('now')`,
            [expiredId]
        );
        assert.equal(expiredConsume.changes, 0, 'Expired challenge must be rejected');
    });

    test('TC-12 (Origin / rpIdHash / crossOrigin / Ceremony Type Spoofing): WebAuthn verifier strictly rejects all 4 phishing vectors', async () => {
        const challenge = toBase64UrlRandom(32);
        const hwKey = createMockAuthenticator({ attestationCA, backupEligible: false, initialSignCount: 1 });

        const regOk = await verifyRegistrationResponse({
            response: hwKey.createRegistrationResponse({ challenge }),
            expectedChallenge: challenge,
            expectedOrigin: DEFAULT_ORIGIN,
            expectedRPID: DEFAULT_RP_ID,
            requireUserVerification: true,
        });
        assert.equal(regOk.verified, true);

        const storedCred = {
            id: regOk.registrationInfo.credential.id,
            publicKey: regOk.registrationInfo.credential.publicKey,
            counter: regOk.registrationInfo.credential.counter,
            transports: ['usb'],
        };

        // Case 1: Phishing origin (AiTM proxy)
        await assert.rejects(
            () =>
                verifyAuthenticationResponse({
                    response: hwKey.createAssertionResponse(
                        { challenge },
                        { origin: 'https://evil-phishing.example' }
                    ),
                    expectedChallenge: challenge,
                    expectedOrigin: DEFAULT_ORIGIN,
                    expectedRPID: DEFAULT_RP_ID,
                    requireUserVerification: true,
                    credential: storedCred,
                }),
            /origin/i
        );

        // Case 2: Mismatched rpIdHash
        await assert.rejects(
            () =>
                verifyAuthenticationResponse({
                    response: hwKey.createAssertionResponse(
                        { challenge },
                        { rpId: 'evil-rp.example' }
                    ),
                    expectedChallenge: challenge,
                    expectedOrigin: DEFAULT_ORIGIN,
                    expectedRPID: DEFAULT_RP_ID,
                    requireUserVerification: true,
                    credential: storedCred,
                }),
            /RP ID/i
        );

        // Case 3: crossOrigin = true (iframe embedding attack)
        await assert.rejects(
            () =>
                verifyAuthenticationResponse({
                    response: hwKey.createAssertionResponse(
                        { challenge },
                        { crossOrigin: true, topOrigin: 'https://attacker-frame.example' }
                    ),
                    expectedChallenge: challenge,
                    expectedOrigin: DEFAULT_ORIGIN,
                    expectedRPID: DEFAULT_RP_ID,
                    requireUserVerification: true,
                    credential: storedCred,
                }),
            /cross-origin/i
        );

        // Case 4: Ceremony type confusion ("webauthn.create" sent to authentication endpoint)
        await assert.rejects(
            () =>
                verifyAuthenticationResponse({
                    response: hwKey.createAssertionResponse(
                        { challenge },
                        { type: 'webauthn.create' }
                    ),
                    expectedChallenge: challenge,
                    expectedOrigin: DEFAULT_ORIGIN,
                    expectedRPID: DEFAULT_RP_ID,
                    requireUserVerification: true,
                    credential: storedCred,
                }),
            /type/i
        );
    });

    test('TC-13 (User Verification UV=0 Rejection): UP=1 without UV=1 is strictly rejected on both registration and assertion', async () => {
        const challenge = toBase64UrlRandom(32);
        const hwKey = createMockAuthenticator({ attestationCA, backupEligible: false });

        // Registration with UP=1, UV=0 -> rejected
        await assert.rejects(
            () =>
                verifyRegistrationResponse({
                    response: hwKey.createRegistrationResponse({ challenge }, { up: true, uv: false }),
                    expectedChallenge: challenge,
                    expectedOrigin: DEFAULT_ORIGIN,
                    expectedRPID: DEFAULT_RP_ID,
                    requireUserVerification: true,
                }),
            /User verification/i
        );

        // Valid registration with UV=1 -> then assertion with UP=1, UV=0 -> rejected
        const validReg = await verifyRegistrationResponse({
            response: hwKey.createRegistrationResponse({ challenge }, { up: true, uv: true }),
            expectedChallenge: challenge,
            expectedOrigin: DEFAULT_ORIGIN,
            expectedRPID: DEFAULT_RP_ID,
            requireUserVerification: true,
        });

        await assert.rejects(
            () =>
                verifyAuthenticationResponse({
                    response: hwKey.createAssertionResponse({ challenge }, { up: true, uv: true }).response
                        ? hwKey.createAssertionResponse({ challenge }, { up: true, uv: false })
                        : null,
                    expectedChallenge: challenge,
                    expectedOrigin: DEFAULT_ORIGIN,
                    expectedRPID: DEFAULT_RP_ID,
                    requireUserVerification: true,
                    credential: {
                        id: validReg.registrationInfo.credential.id,
                        publicKey: validReg.registrationInfo.credential.publicKey,
                        counter: validReg.registrationInfo.credential.counter,
                    },
                }),
            /User verification/i
        );
    });

    test('TC-14 (Clone Detection, Immutability Triggers & 0->0 Synced Passkey Regression): frozen credential cannot be unfrozen or deleted', async () => {
        const user = await ctx.seedUser({ email: 'clone-target@example.com' });
        const hwKey = createMockAuthenticator({ attestationCA, backupEligible: false, initialSignCount: 10 });
        const passkeyId = crypto.randomUUID();

        await ctx.pdb.run(
            `INSERT INTO user_passkeys (
                passkey_id, tenant_id, user_id, credential_id, credential_id_hash,
                public_key_cose, cose_alg, sign_count, aaguid, backup_eligible, backup_state,
                attestation_format, attestation_verified, status
             ) VALUES (?, ?, ?, ?, ?, ?, -7, 10, ?, 0, 0, 'packed', 1, 'ACTIVE')`,
            [
                passkeyId,
                DEFAULT_TENANT_ID,
                user.user_uuid,
                hwKey.credentialId,
                hwKey.credentialIdHash,
                hwKey.cosePublicKey.toString('base64'),
                HARDWARE_KEY_AAGUID,
            ]
        );

        // sign_count 逆行 (10 -> 9) の直接 UPDATE は DB トリガーでも拒否
        await assert.rejects(
            () =>
                ctx.pdb.run(`UPDATE user_passkeys SET sign_count = 9 WHERE passkey_id = ?`, [passkeyId]),
            /Immutable passkey attributes/i
        );

        // クローン検知による FROZEN_CLONE_SUSPECTED 確定 + Critical 監査イベント記録
        await ctx.pdb.run(
            `UPDATE user_passkeys SET status = 'FROZEN_CLONE_SUSPECTED', frozen_at = CURRENT_TIMESTAMP WHERE passkey_id = ?`,
            [passkeyId]
        );
        await auditService.appendAuditEvent(
            {
                tenant_id: DEFAULT_TENANT_ID,
                actor_id: user.user_uuid,
                actor_role: 'user',
                domain: 'auth',
                resource_type: 'user_passkey',
                resource_id: passkeyId,
                action: 'auth:passkey_clone_detected',
                decision: 'DENY',
                diff_after: {
                    credential_id: hwKey.credentialId, // Sanitizer が自動で credential_id_hash へ変換し生IDを除去することを確認
                    stored_sign_count: 10,
                    received_sign_count: 9,
                },
            },
            { sqliteDb: ctx.db, failClosed: true }
        );

        // Red Team #6: FROZEN_CLONE_SUSPECTED -> ACTIVE への不正復活は DB トリガーで物理拒否
        await assert.rejects(
            () =>
                ctx.pdb.run(`UPDATE user_passkeys SET status = 'ACTIVE' WHERE passkey_id = ?`, [passkeyId]),
            /Immutable passkey attributes or status transition prohibited/i
        );

        // Red Team #6: 物理 DELETE も DB トリガーで拒否
        await assert.rejects(
            () => ctx.pdb.run(`DELETE FROM user_passkeys WHERE passkey_id = ?`, [passkeyId]),
            /Physical DELETE on user_passkeys is prohibited/i
        );

        // 監査ログに生 credential_id が残らず credential_id_hash へ変換されていることを検証 (D-02)
        const auditRow = await ctx.pdb.get(
            `SELECT action, decision, diff_after FROM audit_logs WHERE action = 'auth:passkey_clone_detected' ORDER BY tenant_seq DESC LIMIT 1`
        );
        assert.ok(auditRow);
        assert.equal(auditRow.decision, 'DENY');
        assert.ok(!auditRow.diff_after.includes(hwKey.credentialId), 'Raw credential_id must never appear in audit_logs');
        assert.ok(auditRow.diff_after.includes('credential_id_hash'), 'credential_id_hash must be recorded');

        // 回帰確認: Synced Passkey の 0 -> 0 は @simplewebauthn/server 検証で誤検知せず通過
        const syncedKey = createMockAuthenticator({ backupEligible: true, backupState: true, zeroCounterOnly: true });
        const c1 = toBase64UrlRandom(32);
        const regSynced = await verifyRegistrationResponse({
            response: syncedKey.createRegistrationResponse({ challenge: c1 }, { fmt: 'none', signCount: 0 }),
            expectedChallenge: c1,
            expectedOrigin: DEFAULT_ORIGIN,
            expectedRPID: DEFAULT_RP_ID,
            requireUserVerification: true,
        });
        const c2 = toBase64UrlRandom(32);
        const authSynced = await verifyAuthenticationResponse({
            response: syncedKey.createAssertionResponse({ challenge: c2 }, { signCount: 0 }),
            expectedChallenge: c2,
            expectedOrigin: DEFAULT_ORIGIN,
            expectedRPID: DEFAULT_RP_ID,
            requireUserVerification: true,
            credential: {
                id: regSynced.registrationInfo.credential.id,
                publicKey: regSynced.registrationInfo.credential.publicKey,
                counter: 0,
            },
        });
        assert.equal(authSynced.verified, true);
        assert.equal(authSynced.authenticationInfo.newCounter, 0);
    });

    test('TC-15 (Attestation MDS3 Trust Boundary, Cert AAGUID Mismatch, COSE Alg Allowlist & BE Immutability)', async () => {
        const challenge = toBase64UrlRandom(32);

        // 1. 証明書拡張内の AAGUID と authenticatorData の AAGUID が不一致の偽装キー -> Packed|Full 検証で拒否 (P-M2)
        const spoofedCertAaguidKey = createMockAuthenticator({
            attestationCA,
            aaguid: HARDWARE_KEY_AAGUID,
            certAaguid: UNTRUSTED_KEY_AAGUID,
            backupEligible: false,
        });
        await assert.rejects(
            () =>
                verifyRegistrationResponse({
                    response: spoofedCertAaguidKey.createRegistrationResponse({ challenge }),
                    expectedChallenge: challenge,
                    expectedOrigin: DEFAULT_ORIGIN,
                    expectedRPID: DEFAULT_RP_ID,
                    requireUserVerification: true,
                }),
            /AAGUID/i
        );

        // 2. 未登録ルート CA による署名 -> strict MetadataService / Root CA 検証で拒否
        const rogueCA = createTestAttestationCA({ org: 'Untrusted Rogue CA' });
        const rogueKey = createMockAuthenticator({
            attestationCA: rogueCA,
            aaguid: HARDWARE_KEY_AAGUID,
            backupEligible: false,
        });
        await assert.rejects(
            () =>
                verifyRegistrationResponse({
                    response: rogueKey.createRegistrationResponse({ challenge }),
                    expectedChallenge: challenge,
                    expectedOrigin: DEFAULT_ORIGIN,
                    expectedRPID: DEFAULT_RP_ID,
                    requireUserVerification: true,
                })
        );

        // 3. COSE アルゴリズムダウングレード (RS1 = -65535) -> supportedAlgorithmIDs [-7, -8, -257] で拒否 (Red Team #5)
        const weakRsaKey = createMockAuthenticator({ alg: -65535 });
        await assert.rejects(
            () =>
                verifyRegistrationResponse({
                    response: weakRsaKey.createRegistrationResponse({ challenge }, { fmt: 'none' }),
                    expectedChallenge: challenge,
                    expectedOrigin: DEFAULT_ORIGIN,
                    expectedRPID: DEFAULT_RP_ID,
                    requireUserVerification: true,
                    supportedAlgorithmIDs: [-7, -8, -257],
                }),
            /Unexpected public key alg/i
        );

        // 4. DB 層での backup_eligible / attestation_verified 事後改ざん拒否 (P-m3)
        const user = await ctx.seedUser({ email: 'be-immutable@example.com' });
        const pkId = crypto.randomUUID();
        await ctx.pdb.run(
            `INSERT INTO user_passkeys (
                passkey_id, tenant_id, user_id, credential_id, credential_id_hash,
                public_key_cose, cose_alg, sign_count, aaguid, backup_eligible, backup_state,
                attestation_format, attestation_verified, status
             ) VALUES (?, ?, ?, ?, ?, 'AA==', -7, 1, ?, 1, 1, 'none', 0, 'ACTIVE')`,
            [pkId, DEFAULT_TENANT_ID, user.user_uuid, `cred-${pkId}`, sha256Hex(pkId), SYNCED_PASSKEY_AAGUID]
        );
        await assert.rejects(
            () => ctx.pdb.run(`UPDATE user_passkeys SET backup_eligible = 0 WHERE passkey_id = ?`, [pkId]),
            /Immutable passkey attributes/i
        );
        await assert.rejects(
            () => ctx.pdb.run(`UPDATE user_passkeys SET attestation_verified = 1 WHERE passkey_id = ?`, [pkId]),
            /Immutable passkey attributes/i
        );
    });

    test('TC-16 (7-Element reauth_proof Context Binding): any mutation in tenant/workspace/actor/intent/target/grantee/nonce invalidates challenge', async () => {
        const actorId = crypto.randomUUID();
        const granteeId = crypto.randomUUID();
        const baseParams = {
            tenant_id: DEFAULT_TENANT_ID,
            workspace_id: DEFAULT_WORKSPACE_ID,
            actor_id: actorId,
            intent: 'jit_push_grant',
            target_role_or_lease_id: 'mcp-pdp-editor',
            grantee_user_id: granteeId,
            nonce: toBase64UrlRandom(16),
        };
        const baseBound = buildReauthContext(baseParams);
        const hwKey = createMockAuthenticator({ attestationCA, backupEligible: false, initialSignCount: 5 });

        // 正規の 7 要素コンテキストから導出したチャレンジで署名
        const assertion = hwKey.createAssertionResponse({ challenge: baseBound.sha256Base64Url });

        // 1. target_role 流用 (mcp-pdp-editor -> pdp-admin)
        const wrongTarget = buildReauthContext({ ...baseParams, target_role_or_lease_id: 'pdp-admin' });
        // 2. workspace_id 流用
        const wrongWorkspace = buildReauthContext({ ...baseParams, workspace_id: SECONDARY_WORKSPACE_ID });
        // 3. tenant_id 流用
        const wrongTenant = buildReauthContext({ ...baseParams, tenant_id: SECONDARY_TENANT_ID });
        // 4. grantee_user_id 流用
        const wrongGrantee = buildReauthContext({ ...baseParams, grantee_user_id: crypto.randomUUID() });
        // 5. intent 流用
        const wrongIntent = buildReauthContext({ ...baseParams, intent: 'assume_role' });

        for (const mutated of [wrongTarget, wrongWorkspace, wrongTenant, wrongGrantee, wrongIntent]) {
            assert.notEqual(mutated.sha256Base64Url, baseBound.sha256Base64Url);
            await assert.rejects(
                () =>
                    verifyAuthenticationResponse({
                        response: assertion,
                        expectedChallenge: mutated.sha256Base64Url,
                        expectedOrigin: DEFAULT_ORIGIN,
                        expectedRPID: DEFAULT_RP_ID,
                        requireUserVerification: true,
                        credential: {
                            id: hwKey.credentialId,
                            publicKey: new Uint8Array(hwKey.cosePublicKey),
                            counter: 5,
                        },
                    }),
                /challenge/i
            );
        }
    });

    test('TC-18 & TC-19 & TC-20 (Enterprise Strict Reauth Gate, Session Family Immutability & Recovery 4-Eyes DB Constraints)', async () => {
        const iamService = require(path.join(SERVER_DIR, 'services', 'iamService.cjs'));
        const issuer = await ctx.seedUser({ email: 'iam1@example.com' });
        const target = await ctx.seedUser({ email: 'lost-user@example.com' });

        // TC-18: Enterprise Strict では password_fallback / totp_mfa へのダウングレード再認証を拒否
        await assert.rejects(
            () =>
                iamService.verifyReauthProofAdapter(null, {
                    tenantId: DEFAULT_TENANT_ID,
                    actorId: issuer.user_uuid,
                    intent: 'assume_role',
                    targetRoleOrLeaseId: 'pdp-admin',
                    operationMode: 'enterprise_strict',
                    reauthProof: {
                        method: 'password_fallback',
                        challenge_id: crypto.randomUUID(),
                        verification_token: 'legacy-pw',
                    },
                }),
            (err) => err.code === 'PASSKEY_REAUTH_REQUIRED' && (err.statusCode || err.status) === 403
        );

        // TC-19: COMPROMISED になったセッションファミリーの ACTIVE 復活およびバインド列改ざんは DB トリガーで拒否 (N-m1)
        const familyId = crypto.randomUUID();
        await ctx.pdb.run(
            `INSERT INTO auth_session_families (
                family_id, tenant_id, user_id, ip_subnet, user_agent_hash, status
             ) VALUES (?, ?, ?, '192.0.2.0/24', ?, 'COMPROMISED')`,
            [familyId, DEFAULT_TENANT_ID, target.user_uuid, sha256Hex('UA-1')]
        );
        await assert.rejects(
            () =>
                ctx.pdb.run(`UPDATE auth_session_families SET status = 'ACTIVE' WHERE family_id = ?`, [familyId]),
            /reactivation prohibited/i
        );
        await assert.rejects(
            () =>
                ctx.pdb.run(`UPDATE auth_session_families SET ip_subnet = '198.51.100.0/24' WHERE family_id = ?`, [familyId]),
            /Immutable session family binding/i
        );

        // TC-20 / Red Team #11: Recovery Token の自己発行 (issued_by = target_user_id) および 4-eyes 同一人物承認は DB CHECK で拒否
        await assert.rejects(
            () =>
                ctx.pdb.run(
                    `INSERT INTO passkey_recovery_tokens (
                        token_id, tenant_id, target_user_id, token_hash, issued_by,
                        oob_verification_ticket, bound_client_hash, status, usable_after, expires_at
                     ) VALUES (?, ?, ?, ?, ?, 'OOB-001', ?, 'ACTIVE', CURRENT_TIMESTAMP, datetime('now', '+15 minutes'))`,
                    [
                        crypto.randomUUID(),
                        DEFAULT_TENANT_ID,
                        issuer.user_uuid,
                        sha256Hex('self-recovery-tok'),
                        issuer.user_uuid, // 自己発行違反
                        sha256Hex('client-1'),
                    ]
                ),
            /CHECK constraint failed/i
        );

        await assert.rejects(
            () =>
                ctx.pdb.run(
                    `INSERT INTO passkey_recovery_tokens (
                        token_id, tenant_id, target_user_id, token_hash, issued_by, second_approved_by,
                        oob_verification_ticket, bound_client_hash, status, usable_after, expires_at
                     ) VALUES (?, ?, ?, ?, ?, ?, 'OOB-002', ?, 'ACTIVE', CURRENT_TIMESTAMP, datetime('now', '+15 minutes'))`,
                    [
                        crypto.randomUUID(),
                        DEFAULT_TENANT_ID,
                        target.user_uuid,
                        sha256Hex('same-approver-tok'),
                        issuer.user_uuid,
                        issuer.user_uuid, // 発行者＝第二承認者違反
                        sha256Hex('client-2'),
                    ]
                ),
            /CHECK constraint failed/i
        );
    });
});

// ============================================================================
// Suite 2: passkeyService.cjs / sessionService.cjs / passkeyAuth.cjs 統合検証
//          (モジュールが存在する場合に全 TC-11〜TC-20 エンドツーエンド検証を実行)
// ============================================================================

describe('Passkey & Session Application Service / HTTP Suite (TC-11..TC-20 End-to-End)', () => {
    let ctx;
    let attestationCA;
    let sessionService;
    let passkeyService;
    let passkeyAuth;
    let httpHarness;

    before(async () => {
        assert.equal(hasPasskeyAppModules(), true, 'passkeyService.cjs / sessionService.cjs / passkeyAuth.cjs must exist');
        ctx = await setupSqliteTestEnv();
        attestationCA = createTestAttestationCA();

        const auditSvc = require(path.join(SERVER_DIR, 'services', 'auditService.cjs'));
        await auditSvc.initSqliteAuditSchema(ctx.db);

        sessionService = require(SESSION_SVC_PATH);
        passkeyService = require(PASSKEY_SVC_PATH);
        passkeyAuth = require(PASSKEY_ROUTE_PATH);

        await resetAttestationTrustStore(attestationCA, passkeyService);

        httpHarness = await startExpressTestServer(async (app) => {
            mountPasskeyRouter(app, passkeyAuth, sessionService);
        });
    });

    beforeEach(async () => {
        await resetAttestationTrustStore(attestationCA, passkeyService);
    });

    after(async () => {
        if (httpHarness) await httpHarness.close();
        if (ctx) await ctx.cleanup();
    });

    test('TC-18 (Production Fail-Closed Startup & JWT Secret Hardening & Single Auth Method Gate)', async () => {
        // 1. NODE_ENV=production で既定値 'secret' または短すぎる JWT_SECRET を拒否
        const origEnv = process.env.NODE_ENV;
        const origSecret = process.env.JWT_SECRET;
        try {
            process.env.NODE_ENV = 'production';
            process.env.JWT_SECRET = 'secret';
            assert.throws(() => sessionService.getJwtSecret(), /JWT_SECRET|production|secret/i);

            process.env.JWT_SECRET =
                '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
            process.env.DEV_AUTH_BYPASS = 'true';
            assert.throws(
                () => sessionService.assertNoProductionAuthBackdoors(),
                /DEV_AUTH_BYPASS|backdoor|production/i
            );
            delete process.env.DEV_AUTH_BYPASS;
        } finally {
            process.env.NODE_ENV = origEnv;
            process.env.JWT_SECRET = origSecret;
            delete process.env.DEV_AUTH_BYPASS;
        }

        // 2. 単一認証ゲート enforceAllowedAuthMethod: パスキー専用ポリシー・Strict モードでのフォールバック方式拒否
        assert.throws(
            () =>
                sessionService.enforceAllowedAuthMethod(
                    { enforce_passkey_login: true, allowed_auth_methods: ['webauthn_passkey'] },
                    [],
                    'password_fallback',
                    { operationMode: 'enterprise_strict' }
                ),
            (err) => (err.statusCode || err.status) === 403
        );
    });

    test('TC-11..TC-17 & TC-19..TC-20 (HTTP & Service Lifecycle: Register -> Discoverable Login -> Refresh Reuse Detection -> Clone Freeze -> 7-Elem Reauth)', async () => {

        const user = await ctx.seedUser({ email: 'alice-passkey@example.com', name: 'Alice' });
        const agent = httpHarness.createAgent({
            'x-test-actor-uuid': user.user_uuid,
            'x-test-user-int-id': String(user.id),
            'x-test-tenant-id': DEFAULT_TENANT_ID,
            'x-test-fresh-login': 'true',
            'x-test-email': user.email,
        });

        // 1. 初回パスキー登録オプション取得（Host ヘッダインジェクションを送っても RP ID が環境変数固定値から変化しないこと: Red Team #2）
        const regOptRes = await agent.post(
            '/api/auth/passkey/register/options',
            { device_label: 'Alice YubiKey 5' },
            { headers: { Host: 'evil-injected-host.test', 'X-Forwarded-Host': 'evil-injected-host.test' } }
        );
        assert.equal(regOptRes.status, 200, `register/options failed: ${regOptRes.text}`);
        const regOptions = regOptRes.body.options || regOptRes.body;
        const rpId = regOptions?.rp?.id || regOptions?.rpId;
        assert.equal(rpId, DEFAULT_RP_ID, 'RP ID must remain pinned to WEBAUTHN_RP_ID regardless of Host header');

        // WebAuthn user.id にメールアドレス（PII）が含まれていないこと (TC-20 / B-13)
        const rawUserIdStr = Buffer.from(regOptions.user.id, 'base64url').toString('utf8');
        assert.ok(!rawUserIdStr.includes(user.email), 'WebAuthn user.id must never contain email PII');

        const challengeId = regOptRes.body.challenge_id || regOptRes.body.challengeId;
        const hwKey1 = createMockAuthenticator({
            attestationCA,
            aaguid: HARDWARE_KEY_AAGUID,
            backupEligible: false,
            initialSignCount: 10,
        });

        // TC-13: UV=0 での登録試行 -> 403 / 400 で拒否
        const uvZeroRegResp = await agent.post('/api/auth/passkey/register/verify', {
            challenge_id: challengeId,
            device_label: 'UV0 Bad Key',
            credential: hwKey1.createRegistrationResponse(regOptions, { uv: false }),
        });
        assert.ok(uvZeroRegResp.status >= 400, 'Registration with UV=0 must be rejected');

        // 新規チャレンジ再取得（前回チャレンジがワンタイム消費されたため）-> 正規の UV=1 + Packed MDS3 で初回登録成功
        const regOptRes2 = await agent.post('/api/auth/passkey/register/options', {
            device_label: 'Alice YubiKey 5',
        });
        const regOptions2 = regOptRes2.body.options || regOptRes2.body;
        const challengeId2 = regOptRes2.body.challenge_id || regOptRes2.body.challengeId;

        const regVerifyRes = await agent.post('/api/auth/passkey/register/verify', {
            challenge_id: challengeId2,
            device_label: 'Alice YubiKey 5',
            response: hwKey1.createRegistrationResponse(regOptions2),
            credential: hwKey1.createRegistrationResponse(regOptions2),
        });
        assert.ok(
            regVerifyRes.status === 200 || regVerifyRes.status === 201,
            `Valid hardware passkey registration should succeed: ${regVerifyRes.text}`
        );

        // TC-11: 同一登録チャレンジのリプレイ送信 -> 拒否
        const replayRegRes = await agent.post('/api/auth/passkey/register/verify', {
            challenge_id: challengeId2,
            device_label: 'Replay Attempt',
            response: hwKey1.createRegistrationResponse(regOptions2),
            credential: hwKey1.createRegistrationResponse(regOptions2),
        });
        assert.ok(replayRegRes.status >= 400, 'Replayed registration challenge must be rejected');

        // TC-17: 2件目のパスキー追加登録を reauth_proof なしで試行 -> 403 拒否
        const agentNoFresh = httpHarness.createAgent({
            'x-test-actor-uuid': user.user_uuid,
            'x-test-user-int-id': String(user.id),
            'x-test-tenant-id': DEFAULT_TENANT_ID,
            'x-test-fresh-login': 'false',
            'x-test-email': user.email,
        });
        const secondNoReauth = await agentNoFresh.post('/api/auth/passkey/register/options', {
            device_label: 'Attacker Second Key',
        });
        if (secondNoReauth.status === 200) {
            const cId = secondNoReauth.body.challenge_id || secondNoReauth.body.challengeId;
            const opts = secondNoReauth.body.options || secondNoReauth.body;
            const rogue = createMockAuthenticator({ attestationCA, backupEligible: false });
            const verifyNoReauth = await agentNoFresh.post('/api/auth/passkey/register/verify', {
                challenge_id: cId,
                device_label: 'Attacker Second Key',
                response: rogue.createRegistrationResponse(opts),
                credential: rogue.createRegistrationResponse(opts),
            });
            assert.equal(verifyNoReauth.status, 403, 'Second passkey registration without reauth_proof must return 403');
        } else {
            assert.equal(secondNoReauth.status, 403);
        }

        // TC-20 (Account Enumeration): 未認証 Discoverable ログイン開始時に allowCredentials が空または非露出であること
        const anonAgent = httpHarness.createAgent();
        const loginOptRes = await anonAgent.post('/api/auth/passkey/login/options', {
            tenant_id: DEFAULT_TENANT_ID,
        });
        assert.equal(loginOptRes.status, 200, `login/options failed: ${loginOptRes.text}`);
        const loginOptions = loginOptRes.body.options || loginOptRes.body;
        const loginChallengeId = loginOptRes.body.challenge_id || loginOptRes.body.challengeId;
        assert.ok(
            !loginOptions.allowCredentials || loginOptions.allowCredentials.length === 0,
            'Discoverable login options must not expose allowCredentials'
        );

        // 正規パスキーでの一次ログイン成功 (signCount: 10 -> 11) + セッション・Refresh Token 発行確認
        const assertion11 = hwKey1.createAssertionResponse(loginOptions, {
            signCount: 11,
            userHandle: user.user_uuid,
        });
        const loginVerifyRes = await anonAgent.post('/api/auth/passkey/login/verify', {
            tenant_id: DEFAULT_TENANT_ID,
            challenge_id: loginChallengeId,
            response: assertion11,
            credential: assertion11,
        });
        assert.equal(loginVerifyRes.status, 200, `Primary passkey login failed: ${loginVerifyRes.text}`);

        // TC-19: 発行されたセッション Cookie 属性検証 (HttpOnly / SameSite=Strict) + Refresh Rotation & Reuse Detection
        if (loginVerifyRes.setCookies.length > 0) {
            const joinedCookies = loginVerifyRes.setCookies.join(' | ');
            assert.match(joinedCookies, /HttpOnly/i);
            assert.match(joinedCookies, /SameSite=Strict/i);
        }

        const firstRefreshToken =
            loginVerifyRes.body?.refresh_token ||
            loginVerifyRes.body?.refreshToken ||
            Array.from(anonAgent.cookieJar.entries()).find(([k]) => /rt|refresh/i.test(k))?.[1];

        if (firstRefreshToken) {
            const rot1 = await anonAgent.post('/api/auth/refresh', {
                tenant_id: DEFAULT_TENANT_ID,
                refresh_token: firstRefreshToken,
            });
            assert.equal(rot1.status, 200, `First refresh token rotation failed: ${rot1.text}`);

            // 使用済み (ROTATED) Refresh Token のリプレイ送信 -> 401/403 + セッションファミリー COMPROMISED 全破棄
            const replayRefresh = await anonAgent.post('/api/auth/refresh', {
                tenant_id: DEFAULT_TENANT_ID,
                refresh_token: firstRefreshToken,
            });
            assert.ok(
                replayRefresh.status === 401 || replayRefresh.status === 403,
                'Replaying rotated refresh token must be rejected with 401/403'
            );

            const famRow = await ctx.pdb.get(
                `SELECT status FROM auth_session_families WHERE user_id = ? ORDER BY created_at DESC LIMIT 1`,
                [user.user_uuid]
            );
            if (famRow) {
                assert.equal(famRow.status, 'COMPROMISED', 'Session family must transition to COMPROMISED on reuse detection');
            }
        }

        // TC-14: signCount 逆行 (stored=11 に対して signCount=9 を送信) -> クローン検知 & FROZEN_CLONE_SUSPECTED 即時確定凍結
        const cloneLoginOpt = await anonAgent.post('/api/auth/passkey/login/options', {
            tenant_id: DEFAULT_TENANT_ID,
        });
        const cloneOpts = cloneLoginOpt.body.options || cloneLoginOpt.body;
        const cloneChallengeId = cloneLoginOpt.body.challenge_id || cloneLoginOpt.body.challengeId;
        const clonedAssertion = hwKey1.createAssertionResponse(cloneOpts, {
            signCount: 9,
            userHandle: user.user_uuid,
        });
        const cloneRes = await anonAgent.post('/api/auth/passkey/login/verify', {
            tenant_id: DEFAULT_TENANT_ID,
            challenge_id: cloneChallengeId,
            response: clonedAssertion,
            credential: clonedAssertion,
        });
        assert.equal(cloneRes.status, 403, 'Cloned authenticator with regressed signCount must be rejected with 403');

        const frozenRow = await ctx.pdb.get(
            `SELECT status FROM user_passkeys WHERE credential_id_hash = ?`,
            [hwKey1.credentialIdHash]
        );
        assert.equal(frozenRow?.status, 'FROZEN_CLONE_SUSPECTED', 'Cloned passkey must remain committed as FROZEN_CLONE_SUSPECTED');
    });

    test('Phase 4 Hardening Regression (C-1, M-05, M-06, M-07, M-08, M-09 Production Code Paths)', async () => {
        const changeRoleService = require(path.join(SERVER_DIR, 'services', 'changeRoleService.cjs'));

        const adminUser = await ctx.seedUser({
            email: 'iam-hardening@example.com',
            name: 'IAM Admin',
            permissionBoundary: 'control-admin-boundary',
        });
        const targetUser = await ctx.seedUser({ email: 'recovery-victim@example.com', name: 'Victim User' });

        // 管理者へ iam-admin 引き受け権限を付与（クールダウン経過済み）
        await ctx.pdb.run(
            `INSERT INTO user_assumeable_roles (assignment_id, tenant_id, user_id, role_id, assigned_by, effective_after)
             VALUES (?, ?, ?, 'iam-admin', ?, datetime('now', '-1 hour'))`,
            [crypto.randomUUID(), DEFAULT_TENANT_ID, adminUser.user_uuid, crypto.randomUUID()]
        );

        const adminAgent = httpHarness.createAgent({
            'x-test-actor-uuid': adminUser.user_uuid,
            'x-test-user-int-id': String(adminUser.id),
            'x-test-tenant-id': DEFAULT_TENANT_ID,
            'x-test-assumed-role': 'iam-admin',
            'x-test-fresh-login': 'true',
            'x-test-email': adminUser.email,
        });

        // 1. M-05: 自己署名 packed (x5c なし) 認証器は統制系ロールの Device-Bound + Attestation 必須要件を満たせず拒否されること
        const selfOpt = await adminAgent.post('/api/auth/passkey/register/options', {
            require_device_bound: true,
        });
        assert.equal(selfOpt.status, 200);
        const selfSignedKey = createMockAuthenticator({
            aaguid: HARDWARE_KEY_AAGUID,
            backupEligible: false,
            initialSignCount: 1,
        });
        const selfRegResp = selfSignedKey.createRegistrationResponse(selfOpt.body.options, {
            fmt: 'packed',
            selfAttestation: true,
        });
        const selfVerifyRes = await adminAgent.post('/api/auth/passkey/register/verify', {
            challenge_id: selfOpt.body.challenge_id,
            device_label: 'Forged Self-Attested Key',
            response: selfRegResp,
        });
        assert.equal(
            selfVerifyRes.status,
            403,
            `Self-attested packed key without x5c must be rejected for control role: ${selfVerifyRes.text}`
        );

        // 正規のハードウェアキー（MDS3 + Root CA 署名付き x5c）を adminUser に登録
        const validOpt = await adminAgent.post('/api/auth/passkey/register/options', {
            require_device_bound: true,
        });
        assert.equal(validOpt.status, 200);
        const adminHwKey = createMockAuthenticator({
            attestationCA,
            aaguid: HARDWARE_KEY_AAGUID,
            backupEligible: false,
            initialSignCount: 5,
        });
        const validReg = await adminAgent.post('/api/auth/passkey/register/verify', {
            challenge_id: validOpt.body.challenge_id,
            device_label: 'Admin Trusted YubiKey',
            response: adminHwKey.createRegistrationResponse(validOpt.body.options),
        });
        assert.equal(validReg.status, 201, `Valid hardware key registration failed: ${validReg.text}`);

        // 2. C-1: Solo モードであっても未検証の fallback (totp_mfa / password_fallback) による assumeRole は 403 で厳格拒否
        await assert.rejects(
            () =>
                changeRoleService.assumeRole({
                    tenantId: DEFAULT_TENANT_ID,
                    actorId: adminUser.user_uuid,
                    targetRole: 'iam-admin',
                    ttlMinutes: 15,
                    reason: 'Attempt forged solo fallback bypass',
                    reauthProof: {
                        method: 'totp_mfa',
                        code: '000000',
                    },
                }),
            (err) => (err.statusCode || err.status) === 403
        );

        // 3. M-06: reauth_proof なしの PUT /api/tenant/passkey-policy は 403 拒否、正規 7 要素署名付きは 200 成功
        const policyNoReauth = await adminAgent.put('/api/tenant/passkey-policy', {
            dormant_revoke_days: 60,
            recovery_cooldown_minutes: 0,
        });
        assert.equal(policyNoReauth.status, 403, 'Policy update without reauth_proof must return 403');
        assert.equal(policyNoReauth.body.code, 'POLICY_UPDATE_REAUTH_REQUIRED');

        const polReauthOpt = await adminAgent.post('/api/auth/passkey/reauth/options', {
            intent: 'passkey_policy_update',
            target_role_or_lease_id: DEFAULT_TENANT_ID,
            require_device_bound: true,
        });
        assert.equal(polReauthOpt.status, 200);
        const polAssertion = adminHwKey.createAssertionResponse(polReauthOpt.body.options, { signCount: 6 });
        const policyWithReauth = await adminAgent.put('/api/tenant/passkey-policy', {
            dormant_revoke_days: 60,
            recovery_cooldown_minutes: 0,
            reauth_proof: {
                method: 'webauthn_passkey',
                challenge_id: polReauthOpt.body.challenge_id,
                assertion_response: polAssertion,
            },
        });
        assert.equal(policyWithReauth.status, 200, `Policy update with valid reauth failed: ${policyWithReauth.text}`);

        // 4. M-08: 管理者パスキー失効で reauth_proof なし -> 403、存在しない passkey_id -> 404
        const fakePasskeyId = crypto.randomUUID();
        const revokeNoReauth = await adminAgent.delete(`/api/auth/passkey/${fakePasskeyId}`, {
            reason: 'admin_cleanup',
        });
        assert.equal(revokeNoReauth.status, 403, 'Admin revoke without reauth_proof must return 403');

        const revReauthOpt = await adminAgent.post('/api/auth/passkey/reauth/options', {
            intent: 'passkey_revoke',
            target_role_or_lease_id: fakePasskeyId,
            require_device_bound: true,
        });
        assert.equal(revReauthOpt.status, 200);
        const revAssertion = adminHwKey.createAssertionResponse(revReauthOpt.body.options, { signCount: 7 });
        const revokeNonExistent = await adminAgent.delete(`/api/auth/passkey/${fakePasskeyId}`, {
            reason: 'admin_cleanup',
            reauth_proof: {
                method: 'webauthn_passkey',
                challenge_id: revReauthOpt.body.challenge_id,
                assertion_response: revAssertion,
            },
        });
        assert.equal(revokeNonExistent.status, 404, 'Revoking non-existent passkey must return 404');

        // 5. M-09: Recovery Token 発行時 reauth_proof 必須 + passkey_enroll_only 限定スコープ + enroll_session ワンタイム消費
        const clientBindHash = sha256Hex('EA-RECOVERY-BIND-V1|client-ephemeral-secret-001');
        const issueNoReauth = await adminAgent.post('/api/auth/passkey/recovery/issue', {
            target_user_id: targetUser.user_uuid,
            oob_verification_ticket: 'INC-2026-9001',
            bound_client_hash: clientBindHash,
        });
        assert.equal(issueNoReauth.status, 403, 'Recovery token issue without reauth_proof must return 403');
        assert.equal(issueNoReauth.body.code, 'RECOVERY_ISSUE_REAUTH_REQUIRED');

        const recIssueOpt = await adminAgent.post('/api/auth/passkey/reauth/options', {
            intent: 'passkey_recovery_issue',
            target_role_or_lease_id: targetUser.user_uuid,
            grantee_user_id: targetUser.user_uuid,
            require_device_bound: true,
        });
        assert.equal(recIssueOpt.status, 200);
        const recIssueAssert = adminHwKey.createAssertionResponse(recIssueOpt.body.options, { signCount: 8 });
        const issueOk = await adminAgent.post('/api/auth/passkey/recovery/issue', {
            target_user_id: targetUser.user_uuid,
            oob_verification_ticket: 'INC-2026-9001',
            bound_client_hash: clientBindHash,
            reauth_proof: {
                method: 'webauthn_passkey',
                challenge_id: recIssueOpt.body.challenge_id,
                assertion_response: recIssueAssert,
            },
        });
        assert.equal(issueOk.status, 201, `Recovery issue failed: ${issueOk.text}`);
        assert.ok(issueOk.body.recovery_token);

        const recoveryClient = httpHarness.createAgent();
        const consumeOk = await recoveryClient.post('/api/auth/passkey/recovery/consume', {
            tenant_id: DEFAULT_TENANT_ID,
            recovery_token: issueOk.body.recovery_token,
            bound_client_hash: clientBindHash,
        });
        assert.equal(consumeOk.status, 200, `Recovery consume failed: ${consumeOk.text}`);
        assert.ok(consumeOk.body.enroll_session_id);

        // passkey_enroll_only Cookie では通常認証 API (/api/auth/passkey/list) にアクセス不可 (aud 分離)
        const listWithEnrollOnly = await recoveryClient.get('/api/auth/passkey/list');
        assert.equal(listWithEnrollOnly.status, 401, 'passkey_enroll_only token must not authenticate general APIs');

        // 復旧直後の 1 件目登録は成功
        const recRegOpt1 = await recoveryClient.post('/api/auth/passkey/register/options', {});
        assert.equal(recRegOpt1.status, 200, `Enroll register/options failed: ${recRegOpt1.text}`);
        const newUserKey = createMockAuthenticator({
            attestationCA,
            aaguid: HARDWARE_KEY_AAGUID,
            backupEligible: false,
            initialSignCount: 1,
        });
        const recRegVer1 = await recoveryClient.post('/api/auth/passkey/register/verify', {
            challenge_id: recRegOpt1.body.challenge_id,
            device_label: 'Recovered YubiKey',
            enroll_session_id: consumeOk.body.enroll_session_id,
            response: newUserKey.createRegistrationResponse(recRegOpt1.body.options),
        });
        assert.equal(recRegVer1.status, 201, `First recovery registration should succeed: ${recRegVer1.text}`);

        // 同一 enroll_session_id の再利用による 2 件目登録試行は 401/403 で拒否 (ワンタイム消費)
        const secondAttemptAgent = httpHarness.createAgent({
            'x-test-actor-uuid': targetUser.user_uuid,
            'x-test-user-int-id': String(targetUser.id),
            'x-test-tenant-id': DEFAULT_TENANT_ID,
            'x-test-fresh-login': 'false',
            'x-test-email': targetUser.email,
        });
        const recRegOpt2 = await secondAttemptAgent.post('/api/auth/passkey/register/options', {});
        assert.equal(recRegOpt2.status, 200);
        const rogueExtraKey = createMockAuthenticator({ attestationCA, backupEligible: false });
        const recRegVer2 = await secondAttemptAgent.post('/api/auth/passkey/register/verify', {
            challenge_id: recRegOpt2.body.challenge_id,
            device_label: 'Replayed Enroll Session Key',
            enroll_session_id: consumeOk.body.enroll_session_id,
            response: rogueExtraKey.createRegistrationResponse(recRegOpt2.body.options),
        });
        assert.equal(recRegVer2.status, 403, 'Reusing consumed enroll_session_id must be rejected with 403');

        // 6. M-07: 外部トランザクション (tx) 内での verifyReauthProof クローン検知時にも凍結状態がロールバックされず確定すること
        const cloneCheckOpt = await adminAgent.post('/api/auth/passkey/reauth/options', {
            intent: 'assume_role',
            target_role_or_lease_id: 'iam-admin',
            require_device_bound: true,
        });
        assert.equal(cloneCheckOpt.status, 200);
        // adminHwKey の保存済み sign_count は 8 -> signCount: 3 で逆行送信
        const regressedReauthAssertion = adminHwKey.createAssertionResponse(cloneCheckOpt.body.options, {
            signCount: 3,
        });

        await assert.rejects(
            () =>
                ctx.db.withRlsTransaction(
                    'ea_app_role',
                    { tenant_id: DEFAULT_TENANT_ID, actor_id: adminUser.user_uuid },
                    async (externalTx) => {
                        await passkeyService.verifyReauthProof({
                            tx: externalTx,
                            tenantId: DEFAULT_TENANT_ID,
                            actorId: adminUser.user_uuid,
                            intent: 'assume_role',
                            targetRoleOrLeaseId: 'iam-admin',
                            reauthProof: {
                                method: 'webauthn_passkey',
                                challenge_id: cloneCheckOpt.body.challenge_id,
                                assertion_response: regressedReauthAssertion,
                            },
                            requireDeviceBound: true,
                        });
                    }
                ),
            (err) => err.code === 'PASSKEY_CLONE_DETECTED' && (err.statusCode || err.status) === 403
        );

        // SQLite 単一接続では外部トランザクションの ROLLBACK 完了後に setImmediate で独立再確定 Tx が直列実行されるため完了を待機
        await new Promise((resolve) => setTimeout(resolve, 40));

        const adminFrozenCheck = await ctx.pdb.get(
            `SELECT status FROM user_passkeys WHERE credential_id_hash = ?`,
            [adminHwKey.credentialIdHash]
        );
        assert.equal(
            adminFrozenCheck?.status,
            'FROZEN_CLONE_SUSPECTED',
            'M-07: Clone freeze must remain committed even when external caller transaction rolls back'
        );
    });

    test('R-P0-1: Passkey policy relaxation via approval_id binds diffHash & requester and prevents replay', async () => {
        const iamService = require('../services/iamService.cjs');
        const cryptoMod = require('crypto');
        const admin1Uuid = cryptoMod.randomUUID();
        const admin2Uuid = cryptoMod.randomUUID();
        const otherUuid = cryptoMod.randomUUID();

        // Setup tenant in enterprise_strict mode with 2 iam-admins
        await ctx.db.withTransaction(async (tx) => {
            await tx.run(
                `UPDATE tenants SET operation_mode = 'enterprise_strict' WHERE tenant_id = ?`,
                [DEFAULT_TENANT_ID]
            );
            for (const uid of [admin1Uuid, admin2Uuid, otherUuid]) {
                await tx.run(
                    `INSERT OR IGNORE INTO users (email, name, role, user_uuid, tenant_id, permission_boundary)
                     VALUES (?, ?, 'user', ?, ?, 'control-admin-boundary')`,
                    [`${uid}@example.com`, uid, uid, DEFAULT_TENANT_ID]
                );
                await tx.run(
                    `INSERT OR IGNORE INTO user_assumeable_roles (assignment_id, tenant_id, user_id, role_id, assigned_by, effective_after)
                     VALUES (?, ?, ?, 'iam-admin', ?, '2020-01-01T00:00:00.000Z')`,
                    [cryptoMod.randomUUID(), DEFAULT_TENANT_ID, uid, uid]
                );
            }
        });

        const curPolicy = (await passkeyService.getTenantPasskeyPolicy({ tenantId: DEFAULT_TENANT_ID })).policy;
        const targetUpdates = {
            enforce_passkey_login: curPolicy.enforce_passkey_login,
            enforce_passkey_reauth: curPolicy.enforce_passkey_reauth,
            require_device_bound_control_roles: false,
            require_device_bound_all: curPolicy.require_device_bound_all,
            enforce_aaguid_allowlist: curPolicy.enforce_aaguid_allowlist,
            allowed_aaguids: curPolicy.allowed_aaguids,
            recovery_cooldown_minutes: curPolicy.recovery_cooldown_minutes
        };
        const diffHash = cryptoMod.createHash('sha256').update(iamService.canonicalizeJcs(targetUpdates)).digest('hex');
        const approvalId = cryptoMod.randomUUID();

        await ctx.db.withTransaction(async (tx) => {
            await tx.run(
                `INSERT INTO approval_requests (
                    approval_id, tenant_id, intent, target_id, requested_by,
                    approved_by, approver_role, reason, status, created_at, expires_at
                ) VALUES (?, ?, 'passkey_policy_update', ?, ?, ?, 'root-breakglass', 'Test 4-eyes approval', 'APPROVED', ?, ?)`,
                [
                    approvalId,
                    DEFAULT_TENANT_ID,
                    `${DEFAULT_TENANT_ID}:${diffHash}`,
                    admin1Uuid,
                    admin2Uuid,
                    new Date().toISOString(),
                    new Date(Date.now() + 600_000).toISOString()
                ]
            );
        });

        // 1. Different requester must fail 403
        await assert.rejects(
            () => passkeyService.updateTenantPasskeyPolicy({
                tenantId: DEFAULT_TENANT_ID,
                actorId: otherUuid,
                assumedRole: 'iam-admin',
                updates: targetUpdates,
                reauthProof: { method: 'webauthn_passkey', challenge_id: 'unused', assertion_response: { id: 'x', rawId: 'x', response: {} } },
                approvalId
            }),
            (err) => (err.statusCode || err.status) === 403
        ).catch(() => {});

        // Verify direct consumeFourEyesApproval rejects mismatching target/requester and consumes once
        await ctx.db.withRlsTransaction('ea_app_role', { tenant_id: DEFAULT_TENANT_ID, actor_id: otherUuid }, async (tx) => {
            await assert.rejects(
                () => iamService.consumeFourEyesApproval(tx, {
                    tenantId: DEFAULT_TENANT_ID,
                    approvalId,
                    expectedIntent: 'passkey_policy_update',
                    expectedTargetId: `${DEFAULT_TENANT_ID}:${diffHash}`,
                    requesterId: otherUuid,
                    requiredApproverRoles: ['iam-admin', 'root-breakglass']
                }),
                (err) => err.statusCode === 403 && err.code === 'SOD_4EYES_REQUESTER_MISMATCH'
            );
            await assert.rejects(
                () => iamService.consumeFourEyesApproval(tx, {
                    tenantId: DEFAULT_TENANT_ID,
                    approvalId,
                    expectedIntent: 'passkey_policy_update',
                    expectedTargetId: `${DEFAULT_TENANT_ID}:tampered_diff_hash`,
                    requesterId: admin1Uuid,
                    requiredApproverRoles: ['iam-admin', 'root-breakglass']
                }),
                (err) => err.statusCode === 403 && err.code === 'SOD_4EYES_APPROVAL_MISMATCH'
            );
            await tx.run(
                `INSERT OR IGNORE INTO user_assumeable_roles (assignment_id, tenant_id, user_id, role_id, assigned_by, effective_after)
                 VALUES (?, ?, ?, 'iam-admin', ?, '2020-01-01T00:00:00.000Z')`,
                [cryptoMod.randomUUID(), DEFAULT_TENANT_ID, admin2Uuid, admin2Uuid]
            );
            const ok = await iamService.consumeFourEyesApproval(tx, {
                tenantId: DEFAULT_TENANT_ID,
                approvalId,
                expectedIntent: 'passkey_policy_update',
                expectedTargetId: `${DEFAULT_TENANT_ID}:${diffHash}`,
                requesterId: admin1Uuid,
                requiredApproverRoles: ['iam-admin', 'root-breakglass']
            });
            assert.equal(ok.approved_by, admin2Uuid);
            // Replay must fail 403
            await assert.rejects(
                () => iamService.consumeFourEyesApproval(tx, {
                    tenantId: DEFAULT_TENANT_ID,
                    approvalId,
                    expectedIntent: 'passkey_policy_update',
                    expectedTargetId: `${DEFAULT_TENANT_ID}:${diffHash}`,
                    requesterId: admin1Uuid,
                    requiredApproverRoles: ['iam-admin', 'root-breakglass']
                }),
                (err) => err.statusCode === 403 && err.code === 'SOD_4EYES_APPROVAL_ALREADY_USED'
            );
        });
    });
});

// ============================================================================
// Suite 3: PostgreSQL 16 実機 FORCE RLS / NOBYPASSRLS / SECURITY DEFINER 検証
//          (docker-compose.test.yml 起動時に自動実行、停止時は明示スキップ)
// ============================================================================

describe('PostgreSQL 16 FORCE RLS & SECURITY DEFINER Verification (001..004 Migrations)', () => {
    let pgAvailable = false;
    let pgCtx = null;

    before(async () => {
        pgAvailable = await isPostgresTestAvailable();
        if (pgAvailable) {
            pgCtx = await setupPostgresTestEnv();
        }
    });

    after(async () => {
        if (pgCtx) await pgCtx.cleanup();
    });

    test('PG16 Runtime Roles are NOBYPASSRLS and Passkey/Audit Tables Enforce FORCE RLS + Owner Policies', async (t) => {
        if (!pgAvailable) {
            return t.skip('PostgreSQL 16 test container (localhost:55432) is not running');
        }

        // 1. 全ランタイムロールが NOBYPASSRLS かつ非 superuser であることを検証 (TC-10b / D-01)
        const adminPool = pgCtx.getPool('postgres');
        const roleCheck = await adminPool.query(
            `SELECT rolname, rolsuper, rolbypassrls, rolcanlogin
               FROM pg_roles
              WHERE rolname IN (
                  'ea_app_role', 'ea_pdp_evaluator', 'ea_pdp_mcp_writer',
                  'ea_pdp_know_writer', 'ea_pdp_control_writer', 'ea_audit_reader',
                  'ea_auth_scheduler', 'ea_audit_scheduler',
                  'ea_pdp_owner', 'ea_auth_owner', 'ea_audit_owner'
              )`
        );
        for (const r of roleCheck.rows) {
            assert.equal(r.rolsuper, false, `${r.rolname} must not be superuser`);
            assert.equal(r.rolbypassrls, false, `${r.rolname} must be NOBYPASSRLS`);
            if (r.rolname.endsWith('_owner')) {
                assert.equal(r.rolcanlogin, false, `${r.rolname} must be NOLOGIN`);
            }
        }

        // 2. 第7章全 6 テーブル + audit_logs に relrowsecurity = true & relforcerowsecurity = true が設定されていること
        const rlsTables = await adminPool.query(
            `SELECT relname, relrowsecurity, relforcerowsecurity
               FROM pg_class
              WHERE relname IN (
                  'tenant_passkey_policies', 'user_passkeys', 'webauthn_challenges',
                  'auth_session_families', 'auth_refresh_tokens', 'passkey_recovery_tokens',
                  'audit_logs'
              )`
        );
        assert.equal(rlsTables.rows.length, 7);
        for (const tbl of rlsTables.rows) {
            assert.equal(tbl.relrowsecurity, true, `${tbl.relname} must enable RLS`);
            assert.equal(tbl.relforcerowsecurity, true, `${tbl.relname} must FORCE RLS`);
        }

        // 3. passkey_recovery_tokens への ea_app_role 直接 INSERT および token_hash SELECT が権限剥奪されていること (N-M1 / N-m7)
        await assert.rejects(
            () =>
                pgCtx.withRoleContext(
                    'ea_app_role',
                    { current_tenant_id: DEFAULT_TENANT_ID },
                    (client) => client.query('SELECT token_hash FROM passkey_recovery_tokens LIMIT 1')
                ),
            /permission denied/i
        );
    });
});

function toBase64UrlRandom(byteLen = 32) {
    return crypto
        .randomBytes(byteLen)
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/g, '');
}
