'use strict';

/**
 * 第7章 パスキー認証・再認証（reauth_proof）・Refresh Token Rotation・
 * 4-eyes Recovery Token・テナントパスキーポリシー API ルーター
 *
 * 画面責務分離:
 * - /api/auth/passkey/* : ユーザー個人のパスキー認証・登録・管理（ユーザー設定画面・ログイン画面）
 * - /api/tenant/passkey-policy : テナント全体パスキーポリシー・AAGUID 許可リスト（テナント管理画面専用）
 */

const express = require('express');
const crypto = require('crypto');

const passkeyServiceMod = require('../services/passkeyService.cjs');
const sessionServiceMod = require('../services/sessionService.cjs');
const sessionIdleServiceMod = require('../services/sessionIdleService.cjs');
const changeRoleServiceMod = require('../services/changeRoleService.cjs');

const WORKSPACE_INDEPENDENT_INTENTS = new Set([
    'passkey_register',
    'passkey_lock',
    'passkey_unlock',
    'passkey_revoke',
    'passkey_policy_update',
    'passkey_recovery_issue',
    'passkey_recovery_approve',
    'mode_downgrade',
    'iam_control_assign',
    'iam_role_unassign',
    'iam_boundary_update',
    'four_eyes:iam_control_assign',
    'four_eyes:mode_downgrade',
    'four_eyes:iam_boundary_update',
    'four_eyes:passkey_policy_update'
]);

function buildDpopExpectedUrl(req, env = process.env) {
    const pathPart = req.originalUrl || req.url || '';
    if (env && env.PUBLIC_ORIGIN) {
        return `${String(env.PUBLIC_ORIGIN).replace(/\/+$/, '')}${pathPart}`;
    }
    const xfHost = req.headers['x-forwarded-host'];
    const xfProto = req.headers['x-forwarded-proto'];
    if (xfHost) {
        const proto = String(xfProto || req.protocol || 'http').split(',')[0].trim();
        const host = String(xfHost).split(',')[0].trim();
        return `${proto}://${host}${pathPart}`;
    }
    // Vite proxy 開発環境等（origin と host が異なる場合）
    if (env?.NODE_ENV !== 'production' && req.headers?.origin) {
        try {
            const originUrl = new URL(req.headers.origin);
            return `${originUrl.origin}${pathPart}`;
        } catch (_) {}
    }
    return `${req.protocol || 'http'}://${req.get('host') || 'localhost'}${pathPart}`;
}

// M-09: Recovery Token 消費 API 向け IP 単位スライディングウィンドウ・レートリミッター（15 分 5 回上限）
const RECOVERY_RATE_WINDOW_MS = 15 * 60 * 1000;
const RECOVERY_RATE_MAX = 5;
const recoveryAttemptsByIp = new Map();

function checkRecoveryRateLimit(ip) {
    const now = Date.now();
    const list = (recoveryAttemptsByIp.get(ip) || []).filter((ts) => now - ts < RECOVERY_RATE_WINDOW_MS);
    if (list.length >= RECOVERY_RATE_MAX) {
        recoveryAttemptsByIp.set(ip, list);
        return false;
    }
    list.push(now);
    recoveryAttemptsByIp.set(ip, list);
    return true;
}

// M-26: X-Forwarded-For を無条件信頼せず Express の req.ip（trust proxy 設定に準拠）+ net.isIP 検証のみ使用
function getClientIp(req) {
    return sessionServiceMod.normalizeIp(req.ip || req.socket?.remoteAddress || '127.0.0.1');
}

function getUserAgent(req) {
    return String(req.headers['user-agent'] || 'unknown').slice(0, 512);
}

function getTraceId(req) {
    return String(req.headers['x-trace-id'] || req.headers['x-request-id'] || crypto.randomUUID());
}

function resolveActor(req) {
    const u = req.user || null;
    if (!u) return null;
    const nowSec = Math.floor(Date.now() / 1000);
    const loginTs = Number(u.auth_time || u.iat || 0);
    const isWithinFreshWindow = loginTs > 0 && (nowSec - loginTs) <= 300;
    return {
        userId: u.user_uuid || u.userId || (u.id ? String(u.id) : null),
        tenantId: u.tenant_id || u.tenantId || passkeyServiceMod.DEFAULT_TENANT_ID,
        workspaceId: u.workspace_id || u.workspaceId || null,
        assumedRole: u.assumed_role || u.assumedRole || null,
        freshLogin: Boolean(u.fresh_login || u.freshLogin || isWithinFreshWindow),
        displayName: u.displayName || u.name || u.username || 'EA User'
    };
}

function handleRouteError(res, err, reqArg = null) {
    const req = reqArg || res?.req || null;
    const status = Number(err?.statusCode || err?.status || 500);
    let code = err?.code || 'INTERNAL_AUTH_ERROR';
    if (
        status === 403
        && req
        && !req.assumedRole
        && !req.user?.assumed_role
        && req.user?.assumed_role_expired
        && /FORBIDDEN|REQUIRED|ADMIN|PRIVILEGE/i.test(String(code))
    ) {
        code = 'ASSUMED_ROLE_EXPIRED';
    }
    const message = status >= 500 && process.env.NODE_ENV === 'production'
        ? '認証処理中に内部エラーが発生しました。'
        : (err?.message || '認証処理に失敗しました。');
    const body = { error: code, code, message };
    if (err?.details) {
        body.details = err.details;
    }
    return res.status(status).json(body);
}

function createPasskeyAuthRouter(deps = {}) {
    const router = express.Router();
    const passkeySvc = deps.passkeyService || passkeyServiceMod;
    const sessionSvc = deps.sessionService || sessionServiceMod;
    const sessionIdleSvc = deps.sessionIdleService || sessionIdleServiceMod;
    const env = deps.env || process.env;

    const requireAuth = deps.requireAuth || (async (req, res, next) => {
        if (!req.user) {
            if (typeof sessionSvc.authenticateRequest === 'function') {
                await sessionSvc.authenticateRequest(req, res, () => {});
            }
        }
        if (!req.user) {
            return res.status(401).json({
                error: 'UNAUTHORIZED',
                code: 'UNAUTHORIZED',
                message: '認証が必要です。'
            });
        }
        return next();
    });

    // ソフトロック中でもロックモーダルから安全に参照できるミドルウェア（未指定時は requireAuth へフォールバック）
    const requireAuthAllowLocked = deps.requireAuthAllowLocked || requireAuth;

    // M-09: /register/{options,verify} は通常セッション（Google OAuth / Passkey 双方の requireAuth）に加え、
    // 5 分限定 passkey_enroll_only トークンも受理する
    const requireAuthOrEnrollSession = async (req, res, next) => {
        if (req.user) return next();

        const cookies = sessionServiceMod.extractCookiesFromRequest(req, env);
        const enrollHeader = req.headers['x-passkey-enroll-token'] || null;
        const enrollToken = cookies.enrollToken || enrollHeader;
        if (enrollToken) {
            try {
                const decoded = sessionServiceMod.verifyEnrollToken(enrollToken, { env });
                if (decoded && decoded.scope === 'passkey_enroll_only' && decoded.enroll_session_id) {
                    req.user = {
                        user_uuid: decoded.user_id || decoded.sub,
                        userId: decoded.user_id || decoded.sub,
                        tenant_id: decoded.tenant_id || passkeyServiceMod.DEFAULT_TENANT_ID,
                        tenantId: decoded.tenant_id || passkeyServiceMod.DEFAULT_TENANT_ID,
                        role: 'user',
                        scope: 'passkey_enroll_only',
                        enroll_session_id: decoded.enroll_session_id,
                        fresh_login: false
                    };
                    return next();
                }
            } catch (_) {
                // fall through to requireAuth
            }
        }

        if (typeof deps.requireAuth === 'function') {
            return deps.requireAuth(req, res, next);
        }
        if (typeof sessionSvc.authenticateRequest === 'function') {
            await sessionSvc.authenticateRequest(req, res, () => {});
            if (req.user) return next();
        }
        return res.status(401).json({
            error: 'UNAUTHORIZED',
            code: 'UNAUTHORIZED',
            message: '認証または有効な登録専用セッションが必要です。'
        });
    };

    // ------------------------------------------------------------------------
    // 1. Discoverable パスキー一次ログイン（未認証アクセス可・アカウント列挙防止）
    // ------------------------------------------------------------------------

    router.post('/api/auth/passkey/login/options', async (req, res) => {
        try {
            const tenantId = req.body?.tenant_id || req.body?.tenantId || passkeyServiceMod.DEFAULT_TENANT_ID;
            const secure = sessionServiceMod.isSecureCookieMode(req, env);
            const names = sessionServiceMod.getCookieNames(secure);

            const preauthRaw = sessionServiceMod.generateOpaqueToken(32);
            const preauthSessionHash = sessionServiceMod.hashToken(preauthRaw);

            const result = await passkeySvc.createLoginOptions({
                tenantId,
                preauthSessionHash
            });

            res.cookie(
                names.preauth,
                preauthRaw,
                sessionServiceMod.buildCookieOptions({ maxAgeSeconds: 300, secure })
            );

            return res.status(200).json(result);
        } catch (err) {
            return handleRouteError(res, err);
        }
    });

    router.post('/api/auth/passkey/login/verify', async (req, res) => {
        try {
            const tenantId = req.body?.tenant_id || req.body?.tenantId || passkeyServiceMod.DEFAULT_TENANT_ID;
            const challengeId = req.body?.challenge_id || req.body?.challengeId;
            const response = req.body?.response || req.body?.credential;
            const cookies = sessionServiceMod.extractCookiesFromRequest(req);
            const preauthRaw = cookies.preauth || req.body?.preauth_session || null;

            if (!preauthRaw) {
                return res.status(400).json({
                    error: 'PREAUTH_SESSION_MISSING',
                    code: 'PREAUTH_SESSION_MISSING',
                    message: '認証に失敗しました。'
                });
            }

            const preauthSessionHash = sessionServiceMod.hashToken(preauthRaw);

            // DPoP ヘッダーが付与されている場合は検証して公開鍵サムプリントをセッションにバインド
            let boundDeviceJwkThumbprint = null;
            const dpopHeader = req.headers.dpop;
            if (dpopHeader) {
                const fullUrl = buildDpopExpectedUrl(req, env);
                const dpopRes = sessionServiceMod.verifyDpopProof(dpopHeader, {
                    method: req.method,
                    url: fullUrl
                });
                boundDeviceJwkThumbprint = dpopRes.jkt;
            }

            const result = await passkeySvc.verifyLogin({
                tenantId,
                challengeId,
                preauthSessionHash,
                response,
                ipAddress: getClientIp(req),
                userAgent: getUserAgent(req),
                boundDeviceJwkThumbprint,
                traceId: getTraceId(req)
            });

            // U-13: セッションロック解除時のユーザー照合（ロック中ユーザーと別アカウントなら DENY 監査記録＋401）
            const expectedUserId = req.body?.expected_user_id || req.body?.expectedUserId || null;
            if (expectedUserId && String(result.user_id) !== String(expectedUserId)) {
                try {
                    const auditSvc = require('../services/auditService.cjs');
                    if (auditSvc && typeof auditSvc.appendAuditEvent === 'function') {
                        await auditSvc.appendAuditEvent({
                            tenant_id: tenantId,
                            actor_id: result.user_id,
                            actor_role: 'user',
                            domain: 'auth',
                            resource_type: 'session_lock',
                            resource_id: String(expectedUserId),
                            action: 'authz:deny',
                            decision: 'DENY',
                            reason: 'LOCK_USER_MISMATCH',
                            ip_address: getClientIp(req),
                            user_agent: getUserAgent(req),
                            trace_id: getTraceId(req)
                        }).catch(() => {});
                    }
                } catch (_) {}
                return res.status(401).json({
                    error: 'ロック中のユーザーと異なるアカウントのパスキーが検知されました。',
                    code: 'LOCK_USER_MISMATCH'
                });
            }

            // パスキーログイン／ロック解除成功時に users.last_active_at と status_text='Online' を確実に更新
            try {
                const dbMod = require('../db.cjs');
                const nowIso = new Date().toISOString();
                if (dbMod && typeof dbMod.run === 'function') {
                    await new Promise((resolve) => {
                        dbMod.run(
                            `UPDATE users
                                SET last_active_at = ?,
                                    status_text = 'Online'
                              WHERE user_uuid = ? OR CAST(id AS TEXT) = ?`,
                            [nowIso, String(result.user_id), String(result.user_id)],
                            () => resolve()
                        );
                    });
                }
                sessionIdleSvc.clearUserLastActiveThrottle(result.user_id);
            } catch (_) {
                // Non-fatal in isolated unit tests without users table
            }

            // ロック解除（既存セッション Cookie あり／expected_user_id 指定時）に古い同一ユーザーの旧アクティブファミリーを整理
            const hasExistingSessionCookie = Boolean(cookies.accessToken || cookies.refreshToken || cookies.raw?.token);
            if ((expectedUserId || hasExistingSessionCookie) && typeof sessionSvc.revokeOtherUserSessionFamilies === 'function') {
                await sessionSvc.revokeOtherUserSessionFamilies({
                    tenantId,
                    userId: result.user_id,
                    excludeFamilyId: result.family_id,
                    reason: 'superseded_by_passkey_unlock'
                }).catch(() => {});
            }

            const secure = sessionServiceMod.isSecureCookieMode(req, env);
            sessionServiceMod.setSessionCookies(res, {
                accessToken: result.access_token,
                refreshToken: result.refresh_token,
                accessTtlSeconds: result.access_expires_in,
                secure
            });
            // 事前認証 Cookie を即時クリア
            const names = sessionServiceMod.getCookieNames(secure);
            res.clearCookie(names.preauth, { httpOnly: true, secure, sameSite: 'strict', path: '/' });

            if (req.headers['sec-session-challenge'] || req.body?.enable_dbsc) {
                sessionServiceMod.setDbscRegistrationHeader(res, {
                    challenge: sessionServiceMod.generateOpaqueToken(24)
                });
            }

            // Refresh Token 原文は HttpOnly Cookie のみに格納し、JSON 本文へは露出しない
            return res.status(200).json({
                verified: true,
                user_id: result.user_id,
                passkey_id: result.passkey_id,
                family_id: result.family_id,
                access_expires_in: result.access_expires_in,
                refresh_expires_at: result.refresh_expires_at
            });
        } catch (err) {
            return handleRouteError(res, err);
        }
    });

    // ------------------------------------------------------------------------
    // 2. パスキー登録（初回ログイン／Recovery enroll_session／2件目以降 reauth_proof）
    // ------------------------------------------------------------------------

    router.post('/api/auth/passkey/register/options', requireAuthOrEnrollSession, async (req, res) => {
        try {
            const actor = resolveActor(req);
            const result = await passkeySvc.createRegistrationOptions({
                tenantId: actor.tenantId,
                userId: actor.userId,
                userDisplayName: actor.displayName,
                requireDeviceBound: Boolean(req.body?.require_device_bound)
            });
            return res.status(200).json(result);
        } catch (err) {
            return handleRouteError(res, err);
        }
    });

    router.post('/api/auth/passkey/register/verify', requireAuthOrEnrollSession, async (req, res) => {
        try {
            const actor = resolveActor(req);
            const challengeId = req.body?.challenge_id || req.body?.challengeId;
            const response = req.body?.response || req.body?.credential;
            const deviceLabel = req.body?.device_label || req.body?.deviceLabel || 'Passkey';
            const osInfo = req.body?.os_info || req.body?.osInfo || 'unknown';
            const isBreakglassKey = Boolean(req.body?.is_breakglass_key);
            const enrollSessionId = req.user?.enroll_session_id || req.body?.enroll_session_id || req.body?.enrollSessionId || null;
            const reauthProof = req.body?.reauth_proof || req.body?.reauthProof || null;

            const result = await passkeySvc.verifyRegistration({
                tenantId: actor.tenantId,
                userId: actor.userId,
                challengeId,
                response,
                deviceLabel,
                osInfo,
                isBreakglassKey,
                freshLogin: actor.freshLogin,
                enrollSessionId,
                reauthProof,
                ipAddress: getClientIp(req),
                userAgent: getUserAgent(req),
                traceId: getTraceId(req)
            });

            // 登録専用 Cookie を即時破棄
            const secure = sessionServiceMod.isSecureCookieMode(req, env);
            res.clearCookie(secure ? '__Host-ea_enroll' : 'ea_enroll', { httpOnly: true, secure, sameSite: 'strict', path: '/' });

            return res.status(201).json(result);
        } catch (err) {
            return handleRouteError(res, err);
        }
    });

    // ------------------------------------------------------------------------
    // 3. パスキー一覧・リネーム・単体論理失効（ユーザー設定画面）
    // ------------------------------------------------------------------------

    // 本人照会（?user_id 未指定）はソフトロック中の SessionLockModal からも安全に参照できるよう requireAuthAllowLocked を適用し、
    // 管理者による他ユーザー照会（?user_id 指定）は従来通り requireAuth（非ロック＋assumed_role 検証）を要求する
    const requirePasskeyListAuth = (req, res, next) => {
        if (req.query && req.query.user_id) {
            return requireAuth(req, res, next);
        }
        return requireAuthAllowLocked(req, res, next);
    };

    router.get('/api/auth/passkey/list', requirePasskeyListAuth, async (req, res) => {
        try {
            const actor = resolveActor(req);
            const targetUserId = req.query?.user_id || null;
            const passkeys = await passkeySvc.listPasskeys({
                tenantId: actor.tenantId,
                actorId: actor.userId,
                targetUserId,
                assumedRole: actor.assumedRole
            });
            return res.status(200).json({ passkeys });
        } catch (err) {
            return handleRouteError(res, err, req);
        }
    });

    router.put('/api/auth/passkey/:id', requireAuth, async (req, res) => {
        try {
            const actor = resolveActor(req);
            const result = await passkeySvc.renamePasskey({
                tenantId: actor.tenantId,
                actorId: actor.userId,
                passkeyId: req.params.id,
                deviceLabel: req.body?.device_label || req.body?.deviceLabel
            });
            return res.status(200).json(result);
        } catch (err) {
            return handleRouteError(res, err);
        }
    });

    router.post('/api/auth/passkey/:id/lock', requireAuth, async (req, res) => {
        try {
            const actor = resolveActor(req);
            const result = await passkeySvc.lockPasskey({
                tenantId: actor.tenantId,
                actorId: actor.userId,
                assumedRole: actor.assumedRole,
                passkeyId: req.params.id,
                reason: req.body?.reason || 'admin_locked_lost_device',
                reauthProof: req.body?.reauth_proof || req.body?.reauthProof || null,
                ipAddress: getClientIp(req),
                userAgent: getUserAgent(req),
                traceId: getTraceId(req)
            });
            return res.status(200).json(result);
        } catch (err) {
            return handleRouteError(res, err);
        }
    });

    router.post('/api/auth/passkey/:id/unlock', requireAuth, async (req, res) => {
        try {
            const actor = resolveActor(req);
            const result = await passkeySvc.unlockPasskey({
                tenantId: actor.tenantId,
                actorId: actor.userId,
                assumedRole: actor.assumedRole,
                passkeyId: req.params.id,
                reason: req.body?.reason || 'admin_unlocked_device_found',
                reauthProof: req.body?.reauth_proof || req.body?.reauthProof || null,
                ipAddress: getClientIp(req),
                userAgent: getUserAgent(req),
                traceId: getTraceId(req)
            });
            return res.status(200).json(result);
        } catch (err) {
            return handleRouteError(res, err);
        }
    });

    router.delete('/api/auth/passkey/:id', requireAuth, async (req, res) => {
        try {
            const actor = resolveActor(req);
            const result = await passkeySvc.revokePasskey({
                tenantId: actor.tenantId,
                actorId: actor.userId,
                assumedRole: actor.assumedRole,
                passkeyId: req.params.id,
                reason: req.body?.reason || 'user_revoked',
                reauthProof: req.body?.reauth_proof || req.body?.reauthProof || null,
                ipAddress: getClientIp(req),
                userAgent: getUserAgent(req),
                traceId: getTraceId(req)
            });
            return res.status(200).json(result);
        } catch (err) {
            return handleRouteError(res, err);
        }
    });

    // ------------------------------------------------------------------------
    // 4. 7 要素コンテキスト結合 reauth_proof チャレンジ発行（2パス両対応）
    // ------------------------------------------------------------------------

    async function handleReauthChallenge(req, res) {
        try {
            const actor = resolveActor(req);
            const intent = req.body?.intent;
            const targetRoleOrLeaseId = req.body?.target_role_or_lease_id || req.body?.targetRoleOrLeaseId;
            // m-8: ワークスペース非依存の intent では workspace_id を null に固定し、コンテキスト不一致を防止
            const workspaceId = WORKSPACE_INDEPENDENT_INTENTS.has(intent)
                ? null
                : (req.body?.workspace_id || req.body?.workspaceId || actor.workspaceId || null);
            const granteeUserId = req.body?.grantee_user_id || req.body?.granteeUserId || null;
            const requireDeviceBound = Boolean(req.body?.require_device_bound);

            const result = await passkeySvc.issueReauthChallenge({
                tenantId: actor.tenantId,
                workspaceId,
                actorId: actor.userId,
                intent,
                targetRoleOrLeaseId,
                granteeUserId,
                requireDeviceBound
            });
            return res.status(200).json(result);
        } catch (err) {
            return handleRouteError(res, err);
        }
    }

    router.post('/api/auth/passkey/reauth/options', requireAuth, handleReauthChallenge);
    router.post('/api/auth/reauth/challenge', requireAuth, handleReauthChallenge);

    // ------------------------------------------------------------------------
    // 5. Refresh Token Rotation ＆ Reuse Detection / ログアウト
    // ------------------------------------------------------------------------

    router.post('/api/auth/refresh', async (req, res) => {
        const secure = sessionServiceMod.isSecureCookieMode(req, env);
        try {
            const tenantId = req.body?.tenant_id || req.body?.tenantId || passkeyServiceMod.DEFAULT_TENANT_ID;
            const cookies = sessionServiceMod.extractCookiesFromRequest(req, env);
            // m-5: 本番環境では Refresh Token は HttpOnly Cookie のみから受理（リクエストボディ非許可）
            const rawRefreshToken = env.NODE_ENV === 'production'
                ? cookies.refreshToken
                : (req.body?.refresh_token || req.body?.refreshToken || cookies.refreshToken);
            const fullUrl = buildDpopExpectedUrl(req, env);

            // 責務①: アクティブな Refresh Token に対してのみソフトロック／ハードタイムアウトを評価
            // （使用済み・失効済みトークンは必ず下の rotateRefreshToken へ通して Reuse Detection を発動させる）
            if (rawRefreshToken && typeof sessionSvc.inspectRefreshTokenFamily === 'function') {
                const inspected = await sessionSvc.inspectRefreshTokenFamily({ tenantId, rawRefreshToken }).catch(() => null);
                if (inspected && inspected.active && inspected.user_id) {
                    let userRow = null;
                    try {
                        const dbMod = require('../db.cjs');
                        if (dbMod && typeof dbMod.get === 'function') {
                            userRow = await new Promise((resolve) => {
                                dbMod.get(
                                    'SELECT id, user_uuid, tenant_id, email, status_text, last_active_at FROM users WHERE user_uuid = ?',
                                    [inspected.user_id],
                                    (e, r) => resolve(e ? null : r)
                                );
                            });
                        }
                    } catch (_) {
                        userRow = null;
                    }

                    if (userRow) {
                        const sessionIdleMinutes = await sessionIdleSvc.getSessionIdleMinutes();
                        const maxLockCount = await sessionIdleSvc.getSessionLockMaxCount();
                        const idleEval = sessionIdleSvc.evaluateSessionIdleState({
                            userRow,
                            isPasskeySession: true,
                            familyMeta: inspected,
                            sessionIdleMinutes,
                            maxLockCount
                        });

                        if (idleEval.state === 'hard_expired') {
                            await sessionIdleSvc.applySessionHardLogout({
                                userRow,
                                tenantId: userRow.tenant_id || tenantId,
                                familyId: inspected.family_id,
                                lockCount: idleEval.lockCount,
                                maxLockCount: idleEval.maxLockCount,
                                sessionIdleMinutes: idleEval.sessionIdleMinutes,
                                idleMs: idleEval.idleMs,
                                req,
                                res,
                                source: '/api/auth/refresh'
                            });
                            return res.status(401).json({
                                error: 'Session idle timeout exceeded. Please sign in again.',
                                code: 'SESSION_EXPIRED'
                            });
                        }

                        if (idleEval.state === 'soft_locked') {
                            // ソフトロック中はトークンをローテーションせず 423 Locked を返却
                            const lockState = await sessionIdleSvc.applySessionSoftLock({
                                userRow,
                                tenantId: userRow.tenant_id || tenantId,
                                lockCount: idleEval.lockCount,
                                maxLockCount: idleEval.maxLockCount,
                                sessionIdleMinutes: idleEval.sessionIdleMinutes,
                                idleMs: idleEval.idleMs,
                                req,
                                source: '/api/auth/refresh'
                            });
                            return res.status(423).json(sessionIdleSvc.buildSessionLockedPayload(lockState));
                        }
                    }
                }
            }

            const result = await sessionSvc.rotateRefreshToken({
                tenantId,
                rawRefreshToken,
                ipAddress: getClientIp(req),
                userAgent: getUserAgent(req),
                dpopHeader: req.headers.dpop || null,
                requestMethod: req.method,
                requestUrl: fullUrl,
                traceId: getTraceId(req)
            });

            sessionServiceMod.setSessionCookies(res, {
                accessToken: result.access_token,
                refreshToken: result.refresh_token,
                accessTtlSeconds: result.access_expires_in,
                secure
            });

            return res.status(200).json({
                rotated: true,
                family_id: result.family_id,
                user_id: result.user_id,
                access_expires_in: result.access_expires_in,
                refresh_expires_at: result.refresh_expires_at
            });
        } catch (err) {
            if (err && (err.code === 'REFRESH_TOKEN_REUSE_DETECTED' || err.code === 'DPOP_KEY_MISMATCH')) {
                sessionServiceMod.clearSessionCookies(res, { secure });
            }
            return handleRouteError(res, err, req);
        }
    });

    router.post('/api/auth/logout', async (req, res) => {
        const secure = sessionServiceMod.isSecureCookieMode(req, env);
        try {
            // 任意認証：有効なセッションがあればファミリーと特権セッションを失効させるが、
            // 期限切れ・破損セッションであっても必ず全 Cookie（token 含む）をクリアする
            if (!req.user && typeof sessionSvc.authenticateRequest === 'function') {
                await sessionSvc.authenticateRequest(req, res, () => {});
            }
            // R-U3 / R2-U2: Google セッション（レガシー token Cookie）でも users.user_uuid を引いて失効・監査を実行
            let legacyActor = null;
            let legacyNumericUserId = null;
            if (!req.user && req.cookies?.token) {
                try {
                    const jwt = require('jsonwebtoken');
                    const dbMod = require('../db.cjs');
                    const decoded = jwt.verify(req.cookies.token, sessionServiceMod.getJwtSecret());
                    if (decoded && (decoded.user_uuid || decoded.sub || decoded.id)) {
                        if (decoded.id) legacyNumericUserId = decoded.id;
                        let resolvedUuid = decoded.user_uuid || decoded.sub || null;
                        if (!resolvedUuid && decoded.id) {
                            const uRow = await new Promise((resolve) => {
                                dbMod.get('SELECT user_uuid, tenant_id FROM users WHERE id = ?', [decoded.id], (e, r) => resolve(e ? null : r));
                            });
                            if (uRow?.user_uuid) {
                                resolvedUuid = uRow.user_uuid;
                            }
                        }
                        if (resolvedUuid) {
                            legacyActor = {
                                userId: resolvedUuid,
                                tenantId: decoded.tenant_id || dbMod.DEFAULT_TENANT_ID,
                                assumedRole: null
                            };
                        }
                    }
                } catch (_) {}
            }
            const actor = resolveActor(req) || legacyActor;
            const familyId = req.body?.family_id || req.user?.family_id;
            if (actor && familyId) {
                await sessionSvc.revokeSessionFamily({
                    tenantId: actor.tenantId,
                    familyId,
                    actorId: actor.userId,
                    assumedRole: actor.assumedRole,
                    reason: 'user_logout'
                }).catch(() => {});
            }
            // U-12: ログアウト時に active_role_sessions（＋紐付き jit_leases）を REVOKED にし、
            // users.last_active_at = NULL, status_text = 'Offline' を確実に更新
            const dbMod = require('../db.cjs');
            const auditSvc = require('../services/auditService.cjs');
            const actorId = actor?.userId || req.user?.user_uuid || req.user?.sub || null;
            const numericUserId = req.user?.id || legacyNumericUserId || null;
            const tenantId = actor?.tenantId || req.user?.tenant_id || dbMod.DEFAULT_TENANT_ID;

            if (actorId || numericUserId) {
                try {
                    if (dbMod && typeof dbMod.run === 'function') {
                        await new Promise((resolve) => {
                            if (actorId && numericUserId) {
                                dbMod.run(
                                    "UPDATE users SET last_active_at = NULL, status_text = 'Offline' WHERE user_uuid = ? OR id = ?",
                                    [String(actorId), numericUserId],
                                    () => resolve()
                                );
                            } else if (actorId) {
                                dbMod.run(
                                    "UPDATE users SET last_active_at = NULL, status_text = 'Offline' WHERE user_uuid = ? OR CAST(id AS TEXT) = ?",
                                    [String(actorId), String(actorId)],
                                    () => resolve()
                                );
                            } else {
                                dbMod.run(
                                    "UPDATE users SET last_active_at = NULL, status_text = 'Offline' WHERE id = ?",
                                    [numericUserId],
                                    () => resolve()
                                );
                            }
                        });
                    }
                    if (actorId) sessionIdleSvc.clearUserLastActiveThrottle(actorId);
                    if (numericUserId) sessionIdleSvc.clearUserLastActiveThrottle(numericUserId);
                } catch (_) {
                    // Non-fatal in isolated tests without users table
                }
            }

            if (actorId) {
                await changeRoleServiceMod.revokePrivilegedSessionsForUser({
                    tenantId,
                    userId: actorId,
                    reason: 'user_logout',
                    emitAudit: true,
                    ipAddress: getClientIp(req),
                    userAgent: getUserAgent(req),
                    traceId: getTraceId(req)
                }).catch(() => {});

                if (auditSvc && typeof auditSvc.appendAuditEvent === 'function') {
                    await auditSvc.appendAuditEvent({
                        tenant_id: tenantId,
                        actor_id: actorId,
                        actor_role: 'user',
                        domain: 'auth',
                        resource_type: 'session',
                        resource_id: familyId || actorId,
                        action: 'auth:logout',
                        decision: 'ALLOW',
                        reason: 'user_logout',
                        ip_address: getClientIp(req),
                        user_agent: getUserAgent(req),
                        trace_id: getTraceId(req)
                    }).catch(() => {});
                }
            }
            sessionServiceMod.clearSessionCookies(res, { secure });
            return res.status(200).json({ logged_out: true });
        } catch (err) {
            if (!res.headersSent) {
                sessionServiceMod.clearSessionCookies(res, { secure });
            }
            return handleRouteError(res, err, req);
        }
    });

    // ------------------------------------------------------------------------
    // 6. 4-Eyes Recovery Token（発行 / 第2承認 / 消費＆全リセット）
    // ------------------------------------------------------------------------

    router.post('/api/auth/passkey/recovery/issue', requireAuth, async (req, res) => {
        try {
            const actor = resolveActor(req);
            const result = await passkeySvc.issueRecoveryToken({
                tenantId: actor.tenantId,
                actorId: actor.userId,
                assumedRole: actor.assumedRole,
                targetUserId: req.body?.target_user_id || req.body?.targetUserId,
                oobVerificationTicket: req.body?.oob_verification_ticket || req.body?.oobVerificationTicket,
                boundClientHash: req.body?.bound_client_hash || req.body?.boundClientHash,
                reason: req.body?.reason || '',
                reauthProof: req.body?.reauth_proof || req.body?.reauthProof || null,
                ipAddress: getClientIp(req),
                userAgent: getUserAgent(req),
                traceId: getTraceId(req)
            });
            return res.status(201).json(result);
        } catch (err) {
            return handleRouteError(res, err);
        }
    });

    router.post('/api/auth/passkey/recovery/approve', requireAuth, async (req, res) => {
        try {
            const actor = resolveActor(req);
            const result = await passkeySvc.approveRecoveryToken({
                tenantId: actor.tenantId,
                actorId: actor.userId,
                assumedRole: actor.assumedRole,
                tokenId: req.body?.token_id || req.body?.tokenId,
                targetUserId: req.body?.target_user_id || req.body?.targetUserId || null,
                reauthProof: req.body?.reauth_proof || req.body?.reauthProof,
                ipAddress: getClientIp(req),
                userAgent: getUserAgent(req),
                traceId: getTraceId(req)
            });
            return res.status(200).json(result);
        } catch (err) {
            return handleRouteError(res, err);
        }
    });

    router.post('/api/auth/passkey/recovery/consume', async (req, res) => {
        try {
            const clientIp = getClientIp(req);
            if (!checkRecoveryRateLimit(clientIp)) {
                return res.status(429).json({
                    error: 'RATE_LIMIT_EXCEEDED',
                    code: 'RATE_LIMIT_EXCEEDED',
                    message: 'Recovery Token の試行回数が上限を超えました。しばらくしてから再試行してください。'
                });
            }

            const tenantId = req.body?.tenant_id || req.body?.tenantId || passkeyServiceMod.DEFAULT_TENANT_ID;
            const rawRecoveryToken = req.body?.recovery_token || req.body?.recoveryToken;

            // M-09: DPoP ヘッダーがあれば公開鍵 thumbprint の SHA-256 をサーバー側導出バインドとして使用
            let clientHash = req.body?.bound_client_hash || req.body?.client_hash || null;
            let boundJkt = null;
            if (req.headers.dpop) {
                const fullUrl = buildDpopExpectedUrl(req, env);
                const dpopRes = sessionServiceMod.verifyDpopProof(req.headers.dpop, {
                    method: req.method,
                    url: fullUrl
                });
                boundJkt = dpopRes.jkt;
                clientHash = sessionServiceMod.sha256Hex(dpopRes.jkt);
            }

            const result = await passkeySvc.consumeRecoveryTokenAndReset({
                tenantId,
                rawRecoveryToken,
                clientHash,
                boundDeviceJwkThumbprint: boundJkt
            });

            // 5 分限定 passkey_enroll_only Cookie を設定（通常 API には aud 不一致で使用不可）
            const secure = sessionServiceMod.isSecureCookieMode(req, env);
            res.cookie(
                secure ? '__Host-ea_enroll' : 'ea_enroll',
                result.enroll_token,
                sessionServiceMod.buildCookieOptions({ maxAgeSeconds: result.enroll_expires_in || 300, secure })
            );

            return res.status(200).json({
                target_user_id: result.target_user_id,
                token_id: result.token_id,
                enroll_session_id: result.enroll_session_id,
                enroll_expires_at: result.enroll_expires_at
            });
        } catch (err) {
            return handleRouteError(res, err);
        }
    });

    // ------------------------------------------------------------------------
    // 7. テナント全体パスキーポリシー管理（テナント管理画面専用・WS 非依存）
    // ------------------------------------------------------------------------

    router.get('/api/tenant/passkey-policy', requireAuthAllowLocked, async (req, res) => {
        try {
            const actor = resolveActor(req);
            const result = await passkeySvc.getTenantPasskeyPolicy({ tenantId: actor.tenantId });
            return res.status(200).json(result);
        } catch (err) {
            return handleRouteError(res, err, req);
        }
    });

    router.put('/api/tenant/passkey-policy', requireAuth, async (req, res) => {
        try {
            const actor = resolveActor(req);
            const result = await passkeySvc.updateTenantPasskeyPolicy({
                tenantId: actor.tenantId,
                actorId: actor.userId,
                assumedRole: actor.assumedRole,
                updates: req.body?.policy || req.body || {},
                reauthProof: req.body?.reauth_proof || req.body?.reauthProof || null,
                approvalId: req.body?.approval_id || req.body?.approvalId || null,
                secondApproverId: req.body?.second_approver_id || req.body?.secondApproverId || null,
                secondApproverReauthProof: req.body?.second_approver_reauth_proof || req.body?.secondApproverReauthProof || null,
                ipAddress: getClientIp(req),
                userAgent: getUserAgent(req),
                traceId: getTraceId(req)
            });
            return res.status(200).json(result);
        } catch (err) {
            return handleRouteError(res, err);
        }
    });

    return router;
}

const defaultRouter = createPasskeyAuthRouter();
defaultRouter.createPasskeyAuthRouter = createPasskeyAuthRouter;

module.exports = defaultRouter;
