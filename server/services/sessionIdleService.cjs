'use strict';

const crypto = require('crypto');
const net = require('net');
const db = require('../db.cjs');
const changeRoleService = require('./changeRoleService.cjs');
const sessionService = require('./sessionService.cjs');

// ============================================================================
// 責務①: 通常セッション離席保護（無操作ソフトロック／強制ログアウト）統一サービス
// - Passkey セッションと Legacy セッションの両方で同一の sessionIdleMinutes × sessionLockMaxCount を適用
// - ソフトロック発火時に昇格中 Change Role (active_role_sessions / jit_leases) を即時 REVOKED 化＋監査記録
// - 実操作 API 成功時にインメモリ・ユーザー単位スロットル (30秒) で users.last_active_at を自動更新
// ============================================================================

const DEFAULT_SESSION_IDLE_MINUTES = 10;
const MIN_SESSION_IDLE_MINUTES = 1;
const MAX_SESSION_IDLE_MINUTES = 60;

const DEFAULT_SESSION_LOCK_MAX_COUNT = 3;
const MIN_SESSION_LOCK_MAX_COUNT = 1;
const MAX_SESSION_LOCK_MAX_COUNT = 24;

const LAST_ACTIVE_THROTTLE_MS = 30 * 1000;
const MAX_THROTTLE_MAP_SIZE = 10000;

let cachedSessionIdleTimeoutMs = DEFAULT_SESSION_IDLE_MINUTES * 60 * 1000;
const lastActiveThrottleMap = new Map();

function clampSessionIdleMinutes(rawValue) {
    const parsed = parseInt(rawValue, 10);
    if (Number.isNaN(parsed)) return DEFAULT_SESSION_IDLE_MINUTES;
    return Math.max(MIN_SESSION_IDLE_MINUTES, Math.min(MAX_SESSION_IDLE_MINUTES, parsed));
}

function clampSessionLockMaxCount(rawValue) {
    const parsed = parseInt(rawValue, 10);
    if (Number.isNaN(parsed)) return DEFAULT_SESSION_LOCK_MAX_COUNT;
    return Math.max(MIN_SESSION_LOCK_MAX_COUNT, Math.min(MAX_SESSION_LOCK_MAX_COUNT, parsed));
}

async function getSessionIdleMinutes(dbMod = db) {
    try {
        const raw = await dbMod.getSetting('SESSION_IDLE_MINUTES');
        if (raw !== null && raw !== undefined && raw !== '') {
            const clamped = clampSessionIdleMinutes(raw);
            cachedSessionIdleTimeoutMs = clamped * 60 * 1000;
            return clamped;
        }
    } catch (_) {}
    cachedSessionIdleTimeoutMs = DEFAULT_SESSION_IDLE_MINUTES * 60 * 1000;
    return DEFAULT_SESSION_IDLE_MINUTES;
}

async function getSessionIdleTimeoutMs(dbMod = db) {
    const mins = await getSessionIdleMinutes(dbMod);
    return mins * 60 * 1000;
}

async function getSessionLockMaxCount(dbMod = db) {
    try {
        const raw = await dbMod.getSetting('SESSION_LOCK_MAX_COUNT');
        if (raw !== null && raw !== undefined && raw !== '') {
            return clampSessionLockMaxCount(raw);
        }
    } catch (_) {}
    return DEFAULT_SESSION_LOCK_MAX_COUNT;
}

function getCachedSessionIdleTimeoutMs() {
    return cachedSessionIdleTimeoutMs;
}

function setCachedSessionIdleTimeoutMs(ms) {
    if (Number.isFinite(ms) && ms > 0) {
        cachedSessionIdleTimeoutMs = ms;
    }
}

function extractClientIp(req) {
    if (!req) return '127.0.0.1';
    const rawIp = String(req.ip || req.socket?.remoteAddress || '127.0.0.1').replace(/^::ffff:/, '').trim();
    return net.isIP(rawIp) ? rawIp : '127.0.0.1';
}

function extractUserAgent(req) {
    return String(req?.headers?.['user-agent'] || 'ea-core/1.0').slice(0, 512);
}

function extractTraceId(req) {
    return String(req?.headers?.['x-trace-id'] || req?.headers?.['x-request-id'] || crypto.randomUUID());
}

/**
 * パッシブポーリング専用ルートを判定（放置中にタイマーを延長させない）
 */
function isPassivePollingRequest(req) {
    if (!req) return false;
    const method = String(req.method || 'GET').toUpperCase();
    const rawUrl = String(req.originalUrl || req.url || req.path || '');
    const pathname = rawUrl.split('?')[0].toLowerCase();

    if (method === 'GET') {
        if (pathname === '/api/auth/me') {
            return String(req.query?.active || '') !== '1';
        }
        if (
            pathname === '/api/auth/active-role'
            || pathname === '/api/rag/status'
            || pathname === '/api/core/host/users'
            || pathname === '/api/tenant/passkey-policy'
            || pathname === '/api/dm/unread'
            || pathname === '/api/dm/unread-count'
            || pathname === '/api/health'
            || pathname === '/api/status'
        ) {
            return true;
        }
        // Desktop.jsx のプラグイン未読ポーリング (/plugin-proxy/<plugin>/api/dm/unread 等)
        if (pathname.endsWith('/unread') || pathname.endsWith('/unread-count') || pathname.includes('/dm/unread')) {
            return true;
        }
        // アバター画像取得
        if (/^\/api\/users\/[^/]+\/avatar$/.test(pathname)) {
            return true;
        }
    }

    if (method === 'POST') {
        if (pathname === '/api/auth/refresh' || pathname === '/api/auth/session-lock') {
            return true;
        }
    }

    return false;
}

function clearUserLastActiveThrottle(userKey) {
    if (userKey === null || userKey === undefined) return;
    lastActiveThrottleMap.delete(String(userKey));
}

function resetLastActiveThrottleForTest() {
    lastActiveThrottleMap.clear();
}

/**
 * users.last_active_at のユーザー単位スロットル付き自動更新（既定 30 秒間隔）
 * ソフトロック状態 (status_text = 'Offline') の行は上書きしない安全ガード付き。
 */
function touchUserLastActive(userId, {
    force = false,
    nowMs = Date.now(),
    throttleMs = LAST_ACTIVE_THROTTLE_MS,
    dbMod = db
} = {}) {
    if (userId === null || userId === undefined || userId === '') {
        return { updated: false, timestamp: null };
    }
    const key = String(userId);
    const prevMs = lastActiveThrottleMap.get(key) || 0;
    if (!force && prevMs > 0 && (nowMs - prevMs) < throttleMs) {
        return { updated: false, timestamp: null };
    }

    if (lastActiveThrottleMap.size >= MAX_THROTTLE_MAP_SIZE) {
        const cutoff = nowMs - throttleMs * 2;
        for (const [k, ts] of lastActiveThrottleMap.entries()) {
            if (ts < cutoff) lastActiveThrottleMap.delete(k);
        }
        if (lastActiveThrottleMap.size >= MAX_THROTTLE_MAP_SIZE) {
            lastActiveThrottleMap.clear();
        }
    }

    const nowIso = new Date(nowMs).toISOString();
    lastActiveThrottleMap.set(key, nowMs);

    try {
        if (dbMod && typeof dbMod.run === 'function') {
            const isNumeric = /^\d+$/.test(key);
            if (isNumeric) {
                dbMod.run(
                    `UPDATE users
                        SET last_active_at = ?
                      WHERE id = ?
                        AND (status_text IS NULL OR LOWER(status_text) <> 'offline')`,
                    [nowIso, Number(key)],
                    () => {}
                );
            } else {
                dbMod.run(
                    `UPDATE users
                        SET last_active_at = ?
                      WHERE user_uuid = ?
                        AND (status_text IS NULL OR LOWER(status_text) <> 'offline')`,
                    [nowIso, key],
                    () => {}
                );
            }
        }
    } catch (_) {
        // Non-fatal in isolated tests
    }

    return { updated: true, timestamp: nowIso };
}

/**
 * 正しいテーブル `user_passkeys` からアクティブなパスキー保有有無を判定
 */
async function hasActivePasskeys(userRow, { tenantId = null, dbMod = db } = {}) {
    if (!userRow || !dbMod || typeof dbMod.get !== 'function') return false;
    const candidates = [];
    if (userRow.user_uuid) candidates.push(String(userRow.user_uuid));
    if (userRow.id !== undefined && userRow.id !== null) candidates.push(String(userRow.id));
    if (candidates.length === 0) return false;

    const effectiveTenantId = tenantId || userRow.tenant_id || dbMod.DEFAULT_TENANT_ID;
    const idA = candidates[0];
    const idB = candidates[1] || candidates[0];

    return new Promise((resolve) => {
        dbMod.get(
            `SELECT passkey_id FROM user_passkeys
              WHERE (user_id = ? OR user_id = ?)
                AND (? IS NULL OR tenant_id = ?)
                AND status = 'ACTIVE'
              LIMIT 1`,
            [idA, idB, effectiveTenantId || null, effectiveTenantId || null],
            (err, row) => {
                if (err) {
                    // 古いスキーマ等で tenant_id がない環境へのフォールバック
                    dbMod.get(
                        `SELECT id FROM user_passkeys WHERE (user_id = ? OR user_id = ?) AND status = 'ACTIVE' LIMIT 1`,
                        [idA, idB],
                        (err2, row2) => resolve(!err2 && Boolean(row2))
                    );
                    return;
                }
                resolve(Boolean(row));
            }
        );
    });
}

/**
 * Passkey / Legacy 統一アイドル状態評価
 * 戻り値: { state: 'active' | 'soft_locked' | 'hard_expired', lockCount, maxLockCount, sessionIdleMinutes, idleMs, lastActiveAt }
 */
function evaluateSessionIdleState({
    userRow,
    isPasskeySession = false,
    familyMeta = null,
    sessionIdleMinutes = DEFAULT_SESSION_IDLE_MINUTES,
    maxLockCount = DEFAULT_SESSION_LOCK_MAX_COUNT,
    nowMs = Date.now()
}) {
    const idleTimeoutMs = sessionIdleMinutes * 60 * 1000;
    const hardLogoutTimeoutMs = maxLockCount * idleTimeoutMs;
    const statusLower = String(userRow?.status_text || '').toLowerCase();

    let referenceIso = userRow?.last_active_at || null;
    if (!referenceIso) {
        if (isPasskeySession && familyMeta && statusLower !== 'offline') {
            // 既存テスト等で last_active_at 未設定のまま ACTIVE ファミリーを作成したケースの安全なフォールバック
            referenceIso = familyMeta.last_rotated_at || familyMeta.created_at || null;
        }
        if (!referenceIso) {
            return {
                state: 'hard_expired',
                lockCount: maxLockCount,
                maxLockCount,
                sessionIdleMinutes,
                idleMs: Infinity,
                lastActiveAt: null
            };
        }
    }

    const lastActiveMs = new Date(referenceIso).getTime();
    if (Number.isNaN(lastActiveMs)) {
        return {
            state: 'hard_expired',
            lockCount: maxLockCount,
            maxLockCount,
            sessionIdleMinutes,
            idleMs: Infinity,
            lastActiveAt: referenceIso
        };
    }

    const idleMs = Math.max(0, nowMs - lastActiveMs);
    if (idleMs >= hardLogoutTimeoutMs) {
        return {
            state: 'hard_expired',
            lockCount: maxLockCount,
            maxLockCount,
            sessionIdleMinutes,
            idleMs,
            lastActiveAt: referenceIso
        };
    }

    const isSoftLocked = statusLower === 'offline' || idleMs >= idleTimeoutMs;
    if (isSoftLocked) {
        const computed = Math.floor(idleMs / idleTimeoutMs) || 1;
        const lockCount = Math.max(1, Math.min(Math.max(1, maxLockCount - 1), computed));
        return {
            state: 'soft_locked',
            lockCount,
            maxLockCount,
            sessionIdleMinutes,
            idleMs,
            lastActiveAt: referenceIso
        };
    }

    return {
        state: 'active',
        lockCount: 0,
        maxLockCount,
        sessionIdleMinutes,
        idleMs,
        lastActiveAt: referenceIso
    };
}

/**
 * 統一 423 Locked レスポンスボディ生成
 */
function buildSessionLockedPayload({
    lockCount,
    maxLockCount,
    sessionIdleMinutes,
    lastActiveAt,
    hasPasskeys,
    revokedRole = null
}) {
    return {
        error: 'Session is locked due to inactivity',
        code: 'SESSION_LOCKED',
        sessionLocked: true,
        lockCount,
        maxLockCount,
        sessionIdleMinutes,
        lastActiveAt: lastActiveAt || null,
        hasPasskeys: Boolean(hasPasskeys),
        revokedRole: revokedRole || null
    };
}

/**
 * ソフトロック発火時の統一処理:
 * 1) users.status_text = 'Offline'（last_active_at は累計計測のため維持）
 * 2) ZTA 原則に従い昇格中 Change Role (active_role_sessions + jit_leases) を即時 REVOKED 化＋監査記録
 * 3) アクティブパスキー保有有無を取得
 */
async function applySessionSoftLock({
    userRow,
    tenantId = null,
    lockCount = 1,
    maxLockCount = DEFAULT_SESSION_LOCK_MAX_COUNT,
    sessionIdleMinutes = DEFAULT_SESSION_IDLE_MINUTES,
    idleMs = 0,
    req = null,
    source = 'session_lock',
    safeAuditLog = null,
    dbMod = db
}) {
    const effectiveTenantId = tenantId || userRow?.tenant_id || dbMod.DEFAULT_TENANT_ID;
    const userUuid = userRow?.user_uuid || (userRow?.id !== undefined ? String(userRow.id) : null);
    const wasAlreadyOffline = String(userRow?.status_text || '').toLowerCase() === 'offline';

    if (userRow && userRow.id !== undefined && userRow.id !== null) {
        clearUserLastActiveThrottle(userRow.id);
        if (userRow.user_uuid) clearUserLastActiveThrottle(userRow.user_uuid);
        if (!wasAlreadyOffline) {
            userRow.status_text = 'Offline';
            await new Promise((resolve) => {
                dbMod.run("UPDATE users SET status_text = 'Offline' WHERE id = ?", [userRow.id], () => resolve());
            });
        }
    }

    // ZTA 原則: 離席ソフトロック発火時に昇格中 Change Role（および紐付き JIT リース）を即時 REVOKED＋監査記録
    let revokedRole = null;
    if (userUuid) {
        try {
            const revokeResult = await changeRoleService.revokePrivilegedSessionsForUser({
                tenantId: effectiveTenantId,
                userId: userUuid,
                reason: 'session_soft_locked',
                emitAudit: true,
                ipAddress: extractClientIp(req),
                userAgent: extractUserAgent(req),
                traceId: extractTraceId(req)
            });
            revokedRole = revokeResult?.revoked_role || null;
        } catch (err) {
            // 監査または特権失効失敗時もソフトロック自体は確実に適用する（fail-safe for lock）
            console.error('[SessionIdle] Failed to revoke active role on soft lock:', err?.message || err);
        }
    }

    if (typeof safeAuditLog === 'function' && (!wasAlreadyOffline || revokedRole || source === '/api/auth/session-lock')) {
        try {
            safeAuditLog({
                userId: userRow?.id || null,
                userEmail: userRow?.email || null,
                eventType: 'session_timeout',
                action: `ZTA Session Soft Lock (Cycle ${lockCount}/${maxLockCount} - ${source})`,
                status: 'success',
                req,
                details: {
                    reason: 'session_soft_locked',
                    lockCount,
                    maxLockCount,
                    sessionIdleMinutes,
                    lastActiveAt: userRow?.last_active_at || null,
                    idleMinutes: Number.isFinite(idleMs) ? Math.round(idleMs / 60000) : null,
                    revokedRole
                }
            });
        } catch (_) {}
    }

    const hasPasskeys = await hasActivePasskeys(userRow, { tenantId: effectiveTenantId, dbMod });

    return {
        locked: true,
        sessionLocked: true,
        lockCount,
        maxLockCount,
        sessionIdleMinutes,
        lastActiveAt: userRow?.last_active_at || null,
        hasPasskeys,
        revokedRole
    };
}

/**
 * ハードタイムアウト到達時の統一強制ログアウト処理:
 * 1) 特権ロール失効 (revoked_reason: 'session_idle_forced_logout') ＋監査記録
 * 2) Passkey セッションファミリー失効
 * 3) users.status_text = 'Offline', users.last_active_at = NULL
 * 4) Cookie 全削除
 */
async function applySessionHardLogout({
    userRow,
    tenantId = null,
    familyId = null,
    lockCount = DEFAULT_SESSION_LOCK_MAX_COUNT,
    maxLockCount = DEFAULT_SESSION_LOCK_MAX_COUNT,
    sessionIdleMinutes = DEFAULT_SESSION_IDLE_MINUTES,
    idleMs = 0,
    req = null,
    res = null,
    clearSessionCookieFn = null,
    safeAuditLog = null,
    source = 'session_timeout',
    dbMod = db
}) {
    const effectiveTenantId = tenantId || userRow?.tenant_id || dbMod.DEFAULT_TENANT_ID;
    const userUuid = userRow?.user_uuid || (userRow?.id !== undefined ? String(userRow.id) : null);

    // 1. 特権ロール（active_role_sessions + jit_leases）即時失効
    let revokedRole = null;
    if (userUuid) {
        try {
            const revokeRes = await changeRoleService.revokePrivilegedSessionsForUser({
                tenantId: effectiveTenantId,
                userId: userUuid,
                reason: 'session_idle_forced_logout',
                emitAudit: true,
                ipAddress: extractClientIp(req),
                userAgent: extractUserAgent(req),
                traceId: extractTraceId(req)
            });
            revokedRole = revokeRes?.revoked_role || null;
        } catch (err) {
            console.error('[SessionIdle] Failed to revoke active role on hard logout:', err?.message || err);
        }
    }

    // 2. Passkey セッションファミリー失効
    if (userUuid) {
        try {
            if (familyId) {
                await sessionService.revokeSessionFamily({
                    tenantId: effectiveTenantId,
                    familyId,
                    actorId: userUuid,
                    reason: 'session_idle_forced_logout'
                }).catch(() => {});
            }
            if (typeof sessionService.revokeOtherUserSessionFamilies === 'function') {
                await sessionService.revokeOtherUserSessionFamilies({
                    tenantId: effectiveTenantId,
                    userId: userUuid,
                    excludeFamilyId: null,
                    reason: 'session_idle_forced_logout'
                }).catch(() => {});
            }
        } catch (_) {}
    }

    // 3. users.status_text = 'Offline', last_active_at = NULL
    if (userRow && userRow.id !== undefined && userRow.id !== null) {
        clearUserLastActiveThrottle(userRow.id);
        if (userRow.user_uuid) clearUserLastActiveThrottle(userRow.user_uuid);
        await new Promise((resolve) => {
            dbMod.run(
                "UPDATE users SET status_text = 'Offline', last_active_at = NULL WHERE id = ?",
                [userRow.id],
                () => resolve()
            );
        });
    }

    // 4. 監査ログ
    if (typeof safeAuditLog === 'function') {
        try {
            safeAuditLog({
                userId: userRow?.id || null,
                userEmail: userRow?.email || null,
                eventType: 'session_timeout',
                action: `ZTA Forced Logout (${lockCount}/${maxLockCount} Idle Cycles Exceeded - ${source})`,
                status: 'blocked',
                req,
                details: {
                    reason: 'session_idle_forced_logout',
                    lockCount,
                    maxLockCount,
                    sessionIdleMinutes,
                    lastActiveAt: userRow?.last_active_at || null,
                    idleMinutes: Number.isFinite(idleMs) ? Math.round(idleMs / 60000) : null,
                    revokedRole
                }
            });
        } catch (_) {}
    }

    // 5. Cookie 全削除
    if (res) {
        if (typeof clearSessionCookieFn === 'function') {
            clearSessionCookieFn(req, res);
        } else {
            try {
                sessionService.clearSessionCookies(res, {
                    secure: sessionService.isSecureCookieMode(req)
                });
            } catch (_) {}
        }
    }

    return { revokedRole };
}

module.exports = {
    DEFAULT_SESSION_IDLE_MINUTES,
    MIN_SESSION_IDLE_MINUTES,
    MAX_SESSION_IDLE_MINUTES,
    DEFAULT_SESSION_LOCK_MAX_COUNT,
    MIN_SESSION_LOCK_MAX_COUNT,
    MAX_SESSION_LOCK_MAX_COUNT,
    LAST_ACTIVE_THROTTLE_MS,
    clampSessionIdleMinutes,
    clampSessionLockMaxCount,
    getSessionIdleMinutes,
    getSessionIdleTimeoutMs,
    getSessionLockMaxCount,
    getCachedSessionIdleTimeoutMs,
    setCachedSessionIdleTimeoutMs,
    isPassivePollingRequest,
    touchUserLastActive,
    clearUserLastActiveThrottle,
    resetLastActiveThrottleForTest,
    hasActivePasskeys,
    evaluateSessionIdleState,
    buildSessionLockedPayload,
    applySessionSoftLock,
    applySessionHardLogout
};
