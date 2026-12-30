import React, { useState, useEffect, useRef, useCallback } from 'react';
import { GoogleOAuthProvider } from '@react-oauth/google';
import Desktop from './components/Desktop';
import LoginScreen from './components/LoginScreen';
import SetupScreen from './components/SetupScreen';
import SessionLockModal from './components/SessionLockModal';
import {
    privilegedFetch,
    setAssumedRoleToken,
    clearAssumedRoleToken,
    hasAssumedRoleToken,
    registerPrivilegedResponseHandler
} from './utils/privilegedFetch';
import {
    broadcastSessionEvent,
    subscribeSessionEvents
} from './utils/sessionSync';

// モジュールスコープにネイティブ fetch を閉じ込め、window グローバルプロパティへは一切露出しない (C-4)
const nativeFetch = typeof window !== 'undefined' && typeof window.fetch === 'function'
    ? window.fetch.bind(window)
    : null;

// ZTA 無操作ソフトロック設定のデフォルトおよび許容範囲（デフォルト: 10分 × 3回 = 計30分で強制ログアウト）
const DEFAULT_IDLE_MINUTES = 10;
const MIN_IDLE_MINUTES = 1;
const MAX_IDLE_MINUTES = 60;
const DEFAULT_MAX_LOCK_COUNT = 3;
const MIN_LOCK_COUNT = 1;
const MAX_LOCK_COUNT = 24;
// 定期セッション検証間隔 (60秒)
const SESSION_CHECK_INTERVAL_MS = 60 * 1000;
// Change Role 自動復帰トーストの表示時間 (8秒)
const ROLE_REVERT_TOAST_DURATION_MS = 8000;

const ASSUMED_ROLE_EXPIRED_CODES = new Set([
    'ASSUMED_ROLE_EXPIRED',
    'ROLE_SESSION_EXPIRED',
    'ROLE_SESSION_REVOKED',
    'ROLE_SESSION_EXPIRED_OR_INVALID',
    'JIT_LEASE_EXPIRED_OR_REVOKED',
    'INVALID_ASSUMED_ROLE_TOKEN'
]);

function clampIdleMinutes(value) {
    const parsed = parseInt(value, 10);
    if (!Number.isFinite(parsed) || parsed < MIN_IDLE_MINUTES) return DEFAULT_IDLE_MINUTES;
    return Math.min(MAX_IDLE_MINUTES, parsed);
}

function clampMaxLockCount(value) {
    const parsed = parseInt(value, 10);
    if (!Number.isFinite(parsed) || parsed < MIN_LOCK_COUNT) return DEFAULT_MAX_LOCK_COUNT;
    return Math.min(MAX_LOCK_COUNT, parsed);
}

const App = () => {
    const [user, setUser] = useState(null);
    const [config, setConfig] = useState({
        isConfigured: false,
        clientId: '',
        sessionIdleMinutes: DEFAULT_IDLE_MINUTES,
        sessionLockMaxCount: DEFAULT_MAX_LOCK_COUNT
    });
    const [loadingConfig, setLoadingConfig] = useState(true);
    const [loadingSession, setLoadingSession] = useState(true);
    const [authNotice, setAuthNotice] = useState('');
    const [isSessionLocked, setIsSessionLocked] = useState(false);
    const [lockCycleCount, setLockCycleCount] = useState(0);
    const [revokedRoleOnLock, setRevokedRoleOnLock] = useState(null);
    const [roleRevertToast, setRoleRevertToast] = useState(null);

    const userRef = useRef(null);
    const lastActivityRef = useRef(0);
    const hasRecentActivityRef = useRef(false);
    const isLoggingOutRef = useRef(false);
    const isSessionLockedRef = useRef(false);
    const lastNotifiedCycleRef = useRef(0);
    const idleMinutesRef = useRef(DEFAULT_IDLE_MINUTES);
    const maxLockCountRef = useRef(DEFAULT_MAX_LOCK_COUNT);
    const refreshInFlightRef = useRef(null);
    const lastUnlockedAtRef = useRef(0);
    const lastRoleRevertToastRef = useRef({ role: null, at: 0 });

    useEffect(() => {
        userRef.current = user;
        if (user && !lastActivityRef.current) {
            lastActivityRef.current = Date.now();
        }
    }, [user]);

    useEffect(() => {
        isSessionLockedRef.current = isSessionLocked;
    }, [isSessionLocked]);

    useEffect(() => {
        idleMinutesRef.current = clampIdleMinutes(config?.sessionIdleMinutes);
    }, [config?.sessionIdleMinutes]);

    useEffect(() => {
        maxLockCountRef.current = clampMaxLockCount(config?.sessionLockMaxCount);
    }, [config?.sessionLockMaxCount]);

    // Change Role 自動復帰トーストの自動消去
    useEffect(() => {
        if (!roleRevertToast) return undefined;
        const timer = setTimeout(() => {
            setRoleRevertToast(null);
        }, ROLE_REVERT_TOAST_DURATION_MS);
        return () => clearTimeout(timer);
    }, [roleRevertToast]);

    const applySessionPolicyConfig = useCallback(({ sessionIdleMinutes, sessionLockMaxCount } = {}) => {
        const hasIdle = sessionIdleMinutes !== undefined && sessionIdleMinutes !== null;
        const hasMax = sessionLockMaxCount !== undefined && sessionLockMaxCount !== null;
        if (!hasIdle && !hasMax) return;

        const nextIdle = hasIdle ? clampIdleMinutes(sessionIdleMinutes) : null;
        const nextMax = hasMax ? clampMaxLockCount(sessionLockMaxCount) : null;

        if (nextIdle !== null) {
            idleMinutesRef.current = nextIdle;
        }
        if (nextMax !== null) {
            maxLockCountRef.current = nextMax;
        }

        setConfig((prev) => {
            const updatedIdle = nextIdle ?? prev.sessionIdleMinutes;
            const updatedMax = nextMax ?? prev.sessionLockMaxCount;
            if (prev.sessionIdleMinutes === updatedIdle && prev.sessionLockMaxCount === updatedMax) {
                return prev;
            }
            return {
                ...prev,
                sessionIdleMinutes: updatedIdle,
                sessionLockMaxCount: updatedMax
            };
        });
    }, []);

    const forceLogoutWithNotice = useCallback(async (
        reasonMessage,
        logoutReason = 'logout',
        extraDetails = {},
        options = {}
    ) => {
        const { notifyServer = true, broadcast = true } = options;
        if (isLoggingOutRef.current) return;
        isLoggingOutRef.current = true;
        try {
            if (broadcast) {
                broadcastSessionEvent({
                    type: 'force_logout',
                    reasonMessage: reasonMessage || '',
                    logoutReason
                });
            }
            if (notifyServer) {
                const rawFetch = nativeFetch || window.fetch;
                await rawFetch('/api/auth/logout', {
                    method: 'POST',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        reason: logoutReason,
                        message: reasonMessage || undefined,
                        ...extraDetails
                    })
                }).catch(() => {});
            }
        } finally {
            clearAssumedRoleToken();
            setIsSessionLocked(false);
            isSessionLockedRef.current = false;
            setLockCycleCount(0);
            setRevokedRoleOnLock(null);
            setRoleRevertToast(null);
            lastNotifiedCycleRef.current = 0;
            setUser(null);
            userRef.current = null;
            if (reasonMessage) {
                setAuthNotice(reasonMessage);
            }
            isLoggingOutRef.current = false;
        }
    }, []);

    const handleRoleChanged = useCallback((nextRoleSession) => {
        if (!nextRoleSession || !nextRoleSession.assumed_role) {
            clearAssumedRoleToken();
            if (userRef.current) {
                userRef.current = {
                    ...userRef.current,
                    assumed_role: null,
                    role_session_id: null,
                    jit_lease_id: null,
                    domain_scope: null,
                    role_expires_at: null
                };
            }
            setUser((prev) => {
                if (!prev) return prev;
                return {
                    ...prev,
                    assumed_role: null,
                    role_session_id: null,
                    jit_lease_id: null,
                    domain_scope: null,
                    role_expires_at: null
                };
            });
            return;
        }
        if (nextRoleSession.access_token || nextRoleSession.assumed_role_token) {
            setAssumedRoleToken(nextRoleSession.access_token || nextRoleSession.assumed_role_token);
        }
        setRoleRevertToast(null);
        setUser((prev) => {
            if (!prev) return prev;
            const nextUser = {
                ...prev,
                assumed_role: nextRoleSession.assumed_role,
                role_session_id: nextRoleSession.role_session_id || prev.role_session_id || null,
                workspace_id: nextRoleSession.workspace_id !== undefined ? nextRoleSession.workspace_id : prev.workspace_id,
                jit_lease_id: nextRoleSession.jit_lease_id !== undefined ? nextRoleSession.jit_lease_id : prev.jit_lease_id,
                domain_scope: nextRoleSession.domain_scope || prev.domain_scope || null,
                role_expires_at: nextRoleSession.expires_at || nextRoleSession.role_expires_at || null
            };
            userRef.current = nextUser;
            return nextUser;
        });
    }, []);

    // 責務②: Change Role 期限切れ／失効時の通常権限への自動復帰（通常ログインセッションには一切影響を与えない）
    const handleAssumedRoleAutoRevert = useCallback((roleNameOverride = null, reason = 'expired') => {
        const previousRole = roleNameOverride || userRef.current?.assumed_role || null;
        clearAssumedRoleToken();

        if (userRef.current) {
            userRef.current = {
                ...userRef.current,
                assumed_role: null,
                role_session_id: null,
                jit_lease_id: null,
                domain_scope: null,
                role_expires_at: null
            };
        }

        setUser((prev) => {
            if (!prev) return prev;
            if (
                !prev.assumed_role &&
                !prev.role_session_id &&
                !prev.jit_lease_id &&
                !prev.domain_scope &&
                !prev.role_expires_at
            ) {
                return prev;
            }
            return {
                ...prev,
                assumed_role: null,
                role_session_id: null,
                jit_lease_id: null,
                domain_scope: null,
                role_expires_at: null
            };
        });

        // ソフトロック中はロック画面の案内へ一本化し、デスクトップトーストは出さない
        if (isSessionLockedRef.current || !userRef.current || !previousRole) {
            return;
        }

        const now = Date.now();
        if (
            lastRoleRevertToastRef.current.role === previousRole &&
            now - lastRoleRevertToastRef.current.at < 3000
        ) {
            return;
        }
        lastRoleRevertToastRef.current = { role: previousRole, at: now };

        const message = reason === 'revoked'
            ? `特権ロール（${previousRole}）が失効し、通常権限へ自動復帰しました。ログインセッションは継続中です。`
            : `特権ロール（${previousRole}）の有効期限が満了し、通常権限へ自動復帰しました。ログインセッションは継続中です。`;

        setRoleRevertToast({
            id: now,
            roleName: previousRole,
            reason,
            message
        });
    }, []);

    const notifyServerSoftLock = useCallback(async (cycle, idleMinutes) => {
        if (lastNotifiedCycleRef.current === cycle) return;
        lastNotifiedCycleRef.current = cycle;
        try {
            const rawFetch = nativeFetch || window.fetch;
            const res = await rawFetch('/api/auth/session-lock', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ lockCycle: cycle, idleMinutes })
            });
            const data = await res.json().catch(() => ({}));
            if (data?.sessionIdleMinutes !== undefined || data?.maxLockCount !== undefined) {
                applySessionPolicyConfig({
                    sessionIdleMinutes: data.sessionIdleMinutes,
                    sessionLockMaxCount: data.maxLockCount
                });
            }
            if (data?.revokedRole) {
                setRevokedRoleOnLock((prev) => prev || data.revokedRole);
            }
            if (data?.lockCount) {
                setLockCycleCount(Math.max(1, Number(data.lockCount) || cycle));
            }
            if (typeof data?.hasPasskeys === 'boolean') {
                setUser((prev) => (prev ? { ...prev, hasPasskeys: data.hasPasskeys } : prev));
            }
            if (res.status === 401 && data?.code === 'SESSION_EXPIRED') {
                const cycleMins = idleMinutesRef.current || DEFAULT_IDLE_MINUTES;
                const maxC = clampMaxLockCount(data?.maxLockCount ?? maxLockCountRef.current);
                await forceLogoutWithNotice(
                    `${cycleMins}分の無操作タイムアウトが規定回数（${maxC}回 / 計${maxC * cycleMins}分）に達したため、セキュリティ保護により強制ログアウトしました。`,
                    'session_timeout',
                    { idleMinutes, lockCycles: cycle, trigger: 'max_lock_cycles_exceeded' }
                );
            }
        } catch {
            // ignore network error during soft lock notification
        }
    }, [applySessionPolicyConfig, forceLogoutWithNotice]);

    // 責務①: すべてのソフトロック遷移経路（タイマー / 423 / 401 SESSION_LOCKED / /api/auth/me / 他タブ同期）を単一ハンドラへ統合
    const enterSoftLockState = useCallback(({
        lockCycle = 1,
        idleMinutes = null,
        maxLockCount = null,
        sessionIdleMinutes = null,
        revokedRole = null,
        hasPasskeys = undefined,
        notifyServer = false,
        broadcast = true
    } = {}) => {
        const cycle = Math.max(1, Number(lockCycle) || 1);
        const currentAssumedRole = userRef.current?.assumed_role || null;
        const effectiveRevokedRole = revokedRole || currentAssumedRole || null;

        // ZTA 原則: 離席ソフトロック発火時は昇格中の Change Role を即時破棄し、ロック画面で明示する
        if (effectiveRevokedRole) {
            setRevokedRoleOnLock((prev) => prev || effectiveRevokedRole);
        }
        setRoleRevertToast(null);
        clearAssumedRoleToken();

        if (sessionIdleMinutes !== undefined && sessionIdleMinutes !== null || maxLockCount !== undefined && maxLockCount !== null) {
            applySessionPolicyConfig({
                sessionIdleMinutes: sessionIdleMinutes ?? undefined,
                sessionLockMaxCount: maxLockCount ?? undefined
            });
        }

        const wasAlreadyLocked = isSessionLockedRef.current;
        isSessionLockedRef.current = true;
        setIsSessionLocked(true);
        setLockCycleCount((prev) => (wasAlreadyLocked ? Math.max(prev, cycle) : cycle));

        if (userRef.current) {
            const cur = userRef.current;
            const nextHasPasskeys = typeof hasPasskeys === 'boolean' ? hasPasskeys : cur.hasPasskeys;
            if (
                cur.status_text !== 'Offline' ||
                cur.session_locked !== true ||
                cur.assumed_role !== null ||
                cur.role_session_id !== null ||
                cur.jit_lease_id !== null ||
                cur.domain_scope !== null ||
                cur.role_expires_at !== null ||
                cur.hasPasskeys !== nextHasPasskeys
            ) {
                userRef.current = {
                    ...cur,
                    status_text: 'Offline',
                    session_locked: true,
                    assumed_role: null,
                    role_session_id: null,
                    jit_lease_id: null,
                    domain_scope: null,
                    role_expires_at: null,
                    ...(typeof hasPasskeys === 'boolean' ? { hasPasskeys } : {})
                };
            }
        }

        setUser((prev) => {
            if (!prev) return prev;
            const nextHasPasskeys = typeof hasPasskeys === 'boolean' ? hasPasskeys : prev.hasPasskeys;
            // 既に同一のソフトロック状態であれば参照をそのまま返し、配下コンポーネントの再描画・再フェッチ連鎖を防ぐ
            if (
                prev.status_text === 'Offline' &&
                prev.session_locked === true &&
                prev.assumed_role === null &&
                prev.role_session_id === null &&
                prev.jit_lease_id === null &&
                prev.domain_scope === null &&
                prev.role_expires_at === null &&
                prev.hasPasskeys === nextHasPasskeys
            ) {
                return prev;
            }
            return {
                ...prev,
                status_text: 'Offline',
                session_locked: true,
                assumed_role: null,
                role_session_id: null,
                jit_lease_id: null,
                domain_scope: null,
                role_expires_at: null,
                ...(typeof hasPasskeys === 'boolean' ? { hasPasskeys } : {})
            };
        });

        if (broadcast && !wasAlreadyLocked) {
            broadcastSessionEvent({
                type: 'soft_lock',
                lockCycle: cycle,
                revokedRole: effectiveRevokedRole,
                hasPasskeys: typeof hasPasskeys === 'boolean' ? hasPasskeys : userRef.current?.hasPasskeys
            });
        }

        if (notifyServer) {
            notifyServerSoftLock(cycle, idleMinutes ?? idleMinutesRef.current);
        }
    }, [applySessionPolicyConfig, notifyServerSoftLock]);

    const trySilentRefresh = useCallback(async () => {
        const rawFetch = nativeFetch || window.fetch;
        if (!refreshInFlightRef.current) {
            const runRefresh = async () => {
                const refreshRes = await rawFetch('/api/auth/refresh', {
                    method: 'POST',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        tenant_id: userRef.current?.tenant_id || undefined
                    })
                });
                const refreshBody = await refreshRes.json().catch(() => ({}));
                return { ok: refreshRes.ok, status: refreshRes.status, body: refreshBody };
            };

            refreshInFlightRef.current = (async () => {
                try {
                    // m-9: Web Locks API により複数タブ間の Refresh Token Rotation 競合（誤検知防止）を排他制御
                    if (typeof navigator !== 'undefined' && navigator.locks && typeof navigator.locks.request === 'function') {
                        return await navigator.locks.request('ea_token_refresh', runRefresh);
                    }
                    return await runRefresh();
                } catch {
                    return { ok: false, status: 0, body: {} };
                } finally {
                    refreshInFlightRef.current = null;
                }
            })();
        }
        return refreshInFlightRef.current;
    }, []);

    // Change Role の単一ソース・オブ・トゥルース (SSOT) 同期
    const syncActiveRole = useCallback(async () => {
        if (!userRef.current || isSessionLockedRef.current) return null;
        try {
            let res = await privilegedFetch('/api/auth/active-role');

            if (res.status === 423) {
                const lockData = await res.clone().json().catch(() => ({}));
                enterSoftLockState({
                    lockCycle: lockData.lockCount || 1,
                    maxLockCount: lockData.maxLockCount,
                    sessionIdleMinutes: lockData.sessionIdleMinutes,
                    revokedRole: lockData.revokedRole || null,
                    hasPasskeys: lockData.hasPasskeys,
                    notifyServer: false,
                    broadcast: true
                });
                return null;
            }

            if (res.status === 401) {
                const errProbe = await res.clone().json().catch(() => ({}));
                if (errProbe?.code === 'SESSION_LOCKED') {
                    enterSoftLockState({
                        lockCycle: errProbe.lockCount || 1,
                        maxLockCount: errProbe.maxLockCount,
                        sessionIdleMinutes: errProbe.sessionIdleMinutes,
                        revokedRole: errProbe.revokedRole || null,
                        hasPasskeys: errProbe.hasPasskeys,
                        notifyServer: false,
                        broadcast: true
                    });
                    return null;
                }
                if (ASSUMED_ROLE_EXPIRED_CODES.has(errProbe?.code)) {
                    handleAssumedRoleAutoRevert(
                        errProbe?.revokedRole || errProbe?.expiredRole || null,
                        errProbe?.code?.includes('REVOKED') ? 'revoked' : 'expired'
                    );
                    return null;
                }
                const refreshed = await trySilentRefresh();
                if (refreshed?.status === 423 || refreshed?.body?.code === 'SESSION_LOCKED') {
                    enterSoftLockState({
                        lockCycle: refreshed.body?.lockCount || 1,
                        maxLockCount: refreshed.body?.maxLockCount,
                        sessionIdleMinutes: refreshed.body?.sessionIdleMinutes,
                        revokedRole: refreshed.body?.revokedRole || null,
                        hasPasskeys: refreshed.body?.hasPasskeys,
                        notifyServer: false,
                        broadcast: true
                    });
                    return null;
                }
                if (refreshed?.ok) {
                    res = await privilegedFetch('/api/auth/active-role');
                }
            }

            if (res.status === 423) {
                const lockData = await res.clone().json().catch(() => ({}));
                enterSoftLockState({
                    lockCycle: lockData.lockCount || 1,
                    maxLockCount: lockData.maxLockCount,
                    sessionIdleMinutes: lockData.sessionIdleMinutes,
                    revokedRole: lockData.revokedRole || null,
                    hasPasskeys: lockData.hasPasskeys,
                    notifyServer: false,
                    broadcast: true
                });
                return null;
            }

            if (!res.ok) {
                if (res.status === 403) {
                    const errData = await res.clone().json().catch(() => ({}));
                    if (ASSUMED_ROLE_EXPIRED_CODES.has(errData?.code)) {
                        handleAssumedRoleAutoRevert(
                            errData?.revokedRole || errData?.expiredRole || null,
                            errData?.code?.includes('REVOKED') ? 'revoked' : 'expired'
                        );
                    }
                }
                return null;
            }

            const headerRoleStatus = res.headers?.get?.('x-assumed-role-status')?.toLowerCase() || null;
            const data = await res.json().catch(() => ({}));
            const normalizedAssumeableRoles = Array.isArray(data?.assumeable_roles)
                ? data.assumeable_roles
                    .map((r) => (typeof r === 'string' ? r : r?.role_id))
                    .filter(Boolean)
                : null;
            const normalizedJitLeases = Array.isArray(data?.active_jit_leases)
                ? data.active_jit_leases
                : null;
            const activeSess = data?.active_session || (data?.assumed_role ? data : null);

            // このタブ自身がメモリ内に有効な特権トークンを保持している場合のみ昇格中として扱う
            // （token_missing / 別タブ昇格時に自動 revoke を走らせないことで他タブの誤失効を防止）
            if (activeSess && activeSess.assumed_role && !activeSess.token_missing && hasAssumedRoleToken()) {
                setUser((prev) => {
                    if (!prev) return prev;
                    return {
                        ...prev,
                        assumed_role: activeSess.assumed_role,
                        role_session_id: activeSess.role_session_id || activeSess.session_id || null,
                        workspace_id: activeSess.workspace_id !== undefined ? activeSess.workspace_id : prev.workspace_id,
                        jit_lease_id: activeSess.jit_lease_id || null,
                        domain_scope: activeSess.domain_scope || null,
                        role_expires_at: activeSess.expires_at || null,
                        ...(normalizedAssumeableRoles ? { assumeable_roles: normalizedAssumeableRoles } : {}),
                        ...(normalizedJitLeases ? { active_jit_leases: normalizedJitLeases } : {}),
                        ...(data?.operation_mode ? { operation_mode: data.operation_mode } : {})
                    };
                });
                return activeSess;
            }

            const wasHoldingRole = userRef.current?.assumed_role || null;
            const serverReportedExpired = Boolean(data?.expired) || headerRoleStatus === 'expired';
            const serverReportedRevoked = Boolean(data?.revoked) || headerRoleStatus === 'revoked';
            const expiredOrRevokedRoleName =
                data?.expired_role ||
                data?.revoked_role ||
                data?.previous_role ||
                wasHoldingRole;

            if ((serverReportedExpired || serverReportedRevoked || wasHoldingRole) && expiredOrRevokedRoleName) {
                handleAssumedRoleAutoRevert(
                    expiredOrRevokedRoleName,
                    serverReportedRevoked ? 'revoked' : 'expired'
                );
            } else {
                clearAssumedRoleToken();
            }

            setUser((prev) => {
                if (!prev) return prev;
                return {
                    ...prev,
                    assumed_role: null,
                    role_session_id: null,
                    jit_lease_id: null,
                    domain_scope: null,
                    role_expires_at: null,
                    ...(normalizedAssumeableRoles ? { assumeable_roles: normalizedAssumeableRoles } : {}),
                    ...(normalizedJitLeases ? { active_jit_leases: normalizedJitLeases } : {}),
                    ...(data?.operation_mode ? { operation_mode: data.operation_mode } : {})
                };
            });
            return null;
        } catch {
            // Keep existing state on transient network error or before endpoint mount
            return null;
        }
    }, [enterSoftLockState, handleAssumedRoleAutoRevert, trySilentRefresh]);

    // グローバル fetch インターセプター (C-4 準拠):
    //  - 423 Locked (および後方互換 401 SESSION_LOCKED) -> 最優先で単一のソフトロックハンドラへ（サイレントリフレッシュ禁止）
    //  - X-Assumed-Role-Status: expired|revoked / 403 ASSUMED_ROLE_EXPIRED 等 -> 特権ロールのみクリア＆自動復帰トースト（通常セッション維持）
    //  - 通常セッション 401 -> /api/auth/refresh サイレントリフレッシュ（423 応答時はソフトロックへ遷移）
    useEffect(() => {
        const rawFetch = nativeFetch || window.fetch.bind(window);

        const handleApiAuthStatus = async (reqUrl, input, init, initialRes, execFetch, reqStartedAt = 0) => {
            let response = initialRes;
            try {
                if (reqUrl === '/api/auth/revoke-role' && response.ok) {
                    clearAssumedRoleToken();
                    handleRoleChanged(null);
                    return response;
                }

                const isExcluded =
                    reqUrl.startsWith('/api/auth/logout') ||
                    reqUrl.startsWith('/api/auth/refresh') ||
                    reqUrl.startsWith('/api/auth/google') ||
                    reqUrl.startsWith('/api/auth/unlock-google') ||
                    reqUrl.startsWith('/api/auth/session-lock') ||
                    reqUrl.startsWith('/api/auth/active-role') ||
                    reqUrl.startsWith('/api/auth/passkey/') ||
                    reqUrl.startsWith('/api/tenant/passkey-policy');

                // パスキーロック解除直前に発射された旧セッションの遅延 401/423 応答による
                // 再ロック・誤強制ログアウトを防止し、新 Cookie で 1 回だけ安全に再試行する
                if (
                    !isExcluded &&
                    userRef.current &&
                    !isSessionLockedRef.current &&
                    (response.status === 401 || response.status === 423) &&
                    reqStartedAt > 0 &&
                    reqStartedAt < lastUnlockedAtRef.current
                ) {
                    response = await execFetch(input, init);
                }

                // 通常 API レスポンス上の X-Assumed-Role-Status ヘッダーを検知して Change Role 自動復帰を即時反映
                const isRoleHeaderExcluded =
                    reqUrl.startsWith('/api/auth/logout') ||
                    reqUrl.startsWith('/api/auth/session-lock') ||
                    reqUrl.startsWith('/api/auth/active-role');

                if (!isRoleHeaderExcluded && userRef.current && response.status !== 423) {
                    const headerStatus = response.headers?.get?.('x-assumed-role-status')?.toLowerCase();
                    if (headerStatus === 'expired' || headerStatus === 'revoked') {
                        handleAssumedRoleAutoRevert(null, headerStatus);
                    }
                }

                if (!isExcluded && userRef.current) {
                    // 1. 423 Locked（最優先・サイレントリフレッシュ禁止）
                    if (response.status === 423) {
                        const errData = await response.clone().json().catch(() => ({}));
                        enterSoftLockState({
                            lockCycle: errData.lockCount || 1,
                            maxLockCount: errData.maxLockCount,
                            sessionIdleMinutes: errData.sessionIdleMinutes,
                            revokedRole: errData.revokedRole || null,
                            hasPasskeys: errData.hasPasskeys,
                            notifyServer: false,
                            broadcast: true
                        });
                        return response;
                    }

                    // 2. 401 Unauthorized
                    if (response.status === 401) {
                        const errData = await response.clone().json().catch(() => ({}));
                        if (errData?.code === 'SESSION_LOCKED') {
                            // 後方互換: 401 + SESSION_LOCKED も 423 と同一のソフトロックハンドラへ流す
                            enterSoftLockState({
                                lockCycle: errData.lockCount || 1,
                                maxLockCount: errData.maxLockCount,
                                sessionIdleMinutes: errData.sessionIdleMinutes,
                                revokedRole: errData.revokedRole || null,
                                hasPasskeys: errData.hasPasskeys,
                                notifyServer: false,
                                broadcast: true
                            });
                        } else if (ASSUMED_ROLE_EXPIRED_CODES.has(errData?.code)) {
                            // 後方互換: 特権トークン失効はサイレントリフレッシュ禁止＆通常セッション無影響で復帰
                            handleAssumedRoleAutoRevert(
                                errData?.revokedRole || errData?.expiredRole || null,
                                errData?.code?.includes('REVOKED') ? 'revoked' : 'expired'
                            );
                        } else if (errData?.code !== 'GOOGLE_TOKEN_MISSING') {
                            if (isSessionLockedRef.current && errData?.code !== 'SESSION_EXPIRED') {
                                // ソフトロック中に発生した非致命的 401 でリフレッシュ連鎖を起こさない
                                return response;
                            }
                            const refreshOutcome = await trySilentRefresh();
                            if (refreshOutcome.ok) {
                                response = await execFetch(input, init);
                            } else if (refreshOutcome.status === 423 || refreshOutcome.body?.code === 'SESSION_LOCKED') {
                                enterSoftLockState({
                                    lockCycle: refreshOutcome.body?.lockCount || 1,
                                    maxLockCount: refreshOutcome.body?.maxLockCount,
                                    sessionIdleMinutes: refreshOutcome.body?.sessionIdleMinutes,
                                    revokedRole: refreshOutcome.body?.revokedRole || null,
                                    hasPasskeys: refreshOutcome.body?.hasPasskeys,
                                    notifyServer: false,
                                    broadcast: true
                                });
                            } else {
                                const hijackDetected =
                                    refreshOutcome.body?.code === 'SESSION_HIJACK_SUSPECTED' ||
                                    refreshOutcome.body?.code === 'REFRESH_TOKEN_REUSE_DETECTED' ||
                                    refreshOutcome.body?.reason === 'REUSE_DETECTED';
                                forceLogoutWithNotice(
                                    hijackDetected
                                        ? 'セッション乗っ取りの疑い（リフレッシュトークン再利用）を検知したため、全セッションを緊急遮断しました。再度ログインしてください。'
                                        : 'セッションの有効期限が切れたため、セキュリティ保護により自動ログアウトしました。再度ログインしてください。',
                                    hijackDetected ? 'session_hijack_suspected' : 'session_timeout',
                                    { trigger: 'api_401_refresh_failed', endpoint: reqUrl }
                                );
                            }
                        }
                    } else if (response.status === 403) {
                        // 3. 403 Forbidden（特権必須 API の失効 vs 通常セッション異常を厳格分離）
                        const errData = await response.clone().json().catch(() => ({}));
                        const errMsg = errData?.error || '';
                        if (ASSUMED_ROLE_EXPIRED_CODES.has(errData?.code)) {
                            handleAssumedRoleAutoRevert(
                                errData?.revokedRole || errData?.expiredRole || null,
                                errData?.code?.includes('REVOKED') ? 'revoked' : 'expired'
                            );
                        } else if (
                            errData?.code === 'SESSION_HIJACK_SUSPECTED' ||
                            errData?.code === 'SESSION_EXPIRED' ||
                            /Invalid( or expired)? token|Not authenticated|Session context mismatch|User not found/i.test(errMsg)
                        ) {
                            forceLogoutWithNotice(
                                'セッションの有効期限切れ、またはネットワーク・端末バインディングの変化を検知したためログアウトしました。再度ログインしてください。',
                                'session_timeout',
                                { trigger: 'api_403_session_expired', endpoint: reqUrl }
                            );
                        }
                    }
                }
            } catch {
                // ignore interceptor parse errors
            }
            return response;
        };

        const unregisterPrivileged = registerPrivilegedResponseHandler((input, init, response, pinnedFetch, reqStartedAt) =>
            handleApiAuthStatus(input, input, init, response, pinnedFetch, reqStartedAt)
        );

        window.fetch = async (...args) => {
            const reqUrl = typeof args[0] === 'string' ? args[0] : (args[0]?.url || '');
            const isApiCall = reqUrl.startsWith('/api/') && !reqUrl.startsWith('//');
            const reqStartedAt = Date.now();
            const response = await rawFetch(args[0], args[1]);
            if (!isApiCall) return response;
            return handleApiAuthStatus(reqUrl, args[0], args[1], response, rawFetch, reqStartedAt);
        };

        return () => {
            unregisterPrivileged();
            window.fetch = rawFetch;
        };
    }, [
        enterSoftLockState,
        forceLogoutWithNotice,
        handleAssumedRoleAutoRevert,
        handleRoleChanged,
        trySilentRefresh
    ]);

    const fetchConfig = useCallback(async (retries = 3) => {
        const rawFetch = nativeFetch || window.fetch;
        for (let attempt = retries; attempt >= 0; attempt--) {
            try {
                const res = await rawFetch('/api/config', { credentials: 'include' });
                if (!res.ok) throw new Error(`HTTP error! status: ${res.status}`);
                const data = await res.json();
                const normalized = {
                    ...data,
                    sessionIdleMinutes: clampIdleMinutes(data?.sessionIdleMinutes),
                    sessionLockMaxCount: clampMaxLockCount(data?.sessionLockMaxCount)
                };
                idleMinutesRef.current = normalized.sessionIdleMinutes;
                maxLockCountRef.current = normalized.sessionLockMaxCount;
                setConfig(normalized);
                setLoadingConfig(false);
                return normalized;
            } catch (error) {
                console.error("Failed to load config", error);
                if (attempt > 0) {
                    console.log(`Retrying config fetch... (${attempt} attempts left)`);
                    await new Promise((resolve) => setTimeout(resolve, 2000));
                }
            }
        }
        setLoadingConfig(false);
        return null;
    }, []);

    const checkSession = useCallback(async (silent = false, isUserActive = false) => {
        try {
            const rawFetch = nativeFetch || window.fetch;
            const endpoint = (isUserActive && !isSessionLockedRef.current) ? '/api/auth/me?active=1' : '/api/auth/me';
            const reqStartedAt = Date.now();
            let response = await rawFetch(endpoint, { credentials: 'include' });

            // ロック解除直前に発射された /api/auth/me の遅延 401/423 は新 Cookie で 1 回再試行する
            if (
                !isSessionLockedRef.current &&
                (response.status === 401 || response.status === 423) &&
                reqStartedAt < lastUnlockedAtRef.current
            ) {
                response = await rawFetch(endpoint, { credentials: 'include' });
            }

            if (response.status === 423) {
                const lockData = await response.clone().json().catch(() => ({}));
                enterSoftLockState({
                    lockCycle: lockData.lockCount || 1,
                    maxLockCount: lockData.maxLockCount,
                    sessionIdleMinutes: lockData.sessionIdleMinutes,
                    revokedRole: lockData.revokedRole || null,
                    hasPasskeys: lockData.hasPasskeys,
                    notifyServer: false,
                    broadcast: true
                });
                return false;
            }

            if (response.status === 401) {
                const errProbe = await response.clone().json().catch(() => ({}));
                if (errProbe?.code === 'SESSION_LOCKED') {
                    enterSoftLockState({
                        lockCycle: errProbe.lockCount || 1,
                        maxLockCount: errProbe.maxLockCount,
                        sessionIdleMinutes: errProbe.sessionIdleMinutes,
                        revokedRole: errProbe.revokedRole || null,
                        hasPasskeys: errProbe.hasPasskeys,
                        notifyServer: false,
                        broadcast: true
                    });
                    return false;
                }
                const refreshed = await trySilentRefresh();
                if (refreshed.status === 423 || refreshed.body?.code === 'SESSION_LOCKED') {
                    enterSoftLockState({
                        lockCycle: refreshed.body?.lockCount || 1,
                        maxLockCount: refreshed.body?.maxLockCount,
                        sessionIdleMinutes: refreshed.body?.sessionIdleMinutes,
                        revokedRole: refreshed.body?.revokedRole || null,
                        hasPasskeys: refreshed.body?.hasPasskeys,
                        notifyServer: false,
                        broadcast: true
                    });
                    return false;
                }
                if (refreshed.ok) {
                    response = await rawFetch(endpoint, { credentials: 'include' });
                }
            }

            if (response.ok) {
                const data = await response.json();
                if (data.maxLockCount !== undefined || data.sessionIdleMinutes !== undefined) {
                    applySessionPolicyConfig({
                        sessionIdleMinutes: data.sessionIdleMinutes,
                        sessionLockMaxCount: data.maxLockCount
                    });
                }

                const isLockedFromServer = Boolean(data.sessionLocked);
                const serverHasPasskeys = typeof data.hasPasskeys === 'boolean'
                    ? data.hasPasskeys
                    : (typeof data.user?.hasPasskeys === 'boolean' ? data.user.hasPasskeys : undefined);

                setUser((prev) => {
                    if (!prev) {
                        const baseUser = {
                            ...data.user,
                            session_locked: isLockedFromServer,
                            ...(typeof serverHasPasskeys === 'boolean' ? { hasPasskeys: serverHasPasskeys } : {})
                        };
                        return isLockedFromServer
                            ? {
                                ...baseUser,
                                status_text: 'Offline',
                                session_locked: true,
                                assumed_role: null,
                                role_session_id: null,
                                jit_lease_id: null,
                                domain_scope: null,
                                role_expires_at: null
                            }
                            : baseUser;
                    }
                    const merged = {
                        ...prev,
                        ...data.user,
                        session_locked: isLockedFromServer,
                        ...(typeof serverHasPasskeys === 'boolean' ? { hasPasskeys: serverHasPasskeys } : {}),
                        assumed_role: isLockedFromServer
                            ? null
                            : (data.user?.assumed_role !== undefined ? data.user.assumed_role : (prev.assumed_role ?? null)),
                        role_session_id: isLockedFromServer
                            ? null
                            : (data.user?.role_session_id !== undefined ? data.user.role_session_id : (prev.role_session_id ?? null)),
                        workspace_id: data.user?.workspace_id !== undefined ? data.user.workspace_id : (prev.workspace_id ?? null),
                        jit_lease_id: isLockedFromServer
                            ? null
                            : (data.user?.jit_lease_id !== undefined ? data.user.jit_lease_id : (prev.jit_lease_id ?? null)),
                        domain_scope: isLockedFromServer
                            ? null
                            : (data.user?.domain_scope !== undefined ? data.user.domain_scope : (prev.domain_scope ?? null)),
                        role_expires_at: isLockedFromServer
                            ? null
                            : (data.user?.role_expires_at !== undefined ? data.user.role_expires_at : (prev.role_expires_at ?? null))
                    };
                    if (
                        silent &&
                        !isLockedFromServer &&
                        prev.id === merged.id &&
                        prev.role === merged.role &&
                        prev.assumed_role === merged.assumed_role &&
                        prev.status_text === merged.status_text &&
                        prev.session_locked === merged.session_locked &&
                        prev.hasPasskeys === merged.hasPasskeys &&
                        prev.current_room === merged.current_room &&
                        prev.avatar_url === merged.avatar_url &&
                        prev.native_language === merged.native_language
                    ) {
                        return prev;
                    }
                    return merged;
                });

                if (isLockedFromServer) {
                    const cycle = Math.max(1, Number(data.lockCount) || 1);
                    lastNotifiedCycleRef.current = cycle;
                    if (data.lastActiveAt) {
                        const serverLastMs = new Date(data.lastActiveAt).getTime();
                        if (!Number.isNaN(serverLastMs)) {
                            lastActivityRef.current = serverLastMs;
                        }
                    }
                    enterSoftLockState({
                        lockCycle: cycle,
                        maxLockCount: data.maxLockCount,
                        sessionIdleMinutes: data.sessionIdleMinutes,
                        revokedRole: data.revokedRole || null,
                        hasPasskeys: data.user?.hasPasskeys ?? data.hasPasskeys,
                        notifyServer: false,
                        broadcast: false
                    });
                    return false;
                }
                return true;
            } else if (silent && userRef.current && (response.status === 401 || response.status === 403)) {
                await forceLogoutWithNotice(
                    'セッションの有効期限が切れました。再度ログインしてください。',
                    'session_timeout',
                    { trigger: 'periodic_session_check', status: response.status }
                );
                return false;
            }
        } catch (error) {
            console.error("Session check failed", error);
        } finally {
            if (!silent) {
                setLoadingSession(false);
            }
        }
        return false;
    }, [applySessionPolicyConfig, enterSoftLockState, forceLogoutWithNotice, trySilentRefresh]);

    useEffect(() => {
        const init = async () => {
            const conf = await fetchConfig();
            if (conf?.isConfigured) {
                // 初回ロード時は active=1 を付けずにソフトロック状態やアイドル時間を正確に判定する
                const loggedIn = await checkSession(false, false);
                if (loggedIn && !isSessionLockedRef.current) {
                    await Promise.all([fetchConfig(1), syncActiveRole()]);
                }
            } else {
                setLoadingSession(false); // No session to check if not configured
            }
        };
        init();
    }, [fetchConfig, checkSession, syncActiveRole]);

    // Listen to dynamic plugin install/uninstall events so Dock and Capabilities update immediately
    useEffect(() => {
        const handlePluginsUpdated = () => {
            fetchConfig(1);
            if (!isSessionLockedRef.current) {
                checkSession(true, false);
            }
        };
        window.addEventListener('plugins-updated', handlePluginsUpdated);
        return () => window.removeEventListener('plugins-updated', handlePluginsUpdated);
    }, [fetchConfig, checkSession]);

    // SystemSettings で sessionIdleMinutes / sessionLockMaxCount を保存したら即時反映＆他タブへ同期
    useEffect(() => {
        const handleConfigUpdated = (evt) => {
            const detail = evt?.detail || {};
            applySessionPolicyConfig({
                sessionIdleMinutes: detail.sessionIdleMinutes,
                sessionLockMaxCount: detail.sessionLockMaxCount
            });
            broadcastSessionEvent({
                type: 'config_updated',
                sessionIdleMinutes: clampIdleMinutes(detail.sessionIdleMinutes ?? idleMinutesRef.current),
                sessionLockMaxCount: clampMaxLockCount(detail.sessionLockMaxCount ?? maxLockCountRef.current)
            });
        };
        window.addEventListener('ea-config-updated', handleConfigUpdated);
        return () => window.removeEventListener('ea-config-updated', handleConfigUpdated);
    }, [applySessionPolicyConfig]);

    const userId = user?.id;

    // 責務①: ZTA 離席保護（無操作ソフトロック・最大N回で強制ログアウト）＋ iframe 活動検知 ＋ マルチタブ同期
    useEffect(() => {
        if (!userId) return undefined;

        if (!lastActivityRef.current) {
            lastActivityRef.current = Date.now();
        }
        hasRecentActivityRef.current = false;
        const lastMousePos = { x: null, y: null };

        const evaluateIdleState = (now, triggerSource) => {
            const cycleMins = idleMinutesRef.current || DEFAULT_IDLE_MINUTES;
            const idleTimeoutMs = cycleMins * 60 * 1000;
            const idleTime = now - lastActivityRef.current;
            if (idleTime < idleTimeoutMs) return false;

            const maxCycles = maxLockCountRef.current || DEFAULT_MAX_LOCK_COUNT;
            const cycles = Math.max(1, Math.floor(idleTime / idleTimeoutMs));
            const idleMinutes = Math.round(idleTime / 60000);

            if (cycles >= maxCycles) {
                forceLogoutWithNotice(
                    `${cycleMins}分の無操作タイムアウトが規定回数（${maxCycles}回 / 計${maxCycles * cycleMins}分）に達したため、セキュリティ保護により強制ログアウトしました。`,
                    'session_timeout',
                    { idleMinutes, lockCycles: cycles, trigger: triggerSource }
                );
                return true;
            }

            // 単一ハンドラ経由でソフトロック遷移（昇格中 Change Role の即時復帰・サーバー通知・他タブ配信を一貫実行）
            enterSoftLockState({
                lockCycle: cycles,
                idleMinutes,
                notifyServer: true,
                broadcast: true
            });
            return true;
        };

        let lastThrottle = 0;
        const updateActivity = (evt) => {
            // ソフトロック中はマウス操作やキー入力でタイマーをリセットさせない（パスキーまたはGoogle再認証完了時のみ解除）
            if (isSessionLockedRef.current) return;

            if (evt?.type === 'mousemove') {
                if (lastMousePos.x === null && lastMousePos.y === null) {
                    lastMousePos.x = evt.clientX;
                    lastMousePos.y = evt.clientY;
                    return;
                }
                if (Math.abs(evt.clientX - lastMousePos.x) < 3 && Math.abs(evt.clientY - lastMousePos.y) < 3) {
                    return; // DOM再描画や微小ジッターによる疑似mousemoveを無視
                }
                lastMousePos.x = evt.clientX;
                lastMousePos.y = evt.clientY;
            }
            const now = Date.now();
            if (now - lastThrottle < 2000) return;
            lastThrottle = now;

            // スリープ復帰等で既に無操作閾値を超過していた場合はソフトロックまたは強制ログアウトを評価
            if (evaluateIdleState(now, 'activity_resume_after_idle')) {
                return;
            }
            lastActivityRef.current = now;
            hasRecentActivityRef.current = true;
            broadcastSessionEvent({ type: 'activity', timestamp: now });
        };

        // 各 iframe ホストコンポーネントがオリジン／ソース検証後に notifyIframeUserActivity 経由で転送する
        // 同一ウィンドウ・同一オリジンメッセージのみを受理（任意外部 iframe によるアイドル延長バイパスを防止）
        const handleIframeActivityMessage = (event) => {
            if (!event?.data || typeof event.data !== 'object' || event.data.type !== 'EA_USER_ACTIVITY') {
                return;
            }
            if (event.source !== window || event.origin !== window.location.origin) {
                return;
            }
            updateActivity({ type: 'iframe_activity' });
        };

        const activityEvents = ['mousemove', 'mousedown', 'keydown', 'touchstart', 'wheel', 'click'];
        activityEvents.forEach((evt) => window.addEventListener(evt, updateActivity, { passive: true }));
        window.addEventListener('message', handleIframeActivityMessage);

        // マルチタブ同期（BroadcastChannel / localStorage storage フォールバック）
        const unsubscribeSync = subscribeSessionEvents((msg) => {
            if (msg.type === 'activity') {
                const remoteTs = Number(msg.timestamp) || 0;
                if (!isSessionLockedRef.current && remoteTs > lastActivityRef.current) {
                    lastActivityRef.current = remoteTs;
                    hasRecentActivityRef.current = true;
                }
                return;
            }
            if (msg.type === 'soft_lock') {
                enterSoftLockState({
                    lockCycle: msg.lockCycle || 1,
                    revokedRole: msg.revokedRole || null,
                    hasPasskeys: typeof msg.hasPasskeys === 'boolean' ? msg.hasPasskeys : undefined,
                    notifyServer: false,
                    broadcast: false
                });
                return;
            }
            if (msg.type === 'unlocked') {
                const unlockedAt = Number(msg.timestamp) || Date.now();
                lastUnlockedAtRef.current = Math.max(lastUnlockedAtRef.current, Date.now());
                lastActivityRef.current = unlockedAt;
                hasRecentActivityRef.current = true;
                isSessionLockedRef.current = false;
                setIsSessionLocked(false);
                setLockCycleCount(0);
                setRevokedRoleOnLock(null);
                lastNotifiedCycleRef.current = 0;
                setUser((prev) => {
                    if (!prev) return prev;
                    const next = {
                        ...prev,
                        session_locked: false,
                        status_text: String(prev.status_text || '').toLowerCase() === 'offline' ? 'Online' : prev.status_text
                    };
                    userRef.current = next;
                    return next;
                });
                void checkSession(true, false).then((loggedIn) => {
                    if (loggedIn) {
                        void syncActiveRole();
                    }
                });
                return;
            }
            if (msg.type === 'force_logout') {
                void forceLogoutWithNotice(
                    msg.reasonMessage || '別タブでログアウトまたはセッションタイムアウトが発生しました。再度ログインしてください。',
                    msg.logoutReason || 'logout',
                    {},
                    { notifyServer: false, broadcast: false }
                );
                return;
            }
            if (msg.type === 'config_updated') {
                applySessionPolicyConfig({
                    sessionIdleMinutes: msg.sessionIdleMinutes,
                    sessionLockMaxCount: msg.sessionLockMaxCount
                });
            }
        });

        const intervalId = setInterval(async () => {
            const now = Date.now();
            if (evaluateIdleState(now, 'idle_interval_timer')) {
                return;
            }
            if (isSessionLockedRef.current) {
                return;
            }
            const wasActive = hasRecentActivityRef.current;
            hasRecentActivityRef.current = false;
            const loggedIn = await checkSession(true, wasActive);
            if (loggedIn && !isSessionLockedRef.current) {
                await syncActiveRole();
            }
        }, SESSION_CHECK_INTERVAL_MS);

        const handleVisibilityChange = async () => {
            if (document.visibilityState === 'visible') {
                const now = Date.now();
                if (!evaluateIdleState(now, 'visibility_resume_after_idle') && !isSessionLockedRef.current) {
                    const loggedIn = await checkSession(true, false);
                    if (loggedIn && !isSessionLockedRef.current) {
                        await syncActiveRole();
                    }
                }
            }
        };
        document.addEventListener('visibilitychange', handleVisibilityChange);

        return () => {
            activityEvents.forEach((evt) => window.removeEventListener(evt, updateActivity));
            window.removeEventListener('message', handleIframeActivityMessage);
            unsubscribeSync();
            clearInterval(intervalId);
            document.removeEventListener('visibilitychange', handleVisibilityChange);
        };
    }, [
        userId,
        applySessionPolicyConfig,
        checkSession,
        enterSoftLockState,
        forceLogoutWithNotice,
        syncActiveRole
    ]);

    const handleActivate = async () => {
        setLoadingConfig(true);
        const conf = await fetchConfig();
        if (conf?.isConfigured) {
            // After activation, we are not logged in yet, so just stop loading
        }
    };

    const handleLogin = async (userData) => {
        setAuthNotice('');
        clearAssumedRoleToken();
        const now = Date.now();
        lastUnlockedAtRef.current = now;
        lastActivityRef.current = now;
        isSessionLockedRef.current = false;
        setIsSessionLocked(false);
        setLockCycleCount(0);
        setRevokedRoleOnLock(null);
        setRoleRevertToast(null);
        lastNotifiedCycleRef.current = 0;
        const normalizedUser = userData ? { ...userData, session_locked: false } : userData;
        setUser(normalizedUser);
        userRef.current = normalizedUser;
        await Promise.all([fetchConfig(1), syncActiveRole()]);
    };

    const handleUnlockSession = (unlockedUser) => {
        // m-3: 共用端末での別アカウントすり替え防止（識別子欠落時も fail-closed で強制ログアウト）
        const locked = userRef.current;
        if (locked) {
            if (!unlockedUser || typeof unlockedUser !== 'object') {
                forceLogoutWithNotice(
                    'ロック解除応答のユーザー識別子を確認できなかったため、セキュリティ保護によりログアウトしました。',
                    'unlock_identity_missing'
                );
                return;
            }
            const lockedUuid = locked.user_uuid || null;
            const unlockedUuid = unlockedUser.user_uuid || unlockedUser.user_id || null;
            const lockedEmail = locked.email ? String(locked.email).toLowerCase() : null;
            const unlockedEmail = unlockedUser.email ? String(unlockedUser.email).toLowerCase() : null;
            const lockedId = locked.id !== undefined && locked.id !== null ? String(locked.id) : null;
            const unlockedId = unlockedUser.id !== undefined && unlockedUser.id !== null ? String(unlockedUser.id) : null;

            const hasPositiveMatch =
                (lockedUuid && unlockedUuid && lockedUuid === unlockedUuid) ||
                (!lockedUuid && lockedEmail && unlockedEmail && lockedEmail === unlockedEmail) ||
                (!lockedUuid && !lockedEmail && lockedId && unlockedId && lockedId === unlockedId);

            const hasExplicitConflict =
                Boolean(lockedUuid && unlockedUuid && lockedUuid !== unlockedUuid) ||
                Boolean(lockedEmail && unlockedEmail && lockedEmail !== unlockedEmail) ||
                Boolean(!lockedUuid && lockedId && unlockedId && lockedId !== unlockedId);

            if (!hasPositiveMatch || hasExplicitConflict) {
                forceLogoutWithNotice(
                    'ロック中のユーザーと一致する本人確認が完了しなかったため、セキュリティ保護によりセッションを強制終了しました。',
                    'unlock_account_mismatch'
                );
                return;
            }
        }

        const now = Date.now();
        lastUnlockedAtRef.current = now;
        lastActivityRef.current = now;
        hasRecentActivityRef.current = true;
        isSessionLockedRef.current = false;
        setIsSessionLocked(false);
        setLockCycleCount(0);
        setRevokedRoleOnLock(null);
        lastNotifiedCycleRef.current = 0;

        if (unlockedUser) {
            setUser((prev) => {
                const next = prev
                    ? {
                        ...prev,
                        ...unlockedUser,
                        session_locked: false,
                        status_text: unlockedUser.status_text ||
                            (String(prev.status_text || '').toLowerCase() === 'offline' ? 'Online' : prev.status_text),
                        assumed_role: null,
                        role_session_id: null,
                        jit_lease_id: null,
                        domain_scope: null,
                        role_expires_at: null
                    }
                    : { ...unlockedUser, session_locked: false };
                userRef.current = next;
                return next;
            });
        }

        broadcastSessionEvent({ type: 'unlocked', timestamp: now });
        void checkSession(true, false).then((loggedIn) => {
            if (loggedIn) {
                void syncActiveRole();
            }
        });
    };

    const handleLogout = async () => {
        await forceLogoutWithNotice('');
    };

    if (loadingConfig || loadingSession) {
        return <div className="w-full h-screen bg-black text-white flex items-center justify-center">Loading System...</div>;
    }

    if (!config.isConfigured) {
        return <SetupScreen onActivate={handleActivate} />;
    }

    return (
        <GoogleOAuthProvider clientId={config.clientId}>
            {user ? (
                <>
                    <Desktop
                        user={user}
                        onLogout={handleLogout}
                        config={config}
                        onRoleChanged={handleRoleChanged}
                        onRoleExpired={handleAssumedRoleAutoRevert}
                        onSyncActiveRole={syncActiveRole}
                        isSessionLocked={isSessionLocked}
                        roleRevertToast={roleRevertToast}
                        onDismissRoleRevertToast={() => setRoleRevertToast(null)}
                    />
                    <SessionLockModal
                        isOpen={isSessionLocked}
                        user={user}
                        config={config}
                        lockCycleCount={lockCycleCount || 1}
                        idleMinutes={clampIdleMinutes(config?.sessionIdleMinutes)}
                        maxLockCount={clampMaxLockCount(config?.sessionLockMaxCount)}
                        revokedRole={revokedRoleOnLock}
                        onUnlock={handleUnlockSession}
                        onLogout={handleLogout}
                    />
                </>
            ) : (
                <LoginScreen
                    config={config}
                    onLogin={handleLogin}
                    authNotice={authNotice}
                    onClearNotice={() => setAuthNotice('')}
                />
            )}
        </GoogleOAuthProvider>
    );
};

export default App;
