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
    registerPrivilegedResponseHandler
} from './utils/privilegedFetch';

// モジュールスコープにネイティブ fetch を閉じ込め、window グローバルプロパティへは一切露出しない (C-4)
const nativeFetch = typeof window !== 'undefined' && typeof window.fetch === 'function'
    ? window.fetch.bind(window)
    : null;

// ZTA 無操作タイムアウト閾値のデフォルト (5分 × 6回 = 計30分で強制ログアウト)
const DEFAULT_IDLE_MINUTES = 5;
// 定期セッション検証間隔 (60秒)
const SESSION_CHECK_INTERVAL_MS = 60 * 1000;
// デフォルトの最大ロック回数
const DEFAULT_MAX_LOCK_COUNT = 6;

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
    const userRef = useRef(null);
    const lastActivityRef = useRef(0);
    const hasRecentActivityRef = useRef(false);
    const isLoggingOutRef = useRef(false);
    const isSessionLockedRef = useRef(false);
    const lastNotifiedCycleRef = useRef(0);
    const idleMinutesRef = useRef(DEFAULT_IDLE_MINUTES);
    const maxLockCountRef = useRef(DEFAULT_MAX_LOCK_COUNT);
    const refreshInFlightRef = useRef(null);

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
        const parsedIdle = parseInt(config?.sessionIdleMinutes, 10);
        if (!isNaN(parsedIdle) && parsedIdle >= 1 && parsedIdle <= 120) {
            idleMinutesRef.current = parsedIdle;
        } else {
            idleMinutesRef.current = DEFAULT_IDLE_MINUTES;
        }
    }, [config?.sessionIdleMinutes]);

    useEffect(() => {
        const parsed = parseInt(config?.sessionLockMaxCount, 10);
        if (!isNaN(parsed) && parsed >= 1 && parsed <= 48) {
            maxLockCountRef.current = parsed;
        } else {
            maxLockCountRef.current = DEFAULT_MAX_LOCK_COUNT;
        }
    }, [config?.sessionLockMaxCount]);

    const forceLogoutWithNotice = useCallback(async (reasonMessage, logoutReason = 'logout', extraDetails = {}) => {
        if (isLoggingOutRef.current) return;
        isLoggingOutRef.current = true;
        try {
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
        } finally {
            clearAssumedRoleToken();
            setIsSessionLocked(false);
            isSessionLockedRef.current = false;
            setLockCycleCount(0);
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
            setUser(prev => {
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
        setUser(prev => {
            if (!prev) return prev;
            return {
                ...prev,
                assumed_role: nextRoleSession.assumed_role,
                role_session_id: nextRoleSession.role_session_id || prev.role_session_id || null,
                workspace_id: nextRoleSession.workspace_id !== undefined ? nextRoleSession.workspace_id : prev.workspace_id,
                jit_lease_id: nextRoleSession.jit_lease_id !== undefined ? nextRoleSession.jit_lease_id : prev.jit_lease_id,
                domain_scope: nextRoleSession.domain_scope || prev.domain_scope || null,
                role_expires_at: nextRoleSession.expires_at || nextRoleSession.role_expires_at || null
            };
        });
    }, []);

    const trySilentRefreshRef = useRef(null);

    const syncActiveRole = useCallback(async () => {
        if (!userRef.current) return null;
        try {
            let res = await privilegedFetch('/api/auth/active-role');
            if (res.status === 401) {
                const errProbe = await res.clone().json().catch(() => ({}));
                const isAssumedRoleErr = [
                    'INVALID_ASSUMED_ROLE_TOKEN',
                    'ROLE_SESSION_EXPIRED',
                    'ROLE_SESSION_REVOKED'
                ].includes(errProbe?.code);
                if (!isAssumedRoleErr && errProbe?.code !== 'SESSION_LOCKED' && typeof trySilentRefreshRef.current === 'function') {
                    const refreshed = await trySilentRefreshRef.current();
                    if (refreshed?.ok) {
                        res = await privilegedFetch('/api/auth/active-role');
                    }
                }
            }
            if (!res.ok) {
                if (res.status === 401 || res.status === 403) {
                    clearAssumedRoleToken();
                    setUser(prev => (prev ? { ...prev, assumed_role: null, role_session_id: null, jit_lease_id: null, role_expires_at: null } : prev));
                }
                return null;
            }
            const data = await res.json().catch(() => ({}));
            const normalizedAssumeableRoles = Array.isArray(data?.assumeable_roles)
                ? data.assumeable_roles
                    .map((r) => (typeof r === 'string' ? r : r?.role_id))
                    .filter(Boolean)
                : null;
            const activeSess = data?.active_session || (data?.assumed_role ? data : null);
            // R2-S4: token_missing のときは昇格中として扱わない（別タブ昇格の誤表示防止）
            if (activeSess && activeSess.assumed_role && !activeSess.token_missing) {
                setUser(prev => {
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
                        ...(data?.operation_mode ? { operation_mode: data.operation_mode } : {})
                    };
                });
                return activeSess;
            }
            clearAssumedRoleToken();
            setUser(prev => {
                if (!prev) return prev;
                const next = {
                    ...prev,
                    assumed_role: null,
                    role_session_id: null,
                    jit_lease_id: null,
                    domain_scope: null,
                    role_expires_at: null,
                    ...(normalizedAssumeableRoles ? { assumeable_roles: normalizedAssumeableRoles } : {}),
                    ...(data?.operation_mode ? { operation_mode: data.operation_mode } : {})
                };
                return next;
            });
            return null;
        } catch {
            // Keep existing state on transient network error or before endpoint mount
            return null;
        }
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
            if (typeof data?.hasPasskeys === 'boolean') {
                setUser((prev) => (prev ? { ...prev, hasPasskeys: data.hasPasskeys } : prev));
            }
            if (res.status === 401 && data?.code === 'SESSION_EXPIRED') {
                const cycleMins = idleMinutesRef.current || DEFAULT_IDLE_MINUTES;
                const maxC = data?.maxLockCount || maxLockCountRef.current;
                await forceLogoutWithNotice(
                    `${cycleMins}分の無操作タイムアウトが規定回数（${maxC}回 / 計${maxC * cycleMins}分）に達したため、セキュリティ保護により強制ログアウトしました。`,
                    'session_timeout',
                    { idleMinutes, lockCycles: cycle, trigger: 'max_lock_cycles_exceeded' }
                );
            }
        } catch {
            // ignore network error during soft lock notification
        }
    }, [forceLogoutWithNotice]);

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

    useEffect(() => {
        trySilentRefreshRef.current = trySilentRefresh;
    }, [trySilentRefresh]);

    // グローバル fetch インターセプター (C-4 準拠):
    //  - x-assumed-role-token の自動付与および window.__eaOriginalFetch 露出は完全に廃止
    //    （特権ヘッダーは src/utils/privilegedFetch.js を明示 import した管理画面のみが付与）
    //  - 401 時の /api/auth/refresh 自動ローテーション (Reuse Detection 時は即時強制ログアウト)
    //  - SESSION_LOCKED / INVALID_ASSUMED_ROLE_TOKEN の厳格分離ハンドリングのみを担う
    useEffect(() => {
        const rawFetch = nativeFetch || window.fetch.bind(window);

        const handleApiAuthStatus = async (reqUrl, input, init, initialRes, execFetch) => {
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
                    reqUrl.startsWith('/api/auth/passkey/');

                if (!isExcluded && userRef.current) {
                    if (response.status === 401) {
                        const errData = await response.clone().json().catch(() => ({}));
                        if (errData?.code === 'SESSION_LOCKED') {
                            clearAssumedRoleToken();
                            handleRoleChanged(null);
                            const cycle = Number(errData.lockCount) || 1;
                            if (errData.maxLockCount) {
                                maxLockCountRef.current = Number(errData.maxLockCount);
                            }
                            isSessionLockedRef.current = true;
                            setIsSessionLocked(true);
                            setLockCycleCount(cycle);
                        } else if (
                            errData?.code === 'INVALID_ASSUMED_ROLE_TOKEN' ||
                            errData?.code === 'ROLE_SESSION_EXPIRED' ||
                            errData?.code === 'ROLE_SESSION_REVOKED'
                        ) {
                            // 管理者一時ロールはサイレントリフレッシュ禁止 -> 即座に通常最小権限へ復帰
                            clearAssumedRoleToken();
                            handleRoleChanged(null);
                        } else if (errData?.code !== 'GOOGLE_TOKEN_MISSING') {
                            const refreshOutcome = await trySilentRefresh();
                            if (refreshOutcome.ok) {
                                response = await execFetch(input, init);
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
                        const errData = await response.clone().json().catch(() => ({}));
                        const errMsg = errData?.error || '';
                        if (
                            errData?.code === 'ROLE_SESSION_REVOKED' ||
                            errData?.code === 'ROLE_SESSION_EXPIRED' ||
                            errData?.code === 'ROLE_SESSION_EXPIRED_OR_INVALID' ||
                            errData?.code === 'JIT_LEASE_EXPIRED_OR_REVOKED' ||
                            errData?.code === 'INVALID_ASSUMED_ROLE_TOKEN'
                        ) {
                            clearAssumedRoleToken();
                            handleRoleChanged(null);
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

        const unregisterPrivileged = registerPrivilegedResponseHandler((input, init, response, pinnedFetch) =>
            handleApiAuthStatus(input, input, init, response, pinnedFetch)
        );

        window.fetch = async (...args) => {
            const reqUrl = typeof args[0] === 'string' ? args[0] : (args[0]?.url || '');
            const isApiCall = reqUrl.startsWith('/api/') && !reqUrl.startsWith('//');
            const response = await rawFetch(args[0], args[1]);
            if (!isApiCall) return response;
            return handleApiAuthStatus(reqUrl, args[0], args[1], response, rawFetch);
        };

        return () => {
            unregisterPrivileged();
            window.fetch = rawFetch;
        };
    }, [forceLogoutWithNotice, handleRoleChanged, trySilentRefresh]);

    const fetchConfig = useCallback(async (retries = 3) => {
        const rawFetch = nativeFetch || window.fetch;
        for (let attempt = retries; attempt >= 0; attempt--) {
            try {
                const res = await rawFetch('/api/config', { credentials: 'include' });
                if (!res.ok) throw new Error(`HTTP error! status: ${res.status}`);
                const data = await res.json();
                setConfig(data);
                setLoadingConfig(false);
                return data;
            } catch (error) {
                console.error("Failed to load config", error);
                if (attempt > 0) {
                    console.log(`Retrying config fetch... (${attempt} attempts left)`);
                    await new Promise(resolve => setTimeout(resolve, 2000));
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
            let response = await rawFetch(endpoint, { credentials: 'include' });
            if (response.status === 401) {
                const errProbe = await response.clone().json().catch(() => ({}));
                if (errProbe?.code !== 'SESSION_LOCKED') {
                    const refreshed = await trySilentRefresh();
                    if (refreshed.ok) {
                        response = await rawFetch(endpoint, { credentials: 'include' });
                    }
                }
            }
            if (response.ok) {
                const data = await response.json();
                if (data.maxLockCount) {
                    maxLockCountRef.current = Number(data.maxLockCount);
                }
                if (data.sessionIdleMinutes) {
                    idleMinutesRef.current = Number(data.sessionIdleMinutes);
                }
                if (data.sessionLocked) {
                    const cycle = Number(data.lockCount) || 1;
                    isSessionLockedRef.current = true;
                    setIsSessionLocked(true);
                    setLockCycleCount(cycle);
                    lastNotifiedCycleRef.current = cycle;
                    if (data.lastActiveAt) {
                        const serverLastMs = new Date(data.lastActiveAt).getTime();
                        if (!isNaN(serverLastMs)) {
                            lastActivityRef.current = serverLastMs;
                        }
                    }
                }
                setUser(prev => {
                    if (!prev) return data.user;
                    const merged = {
                        ...prev,
                        ...data.user,
                        assumed_role: data.user?.assumed_role !== undefined ? data.user.assumed_role : (prev.assumed_role ?? null),
                        role_session_id: data.user?.role_session_id !== undefined ? data.user.role_session_id : (prev.role_session_id ?? null),
                        workspace_id: data.user?.workspace_id !== undefined ? data.user.workspace_id : (prev.workspace_id ?? null),
                        jit_lease_id: data.user?.jit_lease_id !== undefined ? data.user.jit_lease_id : (prev.jit_lease_id ?? null),
                        domain_scope: data.user?.domain_scope !== undefined ? data.user.domain_scope : (prev.domain_scope ?? null),
                        role_expires_at: data.user?.role_expires_at !== undefined ? data.user.role_expires_at : (prev.role_expires_at ?? null)
                    };
                    if (
                        silent &&
                        prev.id === merged.id &&
                        prev.role === merged.role &&
                        prev.assumed_role === merged.assumed_role &&
                        prev.status_text === merged.status_text &&
                        prev.current_room === merged.current_room &&
                        prev.avatar_url === merged.avatar_url &&
                        prev.native_language === merged.native_language
                    ) {
                        return prev;
                    }
                    return merged;
                });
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
    }, [forceLogoutWithNotice, trySilentRefresh]);

    useEffect(() => {
        const init = async () => {
            const conf = await fetchConfig();
            if (conf?.isConfigured) {
                // 初回ロード時は active=1 を付けずにソフトロック状態やアイドル時間を正確に判定する
                const loggedIn = await checkSession(false, false);
                if (loggedIn) {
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
            checkSession(true, false);
        };
        window.addEventListener('plugins-updated', handlePluginsUpdated);
        return () => window.removeEventListener('plugins-updated', handlePluginsUpdated);
    }, [fetchConfig, checkSession]);

    const userId = user?.id;

    // ZTA: 30分無操作ソフトロック（最大N回）& 強制ログアウト監視
    useEffect(() => {
        if (!userId) return;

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

            // ソフトロックへ移行またはサイクル数の更新
            isSessionLockedRef.current = true;
            setIsSessionLocked(true);
            setLockCycleCount(cycles);
            setUser(prev => (prev ? { ...prev, status_text: 'Offline' } : prev));
            notifyServerSoftLock(cycles, idleMinutes);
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
                    return; // DOM再描画（バッジ表示・3秒ポーリング）や微小ジッターによる疑似mousemoveを無視
                }
                lastMousePos.x = evt.clientX;
                lastMousePos.y = evt.clientY;
            }
            const now = Date.now();
            if (now - lastThrottle < 2000) return;
            lastThrottle = now;

            // スリープ復帰等で既に30分以上経過していた場合はソフトロックまたは強制ログアウトを評価
            if (evaluateIdleState(now, 'activity_resume_after_idle')) {
                return;
            }
            lastActivityRef.current = now;
            hasRecentActivityRef.current = true;
        };

        const activityEvents = ['mousemove', 'mousedown', 'keydown', 'touchstart', 'wheel', 'click'];
        activityEvents.forEach(evt => window.addEventListener(evt, updateActivity, { passive: true }));

        const intervalId = setInterval(async () => {
            const now = Date.now();
            if (evaluateIdleState(now, 'idle_interval_timer')) {
                return;
            }
            const wasActive = hasRecentActivityRef.current;
            hasRecentActivityRef.current = false;
            const loggedIn = await checkSession(true, wasActive);
            if (loggedIn) {
                await syncActiveRole();
            }
        }, SESSION_CHECK_INTERVAL_MS);

        const handleVisibilityChange = async () => {
            if (document.visibilityState === 'visible') {
                const now = Date.now();
                if (!evaluateIdleState(now, 'visibility_resume_after_idle')) {
                    const loggedIn = await checkSession(true, false);
                    if (loggedIn) {
                        await syncActiveRole();
                    }
                }
            }
        };
        document.addEventListener('visibilitychange', handleVisibilityChange);

        return () => {
            activityEvents.forEach(evt => window.removeEventListener(evt, updateActivity));
            clearInterval(intervalId);
            document.removeEventListener('visibilitychange', handleVisibilityChange);
        };
    }, [userId, checkSession, syncActiveRole, forceLogoutWithNotice, notifyServerSoftLock]);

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
        lastActivityRef.current = Date.now();
        isSessionLockedRef.current = false;
        setIsSessionLocked(false);
        setLockCycleCount(0);
        lastNotifiedCycleRef.current = 0;
        setUser(userData);
        userRef.current = userData;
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

        lastActivityRef.current = Date.now();
        hasRecentActivityRef.current = true;
        isSessionLockedRef.current = false;
        setIsSessionLocked(false);
        setLockCycleCount(0);
        lastNotifiedCycleRef.current = 0;
        if (unlockedUser) {
            setUser((prev) => (prev ? { ...prev, ...unlockedUser } : unlockedUser));
        }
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
                    />
                    <SessionLockModal
                        isOpen={isSessionLocked}
                        user={user}
                        config={config}
                        lockCycleCount={lockCycleCount || 1}
                        idleMinutes={Number(config?.sessionIdleMinutes) || DEFAULT_IDLE_MINUTES}
                        maxLockCount={Number(config?.sessionLockMaxCount) || DEFAULT_MAX_LOCK_COUNT}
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
