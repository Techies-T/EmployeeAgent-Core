import React, { useState, useEffect, useRef } from 'react';
import { useGoogleLogin } from '@react-oauth/google';

export function bufferToBase64Url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToUint8Array(base64Url) {
    const padding = '='.repeat((4 - (base64Url.length % 4)) % 4);
    const base64 = (base64Url + padding).replace(/-/g, '+').replace(/_/g, '/');
    const rawData = atob(base64);
    const outputArray = new Uint8Array(rawData.length);
    for (let i = 0; i < rawData.length; ++i) {
        outputArray[i] = rawData.charCodeAt(i);
    }
    return outputArray;
}

export async function isPlatformPasskeySupported() {
    if (typeof window === 'undefined' || !window.PublicKeyCredential) return false;
    try {
        if (typeof PublicKeyCredential.getClientCapabilities === 'function') {
            const caps = await PublicKeyCredential.getClientCapabilities();
            if (caps && typeof caps.passkeyPlatformAuthenticator === 'boolean') {
                return caps.passkeyPlatformAuthenticator;
            }
        }
        if (typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === 'function') {
            return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
        }
    } catch {
        return false;
    }
    return true;
}

function detectOsInfo() {
    if (typeof navigator === 'undefined') return 'unknown';
    const ua = navigator.userAgent || '';
    if (/Mac OS X|Macintosh/i.test(ua)) return 'macOS';
    if (/Windows/i.test(ua)) return 'Windows';
    if (/iPhone|iPad/i.test(ua)) return 'iOS/iPadOS';
    if (/Android/i.test(ua)) return 'Android';
    if (/Linux/i.test(ua)) return 'Linux';
    return navigator.platform || 'unknown';
}

/**
 * 第7章準拠 WebAuthn パスキー登録クライアント
 * - publicKeySpki 等の平文公開鍵送信は完全廃止し、attestationObject のみをサーバー側で COSE 検証する
 * - 2件目以降の追加登録は reauthProof (intent=passkey_register) を必須とし、リカバリ時は enrollSessionId を渡す
 */
export async function registerPasskeyClient(deviceName = '', extraOpts = {}) {
    const optRes = await window.fetch('/api/auth/passkey/register/options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
            require_device_bound: Boolean(extraOpts.requireDeviceBound)
        })
    });
    const optPayload = await optRes.json().catch(() => ({}));
    if (!optRes.ok) {
        throw new Error(optPayload.message || optPayload.error || 'パスキー登録オプションの取得に失敗しました。');
    }

    const challengeId = optPayload.challenge_id || optPayload.challengeId;
    const rawOptions = optPayload.options || optPayload;

    let publicKeyOptions;
    if (typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function') {
        publicKeyOptions = PublicKeyCredential.parseCreationOptionsFromJSON(rawOptions);
    } else {
        publicKeyOptions = {
            ...rawOptions,
            challenge: base64UrlToUint8Array(rawOptions.challenge),
            user: {
                ...rawOptions.user,
                id: base64UrlToUint8Array(rawOptions.user.id)
            },
            excludeCredentials: (rawOptions.excludeCredentials || []).map((cred) => ({
                ...cred,
                id: base64UrlToUint8Array(cred.id)
            }))
        };
    }

    const cred = await navigator.credentials.create({ publicKey: publicKeyOptions });
    if (!cred || !cred.response) {
        throw new Error('パスキーの作成がキャンセルされました。');
    }

    const attestationResponse = cred.response;
    const transports = typeof attestationResponse.getTransports === 'function'
        ? attestationResponse.getTransports()
        : [];
    const defaultLabel = deviceName || `${detectOsInfo()} Passkey`;
    const rpId = rawOptions?.rp?.id || window.location.hostname;

    let verifyRes;
    try {
        verifyRes = await window.fetch('/api/auth/passkey/register/verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'include',
            body: JSON.stringify({
                challenge_id: challengeId,
                device_label: defaultLabel,
                os_info: detectOsInfo(),
                reauth_proof: extraOpts.reauthProof || null,
                enroll_session_id: extraOpts.enrollSessionId || null,
                response: {
                    id: cred.id,
                    rawId: bufferToBase64Url(cred.rawId),
                    type: cred.type,
                    response: {
                        clientDataJSON: bufferToBase64Url(attestationResponse.clientDataJSON),
                        attestationObject: bufferToBase64Url(attestationResponse.attestationObject),
                        transports
                    }
                }
            })
        });
    } catch (networkErr) {
        if (typeof PublicKeyCredential.signalUnknownCredential === 'function') {
            try {
                await PublicKeyCredential.signalUnknownCredential({
                    rpId,
                    credentialId: cred.id
                });
            } catch {
                // ignore signal cleanup error
            }
        }
        throw networkErr;
    }

    const verifyData = await verifyRes.json().catch(() => ({}));
    if (!verifyRes.ok) {
        if (typeof PublicKeyCredential.signalUnknownCredential === 'function') {
            try {
                await PublicKeyCredential.signalUnknownCredential({
                    rpId,
                    credentialId: cred.id
                });
            } catch {
                // ignore signal cleanup error
            }
        }
        throw new Error(verifyData.message || verifyData.error || 'パスキーの登録検証に失敗しました。');
    }
    return verifyData;
}

/**
 * 第7章準拠 WebAuthn パスキー再認証・ロック解除クライアント
 * - UV=1 必須・signCount クローン検知・セッションローテーションを伴う正規検証を実施
 */
export async function authenticateWithPasskeyClient(expectedUserId = null) {
    const optRes = await window.fetch('/api/auth/passkey/login/options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({})
    });
    const optPayload = await optRes.json().catch(() => ({}));
    if (!optRes.ok) {
        const err = new Error(optPayload.message || optPayload.error || 'パスキー認証オプションの取得に失敗しました。');
        err.code = optPayload.code;
        throw err;
    }

    const challengeId = optPayload.challenge_id || optPayload.challengeId;
    const rawOptions = optPayload.options || optPayload;

    const publicKeyOptions = {
        ...rawOptions,
        challenge: base64UrlToUint8Array(rawOptions.challenge),
        userVerification: 'required',
        allowCredentials: Array.isArray(rawOptions.allowCredentials)
            ? rawOptions.allowCredentials.map((cred) => ({
                ...cred,
                id: base64UrlToUint8Array(cred.id)
            }))
            : undefined
    };

    const cred = await navigator.credentials.get({ publicKey: publicKeyOptions });
    if (!cred || !cred.response) {
        throw new Error('パスキー認証がキャンセルされました。');
    }

    const assertionResponse = cred.response;
    const verifyRes = await window.fetch('/api/auth/passkey/login/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
            challenge_id: challengeId,
            expected_user_id: expectedUserId || undefined,
            response: {
                id: cred.id,
                rawId: bufferToBase64Url(cred.rawId),
                type: cred.type,
                response: {
                    clientDataJSON: bufferToBase64Url(assertionResponse.clientDataJSON),
                    authenticatorData: bufferToBase64Url(assertionResponse.authenticatorData),
                    signature: bufferToBase64Url(assertionResponse.signature),
                    userHandle: assertionResponse.userHandle
                        ? bufferToBase64Url(assertionResponse.userHandle)
                        : null
                }
            }
        })
    });

    const verifyData = await verifyRes.json().catch(() => ({}));
    if (!verifyRes.ok) {
        const err = new Error(verifyData.message || verifyData.error || 'パスキー認証の検証に失敗しました。');
        err.code = verifyData.code;
        throw err;
    }
    return verifyData;
}

const SessionLockModal = ({
    isOpen,
    user,
    config = {},
    lockCycleCount = 1,
    idleMinutes = 10,
    maxLockCount = 3,
    revokedRole = null,
    onUnlock,
    onLogout
}) => {
    const dialogRef = useRef(null);
    const [loading, setLoading] = useState(false);
    const [errorMessage, setErrorMessage] = useState('');
    const [hasPasskeys, setHasPasskeys] = useState(false);
    const [passkeySupported, setPasskeySupported] = useState(false);
    const [passkeyPolicyEnforced, setPasskeyPolicyEnforced] = useState(false);

    const isGoogleUnlockAllowed = !(
        passkeyPolicyEnforced ||
        config?.enforcePasskeyLogin === true ||
        config?.enforce_passkey_login === true ||
        config?.operationMode === 'enterprise_strict' ||
        config?.operation_mode === 'enterprise_strict' ||
        user?.operation_mode === 'enterprise_strict' ||
        (Array.isArray(config?.allowedAuthMethods) && !config.allowedAuthMethods.includes('google_oauth')) ||
        (Array.isArray(config?.allowed_auth_methods) && !config.allowed_auth_methods.includes('google_oauth'))
    );

    useEffect(() => {
        const dialog = dialogRef.current;
        if (!dialog) return;
        if (isOpen) {
            if (!dialog.open) {
                dialog.showModal();
            }
        } else if (dialog.open) {
            dialog.close();
        }
    }, [isOpen]);

    useEffect(() => {
        if (!isOpen) return;
        setErrorMessage('');

        isPlatformPasskeySupported().then(setPasskeySupported);

        window.fetch('/api/auth/passkey/list', { cache: 'no-store', credentials: 'include' })
            .then((r) => (r.ok ? r.json() : null))
            .then((data) => {
                if (data) {
                    const active = (Array.isArray(data.passkeys) ? data.passkeys : []).filter(
                        (pk) => (pk.status || 'ACTIVE') === 'ACTIVE'
                    );
                    setHasPasskeys(active.length > 0);
                } else {
                    setHasPasskeys(Boolean(user?.hasPasskeys));
                }
            })
            .catch(() => setHasPasskeys(Boolean(user?.hasPasskeys)));

        window.fetch('/api/tenant/passkey-policy', { cache: 'no-store', credentials: 'include' })
            .then((r) => (r.ok ? r.json() : null))
            .then((data) => {
                const pol = data?.policy || data;
                if (
                    data?.operationMode === 'enterprise_strict' ||
                    pol?.enforce_passkey_login === true ||
                    (Array.isArray(pol?.allowed_auth_methods) && !pol.allowed_auth_methods.includes('google_oauth') && pol.enforce_passkey_reauth === true)
                ) {
                    setPasskeyPolicyEnforced(true);
                } else {
                    setPasskeyPolicyEnforced(false);
                }
            })
            .catch(() => {});
    }, [isOpen]);

    // R2-U1: session-lock API の応答で user.hasPasskeys が非同期更新された場合も反映する
    useEffect(() => {
        if (user?.hasPasskeys) {
            setHasPasskeys(true);
        }
    }, [user?.hasPasskeys]);

    const verifyUnlockedSameUser = (candidateUser) => {
        if (!user) return true;
        if (!candidateUser || typeof candidateUser !== 'object') return false;
        const lockedUuid = user.user_uuid || null;
        const unlockedUuid = candidateUser.user_uuid || candidateUser.user_id || null;
        const lockedEmail = user.email ? String(user.email).toLowerCase() : null;
        const unlockedEmail = candidateUser.email ? String(candidateUser.email).toLowerCase() : null;
        const lockedId = user.id !== undefined && user.id !== null ? String(user.id) : null;
        const unlockedId = candidateUser.id !== undefined && candidateUser.id !== null ? String(candidateUser.id) : null;

        if (lockedUuid && unlockedUuid && lockedUuid !== unlockedUuid) return false;
        if (lockedEmail && unlockedEmail && lockedEmail !== unlockedEmail) return false;
        if (!lockedUuid && lockedId && unlockedId && lockedId !== unlockedId) return false;

        return Boolean(
            (lockedUuid && unlockedUuid && lockedUuid === unlockedUuid) ||
            (!lockedUuid && lockedEmail && unlockedEmail && lockedEmail === unlockedEmail) ||
            (!lockedUuid && !lockedEmail && lockedId && unlockedId && lockedId === unlockedId)
        );
    };

    const handlePasskeyUnlock = async () => {
        setLoading(true);
        setErrorMessage('');
        try {
            const expectedUuid = user?.user_uuid || null;
            const data = await authenticateWithPasskeyClient(expectedUuid);
            const candidate = data?.user || (data?.user_id ? { user_uuid: data.user_id, user_id: data.user_id } : null);
            if (!verifyUnlockedSameUser(candidate)) {
                setErrorMessage('ロック中のユーザーと異なるアカウントのパスキーが検知されたため、ログアウトします。');
                setTimeout(() => onLogout && onLogout(), 1500);
                return;
            }
            onUnlock(candidate);
        } catch (err) {
            if (err?.code === 'LOCK_USER_MISMATCH') {
                setErrorMessage('ロック中のユーザーと異なるアカウントのパスキーが検知されたため、ログアウトします。');
                setTimeout(() => onLogout && onLogout(), 1500);
            } else if (err?.code === 'PASSKEY_CLONE_DETECTED') {
                setErrorMessage('認証器のクローン疑いを検知したためセッションを強制終了します。');
                setTimeout(() => onLogout && onLogout(), 1500);
            } else if (err?.name === 'NotAllowedError') {
                setErrorMessage('パスキー認証がキャンセルされたか、タイムアウトしました。');
            } else {
                setErrorMessage(err?.message || 'パスキーによるロック解除に失敗しました。');
            }
        } finally {
            setLoading(false);
        }
    };

    const googleReauth = useGoogleLogin({
        flow: 'auth-code',
        onSuccess: async (codeResponse) => {
            setLoading(true);
            setErrorMessage('');
            try {
                const res = await window.fetch('/api/auth/unlock-google', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'include',
                    body: JSON.stringify({ code: codeResponse.code })
                });
                const data = await res.json().catch(() => ({}));
                if (!res.ok) {
                    setErrorMessage(data.message || data.error || 'Google再認証に失敗しました。');
                    return;
                }
                if (data?.user) {
                    if (!verifyUnlockedSameUser(data.user)) {
                        setErrorMessage('ロック中のユーザーと異なるアカウントが選択されたため、ログアウトします。');
                        if (onLogout) onLogout();
                        return;
                    }
                    onUnlock(data.user);
                }
            } catch {
                setErrorMessage('サーバー通信エラーによりロック解除に失敗しました。');
            } finally {
                setLoading(false);
            }
        },
        onError: () => {
            setErrorMessage('Google認証ポップアップが閉じられたか、認証に失敗しました。');
        }
    });

    const remainingCycles = Math.max(0, maxLockCount - lockCycleCount);
    const remainingMinutes = remainingCycles * idleMinutes;

    return (
        <>
            <style>{`
                dialog.zta-session-lock-dialog:modal {
                    overscroll-behavior: contain;
                    max-width: 100vw;
                    max-height: 100vh;
                    width: 100vw;
                    height: 100vh;
                    margin: 0;
                    padding: 0;
                    border: none;
                    background: transparent;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                }
                dialog.zta-session-lock-dialog::backdrop {
                    background: rgba(10, 14, 24, 0.72);
                    backdrop-filter: blur(14px);
                    -webkit-backdrop-filter: blur(14px);
                    overflow: hidden;
                    overscroll-behavior: contain;
                }
            `}</style>
            <dialog
                ref={dialogRef}
                closedby="none"
                aria-labelledby="session-lock-title"
                onCancel={(e) => e.preventDefault()}
                className="zta-session-lock-dialog z-[99999]"
            >
                <div className="w-[460px] max-w-[92vw] bg-gray-900/90 border border-white/20 rounded-2xl shadow-2xl p-7 text-white backdrop-blur-2xl">
                    {/* Top Security Badge */}
                    <div className="flex items-center justify-between mb-5">
                        <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-semibold bg-amber-500/20 text-amber-300 border border-amber-400/30">
                            <span>🔒</span>
                            <span>ZTA セッション保護ロック中</span>
                        </span>
                        <span className="text-xs font-mono text-gray-300 bg-white/10 px-2.5 py-1 rounded-md border border-white/10">
                            {idleMinutes}分タイムアウト: {lockCycleCount} / {maxLockCount} 回目
                        </span>
                    </div>

                    {/* User Avatar & Identity */}
                    <div className="flex flex-col items-center text-center mb-5">
                        <div className="relative mb-3">
                            <img
                                src={user?.avatar_url || user?.picture || 'https://ui-avatars.com/api/?name=User&background=random'}
                                alt={user?.display_name || user?.name || 'User'}
                                className="w-20 h-20 rounded-full object-cover border-2 border-amber-400/60 shadow-lg"
                            />
                            <span
                                className="absolute bottom-0 right-0 w-5 h-5 rounded-full bg-gray-600 border-2 border-gray-900 flex items-center justify-center text-[10px]"
                                title="Virtual Office: Offline"
                            >
                                ⚫
                            </span>
                        </div>
                        <h2 id="session-lock-title" className="text-xl font-bold text-white">
                            {user?.display_name || user?.name || 'User'}
                        </h2>
                        <p className="text-xs text-gray-400 mt-0.5">{user?.email}</p>
                    </div>

                    {/* Notification Notice */}
                    <div className="bg-amber-500/10 border border-amber-400/30 rounded-xl p-3.5 mb-4 text-xs text-amber-100 leading-relaxed">
                        <p className="font-semibold text-amber-200 mb-1">
                            ⚠️ {idleMinutes}分間操作がなかったためセッションを一時ロックしました
                        </p>
                        <p className="text-amber-100/90">
                            再開するには登録済みパスキー（UV=1 生体認証／PIN）または正規の再認証を行ってください。ロック中の新規パスキー追加登録はセキュリティ上禁止されています。
                        </p>
                        <p className="mt-2 text-[11px] text-amber-300/90 border-t border-amber-400/20 pt-1.5">
                            ※ あと <strong>{remainingCycles}回（約{remainingMinutes}分）</strong> 無操作が継続すると（計{maxLockCount}回達成時）、自動的に完全ログアウトされます。
                        </p>
                    </div>

                    {revokedRole && (
                        <div className="bg-indigo-500/15 border border-indigo-400/40 rounded-xl p-3.5 mb-4 text-xs text-indigo-100 leading-relaxed">
                            <p className="font-semibold text-indigo-200 flex items-center gap-1.5 mb-1">
                                <span>🛡️</span>
                                <span>特権ロールを通常権限へ自動復帰しました</span>
                            </p>
                            <p className="text-indigo-100/90">
                                セキュリティ保護のため、昇格中だった特権ロール（<span className="font-mono font-bold text-white">{revokedRole}</span>）を通常権限へ自動復帰しました。ロック解除後に管理操作が必要な場合は、再度 Change Role を実行してください。
                            </p>
                        </div>
                    )}

                    {errorMessage && (
                        <div className="mb-4 px-3.5 py-2.5 rounded-lg bg-red-500/20 border border-red-400/40 text-xs text-red-200">
                            {errorMessage}
                        </div>
                    )}

                    {/* Unlock Action Buttons */}
                    <div className="space-y-2.5">
                        {hasPasskeys && passkeySupported && (
                            <button
                                type="button"
                                disabled={loading}
                                onClick={handlePasskeyUnlock}
                                className="w-full py-3 px-4 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-semibold text-sm shadow-lg shadow-blue-600/30 transition flex items-center justify-center gap-2 cursor-pointer"
                            >
                                <span>🔑</span>
                                <span>{loading ? '認証確認中...' : 'パスキー（Touch ID / 生体認証）でロック解除'}</span>
                            </button>
                        )}

                        {isGoogleUnlockAllowed && (
                            <button
                                type="button"
                                disabled={loading}
                                onClick={() => googleReauth()}
                                className={`w-full py-3 px-4 rounded-xl font-semibold text-sm transition flex items-center justify-center gap-2 cursor-pointer ${
                                    hasPasskeys && passkeySupported
                                        ? 'bg-white/10 hover:bg-white/20 text-white border border-white/20'
                                        : 'bg-blue-600 hover:bg-blue-500 text-white shadow-lg shadow-blue-600/30'
                                } disabled:opacity-50`}
                            >
                                <span>🌐</span>
                                <span>{loading ? '認証処理中...' : 'Google アカウントで再認証してロック解除'}</span>
                            </button>
                        )}

                        {!hasPasskeys && (
                            <p className="text-[11px] text-gray-300 bg-white/5 border border-white/10 rounded-lg px-3 py-2 leading-relaxed">
                                ※ 登録済みパスキーがありません。再認証でロック解除後、「システム設定 → 一般（ユーザー設定）」からパスキーを登録してください。
                            </p>
                        )}
                    </div>

                    {/* Footer Manual Logout */}
                    <div className="mt-5 pt-4 border-t border-white/10 flex items-center justify-between text-xs text-gray-400">
                        <span>別アカウントで入り直す場合</span>
                        <button
                            type="button"
                            disabled={loading}
                            onClick={onLogout}
                            className="text-red-300 hover:text-red-200 font-medium underline cursor-pointer"
                        >
                            完全にログアウトする
                        </button>
                    </div>
                </div>
            </dialog>
        </>
    );
};

export default SessionLockModal;
