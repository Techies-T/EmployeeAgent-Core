import React, { useState, useEffect } from 'react';
import { useGoogleLogin } from '@react-oauth/google';
import {
    base64UrlToUint8Array,
    bufferToBase64Url,
    isPlatformPasskeySupported,
    registerPasskeyClient
} from './SessionLockModal';
import { getDeviceDpopBindingHash, createDpopProof } from '../utils/dpopClient';

const LoginScreen = ({ config = {}, onLogin, authNotice = '', onClearNotice }) => {
    const [currentTime, setCurrentTime] = useState(new Date());
    const [isLoading, setIsLoading] = useState(false);
    const [loginError, setLoginError] = useState('');
    const [statusMessage, setStatusMessage] = useState('');
    const [passkeySupported, setPasskeySupported] = useState(true);

    // Recovery Token 再登録フロー
    const [showRecovery, setShowRecovery] = useState(false);
    const [recoveryBindingHash, setRecoveryBindingHash] = useState('');
    const [recoveryHashCopied, setRecoveryHashCopied] = useState(false);
    const [recoveryTokenInput, setRecoveryTokenInput] = useState('');
    const [recoveryDeviceLabel, setRecoveryDeviceLabel] = useState('');
    const [enrollSession, setEnrollSession] = useState(null);

    // M-01: パスキー強制ポリシーまたは Enterprise Strict 時は Google OAuth フォールバックボタンを非表示化
    const isGoogleLoginAllowed = !(
        config?.enforcePasskeyLogin === true ||
        config?.enforce_passkey_login === true ||
        config?.operationMode === 'enterprise_strict' ||
        config?.operation_mode === 'enterprise_strict' ||
        (Array.isArray(config?.allowedAuthMethods) && !config.allowedAuthMethods.includes('google_oauth')) ||
        (Array.isArray(config?.allowed_auth_methods) && !config.allowed_auth_methods.includes('google_oauth'))
    );

    useEffect(() => {
        const timer = setInterval(() => {
            setCurrentTime(new Date());
        }, 1000);
        return () => clearInterval(timer);
    }, []);

    useEffect(() => {
        isPlatformPasskeySupported().then((supported) => {
            setPasskeySupported(supported || Boolean(window.PublicKeyCredential));
        });
    }, []);

    const handlePasskeyLogin = async () => {
        setIsLoading(true);
        setLoginError('');
        setStatusMessage('');
        if (onClearNotice) onClearNotice();

        try {
            if (!window.PublicKeyCredential || !navigator.credentials) {
                throw new Error('このブラウザはパスキー（WebAuthn）に対応していません。');
            }

            const optRes = await fetch('/api/auth/passkey/login/options', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'include',
                body: JSON.stringify({})
            });
            const optData = await optRes.json().catch(() => ({}));
            if (!optRes.ok) {
                throw new Error(optData.message || optData.error || 'パスキーログインチャレンジの取得に失敗しました。');
            }

            const pubKey = optData.options || optData;
            const publicKeyOptions = {
                ...pubKey,
                challenge: base64UrlToUint8Array(pubKey.challenge),
                userVerification: 'required'
            };

            const assertion = await navigator.credentials.get({ publicKey: publicKeyOptions });
            if (!assertion || !assertion.response) {
                throw new Error('パスキー認証がキャンセルされました。');
            }

            const verifyRes = await fetch('/api/auth/passkey/login/verify', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'include',
                body: JSON.stringify({
                    challenge_id: optData.challenge_id,
                    response: {
                        id: assertion.id,
                        rawId: bufferToBase64Url(assertion.rawId),
                        type: assertion.type,
                        response: {
                            clientDataJSON: bufferToBase64Url(assertion.response.clientDataJSON),
                            authenticatorData: bufferToBase64Url(assertion.response.authenticatorData),
                            signature: bufferToBase64Url(assertion.response.signature),
                            userHandle: assertion.response.userHandle
                                ? bufferToBase64Url(assertion.response.userHandle)
                                : null
                        }
                    }
                })
            });

            const verifyData = await verifyRes.json().catch(() => ({}));
            if (!verifyRes.ok) {
                if (verifyData.code === 'PASSKEY_CLONE_DETECTED') {
                    throw new Error('認証器のクローン疑いを検知したため、当該パスキーを凍結しました。管理者へ連絡してください。');
                }
                throw new Error(verifyData.message || verifyData.error || 'パスキーによるログインに失敗しました。');
            }

            let resolvedUser = verifyData.user || null;
            if (!resolvedUser) {
                try {
                    const meRes = await fetch('/api/auth/me', { credentials: 'include', cache: 'no-store' });
                    if (meRes.ok) {
                        const meData = await meRes.json();
                        resolvedUser = meData?.user || meData;
                    }
                } catch {
                    // fallback below
                }
            }

            onLogin(
                resolvedUser || {
                    id: verifyData.user_id,
                    user_uuid: verifyData.user_id,
                    role: 'user',
                    passkey_id: verifyData.passkey_id,
                    family_id: verifyData.family_id
                }
            );
        } catch (err) {
            if (err?.name === 'NotAllowedError') {
                setLoginError('パスキー認証がキャンセルされたか、タイムアウトしました。');
            } else {
                setLoginError(err?.message || 'パスキーログインに失敗しました。');
            }
        } finally {
            setIsLoading(false);
        }
    };

    useEffect(() => {
        if (!showRecovery) return;
        getDeviceDpopBindingHash()
            .then((hash) => setRecoveryBindingHash(hash))
            .catch(() => {});
    }, [showRecovery]);

    const handleConsumeRecoveryToken = async (e) => {
        e.preventDefault();
        if (!recoveryTokenInput.trim()) {
            setLoginError('IAM 管理者から発行された Recovery Token を入力してください。');
            return;
        }
        setIsLoading(true);
        setLoginError('');
        setStatusMessage('');
        try {
            // M-09 / M-c: 非抽出秘密鍵によるワンタイム DPoP 証明のみを送信し、ベアラー値としてのハッシュ自己申告は行わない
            const dpopProof = await createDpopProof('POST', '/api/auth/passkey/recovery/consume');
            const res = await fetch('/api/auth/passkey/recovery/consume', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    DPoP: dpopProof
                },
                credentials: 'include',
                body: JSON.stringify({
                    recovery_token: recoveryTokenInput.trim()
                })
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) {
                throw new Error(data.message || data.error || 'Recovery Token の検証に失敗しました。');
            }
            setEnrollSession({
                enrollSessionId: data.enroll_session_id,
                enrollExpiresAt: data.enroll_expires_at,
                targetUserId: data.target_user_id
            });
            setRecoveryTokenInput('');
            setStatusMessage('Recovery Token と DPoP 端末鍵証明を確認しました（既存セッション・旧パスキーは全失効済み）。5分以内に新しいパスキーを登録してください。');
        } catch (err) {
            setLoginError(err?.message || 'Recovery Token の処理に失敗しました。');
        } finally {
            setIsLoading(false);
        }
    };

    const handleEnrollAfterRecovery = async () => {
        if (!enrollSession?.enrollSessionId) return;
        setIsLoading(true);
        setLoginError('');
        try {
            await registerPasskeyClient(recoveryDeviceLabel.trim() || 'Recovery Passkey', {
                enrollSessionId: enrollSession.enrollSessionId
            });
            setEnrollSession(null);
            setShowRecovery(false);
            setRecoveryDeviceLabel('');
            setStatusMessage('新しいパスキーを登録しました。「パスキーでサインイン」からログインしてください。');
        } catch (err) {
            setLoginError(err?.message || '復旧用パスキーの登録に失敗しました。');
        } finally {
            setIsLoading(false);
        }
    };

    const login = useGoogleLogin({
        onSuccess: async (codeResponse) => {
            setIsLoading(true);
            setLoginError('');
            setStatusMessage('');
            if (onClearNotice) onClearNotice();
            try {
                const response = await fetch('/api/auth/google', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    credentials: 'include',
                    body: JSON.stringify({ code: codeResponse.code })
                });

                if (response.ok) {
                    const data = await response.json();
                    onLogin(data.user);
                } else {
                    const errData = await response.json().catch(() => ({}));
                    setLoginError(errData.message || errData.error || 'ログインに失敗しました。権限を確認してください。');
                }
            } catch {
                setLoginError('サーバーとの通信に失敗しました。');
            } finally {
                setIsLoading(false);
            }
        },
        onError: (err) => {
            setLoginError(`Google認証エラーが発生しました (${err?.error_description || err?.error || 'OAuth popup failed'})。`);
        },
        onNonOAuthError: (nonOAuthErr) => {
            if (nonOAuthErr?.type === 'popup_failed_to_open') {
                setLoginError('Googleログインのポップアップがブラウザにブロックされました。ポップアップを許可してください。');
            } else if (nonOAuthErr?.type === 'popup_closed' && !isLoading) {
                setLoginError('Googleログインのウィンドウが閉じられました。');
            }
        },
        flow: 'auth-code',
        scope: 'https://www.googleapis.com/auth/drive https://www.googleapis.com/auth/calendar',
        prompt: 'consent'
    });

    const displayMessage = loginError || authNotice;

    return (
        <div
            className="w-full h-screen bg-cover bg-center flex flex-col items-center justify-center text-white relative overflow-hidden"
            style={{
                height: '100dvh',
                background: 'linear-gradient(135deg, #0f172a 0%, #1e1b4b 50%, #311042 100%)',
                backgroundImage: 'url("https://images.unsplash.com/photo-1477346611705-65d1883cee1e?q=80&w=2070&auto=format&fit=crop")'
            }}
        >
            {/* Backdrop Blur */}
            <div className="absolute inset-0 backdrop-blur-md bg-black/35"></div>

            {/* Date and Time */}
            <div className="absolute top-10 sm:top-14 flex flex-col items-center z-10">
                <div className="text-5xl sm:text-6xl font-thin tracking-wider">
                    {currentTime.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit', hour12: false })}
                </div>
                <div className="text-lg sm:text-xl font-medium mt-2">
                    {currentTime.toLocaleDateString('en-US', { weekday: 'long', month: 'long', day: 'numeric' })}
                </div>
            </div>

            {/* Login Container */}
            <div className="z-10 flex flex-col items-center mt-16 sm:mt-20 px-4 max-w-md w-full">
                {displayMessage && (
                    <div className="mb-4 w-full px-4 py-3 rounded-xl bg-amber-500/20 border border-amber-400/40 backdrop-blur-xl text-amber-100 text-xs sm:text-sm text-center shadow-lg">
                        ⚠️ {displayMessage}
                    </div>
                )}

                {statusMessage && (
                    <div className="mb-4 w-full px-4 py-3 rounded-xl bg-emerald-500/20 border border-emerald-400/40 backdrop-blur-xl text-emerald-100 text-xs sm:text-sm text-center shadow-lg">
                        ✅ {statusMessage}
                    </div>
                )}

                {/* Avatar */}
                <div className="w-20 h-20 sm:w-24 sm:h-24 rounded-full bg-gradient-to-br from-indigo-500 via-purple-600 to-pink-500 mb-4 overflow-hidden shadow-2xl border-2 border-white/30 flex items-center justify-center">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" className="w-11 h-11 text-white/95">
                        <path d="M12 2a4 4 0 0 1 4 4v2a4 4 0 0 1-8 0V6a4 4 0 0 1 4-4z" />
                        <path d="M16 14H8a4 4 0 0 0-4 4v2h16v-2a4 4 0 0 0-4-4z" />
                    </svg>
                </div>

                {/* User Name */}
                <div className="text-xl sm:text-2xl font-semibold mb-1 text-shadow-sm">Employee Agent Core</div>
                <div className="text-xs text-white/65 mb-6">Zero Trust & Phishing-Resistant Workspace</div>

                {/* Primary Auth Actions */}
                <div className="flex flex-col items-center gap-3 w-full max-w-xs">
                    {passkeySupported && (
                        <button
                            type="button"
                            onClick={handlePasskeyLogin}
                            disabled={isLoading}
                            className="w-full bg-blue-600 hover:bg-blue-500 text-white px-6 py-3 rounded-full font-semibold flex items-center justify-center gap-2.5 transition-all transform hover:scale-[1.02] disabled:opacity-50 shadow-xl shadow-blue-600/30 cursor-pointer"
                        >
                            <span>🔑</span>
                            <span>{isLoading ? '認証中...' : 'パスキーでサインイン (FIDO2)'}</span>
                        </button>
                    )}

                    {isGoogleLoginAllowed && (
                        <button
                            type="button"
                            onClick={() => login()}
                            disabled={isLoading}
                            className="w-full bg-white/95 text-black px-6 py-2.5 rounded-full font-medium flex items-center justify-center gap-2.5 hover:bg-white transition-all disabled:opacity-50 shadow-lg cursor-pointer text-sm"
                        >
                            {isLoading ? (
                                <span>Signing in...</span>
                            ) : (
                                <>
                                    <svg className="w-4 h-4" viewBox="0 0 24 24">
                                        <path fill="#4285F4" d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17z" />
                                        <path fill="#34A853" d="M12 24c3.3 0 6.08-1.09 8.1-2.96l-3.88-3.05c-1.08.72-2.45 1.16-4.22 1.16-3.24 0-5.98-2.19-6.96-5.14H1.05v3.14C3.06 21.14 7.21 24 12 24z" />
                                        <path fill="#FBBC05" d="M5.04 14.01c-.25-.72-.38-1.49-.38-2.28s.13-1.56.38-2.28V6.31H1.05C.38 7.64 0 9.14 0 11.73s.38 4.09 1.05 5.42l3.99-3.14z" />
                                        <path fill="#EA4335" d="M12 4.75c1.79 0 3.41.62 4.68 1.82l3.51-3.51C18.07 1.19 15.3 0 12 0 7.21 0 3.06 2.86 1.05 6.85l3.99 3.14c.98-2.95 3.72-5.24 6.96-5.24z" />
                                    </svg>
                                    <span>Sign in with Google (初回/Solo)</span>
                                </>
                            )}
                        </button>
                    )}

                    <button
                        type="button"
                        onClick={() => {
                            setShowRecovery((prev) => !prev);
                            setLoginError('');
                        }}
                        className="mt-1 text-xs text-white/75 hover:text-white underline cursor-pointer"
                    >
                        {showRecovery ? 'リカバリ入力を閉じる' : '端末を紛失された方（Recovery Token で再登録）'}
                    </button>
                </div>

                {/* Recovery Token Re-Enrollment Drawer */}
                {showRecovery && (
                    <div className="mt-4 w-full bg-slate-900/85 border border-white/20 rounded-2xl p-4 backdrop-blur-xl shadow-2xl text-left">
                        <div className="text-xs font-semibold text-amber-200 mb-2">
                            🛡️ 端末紛失リカバリ（4-eyes Recovery Token）
                        </div>
                        {!enrollSession ? (
                            <form onSubmit={handleConsumeRecoveryToken} className="space-y-2.5">
                                <p className="text-[11px] text-white/70 leading-relaxed">
                                    1. 下の「端末バインディングハッシュ」をコピーして IAM 管理者へ OOB 本人確認時に伝え、Recovery Token の発行を受けてください。
                                </p>
                                {recoveryBindingHash && (
                                    <div className="p-2 rounded-lg bg-black/50 border border-white/15 space-y-1">
                                        <div className="flex items-center justify-between text-[10px] text-amber-200">
                                            <span>この端末のバインディングハッシュ (SHA-256)</span>
                                            <button
                                                type="button"
                                                onClick={() => {
                                                    navigator.clipboard?.writeText(recoveryBindingHash).then(() => {
                                                        setRecoveryHashCopied(true);
                                                        setTimeout(() => setRecoveryHashCopied(false), 2000);
                                                    }).catch(() => {});
                                                }}
                                                className="px-2 py-0.5 rounded bg-white/10 hover:bg-white/20 text-white cursor-pointer"
                                            >
                                                {recoveryHashCopied ? 'コピー済' : 'コピー'}
                                            </button>
                                        </div>
                                        <div className="font-mono text-[10px] text-white/85 break-all select-all">
                                            {recoveryBindingHash}
                                        </div>
                                    </div>
                                )}
                                <p className="text-[11px] text-white/70 leading-relaxed">
                                    2. 発行されたワンタイム Recovery Token を入力してください（消費と同時に旧パスキーと既存セッションはすべて失効します）。
                                </p>
                                <input
                                    type="password"
                                    value={recoveryTokenInput}
                                    onChange={(e) => setRecoveryTokenInput(e.target.value)}
                                    placeholder="Recovery Token を貼り付け"
                                    className="w-full px-3 py-2 rounded-lg bg-black/40 border border-white/20 text-xs text-white placeholder-white/40 focus:outline-none focus:border-blue-400"
                                />
                                <button
                                    type="submit"
                                    disabled={isLoading}
                                    className="w-full py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold transition cursor-pointer disabled:opacity-50"
                                >
                                    {isLoading ? '検証中...' : 'Recovery Token を検証して旧鍵をリセット'}
                                </button>
                            </form>
                        ) : (
                            <div className="space-y-2.5">
                                <p className="text-[11px] text-emerald-200">
                                    有効期限（5分限定）: {enrollSession.enrollExpiresAt ? new Date(enrollSession.enrollExpiresAt).toLocaleTimeString() : '-'}
                                </p>
                                <input
                                    type="text"
                                    value={recoveryDeviceLabel}
                                    onChange={(e) => setRecoveryDeviceLabel(e.target.value)}
                                    placeholder="新しい端末名 (例: MacBook Pro / YubiKey 5)"
                                    className="w-full px-3 py-2 rounded-lg bg-black/40 border border-white/20 text-xs text-white placeholder-white/40 focus:outline-none focus:border-emerald-400"
                                />
                                <button
                                    type="button"
                                    disabled={isLoading}
                                    onClick={handleEnrollAfterRecovery}
                                    className="w-full py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition cursor-pointer disabled:opacity-50"
                                >
                                    {isLoading ? '登録中...' : '🔑 新しいパスキーを登録する'}
                                </button>
                            </div>
                        )}
                    </div>
                )}
            </div>

            {/* Bottom Controls */}
            <div className="absolute bottom-6 sm:bottom-8 flex flex-col items-center text-white/50 text-xs z-10">
                <div>Zero Trust Phishing-Resistant Auth Enforced</div>
            </div>
        </div>
    );
};

export default LoginScreen;
