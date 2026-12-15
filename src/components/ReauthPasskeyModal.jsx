import React, { useState } from 'react';
import { createPortal } from 'react-dom';

const INTENT_LABELS = {
    assume_role: 'Change Role（管理ロール昇格）',
    breakglass: 'Break-Glass（緊急特権 Root 昇格）',
    breakglass_assume: 'Break-Glass（緊急特権 Root 昇格）',
    jit_request: 'JIT 権限委任申請',
    jit_approve: 'JIT 権限委任承認',
    jit_push_grant: 'JIT 権限プッシュ付与',
    iam_control_assign: 'IAM 統制ロール割り当て・変更',
    iam_role_unassign: 'IAM 管理ロール剥奪',
    iam_boundary_update: 'Permission Boundary 更新',
    iam_role_assign: 'IAM ロール割り当て・権限変更',
    mode_downgrade: 'テナント運用モード変更',
    governance_mode_change: 'テナント運用モード変更',
    passkey_register: '新規パスキー追加登録',
    passkey_revoke: 'パスキー失効・削除',
    passkey_policy_update: 'パスキーポリシー変更',
    passkey_recovery_issue: 'Recovery Token 起票・発行',
    passkey_recovery_approve: 'Recovery Token 4-eyes 承認',
    'four_eyes:iam_control_assign': '4-eyes 承認（統制ロール割り当て）',
    'four_eyes:mode_downgrade': '4-eyes 承認（運用モードダウングレード）',
    'four_eyes:iam_boundary_update': '4-eyes 承認（Permission Boundary 変更）',
    'four_eyes:passkey_policy_update': '4-eyes 承認（パスキーポリシー緩和）'
};

function base64UrlToUint8Array(base64Url) {
    const padding = '='.repeat((4 - (base64Url.length % 4)) % 4);
    const base64 = (base64Url + padding).replace(/-/g, '+').replace(/_/g, '/');
    const raw = window.atob(base64);
    const arr = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i += 1) {
        arr[i] = raw.charCodeAt(i);
    }
    return arr;
}

function bufferToBase64Url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i += 1) {
        binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const ReauthPasskeyModal = ({
    isOpen,
    onClose,
    onVerified,
    context = {},
    operationMode = 'enterprise_strict',
    title = 'パスキー本人確認（WYSIWYS 署名）'
}) => {
    const [status, setStatus] = useState('idle'); // 'idle' | 'requesting' | 'signing' | 'error'
    const [errorMessage, setErrorMessage] = useState(null);
    const [challengeMeta, setChallengeMeta] = useState(null);

    if (!isOpen) return null;

    const intentLabel = INTENT_LABELS[context.intent] || context.intent || '特権操作';
    const effectiveMode = operationMode === 'solo' ? 'solo' : 'enterprise_strict';

    const handlePasskeySign = async () => {
        setStatus('requesting');
        setErrorMessage(null);

        try {
            if (!window.PublicKeyCredential || !navigator.credentials) {
                throw new Error('このブラウザは WebAuthn / パスキーに対応していません。');
            }

            const optRes = await fetch('/api/auth/passkey/reauth/options', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    intent: context.intent,
                    target_role_or_lease_id: context.target_role_or_lease_id || null,
                    workspace_id: context.workspace_id || null,
                    grantee_user_id: context.grantee_user_id || null,
                    require_device_bound: Boolean(context.require_device_bound)
                })
            });

            const optData = await optRes.json();
            if (!optRes.ok) {
                throw new Error(optData.message || optData.error || '再認証チャレンジの取得に失敗しました。');
            }

            const pubKey = optData.options || optData.publicKey || optData;
            setChallengeMeta({
                challenge_id: optData.challenge_id,
                nonce: optData.nonce || pubKey.challenge,
                expires_at: optData.expires_at
            });

            // macOS Sequoia + Chrome では allowCredentials 指定時に Google パスワード マネージャーを
            // スキップして Apple「パスワード」アプリへ誤フォールバックする既知挙動があるため、
            // Discoverable Credentials (allowCredentials 省略) で呼び出し、サーバー側の verifyReauthProof で
            // actor_id 本人の適合 ACTIVE パスキーであることを厳格検証する。
            const { allowCredentials: _omitAllowCredentials, ...restPubKey } = pubKey;
            const publicKeyOptions = {
                ...restPubKey,
                challenge: base64UrlToUint8Array(pubKey.challenge),
                userVerification: 'required'
            };

            setStatus('signing');
            const assertion = await navigator.credentials.get({ publicKey: publicKeyOptions });
            if (!assertion) {
                throw new Error('パスキー認証がキャンセルされました。');
            }

            const reauthProof = {
                method: 'webauthn_passkey',
                challenge_id: optData.challenge_id,
                assertion_response: {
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
            };

            setStatus('idle');
            onVerified(reauthProof);
        } catch (err) {
            setStatus('error');
            setErrorMessage(err.message || 'パスキーによる本人確認に失敗しました。');
        }
    };

    return createPortal(
        <div className="fixed inset-0 z-[100000] bg-slate-900/50 backdrop-blur-xs flex items-center justify-center p-4">
            <div className="bg-white rounded-2xl shadow-2xl border border-slate-200 max-w-lg w-full overflow-hidden text-slate-900">
                <div className="px-5 py-3.5 bg-slate-900 text-white flex items-center justify-between">
                    <div className="flex items-center gap-2">
                        <span>🔐</span>
                        <h2 className="text-sm font-bold">{title}</h2>
                    </div>
                    <button
                        type="button"
                        onClick={onClose}
                        className="text-slate-300 hover:text-white text-xs font-bold px-2 py-1 rounded"
                    >
                        ✕
                    </button>
                </div>

                <div className="p-5 space-y-4">
                    {/* WYSIWYS 7-element Operation Context Summary */}
                    <div className="rounded-xl bg-indigo-50/70 border border-indigo-200 p-3.5 space-y-2">
                        <div className="text-xs font-bold text-indigo-900 flex items-center justify-between">
                            <span>署名対象の操作コンテキスト（WYSIWYS 7要素結合）</span>
                            <span className="px-2 py-0.5 rounded bg-indigo-100 text-indigo-800 text-[10px] font-mono">
                                UV=1 必須
                            </span>
                        </div>
                        <dl className="grid grid-cols-2 gap-x-3 gap-y-1.5 text-xs">
                            <div>
                                <dt className="text-[10px] text-slate-500">操作種別 (intent)</dt>
                                <dd className="font-semibold text-slate-900">{intentLabel}</dd>
                            </div>
                            <div>
                                <dt className="text-[10px] text-slate-500">対象ロール / リース ID</dt>
                                <dd className="font-mono text-slate-800 truncate">{context.target_role_or_lease_id || '-'}</dd>
                            </div>
                            <div>
                                <dt className="text-[10px] text-slate-500">テナント ID</dt>
                                <dd className="font-mono text-[11px] text-slate-700 truncate">{context.tenant_id || '-'}</dd>
                            </div>
                            <div>
                                <dt className="text-[10px] text-slate-500">ワークスペース ID</dt>
                                <dd className="font-mono text-[11px] text-slate-700 truncate">{context.workspace_id || 'tenant-wide'}</dd>
                            </div>
                            <div>
                                <dt className="text-[10px] text-slate-500">実行者 (actor_id)</dt>
                                <dd className="font-mono text-[11px] text-slate-700 truncate">{context.actor_id || '-'}</dd>
                            </div>
                            <div>
                                <dt className="text-[10px] text-slate-500">受領者 (grantee_user_id)</dt>
                                <dd className="font-mono text-[11px] text-slate-700 truncate">{context.grantee_user_id || '-'}</dd>
                            </div>
                        </dl>
                        {challengeMeta?.nonce && (
                            <div className="pt-1.5 border-t border-indigo-200 text-[10px] font-mono text-indigo-700 truncate">
                                nonce: {challengeMeta.nonce}
                            </div>
                        )}
                    </div>

                    {errorMessage && (
                        <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-700 text-xs font-medium">
                            {errorMessage}
                        </div>
                    )}

                    <div className="space-y-3">
                        <p className="text-xs text-slate-600 leading-relaxed">
                            上記の操作コンテキストを SHA-256 でチャレンジへ結合し、端末のパスキー（Touch ID / Face ID / セキュリティキー）でワンタイム署名を行います（有効期限 60〜120 秒・モード: <span className="font-mono font-semibold">{effectiveMode}</span>）。
                        </p>
                        <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 text-[11px] text-slate-600">
                            ※ ZTA セキュリティ基準（C-1）により、未検証パスワード等のフォールバック再認証は無効化されています。パスキー未登録の場合は「マイ設定・プロフィール → ZTA パスキー管理」から登録してください。
                        </div>
                        <div className="flex items-center justify-end gap-2 pt-1">
                            <button
                                type="button"
                                onClick={onClose}
                                className="px-3.5 py-2 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-semibold"
                            >
                                キャンセル
                            </button>
                            <button
                                type="button"
                                disabled={status === 'requesting' || status === 'signing'}
                                onClick={handlePasskeySign}
                                className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold shadow-sm disabled:opacity-50"
                            >
                                {status === 'requesting'
                                    ? 'チャレンジ取得中...'
                                    : status === 'signing'
                                        ? '端末で認証してください...'
                                        : 'パスキーで本人確認・署名'}
                            </button>
                        </div>
                    </div>
                </div>
            </div>
        </div>,
        document.body
    );
};

export default ReauthPasskeyModal;
