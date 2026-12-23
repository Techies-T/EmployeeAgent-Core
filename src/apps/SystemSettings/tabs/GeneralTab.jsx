import React, { useState, useEffect, useCallback } from 'react';
import pkg from '../../../../package.json';
import { registerPasskeyClient, isPlatformPasskeySupported } from '../../../components/SessionLockModal';
import ReauthPasskeyModal from '../../../components/ReauthPasskeyModal';
import { privilegedFetch } from '../../../utils/privilegedFetch';

const STATUS_BADGES = {
    ACTIVE: { label: '有効 (ACTIVE)', className: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
    LOCKED: { label: '一時ロック中 (LOCKED)', className: 'bg-amber-50 text-amber-800 border-amber-300' },
    FROZEN_CLONE_SUSPECTED: { label: 'クローン疑い凍結', className: 'bg-red-50 text-red-700 border-red-200' },
    REVOKED: { label: '失効済み (REVOKED)', className: 'bg-gray-100 text-gray-500 border-gray-200' }
};

// FIDO Alliance 公開 AAGUID → ユーザー向けプロバイダ／認証器名マッピング（生 UUID の直接露出を避ける）
const PASSKEY_PROVIDER_NAMES = {
    'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4': 'Google パスワード マネージャー (Chrome)',
    'adce0002-35bc-c60a-648b-0b25f1f05503': 'Chrome プロファイル (macOS Touch ID)',
    'fbfc3007-154e-4ecc-8c0b-6e020557d7bd': 'Apple iCloud キーチェーン',
    'dd4ec289-e01d-41c9-bb89-70fa845d4bf2': 'Apple iCloud キーチェーン (Managed)',
    '531126d6-e717-415c-9320-3d9aa6981239': 'Dashlane',
    'bada5566-a7aa-401f-bd96-45619a55120d': '1Password',
    'd548826e-79b4-db40-a3d8-11116f7e8349': 'Bitwarden',
    '0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6': 'Keeper',
    '08987058-cadc-4b81-b6e1-30de50dcbe96': 'Windows Hello (ハードウェア TPM)',
    '9ddd1817-af5a-4672-a2b9-3e3dd95000a9': 'Windows Hello (ソフトウェア)',
    '6028b017-b1d4-4c02-b4b3-afcdafc96bb2': 'Windows Hello',
    '2fc0579f-8113-47ea-b116-bb5a8db9202a': 'YubiKey 5 NFC / 5C NFC',
    'cb69481e-8ff7-4039-93ec-0a2729a154a8': 'YubiKey 5 シリーズ',
    '73bb0cd4-e502-49b8-9c6f-b59445bf720b': 'YubiKey 5 FIPS',
    'ee882879-721c-4913-9775-3dfcce97072a': 'YubiKey Bio',
    'b92c3f9a-c014-4056-887f-140a2501163b': 'Google Titan Security Key'
};

function resolvePasskeyProviderName(aaguid, backupEligible) {
    const normalized = String(aaguid || '').trim().toLowerCase();
    if (normalized && PASSKEY_PROVIDER_NAMES[normalized]) {
        return PASSKEY_PROVIDER_NAMES[normalized];
    }
    if (!normalized || normalized === '00000000-0000-0000-0000-000000000000') {
        return backupEligible ? 'クラウド同期型パスキー' : '端末内蔵 / 外部セキュリティキー';
    }
    return backupEligible ? 'その他の同期型パスキープロバイダ' : 'その他のハードウェア認証器';
}

const GeneralTab = ({ user = null }) => {
    const [passkeys, setPasskeys] = useState([]);
    const [loadingPasskeys, setLoadingPasskeys] = useState(true);
    const [registering, setRegistering] = useState(false);
    const [deviceNameInput, setDeviceNameInput] = useState('');
    const [editingId, setEditingId] = useState(null);
    const [editingName, setEditingName] = useState('');
    const [passkeySupported, setPasskeySupported] = useState(false);
    const [message, setMessage] = useState({ type: '', text: '' });
    // 2件目登録の User Activation 切れ防止：本人確認完了後、明示クリックで navigator.credentials.create() を呼ぶ
    const [pendingRegisterReauth, setPendingRegisterReauth] = useState(null);

    // ReauthPasskeyModal 状態（2件目以降の登録 / 単体失効で共通利用）
    const [reauthModal, setReauthModal] = useState({
        isOpen: false,
        action: null, // 'register' | 'revoke'
        context: {},
        targetPasskeyId: null
    });

    const fetchPasskeys = useCallback(async (retries = 2) => {
        setLoadingPasskeys(true);
        for (let attempt = retries; attempt >= 0; attempt--) {
            try {
                const res = await privilegedFetch('/api/auth/passkey/list', {
                    cache: 'no-store'
                });
                if (res.ok) {
                    const data = await res.json();
                    const list = Array.isArray(data.passkeys) ? data.passkeys : [];
                    setPasskeys(list);
                    setLoadingPasskeys(false);
                    return list;
                }
            } catch {
                // retry
            }
            if (attempt > 0) {
                await new Promise((resolve) => setTimeout(resolve, 600));
            }
        }
        setLoadingPasskeys(false);
        return null;
    }, []);

    useEffect(() => {
        isPlatformPasskeySupported().then(setPasskeySupported);
        fetchPasskeys();
    }, [fetchPasskeys]);

    const activePasskeys = passkeys.filter((pk) => (pk.status || 'ACTIVE') === 'ACTIVE');

    const executePasskeyRegistration = async (reauthProof = null) => {
        setRegistering(true);
        setMessage({ type: '', text: '' });
        try {
            await registerPasskeyClient(deviceNameInput.trim(), { reauthProof });
            setDeviceNameInput('');
            setPendingRegisterReauth(null);
            setMessage({
                type: 'success',
                text: 'パスキーを登録しました。複数端末・予備セキュリティキーの登録を推奨します。'
            });
            await fetchPasskeys(1);
        } catch (err) {
            if (err?.name === 'NotAllowedError') {
                setMessage({ type: 'error', text: 'パスキーの登録がキャンセルされました。' });
            } else if (err?.name === 'InvalidStateError') {
                setMessage({ type: 'error', text: 'この認証器には既にパスキーが登録されています。' });
                await fetchPasskeys(1);
            } else {
                setMessage({ type: 'error', text: err?.message || 'パスキーの登録に失敗しました。' });
            }
        } finally {
            setRegistering(false);
        }
    };

    const handleRegisterClick = () => {
        setMessage({ type: '', text: '' });
        if (activePasskeys.length >= 1) {
            // TC-17: 2件目以降の追加登録は既存パスキーによる Fresh Assertion (intent=passkey_register) 必須
            setReauthModal({
                isOpen: true,
                action: 'register',
                targetPasskeyId: null,
                context: {
                    tenant_id: user?.tenant_id || null,
                    workspace_id: null,
                    actor_id: user?.user_uuid || user?.id || null,
                    intent: 'passkey_register',
                    target_role_or_lease_id: 'self',
                    grantee_user_id: null
                }
            });
            return;
        }
        executePasskeyRegistration(null);
    };

    const handleRenamePasskey = async (passkeyId) => {
        const trimmed = editingName.trim();
        if (!trimmed) return;
        try {
            const res = await privilegedFetch(`/api/auth/passkey/${encodeURIComponent(passkeyId)}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ device_label: trimmed })
            });
            if (res.ok) {
                setPasskeys((prev) =>
                    prev.map((p) => ((p.passkey_id || p.id) === passkeyId ? { ...p, device_label: trimmed, device_name: trimmed } : p))
                );
                setEditingId(null);
                setEditingName('');
                setMessage({ type: 'success', text: 'パスキーの名称を更新しました。' });
            } else {
                const errData = await res.json().catch(() => ({}));
                setMessage({ type: 'error', text: errData.message || '名称変更に失敗しました。' });
            }
        } catch {
            setMessage({ type: 'error', text: 'パスキーの名称変更に失敗しました。' });
        }
    };

    const handleRevokeClick = (passkeyId) => {
        if (activePasskeys.length <= 1) {
            setMessage({
                type: 'error',
                text: '最後の有効なパスキーは自己失効できません。先に予備パスキーを登録してください。'
            });
            return;
        }
        setMessage({ type: '', text: '' });
        setReauthModal({
            isOpen: true,
            action: 'revoke',
            targetPasskeyId: passkeyId,
            context: {
                tenant_id: user?.tenant_id || null,
                workspace_id: null,
                actor_id: user?.user_uuid || user?.id || null,
                intent: 'passkey_revoke',
                target_role_or_lease_id: passkeyId,
                grantee_user_id: null
            }
        });
    };

    const executePasskeyRevoke = async (passkeyId, reauthProof) => {
        try {
            const res = await privilegedFetch(`/api/auth/passkey/${encodeURIComponent(passkeyId)}`, {
                method: 'DELETE',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    reason: 'user_revoked',
                    reauth_proof: reauthProof
                })
            });
            const data = await res.json().catch(() => ({}));
            if (res.ok) {
                setMessage({ type: 'success', text: 'パスキーを論理失効し、紐づくセッションを無効化しました。' });
                await fetchPasskeys(1);
            } else {
                setMessage({ type: 'error', text: data.message || data.error || 'パスキーの失効に失敗しました。' });
            }
        } catch {
            setMessage({ type: 'error', text: 'パスキーの失効通信に失敗しました。' });
        }
    };

    const handleReauthVerified = async (reauthProof) => {
        const { action, targetPasskeyId } = reauthModal;
        setReauthModal({ isOpen: false, action: null, context: {}, targetPasskeyId: null });
        if (action === 'register') {
            setPendingRegisterReauth(reauthProof);
            setMessage({
                type: 'success',
                text: '本人確認が完了しました（有効期限 60 秒）。下の「🔑 新しいパスキーを保存する」ボタンをクリックして、iCloud キーチェーンや予備キーへ保存してください。'
            });
        } else if (action === 'revoke' && targetPasskeyId) {
            await executePasskeyRevoke(targetPasskeyId, reauthProof);
        }
    };

    return (
        <div className="space-y-6">
            <div className="bg-white rounded-lg border border-gray-200 shadow-sm p-4">
                <div className="flex justify-between items-center py-2 border-b border-gray-100 last:border-0">
                    <span>About</span>
                    <span className="text-gray-500 font-medium">Employee Agent v{pkg.version}</span>
                </div>
                <div className="flex justify-between items-center py-2 border-b border-gray-100 last:border-0">
                    <span>Software Update</span>
                    <span className="text-gray-500 flex items-center gap-1">
                        Up to date <span className="text-green-500">●</span>
                    </span>
                </div>
            </div>

            {/* ZTA Passkey Management Card (User Settings — Workspace Independent) */}
            <div className="bg-white rounded-lg border border-gray-200 shadow-sm p-4">
                <div className="flex items-start justify-between mb-3">
                    <div>
                        <h3 className="font-semibold text-gray-900 flex items-center gap-2">
                            <span>🔑</span>
                            <span>ZTA パスキー管理（FIDO2 / WebAuthn 端末認証）</span>
                        </h3>
                        <p className="text-xs text-gray-500 mt-0.5">
                            一次ログイン、Change Role / JIT 承認時の本人確認（reauth_proof）、およびセッションロック解除に利用するパスキーを管理します。
                        </p>
                    </div>
                    <span className="text-[11px] font-medium px-2 py-0.5 rounded-full bg-blue-50 text-blue-700 border border-blue-200 shrink-0">
                        有効: {activePasskeys.length} 件
                    </span>
                </div>

                {message.text && (
                    <div
                        className={`mb-3 px-3 py-2 rounded text-xs border ${
                            message.type === 'success'
                                ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                                : 'bg-red-50 border-red-200 text-red-700'
                        }`}
                    >
                        {message.text}
                    </div>
                )}

                {/* Add Passkey Form */}
                <div className="flex flex-col sm:flex-row gap-2 mb-4">
                    <input
                        type="text"
                        value={deviceNameInput}
                        onChange={(e) => setDeviceNameInput(e.target.value)}
                        placeholder="端末名 (例: MacBook Pro Touch ID / YubiKey 5C)"
                        className="flex-1 px-3 py-2 border border-gray-200 rounded text-xs bg-white focus:outline-none focus:border-blue-500"
                    />
                    <button
                        type="button"
                        disabled={registering || !passkeySupported}
                        onClick={handleRegisterClick}
                        className="px-4 py-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white rounded text-xs font-semibold transition cursor-pointer shadow-sm whitespace-nowrap"
                    >
                        {registering
                            ? '登録処理中...'
                            : activePasskeys.length >= 1
                                ? '＋ 予備パスキーを追加登録（要再認証）'
                                : '＋ この端末のパスキーを登録'}
                    </button>
                </div>

                {pendingRegisterReauth && (
                    <div className="mb-3 p-3 rounded-lg bg-emerald-50 border border-emerald-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                        <div className="text-xs text-emerald-900">
                            <span className="font-bold">✅ ステップ 1（本人確認）完了</span>：有効期限内に新しいパスキーを保存してください。
                        </div>
                        <div className="flex items-center gap-2">
                            <button
                                type="button"
                                disabled={registering}
                                onClick={() => executePasskeyRegistration(pendingRegisterReauth)}
                                className="px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold shadow-xs disabled:opacity-50 cursor-pointer whitespace-nowrap"
                            >
                                {registering ? '保存中...' : '🔑 新しいパスキーを保存する'}
                            </button>
                            <button
                                type="button"
                                onClick={() => setPendingRegisterReauth(null)}
                                className="px-2.5 py-1.5 rounded-lg bg-white border border-gray-300 text-gray-600 hover:bg-gray-50 text-xs cursor-pointer"
                            >
                                キャンセル
                            </button>
                        </div>
                    </div>
                )}

                {!passkeySupported && (
                    <p className="text-[11px] text-amber-600 mb-3">
                        ※ 現在のブラウザまたは環境では WebAuthn パスキーが利用できません。
                    </p>
                )}

                {/* Passkey Device Inventory */}
                <div className="border-t border-gray-100 pt-3">
                    <div className="flex items-center justify-between mb-2">
                        <div className="text-xs font-medium text-gray-600">登録済みパスキー（端末インベントリ）</div>
                        <button
                            type="button"
                            onClick={() => fetchPasskeys(1)}
                            className="text-[11px] text-blue-600 hover:text-blue-700 font-medium cursor-pointer"
                        >
                            ↻ 再読み込み
                        </button>
                    </div>
                    {loadingPasskeys ? (
                        <div className="text-xs text-gray-400 py-2">読み込み中...</div>
                    ) : passkeys.length === 0 ? (
                        <div className="text-xs text-gray-400 py-2">
                            まだパスキーが登録されていません。上のボタンから最初のパスキーを登録してください。
                        </div>
                    ) : (
                        <div className="space-y-2">
                            {passkeys.map((pk) => {
                                const keyId = pk.passkey_id || pk.id;
                                const label = pk.device_label || pk.device_name || 'Passkey';
                                const status = pk.status || 'ACTIVE';
                                const badge = STATUS_BADGES[status] || STATUS_BADGES.ACTIVE;
                                const isDeviceBound = pk.backup_eligible === false;

                                return (
                                    <div
                                        key={keyId}
                                        className="px-3 py-2.5 rounded-lg border border-gray-200 bg-gray-50/70 text-xs space-y-1.5"
                                    >
                                        <div className="flex items-start justify-between gap-2">
                                            <div className="flex-1 min-w-0">
                                                {editingId === keyId ? (
                                                    <div className="flex items-center gap-1.5 mb-1">
                                                        <input
                                                            type="text"
                                                            value={editingName}
                                                            onChange={(e) => setEditingName(e.target.value)}
                                                            className="px-2 py-1 border border-gray-300 rounded text-xs bg-white focus:outline-none focus:border-blue-500"
                                                        />
                                                        <button
                                                            type="button"
                                                            onClick={() => handleRenamePasskey(keyId)}
                                                            className="px-2 py-1 bg-blue-600 text-white rounded text-[11px] font-medium hover:bg-blue-700 cursor-pointer"
                                                        >
                                                            保存
                                                        </button>
                                                        <button
                                                            type="button"
                                                            onClick={() => {
                                                                setEditingId(null);
                                                                setEditingName('');
                                                            }}
                                                            className="px-2 py-1 text-gray-500 hover:text-gray-700 text-[11px] cursor-pointer"
                                                        >
                                                            キャンセル
                                                        </button>
                                                    </div>
                                                ) : (
                                                    <div className="flex flex-wrap items-center gap-1.5">
                                                        <span className="font-semibold text-gray-800 truncate">{label}</span>
                                                        <span className={`text-[10px] px-1.5 py-0.5 rounded border font-medium ${badge.className}`}>
                                                            {badge.label}
                                                        </span>
                                                        <span
                                                            className={`text-[10px] px-1.5 py-0.5 rounded border font-medium ${
                                                                isDeviceBound
                                                                    ? 'bg-indigo-50 text-indigo-700 border-indigo-200'
                                                                    : 'bg-sky-50 text-sky-700 border-sky-200'
                                                            }`}
                                                        >
                                                            {isDeviceBound ? '🔒 Device-Bound (BE=0)' : '☁️ Synced (BE=1)'}
                                                        </span>
                                                        {pk.attestation_verified && (
                                                            <span className="text-[10px] px-1.5 py-0.5 rounded border bg-teal-50 text-teal-700 border-teal-200 font-medium">
                                                                ✓ Attestation検証済
                                                            </span>
                                                        )}
                                                        {pk.dormant_notified_at && status === 'ACTIVE' && (
                                                            <span className="text-[10px] px-1.5 py-0.5 rounded border bg-amber-50 text-amber-700 border-amber-200 font-medium">
                                                                ⚠️ 休眠失効予定
                                                            </span>
                                                        )}
                                                    </div>
                                                )}
                                            </div>

                                            {status === 'ACTIVE' && (
                                                <div className="flex items-center gap-1 shrink-0">
                                                    {editingId !== keyId && (
                                                        <button
                                                            type="button"
                                                            onClick={() => {
                                                                setEditingId(keyId);
                                                                setEditingName(label);
                                                            }}
                                                            className="text-gray-600 hover:text-gray-800 font-medium px-2 py-1 rounded hover:bg-gray-200/60 transition cursor-pointer"
                                                        >
                                                            名称変更
                                                        </button>
                                                    )}
                                                    <button
                                                        type="button"
                                                        disabled={activePasskeys.length <= 1}
                                                        title={
                                                            activePasskeys.length <= 1
                                                                ? '最後の有効なパスキーは自己失効できません'
                                                                : 'このパスキーを論理失効します（要再認証）'
                                                        }
                                                        onClick={() => handleRevokeClick(keyId)}
                                                        className="text-red-600 hover:text-red-700 disabled:opacity-40 disabled:cursor-not-allowed font-medium px-2 py-1 rounded hover:bg-red-50 transition cursor-pointer"
                                                    >
                                                        失効
                                                    </button>
                                                </div>
                                            )}
                                        </div>

                                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-0.5 text-[11px] text-gray-500">
                                            <div>OS: <span className="text-gray-700">{pk.os_info || 'unknown'}</span></div>
                                            <div className="truncate">
                                                保存先プロバイダ: <span className="text-gray-700 font-medium">{resolvePasskeyProviderName(pk.aaguid, Boolean(pk.backup_eligible))}</span>
                                            </div>
                                            <div>登録日: {pk.created_at ? new Date(pk.created_at).toLocaleString() : '-'}</div>
                                            <div>最終利用: {pk.last_used_at ? new Date(pk.last_used_at).toLocaleString() : '未使用'}</div>
                                        </div>
                                    </div>
                                );
                            })}
                        </div>
                    )}
                </div>

                {/* Pattern A Migration & Multi-Key Guidance */}
                <div className="mt-4 p-3 rounded-lg bg-slate-50 border border-slate-200 text-[11px] text-slate-700 space-y-1">
                    <div className="font-semibold text-slate-800">📘 機種変更・複数鍵登録ガイド（パターン A 推奨）</div>
                    <p>
                        1. 端末故障・紛失に備え、<strong>最低 2 つ以上のパスキー</strong>（メイン端末 ＋ 予備のハードウェアセキュリティキー等）を事前登録することを強く推奨します。Chrome（Google パスワード マネージャー）と Safari（Apple iCloud キーチェーン）は保存先が異なるため、両方のブラウザ／iPad 等を使う場合はそれぞれ登録しておくとスムーズです。
                    </p>
                    <p>
                        2. <strong>機種変更手順（パターン A）</strong>: 旧端末でログイン → 上の「予備パスキーを追加登録」で旧パスキー再認証のうえ新端末を登録 → 新端末でのログインを確認 → 旧端末のパスキーを「失効」してください。
                    </p>
                    <p>
                        3. すべての登録済み端末を紛失した場合は、IAM 管理者へ本人確認のうえ <strong>4-eyes Recovery Token</strong> の発行を依頼し、ログイン画面の「Recovery Token で再登録」から復旧してください。
                    </p>
                </div>
            </div>

            <ReauthPasskeyModal
                isOpen={reauthModal.isOpen}
                onClose={() => setReauthModal({ isOpen: false, action: null, context: {}, targetPasskeyId: null })}
                onVerified={handleReauthVerified}
                operationMode={user?.operation_mode === 'solo' ? 'solo' : 'enterprise_strict'}
                context={reauthModal.context}
                title={reauthModal.action === 'revoke' ? 'パスキー失効の本人確認' : '新規パスキー追加登録の本人確認'}
            />
        </div>
    );
};

export default GeneralTab;
