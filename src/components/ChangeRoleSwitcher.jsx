import React, { useState, useEffect, useCallback } from 'react';
import { createPortal } from 'react-dom';
import ReauthPasskeyModal from './ReauthPasskeyModal';
import {
    privilegedFetch,
    setAssumedRoleToken,
    clearAssumedRoleToken,
    hasAssumedRoleToken
} from '../utils/privilegedFetch';

const DEFAULT_ROLES = [
    {
        id: 'audit-admin',
        label: 'Audit Admin（監査閲覧・改ざん検証）',
        desc: '全ドメインの監査ログ閲覧、ハッシュチェーン改ざん検証、CSV/JSON エクスポートを行います（Read-Only）。',
        quickReasons: [
            '定常セキュリティ監査および監査ログ確認のため',
            'ハッシュチェーン改ざん検知の整合性検証のため'
        ],
        requiresWorkspace: false
    },
    {
        id: 'mcp-admin',
        label: 'MCP Admin（ワークスペース MCP 管理）',
        desc: '対象ワークスペースの MCP サーバー接続管理・MCP ドメイン監査ログ閲覧を行います。',
        quickReasons: [
            'ワークスペースの MCP 接続設定および動作確認のため',
            'MCP ドメインの監査ログ・DENY 状況確認のため'
        ],
        requiresWorkspace: true
    },
    {
        id: 'knowledge-admin',
        label: 'Knowledge Admin（ワークスペース ナレッジ管理）',
        desc: '対象ワークスペースのナレッジ管理およびナレッジドメイン監査ログ閲覧を行います。',
        quickReasons: [
            'ワークスペースのナレッジベース設定・確認のため',
            'ナレッジドメインのアクセス監査ログ確認のため'
        ],
        requiresWorkspace: true
    },
    {
        id: 'mcp-pdp-editor',
        label: 'MCP PDP Editor（JIT ポリシー編集）',
        desc: '承認済み JIT リースに基づき、対象ワークスペースの MCP PDP ポリシーを編集します。',
        quickReasons: [
            '承認済み JIT リースに基づく MCP ポリシー変更のため'
        ],
        requiresWorkspace: true,
        isJitRole: true
    },
    {
        id: 'knowledge-pdp-editor',
        label: 'Knowledge PDP Editor（JIT ポリシー編集）',
        desc: '承認済み JIT リースに基づき、対象ワークスペースの Knowledge PDP ポリシーを編集します。',
        quickReasons: [
            '承認済み JIT リースに基づくナレッジポリシー変更のため'
        ],
        requiresWorkspace: true,
        isJitRole: true
    },
    {
        id: 'iam-admin',
        label: 'IAM Admin（テナント統制・ユーザー管理）',
        desc: '運用モード・パスキーポリシー・ユーザーロール割り当て・Recovery Token を管理します。',
        quickReasons: [
            'テナントのパスキーポリシーおよび権限設定確認のため',
            'ユーザーロール割り当ておよび権限見直しのため'
        ],
        requiresWorkspace: false
    },
    {
        id: 'pdp-admin',
        label: 'PDP-Admin（ポリシー・JIT 統制）',
        desc: '全ドメインの PDP ポリシー確認、JIT 編集権限の承認・プッシュ付与を行います。',
        quickReasons: [
            'PDP ポリシー構成の確認および JIT 承認処理のため',
            'ワークスペース向け JIT 編集権限の付与・管理のため'
        ],
        requiresWorkspace: false
    },
    {
        id: 'root-breakglass',
        label: 'Root / Break-Glass（緊急時のみ）',
        desc: '障害・インシデント対応時の緊急特権です。使用は高優先度アラートとして監査記録されます。',
        quickReasons: [
            '緊急インシデント対応およびシステム復旧作業のため'
        ],
        requiresWorkspace: false
    }
];

const TTL_OPTIONS = [15, 30, 60, 120];

function formatCountdown(remainingMs) {
    const totalSec = Math.max(0, Math.floor(remainingMs / 1000));
    const hrs = Math.floor(totalSec / 3600);
    const mins = Math.floor((totalSec % 3600) / 60);
    const secs = totalSec % 60;
    const pad = (n) => String(n).padStart(2, '0');
    return hrs > 0 ? `${hrs}:${pad(mins)}:${pad(secs)}` : `${pad(mins)}:${pad(secs)}`;
}

const ChangeRoleSwitcher = ({ currentUser, onRoleChanged }) => {
    const [activeSession, setActiveSession] = useState(
        currentUser?.assumed_role
            ? {
                assumed_role: currentUser.assumed_role,
                role_session_id: currentUser.role_session_id || null,
                workspace_id: currentUser.workspace_id || null,
                expires_at: currentUser.role_expires_at || null
            }
            : null
    );
    const [remainingMs, setRemainingMs] = useState(0);
    const [modalOpen, setModalOpen] = useState(false);
    const [reauthOpen, setReauthOpen] = useState(false);
    const [submitting, setSubmitting] = useState(false);
    const [error, setError] = useState(null);

    // Elevation form state (m-6 / m-12: assumeable_roles が未取得 undefined または空配列 [] の場合は空配列として扱い過剰露出しない)
    const [fetchedAssumeableIds, setFetchedAssumeableIds] = useState(null);
    const [activeJitLeases, setActiveJitLeases] = useState([]);
    const [workspacesList, setWorkspacesList] = useState([]);
    const propAssumeableIds = Array.isArray(currentUser?.assumeable_roles)
        ? currentUser.assumeable_roles
            .map((r) => (typeof r === 'string' ? r : r?.role_id))
            .filter(Boolean)
        : [];
    const effectiveAssumeableIds = fetchedAssumeableIds !== null ? fetchedAssumeableIds : propAssumeableIds;
    const jitLeaseRoleIds = activeJitLeases.map((l) => l.target_role).filter(Boolean);
    const assumeable = DEFAULT_ROLES.filter(
        (r) => effectiveAssumeableIds.includes(r.id) || jitLeaseRoleIds.includes(r.id)
    );
    const [selectedRoleInput, setSelectedRoleInput] = useState(assumeable[0]?.id || '');
    const targetRole = assumeable.length === 0
        ? ''
        : (assumeable.some((r) => r.id === selectedRoleInput) ? selectedRoleInput : assumeable[0].id);
    const [workspaceId, setWorkspaceId] = useState(currentUser?.workspace_id || '');
    const [ttlMinutes, setTtlMinutes] = useState(30);
    const [reason, setReason] = useState('');

    // U-15: currentUser prop の変化を activeSession に同期する
    useEffect(() => {
        if (currentUser?.assumed_role) {
            setActiveSession({
                assumed_role: currentUser.assumed_role,
                role_session_id: currentUser.role_session_id || null,
                workspace_id: currentUser.workspace_id || null,
                expires_at: currentUser.role_expires_at || null
            });
        } else {
            setActiveSession(null);
        }
    }, [currentUser?.assumed_role, currentUser?.role_session_id, currentUser?.workspace_id, currentUser?.role_expires_at]);

    const fetchActiveRole = useCallback(async () => {
        try {
            const res = await privilegedFetch('/api/auth/active-role');
            if (!res.ok) return;
            const data = await res.json();
            if (Array.isArray(data?.assumeable_roles)) {
                setFetchedAssumeableIds(
                    data.assumeable_roles
                        .map((r) => (typeof r === 'string' ? r : r?.role_id))
                        .filter(Boolean)
                );
            }
            if (Array.isArray(data?.active_jit_leases)) {
                setActiveJitLeases(data.active_jit_leases);
            }
            const activeSess = data?.active_session || (data?.assumed_role ? data : null);
            if (activeSess && activeSess.assumed_role) {
                if (!hasAssumedRoleToken()) {
                    // U-15: リロード等でメモリトークンが消失している場合は孤児セッションを自動失効し再昇格を促す
                    await privilegedFetch('/api/auth/revoke-role', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            role_session_id: activeSess.role_session_id || activeSess.session_id || null,
                            reason: 'ページリロードによる特権トークン破棄のため自動失効'
                        })
                    }).catch(() => {});
                    clearAssumedRoleToken();
                    setActiveSession(null);
                    setError('画面がリロードされたため特権セッションを安全に解除しました。再度 Change Role してください。');
                    if (typeof onRoleChanged === 'function') {
                        onRoleChanged(null);
                    }
                    return;
                }
                setActiveSession({
                    assumed_role: activeSess.assumed_role,
                    role_session_id: activeSess.role_session_id || activeSess.session_id || null,
                    workspace_id: activeSess.workspace_id || null,
                    expires_at: activeSess.expires_at || null
                });
            } else {
                setActiveSession(null);
            }
        } catch {
            // Keep existing UI state on transient network error
        }
    }, [onRoleChanged]);

    const fetchWorkspaces = useCallback(async () => {
        try {
            const res = await privilegedFetch('/api/workspaces');
            if (!res.ok) return;
            const data = await res.json();
            const list = Array.isArray(data?.workspaces) ? data.workspaces : [];
            setWorkspacesList(list);
            if (!workspaceId && list.length > 0) {
                setWorkspaceId(list[0].workspace_id);
            }
        } catch {
            // ignore
        }
    }, [workspaceId]);

    useEffect(() => {
        fetchActiveRole();
    }, [fetchActiveRole]);

    useEffect(() => {
        if (modalOpen) {
            fetchActiveRole();
            fetchWorkspaces();
        }
    }, [modalOpen, fetchActiveRole, fetchWorkspaces]);

    // U-04: JIT ロール選択時は対応するアクティブ JIT リースの workspace_id を自動選択
    useEffect(() => {
        const lease = activeJitLeases.find((l) => l.target_role === targetRole);
        if (lease?.workspace_id) {
            setWorkspaceId(lease.workspace_id);
        } else if (!workspaceId && workspacesList.length > 0) {
            setWorkspaceId(workspacesList[0].workspace_id);
        }
    }, [targetRole, activeJitLeases, workspacesList, workspaceId]);

    useEffect(() => {
        if (!activeSession?.expires_at) {
            return undefined;
        }
        const expiresMs = new Date(activeSession.expires_at).getTime();
        const tick = () => {
            const diff = expiresMs - Date.now();
            setRemainingMs(Math.max(0, diff));
            if (diff <= 0) {
                // U-15: 期限切れ時に毎秒 401 を叩き続けないようローカルで即時クリア
                clearAssumedRoleToken();
                setActiveSession(null);
                setRemainingMs(0);
                if (typeof onRoleChanged === 'function') {
                    onRoleChanged(null);
                }
            }
        };
        const timer = setInterval(tick, 1000);
        Promise.resolve().then(tick);
        return () => clearInterval(timer);
    }, [activeSession?.expires_at, onRoleChanged]);

    const handleRevoke = async () => {
        setSubmitting(true);
        setError(null);
        try {
            const res = await privilegedFetch('/api/auth/revoke-role', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    role_session_id: activeSession?.role_session_id || null
                })
            });
            if (!res.ok) {
                const body = await res.json().catch(() => ({}));
                throw new Error(body.message || 'ロール即時復帰に失敗しました。');
            }
            clearAssumedRoleToken();
            setActiveSession(null);
            setRemainingMs(0);
            if (typeof onRoleChanged === 'function') {
                onRoleChanged(null);
            }
        } catch (err) {
            setError(err.message);
        } finally {
            setSubmitting(false);
        }
    };

    const handleOpenReauth = (e) => {
        e.preventDefault();
        setError(null);
        if (!targetRole) {
            setError('引き受け可能な管理ロールが割り当てられていません。');
            return;
        }
        const selectedMeta = DEFAULT_ROLES.find((r) => r.id === targetRole);
        const effectiveWs = workspaceId || currentUser?.workspace_id || '';
        if (selectedMeta?.requiresWorkspace && !effectiveWs) {
            setError('このロールには対象ワークスペースの選択が必須です。');
            return;
        }
        if (!reason.trim() || reason.trim().length < 10) {
            setError('作業理由を 10 文字以上で具体的に入力してください（監査ログ記録必須）。');
            return;
        }
        setReauthOpen(true);
    };

    const handleReauthVerified = async (reauthProof) => {
        setReauthOpen(false);
        setSubmitting(true);
        setError(null);
        try {
            const selectedMeta = DEFAULT_ROLES.find((r) => r.id === targetRole);
            const matchingLease = activeJitLeases.find((l) => l.target_role === targetRole);
            const effectiveWs = selectedMeta?.requiresWorkspace
                ? (matchingLease?.workspace_id || workspaceId || currentUser?.workspace_id || null)
                : null;
            const res = await privilegedFetch('/api/auth/assume-role', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    target_role: targetRole,
                    workspace_id: effectiveWs,
                    ttl_minutes: ttlMinutes,
                    reason: reason.trim(),
                    reauth_proof: reauthProof
                })
            });
            const data = await res.json();
            if (!res.ok) {
                throw new Error(data.message || data.error || 'Change Role に失敗しました。');
            }
            const issuedToken = data.access_token || data.assumed_role_token || null;
            if (issuedToken) {
                setAssumedRoleToken(issuedToken);
            }
            const nextSession = {
                assumed_role: data.assumed_role || targetRole,
                role_session_id: data.role_session_id || data.session_id || null,
                workspace_id: data.workspace_id || null,
                jit_lease_id: data.jit_lease_id || null,
                domain_scope: data.domain_scope || null,
                expires_at: data.expires_at,
                access_token: issuedToken
            };
            setActiveSession(nextSession);
            setModalOpen(false);
            setReason('');
            if (typeof onRoleChanged === 'function') {
                onRoleChanged(nextSession);
            }
        } catch (err) {
            setError(err.message);
        } finally {
            setSubmitting(false);
        }
    };

    const selectedRoleMeta = DEFAULT_ROLES.find((r) => r.id === targetRole);

    return (
        <>
            {/* Compact MenuBar Pill */}
            <div className="flex items-center gap-1.5 text-[11px] select-none">
                {activeSession ? (
                    <>
                        <button
                            type="button"
                            onClick={() => setModalOpen(true)}
                            title="現在の行使中ロール（クリックで切替）"
                            className={`px-2 py-0.5 rounded-full font-semibold flex items-center gap-1.5 border transition ${
                                activeSession.assumed_role === 'root-breakglass'
                                    ? 'bg-rose-600 text-white border-rose-400'
                                    : 'bg-amber-500/90 text-slate-950 border-amber-300'
                            }`}
                        >
                            <span>⚡ {activeSession.assumed_role}</span>
                            {activeSession.expires_at && (
                                <span className="font-mono text-[10px] opacity-90">
                                    {formatCountdown(remainingMs)}
                                </span>
                            )}
                        </button>
                        <button
                            type="button"
                            disabled={submitting}
                            onClick={handleRevoke}
                            title="管理権限を即時破棄し通常ユーザーへ復帰"
                            className="px-2 py-0.5 rounded-full bg-slate-800/80 hover:bg-rose-700 text-white text-[10px] font-bold border border-white/20 transition disabled:opacity-50"
                        >
                            即時復帰
                        </button>
                    </>
                ) : (
                    <button
                        type="button"
                        onClick={() => setModalOpen(true)}
                        title="常時権限ゼロ（Zero Standing Privileges）— 管理操作時は Change Role を実行"
                        className="px-2.5 py-0.5 rounded-full bg-slate-900/75 hover:bg-slate-900/90 text-white border border-white/30 shadow-xs font-semibold flex items-center gap-1 transition"
                    >
                        <span>🔒 最小権限 (Read-Only)</span>
                        <span className="opacity-85">▾</span>
                    </button>
                )}
            </div>

            {/* Change Role Modal */}
            {modalOpen && createPortal(
                <div className="fixed inset-0 z-[99990] bg-slate-900/50 backdrop-blur-xs flex items-center justify-center p-4">
                    <div className="bg-white rounded-2xl shadow-2xl border border-slate-200 max-w-md w-full overflow-hidden text-slate-900">
                        <div className="px-5 py-3.5 bg-slate-900 text-white flex items-center justify-between">
                            <div className="flex items-center gap-2">
                                <span>⚡</span>
                                <h2 className="text-sm font-bold">Change Role（一時特権の明示的昇格）</h2>
                            </div>
                            <button
                                type="button"
                                onClick={() => setModalOpen(false)}
                                className="text-slate-300 hover:text-white text-xs font-bold px-2 py-1"
                            >
                                ✕
                            </button>
                        </div>

                        <form onSubmit={handleOpenReauth} className="p-5 space-y-3.5 text-xs">
                            <p className="text-slate-600 leading-relaxed">
                                Zero Standing Privileges ポリシーにより、管理操作には有効期限付きの一時ロール昇格と作業理由・パスキー再認証が必要です。
                            </p>

                            {error && (
                                <div className="p-2.5 rounded-lg bg-rose-50 border border-rose-200 text-rose-700 font-medium">
                                    {error}
                                </div>
                            )}

                            <div>
                                <label className="block font-semibold text-slate-700 mb-1">1. 引き受けるロールを選択</label>
                                {assumeable.length === 0 ? (
                                    <div className="p-2.5 rounded-lg bg-slate-100 border border-slate-200 text-slate-600">
                                        引き受け可能な管理ロールは現在割り当てられていません（IAM 管理者または JIT 申請をご利用ください）。
                                    </div>
                                ) : (
                                    <>
                                        <select
                                            value={targetRole}
                                            onChange={(e) => setSelectedRoleInput(e.target.value)}
                                            className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white text-slate-900 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                                        >
                                            {assumeable.map((r) => (
                                                <option key={r.id} value={r.id}>{r.label}</option>
                                            ))}
                                        </select>
                                        {selectedRoleMeta?.desc && (
                                            <p className="mt-1.5 text-[11px] text-slate-600 bg-slate-50 border border-slate-200 rounded-lg px-2.5 py-1.5">
                                                {selectedRoleMeta.desc}
                                            </p>
                                        )}
                                    </>
                                )}
                            </div>

                            {selectedRoleMeta?.requiresWorkspace && (
                                <div>
                                    <label className="block font-semibold text-slate-700 mb-1">対象ワークスペース（必須）</label>
                                    {workspacesList.length > 0 ? (
                                        <select
                                            value={workspaceId}
                                            onChange={(e) => setWorkspaceId(e.target.value)}
                                            className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white text-slate-900 font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500"
                                            required
                                        >
                                            <option value="">ワークスペースを選択...</option>
                                            {workspacesList.map((ws) => (
                                                <option key={ws.workspace_id} value={ws.workspace_id}>
                                                    {ws.name} ({ws.slug}) — {ws.workspace_id}
                                                </option>
                                            ))}
                                        </select>
                                    ) : (
                                        <input
                                            type="text"
                                            value={workspaceId}
                                            onChange={(e) => setWorkspaceId(e.target.value)}
                                            placeholder="対象ワークスペース UUID を入力"
                                            className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white text-slate-900 placeholder:text-slate-400 font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500"
                                            required
                                        />
                                    )}
                                </div>
                            )}

                            <div>
                                <label className="block font-semibold text-slate-700 mb-1">2. 有効期限 (TTL)</label>
                                <div className="grid grid-cols-4 gap-2">
                                    {TTL_OPTIONS.map((m) => (
                                        <button
                                            key={m}
                                            type="button"
                                            onClick={() => setTtlMinutes(m)}
                                            className={`py-1.5 rounded-lg font-bold border transition ${
                                                ttlMinutes === m
                                                    ? 'bg-indigo-600 text-white border-indigo-600'
                                                    : 'bg-slate-50 text-slate-700 border-slate-200 hover:bg-slate-100'
                                            }`}
                                        >
                                            {m} 分
                                        </button>
                                    ))}
                                </div>
                            </div>

                            <div>
                                <div className="flex items-center justify-between mb-1">
                                    <label className="font-semibold text-slate-700">3. 作業理由（10文字以上・監査ログ記録）</label>
                                    <span className={`text-[11px] font-mono ${reason.trim().length >= 10 ? 'text-emerald-600 font-bold' : 'text-slate-400'}`}>
                                        {reason.trim().length} / 10文字以上
                                    </span>
                                </div>
                                {selectedRoleMeta?.quickReasons?.length > 0 && (
                                    <div className="flex flex-wrap gap-1.5 mb-2">
                                        {selectedRoleMeta.quickReasons.map((preset) => (
                                            <button
                                                key={preset}
                                                type="button"
                                                onClick={() => setReason(preset)}
                                                className="px-2 py-1 rounded-md bg-indigo-50 hover:bg-indigo-100 text-indigo-700 border border-indigo-200 text-[11px] text-left transition"
                                            >
                                                + {preset}
                                            </button>
                                        ))}
                                    </div>
                                )}
                                <textarea
                                    rows={2}
                                    value={reason}
                                    onChange={(e) => setReason(e.target.value)}
                                    placeholder="例: 定常セキュリティ監査および監査ログ確認のため"
                                    className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                                    required
                                />
                            </div>

                            <div className="flex items-center justify-end gap-2 pt-2">
                                <button
                                    type="button"
                                    onClick={() => setModalOpen(false)}
                                    className="px-3.5 py-2 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold"
                                >
                                    キャンセル
                                </button>
                                    <button
                                        type="submit"
                                        disabled={submitting || assumeable.length === 0}
                                        className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold disabled:opacity-50"
                                    >
                                        パスキー再認証へ進む
                                    </button>
                            </div>
                        </form>
                    </div>
                </div>,
                document.body
            )}

            {/* 7-element WYSIWYS Passkey Reauth Modal */}
            <ReauthPasskeyModal
                isOpen={reauthOpen}
                onClose={() => setReauthOpen(false)}
                onVerified={handleReauthVerified}
                operationMode={currentUser?.operation_mode === 'solo' ? 'solo' : 'enterprise_strict'}
                context={{
                    tenant_id: currentUser?.tenant_id || null,
                    workspace_id: selectedRoleMeta?.requiresWorkspace ? (workspaceId || currentUser?.workspace_id || null) : null,
                    actor_id: currentUser?.user_uuid || currentUser?.id || null,
                    intent: targetRole === 'root-breakglass' ? 'breakglass' : 'assume_role',
                    target_role_or_lease_id: targetRole,
                    grantee_user_id: null
                }}
            />
        </>
    );
};

export default ChangeRoleSwitcher;
