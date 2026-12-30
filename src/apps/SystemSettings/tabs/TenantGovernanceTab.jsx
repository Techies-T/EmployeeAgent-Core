import React, { useState, useEffect, useCallback } from 'react';
import ReauthPasskeyModal from '../../../components/ReauthPasskeyModal';
import { privilegedFetch } from '../../../utils/privilegedFetch';

const DEFAULT_TENANT_ID = '00000000-0000-4000-8000-000000000001';

const TenantGovernanceTab = ({ user }) => {
    const [subTab, setSubTab] = useState('mode_policy'); // 'mode_policy' | 'jit_queue' | 'recovery'
    const [statusMsg, setStatusMsg] = useState(null);
    const [errorMsg, setErrorMsg] = useState(null);

    // Governance mode & Passkey policy (fail-closed default: enterprise_strict)
    const [tenantId, setTenantId] = useState(user?.tenant_id || DEFAULT_TENANT_ID);
    const [operationMode, setOperationMode] = useState(user?.operation_mode === 'solo' ? 'solo' : 'enterprise_strict');
    const [modeReason, setModeReason] = useState('');
    const [modeApprovalId, setModeApprovalId] = useState('');
    const [policyApprovalId, setPolicyApprovalId] = useState('');
    const [approvalForm, setApprovalForm] = useState({
        requested_by: '',
        intent: 'iam_control_assign',
        target_id: '',
        reason: ''
    });
    const [issuedApprovalResult, setIssuedApprovalResult] = useState(null);
    const [passkeyPolicy, setPasskeyPolicy] = useState({
        enforce_passkey_login: false,
        require_device_bound_control_roles: true,
        allowed_aaguids: '',
        dormant_days: 90
    });

    // JIT approval queue (m-4: テナント管理画面は特定ワークスペースに依存しない承認キュー管理に専念し、WS 指定のプッシュ付与は Workspace PDP へ分離)
    const [jitRequests, setJitRequests] = useState([]);

    // Recovery Token 4-eyes (M-09: Fresh Reauth + bound_client_hash 必須)
    const [recoveryIssueForm, setRecoveryIssueForm] = useState({
        target_user_id: '',
        oob_verification_ticket: '',
        bound_client_hash: '',
        reason: ''
    });
    const [recoveryApproveId, setRecoveryApproveId] = useState('');
    const [recoveryApproveTargetUserId, setRecoveryApproveTargetUserId] = useState('');
    const [issuedRecoveryResult, setIssuedRecoveryResult] = useState(null);

    // Pending reauth action
    const [pendingReauth, setPendingReauth] = useState(null);

    const loadGovernanceData = useCallback(async () => {
        setErrorMsg(null);
        try {
            const [modeRes, policyRes, jitRes] = await Promise.all([
                privilegedFetch('/api/pdp/governance/mode').catch(() => null),
                privilegedFetch('/api/tenant/passkey-policy').catch(() => null),
                privilegedFetch('/api/pdp/jit/requests?status=PENDING').catch(() => null)
            ]);

            if (modeRes?.ok) {
                const m = await modeRes.json();
                if (m.tenant_id) setTenantId(m.tenant_id);
                if (m.operation_mode) setOperationMode(m.operation_mode);
            }
            if (policyRes?.ok) {
                const p = await policyRes.json();
                const pol = p.policy || p;
                if (pol.tenant_id) setTenantId(pol.tenant_id);
                if (p.operationMode) setOperationMode(p.operationMode);
                setPasskeyPolicy({
                    enforce_passkey_login: Boolean(pol.enforce_passkey_login),
                    require_device_bound_control_roles: pol.require_device_bound_control_roles !== false,
                    allowed_aaguids: Array.isArray(pol.allowed_aaguids) ? pol.allowed_aaguids.join(', ') : (pol.allowed_aaguids || ''),
                    dormant_days: Number(pol.dormant_revoke_days || pol.dormant_days) || 90
                });
            }
            if (jitRes?.ok) {
                const j = await jitRes.json();
                setJitRequests(Array.isArray(j.requests) ? j.requests : (Array.isArray(j) ? j : []));
            }
        } catch (err) {
            setErrorMsg(err.message || 'テナント統制データの取得に失敗しました');
        }
    }, []);

    useEffect(() => {
        if (user?.session_locked) return undefined;
        let cancelled = false;
        Promise.resolve().then(() => {
            if (!cancelled) loadGovernanceData();
        });
        return () => { cancelled = true; };
    }, [loadGovernanceData, user?.assumed_role, user?.role_session_id, user?.session_locked]);

    const requestWithReauth = (context, executeFn) => {
        setErrorMsg(null);
        setStatusMsg(null);
        setPendingReauth({ context, executeFn });
    };

    const handleReauthVerified = async (reauthProof) => {
        const action = pendingReauth;
        setPendingReauth(null);
        if (!action) return;
        try {
            await action.executeFn(reauthProof);
            await loadGovernanceData();
        } catch (err) {
            setErrorMsg(err.message || '操作に失敗しました');
        }
    };

    const handleModeChange = (nextMode) => {
        if (!modeReason.trim() || modeReason.trim().length < 10) {
            setErrorMsg('運用モード変更の理由を 10 文字以上で入力してください（監査ログ記録必須）。');
            return;
        }
        // m-2: jitLeaseService.cjs の 7 要素コンテキスト期待値 ('enterprise_strict->solo' 等) と一致化
        const transitionTarget = nextMode === 'solo' ? `${operationMode}->${nextMode}` : nextMode;
        requestWithReauth(
            {
                tenant_id: tenantId,
                workspace_id: null,
                actor_id: user?.user_uuid || user?.id || null,
                intent: 'mode_downgrade',
                target_role_or_lease_id: transitionTarget,
                grantee_user_id: null,
                require_device_bound: true
            },
            async (reauthProof) => {
                const res = await privilegedFetch('/api/pdp/governance/mode', {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        operation_mode: nextMode,
                        approval_id: modeApprovalId.trim() || undefined,
                        reason: modeReason.trim(),
                        reauth_proof: reauthProof
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || data.error || '運用モード変更に失敗しました');
                setOperationMode(nextMode);
                setModeReason('');
                setModeApprovalId('');
                setStatusMsg(`テナント運用モードを ${nextMode} へ更新しました。`);
            }
        );
    };

    const handleSavePasskeyPolicy = (e) => {
        e.preventDefault();
        const aaguids = passkeyPolicy.allowed_aaguids
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean);

        requestWithReauth(
            {
                tenant_id: tenantId,
                workspace_id: null,
                actor_id: user?.user_uuid || user?.id || null,
                intent: 'passkey_policy_update',
                target_role_or_lease_id: tenantId,
                grantee_user_id: null,
                require_device_bound: true
            },
            async (reauthProof) => {
                const res = await privilegedFetch('/api/tenant/passkey-policy', {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        enforce_passkey_login: passkeyPolicy.enforce_passkey_login,
                        require_device_bound_control_roles: passkeyPolicy.require_device_bound_control_roles,
                        enforce_aaguid_allowlist: aaguids.length > 0,
                        allowed_aaguids: aaguids,
                        dormant_revoke_days: Number(passkeyPolicy.dormant_days) || 90,
                        approval_id: policyApprovalId.trim() || undefined,
                        reauth_proof: reauthProof
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || data.error || 'パスキーポリシー更新に失敗しました');
                setPolicyApprovalId('');
                setStatusMsg('テナントパスキーポリシーを保存しました。');
            }
        );
    };

    const canChangeMode = ['pdp-admin', 'root-breakglass'].includes(user?.assumed_role);

    const handleCreateFourEyesApproval = (e) => {
        e.preventDefault();
        const requestedBy = approvalForm.requested_by.trim();
        const targetId = approvalForm.target_id.trim();
        const reason = approvalForm.reason.trim();
        if (!requestedBy || !targetId || reason.length < 5) {
            setErrorMsg('申請者 UUID、対象 ID、承認理由（5文字以上）を入力してください。');
            return;
        }
        requestWithReauth(
            {
                tenant_id: tenantId,
                workspace_id: null,
                actor_id: user?.user_uuid || user?.id || null,
                intent: `four_eyes:${approvalForm.intent}`,
                target_role_or_lease_id: targetId,
                grantee_user_id: requestedBy,
                require_device_bound: operationMode === 'enterprise_strict'
            },
            async (reauthProof) => {
                const res = await privilegedFetch('/api/iam/approvals', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        requested_by: requestedBy,
                        intent: approvalForm.intent,
                        target_id: targetId,
                        reason,
                        reauth_proof: reauthProof
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || data.error || '4-eyes 承認レコードの作成に失敗しました');
                setIssuedApprovalResult(data);
                setApprovalForm((p) => ({ ...p, target_id: '', reason: '' }));
                setStatusMsg(`4-eyes 承認レコード (${data.approval_id}) を発行しました。`);
            }
        );
    };

    const handleApproveJit = (reqItem) => {
        requestWithReauth(
            {
                tenant_id: tenantId,
                workspace_id: reqItem.workspace_id || null,
                actor_id: user?.user_uuid || user?.id || null,
                intent: 'jit_approve',
                target_role_or_lease_id: reqItem.request_id || reqItem.id,
                grantee_user_id: reqItem.grantee_user_id || reqItem.requested_by || null,
                require_device_bound: operationMode === 'enterprise_strict'
            },
            async (reauthProof) => {
                const reqId = reqItem.request_id || reqItem.id;
                const res = await privilegedFetch(`/api/pdp/jit/requests/${encodeURIComponent(reqId)}/approve`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ reauth_proof: reauthProof })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || data.error || 'JIT 承認に失敗しました');
                setStatusMsg(`JIT 申請 (${reqId}) を承認しました。`);
            }
        );
    };

    const handleIssueRecovery = (e) => {
        e.preventDefault();
        const targetUid = recoveryIssueForm.target_user_id.trim();
        const oobTicket = recoveryIssueForm.oob_verification_ticket.trim();
        const clientHash = recoveryIssueForm.bound_client_hash.trim().toLowerCase();
        if (!targetUid || !oobTicket || !/^[0-9a-f]{64}$/.test(clientHash)) {
            setErrorMsg('対象ユーザー UUID、OOB 確認チケット番号、および 64 文字の端末バインディングハッシュ（SHA-256 hex）を入力してください。');
            return;
        }
        requestWithReauth(
            {
                tenant_id: tenantId,
                workspace_id: null,
                actor_id: user?.user_uuid || user?.id || null,
                intent: 'passkey_recovery_issue',
                target_role_or_lease_id: targetUid,
                grantee_user_id: targetUid,
                require_device_bound: true
            },
            async (reauthProof) => {
                const res = await privilegedFetch('/api/auth/passkey/recovery/issue', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        target_user_id: targetUid,
                        oob_verification_ticket: oobTicket,
                        bound_client_hash: clientHash,
                        reason: recoveryIssueForm.reason.trim(),
                        reauth_proof: reauthProof
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || data.error || 'Recovery Token 起票に失敗しました');
                setIssuedRecoveryResult(data);
                setStatusMsg('Recovery Token を発行（または 4-eyes 承認待ちとして起票）しました。');
            }
        );
    };

    const handleApproveRecovery = (e) => {
        e.preventDefault();
        const tokId = recoveryApproveId.trim();
        const targetUid = recoveryApproveTargetUserId.trim() || null;
        if (!tokId) {
            setErrorMsg('承認対象の Recovery Token ID を入力してください。');
            return;
        }
        requestWithReauth(
            {
                tenant_id: tenantId,
                workspace_id: null,
                actor_id: user?.user_uuid || user?.id || null,
                intent: 'passkey_recovery_approve',
                target_role_or_lease_id: tokId,
                grantee_user_id: targetUid,
                require_device_bound: true
            },
            async (reauthProof) => {
                const res = await privilegedFetch('/api/auth/passkey/recovery/approve', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        token_id: tokId,
                        target_user_id: targetUid,
                        reauth_proof: reauthProof
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || data.error || '4-eyes 承認に失敗しました');
                setRecoveryApproveId('');
                setRecoveryApproveTargetUserId('');
                setStatusMsg('Recovery Token の 4-eyes 第二承認が完了しました。');
            }
        );
    };

    return (
        <div className="space-y-5 text-xs">
            <div className="p-3.5 rounded-xl bg-indigo-50 border border-indigo-200 text-indigo-900 flex flex-wrap items-center justify-between gap-2">
                <div>
                    <div className="font-bold">🏢 テナント統制管理（特定ワークスペース非依存）</div>
                    <div className="text-[11px] mt-0.5 text-indigo-700">
                        運用モード・パスキーポリシー・JIT 承認キュー・Recovery Token 4-eyes 承認など、テナント全体に適用される統制設定を管理します。
                    </div>
                </div>
                {(user?.user_uuid || user?.id) && (
                    <div className="px-2.5 py-1 rounded-lg bg-white/80 border border-indigo-200 text-[11px] font-mono text-indigo-900 select-all">
                        自分の UUID: {user.user_uuid || user.id}
                    </div>
                )}
            </div>

            {statusMsg && (
                <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-800 font-semibold">
                    {statusMsg}
                </div>
            )}
            {errorMsg && (
                <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-800 font-semibold">
                    {errorMsg}
                </div>
            )}

            {/* Sub-tabs */}
            <div className="inline-flex flex-wrap rounded-xl bg-gray-200/80 p-1 gap-1">
                {[
                    { id: 'mode_policy', label: '⚙️ 運用モード & パスキーポリシー' },
                    { id: 'jit_queue', label: `🔑 テナント JIT 承認キュー (${jitRequests.length})` },
                    { id: 'recovery', label: '🆘 Recovery Token (4-eyes)' }
                ].map((t) => (
                    <button
                        key={t.id}
                        type="button"
                        onClick={() => setSubTab(t.id)}
                        className={`px-3.5 py-1.5 rounded-lg font-bold transition ${
                            subTab === t.id ? 'bg-white text-gray-900 shadow-xs' : 'text-gray-600 hover:text-gray-900'
                        }`}
                    >
                        {t.label}
                    </button>
                ))}
            </div>

            {subTab === 'mode_policy' && (
                <div className="space-y-4">
                    {/* Operation Mode Card */}
                    <div className="bg-white rounded-xl border border-gray-200 p-5 space-y-3 shadow-xs">
                        <div className="flex items-center justify-between">
                            <div>
                                <h3 className="font-bold text-sm text-gray-900">テナント運用モード (Solo / Enterprise Strict)</h3>
                                <p className="text-gray-500 text-[11px]">
                                    Enterprise Strict では自己承認禁止・パスキー必須・4-eyes 統制が DB 層を含め強制されます。
                                </p>
                            </div>
                            <span className={`px-2.5 py-1 rounded-full font-bold border ${
                                operationMode === 'enterprise_strict'
                                    ? 'bg-indigo-100 text-indigo-800 border-indigo-300'
                                    : 'bg-amber-100 text-amber-800 border-amber-300'
                            }`}>
                                現在: {operationMode}
                            </span>
                        </div>
                        {!canChangeMode && (
                            <div className="p-2.5 rounded-lg bg-amber-50 border border-amber-200 text-amber-800 text-[11px]">
                                運用モードの変更は <span className="font-mono font-bold">pdp-admin</span> または <span className="font-mono font-bold">root-breakglass</span> への Change Role が必要です（現在: <span className="font-mono">{user?.assumed_role || '未昇格'}</span>）。
                            </div>
                        )}
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                            <input
                                type="text"
                                value={modeReason}
                                onChange={(e) => setModeReason(e.target.value)}
                                disabled={!canChangeMode}
                                placeholder="モード変更理由（10文字以上必須・監査ログ記録）"
                                className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400 disabled:bg-gray-100 disabled:text-gray-500"
                            />
                            <input
                                type="text"
                                value={modeApprovalId}
                                onChange={(e) => setModeApprovalId(e.target.value)}
                                disabled={!canChangeMode}
                                placeholder="4-eyes 承認 ID（Solo ダウングレード時は必須）"
                                className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400 font-mono disabled:bg-gray-100 disabled:text-gray-500"
                            />
                        </div>
                        <div className="flex gap-2">
                            <button
                                type="button"
                                onClick={() => handleModeChange('enterprise_strict')}
                                disabled={!canChangeMode || operationMode === 'enterprise_strict'}
                                className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold disabled:opacity-40"
                            >
                                Enterprise Strict へ昇格
                            </button>
                            <button
                                type="button"
                                onClick={() => handleModeChange('solo')}
                                disabled={!canChangeMode || operationMode === 'solo'}
                                className="px-3.5 py-2 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-bold disabled:opacity-40"
                            >
                                Solo モードへダウングレード（二重承認必須）
                            </button>
                        </div>
                    </div>

                    {/* 4-eyes Approval Creation Card (U-01) */}
                    <form onSubmit={handleCreateFourEyesApproval} className="bg-white rounded-xl border border-gray-200 p-5 space-y-3 shadow-xs">
                        <div>
                            <h3 className="font-bold text-sm text-gray-900">4-eyes 二重承認レコード発行（第二承認者用）</h3>
                            <p className="text-[11px] text-gray-500">
                                統制ロール付与・モードダウングレード・パスキーポリシー緩和等に対し、申請者とは別の管理者がパスキー署名で事前承認 ID を発行します。
                            </p>
                        </div>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                            <input
                                type="text"
                                value={approvalForm.requested_by}
                                onChange={(e) => setApprovalForm((p) => ({ ...p, requested_by: e.target.value }))}
                                placeholder="申請者ユーザー UUID (requested_by)"
                                className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400 font-mono"
                            />
                            <select
                                value={approvalForm.intent}
                                onChange={(e) => setApprovalForm((p) => ({ ...p, intent: e.target.value }))}
                                className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900"
                            >
                                <option value="iam_control_assign">統制ロール付与 (iam_control_assign)</option>
                                <option value="mode_downgrade">運用モードダウングレード (mode_downgrade)</option>
                                <option value="iam_boundary_update">Permission Boundary 変更 (iam_boundary_update)</option>
                                <option value="passkey_policy_update">パスキーポリシー緩和 (passkey_policy_update)</option>
                            </select>
                            <input
                                type="text"
                                value={approvalForm.target_id}
                                onChange={(e) => setApprovalForm((p) => ({ ...p, target_id: e.target.value }))}
                                placeholder="対象 ID (例: <UUID>:iam-admin / enterprise_strict->solo)"
                                className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400 font-mono"
                            />
                            <input
                                type="text"
                                value={approvalForm.reason}
                                onChange={(e) => setApprovalForm((p) => ({ ...p, reason: e.target.value }))}
                                placeholder="承認理由（5文字以上）"
                                className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400"
                            />
                        </div>
                        <div className="flex items-center justify-between gap-2">
                            <span className="text-[11px] text-gray-500">
                                必要ロール: passkey_policy_update は iam-admin / root-breakglass、mode_downgrade は pdp-admin / root-breakglass、その他は iam-admin / pdp-admin / root-breakglass（自己承認禁止）
                            </span>
                            <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold">
                                パスキー署名で 4-eyes 承認を発行
                            </button>
                        </div>
                        {issuedApprovalResult?.approval_id && (
                            <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-900 flex items-center justify-between gap-2">
                                <div>
                                    <div className="font-bold">発行済み承認 ID（有効期限: {issuedApprovalResult.expires_at}）</div>
                                    <div className="font-mono text-xs select-all">{issuedApprovalResult.approval_id}</div>
                                </div>
                                <button
                                    type="button"
                                    onClick={() => navigator.clipboard?.writeText(issuedApprovalResult.approval_id)}
                                    className="px-2.5 py-1 rounded bg-white border border-emerald-300 text-emerald-800 font-bold"
                                >
                                    コピー
                                </button>
                            </div>
                        )}
                    </form>

                    {/* Tenant Passkey Policy Card */}
                    <form onSubmit={handleSavePasskeyPolicy} className="bg-white rounded-xl border border-gray-200 p-5 space-y-3 shadow-xs">
                        <h3 className="font-bold text-sm text-gray-900">テナントパスキーポリシー & AAGUID 許可リスト</h3>
                        <label className="flex items-center gap-2">
                            <input
                                type="checkbox"
                                checked={passkeyPolicy.enforce_passkey_login}
                                onChange={(e) => setPasskeyPolicy((p) => ({ ...p, enforce_passkey_login: e.target.checked }))}
                            />
                            <span className="font-medium">パスキー一次ログインを強制（パスワード／レガシー経路を遮断）</span>
                        </label>
                        <label className="flex items-center gap-2">
                            <input
                                type="checkbox"
                                checked={passkeyPolicy.require_device_bound_control_roles}
                                onChange={(e) => setPasskeyPolicy((p) => ({ ...p, require_device_bound_control_roles: e.target.checked }))}
                            />
                            <span className="font-medium">統制系ロールに Device-Bound Passkey (BE=0) を強制</span>
                        </label>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                            <div>
                                <label className="block font-medium text-gray-700 mb-1">許可 AAGUID リスト（カンマ区切り UUID）</label>
                                <input
                                    type="text"
                                    value={passkeyPolicy.allowed_aaguids}
                                    onChange={(e) => setPasskeyPolicy((p) => ({ ...p, allowed_aaguids: e.target.value }))}
                                    placeholder="空欄で MDS3 検証済み認証器を許可"
                                    className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400 font-mono"
                                />
                            </div>
                            <div>
                                <label className="block font-medium text-gray-700 mb-1">休眠パスキー自動失効日数</label>
                                <input
                                    type="number"
                                    min="14"
                                    max="365"
                                    value={passkeyPolicy.dormant_days}
                                    onChange={(e) => setPasskeyPolicy((p) => ({ ...p, dormant_days: e.target.value }))}
                                    className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900"
                                />
                            </div>
                        </div>
                        <div>
                            <label className="block font-medium text-gray-700 mb-1">4-eyes 承認 ID（Enterprise Strict でのポリシー緩和時は必須）</label>
                            <input
                                type="text"
                                value={policyApprovalId}
                                onChange={(e) => setPolicyApprovalId(e.target.value)}
                                placeholder="緩和変更時のみ、他管理者が発行した承認 UUID を入力"
                                className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400 font-mono"
                            />
                        </div>
                        <div className="flex justify-end">
                            <button type="submit" className="px-4 py-2 rounded-lg bg-slate-900 hover:bg-black text-white font-bold">
                                パスキーで署名してポリシー保存
                            </button>
                        </div>
                    </form>
                </div>
            )}

            {subTab === 'jit_queue' && (
                <div className="space-y-4">
                    <div className="bg-white rounded-xl border border-gray-200 p-5 space-y-3 shadow-xs">
                        <h3 className="font-bold text-sm text-gray-900">JIT 承認待ちキュー（pdp-admin 専用・自己承認禁止）</h3>
                        {jitRequests.length === 0 ? (
                            <div className="text-gray-400 py-4 text-center">承認待ちの JIT 申請はありません</div>
                        ) : (
                            <div className="space-y-2">
                                {jitRequests.map((reqItem) => (
                                    <div key={reqItem.request_id || reqItem.id} className="p-3 rounded-lg border border-gray-200 flex items-center justify-between gap-3">
                                        <div>
                                            <div className="font-mono font-bold text-gray-900">
                                                {reqItem.target_role} ({reqItem.domain}) · TTL {reqItem.ttl_minutes}分
                                            </div>
                                            <div className="text-gray-600 mt-0.5">理由: {reqItem.reason}</div>
                                            <div className="text-[11px] font-mono text-gray-400">申請者: {reqItem.requested_by}</div>
                                        </div>
                                        <button
                                            type="button"
                                            onClick={() => handleApproveJit(reqItem)}
                                            className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold"
                                        >
                                            承認（パスキー署名）
                                        </button>
                                    </div>
                                ))}
                            </div>
                        )}
                    </div>
                </div>
            )}

            {subTab === 'recovery' && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <form onSubmit={handleIssueRecovery} className="bg-white rounded-xl border border-gray-200 p-5 space-y-3 shadow-xs">
                        <h3 className="font-bold text-sm text-gray-900">1. Recovery Token 起票（iam-admin）</h3>
                        <p className="text-[11px] text-gray-500">
                            Out-of-Band 本人確認（ビデオ通話＋社員証等）のチケット番号を記録して起票します。Enterprise Strict / 統制系対象時は 4-eyes 第二承認が必要です。
                        </p>
                        <input
                            type="text"
                            value={recoveryIssueForm.target_user_id}
                            onChange={(e) => setRecoveryIssueForm((p) => ({ ...p, target_user_id: e.target.value }))}
                            placeholder="対象ユーザー UUID"
                            className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400 font-mono"
                            required
                        />
                        <input
                            type="text"
                            value={recoveryIssueForm.oob_verification_ticket}
                            onChange={(e) => setRecoveryIssueForm((p) => ({ ...p, oob_verification_ticket: e.target.value }))}
                            placeholder="OOB 確認チケット番号 (例: INC-2026-0042)"
                            className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400 font-mono"
                            required
                        />
                        <input
                            type="text"
                            value={recoveryIssueForm.bound_client_hash}
                            onChange={(e) => setRecoveryIssueForm((p) => ({ ...p, bound_client_hash: e.target.value }))}
                            placeholder="対象端末バインディングハッシュ (64文字 SHA-256 Hex)"
                            className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400 font-mono"
                            required
                        />
                        <input
                            type="text"
                            value={recoveryIssueForm.reason}
                            onChange={(e) => setRecoveryIssueForm((p) => ({ ...p, reason: e.target.value }))}
                            placeholder="紛失・故障理由"
                            className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400"
                            required
                        />
                        <button type="submit" className="px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-bold">
                            パスキー署名で Recovery Token 起票
                        </button>
                        {issuedRecoveryResult && (
                            <pre className="p-2 rounded bg-slate-50 border border-slate-200 text-[11px] overflow-auto">
                                {JSON.stringify(issuedRecoveryResult, null, 2)}
                            </pre>
                        )}
                    </form>

                    <form onSubmit={handleApproveRecovery} className="bg-white rounded-xl border border-gray-200 p-5 space-y-3 shadow-xs">
                        <h3 className="font-bold text-sm text-gray-900">2. Recovery Token 4-eyes 第二承認</h3>
                        <p className="text-[11px] text-gray-500">
                            起票者・対象者と異なる別の `iam-admin` がパスキー署名（`passkey_recovery_approve`）で承認を完了します。
                        </p>
                        <input
                            type="text"
                            value={recoveryApproveId}
                            onChange={(e) => setRecoveryApproveId(e.target.value)}
                            placeholder="Recovery Token ID (UUID)"
                            className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400 font-mono"
                            required
                        />
                        <input
                            type="text"
                            value={recoveryApproveTargetUserId}
                            onChange={(e) => setRecoveryApproveTargetUserId(e.target.value)}
                            placeholder="対象ユーザー UUID (7要素結合検証用・任意)"
                            className="w-full px-3 py-2 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400 font-mono"
                        />
                        <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold">
                            パスキー署名で 4-eyes 承認
                        </button>
                    </form>
                </div>
            )}

            <ReauthPasskeyModal
                isOpen={Boolean(pendingReauth)}
                onClose={() => setPendingReauth(null)}
                onVerified={handleReauthVerified}
                context={pendingReauth?.context || {}}
                operationMode={operationMode === 'solo' ? 'solo' : 'enterprise_strict'}
            />
        </div>
    );
};

export default TenantGovernanceTab;
