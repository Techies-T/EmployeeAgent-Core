import React, { useState, useEffect, useCallback } from 'react';
import ReauthPasskeyModal from '../../../components/ReauthPasskeyModal';
import { privilegedFetch } from '../../../utils/privilegedFetch';

const WorkspacePdpTab = ({ user }) => {
    const [workspacesList, setWorkspacesList] = useState([]);
    const [selectedWorkspaceId, setSelectedWorkspaceId] = useState('');
    // m-8: アクティブセッションの workspace_id を優先固定し、ハードコード UUID や越権自由書き換えを抑止
    const workspaceId = user?.workspace_id || selectedWorkspaceId || '';
    const [domain, setDomain] = useState('mcp'); // 'mcp' | 'knowledge'
    const [policies, setPolicies] = useState([]);
    const [selectedPolicy, setSelectedPolicy] = useState(null);
    const [draftDoc, setDraftDoc] = useState('');
    const [previewDiff, setPreviewDiff] = useState(null);
    const [versions, setVersions] = useState([]);

    // U-08: 新規ポリシー作成フォーム
    const [showCreateForm, setShowCreateForm] = useState(false);
    const [newPolicyKey, setNewPolicyKey] = useState('');
    const [newPolicyDoc, setNewPolicyDoc] = useState('{\n  "effect": "ALLOW",\n  "actions": ["mcp:read"],\n  "resources": ["workspace:default/*"]\n}');
    const [newPolicyReason, setNewPolicyReason] = useState('');

    const [jitReason, setJitReason] = useState('');
    const [jitTtl, setJitTtl] = useState(30);
    const [reauthAction, setReauthAction] = useState(null); // null | 'jit_request' | 'jit_push_grant'

    // m-4: ワークスペース依存の JIT プッシュ付与はテナント管理画面ではなく本ワークスペース画面で管理
    const [pushGranteeId, setPushGranteeId] = useState('');
    const [pushTtl, setPushTtl] = useState(30);
    const [pushReason, setPushReason] = useState('');

    const [statusMsg, setStatusMsg] = useState(null);
    const [errorMsg, setErrorMsg] = useState(null);

    const isPdpAdmin = ['pdp-admin', 'root-breakglass'].includes(user?.assumed_role);
    // U-21: サーバー仕様（pdpPolicyRepository）と一致させ、pdp-admin には編集・削除を有効表示しない
    const isJitEditor =
        (domain === 'mcp' && user?.assumed_role === 'mcp-pdp-editor') ||
        (domain === 'knowledge' && user?.assumed_role === 'knowledge-pdp-editor') ||
        user?.assumed_role === 'root-breakglass';

    useEffect(() => {
        privilegedFetch('/api/workspaces')
            .then((r) => (r.ok ? r.json() : null))
            .then((d) => {
                const list = Array.isArray(d?.workspaces) ? d.workspaces : [];
                setWorkspacesList(list);
                if (!selectedWorkspaceId && list.length > 0) {
                    setSelectedWorkspaceId(list[0].workspace_id);
                }
            })
            .catch(() => {});
    }, []);

    const loadPolicies = useCallback(async () => {
        if (!workspaceId) {
            setPolicies([]);
            return;
        }
        setErrorMsg(null);
        try {
            const params = new URLSearchParams({ domain, workspace_id: workspaceId });
            const res = await privilegedFetch(`/api/pdp/policies?${params.toString()}`);
            if (!res.ok) {
                const body = await res.json().catch(() => ({}));
                setPolicies([]);
                throw new Error(body.error || body.message || 'ポリシー一覧の取得に失敗しました');
            }
            const data = await res.json();
            setPolicies(Array.isArray(data.policies) ? data.policies : (Array.isArray(data) ? data : []));
        } catch (err) {
            setPolicies([]);
            setErrorMsg(err.message);
        }
    }, [domain, workspaceId]);

    useEffect(() => {
        if (user?.session_locked) return undefined;
        let cancelled = false;
        Promise.resolve().then(() => {
            if (!cancelled) loadPolicies();
        });
        return () => { cancelled = true; };
    }, [loadPolicies, user?.assumed_role, user?.role_session_id, user?.session_locked]);

    const handleSelectPolicy = async (policy) => {
        setSelectedPolicy(policy);
        setDraftDoc(JSON.stringify(policy.policy_document || {}, null, 2));
        setPreviewDiff(null);
        setVersions([]);
        try {
            const pid = policy.policy_id || policy.id;
            const vParams = new URLSearchParams({
                domain: policy.domain || domain,
                workspace_id: workspaceId
            });
            const res = await privilegedFetch(`/api/pdp/policies/${encodeURIComponent(pid)}/versions?${vParams.toString()}`);
            if (res.ok) {
                const data = await res.json();
                setVersions(Array.isArray(data.versions) ? data.versions : (Array.isArray(data) ? data : []));
            }
        } catch {
            // Version history optional on read error
        }
    };

    const handleDryRunPreview = async () => {
        if (!selectedPolicy) return;
        setErrorMsg(null);
        setStatusMsg(null);
        try {
            const parsedDoc = JSON.parse(draftDoc);
            const res = await privilegedFetch('/api/pdp/policies/preview', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    policy_id: selectedPolicy.policy_id || selectedPolicy.id,
                    domain,
                    workspace_id: workspaceId,
                    policy_document: parsedDoc
                })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.message || data.error || 'Dry-Run 差分プレビューに失敗しました');
            setPreviewDiff(data);
        } catch (err) {
            setErrorMsg(err.message);
        }
    };

    const handleSavePolicy = async () => {
        if (!selectedPolicy) return;
        setErrorMsg(null);
        setStatusMsg(null);
        try {
            const parsedDoc = JSON.parse(draftDoc);
            const pid = selectedPolicy.policy_id || selectedPolicy.id;
            const res = await privilegedFetch(`/api/pdp/policies/${encodeURIComponent(pid)}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    domain,
                    workspace_id: workspaceId,
                    expected_version: selectedPolicy.version,
                    reason: `Workspace PDP policy update (${selectedPolicy.policy_key || pid})`,
                    policy_document: parsedDoc
                })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || data.message || 'ポリシー更新に失敗しました（JIT リース必須）');
            setStatusMsg(`ポリシーを更新しました (v${data.version || (selectedPolicy.version + 1)})`);
            setPreviewDiff(null);
            await loadPolicies();
            await handleSelectPolicy({ ...selectedPolicy, version: data.version || (selectedPolicy.version + 1), policy_document: parsedDoc });
        } catch (err) {
            setErrorMsg(err.message);
        }
    };

    const handleCreatePolicy = async (e) => {
        e.preventDefault();
        if (!workspaceId) {
            setErrorMsg('対象ワークスペースを選択してください。');
            return;
        }
        if (!newPolicyKey.trim() || newPolicyReason.trim().length < 5) {
            setErrorMsg('ポリシーキーと作成理由（5文字以上）を入力してください。');
            return;
        }
        setErrorMsg(null);
        setStatusMsg(null);
        try {
            const parsedDoc = JSON.parse(newPolicyDoc);
            const res = await privilegedFetch('/api/pdp/policies', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    domain,
                    workspace_id: workspaceId,
                    policy_key: newPolicyKey.trim(),
                    policy_document: parsedDoc,
                    reason: newPolicyReason.trim()
                })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || data.message || '新規ポリシー作成に失敗しました');
            setShowCreateForm(false);
            setNewPolicyKey('');
            setNewPolicyReason('');
            setStatusMsg(`ポリシー「${data.policy_key || newPolicyKey}」を作成しました。`);
            await loadPolicies();
        } catch (err) {
            setErrorMsg(err.message);
        }
    };

    const handleDeletePolicy = async () => {
        if (!selectedPolicy || !isJitEditor) return;
        const pid = selectedPolicy.policy_id || selectedPolicy.id;
        if (!window.confirm(`ポリシー「${selectedPolicy.policy_key || pid}」を削除しますか？`)) return;
        setErrorMsg(null);
        setStatusMsg(null);
        try {
            // M-16: 削除時も domain および workspace_id を必須送信
            const res = await privilegedFetch(`/api/pdp/policies/${encodeURIComponent(pid)}`, {
                method: 'DELETE',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    domain,
                    workspace_id: workspaceId,
                    reason: `Delete policy ${selectedPolicy.policy_key || pid} from Workspace PDP Console`
                })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.message || data.error || 'ポリシー削除に失敗しました');
            setSelectedPolicy(null);
            setDraftDoc('');
            setPreviewDiff(null);
            setVersions([]);
            setStatusMsg('ポリシーを削除しました。');
            await loadPolicies();
        } catch (err) {
            setErrorMsg(err.message);
        }
    };

    const handleRollback = async (targetVersion) => {
        if (!selectedPolicy) return;
        setErrorMsg(null);
        setStatusMsg(null);
        try {
            const pid = selectedPolicy.policy_id || selectedPolicy.id;
            // M-16: ロールバック時に domain および workspace_id を必須送信し、名前空間・境界の曖昧性を排除
            const res = await privilegedFetch(`/api/pdp/policies/${encodeURIComponent(pid)}/rollback`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    domain,
                    workspace_id: workspaceId,
                    target_version: targetVersion,
                    reason: `Rollback to v${targetVersion} from Workspace PDP Console`
                })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.message || data.error || 'ロールバックに失敗しました');
            const newVer = data.new_version || data.version || (selectedPolicy.version + 1);
            setStatusMsg(`v${targetVersion} の内容で新バージョン (v${newVer}) へロールバックしました。`);
            await loadPolicies();
            await handleSelectPolicy({
                ...selectedPolicy,
                version: newVer,
                policy_document: data.policy_document || selectedPolicy.policy_document
            });
        } catch (err) {
            setErrorMsg(err.message);
        }
    };

    const handleReauthVerified = async (reauthProof) => {
        const mode = reauthAction;
        setReauthAction(null);
        setErrorMsg(null);
        setStatusMsg(null);
        const targetRole = domain === 'knowledge' ? 'knowledge-pdp-editor' : 'mcp-pdp-editor';

        try {
            if (mode === 'jit_push_grant') {
                const res = await privilegedFetch('/api/pdp/jit/grants', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        grantee_user_id: pushGranteeId.trim(),
                        target_role: targetRole,
                        domain,
                        workspace_id: workspaceId || null,
                        ttl_minutes: Number(pushTtl) || 30,
                        reason: pushReason.trim(),
                        reauth_proof: reauthProof
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.error || data.message || 'JIT プッシュ付与に失敗しました');
                setPushGranteeId('');
                setPushReason('');
                setStatusMsg(`このワークスペースの ${targetRole} 権限をプッシュ付与しました。`);
                return;
            }

            const res = await privilegedFetch('/api/pdp/jit/requests', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    target_role: targetRole,
                    domain,
                    workspace_id: workspaceId || null,
                    ttl_minutes: Number(jitTtl) || 30,
                    reason: jitReason.trim(),
                    reauth_proof: reauthProof
                })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || data.message || 'JIT 申請に失敗しました');
            setJitReason('');
            setStatusMsg(`JIT 編集ロール (${targetRole}) を申請しました。`);
        } catch (err) {
            setErrorMsg(err.message);
        }
    };

    return (
        <div className="space-y-5 text-xs">
            <div className="p-3.5 rounded-xl bg-sky-50 border border-sky-200 text-sky-900">
                <div className="font-bold">🗂️ ワークスペース PDP 管理（ワークスペース依存）</div>
                <div className="text-[11px] mt-0.5 text-sky-700">
                    通常のドメイン Admin（`mcp-admin` / `knowledge-admin`）は Read-Only です。ポリシー編集には JIT 一時ロール（`*-pdp-editor`）への切替が必要です。
                </div>
            </div>

            {statusMsg && <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-800 font-semibold">{statusMsg}</div>}
            {errorMsg && <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-800 font-semibold">{errorMsg}</div>}

            {/* Workspace & Domain Selector */}
            <div className="bg-white rounded-xl border border-gray-200 p-4 flex flex-wrap items-center gap-3 shadow-xs">
                <div className="flex items-center gap-2">
                    <span className="font-semibold text-gray-600">対象ワークスペース:</span>
                    {user?.workspace_id ? (
                        <span className="px-2.5 py-1 rounded-lg bg-slate-100 border border-gray-200 font-mono text-gray-800">
                            {user.workspace_id}（セッション固定）
                        </span>
                    ) : (
                        <select
                            value={selectedWorkspaceId}
                            onChange={(e) => setSelectedWorkspaceId(e.target.value)}
                            className="px-2.5 py-1 rounded-lg bg-white border border-gray-300 font-mono text-gray-800"
                        >
                            <option value="">ワークスペースを選択...</option>
                            {workspacesList.map((ws) => (
                                <option key={ws.workspace_id} value={ws.workspace_id}>
                                    {ws.name} ({ws.slug})
                                </option>
                            ))}
                        </select>
                    )}
                </div>
                <div className="flex items-center gap-1 bg-gray-100 rounded-lg p-0.5">
                    {['mcp', 'knowledge'].map((d) => (
                        <button
                            key={d}
                            type="button"
                            onClick={() => setDomain(d)}
                            className={`px-3 py-1 rounded-md font-bold ${domain === d ? 'bg-white text-gray-900 shadow-xs' : 'text-gray-600'}`}
                        >
                            {d === 'mcp' ? '🔌 mcp:*' : '📚 knowledge:*'}
                        </button>
                    ))}
                </div>
                <span className={`ml-auto px-2.5 py-1 rounded-full font-bold border ${
                    isJitEditor ? 'bg-emerald-50 text-emerald-700 border-emerald-300' : 'bg-gray-100 text-gray-600 border-gray-300'
                }`}>
                    {isJitEditor ? '✏️ JIT 編集有効' : '👁️ Read-Only'}
                </span>
            </div>

            {/* JIT Request Box (when Read-Only) */}
            {!isJitEditor && (
                <div className="bg-white rounded-xl border border-amber-200 p-4 space-y-2.5 shadow-xs">
                    <div className="font-bold text-amber-900">🔑 JIT 編集権限（{domain}-pdp-editor）の申請</div>
                    <div className="flex flex-wrap gap-2">
                        <input
                            type="text"
                            value={jitReason}
                            onChange={(e) => setJitReason(e.target.value)}
                            placeholder="ポリシー編集理由を入力（10文字以上必須）"
                            className="flex-1 min-w-[220px] px-3 py-1.5 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400"
                        />
                        <select
                            value={jitTtl}
                            onChange={(e) => setJitTtl(Number(e.target.value))}
                            className="px-2.5 py-1.5 rounded-lg border border-gray-300 bg-white"
                        >
                            <option value={15}>15 分</option>
                            <option value={30}>30 分</option>
                            <option value={60}>60 分</option>
                            <option value={120}>120 分</option>
                        </select>
                        <button
                            type="button"
                            onClick={() => {
                                if (!jitReason.trim() || jitReason.trim().length < 10) {
                                    setErrorMsg('JIT 申請理由を 10 文字以上で入力してください。');
                                    return;
                                }
                                setReauthAction('jit_request');
                            }}
                            className="px-4 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-bold"
                        >
                            パスキー署名して JIT 申請
                        </button>
                    </div>
                </div>
            )}

            {/* Workspace-scoped JIT Push Grant (pdp-admin only, moved from TenantGovernanceTab per m-4) */}
            {isPdpAdmin && (
                <div className="bg-white rounded-xl border border-indigo-200 p-4 space-y-2.5 shadow-xs">
                    <div className="font-bold text-indigo-900">⚡ このワークスペースの JIT 編集権限プッシュ付与（pdp-admin 専用）</div>
                    <div className="flex flex-wrap gap-2">
                        <input
                            type="text"
                            value={pushGranteeId}
                            onChange={(e) => setPushGranteeId(e.target.value)}
                            placeholder="付与先ユーザー UUID"
                            className="w-60 px-3 py-1.5 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400 font-mono"
                        />
                        <input
                            type="text"
                            value={pushReason}
                            onChange={(e) => setPushReason(e.target.value)}
                            placeholder="プッシュ付与理由（10文字以上必須）"
                            className="flex-1 min-w-[200px] px-3 py-1.5 rounded-lg border border-gray-300 bg-white text-slate-900 placeholder:text-slate-400"
                        />
                        <select
                            value={pushTtl}
                            onChange={(e) => setPushTtl(Number(e.target.value))}
                            className="px-2.5 py-1.5 rounded-lg border border-gray-300 bg-white"
                        >
                            <option value={15}>15 分</option>
                            <option value={30}>30 分</option>
                            <option value={60}>60 分</option>
                            <option value={120}>120 分</option>
                        </select>
                        <button
                            type="button"
                            onClick={() => {
                                if (!pushGranteeId.trim() || pushReason.trim().length < 10) {
                                    setErrorMsg('付与先ユーザー UUID と 10 文字以上の理由を入力してください。');
                                    return;
                                }
                                setReauthAction('jit_push_grant');
                            }}
                            className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold"
                        >
                            パスキー署名してプッシュ付与
                        </button>
                    </div>
                </div>
            )}

            {/* Policies List & Editor */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="bg-white rounded-xl border border-gray-200 p-4 space-y-2 shadow-xs">
                    <div className="flex items-center justify-between">
                        <div className="font-bold text-gray-800">名前空間ポリシー一覧 ({policies.length})</div>
                        {isJitEditor && (
                            <button
                                type="button"
                                onClick={() => setShowCreateForm((v) => !v)}
                                className="px-2 py-1 rounded bg-indigo-600 hover:bg-indigo-700 text-white text-[11px] font-bold"
                            >
                                {showCreateForm ? '閉じる' : '＋ 新規作成'}
                            </button>
                        )}
                    </div>
                    {showCreateForm && isJitEditor && (
                        <form onSubmit={handleCreatePolicy} className="p-3 rounded-lg bg-indigo-50/70 border border-indigo-200 space-y-2">
                            <input
                                type="text"
                                value={newPolicyKey}
                                onChange={(e) => setNewPolicyKey(e.target.value)}
                                placeholder="policy_key (例: mcp-tool-rule)"
                                className="w-full px-2.5 py-1.5 rounded border border-gray-300 bg-white font-mono text-[11px]"
                                required
                            />
                            <textarea
                                rows={4}
                                value={newPolicyDoc}
                                onChange={(e) => setNewPolicyDoc(e.target.value)}
                                className="w-full px-2.5 py-1.5 rounded border border-gray-300 bg-white font-mono text-[11px]"
                                required
                            />
                            <input
                                type="text"
                                value={newPolicyReason}
                                onChange={(e) => setNewPolicyReason(e.target.value)}
                                placeholder="作成理由（5文字以上）"
                                className="w-full px-2.5 py-1.5 rounded border border-gray-300 bg-white text-[11px]"
                                required
                            />
                            <button
                                type="submit"
                                className="w-full py-1.5 rounded bg-indigo-600 hover:bg-indigo-700 text-white font-bold text-[11px]"
                            >
                                ポリシーを新規作成
                            </button>
                        </form>
                    )}
                    {policies.length === 0 ? (
                        <div className="text-gray-400 py-4 text-center">ポリシーが未登録です</div>
                    ) : (
                        policies.map((pol) => (
                            <button
                                key={pol.policy_id || pol.id}
                                type="button"
                                onClick={() => handleSelectPolicy(pol)}
                                className={`w-full text-left p-2.5 rounded-lg border transition ${
                                    (selectedPolicy?.policy_id || selectedPolicy?.id) === (pol.policy_id || pol.id)
                                        ? 'bg-indigo-50 border-indigo-300'
                                        : 'bg-slate-50 border-slate-200 hover:bg-slate-100'
                                }`}
                            >
                                <div className="font-mono font-bold text-gray-900 truncate">{pol.policy_key || pol.policy_id}</div>
                                <div className="text-[11px] text-gray-500">v{pol.version || 1} · {pol.domain}</div>
                            </button>
                        ))
                    )}
                </div>

                <div className="md:col-span-2 bg-white rounded-xl border border-gray-200 p-4 space-y-3 shadow-xs">
                    {!selectedPolicy ? (
                        <div className="text-gray-400 py-10 text-center">左のリストからポリシーを選択してください</div>
                    ) : (
                        <>
                            <div className="flex items-center justify-between">
                                <div className="font-mono font-bold text-sm">{selectedPolicy.policy_key || selectedPolicy.policy_id} (v{selectedPolicy.version})</div>
                                <div className="flex gap-2">
                                    <button
                                        type="button"
                                        onClick={handleDryRunPreview}
                                        className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-800 font-bold"
                                    >
                                        Dry-Run 差分プレビュー
                                    </button>
                                    <button
                                        type="button"
                                        disabled={!isJitEditor}
                                        onClick={handleDeletePolicy}
                                        className="px-3 py-1.5 rounded-lg bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200 font-bold disabled:opacity-40"
                                    >
                                        削除
                                    </button>
                                    <button
                                        type="button"
                                        disabled={!isJitEditor}
                                        onClick={handleSavePolicy}
                                        className="px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold disabled:opacity-40"
                                    >
                                        変更を適用
                                    </button>
                                </div>
                            </div>

                            <textarea
                                rows={10}
                                value={draftDoc}
                                onChange={(e) => setDraftDoc(e.target.value)}
                                readOnly={!isJitEditor}
                                className="w-full p-3 rounded-lg border border-gray-300 font-mono text-[11px] bg-slate-50 text-slate-900"
                            />

                            {previewDiff && (
                                <div className="p-3 rounded-lg bg-indigo-50 border border-indigo-200 space-y-1">
                                    <div className="font-bold text-indigo-900">Dry-Run 差分プレビュー結果</div>
                                    <pre className="text-[11px] overflow-auto max-h-40">{JSON.stringify(previewDiff, null, 2)}</pre>
                                </div>
                            )}

                            {/* Version History & Rollback */}
                            <div className="pt-2 border-t border-gray-100 space-y-2">
                                <div className="font-bold text-gray-700">変更履歴バージョニング & ロールバック</div>
                                {versions.length === 0 ? (
                                    <div className="text-gray-400 text-[11px]">履歴バージョンがありません</div>
                                ) : (
                                    <div className="space-y-1.5 max-h-40 overflow-auto">
                                        {versions.map((v) => (
                                            <div key={v.version} className="p-2 rounded bg-slate-50 border border-slate-200 flex items-center justify-between">
                                                <span className="font-mono">v{v.version} · {v.created_at || ''}</span>
                                                <button
                                                    type="button"
                                                    disabled={!isJitEditor}
                                                    onClick={() => handleRollback(v.version)}
                                                    className="px-2.5 py-1 rounded bg-white border border-slate-300 hover:bg-slate-100 font-semibold disabled:opacity-40"
                                                >
                                                    このバージョンへロールバック
                                                </button>
                                            </div>
                                        ))}
                                    </div>
                                )}
                            </div>
                        </>
                    )}
                </div>
            </div>

            <ReauthPasskeyModal
                isOpen={Boolean(reauthAction)}
                onClose={() => setReauthAction(null)}
                onVerified={handleReauthVerified}
                operationMode={user?.operation_mode === 'solo' ? 'solo' : 'enterprise_strict'}
                context={{
                    tenant_id: user?.tenant_id || null,
                    workspace_id: workspaceId || null,
                    actor_id: user?.user_uuid || user?.id || null,
                    intent: reauthAction === 'jit_push_grant' ? 'jit_push_grant' : 'jit_request',
                    target_role_or_lease_id: domain === 'knowledge' ? 'knowledge-pdp-editor' : 'mcp-pdp-editor',
                    grantee_user_id: reauthAction === 'jit_push_grant' ? pushGranteeId.trim() : null,
                    require_device_bound: reauthAction === 'jit_push_grant' && user?.operation_mode !== 'solo'
                }}
            />
        </div>
    );
};

export default WorkspacePdpTab;
