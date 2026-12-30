import React, { useState, useEffect, useCallback } from 'react';
import ZtaGatewayAuditSubTab from '../SystemSettings/tabs/ZtaGatewayAuditSubTab';
import { privilegedFetch } from '../../utils/privilegedFetch';

const ROLE_META = {
    'audit-admin': {
        label: 'Audit Admin（全ドメイン統制・監査）',
        badgeClass: 'bg-purple-100 text-purple-800 border-purple-300',
        canVerify: true,
        canExport: true,
        scopeDesc: '全ドメイン・全ワークスペースの監査証跡閲覧、ハッシュチェーン検証、CSV/JSON エクスポート（変更・削除不可）'
    },
    'pdp-admin': {
        label: 'PDP-Admin（ポリシー・JIT 統制監査）',
        badgeClass: 'bg-indigo-100 text-indigo-800 border-indigo-300',
        canVerify: true,
        canExport: true,
        scopeDesc: '全ドメイン横断の PDP 変更履歴・JIT タイムライン・DENY スパイク・ハッシュチェーン検証（変更・削除不可）'
    },
    'iam-admin': {
        label: 'IAM Admin（IAM 監査）',
        badgeClass: 'bg-amber-100 text-amber-800 border-amber-300',
        canVerify: false,
        canExport: false,
        scopeDesc: 'IAM ドメイン（ロール割り当て・Permission Boundary 変更）および自身の Change Role 履歴のみ'
    },
    'mcp-admin': {
        label: 'MCP Admin（MCP ドメイン監査）',
        badgeClass: 'bg-sky-100 text-sky-800 border-sky-300',
        canVerify: false,
        canExport: false,
        scopeDesc: '自ワークスペースの MCP 利用・ツール呼び出し・権限変更・MCP DENY および自身の Change Role / JIT 履歴のみ'
    },
    'mcp-pdp-editor': {
        label: 'MCP PDP Editor（JIT 監査）',
        badgeClass: 'bg-sky-100 text-sky-800 border-sky-300',
        canVerify: false,
        canExport: false,
        scopeDesc: '自ワークスペースの MCP ドメインおよび自身の Change Role / JIT 履歴のみ'
    },
    'knowledge-admin': {
        label: 'Knowledge Admin（ナレッジドメイン監査）',
        badgeClass: 'bg-emerald-100 text-emerald-800 border-emerald-300',
        canVerify: false,
        canExport: false,
        scopeDesc: '自ワークスペースのナレッジ閲覧・更新・権限変更・DENY および自身の Change Role / JIT 履歴のみ'
    },
    'knowledge-pdp-editor': {
        label: 'Knowledge PDP Editor（JIT 監査）',
        badgeClass: 'bg-emerald-100 text-emerald-800 border-emerald-300',
        canVerify: false,
        canExport: false,
        scopeDesc: '自ワークスペースのナレッジドメインおよび自身の Change Role / JIT 履歴のみ'
    }
};

const AuditConsole = ({ currentUser }) => {
    const [activeView, setActiveView] = useState('core_audit'); // 'core_audit' | 'zta_gateway'
    const [period, setPeriod] = useState('24h');
    const [summary, setSummary] = useState(null);
    const [logs, setLogs] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);
    const [needsRoleElevation, setNeedsRoleElevation] = useState(false);

    // Filters
    const [domainFilter, setDomainFilter] = useState('');
    const [decisionFilter, setDecisionFilter] = useState('');
    const [actionFilter, setActionFilter] = useState('');

    // Integrity verification
    const [verifying, setVerifying] = useState(false);
    const [verifyResult, setVerifyResult] = useState(null);

    // Trace timeline modal
    const [selectedTrace, setSelectedTrace] = useState(null);
    const [traceLoading, setTraceLoading] = useState(false);

    // Expanded row for diff viewer
    const [expandedEventId, setExpandedEventId] = useState(null);

    const activeRole = currentUser?.assumed_role ? (summary?.role || currentUser.assumed_role) : null;
    const roleMeta = activeRole ? ROLE_META[activeRole] : null;

    const loadAuditData = useCallback(async () => {
        if (currentUser?.session_locked) return;
        if (!currentUser?.assumed_role) {
            setSummary(null);
            setLogs([]);
            setError(null);
            setNeedsRoleElevation(true);
            setLoading(false);
            return;
        }
        setLoading(true);
        setError(null);
        setNeedsRoleElevation(false);
        try {
            const params = new URLSearchParams();
            if (domainFilter) params.set('domain', domainFilter);
            if (decisionFilter) params.set('decision', decisionFilter);
            if (actionFilter) params.set('action', actionFilter);
            if (period) {
                const hoursMap = { '1h': 1, '24h': 24, '7d': 24 * 7, '30d': 24 * 30 };
                const hrs = hoursMap[period];
                if (hrs) {
                    params.set('from', new Date(Date.now() - hrs * 3600 * 1000).toISOString());
                }
            }
            params.set('limit', '200');

            const [sumRes, logsRes] = await Promise.all([
                privilegedFetch(`/api/audit/summary?period=${encodeURIComponent(period)}`),
                privilegedFetch(`/api/audit/logs?${params.toString()}`)
            ]);

            if (sumRes.status === 423 || logsRes.status === 423) {
                return;
            }
            if (sumRes.status === 403 || logsRes.status === 403) {
                setSummary(null);
                setLogs([]);
                setNeedsRoleElevation(true);
                return;
            }
            if (!sumRes.ok || !logsRes.ok) {
                throw new Error('監査ログの取得に失敗しました。');
            }

            const [sumData, logsData] = await Promise.all([sumRes.json(), logsRes.json()]);
            setSummary(sumData);
            setLogs(logsData.logs || []);
        } catch (err) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    }, [period, domainFilter, decisionFilter, actionFilter, currentUser?.assumed_role, currentUser?.session_locked]);

    useEffect(() => {
        if (currentUser?.session_locked) return undefined;
        if (!currentUser?.assumed_role) {
            setSummary(null);
            setLogs([]);
            setError(null);
            setNeedsRoleElevation(true);
            setLoading(false);
            return undefined;
        }
        if (activeView !== 'core_audit') return undefined;
        let cancelled = false;
        Promise.resolve().then(() => {
            if (!cancelled) loadAuditData();
        });
        return () => { cancelled = true; };
    }, [activeView, loadAuditData, currentUser?.assumed_role, currentUser?.role_session_id, currentUser?.session_locked]);

    const handleVerifyChain = async () => {
        setVerifying(true);
        setVerifyResult(null);
        try {
            const res = await privilegedFetch('/api/audit/verify', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({})
            });
            const data = await res.json();
            if (!res.ok) {
                throw new Error(data.message || 'ハッシュチェーン検証に失敗しました');
            }
            setVerifyResult(data);
        } catch (err) {
            setVerifyResult({ status: 'ERROR', message: err.message });
        } finally {
            setVerifying(false);
        }
    };

    const handleExport = async (format) => {
        setError(null);
        try {
            const params = new URLSearchParams({ format });
            if (domainFilter) params.set('domain', domainFilter);
            if (decisionFilter) params.set('decision', decisionFilter);
            // m-1: window.open では x-assumed-role-token ヘッダーが付与できないため privilegedFetch + Blob で安全にダウンロード
            const res = await privilegedFetch(`/api/audit/export?${params.toString()}`);
            if (!res.ok) {
                const errBody = await res.json().catch(() => ({}));
                throw new Error(errBody.message || errBody.error || '監査ログのエクスポートに失敗しました。');
            }
            const blob = await res.blob();
            const ext = format === 'json' ? 'json' : 'csv';
            const filename = `ea-audit-export-${new Date().toISOString().replace(/[:.]/g, '-')}.${ext}`;
            const blobUrl = URL.createObjectURL(blob);
            const anchor = document.createElement('a');
            anchor.href = blobUrl;
            anchor.download = filename;
            document.body.appendChild(anchor);
            anchor.click();
            document.body.removeChild(anchor);
            setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
        } catch (err) {
            setError(err.message);
        }
    };

    const handleOpenTrace = async (traceId) => {
        setTraceLoading(true);
        try {
            const res = await privilegedFetch(`/api/audit/traces/${encodeURIComponent(traceId)}`);
            const data = await res.json();
            if (!res.ok) throw new Error(data.message || 'トレースの取得に失敗しました');
            setSelectedTrace(data);
        } catch (err) {
            setError(err.message);
        } finally {
            setTraceLoading(false);
        }
    };

    const w12 = summary?.w12_alerts || {};
    const w12Total =
        (w12.passkey_clone_detected || 0) +
        (w12.session_hijack_suspected || 0) +
        (w12.recovery_token_issued || 0) +
        (w12.passkey_policy_violation || 0);

    return (
        <div className="flex flex-col h-full bg-slate-50 text-slate-900 overflow-hidden">
            {/* Top Header */}
            <div className="px-5 py-3 bg-white border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                    <span className="text-xl">🛡️</span>
                    <div>
                        <h1 className="text-sm font-bold text-slate-900">EA-Core 専用監査コンソール（WORM 改ざん検知）</h1>
                        <p className="text-xs text-slate-500">
                            {roleMeta ? roleMeta.scopeDesc : 'System Setting から独立したロール別監査ダッシュボード'}
                        </p>
                    </div>
                </div>

                <div className="flex items-center gap-2">
                    {roleMeta && (
                        <span className={`px-2.5 py-1 rounded-full text-xs font-semibold border ${roleMeta.badgeClass}`}>
                            {roleMeta.label}
                        </span>
                    )}
                    <div className="flex bg-slate-100 rounded-lg p-0.5 text-xs font-medium">
                        <button
                            onClick={() => setActiveView('core_audit')}
                            className={`px-3 py-1 rounded-md transition ${activeView === 'core_audit' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'}`}
                        >
                            コア監査ログ
                        </button>
                        <button
                            onClick={() => setActiveView('zta_gateway')}
                            className={`px-3 py-1 rounded-md transition ${activeView === 'zta_gateway' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'}`}
                        >
                            ZTA-MCP Gateway
                        </button>
                    </div>
                </div>
            </div>

            {activeView === 'zta_gateway' ? (
                <div className="flex-1 overflow-auto p-4">
                    <ZtaGatewayAuditSubTab user={currentUser} />
                </div>
            ) : (
                <div className="flex-1 overflow-auto p-5 space-y-4">
                    {needsRoleElevation && (
                        <div className="p-4 rounded-xl bg-indigo-50 border border-indigo-200 text-indigo-900 text-sm flex items-center justify-between gap-4">
                            <div>
                                <div className="font-bold flex items-center gap-1.5">
                                    <span>🔒</span>
                                    <span>監査ログの閲覧には Change Role が必要です（Zero Standing Privileges）</span>
                                </div>
                                <div className="text-xs text-indigo-800 mt-1 leading-relaxed">
                                    画面上部メニューバーの <strong>「🔒 最小権限 (Read-Only)」</strong> をクリックし、
                                    <strong>Audit Admin</strong>（全ドメイン閲覧・改ざん検証）または担当ドメインの管理ロール（<strong>MCP Admin</strong> 等）へ切り替えてください。切り替え後、自動的に読み込まれます。
                                </div>
                            </div>
                            <button
                                onClick={loadAuditData}
                                className="shrink-0 px-3 py-1.5 rounded-lg bg-white border border-indigo-300 text-indigo-800 text-xs font-semibold hover:bg-indigo-100"
                            >
                                再読込
                            </button>
                        </div>
                    )}
                    {error && (
                        <div className="p-4 rounded-xl bg-rose-50 border border-rose-200 text-rose-800 text-sm flex items-center justify-between">
                            <div>
                                <div className="font-bold">アクセス制限 / エラー</div>
                                <div className="text-xs mt-0.5">{error}</div>
                            </div>
                            <button
                                onClick={loadAuditData}
                                className="px-3 py-1.5 rounded-lg bg-white border border-rose-300 text-xs font-semibold hover:bg-rose-100"
                            >
                                再読込
                            </button>
                        </div>
                    )}

                    {/* Summary & W12 Widgets */}
                    {summary && (
                        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                            <div className="bg-white p-3.5 rounded-xl border border-slate-200 shadow-sm">
                                <div className="text-xs text-slate-500 font-medium">期間内イベント総数 ({period})</div>
                                <div className="text-2xl font-bold text-slate-900 mt-1">{summary.total_events}</div>
                            </div>
                            <div className={`p-3.5 rounded-xl border shadow-sm ${summary.deny_count > 0 ? 'bg-amber-50 border-amber-200' : 'bg-white border-slate-200'}`}>
                                <div className="text-xs text-slate-600 font-medium">認可拒否 (DENY スパイク監視)</div>
                                <div className={`text-2xl font-bold mt-1 ${summary.deny_count > 0 ? 'text-amber-700' : 'text-slate-900'}`}>
                                    {summary.deny_count}
                                </div>
                            </div>
                            <div className={`p-3.5 rounded-xl border shadow-sm ${summary.breakglass_count > 0 ? 'bg-rose-50 border-rose-300' : 'bg-white border-slate-200'}`}>
                                <div className="text-xs text-slate-600 font-medium">Break-Glass 緊急特権使用</div>
                                <div className={`text-2xl font-bold mt-1 ${summary.breakglass_count > 0 ? 'text-rose-700' : 'text-slate-900'}`}>
                                    {summary.breakglass_count}
                                </div>
                            </div>
                            {/* W12 Widget: Clone / Hijack / Recovery Alert */}
                            <div className={`p-3.5 rounded-xl border shadow-sm ${w12Total > 0 ? 'bg-rose-50 border-rose-300' : 'bg-white border-slate-200'}`}>
                                <div className="text-xs text-slate-600 font-medium">W12: クローン端末・セッション異常</div>
                                <div className={`text-2xl font-bold mt-1 ${w12Total > 0 ? 'text-rose-700' : 'text-emerald-700'}`}>
                                    {w12Total} 件
                                </div>
                                <div className="text-[11px] text-slate-500 mt-1 flex flex-wrap gap-x-2">
                                    <span>クローン: {w12.passkey_clone_detected || 0}</span>
                                    <span>乗っ取り: {w12.session_hijack_suspected || 0}</span>
                                    <span>リカバリ: {w12.recovery_token_issued || 0}</span>
                                </div>
                            </div>
                        </div>
                    )}

                    {/* Hash Chain Verification & Export Bar (audit-admin / pdp-admin) */}
                    {roleMeta && (roleMeta.canVerify || roleMeta.canExport) && (
                        <div className="bg-white p-3.5 rounded-xl border border-slate-200 shadow-sm flex flex-wrap items-center justify-between gap-3">
                            <div className="flex items-center gap-3">
                                <button
                                    onClick={handleVerifyChain}
                                    disabled={verifying}
                                    className="px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold disabled:opacity-50"
                                >
                                    {verifying ? '検証中...' : '🔐 ハッシュチェーン整合性検証'}
                                </button>
                                {verifyResult && (
                                    <span
                                        className={`px-2.5 py-1 rounded-md text-xs font-bold border ${
                                            verifyResult.status === 'VERIFIED'
                                                ? 'bg-emerald-50 text-emerald-700 border-emerald-300'
                                                : 'bg-rose-50 text-rose-700 border-rose-300'
                                        }`}
                                    >
                                        {verifyResult.status === 'VERIFIED'
                                            ? `VERIFIED (${verifyResult.checked_count}件 / アンカー: ${verifyResult.anchor_verified ? '一致' : '未設定'})`
                                            : `TAMPERED (${verifyResult.first_mismatch?.reason || verifyResult.message})`}
                                    </span>
                                )}
                            </div>
                            <div className="flex items-center gap-2">
                                <button
                                    onClick={() => handleExport('csv')}
                                    className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-800 text-xs font-semibold"
                                >
                                    CSV エクスポート
                                </button>
                                <button
                                    onClick={() => handleExport('json')}
                                    className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-800 text-xs font-semibold"
                                >
                                    JSON エクスポート
                                </button>
                            </div>
                        </div>
                    )}

                    {/* Filter Toolbar */}
                    <div className="bg-white p-3 rounded-xl border border-slate-200 space-y-2.5 text-xs">
                        <div className="flex flex-wrap items-center gap-1.5">
                            <span className="text-[11px] font-semibold text-slate-500 mr-1">クイック監視:</span>
                            <button
                                type="button"
                                onClick={() => {
                                    if (roleMeta?.canVerify) setDomainFilter('auth');
                                    setDecisionFilter('');
                                    setActionFilter('');
                                }}
                                className={`px-2.5 py-1 rounded-full border font-semibold transition ${
                                    domainFilter === 'auth' && !decisionFilter
                                        ? 'bg-indigo-600 text-white border-indigo-600'
                                        : 'bg-indigo-50 text-indigo-800 border-indigo-200 hover:bg-indigo-100'
                                }`}
                            >
                                🔑 Change Role 履歴 (auth)
                            </button>
                            <button
                                type="button"
                                onClick={() => {
                                    if (roleMeta?.canVerify) setDomainFilter('');
                                    setDecisionFilter('DENY');
                                    setActionFilter('');
                                }}
                                className={`px-2.5 py-1 rounded-full border font-semibold transition ${
                                    decisionFilter === 'DENY'
                                        ? 'bg-rose-600 text-white border-rose-600'
                                        : 'bg-rose-50 text-rose-800 border-rose-200 hover:bg-rose-100'
                                }`}
                            >
                                🚨 不正試行・拒否 (DENY)
                            </button>
                            <button
                                type="button"
                                onClick={() => {
                                    if (roleMeta?.canVerify) setDomainFilter('');
                                    setDecisionFilter('');
                                    setActionFilter('');
                                }}
                                className="px-2.5 py-1 rounded-full border bg-slate-50 text-slate-700 border-slate-200 hover:bg-slate-100 font-medium transition"
                            >
                                すべて表示
                            </button>
                        </div>

                        <div className="flex flex-wrap items-center gap-2.5">
                        <select
                            value={period}
                            onChange={(e) => setPeriod(e.target.value)}
                            className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white"
                        >
                            <option value="24h">過去 24 時間</option>
                            <option value="7d">過去 7 日間</option>
                            <option value="30d">過去 30 日間</option>
                        </select>

                        {roleMeta?.canVerify && (
                            <select
                                value={domainFilter}
                                onChange={(e) => setDomainFilter(e.target.value)}
                                className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white"
                            >
                                <option value="">全ドメイン</option>
                                <option value="auth">auth (Change Role・認証)</option>
                                <option value="iam">iam (ロール・権限境界)</option>
                                <option value="mcp">mcp</option>
                                <option value="knowledge">knowledge</option>
                                <option value="system">system</option>
                                <option value="audit">audit</option>
                            </select>
                        )}

                        <select
                            value={decisionFilter}
                            onChange={(e) => setDecisionFilter(e.target.value)}
                            className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white"
                        >
                            <option value="">全判定結果</option>
                            <option value="ALLOW">ALLOW</option>
                            <option value="DENY">DENY</option>
                            <option value="ERROR">ERROR</option>
                        </select>

                        <input
                            type="text"
                            value={actionFilter}
                            onChange={(e) => setActionFilter(e.target.value)}
                            placeholder="アクション絞り込み (例: role:assume, authz:deny)"
                            className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-900 placeholder:text-slate-400 flex-1 min-w-[200px]"
                        />

                        <button
                            onClick={loadAuditData}
                            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-900 text-white font-semibold"
                        >
                            更新
                        </button>
                        </div>
                    </div>

                    {/* Audit Event Table */}
                    <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
                        <div className="overflow-x-auto">
                            <table className="w-full text-left text-xs border-collapse">
                                <thead className="bg-slate-100 text-slate-600 border-b border-slate-200">
                                    <tr>
                                        <th className="py-2.5 px-3 font-semibold">#Seq</th>
                                        <th className="py-2.5 px-3 font-semibold">日時 (UTC)</th>
                                        <th className="py-2.5 px-3 font-semibold">ドメイン</th>
                                        <th className="py-2.5 px-3 font-semibold">アクション</th>
                                        <th className="py-2.5 px-3 font-semibold">行使ロール</th>
                                        <th className="py-2.5 px-3 font-semibold">判定</th>
                                        <th className="py-2.5 px-3 font-semibold">Trace ID</th>
                                        <th className="py-2.5 px-3 font-semibold">ハッシュ</th>
                                    </tr>
                                </thead>
                                <tbody className="divide-y divide-slate-100">
                                    {loading ? (
                                        <tr>
                                            <td colSpan={8} className="py-8 text-center text-slate-400">読み込み中...</td>
                                        </tr>
                                    ) : logs.length === 0 ? (
                                        <tr>
                                            <td colSpan={8} className="py-8 text-center text-slate-400">該当する監査ログはありません</td>
                                        </tr>
                                    ) : (
                                        logs.map((log) => (
                                            <React.Fragment key={log.event_id}>
                                                <tr
                                                    onClick={() => setExpandedEventId(expandedEventId === log.event_id ? null : log.event_id)}
                                                    className="hover:bg-slate-50 cursor-pointer"
                                                >
                                                    <td className="py-2 px-3 font-mono text-slate-500">{log.tenant_seq}</td>
                                                    <td className="py-2 px-3 font-mono whitespace-nowrap">{log.timestamp}</td>
                                                    <td className="py-2 px-3">
                                                        <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-medium">{log.domain}</span>
                                                    </td>
                                                    <td className="py-2 px-3 font-mono font-semibold text-slate-800">{log.action}</td>
                                                    <td className="py-2 px-3 font-mono text-slate-600">{log.assumed_role || '-'}</td>
                                                    <td className="py-2 px-3">
                                                        <span className={`px-2 py-0.5 rounded font-bold ${
                                                            log.decision === 'ALLOW'
                                                                ? 'bg-emerald-50 text-emerald-700'
                                                                : log.decision === 'DENY'
                                                                    ? 'bg-rose-50 text-rose-700'
                                                                    : 'bg-amber-50 text-amber-700'
                                                        }`}>
                                                            {log.decision}
                                                        </span>
                                                    </td>
                                                    <td className="py-2 px-3">
                                                        <button
                                                            onClick={(e) => { e.stopPropagation(); handleOpenTrace(log.trace_id); }}
                                                            className="font-mono text-indigo-600 hover:underline"
                                                        >
                                                            {String(log.trace_id).slice(0, 12)}…
                                                        </button>
                                                    </td>
                                                    <td className="py-2 px-3 font-mono text-slate-400">
                                                        {String(log.integrity_hash || '').slice(0, 10)}…
                                                    </td>
                                                </tr>
                                                {expandedEventId === log.event_id && (
                                                    <tr className="bg-slate-50">
                                                        <td colSpan={8} className="p-3">
                                                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                                                <div>
                                                                    <div className="text-[11px] font-bold text-slate-500 mb-1">diff_before (マスキング済み)</div>
                                                                    <pre className="p-2 rounded bg-white border border-slate-200 text-[11px] overflow-auto max-h-48">
                                                                        {log.diff_before ? JSON.stringify(log.diff_before, null, 2) : 'null'}
                                                                    </pre>
                                                                </div>
                                                                <div>
                                                                    <div className="text-[11px] font-bold text-slate-500 mb-1">diff_after (マスキング済み)</div>
                                                                    <pre className="p-2 rounded bg-white border border-slate-200 text-[11px] overflow-auto max-h-48">
                                                                        {log.diff_after ? JSON.stringify(log.diff_after, null, 2) : 'null'}
                                                                    </pre>
                                                                </div>
                                                            </div>
                                                            <div className="mt-2 text-[11px] text-slate-500 flex flex-wrap gap-4 font-mono">
                                                                <span>actor_id: {log.actor_id}</span>
                                                                <span>jit_lease_id: {log.jit_lease_id || 'null'}</span>
                                                                <span>approved_by: {log.approved_by || 'null'}</span>
                                                                <span>reason: {log.reason || '-'}</span>
                                                            </div>
                                                        </td>
                                                    </tr>
                                                )}
                                            </React.Fragment>
                                        ))
                                    )}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            )}

            {/* Trace Timeline Modal */}
            {selectedTrace && (
                <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50 p-4">
                    <div className="bg-white rounded-2xl shadow-xl max-w-2xl w-full max-h-[80vh] flex flex-col overflow-hidden">
                        <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
                            <div>
                                <div className="text-sm font-bold">トレース ID タイムライン</div>
                                <div className="text-xs font-mono text-slate-500">{selectedTrace.trace_id}</div>
                            </div>
                            <button
                                onClick={() => setSelectedTrace(null)}
                                className="px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-xs font-bold"
                            >
                                閉じる
                            </button>
                        </div>
                        <div className="p-4 overflow-auto space-y-2.5">
                            {traceLoading ? (
                                <div className="text-center text-xs text-slate-400 py-6">読み込み中...</div>
                            ) : (
                                (selectedTrace.events || []).map((ev) => (
                                    <div key={ev.event_id} className="p-3 rounded-xl border border-slate-200 bg-slate-50 text-xs">
                                        <div className="flex items-center justify-between">
                                            <span className="font-mono font-bold text-slate-900">#{ev.tenant_seq} {ev.action}</span>
                                            <span className="font-mono text-slate-500">{ev.timestamp}</span>
                                        </div>
                                        <div className="mt-1 text-slate-600 flex flex-wrap gap-3 font-mono text-[11px]">
                                            <span>domain={ev.domain}</span>
                                            <span>role={ev.assumed_role || '-'}</span>
                                            <span>decision={ev.decision}</span>
                                        </div>
                                    </div>
                                ))
                            )}
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

export default AuditConsole;
