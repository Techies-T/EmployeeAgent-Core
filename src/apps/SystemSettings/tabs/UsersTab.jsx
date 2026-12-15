import React, { useState, useEffect, useCallback } from 'react';
import AvatarCreatorModal from '../../../components/AvatarCreatorModal';
import ReauthPasskeyModal from '../../../components/ReauthPasskeyModal';
import { privilegedFetch } from '../../../utils/privilegedFetch';

const LANGUAGES = [
    { code: 'ja', label: '日本語', flag: '🇯🇵' },
    { code: 'en', label: 'English', flag: '🇺🇸' },
    { code: 'es', label: 'Español', flag: '🇪🇸' }
];

const UsersTab = ({ user, rbacPolicies, hasAction }) => {
    const [usersList, setUsersList] = useState([]);
    const [invitations, setInvitations] = useState([]);
    const [inviteEmail, setInviteEmail] = useState('');
    const [selectedRolesToAdd, setSelectedRolesToAdd] = useState({});
    const [isAvatarModalOpen, setIsAvatarModalOpen] = useState(false);
    const [userLang, setUserLang] = useState(user?.native_language || 'ja');

    // ZTA Assumeable Roles 管理パネル (U-01 / U-34)
    const [iamRolesCatalog, setIamRolesCatalog] = useState([]);
    const [selectedTargetUuid, setSelectedTargetUuid] = useState('');
    const [targetAssumeableRoles, setTargetAssumeableRoles] = useState([]);
    const [assignRoleId, setAssignRoleId] = useState('');
    const [assignApprovalId, setAssignApprovalId] = useState('');
    const [assignReason, setAssignReason] = useState('');
    const [iamPanelStatus, setIamPanelStatus] = useState(null);
    const [iamPanelError, setIamPanelError] = useState(null);
    const [pendingReauth, setPendingReauth] = useState(null);

    const canManageIamRoles = ['iam-admin', 'root-breakglass'].includes(user?.assumed_role)
        || (hasAction && hasAction('action:manage_roles'));

    useEffect(() => {
        if (user?.native_language) setUserLang(user.native_language);
    }, [user]);

    const handleDownloadAvatar = async (targetUrl, targetName) => {
        const avatarUrl = targetUrl || user?.avatar_url || user?.avatarUrl;
        if (!avatarUrl) return;

        try {
            if (avatarUrl.startsWith('data:')) {
                const a = document.createElement('a');
                a.href = avatarUrl;
                const isJpeg = avatarUrl.startsWith('data:image/jpeg');
                a.download = `avatar-${(targetName || user?.name || 'user').replace(/\s+/g, '_')}.${isJpeg ? 'jpg' : 'png'}`;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
            } else {
                const res = await fetch(avatarUrl);
                const blob = await res.blob();
                const blobUrl = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = blobUrl;
                a.download = `avatar-${(targetName || user?.name || 'user').replace(/\s+/g, '_')}.png`;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(blobUrl);
            }
        } catch (e) {
            console.error("Failed to download avatar:", e);
            if (/^https:\/\//i.test(avatarUrl)) {
                window.open(avatarUrl, '_blank', 'noopener,noreferrer');
            }
        }
    };

    const handleUpdateMyLanguage = async (lang) => {
        setUserLang(lang);
        try {
            await privilegedFetch('/api/users/me/language', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ native_language: lang })
            });
        } catch (e) {
            console.error("Failed to update language:", e);
        }
    };

    const handleUserLanguageChange = async (userId, lang) => {
        setUsersList(usersList.map(u => u.id === userId ? { ...u, native_language: lang } : u));
        try {
            await privilegedFetch(`/api/users/${encodeURIComponent(userId)}/language`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ native_language: lang })
            });
        } catch (e) {
            console.error("Failed to update member language:", e);
        }
    };

    async function fetchUsersList() {
        try {
            const res = await privilegedFetch('/api/users');
            if (res.ok) setUsersList(await res.json());
        } catch (e) { console.error(e); }
    }

    async function fetchInvitations() {
        try {
            const res = await privilegedFetch('/api/invitations');
            if (res.ok) setInvitations(await res.json());
        } catch (e) { console.error(e); }
    }

    const fetchTargetAssumeableRoles = useCallback(async (targetUuid) => {
        if (!targetUuid) {
            setTargetAssumeableRoles([]);
            return;
        }
        try {
            const res = await privilegedFetch(`/api/iam/users/${encodeURIComponent(targetUuid)}/assumeable-roles`);
            if (res.ok) {
                const data = await res.json();
                setTargetAssumeableRoles(Array.isArray(data.assumeable_roles) ? data.assumeable_roles : []);
            }
        } catch (e) { console.error(e); }
    }, []);

    useEffect(() => {
        if (hasAction && (hasAction('action:manage_users') || hasAction('action:invite_users'))) {
            fetchUsersList();
            fetchInvitations();
        }
        if (canManageIamRoles) {
            privilegedFetch('/api/iam/roles')
                .then((r) => (r.ok ? r.json() : null))
                .then((d) => {
                    if (d?.roles) {
                        const list = Array.isArray(d.roles) ? d.roles : Object.values(d.roles);
                        setIamRolesCatalog(list);
                    }
                })
                .catch(() => {});
        }
    }, [user?.assumed_role, user?.role_session_id]);

    useEffect(() => {
        if (selectedTargetUuid && canManageIamRoles) {
            fetchTargetAssumeableRoles(selectedTargetUuid);
        }
    }, [selectedTargetUuid, canManageIamRoles, fetchTargetAssumeableRoles, user?.assumed_role, user?.role_session_id]);

    const handleAssignAssumeableRole = (e) => {
        e.preventDefault();
        setIamPanelError(null);
        setIamPanelStatus(null);
        if (!selectedTargetUuid || !assignRoleId) {
            setIamPanelError('対象ユーザーと付与する管理ロールを選択してください。');
            return;
        }
        setPendingReauth({
            context: {
                tenant_id: user?.tenant_id || null,
                workspace_id: null,
                actor_id: user?.user_uuid || user?.id || null,
                intent: 'iam_control_assign',
                target_role_or_lease_id: `${selectedTargetUuid}:${assignRoleId}`,
                grantee_user_id: selectedTargetUuid,
                require_device_bound: user?.operation_mode === 'enterprise_strict'
            },
            executeFn: async (reauthProof) => {
                const res = await privilegedFetch(`/api/iam/users/${encodeURIComponent(selectedTargetUuid)}/assumeable-roles`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        role_id: assignRoleId,
                        approval_id: assignApprovalId.trim() || undefined,
                        reason: assignReason.trim() || `Assign ${assignRoleId}`,
                        reauth_proof: reauthProof
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || data.error || '管理ロールの付与に失敗しました');
                setAssignRoleId('');
                setAssignApprovalId('');
                setAssignReason('');
                setIamPanelStatus(`管理ロール ${data.role_id || assignRoleId} を付与しました。`);
                await fetchTargetAssumeableRoles(selectedTargetUuid);
            }
        });
    };

    const handleUnassignAssumeableRole = (roleId) => {
        setIamPanelError(null);
        setIamPanelStatus(null);
        setPendingReauth({
            context: {
                tenant_id: user?.tenant_id || null,
                workspace_id: null,
                actor_id: user?.user_uuid || user?.id || null,
                intent: 'iam_role_unassign',
                target_role_or_lease_id: `${selectedTargetUuid}:${roleId}`,
                grantee_user_id: selectedTargetUuid,
                require_device_bound: user?.operation_mode === 'enterprise_strict'
            },
            executeFn: async (reauthProof) => {
                const res = await privilegedFetch(`/api/iam/users/${encodeURIComponent(selectedTargetUuid)}/assumeable-roles/${encodeURIComponent(roleId)}`, {
                    method: 'DELETE',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        reason: `Unassign ${roleId}`,
                        reauth_proof: reauthProof
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || data.error || '管理ロールの剥奪に失敗しました');
                setIamPanelStatus(`管理ロール ${roleId} を剥奪しました。`);
                await fetchTargetAssumeableRoles(selectedTargetUuid);
            }
        });
    };

    const handleReauthVerified = async (reauthProof) => {
        const action = pendingReauth;
        setPendingReauth(null);
        if (!action) return;
        try {
            await action.executeFn(reauthProof);
        } catch (err) {
            setIamPanelError(err.message || '操作に失敗しました');
        }
    };



    const handleInviteUser = async () => {
        if (!inviteEmail) return;
        try {
            const res = await privilegedFetch('/api/invitations', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email: inviteEmail })
            });
            const data = await res.json();
            if (res.ok) {
                setInviteEmail('');
                fetchInvitations();
                alert('User invited successfully!');
            } else {
                alert(data.error || 'Failed to invite user');
            }
        } catch (e) { console.error(e); }
    };

    const handleRoleUpdate = async (id, newRoleString) => {
        // Optimistic update
        setUsersList(usersList.map(u => u.id === id ? { ...u, role: newRoleString } : u));

        try {
            const res = await privilegedFetch(`/api/users/${encodeURIComponent(id)}/role`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ role: newRoleString })
            });
            if (!res.ok) {
                fetchUsersList();
                alert('Failed to update role');
            }
        } catch (e) { console.error(e); }
    };

    const handleAddRole = (u, roleKey) => {
        if (!roleKey) return;
        const roles = (u.role || 'user').split(',').map(r => r.trim()).filter(Boolean);
        if (!roles.includes(roleKey)) {
            roles.push(roleKey);
            handleRoleUpdate(u.id, roles.join(','));
        }
        setSelectedRolesToAdd({ ...selectedRolesToAdd, [u.id]: '' });
    };

    const handleRemoveRole = (u, roleKey) => {
        if (u.email === user.email && roleKey === 'admin') {
            alert('Cannot remove admin role from yourself.');
            return;
        }
        if (roleKey === 'admin' && usersList.filter(us => (us.role||'').includes('admin')).length === 1) {
            alert('Cannot remove the last admin.');
            return;
        }
        
        let roles = (u.role || 'user').split(',').map(r => r.trim()).filter(Boolean);
        roles = roles.filter(r => r !== roleKey);
        if (roles.length === 0) roles = ['user'];
        handleRoleUpdate(u.id, roles.join(','));
    };

    const handleCancelInvite = async (email) => {
        try {
            const res = await privilegedFetch(`/api/invitations/${encodeURIComponent(email)}`, { method: 'DELETE' });
            if (res.ok) fetchInvitations();
        } catch (e) { console.error(e); }
    };

    const handleRemoveUser = async (id, email) => {
        if (!confirm(`Are you sure you want to remove user ${email}?`)) return;
        try {
            const res = await privilegedFetch(`/api/users/${encodeURIComponent(id)}`, { method: 'DELETE' });
            if (res.ok) fetchUsersList();
        } catch (e) { console.error(e); }
    };

    return (
        <div className="space-y-6">
            {/* Current User Card */}
            <div className="bg-white/5 p-4 rounded-xl border border-white/10 flex items-center justify-between flex-wrap gap-4">
                <div className="flex items-center gap-4">
                    <button 
                        onClick={() => setIsAvatarModalOpen(true)}
                        className="relative w-12 h-12 rounded-full overflow-hidden group border border-white/20 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                        title="アバターを変更"
                    >
                        {user?.avatar_url || user?.avatarUrl ? (
                            <img src={user?.avatar_url || user?.avatarUrl} alt="Profile" className="w-full h-full object-cover transition-transform group-hover:scale-110" referrerPolicy="no-referrer" />
                        ) : (
                            <div className="w-full h-full bg-white/20 flex items-center justify-center text-lg font-medium shadow-inner transition-transform group-hover:scale-110">
                                {user?.name?.charAt(0) || user?.email?.charAt(0) || '?'}
                            </div>
                        )}
                        <div className="absolute inset-0 bg-black/60 opacity-0 group-hover:opacity-100 transition-opacity flex items-center justify-center">
                            <span className="text-white text-xs font-bold">変更</span>
                        </div>
                    </button>
                    <div>
                        <div className="font-medium">{user?.name}</div>
                        <div className="text-sm opacity-60">{user?.email}</div>
                        {(user?.avatar_url || user?.avatarUrl) && (
                            <div className="mt-1.5 flex items-center gap-2">
                                <button
                                    type="button"
                                    onClick={() => setIsAvatarModalOpen(true)}
                                    className="text-xs text-indigo-600 hover:text-indigo-800 dark:text-indigo-400 font-medium hover:underline flex items-center gap-1 cursor-pointer"
                                >
                                    <span>🔄</span> アバター変更
                                </button>
                                <span className="text-gray-300 dark:text-gray-600 text-xs">|</span>
                                <button
                                    type="button"
                                    onClick={() => handleDownloadAvatar(user?.avatar_url || user?.avatarUrl, user?.name)}
                                    className="text-xs text-indigo-600 hover:text-indigo-800 dark:text-indigo-400 font-medium hover:underline flex items-center gap-1 cursor-pointer"
                                    title="アバター画像をダウンロード"
                                >
                                    <span>📥</span> ダウンロード
                                </button>
                            </div>
                        )}
                    </div>
                </div>

                <div className="flex items-center gap-4">
                    <div className="flex flex-col items-end gap-1">
                        <span className="text-[10px] font-bold text-indigo-600 uppercase flex items-center gap-1">
                            <span>🌐</span> 母語 (Native Language)
                        </span>
                        <div className="flex gap-1 bg-gray-200/90 p-1 rounded-lg border border-gray-300 shadow-inner">
                            {LANGUAGES.map(l => (
                                <button
                                    key={l.code}
                                    onClick={() => handleUpdateMyLanguage(l.code)}
                                    className={`px-2.5 py-1 rounded-md text-xs font-semibold flex items-center gap-1.5 transition cursor-pointer ${
                                        (userLang || user?.native_language || 'ja') === l.code
                                            ? 'bg-indigo-600 text-white shadow-sm font-bold'
                                            : 'text-gray-700 hover:text-gray-900 hover:bg-white/80'
                                    }`}
                                >
                                    <span>{l.flag}</span>
                                    <span>{l.label}</span>
                                </button>
                            ))}
                        </div>
                    </div>
                    <div className="px-3 py-1 bg-gray-100 border border-gray-200 text-gray-700 rounded-full text-xs font-semibold self-center">
                        {user?.role}
                    </div>
                </div>
            </div>

            {hasAction && (hasAction('action:manage_users') || hasAction('action:invite_users')) && (
                <>
                    {/* Invite User */}
                    <div className="bg-white/5 p-4 rounded-xl border border-white/10">
                        <h2 className="font-semibold mb-3">Invite User (ドメイン外ユーザーも可能)</h2>
                        <div className="flex gap-2">
                            <input
                                type="email"
                                value={inviteEmail}
                                onChange={(e) => setInviteEmail(e.target.value)}
                                placeholder="Email address"
                                className="flex-1 bg-black/20 border border-white/10 rounded-lg px-4 py-2"
                            />
                            <button
                                onClick={handleInviteUser}
                                className="bg-blue-500 hover:bg-blue-600 px-4 py-2 rounded-lg font-medium transition-colors"
                            >
                                Send Invite
                            </button>
                        </div>
                    </div>

                    {/* Users List */}
                    <div>
                        <h2 className="font-semibold mb-3 text-lg">Active Users</h2>
                        <div className="bg-white/5 rounded-xl border border-white/10 overflow-hidden">
                            {usersList.map(u => (
                                <div key={u.id} className="p-4 border-b border-white/10 flex items-center justify-between last:border-0">
                                    <div className="flex items-center gap-3">
                                        {u.avatar_url ? (
                                            <div 
                                                className="relative w-8 h-8 rounded-full overflow-hidden group/avatar cursor-pointer flex-shrink-0" 
                                                onClick={() => handleDownloadAvatar(u.avatar_url, u.name || u.email)} 
                                                title="クリックしてアバター画像をダウンロード"
                                            >
                                                <img src={u.avatar_url} alt="" className="w-full h-full object-cover group-hover/avatar:opacity-75 transition-opacity" referrerPolicy="no-referrer" />
                                                <div className="absolute inset-0 bg-black/50 opacity-0 group-hover/avatar:opacity-100 flex items-center justify-center transition-opacity text-[10px] text-white font-bold">
                                                    📥
                                                </div>
                                            </div>
                                        ) : (
                                            <div className="w-8 h-8 rounded-full bg-white/20 flex items-center justify-center flex-shrink-0">
                                                {u.name?.charAt(0) || u.email.charAt(0)}
                                            </div>
                                        )}
                                        <div>
                                            <div className="font-medium flex items-center gap-2">
                                                <span>{u.name || 'Unknown'}</span>
                                                {hasAction && hasAction('action:manage_users') ? (
                                                    <select
                                                        value={u.native_language || 'ja'}
                                                        onChange={(e) => handleUserLanguageChange(u.id, e.target.value)}
                                                        className="bg-black/40 text-[11px] font-semibold border border-white/10 rounded px-1.5 py-0.5 text-gray-200 outline-none hover:border-indigo-400 cursor-pointer"
                                                        title="母語を変更"
                                                    >
                                                        {LANGUAGES.map(l => (
                                                            <option key={l.code} value={l.code} className="bg-gray-800 text-white">
                                                                {l.flag} {l.label}
                                                            </option>
                                                        ))}
                                                    </select>
                                                ) : (
                                                    <span className="text-[11px] px-1.5 py-0.5 rounded bg-white/10 border border-white/10 text-gray-300 font-medium inline-flex items-center gap-1">
                                                        {LANGUAGES.find(l => l.code === (u.native_language || 'ja'))?.flag} {LANGUAGES.find(l => l.code === (u.native_language || 'ja'))?.label}
                                                    </span>
                                                )}
                                            </div>
                                            <div className="text-sm opacity-60">{u.email}</div>
                                            {u.user_uuid && (
                                                <div className="text-[10px] font-mono opacity-50 select-all">UUID: {u.user_uuid}</div>
                                            )}
                                        </div>
                                    </div>
                                    <div className="flex flex-col gap-2 w-72">
                                        <div className="flex flex-wrap gap-2">
                                            {(() => {
                                                const userRoles = (u.role || 'user').split(',').map(r => r.trim()).filter(Boolean);
                                                return userRoles.map(roleKey => {
                                                    const roleInfo = rbacPolicies?.[roleKey] || { name: roleKey };
                                                    const isProtectedAdmin = roleKey === 'admin' && (u.email === user.email || usersList.filter(us => (us.role||'').includes('admin')).length === 1);
                                                    return (
                                                        <span key={roleKey} className="px-2.5 py-1 text-xs font-medium rounded-full bg-blue-500/10 text-blue-300 border border-blue-500/20 flex items-center gap-1.5 shadow-sm">
                                                            {roleInfo.name || roleKey}
                                                            {hasAction('action:manage_roles') && !isProtectedAdmin && (
                                                                <button onClick={() => handleRemoveRole(u, roleKey)} className="hover:text-red-400 opacity-60 hover:opacity-100 transition-opacity flex items-center justify-center rounded-full w-4 h-4 hover:bg-red-500/20">
                                                                    ✕
                                                                </button>
                                                            )}
                                                        </span>
                                                    );
                                                });
                                            })()}
                                        </div>
                                        {hasAction('action:manage_roles') && (
                                            <div className="flex items-center gap-2 mt-1">
                                                <select 
                                                    value={selectedRolesToAdd[u.id] || ''} 
                                                    onChange={(e) => setSelectedRolesToAdd({...selectedRolesToAdd, [u.id]: e.target.value})}
                                                    className="flex-1 bg-black/20 text-xs border border-white/10 rounded-lg px-2.5 py-1.5 outline-none focus:border-blue-500/50 appearance-none"
                                                    style={{ backgroundImage: `url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' fill='none' viewBox='0 0 24 24' stroke='%23ffffff60'%3E%3Cpath stroke-linecap='round' stroke-linejoin='round' stroke-width='2' d='M19 9l-7 7-7-7'%3E%3C/path%3E%3C/svg%3E")`, backgroundPosition: 'right 0.5rem center', backgroundRepeat: 'no-repeat', backgroundSize: '1em' }}
                                                >
                                                    <option value="" disabled>Select role to add...</option>
                                                    {Object.keys(rbacPolicies || {})
                                                        .filter(k => !(u.role || 'user').split(',').map(r => r.trim()).includes(k))
                                                        .map(k => (
                                                            <option key={k} value={k}>{rbacPolicies[k]?.name || k}</option>
                                                    ))}
                                                </select>
                                                <button 
                                                    onClick={() => handleAddRole(u, selectedRolesToAdd[u.id])}
                                                    disabled={!selectedRolesToAdd[u.id]}
                                                    className="text-xs bg-white/10 hover:bg-white/20 px-3 py-1.5 rounded-lg disabled:opacity-30 disabled:cursor-not-allowed transition-colors font-medium whitespace-nowrap"
                                                >
                                                    Add
                                                </button>
                                            </div>
                                        )}
                                    </div>
                                    <div className="flex items-center ml-4">
                                        {hasAction('action:manage_users') && (
                                            <button
                                                onClick={() => handleRemoveUser(u.id, u.email)}
                                                disabled={u.email === user.email}
                                                className="text-red-400 hover:text-red-300 disabled:opacity-30 text-sm"
                                            >
                                                Remove
                                            </button>
                                        )}
                                    </div>
                                </div>
                            ))}
                        </div>
                    </div>

                    {/* ZTA Assumeable Roles Panel (U-01) */}
                    {canManageIamRoles && (
                        <div className="bg-white/5 p-4 rounded-xl border border-white/10 space-y-4">
                            <div>
                                <h2 className="font-semibold text-base">管理ロール割当（Change Role 候補 / Assumeable Roles）</h2>
                                <p className="text-xs opacity-70 mt-0.5">
                                    対象ユーザーに Change Role で昇格可能な管理ロールを付与・剥奪します（自己付与禁止・Enterprise Strict 統制ロール時は 4-eyes 承認 ID 必須）。
                                </p>
                            </div>
                            {iamPanelStatus && (
                                <div className="p-2.5 rounded-lg bg-emerald-500/20 border border-emerald-500/30 text-emerald-200 text-xs font-medium">
                                    {iamPanelStatus}
                                </div>
                            )}
                            {iamPanelError && (
                                <div className="p-2.5 rounded-lg bg-rose-500/20 border border-rose-500/30 text-rose-200 text-xs font-medium">
                                    {iamPanelError}
                                </div>
                            )}
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                <div>
                                    <label className="block text-xs opacity-70 mb-1">対象ユーザー</label>
                                    <select
                                        value={selectedTargetUuid}
                                        onChange={(e) => setSelectedTargetUuid(e.target.value)}
                                        className="w-full bg-black/30 border border-white/15 rounded-lg px-3 py-2 text-xs"
                                    >
                                        <option value="">ユーザーを選択してください...</option>
                                        {usersList.filter((u) => u.user_uuid).map((u) => (
                                            <option key={u.user_uuid} value={u.user_uuid}>
                                                {u.name || u.email} ({u.email}) — {u.user_uuid}
                                            </option>
                                        ))}
                                    </select>
                                </div>
                                <div>
                                    <label className="block text-xs opacity-70 mb-1">現在の付与済み管理ロール</label>
                                    <div className="flex flex-wrap gap-1.5 min-h-[34px] items-center">
                                        {!selectedTargetUuid ? (
                                            <span className="text-xs opacity-50">ユーザーを選択すると表示されます</span>
                                        ) : targetAssumeableRoles.length === 0 ? (
                                            <span className="text-xs opacity-50">付与済み管理ロールなし</span>
                                        ) : (
                                            targetAssumeableRoles.map((r) => (
                                                <span
                                                    key={r.assignment_id || r.role_id}
                                                    className="px-2.5 py-1 text-xs rounded-full bg-indigo-500/20 border border-indigo-400/30 flex items-center gap-1.5"
                                                >
                                                    <span className="font-mono font-semibold">{r.role_id}</span>
                                                    <button
                                                        type="button"
                                                        onClick={() => handleUnassignAssumeableRole(r.role_id)}
                                                        className="hover:text-rose-300 opacity-75 hover:opacity-100"
                                                        title="管理ロールを剥奪"
                                                    >
                                                        ✕
                                                    </button>
                                                </span>
                                            ))
                                        )}
                                    </div>
                                </div>
                            </div>
                            {selectedTargetUuid && (
                                <form onSubmit={handleAssignAssumeableRole} className="grid grid-cols-1 md:grid-cols-4 gap-2 pt-2 border-t border-white/10">
                                    <select
                                        value={assignRoleId}
                                        onChange={(e) => setAssignRoleId(e.target.value)}
                                        className="bg-black/30 border border-white/15 rounded-lg px-3 py-2 text-xs"
                                    >
                                        <option value="">付与ロールを選択...</option>
                                        {(iamRolesCatalog.length > 0 ? iamRolesCatalog : [
                                            { role_id: 'iam-admin', label: 'iam-admin' },
                                            { role_id: 'pdp-admin', label: 'pdp-admin' },
                                            { role_id: 'audit-admin', label: 'audit-admin' },
                                            { role_id: 'mcp-admin', label: 'mcp-admin' },
                                            { role_id: 'knowledge-admin', label: 'knowledge-admin' }
                                        ]).map((r) => {
                                            const rid = r.role_id || r.id || r;
                                            return <option key={rid} value={rid}>{rid}</option>;
                                        })}
                                    </select>
                                    <input
                                        type="text"
                                        value={assignApprovalId}
                                        onChange={(e) => setAssignApprovalId(e.target.value)}
                                        placeholder="4-eyes 承認 ID（統制ロール時必須）"
                                        className="bg-black/30 border border-white/15 rounded-lg px-3 py-2 text-xs font-mono"
                                    />
                                    <input
                                        type="text"
                                        value={assignReason}
                                        onChange={(e) => setAssignReason(e.target.value)}
                                        placeholder="付与理由"
                                        className="bg-black/30 border border-white/15 rounded-lg px-3 py-2 text-xs"
                                    />
                                    <button
                                        type="submit"
                                        className="bg-indigo-600 hover:bg-indigo-700 text-white px-3 py-2 rounded-lg text-xs font-bold"
                                    >
                                        パスキー署名で付与
                                    </button>
                                </form>
                            )}
                        </div>
                    )}

                    {/* Pending Invitations */}
                    {invitations.length > 0 && (
                        <div>
                            <h2 className="font-semibold mb-3 text-lg">Pending Invitations</h2>
                            <div className="bg-white/5 rounded-xl border border-white/10 overflow-hidden">
                                {invitations.map(inv => (
                                    <div key={inv.id} className="p-4 border-b border-white/10 flex items-center justify-between last:border-0">
                                        <div>
                                            <div className="font-medium">{inv.email}</div>
                                            <div className="text-sm opacity-60">Invited: {new Date(inv.created_at).toLocaleDateString()}</div>
                                        </div>
                                        <button
                                            onClick={() => handleCancelInvite(inv.email)}
                                            className="text-sm text-red-400 hover:text-red-300"
                                        >
                                            Cancel
                                        </button>
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}
                </>
            )}

            {isAvatarModalOpen && (
                <AvatarCreatorModal 
                    onClose={() => setIsAvatarModalOpen(false)}
                    onAvatarUpdate={() => window.location.reload()}
                />
            )}

            <ReauthPasskeyModal
                isOpen={Boolean(pendingReauth)}
                onClose={() => setPendingReauth(null)}
                onVerified={handleReauthVerified}
                context={pendingReauth?.context || {}}
                operationMode={user?.operation_mode === 'solo' ? 'solo' : 'enterprise_strict'}
            />
        </div>
    );
};

export default UsersTab;
