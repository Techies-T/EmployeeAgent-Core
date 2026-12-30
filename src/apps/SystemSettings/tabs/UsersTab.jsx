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

    // ZTA Assumeable Roles ＆ Permission Boundary 管理パネル (U-01 / U-34)
    const [iamRolesCatalog, setIamRolesCatalog] = useState([]);
    const [boundariesCatalog, setBoundariesCatalog] = useState([]);
    const [assumeableRolesByUuid, setAssumeableRolesByUuid] = useState({});
    const [selectedTargetUuid, setSelectedTargetUuid] = useState('');
    const [targetAssumeableRoles, setTargetAssumeableRoles] = useState([]);
    const [assignRoleId, setAssignRoleId] = useState('');
    const [assignApprovalId, setAssignApprovalId] = useState('');
    const [assignReason, setAssignReason] = useState('');
    const [boundaryToSet, setBoundaryToSet] = useState('');
    const [boundaryApprovalId, setBoundaryApprovalId] = useState('');
    const [boundaryReason, setBoundaryReason] = useState('');
    const [iamPanelStatus, setIamPanelStatus] = useState(null);
    const [iamPanelError, setIamPanelError] = useState(null);
    const [pendingReauth, setPendingReauth] = useState(null);
    const [targetPasskeys, setTargetPasskeys] = useState([]);
    const [targetPasskeysLoading, setTargetPasskeysLoading] = useState(false);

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
                const roles = Array.isArray(data.assumeable_roles) ? data.assumeable_roles : [];
                setTargetAssumeableRoles(roles);
                setAssumeableRolesByUuid((prev) => ({ ...prev, [targetUuid]: roles }));
            }
        } catch (e) { console.error(e); }
    }, []);

    const fetchTargetPasskeys = useCallback(async (targetUuid) => {
        if (!targetUuid) {
            setTargetPasskeys([]);
            return;
        }
        setTargetPasskeysLoading(true);
        try {
            const res = await privilegedFetch(`/api/auth/passkey/list?user_id=${encodeURIComponent(targetUuid)}`, {
                cache: 'no-store'
            });
            if (res.ok) {
                const data = await res.json();
                setTargetPasskeys(Array.isArray(data.passkeys) ? data.passkeys : []);
            } else {
                setTargetPasskeys([]);
            }
        } catch (e) {
            console.error(e);
            setTargetPasskeys([]);
        } finally {
            setTargetPasskeysLoading(false);
        }
    }, []);

    useEffect(() => {
        if (user?.session_locked) return;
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
                    if (d?.boundaries) {
                        const bList = Array.isArray(d.boundaries) ? d.boundaries : Object.values(d.boundaries);
                        setBoundariesCatalog(bList);
                    }
                })
                .catch(() => {});
        }
    }, [user?.assumed_role, user?.role_session_id, user?.session_locked]);

    useEffect(() => {
        if (user?.session_locked) return;
        if (!canManageIamRoles || usersList.length === 0) return;
        let cancelled = false;
        const targets = usersList.filter((u) => u.user_uuid);
        Promise.all(
            targets.map(async (u) => {
                try {
                    const res = await privilegedFetch(`/api/iam/users/${encodeURIComponent(u.user_uuid)}/assumeable-roles`);
                    if (!res.ok) return [u.user_uuid, []];
                    const data = await res.json();
                    return [u.user_uuid, Array.isArray(data.assumeable_roles) ? data.assumeable_roles : []];
                } catch {
                    return [u.user_uuid, []];
                }
            })
        ).then((entries) => {
            if (cancelled) return;
            setAssumeableRolesByUuid(Object.fromEntries(entries));
        });
        return () => { cancelled = true; };
    }, [usersList, canManageIamRoles, user?.assumed_role, user?.role_session_id, user?.session_locked]);

    useEffect(() => {
        if (user?.session_locked) return;
        if (selectedTargetUuid && canManageIamRoles) {
            fetchTargetAssumeableRoles(selectedTargetUuid);
            fetchTargetPasskeys(selectedTargetUuid);
            const targetUser = usersList.find((u) => u.user_uuid === selectedTargetUuid);
            setBoundaryToSet(targetUser?.permission_boundary || 'standard-user-boundary');
        } else {
            setBoundaryToSet('');
            setTargetPasskeys([]);
        }
    }, [selectedTargetUuid, canManageIamRoles, fetchTargetAssumeableRoles, fetchTargetPasskeys, usersList, user?.assumed_role, user?.role_session_id, user?.session_locked]);

    const handleUpdatePermissionBoundary = (e) => {
        e.preventDefault();
        setIamPanelError(null);
        setIamPanelStatus(null);
        if (!selectedTargetUuid || !boundaryToSet) {
            setIamPanelError('対象ユーザーと変更先の Permission Boundary を選択してください。');
            return;
        }
        setPendingReauth({
            context: {
                tenant_id: user?.tenant_id || null,
                workspace_id: null,
                actor_id: user?.user_uuid || user?.id || null,
                intent: 'iam_boundary_update',
                target_role_or_lease_id: `${selectedTargetUuid}:${boundaryToSet}`,
                grantee_user_id: selectedTargetUuid,
                require_device_bound: user?.operation_mode === 'enterprise_strict'
            },
            executeFn: async (reauthProof) => {
                const res = await privilegedFetch(`/api/iam/users/${encodeURIComponent(selectedTargetUuid)}/permission-boundary`, {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        boundary_id: boundaryToSet,
                        approval_id: boundaryApprovalId.trim() || undefined,
                        reason: boundaryReason.trim() || `Update permission boundary to ${boundaryToSet}`,
                        reauth_proof: reauthProof
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || data.error || 'Permission Boundary の変更に失敗しました');
                setBoundaryApprovalId('');
                setBoundaryReason('');
                setIamPanelStatus(`Permission Boundary を ${data.permission_boundary || boundaryToSet} へ変更しました。`);
                await fetchUsersList();
            }
        });
    };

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

    const handleLockTargetPasskey = (pk) => {
        setIamPanelError(null);
        setIamPanelStatus(null);
        setPendingReauth({
            context: {
                tenant_id: user?.tenant_id || null,
                workspace_id: null,
                actor_id: user?.user_uuid || user?.id || null,
                intent: 'passkey_lock',
                target_role_or_lease_id: pk.passkey_id,
                grantee_user_id: null,
                require_device_bound: user?.operation_mode === 'enterprise_strict'
            },
            executeFn: async (reauthProof) => {
                const res = await privilegedFetch(`/api/auth/passkey/${encodeURIComponent(pk.passkey_id)}/lock`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        reason: 'admin_locked_lost_device',
                        reauth_proof: reauthProof
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || data.error || 'パスキーの一時ロックに失敗しました');
                setIamPanelStatus(`パスキー「${pk.device_label || pk.passkey_id}」を一時ロックし、関連セッションを失効しました。`);
                await fetchTargetPasskeys(selectedTargetUuid);
            }
        });
    };

    const handleUnlockTargetPasskey = (pk) => {
        setIamPanelError(null);
        setIamPanelStatus(null);
        setPendingReauth({
            context: {
                tenant_id: user?.tenant_id || null,
                workspace_id: null,
                actor_id: user?.user_uuid || user?.id || null,
                intent: 'passkey_unlock',
                target_role_or_lease_id: pk.passkey_id,
                grantee_user_id: null,
                require_device_bound: user?.operation_mode === 'enterprise_strict'
            },
            executeFn: async (reauthProof) => {
                const res = await privilegedFetch(`/api/auth/passkey/${encodeURIComponent(pk.passkey_id)}/unlock`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        reason: 'admin_unlocked_device_found',
                        reauth_proof: reauthProof
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || data.error || 'パスキーのロック解除に失敗しました');
                setIamPanelStatus(`パスキー「${pk.device_label || pk.passkey_id}」のロックを解除し、再度有効化しました。`);
                await fetchTargetPasskeys(selectedTargetUuid);
            }
        });
    };

    const handleRevokeTargetPasskey = (pk) => {
        if (!window.confirm(`一時ロック中のパスキー「${pk.device_label || pk.passkey_id}」を完全に失効（削除）しますか？\n※失効後は元に戻せません。`)) {
            return;
        }
        setIamPanelError(null);
        setIamPanelStatus(null);
        setPendingReauth({
            context: {
                tenant_id: user?.tenant_id || null,
                workspace_id: null,
                actor_id: user?.user_uuid || user?.id || null,
                intent: 'passkey_revoke',
                target_role_or_lease_id: pk.passkey_id,
                grantee_user_id: null,
                require_device_bound: user?.operation_mode === 'enterprise_strict'
            },
            executeFn: async (reauthProof) => {
                const res = await privilegedFetch(`/api/auth/passkey/${encodeURIComponent(pk.passkey_id)}`, {
                    method: 'DELETE',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        reason: 'admin_revoked_after_lock',
                        reauth_proof: reauthProof
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || data.error || 'パスキーの失効に失敗しました');
                setIamPanelStatus(`パスキー「${pk.device_label || pk.passkey_id}」を失効（削除）しました。`);
                await fetchTargetPasskeys(selectedTargetUuid);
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
                const errData = await res.json().catch(() => ({}));
                fetchUsersList();
                alert(errData.error || errData.message || 'Failed to update role');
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
                                                        className="bg-white text-[11px] font-semibold border border-slate-300 rounded px-1.5 py-0.5 text-slate-800 outline-none hover:border-indigo-400 cursor-pointer"
                                                        title="母語を変更"
                                                    >
                                                        {LANGUAGES.map(l => (
                                                            <option key={l.code} value={l.code}>
                                                                {l.flag} {l.label}
                                                            </option>
                                                        ))}
                                                    </select>
                                                ) : (
                                                    <span className="text-[11px] px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-700 font-medium inline-flex items-center gap-1">
                                                        {LANGUAGES.find(l => l.code === (u.native_language || 'ja'))?.flag} {LANGUAGES.find(l => l.code === (u.native_language || 'ja'))?.label}
                                                    </span>
                                                )}
                                            </div>
                                            <div className="text-sm opacity-60">{u.email}</div>
                                            {u.user_uuid && (
                                                <div className="text-[10px] font-mono opacity-50 select-all">UUID: {u.user_uuid}</div>
                                            )}
                                            <div className="flex flex-wrap items-center gap-1.5 mt-1.5">
                                                <span className="px-2 py-0.5 text-[10px] font-mono font-semibold rounded bg-amber-50 text-amber-900 border border-amber-300">
                                                    上限: {u.permission_boundary || 'standard-user-boundary'}
                                                </span>
                                                {canManageIamRoles && u.user_uuid && (
                                                    (assumeableRolesByUuid[u.user_uuid]?.length || 0) > 0 ? (
                                                        assumeableRolesByUuid[u.user_uuid].map((ar) => (
                                                            <span
                                                                key={ar.assignment_id || ar.role_id}
                                                                className="px-2 py-0.5 text-[10px] font-mono font-semibold rounded bg-indigo-50 text-indigo-900 border border-indigo-300"
                                                                title="Change Role で昇格可能な管理ロール"
                                                            >
                                                                {ar.role_id}
                                                            </span>
                                                        ))
                                                    ) : (
                                                        <span className="px-2 py-0.5 text-[10px] rounded bg-slate-100 text-slate-600 border border-slate-200">
                                                            管理ロールなし（一般ユーザー）
                                                        </span>
                                                    )
                                                )}
                                            </div>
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
                                                        <span key={roleKey} className="px-2.5 py-1 text-xs font-medium rounded-full bg-blue-50 text-blue-800 border border-blue-200 flex items-center gap-1.5 shadow-sm">
                                                            {roleInfo.name || roleKey}
                                                            {hasAction('action:manage_roles') && !isProtectedAdmin && (
                                                                <button onClick={() => handleRemoveRole(u, roleKey)} className="hover:text-rose-700 opacity-70 hover:opacity-100 transition-opacity flex items-center justify-center rounded-full w-4 h-4 hover:bg-rose-100">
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
                                                    className="flex-1 bg-white text-slate-800 text-xs border border-slate-300 rounded-lg px-2.5 py-1.5 outline-none focus:border-blue-500"
                                                >
                                                    <option value="" disabled>業務ロールを追加...</option>
                                                    {Object.keys(rbacPolicies || {})
                                                        .filter(k => !(u.role || 'user').split(',').map(r => r.trim()).includes(k))
                                                        .map(k => (
                                                            <option key={k} value={k}>{rbacPolicies[k]?.name || k}</option>
                                                    ))}
                                                </select>
                                                <button 
                                                    onClick={() => handleAddRole(u, selectedRolesToAdd[u.id])}
                                                    disabled={!selectedRolesToAdd[u.id]}
                                                    className="text-xs bg-slate-200 hover:bg-slate-300 text-slate-800 px-3 py-1.5 rounded-lg disabled:opacity-40 disabled:cursor-not-allowed transition-colors font-medium whitespace-nowrap"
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
                                                className="text-rose-600 hover:text-rose-800 disabled:opacity-30 text-sm font-medium"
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
                                <div className="p-2.5 rounded-lg bg-emerald-50 border border-emerald-300 text-emerald-900 text-xs font-medium">
                                    {iamPanelStatus}
                                </div>
                            )}
                            {iamPanelError && (
                                <div className="p-2.5 rounded-lg bg-rose-50 border border-rose-300 text-rose-900 text-xs font-medium">
                                    {iamPanelError}
                                </div>
                            )}
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                <div>
                                    <label className="block text-xs opacity-70 mb-1">対象ユーザー</label>
                                    <select
                                        value={selectedTargetUuid}
                                        onChange={(e) => setSelectedTargetUuid(e.target.value)}
                                        className="w-full bg-white text-slate-900 border border-slate-300 rounded-lg px-3 py-2 text-xs"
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
                                            <span className="text-xs opacity-60">ユーザーを選択すると表示されます</span>
                                        ) : targetAssumeableRoles.length === 0 ? (
                                            <span className="text-xs opacity-60">付与済み管理ロールなし</span>
                                        ) : (
                                            targetAssumeableRoles.map((r) => (
                                                <span
                                                    key={r.assignment_id || r.role_id}
                                                    className="px-2.5 py-1 text-xs rounded-full bg-indigo-50 border border-indigo-300 text-indigo-900 flex items-center gap-1.5"
                                                >
                                                    <span className="font-mono font-semibold">{r.role_id}</span>
                                                    <button
                                                        type="button"
                                                        onClick={() => handleUnassignAssumeableRole(r.role_id)}
                                                        className="text-indigo-700 hover:text-rose-700 font-bold"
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
                            {selectedTargetUuid && (() => {
                                const targetUser = usersList.find((u) => u.user_uuid === selectedTargetUuid);
                                const currentBoundary = targetUser?.permission_boundary || 'standard-user-boundary';
                                const boundaryOptions = boundariesCatalog.length > 0 ? boundariesCatalog : [
                                    { boundary_id: 'standard-user-boundary', description: '一般ユーザー上限 (user のみ)' },
                                    { boundary_id: 'domain-admin-boundary', description: '実務ドメイン Admin 上限 (mcp / knowledge)' },
                                    { boundary_id: 'control-admin-boundary', description: '統制系管理者上限 (iam / pdp / audit 等)' },
                                    { boundary_id: 'breakglass-boundary', description: '緊急 Break-Glass 上限 (全ロール)' }
                                ];
                                return (
                                    <div className="space-y-3 pt-3 border-t border-slate-200">
                                        {/* Step 1: Permission Boundary 変更 */}
                                        <div className="space-y-2">
                                            <div className="flex flex-wrap items-center justify-between gap-2">
                                                <div className="text-xs font-semibold text-slate-800">
                                                    1. Permission Boundary（権限上限）の変更
                                                </div>
                                                <span className="px-2 py-0.5 text-[11px] font-mono font-semibold rounded bg-amber-50 text-amber-900 border border-amber-300">
                                                    現在: {currentBoundary}
                                                </span>
                                            </div>
                                            <p className="text-[11px] text-slate-600">
                                                管理ロールを付与する前に、対象ユーザーの権限上限（例: <code>domain-admin-boundary</code>）を引き上げる必要があります（自己変更禁止）。
                                            </p>
                                            <form onSubmit={handleUpdatePermissionBoundary} className="grid grid-cols-1 md:grid-cols-4 gap-2">
                                                <select
                                                    value={boundaryToSet}
                                                    onChange={(e) => setBoundaryToSet(e.target.value)}
                                                    className="bg-white text-slate-900 border border-slate-300 rounded-lg px-3 py-2 text-xs"
                                                >
                                                    {boundaryOptions.map((b) => (
                                                        <option key={b.boundary_id} value={b.boundary_id}>
                                                            {b.boundary_id}（{b.description || b.boundary_id}）
                                                        </option>
                                                    ))}
                                                </select>
                                                <input
                                                    type="text"
                                                    value={boundaryApprovalId}
                                                    onChange={(e) => setBoundaryApprovalId(e.target.value)}
                                                    placeholder="4-eyes 承認 ID（Strict 統制上限時）"
                                                    className="bg-white text-slate-900 border border-slate-300 rounded-lg px-3 py-2 text-xs font-mono"
                                                />
                                                <input
                                                    type="text"
                                                    value={boundaryReason}
                                                    onChange={(e) => setBoundaryReason(e.target.value)}
                                                    placeholder="上限変更の理由"
                                                    className="bg-white text-slate-900 border border-slate-300 rounded-lg px-3 py-2 text-xs"
                                                />
                                                <button
                                                    type="submit"
                                                    className="bg-amber-600 hover:bg-amber-700 text-white px-3 py-2 rounded-lg text-xs font-bold"
                                                >
                                                    パスキー署名で上限変更
                                                </button>
                                            </form>
                                        </div>

                                        {/* Step 2: Assumeable Role 付与 */}
                                        <div className="space-y-2 pt-3 border-t border-slate-200">
                                            <div className="text-xs font-semibold text-slate-800">
                                                2. 管理ロール（Assumeable Role）の付与
                                            </div>
                                            <form onSubmit={handleAssignAssumeableRole} className="grid grid-cols-1 md:grid-cols-4 gap-2">
                                                <select
                                                    value={assignRoleId}
                                                    onChange={(e) => setAssignRoleId(e.target.value)}
                                                    className="bg-white text-slate-900 border border-slate-300 rounded-lg px-3 py-2 text-xs"
                                                >
                                                    <option value="">付与ロールを選択...</option>
                                                    {(iamRolesCatalog.length > 0 ? iamRolesCatalog : [
                                                        { role_id: 'iam-admin', label: 'iam-admin' },
                                                        { role_id: 'pdp-admin', label: 'pdp-admin' },
                                                        { role_id: 'audit-admin', label: 'audit-admin' },
                                                        { role_id: 'mcp-admin', label: 'mcp-admin' },
                                                        { role_id: 'knowledge-admin', label: 'knowledge-admin' }
                                                    ])
                                                        .filter((r) => (r.role_id || r.id || r) !== 'user')
                                                        .map((r) => {
                                                            const rid = r.role_id || r.id || r;
                                                            return <option key={rid} value={rid}>{rid}</option>;
                                                        })}
                                                </select>
                                                <input
                                                    type="text"
                                                    value={assignApprovalId}
                                                    onChange={(e) => setAssignApprovalId(e.target.value)}
                                                    placeholder="4-eyes 承認 ID（統制ロール時必須）"
                                                    className="bg-white text-slate-900 border border-slate-300 rounded-lg px-3 py-2 text-xs font-mono"
                                                />
                                                <input
                                                    type="text"
                                                    value={assignReason}
                                                    onChange={(e) => setAssignReason(e.target.value)}
                                                    placeholder="付与理由"
                                                    className="bg-white text-slate-900 border border-slate-300 rounded-lg px-3 py-2 text-xs"
                                                />
                                                <button
                                                    type="submit"
                                                    className="bg-indigo-600 hover:bg-indigo-700 text-white px-3 py-2 rounded-lg text-xs font-bold"
                                                >
                                                    パスキー署名で付与
                                                </button>
                                            </form>
                                        </div>

                                        {/* Step 3: 対象ユーザーのパスキー管理（ロック → 削除） */}
                                        <div className="space-y-2 pt-3 border-t border-slate-200">
                                            <div className="flex flex-wrap items-center justify-between gap-2">
                                                <div className="text-xs font-semibold text-slate-800">
                                                    3. 対象ユーザーのパスキー管理（一時ロック → 失効・削除）
                                                </div>
                                                <button
                                                    type="button"
                                                    onClick={() => fetchTargetPasskeys(selectedTargetUuid)}
                                                    className="text-[11px] text-indigo-700 hover:underline font-medium"
                                                >
                                                    ↻ 再読み込み
                                                </button>
                                            </div>
                                            <p className="text-[11px] text-slate-600">
                                                端末紛失時はまず <strong>一時ロック</strong> を行ってください（見つかった場合はロック解除で復帰可能）。紛失確定後にロック中パスキーを <strong>失効（削除）</strong> できます。
                                            </p>
                                            {targetPasskeysLoading ? (
                                                <div className="text-xs text-slate-500 py-2">パスキー一覧を取得中...</div>
                                            ) : targetPasskeys.length === 0 ? (
                                                <div className="text-xs text-slate-500 py-2">登録済みパスキーはありません。</div>
                                            ) : (
                                                <div className="space-y-2">
                                                    {targetPasskeys.map((pk) => {
                                                        const isSelf = selectedTargetUuid === (user?.user_uuid || user?.id);
                                                        const badgeClass =
                                                            pk.status === 'ACTIVE'
                                                                ? 'bg-emerald-50 text-emerald-800 border-emerald-300'
                                                                : pk.status === 'LOCKED'
                                                                    ? 'bg-amber-50 text-amber-900 border-amber-300'
                                                                    : pk.status === 'FROZEN_CLONE_SUSPECTED'
                                                                        ? 'bg-rose-50 text-rose-900 border-rose-300'
                                                                        : 'bg-slate-100 text-slate-600 border-slate-300';
                                                        const badgeLabel =
                                                            pk.status === 'ACTIVE'
                                                                ? '有効 (ACTIVE)'
                                                                : pk.status === 'LOCKED'
                                                                    ? '一時ロック中 (LOCKED)'
                                                                    : pk.status === 'FROZEN_CLONE_SUSPECTED'
                                                                        ? 'クローン凍結'
                                                                        : '失効済み (REVOKED)';
                                                        return (
                                                            <div
                                                                key={pk.passkey_id}
                                                                className="p-3 rounded-lg bg-white border border-slate-200 flex flex-wrap items-center justify-between gap-2"
                                                            >
                                                                <div className="space-y-0.5">
                                                                    <div className="flex flex-wrap items-center gap-2">
                                                                        <span className="text-xs font-semibold text-slate-900">
                                                                            {pk.device_label || 'Passkey'}
                                                                        </span>
                                                                        <span className={`px-2 py-0.5 text-[10px] font-semibold rounded border ${badgeClass}`}>
                                                                            {badgeLabel}
                                                                        </span>
                                                                    </div>
                                                                    <div className="text-[11px] text-slate-500">
                                                                        OS: {pk.os_info || 'unknown'} / 登録日: {pk.created_at ? new Date(pk.created_at).toLocaleString('ja-JP') : '-'}
                                                                        {pk.last_used_at ? ` / 最終利用: ${new Date(pk.last_used_at).toLocaleString('ja-JP')}` : ''}
                                                                    </div>
                                                                </div>
                                                                <div className="flex items-center gap-2">
                                                                    {pk.status === 'ACTIVE' && (
                                                                        <button
                                                                            type="button"
                                                                            onClick={() => handleLockTargetPasskey(pk)}
                                                                            className="px-2.5 py-1.5 rounded-lg text-xs font-bold bg-amber-600 hover:bg-amber-700 text-white"
                                                                            title={isSelf ? '自分自身の最後の有効パスキーはロックできません' : '一時ロック（関連セッション即時失効）'}
                                                                        >
                                                                            一時ロック
                                                                        </button>
                                                                    )}
                                                                    {pk.status === 'LOCKED' && (
                                                                        <>
                                                                            <button
                                                                                type="button"
                                                                                onClick={() => handleUnlockTargetPasskey(pk)}
                                                                                className="px-2.5 py-1.5 rounded-lg text-xs font-bold bg-emerald-600 hover:bg-emerald-700 text-white"
                                                                            >
                                                                                ロック解除
                                                                            </button>
                                                                            <button
                                                                                type="button"
                                                                                onClick={() => handleRevokeTargetPasskey(pk)}
                                                                                className="px-2.5 py-1.5 rounded-lg text-xs font-bold bg-rose-600 hover:bg-rose-700 text-white"
                                                                            >
                                                                                失効（削除）
                                                                            </button>
                                                                        </>
                                                                    )}
                                                                </div>
                                                            </div>
                                                        );
                                                    })}
                                                </div>
                                            )}
                                        </div>
                                    </div>
                                );
                            })()}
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
