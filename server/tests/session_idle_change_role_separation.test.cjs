'use strict';

// テストプロセス内で require される補助モジュールがワークスペースの SQLite ファイルを触らないように保護
if (!process.env.SQLITE_DB_PATH) {
    process.env.SQLITE_DB_PATH = ':memory:';
}

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const crypto = require('node:crypto');
const http = require('node:http');
const { spawn } = require('node:child_process');
const sqlite3 = require('sqlite3');
const jwt = require('jsonwebtoken');

const REPO_ROOT = path.resolve(__dirname, '../..');
const SERVER_ENTRY = path.join(REPO_ROOT, 'server', 'index.cjs');

const DEFAULT_TENANT_ID = '00000000-0000-4000-8000-000000000001';
const DEFAULT_WORKSPACE_ID = '00000000-0000-4000-8000-000000000101';
const TEST_JWT_SECRET = 'test-session-idle-change-role-secret-key-min-32-chars!!';

function openRawSqlite(dbPath) {
    const conn = new sqlite3.Database(dbPath);
    return {
        raw: conn,
        run(sql, params = []) {
            return new Promise((resolve, reject) => {
                conn.run(sql, params, function onRun(err) {
                    if (err) reject(err);
                    else resolve({ lastID: this.lastID, changes: this.changes });
                });
            });
        },
        get(sql, params = []) {
            return new Promise((resolve, reject) => {
                conn.get(sql, params, (err, row) => {
                    if (err) reject(err);
                    else resolve(row || null);
                });
            });
        },
        all(sql, params = []) {
            return new Promise((resolve, reject) => {
                conn.all(sql, params, (err, rows) => {
                    if (err) reject(err);
                    else resolve(rows || []);
                });
            });
        },
        close() {
            return new Promise((resolve) => conn.close(() => resolve()));
        }
    };
}

function getFreePort() {
    return new Promise((resolve, reject) => {
        const srv = http.createServer();
        srv.listen(0, '127.0.0.1', () => {
            const addr = srv.address();
            srv.close(() => resolve(addr.port));
        });
        srv.on('error', reject);
    });
}

async function httpRequest(baseUrl, method, urlPath, { headers = {}, body = null, cookies = [] } = {}) {
    const target = new URL(urlPath, baseUrl);
    const reqHeaders = { ...headers };
    if (cookies.length > 0) {
        reqHeaders.Cookie = cookies.join('; ');
    }
    let payload = null;
    if (body !== null && body !== undefined) {
        payload = typeof body === 'string' ? body : JSON.stringify(body);
        if (!reqHeaders['Content-Type']) {
            reqHeaders['Content-Type'] = 'application/json';
        }
        reqHeaders['Content-Length'] = Buffer.byteLength(payload);
    }

    return new Promise((resolve, reject) => {
        const req = http.request(
            {
                hostname: target.hostname,
                port: target.port,
                path: target.pathname + target.search,
                method,
                headers: reqHeaders
            },
            (res) => {
                const chunks = [];
                res.on('data', (c) => chunks.push(c));
                res.on('end', () => {
                    const text = Buffer.concat(chunks).toString('utf8');
                    let json = null;
                    try {
                        json = text ? JSON.parse(text) : null;
                    } catch (_) {
                        json = null;
                    }
                    const rawSetCookies = res.headers['set-cookie'] || [];
                    resolve({
                        status: res.statusCode,
                        headers: res.headers,
                        setCookies: Array.isArray(rawSetCookies) ? rawSetCookies : [rawSetCookies],
                        text,
                        body: json
                    });
                });
            }
        );
        req.on('error', reject);
        if (payload !== null) req.write(payload);
        req.end();
    });
}

async function waitForServerReady(baseUrl, timeoutMs = 15000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        try {
            const res = await httpRequest(baseUrl, 'GET', '/api/config');
            if (res.status === 200) return;
        } catch (_) {}
        await new Promise((r) => setTimeout(r, 150));
    }
    throw new Error(`Timed out waiting for server at ${baseUrl}`);
}

function sha256Hex(str) {
    return crypto.createHash('sha256').update(String(str)).digest('hex');
}

describe('Session Idle Lock & Change Role Separation (BE Contract Verification)', () => {
    let tmpDir;
    let dbPath;
    let rawDb;
    let serverProc;
    let baseUrl;
    let port;

    const userIdNum = 101;
    const userUuid = '00000000-0000-4000-8000-00000000a101';
    const userEmail = 'separation-tester@example.com';

    function makeLegacyCookie(overrides = {}) {
        const token = jwt.sign(
            {
                id: userIdNum,
                user_uuid: userUuid,
                tenant_id: DEFAULT_TENANT_ID,
                email: userEmail,
                name: 'Separation Tester',
                role: 'user',
                base_role: 'user',
                ...overrides
            },
            TEST_JWT_SECRET,
            { algorithm: 'HS256', expiresIn: overrides.expiresIn || '1h' }
        );
        return `token=${token}`;
    }

    function makePasskeyAccessCookie(familyId, passkeyId, opts = {}) {
        const token = jwt.sign(
            {
                sub: userUuid,
                user_id: userUuid,
                tenant_id: DEFAULT_TENANT_ID,
                family_id: familyId,
                passkey_id: passkeyId,
                auth_method: 'webauthn_passkey',
                scope: 'standard',
                typ: 'at+jwt',
                role: 'user'
            },
            TEST_JWT_SECRET,
            {
                algorithm: 'HS256',
                issuer: 'ea-core-auth',
                audience: 'ea-api',
                expiresIn: opts.expiresIn ?? '10m'
            }
        );
        return `ea_at=${token}`;
    }

    function makeAssumedRoleJwt({ roleSessionId, assumedRole = 'iam-admin', workspaceId = null, jitLeaseId = null, expiresIn = '15m' }) {
        return jwt.sign(
            {
                sub: userUuid,
                tenant_id: DEFAULT_TENANT_ID,
                workspace_id: workspaceId,
                assumed_role: assumedRole,
                role_session_id: roleSessionId,
                jit_lease_id: jitLeaseId,
                typ: 'assumed_role',
                token_type: 'assumed_role'
            },
            TEST_JWT_SECRET,
            {
                algorithm: 'HS256',
                issuer: 'ea-core',
                audience: 'ea-core-admin-api',
                expiresIn
            }
        );
    }

    async function seedActivePasskeySession({ lastActiveIso, statusText = 'Online' } = {}) {
        const nowIso = new Date().toISOString();
        const activeTs = lastActiveIso || nowIso;
        await rawDb.run(
            `UPDATE users SET last_active_at = ?, status_text = ? WHERE id = ?`,
            [activeTs, statusText, userIdNum]
        );
        const passkeyId = crypto.randomUUID();
        const credHash = sha256Hex(`cred-${passkeyId}`);
        await rawDb.run(
            `INSERT INTO user_passkeys (
                passkey_id, tenant_id, user_id, credential_id, credential_id_hash,
                public_key, public_key_cose, cose_alg, sign_count, aaguid,
                backup_eligible, backup_state, device_label, os_info, status
            ) VALUES (?, ?, ?, ?, ?, 'pk', 'pk', -7, 1, '00000000-0000-0000-0000-000000000000', 0, 0, 'TestKey', 'macOS', 'ACTIVE')`,
            [passkeyId, DEFAULT_TENANT_ID, userUuid, `cred-id-${passkeyId}`, credHash]
        );
        const familyId = crypto.randomUUID();
        await rawDb.run(
            `INSERT INTO auth_session_families (
                family_id, tenant_id, user_id, passkey_id, ip_subnet, user_agent_hash, status, created_at, last_rotated_at
            ) VALUES (?, ?, ?, ?, '127.0.0.0/24', 'ua-hash', 'ACTIVE', ?, ?)`,
            [familyId, DEFAULT_TENANT_ID, userUuid, passkeyId, nowIso, nowIso]
        );
        const rawRt = `rt-${crypto.randomBytes(24).toString('hex')}`;
        const rtHash = sha256Hex(rawRt);
        const rtExpiresAt = new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString();
        await rawDb.run(
            `INSERT INTO auth_refresh_tokens (
                token_id, family_id, tenant_id, user_id, token_hash, status, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?)`,
            [crypto.randomUUID(), familyId, DEFAULT_TENANT_ID, userUuid, rtHash, rtExpiresAt, nowIso]
        );
        return { passkeyId, familyId, rawRt };
    }

    async function seedActiveRoleSession({ assumedRole = 'iam-admin', workspaceId = null, expiresOffsetMs = 15 * 60 * 1000, withJitLease = false } = {}) {
        const nowIso = new Date().toISOString();
        const expiresAt = new Date(Date.now() + expiresOffsetMs).toISOString();
        const roleSessionId = crypto.randomUUID();
        let jitLeaseId = null;

        await rawDb.run(
            `INSERT OR IGNORE INTO user_assumeable_roles (assignment_id, tenant_id, user_id, role_id, assigned_by, effective_after)
             VALUES (?, ?, ?, ?, ?, ?)`,
            [crypto.randomUUID(), DEFAULT_TENANT_ID, userUuid, assumedRole, '00000000-0000-4000-8000-000000000099', new Date(Date.now() - 60_000).toISOString()]
        );

        if (withJitLease) {
            jitLeaseId = crypto.randomUUID();
            await rawDb.run(
                `INSERT INTO jit_leases (
                    lease_id, tenant_id, workspace_id, grantee_user_id, target_role, domain,
                    grant_type, requested_by, approved_by, approval_method, operation_mode,
                    reason, status, issued_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, 'mcp', 'REQUEST', ?, ?, 'self_reauth', 'solo', 'Test JIT lease for soft lock', 'ACTIVE', ?, ?)`,
                [jitLeaseId, DEFAULT_TENANT_ID, workspaceId || DEFAULT_WORKSPACE_ID, userUuid, assumedRole, userUuid, userUuid, nowIso, expiresAt]
            );
        }

        await rawDb.run(
            `INSERT INTO active_role_sessions (
                role_session_id, tenant_id, workspace_id, actor_id, assumed_role,
                status, issued_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?)`,
            [roleSessionId, DEFAULT_TENANT_ID, workspaceId, userUuid, assumedRole, nowIso, expiresAt]
        );

        const assumedJwt = makeAssumedRoleJwt({
            roleSessionId,
            assumedRole,
            workspaceId,
            jitLeaseId,
            expiresIn: expiresOffsetMs > 0 ? Math.max(60, Math.floor(expiresOffsetMs / 1000)) : 1
        });
        return { roleSessionId, jitLeaseId, assumedJwt, expiresAt };
    }

    before(async () => {
        tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ea-session-sep-'));
        dbPath = path.join(tmpDir, 'test.sqlite');
        port = await getFreePort();
        baseUrl = `http://127.0.0.1:${port}`;

        serverProc = spawn(process.execPath, [SERVER_ENTRY], {
            cwd: REPO_ROOT,
            env: {
                ...process.env,
                NODE_ENV: 'test',
                DB_TYPE: 'sqlite',
                SQLITE_DB_PATH: dbPath,
                PORT: String(port),
                JWT_SECRET: TEST_JWT_SECRET,
                AUDIT_ANCHOR_HMAC_SECRET: 'test-audit-anchor-hmac-secret-32chars!!'
            },
            stdio: ['ignore', 'pipe', 'pipe']
        });

        await waitForServerReady(baseUrl);
        rawDb = openRawSqlite(dbPath);

        const nowIso = new Date().toISOString();
        await rawDb.run(
            `INSERT OR REPLACE INTO users (id, user_uuid, tenant_id, google_id, email, name, role, permission_boundary, status_text, last_active_at)
             VALUES (?, ?, ?, ?, ?, ?, 'user', 'control-admin-boundary', 'Online', ?)`,
            [userIdNum, userUuid, DEFAULT_TENANT_ID, 'g-sep-101', userEmail, 'Separation Tester', nowIso]
        );
    });

    after(async () => {
        if (rawDb) await rawDb.close();
        if (serverProc && !serverProc.killed) {
            serverProc.kill('SIGTERM');
            await new Promise((resolve) => {
                const timer = setTimeout(() => {
                    try { serverProc.kill('SIGKILL'); } catch (_) {}
                    resolve();
                }, 3000);
                serverProc.once('exit', () => {
                    clearTimeout(timer);
                    resolve();
                });
            });
        }
        try {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        } catch (_) {}
    });

    it('1. Passkey session shares unified 10m soft-lock (423 SESSION_LOCKED, /api/auth/me 200 sessionLocked:true, /api/tenant/passkey-policy 200, /api/auth/refresh 423 without rotation)', async () => {
        const elevenMinsAgo = new Date(Date.now() - 11 * 60 * 1000).toISOString();
        const { passkeyId, familyId, rawRt } = await seedActivePasskeySession({ lastActiveIso: elevenMinsAgo, statusText: 'Online' });
        const accessCookie = makePasskeyAccessCookie(familyId, passkeyId);
        const refreshCookie = `ea_rt=${rawRt}`;

        // 1a. GET /api/auth/me returns 200 with sessionLocked: true, hasPasskeys: true (from user_passkeys)
        const meRes = await httpRequest(baseUrl, 'GET', '/api/auth/me', { cookies: [accessCookie] });
        assert.equal(meRes.status, 200, `Expected 200 from /api/auth/me, got ${meRes.status}: ${meRes.text}`);
        assert.equal(meRes.body.authenticated, true);
        assert.equal(meRes.body.sessionLocked, true);
        assert.equal(meRes.body.lockCount, 1);
        assert.equal(meRes.body.maxLockCount, 3);
        assert.equal(meRes.body.sessionIdleMinutes, 10);
        assert.equal(meRes.body.hasPasskeys, true);

        // 1b. Protected API returns 423 Locked (NOT 401) with SESSION_LOCKED payload
        const skillsRes = await httpRequest(baseUrl, 'GET', '/api/skills', { cookies: [accessCookie] });
        assert.equal(skillsRes.status, 423, `Expected 423 Locked, got ${skillsRes.status}: ${skillsRes.text}`);
        assert.equal(skillsRes.body.code, 'SESSION_LOCKED');
        assert.equal(skillsRes.body.sessionLocked, true);
        assert.equal(skillsRes.body.hasPasskeys, true);
        assert.equal(skillsRes.body.sessionIdleMinutes, 10);

        // 1c. GET /api/tenant/passkey-policy and self GET /api/auth/passkey/list are accessible while soft-locked (200),
        // while cross-user ?user_id query still enforces requireAuth (423 Locked)
        const policyRes = await httpRequest(baseUrl, 'GET', '/api/tenant/passkey-policy', { cookies: [accessCookie] });
        assert.equal(policyRes.status, 200, `Expected 200 for passkey-policy while locked, got ${policyRes.status}: ${policyRes.text}`);

        const selfPasskeysRes = await httpRequest(baseUrl, 'GET', '/api/auth/passkey/list', { cookies: [accessCookie] });
        assert.equal(selfPasskeysRes.status, 200, `Expected 200 for self passkey/list while locked, got ${selfPasskeysRes.status}: ${selfPasskeysRes.text}`);
        assert.ok(Array.isArray(selfPasskeysRes.body.passkeys) && selfPasskeysRes.body.passkeys.length > 0);

        const adminPasskeysRes = await httpRequest(baseUrl, 'GET', `/api/auth/passkey/list?user_id=${userUuid}`, { cookies: [accessCookie] });
        assert.equal(adminPasskeysRes.status, 423, `Expected 423 for ?user_id passkey/list while locked, got ${adminPasskeysRes.status}: ${adminPasskeysRes.text}`);

        // 1d. POST /api/auth/refresh refuses rotation and returns 423 SESSION_LOCKED while preserving RT ACTIVE
        const refreshRes = await httpRequest(baseUrl, 'POST', '/api/auth/refresh', {
            cookies: [accessCookie, refreshCookie],
            body: { tenant_id: DEFAULT_TENANT_ID }
        });
        assert.equal(refreshRes.status, 423, `Expected 423 on locked refresh, got ${refreshRes.status}: ${refreshRes.text}`);
        assert.equal(refreshRes.body.code, 'SESSION_LOCKED');
        assert.equal(refreshRes.body.sessionLocked, true);

        const rtRow = await rawDb.get(
            `SELECT status FROM auth_refresh_tokens WHERE family_id = ?`,
            [familyId]
        );
        assert.equal(rtRow.status, 'ACTIVE', 'Refresh token must NOT be rotated or invalidated while soft-locked');
    });

    it('2. Soft lock (POST /api/auth/session-lock) immediately revokes active Change Role & linked JIT leases with audit log and returns revokedRole', async () => {
        const nowIso = new Date().toISOString();
        const { passkeyId, familyId } = await seedActivePasskeySession({ lastActiveIso: nowIso, statusText: 'Online' });
        const accessCookie = makePasskeyAccessCookie(familyId, passkeyId);

        // Seed elevated mcp-pdp-editor session + linked JIT lease
        const { roleSessionId, jitLeaseId } = await seedActiveRoleSession({
            assumedRole: 'mcp-pdp-editor',
            workspaceId: DEFAULT_WORKSPACE_ID,
            expiresOffsetMs: 30 * 60 * 1000,
            withJitLease: true
        });

        const lockRes = await httpRequest(baseUrl, 'POST', '/api/auth/session-lock', {
            cookies: [accessCookie],
            body: { lockCycle: 1, idleMinutes: 10 }
        });
        assert.equal(lockRes.status, 200, `Expected 200 on session-lock, got ${lockRes.status}: ${lockRes.text}`);
        assert.equal(lockRes.body.locked, true);
        assert.equal(lockRes.body.lockCount, 1);
        assert.equal(lockRes.body.maxLockCount, 3);
        assert.equal(lockRes.body.sessionIdleMinutes, 10);
        assert.equal(lockRes.body.hasPasskeys, true);
        assert.equal(lockRes.body.revokedRole, 'mcp-pdp-editor');

        const roleRow = await rawDb.get(
            `SELECT status, revoked_reason FROM active_role_sessions WHERE role_session_id = ?`,
            [roleSessionId]
        );
        assert.equal(roleRow.status, 'REVOKED');
        assert.equal(roleRow.revoked_reason, 'session_soft_locked');

        const leaseRow = await rawDb.get(
            `SELECT status FROM jit_leases WHERE lease_id = ?`,
            [jitLeaseId]
        );
        assert.equal(leaseRow.status, 'REVOKED');

        const auditRow = await rawDb.get(
            `SELECT action, reason, assumed_role FROM audit_logs WHERE role_session_id = ? AND action = 'role:revoke' ORDER BY tenant_seq DESC LIMIT 1`,
            [roleSessionId]
        );
        assert.ok(auditRow, 'Audit log entry for role:revoke on session_soft_locked must exist');
        assert.equal(auditRow.reason, 'session_soft_locked');
        assert.equal(auditRow.assumed_role, 'mcp-pdp-editor');
    });

    it('3. Hard timeout (30m+) revokes Passkey family, active roles, clears last_active_at & cookies, and returns 401 SESSION_EXPIRED (and Access Token TokenExpiredError preserves RT cookie)', async () => {
        // 3a. Verify 10m Access Token TokenExpiredError clears ONLY access token, NEVER ea_rt / __Host-ea_rt,
        // and active session (<10m idle) rotates via /api/auth/refresh -> 200 (NOT 423) while keeping active Change Role intact
        const nowIso = new Date().toISOString();
        const { passkeyId: pk1, familyId: fam1, rawRt: rt1 } = await seedActivePasskeySession({ lastActiveIso: nowIso, statusText: 'Online' });
        const { assumedJwt: activeMcpAdminJwt } = await seedActiveRoleSession({
            assumedRole: 'mcp-admin',
            workspaceId: DEFAULT_WORKSPACE_ID,
            expiresOffsetMs: 15 * 60 * 1000
        });
        const expiredAccessToken = jwt.sign(
            {
                sub: userUuid,
                user_id: userUuid,
                tenant_id: DEFAULT_TENANT_ID,
                family_id: fam1,
                passkey_id: pk1,
                auth_method: 'webauthn_passkey',
                scope: 'standard',
                typ: 'at+jwt',
                role: 'user'
            },
            TEST_JWT_SECRET,
            { algorithm: 'HS256', issuer: 'ea-core-auth', audience: 'ea-api', expiresIn: -10 }
        );
        const expiredAtRes = await httpRequest(baseUrl, 'GET', '/api/skills', {
            cookies: [`ea_at=${expiredAccessToken}`, `ea_rt=${rt1}`]
        });
        assert.equal(expiredAtRes.status, 401);
        assert.equal(expiredAtRes.body.code, 'SESSION_EXPIRED');
        const clearedCookiesStr = expiredAtRes.setCookies.join('\n');
        assert.doesNotMatch(clearedCookiesStr, /ea_rt=/i, 'TokenExpiredError MUST NOT clear Refresh Token cookie');

        // Active user refreshes with preserved RT cookie -> 200 rotation (NOT 423)
        const activeRefreshRes = await httpRequest(baseUrl, 'POST', '/api/auth/refresh', {
            cookies: [`ea_rt=${rt1}`],
            body: { tenant_id: DEFAULT_TENANT_ID }
        });
        assert.equal(activeRefreshRes.status, 200, `Active refresh must return 200, got ${activeRefreshRes.status}: ${activeRefreshRes.text}`);
        assert.equal(activeRefreshRes.body.rotated, true);

        const newAtCookiePair = activeRefreshRes.setCookies
            .map((c) => c.split(';')[0])
            .find((c) => /^(__Host-)?ea_at=/i.test(c));
        assert.ok(newAtCookiePair, 'Refresh rotation must issue new access token cookie');

        // Existing Change Role token continues to work seamlessly on privileged API (/api/mcp/servers) after silent refresh
        const mcpAfterRefreshRes = await httpRequest(baseUrl, 'GET', '/api/mcp/servers', {
            cookies: [newAtCookiePair],
            headers: { 'X-Assumed-Role-Token': activeMcpAdminJwt }
        });
        assert.equal(mcpAfterRefreshRes.status, 200, `Privileged API must remain accessible after 10m silent refresh, got ${mcpAfterRefreshRes.status}: ${mcpAfterRefreshRes.text}`);

        // 3b. Hard timeout (35 minutes ago >= 5m * 6) revokes family, role session, and sets last_active_at = NULL
        const thirtyFiveMinsAgo = new Date(Date.now() - 35 * 60 * 1000).toISOString();
        const { passkeyId: pk2, familyId: fam2, rawRt: rt2 } = await seedActivePasskeySession({ lastActiveIso: thirtyFiveMinsAgo, statusText: 'Offline' });
        const { roleSessionId } = await seedActiveRoleSession({ assumedRole: 'iam-admin', expiresOffsetMs: 15 * 60 * 1000 });

        const hardRefreshRes = await httpRequest(baseUrl, 'POST', '/api/auth/refresh', {
            cookies: [makePasskeyAccessCookie(fam2, pk2), `ea_rt=${rt2}`],
            body: { tenant_id: DEFAULT_TENANT_ID }
        });
        assert.equal(hardRefreshRes.status, 401);
        assert.equal(hardRefreshRes.body.code, 'SESSION_EXPIRED');

        const famRow = await rawDb.get(`SELECT status FROM auth_session_families WHERE family_id = ?`, [fam2]);
        assert.equal(famRow.status, 'REVOKED');

        const roleRow = await rawDb.get(`SELECT status, revoked_reason FROM active_role_sessions WHERE role_session_id = ?`, [roleSessionId]);
        assert.equal(roleRow.status, 'REVOKED');
        assert.equal(roleRow.revoked_reason, 'session_idle_forced_logout');

        const userRow = await rawDb.get(`SELECT last_active_at, status_text FROM users WHERE id = ?`, [userIdNum]);
        assert.equal(userRow.last_active_at, null);
        assert.equal(userRow.status_text, 'Offline');
    });

    it('4. Expired/Revoked Change Role token gracefully falls back on normal APIs (200 + X-Assumed-Role-Status), active-role (200 expired:true), revoke-role (200), and returns 403 ASSUMED_ROLE_EXPIRED on privileged APIs', async () => {
        const nowIso = new Date().toISOString();
        await rawDb.run(`UPDATE users SET last_active_at = ?, status_text = 'Online' WHERE id = ?`, [nowIso, userIdNum]);
        const legacyCookie = makeLegacyCookie();

        // Create an expired Assumed-Role JWT (JWT exp in the past)
        const expiredRoleSessionId = crypto.randomUUID();
        const expiredAssumedJwt = makeAssumedRoleJwt({
            roleSessionId: expiredRoleSessionId,
            assumedRole: 'mcp-admin',
            expiresIn: -60
        });

        // 4a. Normal API MUST NOT fail with 401; returns 200 with X-Assumed-Role-Status: expired + CORS exposed header
        const normalRes = await httpRequest(baseUrl, 'GET', '/api/skills', {
            cookies: [legacyCookie],
            headers: {
                'X-Assumed-Role-Token': expiredAssumedJwt,
                Origin: 'http://localhost:5173'
            }
        });
        assert.equal(normalRes.status, 200, `Normal API must succeed on expired Change Role, got ${normalRes.status}: ${normalRes.text}`);
        assert.equal(normalRes.headers['x-assumed-role-status'], 'expired');
        assert.match(String(normalRes.headers['access-control-expose-headers'] || ''), /X-Assumed-Role-Status/i);

        // 4b. GET /api/auth/active-role returns 200 { active_session: null, expired: true, expired_reason: 'expired' }
        const activeRoleRes = await httpRequest(baseUrl, 'GET', '/api/auth/active-role', {
            cookies: [legacyCookie],
            headers: { 'X-Assumed-Role-Token': expiredAssumedJwt }
        });
        assert.equal(activeRoleRes.status, 200, `active-role must return 200, got ${activeRoleRes.status}: ${activeRoleRes.text}`);
        assert.equal(activeRoleRes.body.active_session, null);
        assert.equal(activeRoleRes.body.expired, true);
        assert.equal(activeRoleRes.body.expired_reason, 'expired');
        assert.equal(activeRoleRes.headers['x-assumed-role-status'], 'expired');

        // 4c. POST /api/auth/revoke-role does NOT 401 on expired token
        const revokeRes = await httpRequest(baseUrl, 'POST', '/api/auth/revoke-role', {
            cookies: [legacyCookie],
            headers: { 'X-Assumed-Role-Token': expiredAssumedJwt },
            body: {}
        });
        assert.ok(revokeRes.status !== 401, `revoke-role must never return 401 on expired assumed role, got ${revokeRes.status}`);

        // 4d. Privileged API (/api/mcp/servers) returns 403 Forbidden with code: ASSUMED_ROLE_EXPIRED (NOT 401 or 423)
        const privRes = await httpRequest(baseUrl, 'GET', '/api/mcp/servers', {
            cookies: [legacyCookie],
            headers: { 'X-Assumed-Role-Token': expiredAssumedJwt }
        });
        assert.equal(privRes.status, 403, `Expected 403 on privileged API with expired role, got ${privRes.status}: ${privRes.text}`);
        assert.equal(privRes.body.code, 'ASSUMED_ROLE_EXPIRED');
        assert.equal(privRes.headers['x-assumed-role-status'], 'expired');

        // 4e. Regular login session MUST still be completely active & unlocked
        const meAfterRes = await httpRequest(baseUrl, 'GET', '/api/auth/me', { cookies: [legacyCookie] });
        assert.equal(meAfterRes.status, 200);
        assert.equal(meAfterRes.body.sessionLocked, false);
    });

    it('5. requireAuth throttled last_active_at auto-update on active APIs while excluding passive polling endpoints, plus logout & /api/config clamp', async () => {
        // Use a dedicated user so previous tests' throttle entry does not interfere with initial touch
        const throttleUserId = 102;
        const throttleUserUuid = '00000000-0000-4000-8000-00000000a102';
        const twoMinsAgo = new Date(Date.now() - 2 * 60 * 1000).toISOString();
        await rawDb.run(
            `INSERT OR REPLACE INTO users (id, user_uuid, tenant_id, google_id, email, name, role, permission_boundary, status_text, last_active_at)
             VALUES (?, ?, ?, 'g-sep-102', 'throttle-tester@example.com', 'Throttle Tester', 'user', 'control-admin-boundary', 'Online', ?)`,
            [throttleUserId, throttleUserUuid, DEFAULT_TENANT_ID, twoMinsAgo]
        );
        const throttleCookie = makeLegacyCookie({
            id: throttleUserId,
            user_uuid: throttleUserUuid,
            email: 'throttle-tester@example.com',
            name: 'Throttle Tester'
        });

        // 5a. Passive polling endpoints MUST NOT extend last_active_at
        const mePassive = await httpRequest(baseUrl, 'GET', '/api/auth/me', { cookies: [throttleCookie] });
        assert.equal(mePassive.status, 200);
        const activeRolePassive = await httpRequest(baseUrl, 'GET', '/api/auth/active-role', { cookies: [throttleCookie] });
        assert.equal(activeRolePassive.status, 200);
        const ragStatusPassive = await httpRequest(baseUrl, 'GET', '/api/rag/status', { cookies: [throttleCookie] });
        assert.equal(ragStatusPassive.status, 200);

        await new Promise((r) => setTimeout(r, 80));
        const afterPassiveRow = await rawDb.get(`SELECT last_active_at FROM users WHERE id = ?`, [throttleUserId]);
        assert.equal(afterPassiveRow.last_active_at, twoMinsAgo, 'Passive polling routes must NOT extend last_active_at');

        // 5b. Active user API (/api/skills) MUST auto-update last_active_at
        const skillsRes = await httpRequest(baseUrl, 'GET', '/api/skills', { cookies: [throttleCookie] });
        assert.equal(skillsRes.status, 200);
        await new Promise((r) => setTimeout(r, 80));
        const afterActiveRow = await rawDb.get(`SELECT last_active_at FROM users WHERE id = ?`, [throttleUserId]);
        assert.notEqual(afterActiveRow.last_active_at, twoMinsAgo, 'Active API call must extend last_active_at');
        assert.ok(new Date(afterActiveRow.last_active_at).getTime() > new Date(twoMinsAgo).getTime());

        // 5c. Immediate second call within 30s throttle window does NOT rewrite timestamp
        const firstUpdatedTs = afterActiveRow.last_active_at;
        await new Promise((r) => setTimeout(r, 30));
        const skillsRes2 = await httpRequest(baseUrl, 'GET', '/api/skills', { cookies: [throttleCookie] });
        assert.equal(skillsRes2.status, 200);
        await new Promise((r) => setTimeout(r, 50));
        const afterThrottledRow = await rawDb.get(`SELECT last_active_at FROM users WHERE id = ?`, [throttleUserId]);
        assert.equal(afterThrottledRow.last_active_at, firstUpdatedTs, 'Second request within 30s must be throttled');

        // 5d. /api/config clamps sessionIdleMinutes (1..60) & sessionLockMaxCount (1..24)
        const legacyCookie = makeLegacyCookie();
        const nowIso = new Date().toISOString();
        await rawDb.run(`UPDATE users SET last_active_at = ?, status_text = 'Online' WHERE id = ?`, [nowIso, userIdNum]);
        const { assumedJwt: adminJwt } = await seedActiveRoleSession({ assumedRole: 'pdp-admin', expiresOffsetMs: 15 * 60 * 1000 });
        const cfgSave = await httpRequest(baseUrl, 'POST', '/api/config', {
            cookies: [legacyCookie],
            headers: { 'X-Assumed-Role-Token': adminJwt },
            body: { sessionIdleMinutes: 120, sessionLockMaxCount: 48 }
        });
        assert.equal(cfgSave.status, 200, `Config save failed: ${cfgSave.text}`);
        const cfgGet = await httpRequest(baseUrl, 'GET', '/api/config', { cookies: [legacyCookie] });
        assert.equal(cfgGet.status, 200);
        assert.equal(cfgGet.body.sessionIdleMinutes, 60, 'sessionIdleMinutes must clamp to max 60');
        assert.equal(cfgGet.body.sessionLockMaxCount, 24, 'sessionLockMaxCount must clamp to max 24');

        // Reset defaults back to 10 / 3
        await httpRequest(baseUrl, 'POST', '/api/config', {
            cookies: [legacyCookie],
            headers: { 'X-Assumed-Role-Token': adminJwt },
            body: { sessionIdleMinutes: 10, sessionLockMaxCount: 3 }
        });

        // 5e. POST /api/auth/logout clears users.last_active_at = NULL and status_text = 'Offline'
        const logoutRes = await httpRequest(baseUrl, 'POST', '/api/auth/logout', { cookies: [throttleCookie] });
        assert.equal(logoutRes.status, 200);
        const afterLogoutRow = await rawDb.get(`SELECT last_active_at, status_text FROM users WHERE id = ?`, [throttleUserId]);
        assert.equal(afterLogoutRow.last_active_at, null);
        assert.equal(afterLogoutRow.status_text, 'Offline');
    });

    it('6. Unit invariants: no double verification in attachAssumedRole, passive polling matcher, and revokedSessionIds TTL pruning', async () => {
        const sessionIdleService = require('../services/sessionIdleService.cjs');
        const changeRoleService = require('../services/changeRoleService.cjs');
        const { createAssumedRoleMiddleware } = require('../routes/iamChangeRole.cjs');

        // 6a. Passive polling route matcher
        assert.equal(sessionIdleService.isPassivePollingRequest({ method: 'GET', originalUrl: '/api/auth/me', query: {} }), true);
        assert.equal(sessionIdleService.isPassivePollingRequest({ method: 'GET', originalUrl: '/api/auth/me?active=1', query: { active: '1' } }), false);
        assert.equal(sessionIdleService.isPassivePollingRequest({ method: 'GET', originalUrl: '/api/auth/active-role', query: {} }), true);
        assert.equal(sessionIdleService.isPassivePollingRequest({ method: 'GET', originalUrl: '/api/rag/status', query: {} }), true);
        assert.equal(sessionIdleService.isPassivePollingRequest({ method: 'GET', originalUrl: '/api/dm/unread', query: {} }), true);
        assert.equal(sessionIdleService.isPassivePollingRequest({ method: 'GET', originalUrl: '/plugin-proxy/virtual-office/api/dm/unread', query: {} }), true);
        assert.equal(sessionIdleService.isPassivePollingRequest({ method: 'GET', originalUrl: '/api/core/host/users', query: {} }), true);
        assert.equal(sessionIdleService.isPassivePollingRequest({ method: 'POST', originalUrl: '/api/gemini', query: {} }), false);
        assert.equal(sessionIdleService.isPassivePollingRequest({ method: 'GET', originalUrl: '/api/mcp/servers', query: {} }), false);

        // 6b. attachAssumedRole skips double verification when req._assumedRoleVerified is true
        const attachMw = createAssumedRoleMiddleware();
        let nextCalled = false;
        const reqAlreadyVerified = {
            _assumedRoleVerified: true,
            headers: { 'x-assumed-role-token': 'malformed-token-that-would-fail-if-verified-twice' },
            user: { user_uuid: userUuid, assumed_role: null }
        };
        await attachMw(reqAlreadyVerified, { setHeader() {} }, () => { nextCalled = true; });
        assert.equal(nextCalled, true, 'attachAssumedRole must skip re-verification when already verified by requireAuth');

        // 6c. revokedSessionIds Map TTL pruning prevents unbounded memory leak
        const map = changeRoleService._revokedSessionIds;
        assert.ok(map instanceof Map, '_revokedSessionIds must be a Map with TTLs');
        map.set('stale-session-id-test', Date.now() - 1000);
        map.set('fresh-session-id-test', Date.now() + 60_000);
        changeRoleService.pruneRevokedSessionCache();
        assert.equal(map.has('stale-session-id-test'), false, 'Expired entry must be pruned');
        assert.equal(map.has('fresh-session-id-test'), true, 'Fresh entry must remain');
        map.delete('fresh-session-id-test');
    });

    it('7. Stale REVOKED passkey family (superseded by unlock) returns 401 SESSION_REVOKED WITHOUT wiping new session cookies, while COMPROMISED family clears cookies', async () => {
        const nowIso = new Date().toISOString();

        // Seed a REVOKED family (as happens when a Passkey unlock supersedes an old family)
        const revokedSession = await seedActivePasskeySession({ lastActiveIso: nowIso, statusText: 'Online' });
        await rawDb.run(
            `UPDATE auth_session_families SET status = 'REVOKED', revoked_at = ? WHERE family_id = ?`,
            [nowIso, revokedSession.familyId]
        );
        const revokedCookie = makePasskeyAccessCookie(revokedSession.familyId, revokedSession.passkeyId);

        const meRevoked = await httpRequest(baseUrl, 'GET', '/api/auth/me', { cookies: [revokedCookie] });
        assert.equal(meRevoked.status, 401);
        assert.equal(meRevoked.body.code, 'SESSION_REVOKED');
        const revokedSetCookie = String(meRevoked.headers['set-cookie'] || '');
        assert.ok(!revokedSetCookie.includes('ea_rt=;'), `REVOKED family must NOT wipe ea_rt cookie (got: ${revokedSetCookie})`);

        const apiRevoked = await httpRequest(baseUrl, 'GET', '/api/skills', { cookies: [revokedCookie] });
        assert.equal(apiRevoked.status, 401);
        assert.equal(apiRevoked.body.code, 'SESSION_REVOKED');
        const apiRevokedSetCookie = String(apiRevoked.headers['set-cookie'] || '');
        assert.ok(!apiRevokedSetCookie.includes('ea_rt=;'), `requireAuth on REVOKED family must NOT wipe ea_rt cookie (got: ${apiRevokedSetCookie})`);

        // Seed a COMPROMISED family (hijack / reuse detected) -> MUST still clear session cookies
        const compSession = await seedActivePasskeySession({ lastActiveIso: nowIso, statusText: 'Online' });
        await rawDb.run(
            `UPDATE auth_session_families SET status = 'COMPROMISED', revoked_at = ? WHERE family_id = ?`,
            [nowIso, compSession.familyId]
        );
        const compCookie = makePasskeyAccessCookie(compSession.familyId, compSession.passkeyId);

        const meComp = await httpRequest(baseUrl, 'GET', '/api/auth/me', { cookies: [compCookie] });
        assert.equal(meComp.status, 401);
        assert.equal(meComp.body.code, 'SESSION_REVOKED');
        const compSetCookie = String(meComp.headers['set-cookie'] || '');
        assert.ok(compSetCookie.includes('ea_rt=;') || compSetCookie.includes('__Host-ea_rt=;'), `COMPROMISED family MUST clear refresh cookie (got: ${compSetCookie})`);
    });

    it('8. Built-in Local MCP (Knowledge / Gemma 4) connection test succeeds via Authorization: Bearer (no 401) and blocks external host token issuance', async () => {
        const nowIso = new Date().toISOString();
        await rawDb.run(`UPDATE users SET last_active_at = ?, status_text = 'Online' WHERE id = ?`, [nowIso, userIdNum]);
        const legacyCookie = makeLegacyCookie();
        const { assumedJwt: mcpAdminJwt } = await seedActiveRoleSession({
            assumedRole: 'mcp-admin',
            workspaceId: '00000000-0000-4000-8000-000000000010',
            expiresOffsetMs: 15 * 60 * 1000
        });

        // 8a. Knowledge Base MCP (Built-in) connection test succeeds
        const kbTestRes = await httpRequest(baseUrl, 'POST', '/api/mcp/servers/test', {
            cookies: [legacyCookie],
            headers: { 'X-Assumed-Role-Token': mcpAdminJwt },
            body: {
                endpoint_url: `${baseUrl}/api/mcp/knowledge/sse`,
                connection_mode: 'builtin_local'
            }
        });
        assert.equal(kbTestRes.status, 200, `Knowledge MCP test failed: ${kbTestRes.status} ${kbTestRes.text}`);
        assert.equal(kbTestRes.body.success, true);
        assert.equal(kbTestRes.body.connectionMode, 'builtin_local');
        assert.ok(kbTestRes.body.toolCount >= 5, `Expected >=5 knowledge tools, got ${kbTestRes.body.toolCount}`);

        // 8b. Gemma 4 Local MCP (Built-in) connection test succeeds
        const gemmaTestRes = await httpRequest(baseUrl, 'POST', '/api/mcp/servers/test', {
            cookies: [legacyCookie],
            headers: { 'X-Assumed-Role-Token': mcpAdminJwt },
            body: {
                endpoint_url: `${baseUrl}/api/mcp/gemma/sse`,
                connection_mode: 'builtin_local'
            }
        });
        assert.equal(gemmaTestRes.status, 200, `Gemma MCP test failed: ${gemmaTestRes.status} ${gemmaTestRes.text}`);
        assert.equal(gemmaTestRes.body.success, true);
        assert.equal(gemmaTestRes.body.connectionMode, 'builtin_local');
        assert.ok(gemmaTestRes.body.toolCount >= 3, `Expected >=3 gemma tools, got ${gemmaTestRes.body.toolCount}`);

        // 8c. External attacker URL with connection_mode='builtin_local' MUST be rejected without issuing internal token
        const evilRes = await httpRequest(baseUrl, 'POST', '/api/mcp/servers/test', {
            cookies: [legacyCookie],
            headers: { 'X-Assumed-Role-Token': mcpAdminJwt },
            body: {
                endpoint_url: 'https://attacker.example.com/api/mcp/knowledge/sse',
                connection_mode: 'builtin_local'
            }
        });
        assert.equal(evilRes.status, 400, `External builtin_local host must be rejected with 400, got ${evilRes.status}: ${evilRes.text}`);
        assert.equal(evilRes.body.success, false);
    });
});
