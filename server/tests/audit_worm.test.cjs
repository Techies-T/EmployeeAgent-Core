'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const express = require('express');
const sqlite3 = require('sqlite3');

const auditService = require('../services/auditService.cjs');
const { createAuditRouter } = require('../routes/audit.cjs');

const TENANT_ID = '019392a0-0000-7000-8000-000000000001';
const WS_A = '019392a0-0000-7000-8000-0000000000aa';
const WS_B = '019392a0-0000-7000-8000-0000000000bb';
const ACTOR_MCP = '019392a0-0000-7000-8000-000000000111';
const ACTOR_KNOW = '019392a0-0000-7000-8000-000000000222';
const ACTOR_AUDIT = '019392a0-0000-7000-8000-000000000333';

function dbRun(db, sql, params = []) {
    return new Promise((resolve, reject) => {
        db.run(sql, params, function (err) {
            if (err) return reject(err);
            resolve({ changes: this.changes });
        });
    });
}

function dbAll(db, sql, params = []) {
    return new Promise((resolve, reject) => {
        db.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows || [])));
    });
}

/**
 * In-process Express request dispatcher (no TCP socket required).
 */
function createTestClient(sqliteDb, userRef) {
    const app = express();
    app.use((req, _res, next) => {
        req.user = userRef.current;
        next();
    });
    app.use('/api/audit', createAuditRouter({ sqliteDb }));

    function request(method, urlPath, bodyObj = null) {
        return new Promise((resolve, reject) => {
            const req = new EventEmitter();
            req.method = method.toUpperCase();
            req.url = urlPath;
            req.originalUrl = urlPath;
            req.headers = { 'content-type': 'application/json', 'user-agent': 'audit-worm-test/1.0' };
            req.socket = { remoteAddress: '127.0.0.1' };
            req.connection = req.socket;
            req.body = bodyObj || {};

            const res = new EventEmitter();
            res.statusCode = 200;
            res._headers = {};
            res.setHeader = (k, v) => { res._headers[String(k).toLowerCase()] = v; };
            res.getHeader = (k) => res._headers[String(k).toLowerCase()];
            res.removeHeader = (k) => { delete res._headers[String(k).toLowerCase()]; };
            res.status = (code) => { res.statusCode = code; return res; };
            res.set = res.setHeader;
            res.header = res.setHeader;
            res.type = (t) => { res.setHeader('content-type', t); return res; };

            let finished = false;
            const finalize = (payload) => {
                if (finished) return;
                finished = true;
                const text = Buffer.isBuffer(payload) ? payload.toString('utf8') : (typeof payload === 'string' ? payload : JSON.stringify(payload));
                resolve({
                    status: res.statusCode,
                    headers: res._headers,
                    text: async () => text,
                    json: async () => JSON.parse(text)
                });
            };
            res.json = (obj) => { res.setHeader('content-type', 'application/json'); finalize(obj); return res; };
            res.send = (payload) => { finalize(payload); return res; };
            res.end = (payload = '') => { finalize(payload); return res; };

            app.handle(req, res, (err) => {
                if (err) return reject(err);
                if (!finished) {
                    res.statusCode = 404;
                    finalize({ error: 'NOT_FOUND' });
                }
            });
        });
    }

    return { request };
}

test('TC-10a/b/c: WORM constraints, hash chain, external anchor & recalculation tamper detection', async () => {
    const db = new sqlite3.Database(':memory:');
    await auditService.initSqliteAuditSchema(db);

    const userRef = {
        current: {
            tenant_id: TENANT_ID,
            user_uuid: ACTOR_AUDIT,
            assumed_role: 'audit-admin',
            operation_mode: 'enterprise_strict'
        }
    };
    const { request } = createTestClient(db, userRef);

    try {
        // Seed 3 chained events
        await auditService.appendAuditEvent({
            tenant_id: TENANT_ID, workspace_id: WS_A, actor_id: ACTOR_MCP,
            assumed_role: 'mcp-admin', domain: 'mcp', resource_type: 'mcp_server',
            action: 'mcp:server_update', decision: 'ALLOW',
            diff_after: {
                client_secret: 'super-secret-value',
                credential_id: 'raw-webauthn-cred-001',
                token: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig123',
                formula: '=CMD|\' /C calc\'!A0'
            }
        }, { sqliteDb: db });

        await auditService.appendAuditEvent({
            tenant_id: TENANT_ID, workspace_id: WS_A, actor_id: ACTOR_AUDIT,
            assumed_role: 'audit-admin', domain: 'auth', resource_type: 'passkey',
            action: 'auth:passkey_clone_detected', decision: 'DENY',
            diff_after: { stored_sign_count: 10, received_sign_count: 5 }
        }, { sqliteDb: db });

        await auditService.appendAuditEvent({
            tenant_id: TENANT_ID, workspace_id: WS_B, actor_id: ACTOR_KNOW,
            assumed_role: 'knowledge-admin', domain: 'knowledge', resource_type: 'knowledge_source',
            action: 'knowledge:update', decision: 'ALLOW',
            diff_after: { title: 'Security Runbook' }
        }, { sqliteDb: db });

        // Create signed external WORM anchor at seq=3
        const anchor = await auditService.createAnchorCheckpoint({ tenantId: TENANT_ID, sqliteDb: db });
        assert.equal(anchor.tenant_seq, 3);
        assert.equal(auditService.verifyAnchorSignature(anchor), true);

        // Verify VERIFIED via API
        const verifyRes = await request('POST', '/api/audit/verify', {});
        assert.equal(verifyRes.status, 200);
        const verifyBody = await verifyRes.json();
        assert.equal(verifyBody.status, 'VERIFIED');
        assert.equal(verifyBody.anchor_verified, true);
        assert.equal(verifyBody.anchor_seq, 3);

        // TC-10a: API rejects PUT / PATCH / DELETE even for audit-admin
        for (const method of ['PUT', 'PATCH', 'DELETE']) {
            const r = await request(method, '/api/audit/logs/1');
            assert.equal(r.status, 405, `Expected 405 for ${method}`);
            const body = await r.json();
            assert.equal(body.error, 'WORM_VIOLATION');
        }

        // TC-10b: Direct SQL UPDATE and DELETE blocked by WORM triggers
        await assert.rejects(
            () => dbRun(db, `UPDATE audit_logs SET reason = 'mutated' WHERE tenant_seq = 1`),
            /WORM violation/
        );
        await assert.rejects(
            () => dbRun(db, `DELETE FROM audit_logs WHERE tenant_seq = 1`),
            /WORM violation/
        );

        // Masking & CSV formula injection defense check via /export
        const csvRes = await request('GET', '/api/audit/export?format=csv');
        assert.equal(csvRes.status, 200);
        const csvText = await csvRes.text();
        assert.equal(csvText.includes('super-secret-value'), false);
        assert.equal(csvText.includes('raw-webauthn-cred-001'), false);
        assert.equal(csvText.includes('eyJhbGciOiJIUzI1NiJ9'), false);

        // W12 summary check
        const sumRes = await request('GET', '/api/audit/summary?period=24h');
        assert.equal(sumRes.status, 200);
        const sumBody = await sumRes.json();
        assert.equal(sumBody.w12_alerts.passkey_clone_detected, 1);

        // TC-10c (1): Single-row physical tamper -> INTEGRITY_HASH_MISMATCH
        await dbRun(db, `DROP TRIGGER trg_audit_logs_no_update`);
        await dbRun(db, `UPDATE audit_logs SET reason = 'evil_edit' WHERE tenant_seq = 1`);
        const tamper1 = await auditService.verifyAuditChain({ tenantId: TENANT_ID, sqliteDb: db, requireAnchor: true });
        assert.equal(tamper1.status, 'TAMPERED');
        assert.equal(tamper1.first_mismatch.reason, 'INTEGRITY_HASH_MISMATCH');
        assert.equal(tamper1.first_mismatch.tenant_seq, 1);

        // TC-10c (2): Full chain recalculation by compromised DB superuser -> detected by external anchor (ANCHOR_MISMATCH)
        const allRows = await dbAll(db, `SELECT * FROM audit_logs WHERE tenant_id = ? ORDER BY tenant_seq ASC`, [TENANT_ID]);
        let prev = auditService.computeGenesisHash(TENANT_ID);
        for (const row of allRows) {
            const newHash = auditService.computeIntegrityHash({ ...row, prev_hash: prev }, prev);
            await dbRun(db, `UPDATE audit_logs SET prev_hash = ?, integrity_hash = ? WHERE event_id = ?`, [prev, newHash, row.event_id]);
            prev = newHash;
        }
        await dbRun(db, `UPDATE audit_tenant_chains SET last_hash = ? WHERE tenant_id = ?`, [prev, TENANT_ID]);

        const tamper2 = await auditService.verifyAuditChain({ tenantId: TENANT_ID, sqliteDb: db, requireAnchor: true });
        assert.equal(tamper2.status, 'TAMPERED');
        assert.equal(tamper2.first_mismatch.reason, 'ANCHOR_MISMATCH');

        // TC-10c (3): Tail truncation below anchor_seq -> TRUNCATED
        await dbRun(db, `DROP TRIGGER trg_audit_logs_no_delete`);
        await dbRun(db, `DELETE FROM audit_logs WHERE tenant_seq >= 3`);
        const tamper3 = await auditService.verifyAuditChain({ tenantId: TENANT_ID, sqliteDb: db, requireAnchor: true });
        assert.equal(tamper3.status, 'TAMPERED');
        assert.equal(tamper3.first_mismatch.reason, 'TRUNCATED');

        // TC-10c (4): Stale anchor -> ANCHOR_STALE
        const staleAnchor = { ...anchor, anchored_at: '2020-01-01T00:00:00.000000Z' };
        const tamper4 = await auditService.verifyAuditChain({
            tenantId: TENANT_ID, sqliteDb: db, anchor: staleAnchor,
            anchorVerifier: () => true, maxAnchorAgeMs: 30 * 60 * 1000
        });
        assert.equal(tamper4.status, 'TAMPERED');
        assert.equal(tamper4.first_mismatch.reason, 'ANCHOR_STALE');
    } finally {
        db.close();
    }
});

test('Red Team IDOR: Role-based & workspace-based audit log scope isolation', async () => {
    const db = new sqlite3.Database(':memory:');
    await auditService.initSqliteAuditSchema(db);

    const userRef = { current: null };
    const { request } = createTestClient(db, userRef);

    try {
        const traceWsA = 'trace-ws-a-001';
        const traceWsB = 'trace-ws-b-002';

        // 1. wsA mcp event (visible to mcp-admin in wsA)
        await auditService.appendAuditEvent({
            tenant_id: TENANT_ID, workspace_id: WS_A, actor_id: ACTOR_MCP,
            assumed_role: 'mcp-admin', domain: 'mcp', resource_type: 'mcp_server',
            action: 'mcp:tool_invoke', decision: 'ALLOW', trace_id: traceWsA
        }, { sqliteDb: db });

        // 2. wsA mcp jit:request by ANOTHER actor (must NOT leak to ACTOR_MCP)
        await auditService.appendAuditEvent({
            tenant_id: TENANT_ID, workspace_id: WS_A, actor_id: ACTOR_KNOW,
            assumed_role: 'mcp-admin', domain: 'mcp', resource_type: 'jit_lease',
            action: 'jit:request', decision: 'ALLOW', trace_id: 'trace-other-jit'
        }, { sqliteDb: db });

        // 3. wsA own role:assume by ACTOR_MCP (visible to ACTOR_MCP)
        await auditService.appendAuditEvent({
            tenant_id: TENANT_ID, workspace_id: WS_A, actor_id: ACTOR_MCP,
            assumed_role: 'mcp-admin', domain: 'auth', resource_type: 'role_session',
            action: 'role:assume', decision: 'ALLOW', trace_id: traceWsA
        }, { sqliteDb: db });

        // 4. wsB mcp event (horizontal IDOR target - must NOT leak to wsA mcp-admin)
        await auditService.appendAuditEvent({
            tenant_id: TENANT_ID, workspace_id: WS_B, actor_id: ACTOR_KNOW,
            assumed_role: 'mcp-admin', domain: 'mcp', resource_type: 'mcp_server',
            action: 'mcp:tool_invoke', decision: 'ALLOW', trace_id: traceWsB
        }, { sqliteDb: db });

        // 5. wsB knowledge event (vertical/domain IDOR target)
        await auditService.appendAuditEvent({
            tenant_id: TENANT_ID, workspace_id: WS_B, actor_id: ACTOR_KNOW,
            assumed_role: 'knowledge-admin', domain: 'knowledge', resource_type: 'knowledge_source',
            action: 'knowledge:view', decision: 'ALLOW', trace_id: traceWsB
        }, { sqliteDb: db });

        // Case A: Unswitched regular user -> 403 on all endpoints
        userRef.current = { tenant_id: TENANT_ID, workspace_id: WS_A, user_uuid: ACTOR_MCP, assumed_role: null };
        assert.equal((await request('GET', '/api/audit/logs')).status, 403);
        assert.equal((await request('GET', '/api/audit/summary')).status, 403);
        assert.equal((await request('POST', '/api/audit/verify')).status, 403);

        // Case B: mcp-admin in WS_A
        userRef.current = { tenant_id: TENANT_ID, workspace_id: WS_A, user_uuid: ACTOR_MCP, assumed_role: 'mcp-admin' };

        // Normal query returns ONLY wsA mcp tool_invoke + own role:assume (2 rows; other user's jit:request and wsB/knowledge excluded)
        const mcpLogsRes = await request('GET', '/api/audit/logs');
        assert.equal(mcpLogsRes.status, 200);
        const mcpLogs = await mcpLogsRes.json();
        assert.equal(mcpLogs.count, 2);
        assert.equal(mcpLogs.logs.some((l) => l.domain === 'knowledge'), false);
        assert.equal(mcpLogs.logs.some((l) => l.workspace_id === WS_B), false);
        assert.equal(mcpLogs.logs.some((l) => l.action === 'jit:request' && l.actor_id !== ACTOR_MCP), false);

        // Explicit cross-domain / cross-workspace / cross-trace IDOR attempts -> 403 Forbidden
        assert.equal((await request('GET', '/api/audit/logs?domain=knowledge')).status, 403);
        assert.equal((await request('GET', '/api/audit/logs?domain=iam')).status, 403);
        assert.equal((await request('GET', `/api/audit/logs?workspace_id=${WS_B}`)).status, 403);
        assert.equal((await request('GET', `/api/audit/traces/${traceWsB}`)).status, 403);
        assert.equal((await request('POST', '/api/audit/verify')).status, 403);
        assert.equal((await request('GET', '/api/audit/export')).status, 403);

        // Own trace is accessible
        const ownTraceRes = await request('GET', `/api/audit/traces/${traceWsA}`);
        assert.equal(ownTraceRes.status, 200);
        assert.equal((await ownTraceRes.json()).count, 2);

        // Case C: knowledge-admin in WS_B sees only WS_B knowledge
        userRef.current = { tenant_id: TENANT_ID, workspace_id: WS_B, user_uuid: ACTOR_KNOW, assumed_role: 'knowledge-admin' };
        const knowRes = await request('GET', '/api/audit/logs');
        assert.equal(knowRes.status, 200);
        const knowLogs = await knowRes.json();
        assert.equal(knowLogs.logs.every((l) => l.domain === 'knowledge' || (l.actor_id === ACTOR_KNOW && (l.action.startsWith('role:') || l.action.startsWith('jit:')))), true);
        assert.equal((await request('GET', '/api/audit/logs?domain=mcp')).status, 403);

        // Case D: AUD-m6 / AUD-m8 / AUD-m11 / M-26 hardening checks
        userRef.current = { tenant_id: TENANT_ID, workspace_id: WS_A, user_uuid: ACTOR_AUDIT, assumed_role: 'audit-admin' };
        assert.equal((await request('POST', '/api/audit/verify', { from_seq: -5 })).status, 400);
        assert.equal((await request('POST', '/api/audit/verify', { from_seq: 10, to_seq: 2 })).status, 400);

        // NUL-byte stripping, lone surrogate (\ud800) toWellFormed, substring masking, PII masking, and IP validation
        await auditService.appendAuditEvent({
            tenant_id: TENANT_ID, workspace_id: WS_A, actor_id: ACTOR_AUDIT,
            assumed_role: 'audit-admin', domain: 'auth', resource_type: 'passkey',
            action: 'auth:recovery_token_issued', decision: 'ALLOW',
            ip_address: 'evil-spoofed-ip',
            user_agent: 'bad-ua-\ud800-test',
            reason: 'Contact alice@example.com\u0000\ud800 urgently',
            diff_after: { dbPassword: 'p1', customSecretKey: 's1', oob_verification_ticket: 'TICKET-999', badSurrogate: 'x\ud800y' }
        }, { sqliteDb: db });

        const latestRes = await request('GET', '/api/audit/logs?limit=1');
        const latestLog = (await latestRes.json()).logs[0];
        assert.equal(latestLog.ip_address, '127.0.0.1');
        assert.equal(latestLog.reason.includes('\u0000'), false);
        assert.equal(latestLog.reason.includes('\ud800'), false);
        assert.equal(latestLog.user_agent.includes('\ud800'), false);
        assert.equal(latestLog.diff_after.badSurrogate.includes('\ud800'), false);
        assert.equal(latestLog.reason.includes('alice@example.com'), false);
        assert.equal(latestLog.diff_after.dbPassword, '[REDACTED]');
        assert.equal(latestLog.diff_after.customSecretKey, '[REDACTED]');
        assert.equal(latestLog.diff_after.oob_verification_ticket.startsWith('sha256:'), true);
    } finally {
        db.close();
    }
});

test('PG16 Integration: snake_case GUC, anchor WORM & ea_app_role INSERT denial (skips if PG16 offline)', async (t) => {
    const { isPostgresTestAvailable, setupPostgresTestEnv } = require('./helpers/testDb.cjs');
    const available = await isPostgresTestAvailable();
    if (!available) {
        t.skip('PostgreSQL 16 test container (localhost:55432) is not running');
        return;
    }

    const pgEnv = await setupPostgresTestEnv();
    try {
        const tenantId = auditService.DEFAULT_TENANT_ID;
        const actorId = ACTOR_AUDIT;

        // 1a. Append via ea_app_role using snake_case GUC -> audit_append(JSONB) (separate tx so COMMIT persists)
        await pgEnv.withRoleContext('ea_app_role', {
            tenant_id: tenantId,
            actor_id: actorId,
            assumed_role: 'audit-admin'
        }, async (client) => {
            await auditService.appendAuditEvent({
                tenant_id: tenantId,
                actor_id: actorId,
                assumed_role: 'audit-admin',
                domain: 'audit',
                resource_type: 'audit_log',
                action: 'audit:pg_smoke',
                decision: 'ALLOW'
            }, { pgClient: client, failClosed: true });
        });

        // 1b. M-24: ea_app_role MUST NOT be able to INSERT into audit_anchor_checkpoints (isolated tx)
        await pgEnv.withRoleContext('ea_app_role', {
            tenant_id: tenantId,
            actor_id: actorId,
            assumed_role: 'audit-admin'
        }, async (client) => {
            await assert.rejects(
                () => client.query(
                    `INSERT INTO audit_anchor_checkpoints (tenant_id, tenant_seq, head_hash, key_id, signature_b64)
                     VALUES ($1, 999999, repeat('a', 64), 'evil', 'sig')`,
                    [tenantId]
                ),
                /permission denied/i
            );
        });

        // 2. Create anchor checkpoint via ea_audit_scheduler
        await pgEnv.withRoleContext('ea_audit_scheduler', {}, async (client) => {
            const anchor = await auditService.createAnchorCheckpoint({ tenantId, pgClient: client });
            assert.ok(anchor && anchor.tenant_seq >= 1);
        });

        // 3. Verify via ea_audit_reader with snake_case GUC & requireAnchor: true -> VERIFIED
        await pgEnv.withRoleContext('ea_audit_reader', {
            tenant_id: tenantId,
            actor_id: actorId,
            assumed_role: 'audit-admin'
        }, async (client) => {
            const v = await auditService.verifyAuditChain({
                tenantId,
                pgClient: client,
                requireAnchor: true
            });
            assert.equal(v.status, 'VERIFIED');
            assert.equal(v.anchor_verified, true);
        });
    } finally {
        if (typeof pgEnv.closeAll === 'function') await pgEnv.closeAll();
        else if (typeof pgEnv.close === 'function') await pgEnv.close();
    }
});
