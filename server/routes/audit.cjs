'use strict';

const express = require('express');
const net = require('net');
const auditService = require('../services/auditService.cjs');

/**
 * M-26 / AUD-M7: Rely on Express `req.ip` (which honors configured `trust proxy`)
 * and validate with `net.isIP()` instead of blindly trusting `X-Forwarded-For`.
 */
function extractClientIp(req) {
    const candidate = req.ip || (req.socket && req.socket.remoteAddress) || '127.0.0.1';
    const cleaned = String(candidate).startsWith('::ffff:') ? String(candidate).slice(7) : String(candidate);
    return net.isIP(cleaned) ? cleaned : '127.0.0.1';
}

function buildAuthContext(req) {
    const user = req.user || {};
    const activeRole = req.activeRole || user.assumed_role || null;
    return {
        tenantId: user.tenant_id || user.tenantId || auditService.DEFAULT_TENANT_ID,
        workspaceId: user.workspace_id || user.workspaceId || null,
        actorId: user.user_uuid || user.actor_id || user.id || auditService.SYSTEM_SCHEDULER_ACTOR_ID,
        actorRole: user.actor_role || (user.role === 'system' ? 'system' : 'user'),
        assumedRole: activeRole,
        roleSessionId: user.role_session_id || user.session_id || null,
        operationMode: user.operation_mode || 'solo',
        traceId: (req.headers && typeof req.headers['x-trace-id'] === 'string' && req.headers['x-trace-id']) || auditService.generateUuidV7(),
        ipAddress: extractClientIp(req),
        userAgent: (req.headers && typeof req.headers['user-agent'] === 'string' && req.headers['user-agent']) || 'unknown'
    };
}

function validateStringQueryParams(query, allowedKeys) {
    const clean = {};
    for (const key of allowedKeys) {
        const val = query[key];
        if (val === undefined || val === null || val === '') continue;
        if (typeof val !== 'string') {
            const err = new Error(`Query parameter '${key}' must be a string.`);
            err.statusCode = 400;
            err.code = 'INVALID_QUERY_PARAM';
            throw err;
        }
        clean[key] = val;
    }
    return clean;
}

async function recordAuditDeny(authCtx, req, resourceId, reason, options = {}) {
    try {
        await auditService.appendAuditEvent({
            tenant_id: authCtx.tenantId,
            workspace_id: authCtx.workspaceId,
            actor_id: authCtx.actorId,
            actor_role: authCtx.actorRole,
            assumed_role: authCtx.assumedRole,
            role_session_id: authCtx.roleSessionId,
            operation_mode: authCtx.operationMode,
            reason,
            domain: 'audit',
            resource_type: 'audit_log',
            resource_id: resourceId || req.originalUrl || req.path,
            action: 'authz:deny',
            decision: 'DENY',
            diff_after: { method: req.method, path: req.originalUrl || req.path, query: req.query || {} },
            trace_id: authCtx.traceId,
            ip_address: authCtx.ipAddress,
            user_agent: authCtx.userAgent
        }, { ...options, failClosed: false });
    } catch (_) {
        // Supplemental DENY audit recording must not mask the 403/405 response
    }
}

function createAuditRouter(deps = {}) {
    const router = express.Router();

    // Auto-start periodic external WORM anchor scheduler in PostgreSQL runtime
    if (!deps.sqliteDb && (process.env.DB_TYPE || 'sqlite') === 'postgres' && process.env.NODE_ENV !== 'test') {
        try {
            auditService.ensureAnchorSchedulerStarted();
        } catch (err) {
            console.error('[AuditRouter] Anchor scheduler startup warning:', err.message);
        }
    }

    async function runWithDb(authCtx, poolRole, fn) {
        // M-23 / AUD-M3: Use exact snake_case GUC keys matching db_postgres.cjs ALLOWED_GUC_MAP
        const rlsCtx = {
            tenant_id: authCtx.tenantId,
            workspace_id: authCtx.workspaceId,
            actor_id: authCtx.actorId,
            assumed_role: authCtx.assumedRole
        };

        if (typeof deps.withPgRls === 'function') {
            return deps.withPgRls(poolRole, rlsCtx, (tx) => fn({ pgClient: tx.rawClient || tx }));
        }
        if (process.env.DB_TYPE === 'postgres') {
            const db = require('../db.cjs');
            if (typeof db.withRlsTransaction === 'function') {
                return db.withRlsTransaction(poolRole, rlsCtx, (tx) => fn({ pgClient: tx.rawClient || tx }));
            }
        }
        return fn({ sqliteDb: deps.sqliteDb || null });
    }

    const rejectWormMutation = async (req, res) => {
        const authCtx = buildAuthContext(req);
        await recordAuditDeny(authCtx, req, req.params.id || null, `WORM violation: ${req.method} on audit_logs is prohibited`, { sqliteDb: deps.sqliteDb });
        return res.status(405).json({
            error: 'WORM_VIOLATION',
            message: 'Audit logs are append-only (WORM). Modification and deletion are strictly prohibited.'
        });
    };

    router.put('/logs', rejectWormMutation);
    router.patch('/logs', rejectWormMutation);
    router.delete('/logs', rejectWormMutation);
    router.put('/logs/:id', rejectWormMutation);
    router.patch('/logs/:id', rejectWormMutation);
    router.delete('/logs/:id', rejectWormMutation);

    const LOG_QUERY_KEYS = ['domain', 'workspace_id', 'action', 'decision', 'actor_id', 'trace_id', 'jit_lease_id', 'from', 'to', 'limit', 'offset'];

    // 1. GET /api/audit/logs
    router.get('/logs', async (req, res) => {
        const authCtx = buildAuthContext(req);
        try {
            const filters = validateStringQueryParams(req.query || {}, LOG_QUERY_KEYS);
            const result = await runWithDb(authCtx, 'ea_audit_reader', (dbOpts) =>
                auditService.queryAuditLogs(authCtx, filters, dbOpts)
            );
            return res.json(result);
        } catch (err) {
            if (err.statusCode === 400) {
                return res.status(400).json({ error: err.code, message: err.message });
            }
            if (err instanceof auditService.AuditScopeForbiddenError) {
                await recordAuditDeny(authCtx, req, null, err.message, { sqliteDb: deps.sqliteDb });
                const code = (!authCtx.assumedRole && req.user?.assumed_role_expired) ? 'ASSUMED_ROLE_EXPIRED' : err.code;
                return res.status(403).json({ error: code, code, message: err.message });
            }
            console.error('[AuditRouter] GET /logs error:', err);
            return res.status(500).json({ error: 'AUDIT_QUERY_FAILED', message: 'Failed to query audit logs.' });
        }
    });

    // 2. GET /api/audit/summary
    router.get('/summary', async (req, res) => {
        const authCtx = buildAuthContext(req);
        try {
            const q = validateStringQueryParams(req.query || {}, ['period']);
            const period = ['24h', '7d', '30d'].includes(q.period) ? q.period : '24h';
            const summary = await runWithDb(authCtx, 'ea_audit_reader', (dbOpts) =>
                auditService.getAuditSummary(authCtx, { period }, dbOpts)
            );
            return res.json(summary);
        } catch (err) {
            if (err.statusCode === 400) {
                return res.status(400).json({ error: err.code, message: err.message });
            }
            if (err instanceof auditService.AuditScopeForbiddenError) {
                await recordAuditDeny(authCtx, req, null, err.message, { sqliteDb: deps.sqliteDb });
                const code = (!authCtx.assumedRole && req.user?.assumed_role_expired) ? 'ASSUMED_ROLE_EXPIRED' : err.code;
                return res.status(403).json({ error: code, code, message: err.message });
            }
            console.error('[AuditRouter] GET /summary error:', err);
            return res.status(500).json({ error: 'AUDIT_SUMMARY_FAILED', message: 'Failed to aggregate audit summary.' });
        }
    });

    // 3. GET /api/audit/traces/:traceId
    router.get('/traces/:traceId', async (req, res) => {
        const authCtx = buildAuthContext(req);
        try {
            const result = await runWithDb(authCtx, 'ea_audit_reader', (dbOpts) =>
                auditService.getAuditTrace(authCtx, req.params.traceId, dbOpts)
            );
            return res.json(result);
        } catch (err) {
            if (err instanceof auditService.AuditScopeForbiddenError) {
                await recordAuditDeny(authCtx, req, req.params.traceId, err.message, { sqliteDb: deps.sqliteDb });
                const code = (!authCtx.assumedRole && req.user?.assumed_role_expired) ? 'ASSUMED_ROLE_EXPIRED' : err.code;
                return res.status(403).json({ error: code, code, message: err.message });
            }
            console.error('[AuditRouter] GET /traces/:traceId error:', err);
            return res.status(500).json({ error: 'AUDIT_TRACE_FAILED', message: 'Failed to retrieve audit trace.' });
        }
    });

    // 4. POST /api/audit/verify (audit-admin / pdp-admin only)
    router.post('/verify', async (req, res) => {
        const authCtx = buildAuthContext(req);
        if (!auditService.VERIFY_EXPORT_ROLES.has(authCtx.assumedRole)) {
            const msg = 'Hash chain verification is restricted to audit-admin and pdp-admin.';
            await recordAuditDeny(authCtx, req, 'verify', msg, { sqliteDb: deps.sqliteDb });
            const code = (!authCtx.assumedRole && req.user?.assumed_role_expired) ? 'ASSUMED_ROLE_EXPIRED' : 'AUDIT_VERIFY_FORBIDDEN';
            return res.status(403).json({ error: code, code, message: msg });
        }

        try {
            const { from_seq, to_seq, require_anchor } = req.body || {};
            const parsedFrom = from_seq === undefined || from_seq === null ? 1 : Number(from_seq);
            const parsedTo = to_seq === undefined || to_seq === null ? null : Number(to_seq);
            if (!Number.isInteger(parsedFrom) || parsedFrom < 1 || (parsedTo !== null && (!Number.isInteger(parsedTo) || parsedTo < parsedFrom))) {
                return res.status(400).json({ error: 'INVALID_SEQ_RANGE', message: 'from_seq and to_seq must be valid positive integers.' });
            }

            // rv-3 N-3: In production, requireAnchor cannot be disabled by request payload
            const requireAnchor = process.env.NODE_ENV === 'production'
                ? true
                : (require_anchor !== undefined ? Boolean(require_anchor) : false);

            const verification = await runWithDb(authCtx, 'ea_audit_reader', (dbOpts) =>
                auditService.verifyAuditChain({
                    tenantId: authCtx.tenantId,
                    fromSeq: parsedFrom,
                    toSeq: parsedTo,
                    requireAnchor,
                    ...dbOpts
                })
            );

            await runWithDb(authCtx, 'ea_app_role', (dbOpts) =>
                auditService.appendAuditEvent({
                    tenant_id: authCtx.tenantId,
                    workspace_id: authCtx.workspaceId,
                    actor_id: authCtx.actorId,
                    actor_role: authCtx.actorRole,
                    assumed_role: authCtx.assumedRole,
                    role_session_id: authCtx.roleSessionId,
                    operation_mode: authCtx.operationMode,
                    domain: 'audit',
                    resource_type: 'audit_log',
                    resource_id: null,
                    action: 'audit:verify',
                    decision: verification.status === 'VERIFIED' ? 'ALLOW' : 'ERROR',
                    diff_after: {
                        status: verification.status,
                        checked_count: verification.checked_count,
                        anchor_verified: verification.anchor_verified,
                        first_mismatch: verification.first_mismatch || null
                    },
                    trace_id: authCtx.traceId,
                    ip_address: authCtx.ipAddress,
                    user_agent: authCtx.userAgent
                }, { ...dbOpts, failClosed: true })
            );

            return res.json(verification);
        } catch (err) {
            console.error('[AuditRouter] POST /verify error:', err);
            return res.status(500).json({ error: 'AUDIT_VERIFY_FAILED', message: 'Failed to verify audit hash chain.' });
        }
    });

    // 5. GET /api/audit/export (audit-admin / pdp-admin only)
    router.get('/export', async (req, res) => {
        const authCtx = buildAuthContext(req);
        try {
            const q = validateStringQueryParams(req.query || {}, [...LOG_QUERY_KEYS, 'format']);
            const format = q.format === 'csv' ? 'csv' : 'json';
            const exported = await runWithDb(authCtx, 'ea_app_role', (dbOpts) =>
                auditService.exportAuditLogs(authCtx, q, { format, ...dbOpts })
            );
            res.setHeader('Content-Type', exported.contentType);
            res.setHeader('Content-Disposition', `attachment; filename="${exported.filename}"`);
            return res.send(exported.body);
        } catch (err) {
            if (err.statusCode === 400) {
                return res.status(400).json({ error: err.code, message: err.message });
            }
            if (err instanceof auditService.AuditScopeForbiddenError) {
                await recordAuditDeny(authCtx, req, 'export', err.message, { sqliteDb: deps.sqliteDb });
                const code = (!authCtx.assumedRole && req.user?.assumed_role_expired) ? 'ASSUMED_ROLE_EXPIRED' : err.code;
                return res.status(403).json({ error: code, code, message: err.message });
            }
            console.error('[AuditRouter] GET /export error:', err);
            return res.status(500).json({ error: 'AUDIT_EXPORT_FAILED', message: 'Failed to export audit logs.' });
        }
    });

    return router;
}

const defaultRouter = createAuditRouter();
defaultRouter.createAuditRouter = createAuditRouter;

module.exports = defaultRouter;
