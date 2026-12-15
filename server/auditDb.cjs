'use strict';

const net = require('net');
const auditService = require('./services/auditService.cjs');

const isPostgres = () => (process.env.DB_TYPE || 'sqlite') === 'postgres';

// M-21 / AUD-M1: In production, prohibit SQLite audit store
if (process.env.NODE_ENV === 'production' && !isPostgres()) {
    throw new Error('FATAL: SQLite audit database is prohibited in production. Set DB_TYPE=postgres.');
}

// Lazy SQLite handle (only opened when DB_TYPE !== 'postgres')
let sqliteHandle = null;
function getSqliteHandle() {
    if (!sqliteHandle) {
        sqliteHandle = auditService.getDefaultSqliteAuditDb();
    }
    return sqliteHandle;
}

function inferDomainFromLegacyEvent(eventType = '', action = '') {
    const combined = `${eventType} ${action}`.toLowerCase();
    if (combined.includes('mcp')) return 'mcp';
    if (combined.includes('knowledge') || combined.includes('rag')) return 'knowledge';
    if (combined.includes('role') || combined.includes('iam') || combined.includes('user_')) return 'iam';
    if (combined.includes('audit')) return 'audit';
    if (combined.includes('config') || combined.includes('system') || combined.includes('breakglass')) return 'system';
    return 'auth';
}

function mapLegacyStatusToDecision(status = '') {
    const s = String(status).toLowerCase();
    if (s === 'blocked' || s === 'denied' || s === 'deny' || s === 'failure' || s === 'failed') return 'DENY';
    if (s === 'error') return 'ERROR';
    return 'ALLOW';
}

function resolveValidatedIp(req, ipAddress) {
    const raw = ipAddress || (req && (req.ip || (req.socket && req.socket.remoteAddress))) || '127.0.0.1';
    const cleaned = String(raw).startsWith('::ffff:') ? String(raw).slice(7) : String(raw);
    return net.isIP(cleaned) ? cleaned : '127.0.0.1';
}

/**
 * Legacy-compatible audit logging bridge.
 * M-21: Routes PostgreSQL deployments strictly through `audit_append(JSONB)` inside `withRlsTransaction`
 * (eliminating SQLite split-brain).
 * M-22: Defaults to `failClosed = true` so audit write failures do not silently proceed.
 */
async function logEvent({
    userId,
    userEmail,
    eventType,
    action,
    status,
    req,
    ipAddress,
    userAgent,
    details,
    tenantId,
    workspaceId,
    assumedRole,
    roleSessionId,
    jitLeaseId,
    approvedBy,
    approvalMethod,
    operationMode,
    reason,
    domain,
    resourceType,
    resourceId,
    policyVersion,
    diffBefore,
    diffAfter,
    traceId,
    pgClient = null,
    failClosed = true
}) {
    const finalIp = resolveValidatedIp(req, ipAddress);
    const finalUa = userAgent || (req && req.headers && typeof req.headers['user-agent'] === 'string' && req.headers['user-agent']) || 'unknown';

    let parsedDetails = details || null;
    if (typeof details === 'string') {
        try {
            parsedDetails = JSON.parse(details);
        } catch (_) {
            parsedDetails = { message: details };
        }
    }
    if (userEmail && parsedDetails && typeof parsedDetails === 'object' && !parsedDetails.user_email) {
        parsedDetails = { ...parsedDetails, user_email: userEmail };
    } else if (userEmail && !parsedDetails) {
        parsedDetails = { user_email: userEmail };
    }

    const reqUser = (req && req.user) || {};
    const resolvedTenantId = tenantId || reqUser.tenant_id || auditService.DEFAULT_TENANT_ID;
    const resolvedWorkspaceId = workspaceId || reqUser.workspace_id || null;
    const resolvedActorId = userId || reqUser.user_uuid || reqUser.id || auditService.SYSTEM_SCHEDULER_ACTOR_ID;
    const resolvedAssumedRole = assumedRole || reqUser.assumed_role || null;

    const eventPayload = {
        tenant_id: resolvedTenantId,
        workspace_id: resolvedWorkspaceId,
        actor_id: resolvedActorId,
        actor_role: reqUser.actor_role || (userId ? 'user' : 'system'),
        assumed_role: resolvedAssumedRole,
        role_session_id: roleSessionId || reqUser.role_session_id || null,
        jit_lease_id: jitLeaseId || null,
        approved_by: approvedBy || null,
        approval_method: approvalMethod || null,
        operation_mode: operationMode || reqUser.operation_mode || 'solo',
        reason: reason || null,
        domain: domain || inferDomainFromLegacyEvent(eventType, action),
        resource_type: resourceType || eventType || 'legacy_event',
        resource_id: resourceId || null,
        action: eventType || action || 'legacy:event',
        decision: mapLegacyStatusToDecision(status),
        policy_version: policyVersion ?? null,
        diff_before: diffBefore ?? null,
        diff_after: diffAfter !== undefined ? diffAfter : parsedDetails,
        trace_id: traceId || (req && req.headers && typeof req.headers['x-trace-id'] === 'string' && req.headers['x-trace-id']) || auditService.generateUuidV7(),
        ip_address: finalIp,
        user_agent: finalUa
    };

    if (pgClient) {
        return auditService.appendAuditEvent(eventPayload, { pgClient, failClosed });
    }

    if (isPostgres()) {
        const mainDb = require('./db.cjs');
        return mainDb.withRlsTransaction('ea_app_role', {
            tenant_id: auditService.normalizeUuidOrDeterministic(resolvedTenantId, auditService.DEFAULT_TENANT_ID),
            workspace_id: resolvedWorkspaceId ? auditService.normalizeUuidOrDeterministic(resolvedWorkspaceId) : null,
            actor_id: auditService.normalizeUuidOrDeterministic(resolvedActorId, auditService.SYSTEM_SCHEDULER_ACTOR_ID),
            assumed_role: resolvedAssumedRole
        }, (tx) => auditService.appendAuditEvent(eventPayload, { pgClient: tx.rawClient || tx, failClosed }));
    }

    const { sqliteDb, ready } = getSqliteHandle();
    await ready;
    return auditService.appendAuditEvent(eventPayload, { sqliteDb, failClosed });
}

/**
 * Scoped legacy log retrieval (supports both PostgreSQL RLS and SQLite).
 */
async function getLogs(limit = 500, authCtx = null) {
    const safeLimit = Math.min(Math.max(Number.parseInt(limit, 10) || 500, 1), 2000);

    const mapRows = (rows) => (rows || []).map((row) => {
        let parsedAfter = row.diff_after;
        if (typeof row.diff_after === 'string') {
            try { parsedAfter = JSON.parse(row.diff_after); } catch (_) { parsedAfter = row.diff_after; }
        }
        return {
            id: row.tenant_seq,
            event_id: row.event_id,
            user_id: row.actor_id,
            user_email: (parsedAfter && parsedAfter.user_email) || null,
            event_type: row.action,
            action: row.resource_id ? `${row.action} (${row.resource_id})` : row.action,
            status: row.decision === 'ALLOW' ? 'success' : (row.decision === 'DENY' ? 'blocked' : 'failure'),
            ip_address: row.ip_address,
            user_agent: row.user_agent,
            details: typeof row.diff_after === 'string' ? row.diff_after : JSON.stringify(row.diff_after),
            domain: row.domain,
            assumed_role: row.assumed_role,
            trace_id: row.trace_id,
            integrity_hash: row.integrity_hash,
            created_at: row.timestamp
        };
    });

    if (authCtx) {
        if (isPostgres()) {
            const mainDb = require('./db.cjs');
            const res = await mainDb.withRlsTransaction('ea_audit_reader', {
                tenant_id: authCtx.tenantId,
                workspace_id: authCtx.workspaceId,
                actor_id: authCtx.actorId,
                assumed_role: authCtx.assumedRole
            }, (tx) => auditService.queryAuditLogs(authCtx, { limit: safeLimit }, { pgClient: tx.rawClient || tx }));
            return mapRows(res.logs);
        }
        const { sqliteDb, ready } = getSqliteHandle();
        await ready;
        const res = await auditService.queryAuditLogs(authCtx, { limit: safeLimit }, { sqliteDb });
        return mapRows(res.logs);
    }

    if (isPostgres()) {
        const mainDb = require('./db.cjs');
        return mainDb.withRlsTransaction('ea_audit_scheduler', {}, async (tx) => {
            const client = tx.rawClient || tx;
            const res = await client.query(`SELECT * FROM audit_logs ORDER BY tenant_seq DESC LIMIT $1`, [safeLimit]);
            return mapRows(res.rows);
        });
    }

    const { sqliteDb, ready } = getSqliteHandle();
    await ready;
    return new Promise((resolve, reject) => {
        sqliteDb.all(`SELECT * FROM audit_logs ORDER BY tenant_seq DESC LIMIT ?`, [safeLimit], (err, rows) => {
            if (err) return reject(err);
            resolve(mapRows(rows));
        });
    });
}

module.exports = {
    logEvent,
    getLogs,
    get db() {
        return isPostgres() ? require('./db.cjs') : getSqliteHandle().sqliteDb;
    },
    auditService
};
