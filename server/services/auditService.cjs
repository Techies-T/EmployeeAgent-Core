'use strict';

const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const path = require('path');

const SYSTEM_SCHEDULER_ACTOR_ID = '00000000-0000-0000-0000-000000000000';
const DEFAULT_TENANT_ID = '00000000-0000-4000-8000-000000000001';
const GENESIS_PREFIX = 'EA-AUDIT-GENESIS-V1|';
const MAX_DIFF_BYTES = 64 * 1024; // 64 KB
const DEFAULT_MAX_ANCHOR_AGE_MS = 30 * 60 * 1000; // 30 minutes
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const FULL_ACCESS_ROLES = new Set(['audit-admin', 'pdp-admin']);
const VERIFY_EXPORT_ROLES = new Set(['audit-admin', 'pdp-admin']);
const DOMAIN_SCOPED_ROLES = Object.freeze({
    'mcp-admin': 'mcp',
    'mcp-pdp-editor': 'mcp',
    'knowledge-admin': 'knowledge',
    'knowledge-pdp-editor': 'knowledge'
});
const ALLOWED_AUDIT_ROLES = new Set([
    'audit-admin',
    'pdp-admin',
    'iam-admin',
    'mcp-admin',
    'mcp-pdp-editor',
    'knowledge-admin',
    'knowledge-pdp-editor'
]);

const SENSITIVE_KEY_TOKENS = new Set([
    'password',
    'passwd',
    'secret',
    'clientsecret',
    'apikey',
    'accesstoken',
    'refreshtoken',
    'idtoken',
    'recoverytoken',
    'reauthproof',
    'privatekey',
    'signingkey',
    'encryptionkey',
    'authorization',
    'cookie',
    'setcookie',
    'mfasecret',
    'totpcode',
    'publickey',
    'publickeyspki',
    'clientdatajson',
    'authenticatordata',
    'signature',
    'rawchallenge',
    'tokenhash',
    'rawid'
]);

const SENSITIVE_KEY_SUBSTRING_RE = /(?:token|secret|pass|key|challenge|cred)/i;
const SAFE_AUDIT_METADATA_KEYS = new Set([
    'credentialidhash',
    'keyid',
    'policykey',
    'targetroleorleaseid',
    'recoverytokenid',
    'isbreakglasskey'
]);

const JWT_RE = /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;
const BEARER_RE = /Bearer\s+[A-Za-z0-9._~+/-]+=*/gi;
const SECRET_PREFIX_RE = /\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g;
const EMAIL_RE = /\b([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
const NUL_RE = /\u0000/g;

class AuditScopeForbiddenError extends Error {
    constructor(message, code = 'AUDIT_SCOPE_FORBIDDEN') {
        super(message);
        this.name = 'AuditScopeForbiddenError';
        this.statusCode = 403;
        this.code = code;
    }
}

class AuditWriteError extends Error {
    constructor(message, cause) {
        super(message);
        this.name = 'AuditWriteError';
        this.statusCode = 500;
        this.code = 'AUDIT_WRITE_FAILED';
        this.cause = cause;
    }
}

// ---------------------------------------------------------------------------
// 1. Cryptographic, UUID v7, Timestamp & RFC 8785 JCS Canonicalization
// ---------------------------------------------------------------------------

function sha256Hex(input) {
    return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

function hashCredentialId(rawCredentialId) {
    if (!rawCredentialId) return null;
    const str = Buffer.isBuffer(rawCredentialId)
        ? rawCredentialId.toString('base64url')
        : String(rawCredentialId);
    return sha256Hex(str);
}

function generateUuidV7() {
    const ms = BigInt(Date.now());
    const bytes = crypto.randomBytes(16);
    bytes[0] = Number((ms >> 40n) & 0xffn);
    bytes[1] = Number((ms >> 32n) & 0xffn);
    bytes[2] = Number((ms >> 24n) & 0xffn);
    bytes[3] = Number((ms >> 16n) & 0xffn);
    bytes[4] = Number((ms >> 8n) & 0xffn);
    bytes[5] = Number(ms & 0xffn);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = bytes.toString('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function formatUtcMicros(input) {
    if (typeof input === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(input)) {
        return input;
    }
    const d = input instanceof Date ? input : new Date(input || Date.now());
    if (Number.isNaN(d.getTime())) {
        return formatUtcMicros(new Date());
    }
    const iso = d.toISOString();
    return iso.replace(/\.(\d{3})Z$/, '.$1000Z');
}

function normalizeUuidOrDeterministic(value, fallback = null) {
    if (!value) return fallback;
    const str = String(value).trim();
    if (UUID_RE.test(str)) return str.toLowerCase();
    const h = sha256Hex(`EA-LEGACY-UUID-V1|${str}`);
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

function jcsCanonicalize(value) {
    if (value === null || value === undefined) return 'null';
    if (typeof value === 'boolean') return value ? 'true' : 'false';
    if (typeof value === 'number') {
        if (!Number.isFinite(value)) return 'null';
        return Object.is(value, -0) ? '0' : JSON.stringify(value);
    }
    if (typeof value === 'string') return JSON.stringify(value);
    if (Array.isArray(value)) {
        return '[' + value.map((item) => (item === undefined ? 'null' : jcsCanonicalize(item))).join(',') + ']';
    }
    if (typeof value === 'object') {
        const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
        const parts = keys.map((k) => `${JSON.stringify(k)}:${jcsCanonicalize(value[k])}`);
        return '{' + parts.join(',') + '}';
    }
    return JSON.stringify(String(value));
}

function computeGenesisHash(tenantId) {
    return sha256Hex(`${GENESIS_PREFIX}${String(tenantId).toLowerCase()}`);
}

function normalizeIpHost(ip) {
    if (!ip) return '127.0.0.1';
    let s = String(ip).replace(NUL_RE, '').trim();
    if (s.includes('/')) s = s.split('/')[0];
    if (s.startsWith('::ffff:')) s = s.slice(7);
    if (net.isIP(s)) return s;
    return '127.0.0.1';
}

function buildCanonicalEventObject(row) {
    const parseJsonMaybe = (v) => {
        if (v === null || v === undefined) return null;
        if (typeof v === 'string') {
            try { return JSON.parse(v); } catch (_) { return v; }
        }
        return v;
    };
    const tsRaw = row.timestamp_utc || row.timestamp;
    return {
        event_id: row.event_id,
        tenant_seq: Number(row.tenant_seq),
        timestamp: formatUtcMicros(tsRaw),
        tenant_id: String(row.tenant_id).toLowerCase(),
        workspace_id: row.workspace_id ? String(row.workspace_id).toLowerCase() : null,
        actor_id: String(row.actor_id).toLowerCase(),
        actor_role: row.actor_role,
        assumed_role: row.assumed_role ?? null,
        role_session_id: row.role_session_id ? String(row.role_session_id).toLowerCase() : null,
        jit_lease_id: row.jit_lease_id ? String(row.jit_lease_id).toLowerCase() : null,
        approved_by: row.approved_by ? String(row.approved_by).toLowerCase() : null,
        approval_method: row.approval_method ?? null,
        operation_mode: row.operation_mode,
        reason: row.reason ?? null,
        domain: row.domain,
        resource_type: row.resource_type,
        resource_id: row.resource_id ?? null,
        action: row.action,
        decision: row.decision,
        policy_version: row.policy_version !== null && row.policy_version !== undefined
            ? Number(row.policy_version)
            : null,
        diff_before: parseJsonMaybe(row.diff_before),
        diff_after: parseJsonMaybe(row.diff_after),
        trace_id: row.trace_id,
        ip_address: normalizeIpHost(row.ip_address),
        user_agent: row.user_agent,
        prev_hash: row.prev_hash
    };
}

function computeIntegrityHash(row, prevHash) {
    const pHash = prevHash || row.prev_hash;
    const canonical = jcsCanonicalize(buildCanonicalEventObject({ ...row, prev_hash: pHash }));
    return sha256Hex(`${canonical}|${pHash}`);
}

// ---------------------------------------------------------------------------
// 2. Automatic Masking & NUL-Byte Sanitization (Ch6 §2.2 & §2.4, AUD-M7/m8)
// ---------------------------------------------------------------------------

function normalizeKeyName(key) {
    return String(key).toLowerCase().replace(/[-_\s]/g, '');
}

function toWellFormedSafe(str) {
    const s = String(str);
    if (typeof s.toWellFormed === 'function') {
        return s.toWellFormed();
    }
    return s.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '\uFFFD');
}

function sanitizeString(str, { maskPii = true } = {}) {
    let out = toWellFormedSafe(str).replace(NUL_RE, '');
    out = out.replace(BEARER_RE, 'Bearer [REDACTED]');
    out = out.replace(JWT_RE, '[REDACTED:JWT]');
    out = out.replace(SECRET_PREFIX_RE, '[REDACTED:SECRET]');
    if (maskPii) {
        out = out.replace(EMAIL_RE, '$1***$3');
    }
    return out;
}

function sanitizeAuditPayload(value, options = { maskPii: true }, depth = 0) {
    if (value === null || value === undefined) return null;
    if (depth > 12) return '[REDACTED:MAX_DEPTH]';

    if (typeof value === 'string') {
        return sanitizeString(value, options);
    }
    if (typeof value === 'number' || typeof value === 'boolean') {
        return value;
    }
    if (Array.isArray(value)) {
        return value.map((item) => sanitizeAuditPayload(item, options, depth + 1));
    }
    if (typeof value === 'object') {
        const result = {};
        for (const [k, v] of Object.entries(value)) {
            if (v === undefined) continue;
            const normKey = normalizeKeyName(k);

            if (normKey === 'credentialid' || normKey === 'rawcredentialid') {
                result.credential_id_hash = hashCredentialId(v);
                continue;
            }
            if (normKey === 'oobverificationticket' && typeof v === 'string') {
                result[k] = `sha256:${sha256Hex(v).slice(0, 16)}`;
                continue;
            }
            if (SAFE_AUDIT_METADATA_KEYS.has(normKey)) {
                result[k] = typeof v === 'string' ? sanitizeString(v, { maskPii: false }) : v;
                continue;
            }
            if (SENSITIVE_KEY_TOKENS.has(normKey) || SENSITIVE_KEY_SUBSTRING_RE.test(normKey)) {
                result[k] = '[REDACTED]';
                continue;
            }
            result[k] = sanitizeAuditPayload(v, options, depth + 1);
        }
        return result;
    }
    return sanitizeString(String(value), options);
}

function truncateDiffPayload(payload) {
    if (payload === null || payload === undefined) return null;
    const serialized = JSON.stringify(payload);
    const bytes = Buffer.byteLength(serialized, 'utf8');
    if (bytes <= MAX_DIFF_BYTES) return payload;
    return { _truncated: true, original_bytes: bytes };
}

// ---------------------------------------------------------------------------
// 3. External WORM Anchor Adapter (AWS KMS / Persistent Ed25519)
// ---------------------------------------------------------------------------

let localAnchorKeyPair = null;

function getLocalAnchorKeys() {
    if (process.env.AUDIT_ANCHOR_PRIVATE_KEY_PEM && process.env.AUDIT_ANCHOR_PUBLIC_KEY_PEM) {
        return {
            privateKey: crypto.createPrivateKey(process.env.AUDIT_ANCHOR_PRIVATE_KEY_PEM),
            publicKey: crypto.createPublicKey(process.env.AUDIT_ANCHOR_PUBLIC_KEY_PEM),
            keyId: process.env.AUDIT_ANCHOR_KEY_ID || 'ed25519-env-key'
        };
    }

    if (process.env.AUDIT_ANCHOR_KEY_PATH) {
        const privPath = process.env.AUDIT_ANCHOR_KEY_PATH;
        const pubPath = `${privPath}.pub`;
        if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
            return {
                privateKey: crypto.createPrivateKey(fs.readFileSync(privPath, 'utf8')),
                publicKey: crypto.createPublicKey(fs.readFileSync(pubPath, 'utf8')),
                keyId: process.env.AUDIT_ANCHOR_KEY_ID || 'ed25519-file-key'
            };
        }
    }

    if (process.env.NODE_ENV === 'production') {
        throw new Error('Production requires AUDIT_ANCHOR_KMS_KEY_ID or AUDIT_ANCHOR_PRIVATE_KEY_PEM/AUDIT_ANCHOR_PUBLIC_KEY_PEM for external WORM anchoring.');
    }

    if (!localAnchorKeyPair) {
        const pair = crypto.generateKeyPairSync('ed25519');
        localAnchorKeyPair = {
            privateKey: pair.privateKey,
            publicKey: pair.publicKey,
            keyId: 'local-ed25519-dev'
        };
    }
    return localAnchorKeyPair;
}

function buildAnchorSigningPayload(anchor) {
    return jcsCanonicalize({
        tenant_id: String(anchor.tenant_id).toLowerCase(),
        tenant_seq: Number(anchor.tenant_seq),
        head_hash: anchor.head_hash,
        anchored_at: formatUtcMicros(anchor.anchored_at_utc || anchor.anchored_at)
    });
}

function signAnchorLocally(anchor) {
    const { privateKey, keyId } = getLocalAnchorKeys();
    const payload = Buffer.from(buildAnchorSigningPayload(anchor), 'utf8');
    const sig = crypto.sign(null, payload, privateKey).toString('base64');
    return {
        ...anchor,
        key_id: keyId,
        algorithm: 'Ed25519',
        signature: sig,
        signature_b64: sig
    };
}

function verifyAnchorSignature(anchor, customVerifier) {
    const sig = anchor && (anchor.signature || anchor.signature_b64);
    if (!anchor || !sig) return false;
    if (typeof customVerifier === 'function') {
        return Boolean(customVerifier(anchor));
    }
    try {
        const { publicKey } = getLocalAnchorKeys();
        const payload = Buffer.from(buildAnchorSigningPayload(anchor), 'utf8');
        return crypto.verify(null, payload, publicKey, Buffer.from(sig, 'base64'));
    } catch (_) {
        return false;
    }
}

// ---------------------------------------------------------------------------
// 4. SQLite Schema & WORM Initialization Helpers (Dev / Test Only)
// ---------------------------------------------------------------------------

function sqliteRun(sqliteDb, sql, params = []) {
    return new Promise((resolve, reject) => {
        sqliteDb.run(sql, params, function onRun(err) {
            if (err) return reject(err);
            resolve({ lastID: this.lastID, changes: this.changes });
        });
    });
}

function sqliteGet(sqliteDb, sql, params = []) {
    return new Promise((resolve, reject) => {
        sqliteDb.get(sql, params, (err, row) => {
            if (err) return reject(err);
            resolve(row || null);
        });
    });
}

function sqliteAll(sqliteDb, sql, params = []) {
    return new Promise((resolve, reject) => {
        sqliteDb.all(sql, params, (err, rows) => {
            if (err) return reject(err);
            resolve(rows || []);
        });
    });
}

async function initSqliteAuditSchema(sqliteDb) {
    await sqliteRun(sqliteDb, `
        CREATE TABLE IF NOT EXISTS audit_tenant_chains (
            tenant_id   TEXT PRIMARY KEY,
            last_seq    INTEGER NOT NULL DEFAULT 0,
            last_hash   TEXT NOT NULL,
            updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%f000Z', 'now'))
        )
    `);

    await sqliteRun(sqliteDb, `
        CREATE TABLE IF NOT EXISTS audit_logs (
            event_id        TEXT PRIMARY KEY,
            tenant_seq      INTEGER NOT NULL,
            timestamp       TEXT NOT NULL,
            tenant_id       TEXT NOT NULL,
            workspace_id    TEXT NULL,
            actor_id        TEXT NOT NULL,
            actor_role      TEXT NOT NULL,
            assumed_role    TEXT NULL,
            role_session_id TEXT NULL,
            jit_lease_id    TEXT NULL,
            approved_by     TEXT NULL,
            approval_method TEXT NULL,
            operation_mode  TEXT NOT NULL CHECK (operation_mode IN ('solo', 'enterprise_strict')),
            reason          TEXT NULL,
            domain          TEXT NOT NULL,
            resource_type   TEXT NOT NULL,
            resource_id     TEXT NULL,
            action          TEXT NOT NULL,
            decision        TEXT NOT NULL CHECK (decision IN ('ALLOW', 'DENY', 'ERROR')),
            policy_version  INTEGER NULL,
            diff_before     TEXT NULL,
            diff_after      TEXT NULL,
            trace_id        TEXT NOT NULL,
            ip_address      TEXT NOT NULL,
            user_agent      TEXT NOT NULL,
            prev_hash       TEXT NOT NULL,
            integrity_hash  TEXT NOT NULL,
            UNIQUE (tenant_id, tenant_seq),
            UNIQUE (tenant_id, prev_hash)
        )
    `);

    await sqliteRun(sqliteDb, `CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_domain_ts ON audit_logs (tenant_id, domain, timestamp DESC)`);
    await sqliteRun(sqliteDb, `CREATE INDEX IF NOT EXISTS idx_audit_logs_trace_id ON audit_logs (trace_id)`);
    await sqliteRun(sqliteDb, `CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_ts ON audit_logs (tenant_id, actor_id, timestamp DESC)`);

    await sqliteRun(sqliteDb, `
        CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
        BEFORE UPDATE ON audit_logs
        BEGIN
            SELECT RAISE(ABORT, 'WORM violation: audit_logs table is append-only (UPDATE is prohibited)');
        END
    `);

    await sqliteRun(sqliteDb, `
        CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
        BEFORE DELETE ON audit_logs
        BEGIN
            SELECT RAISE(ABORT, 'WORM violation: audit_logs table is append-only (DELETE is prohibited)');
        END
    `);

    await sqliteRun(sqliteDb, `
        CREATE TABLE IF NOT EXISTS audit_anchor_checkpoints (
            anchor_id     TEXT PRIMARY KEY,
            tenant_id     TEXT NOT NULL,
            tenant_seq    INTEGER NOT NULL,
            head_hash     TEXT NOT NULL,
            anchored_at   TEXT NOT NULL,
            key_id        TEXT NOT NULL,
            algorithm     TEXT NOT NULL DEFAULT 'Ed25519',
            signature_b64 TEXT NOT NULL,
            storage_uri   TEXT NULL,
            UNIQUE (tenant_id, tenant_seq)
        )
    `);
    await sqliteRun(sqliteDb, `CREATE INDEX IF NOT EXISTS idx_audit_anchors_tenant_seq ON audit_anchor_checkpoints (tenant_id, tenant_seq DESC)`);

    await sqliteRun(sqliteDb, `
        CREATE TRIGGER IF NOT EXISTS trg_audit_anchors_no_update
        BEFORE UPDATE ON audit_anchor_checkpoints
        BEGIN
            SELECT RAISE(ABORT, 'WORM violation: audit_anchor_checkpoints is append-only (UPDATE is prohibited)');
        END
    `);

    await sqliteRun(sqliteDb, `
        CREATE TRIGGER IF NOT EXISTS trg_audit_anchors_no_delete
        BEFORE DELETE ON audit_anchor_checkpoints
        BEGIN
            SELECT RAISE(ABORT, 'WORM violation: audit_anchor_checkpoints is append-only (DELETE is prohibited)');
        END
    `);
}

const sqliteWriteQueues = new WeakMap();
function enqueueSqliteWrite(sqliteDb, fn) {
    const prev = sqliteWriteQueues.get(sqliteDb) || Promise.resolve();
    const next = prev.then(fn, fn);
    sqliteWriteQueues.set(sqliteDb, next.catch(() => {}));
    return next;
}

let defaultSqliteDb = null;
let defaultSqliteReady = null;

function getDefaultSqliteAuditDb() {
    if ((process.env.DB_TYPE || 'sqlite') === 'postgres') {
        throw new Error('SQLite audit store cannot be used when DB_TYPE=postgres (use PostgreSQL audit_append).');
    }
    if (process.env.NODE_ENV === 'production') {
        throw new Error('SQLite audit store is strictly prohibited in production. Configure DB_TYPE=postgres.');
    }
    if (!defaultSqliteDb) {
        const sqlite3 = require('sqlite3').verbose();
        const dataDir = path.resolve(__dirname, '../../data');
        const dbPath = fs.existsSync(dataDir)
            ? path.join(dataDir, 'audit_database.sqlite')
            : path.resolve(__dirname, '../audit_database.sqlite');
        defaultSqliteDb = new sqlite3.Database(dbPath);
        defaultSqliteReady = initSqliteAuditSchema(defaultSqliteDb);
    }
    return { sqliteDb: defaultSqliteDb, ready: defaultSqliteReady };
}

function unwrapPgClient(pgClient) {
    if (!pgClient) return null;
    if (typeof pgClient.query === 'function') return pgClient;
    if (pgClient.rawClient && typeof pgClient.rawClient.query === 'function') return pgClient.rawClient;
    return null;
}

// ---------------------------------------------------------------------------
// 5. Core Audit Write (fail-closed, masking, hash chain)
// ---------------------------------------------------------------------------

function prepareNormalizedEvent(rawEvent) {
    const tenantId = normalizeUuidOrDeterministic(rawEvent.tenant_id || rawEvent.tenantId, DEFAULT_TENANT_ID);
    const workspaceId = rawEvent.workspace_id || rawEvent.workspaceId
        ? normalizeUuidOrDeterministic(rawEvent.workspace_id || rawEvent.workspaceId)
        : null;
    const isSystem = Boolean(rawEvent.isSystemScheduler || rawEvent.actor_role === 'system');
    const actorId = isSystem
        ? SYSTEM_SCHEDULER_ACTOR_ID
        : normalizeUuidOrDeterministic(rawEvent.actor_id || rawEvent.actorId || rawEvent.userId, SYSTEM_SCHEDULER_ACTOR_ID);

    const maskPii = rawEvent.maskPii !== undefined ? Boolean(rawEvent.maskPii) : true;
    const sanitizedBefore = truncateDiffPayload(
        sanitizeAuditPayload(rawEvent.diff_before ?? rawEvent.diffBefore ?? null, { maskPii })
    );
    const sanitizedAfter = truncateDiffPayload(
        sanitizeAuditPayload(rawEvent.diff_after ?? rawEvent.diffAfter ?? null, { maskPii })
    );
    const sanitizedReason = rawEvent.reason
        ? sanitizeString(String(rawEvent.reason), { maskPii }).slice(0, 1000)
        : null;
    const sanitizedResourceId = rawEvent.resource_id !== undefined && rawEvent.resource_id !== null
        ? sanitizeString(String(rawEvent.resource_id), { maskPii: false }).slice(0, 512)
        : null;

    const opMode = rawEvent.operation_mode === 'enterprise_strict' ? 'enterprise_strict' : 'solo';
    const decisionRaw = String(rawEvent.decision || 'ALLOW').toUpperCase();
    const decision = ['ALLOW', 'DENY', 'ERROR'].includes(decisionRaw) ? decisionRaw : 'ALLOW';

    return {
        event_id: rawEvent.event_id && UUID_RE.test(rawEvent.event_id) ? rawEvent.event_id.toLowerCase() : generateUuidV7(),
        timestamp: formatUtcMicros(rawEvent.timestamp || new Date()),
        tenant_id: tenantId,
        workspace_id: workspaceId,
        actor_id: actorId,
        actor_role: toWellFormedSafe(rawEvent.actor_role || (isSystem ? 'system' : 'user')).replace(NUL_RE, ''),
        assumed_role: rawEvent.assumed_role ? toWellFormedSafe(rawEvent.assumed_role).replace(NUL_RE, '') : null,
        role_session_id: rawEvent.role_session_id ? normalizeUuidOrDeterministic(rawEvent.role_session_id) : null,
        jit_lease_id: rawEvent.jit_lease_id ? normalizeUuidOrDeterministic(rawEvent.jit_lease_id) : null,
        approved_by: rawEvent.approved_by ? normalizeUuidOrDeterministic(rawEvent.approved_by) : null,
        approval_method: rawEvent.approval_method ? toWellFormedSafe(rawEvent.approval_method).replace(NUL_RE, '') : null,
        operation_mode: opMode,
        reason: sanitizedReason,
        domain: toWellFormedSafe(rawEvent.domain || 'auth').replace(NUL_RE, ''),
        resource_type: toWellFormedSafe(rawEvent.resource_type || 'system').replace(NUL_RE, ''),
        resource_id: sanitizedResourceId,
        action: toWellFormedSafe(rawEvent.action || 'unknown').replace(NUL_RE, ''),
        decision,
        policy_version: rawEvent.policy_version !== undefined && rawEvent.policy_version !== null
            ? Number.parseInt(rawEvent.policy_version, 10)
            : null,
        diff_before: sanitizedBefore,
        diff_after: sanitizedAfter,
        trace_id: toWellFormedSafe(rawEvent.trace_id || generateUuidV7()).replace(NUL_RE, ''),
        ip_address: normalizeIpHost(rawEvent.ip_address),
        user_agent: toWellFormedSafe(rawEvent.user_agent || (isSystem ? 'ea-core-scheduler/1.0' : 'unknown')).replace(NUL_RE, '').slice(0, 512)
    };
}

async function appendAuditEvent(rawEvent, options = {}) {
    const {
        pgClient = null,
        sqliteDb = null,
        failClosed = true
    } = options;

    const event = prepareNormalizedEvent(rawEvent);
    const resolvedPg = unwrapPgClient(pgClient);

    try {
        if (resolvedPg) {
            const res = await resolvedPg.query('SELECT audit_append($1::jsonb) AS event_id', [JSON.stringify(event)]);
            return { event_id: res.rows[0]?.event_id || event.event_id };
        }

        // rv-3 N-2: When DB_TYPE=postgres and no explicit sqliteDb test handle was passed, always route to PostgreSQL audit_append()
        if (!sqliteDb && (process.env.DB_TYPE || 'sqlite') === 'postgres') {
            const mainDb = require('../db.cjs');
            return await mainDb.withRlsTransaction('ea_app_role', {
                tenant_id: event.tenant_id,
                workspace_id: event.workspace_id,
                actor_id: event.actor_id,
                assumed_role: event.assumed_role
            }, async (tx) => {
                const client = unwrapPgClient(tx);
                const res = await client.query('SELECT audit_append($1::jsonb) AS event_id', [JSON.stringify(event)]);
                return { event_id: res.rows[0]?.event_id || event.event_id };
            });
        }

        let targetSqlite = sqliteDb;
        if (!targetSqlite) {
            const def = getDefaultSqliteAuditDb();
            await def.ready;
            targetSqlite = def.sqliteDb;
        }

        return await enqueueSqliteWrite(targetSqlite, async () => {
            await sqliteRun(targetSqlite, 'BEGIN IMMEDIATE');
            try {
                const genesis = computeGenesisHash(event.tenant_id);
                await sqliteRun(
                    targetSqlite,
                    `INSERT OR IGNORE INTO audit_tenant_chains (tenant_id, last_seq, last_hash) VALUES (?, 0, ?)`,
                    [event.tenant_id, genesis]
                );

                const chain = await sqliteGet(
                    targetSqlite,
                    `SELECT last_seq, last_hash FROM audit_tenant_chains WHERE tenant_id = ?`,
                    [event.tenant_id]
                );
                const nextSeq = Number(chain.last_seq) + 1;
                const prevHash = chain.last_hash;

                const fullRow = { ...event, tenant_seq: nextSeq, prev_hash: prevHash };
                const integrityHash = computeIntegrityHash(fullRow, prevHash);

                await sqliteRun(
                    targetSqlite,
                    `INSERT INTO audit_logs (
                        event_id, tenant_seq, timestamp, tenant_id, workspace_id,
                        actor_id, actor_role, assumed_role, role_session_id, jit_lease_id,
                        approved_by, approval_method, operation_mode, reason, domain,
                        resource_type, resource_id, action, decision, policy_version,
                        diff_before, diff_after, trace_id, ip_address, user_agent,
                        prev_hash, integrity_hash
                    ) VALUES (
                        ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?,
                        ?, ?
                    )`,
                    [
                        event.event_id, nextSeq, event.timestamp, event.tenant_id, event.workspace_id,
                        event.actor_id, event.actor_role, event.assumed_role, event.role_session_id, event.jit_lease_id,
                        event.approved_by, event.approval_method, event.operation_mode, event.reason, event.domain,
                        event.resource_type, event.resource_id, event.action, event.decision, event.policy_version,
                        event.diff_before !== null ? JSON.stringify(event.diff_before) : null,
                        event.diff_after !== null ? JSON.stringify(event.diff_after) : null,
                        event.trace_id, event.ip_address, event.user_agent,
                        prevHash, integrityHash
                    ]
                );

                await sqliteRun(
                    targetSqlite,
                    `UPDATE audit_tenant_chains SET last_seq = ?, last_hash = ?, updated_at = ? WHERE tenant_id = ?`,
                    [nextSeq, integrityHash, formatUtcMicros(new Date()), event.tenant_id]
                );

                await sqliteRun(targetSqlite, 'COMMIT');
                return {
                    event_id: event.event_id,
                    tenant_seq: nextSeq,
                    prev_hash: prevHash,
                    integrity_hash: integrityHash
                };
            } catch (txErr) {
                try { await sqliteRun(targetSqlite, 'ROLLBACK'); } catch (_) {}
                throw txErr;
            }
        });
    } catch (err) {
        if (failClosed) {
            throw new AuditWriteError(`Fail-closed audit log write failed: ${err.message}`, err);
        }
        console.error('[AuditService] Non-fatal audit write failure:', err.message);
        return null;
    }
}

// ---------------------------------------------------------------------------
// 6. External WORM Anchor Checkpoint & Integrity Verification (Ch6 §3.3, M-24)
// ---------------------------------------------------------------------------

async function createAnchorCheckpoint({ tenantId, pgClient = null, sqliteDb = null, customSigner = null, storageUri = null }) {
    const tId = normalizeUuidOrDeterministic(tenantId, DEFAULT_TENANT_ID);
    const resolvedPg = unwrapPgClient(pgClient);
    let head = null;

    if (resolvedPg) {
        const res = await resolvedPg.query(
            `SELECT tenant_seq, integrity_hash FROM audit_logs WHERE tenant_id = $1 ORDER BY tenant_seq DESC LIMIT 1`,
            [tId]
        );
        head = res.rows[0] || null;
    } else {
        const targetSqlite = sqliteDb || (await (async () => { const d = getDefaultSqliteAuditDb(); await d.ready; return d.sqliteDb; })());
        head = await sqliteGet(
            targetSqlite,
            `SELECT tenant_seq, integrity_hash FROM audit_logs WHERE tenant_id = ? ORDER BY tenant_seq DESC LIMIT 1`,
            [tId]
        );
    }

    if (!head) return null;

    const baseAnchor = {
        anchor_id: generateUuidV7(),
        tenant_id: tId,
        tenant_seq: Number(head.tenant_seq),
        head_hash: head.integrity_hash,
        anchored_at: formatUtcMicros(new Date()),
        storage_uri: storageUri || process.env.AUDIT_WORM_STORAGE_URI || null
    };

    const signed = typeof customSigner === 'function'
        ? await customSigner(baseAnchor)
        : signAnchorLocally(baseAnchor);

    const sigB64 = signed.signature_b64 || signed.signature;

    if (resolvedPg) {
        await resolvedPg.query(
            `INSERT INTO audit_anchor_checkpoints (anchor_id, tenant_id, tenant_seq, head_hash, anchored_at, key_id, signature_b64, storage_uri)
             VALUES ($1, $2, $3, $4, $5::timestamptz, $6, $7, $8)
             ON CONFLICT (tenant_id, tenant_seq) DO NOTHING`,
            [signed.anchor_id, signed.tenant_id, signed.tenant_seq, signed.head_hash, signed.anchored_at, signed.key_id, sigB64, signed.storage_uri]
        );
    } else {
        const targetSqlite = sqliteDb || (await (async () => { const d = getDefaultSqliteAuditDb(); await d.ready; return d.sqliteDb; })());
        await sqliteRun(
            targetSqlite,
            `INSERT OR IGNORE INTO audit_anchor_checkpoints (anchor_id, tenant_id, tenant_seq, head_hash, anchored_at, key_id, algorithm, signature_b64, storage_uri)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [signed.anchor_id, signed.tenant_id, signed.tenant_seq, signed.head_hash, signed.anchored_at, signed.key_id, signed.algorithm || 'Ed25519', sigB64, signed.storage_uri]
        );
    }

    return signed;
}

async function getLatestAnchor({ tenantId, pgClient = null, sqliteDb = null }) {
    const tId = normalizeUuidOrDeterministic(tenantId, DEFAULT_TENANT_ID);
    const resolvedPg = unwrapPgClient(pgClient);
    if (resolvedPg) {
        const res = await resolvedPg.query(
            `SELECT anchor_id, tenant_id, tenant_seq, head_hash,
                    to_char(anchored_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS anchored_at_utc,
                    anchored_at, key_id, signature_b64, storage_uri
               FROM audit_anchor_checkpoints
              WHERE tenant_id = $1
              ORDER BY tenant_seq DESC LIMIT 1`,
            [tId]
        );
        return res.rows[0] || null;
    }

    const targetSqlite = sqliteDb || (await (async () => { const d = getDefaultSqliteAuditDb(); await d.ready; return d.sqliteDb; })());
    return sqliteGet(
        targetSqlite,
        `SELECT * FROM audit_anchor_checkpoints WHERE tenant_id = ? ORDER BY tenant_seq DESC LIMIT 1`,
        [tId]
    );
}

/**
 * Periodic external WORM anchor scheduler (default every 10 minutes).
 */
function startAnchorScheduler({ intervalMs = 10 * 60 * 1000, db = null, customSigner = null } = {}) {
    const runOnce = async () => {
        try {
            if (db && db.dbType === 'postgres' && typeof db.withRlsTransaction === 'function') {
                await db.withRlsTransaction('ea_audit_scheduler', {}, async (tx) => {
                    const client = unwrapPgClient(tx);
                    const tenantsRes = await client.query(`SELECT tenant_id FROM audit_tenant_chains WHERE last_seq > 0`);
                    for (const row of tenantsRes.rows) {
                        await createAnchorCheckpoint({ tenantId: row.tenant_id, pgClient: client, customSigner });
                    }
                });
            }
        } catch (err) {
            console.error('[AuditAnchorScheduler] Checkpoint failed:', err.message);
        }
    };
    const timer = setInterval(runOnce, intervalMs);
    if (typeof timer.unref === 'function') timer.unref();
    return { stop: () => clearInterval(timer), runOnce };
}

let activeAnchorScheduler = null;

function ensureAnchorSchedulerStarted({ intervalMs = 10 * 60 * 1000, db = null, customSigner = null } = {}) {
    if (activeAnchorScheduler) return activeAnchorScheduler;
    if (process.env.NODE_ENV === 'test') return null;
    if ((process.env.DB_TYPE || 'sqlite') !== 'postgres' && !db) return null;
    const targetDb = db || require('../db.cjs');
    activeAnchorScheduler = startAnchorScheduler({ intervalMs, db: targetDb, customSigner });
    return activeAnchorScheduler;
}

async function verifyAuditChain({
    tenantId,
    fromSeq = 1,
    toSeq = null,
    maxAnchorAgeMs = DEFAULT_MAX_ANCHOR_AGE_MS,
    anchor = undefined,
    requireAnchor = (process.env.NODE_ENV === 'production'),
    anchorVerifier = null,
    onTamperDetected = null,
    pgClient = null,
    sqliteDb = null
}) {
    const tId = normalizeUuidOrDeterministic(tenantId, DEFAULT_TENANT_ID);
    const verifiedAt = formatUtcMicros(new Date());
    const resolvedPg = unwrapPgClient(pgClient);

    const emitTamper = (result) => {
        console.error('[AUDIT TAMPER DETECTED]', JSON.stringify(result));
        if (typeof onTamperDetected === 'function') {
            try { onTamperDetected(result); } catch (_) {}
        }
        return result;
    };

    const startSeq = Number.parseInt(fromSeq, 10);
    if (!Number.isInteger(startSeq) || startSeq < 1) {
        return emitTamper({
            status: 'TAMPERED',
            tenant_id: tId,
            anchor_verified: false,
            anchor_seq: null,
            checked_count: 0,
            first_mismatch: { event_id: null, tenant_seq: 0, reason: 'INVALID_RANGE', expected_hash: null, actual_hash: null },
            verified_at: verifiedAt
        });
    }

    let rows = [];
    let latestSeq = 0;
    let chainLastSeq = 0;

    if (resolvedPg) {
        const chainRes = await resolvedPg.query(`SELECT last_seq FROM audit_tenant_chains WHERE tenant_id = $1`, [tId]);
        chainLastSeq = Number(chainRes.rows[0]?.last_seq || 0);
        const maxRes = await resolvedPg.query(`SELECT COALESCE(MAX(tenant_seq), 0) AS max_seq FROM audit_logs WHERE tenant_id = $1`, [tId]);
        latestSeq = Number(maxRes.rows[0]?.max_seq || 0);
        const upper = toSeq ? Number.parseInt(toSeq, 10) : latestSeq;
        const res = await resolvedPg.query(
            `SELECT *, to_char(timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS timestamp_utc
               FROM audit_logs
              WHERE tenant_id = $1 AND tenant_seq >= $2 AND tenant_seq <= $3
              ORDER BY tenant_seq ASC`,
            [tId, startSeq, upper]
        );
        rows = res.rows;
    } else {
        const targetSqlite = sqliteDb || (await (async () => { const d = getDefaultSqliteAuditDb(); await d.ready; return d.sqliteDb; })());
        const chainRow = await sqliteGet(targetSqlite, `SELECT last_seq FROM audit_tenant_chains WHERE tenant_id = ?`, [tId]);
        chainLastSeq = Number(chainRow?.last_seq || 0);
        const maxRow = await sqliteGet(targetSqlite, `SELECT COALESCE(MAX(tenant_seq), 0) AS max_seq FROM audit_logs WHERE tenant_id = ?`, [tId]);
        latestSeq = Number(maxRow?.max_seq || 0);
        const upper = toSeq ? Number.parseInt(toSeq, 10) : latestSeq;
        rows = await sqliteAll(
            targetSqlite,
            `SELECT * FROM audit_logs WHERE tenant_id = ? AND tenant_seq >= ? AND tenant_seq <= ? ORDER BY tenant_seq ASC`,
            [tId, startSeq, upper]
        );
    }

    // M-23 / AUD-M3: Prevent false VERIFIED when RLS or misconfiguration hides rows
    if (rows.length === 0 && chainLastSeq > 0) {
        return emitTamper({
            status: 'TAMPERED',
            tenant_id: tId,
            anchor_verified: false,
            anchor_seq: null,
            checked_count: 0,
            first_mismatch: {
                event_id: null,
                tenant_seq: startSeq,
                reason: 'ROWS_UNREADABLE_OR_EMPTY',
                expected_hash: null,
                actual_hash: null
            },
            verified_at: verifiedAt
        });
    }

    // 1. External WORM anchor verification (works on both PG and SQLite)
    let resolvedAnchor = anchor;
    if (resolvedAnchor === undefined) {
        resolvedAnchor = await getLatestAnchor({ tenantId: tId, pgClient: resolvedPg, sqliteDb });
    }

    let anchorVerified = false;
    let anchorSeq = null;

    if (resolvedAnchor) {
        anchorSeq = Number(resolvedAnchor.tenant_seq);

        if (!verifyAnchorSignature(resolvedAnchor, anchorVerifier)) {
            return emitTamper({
                status: 'TAMPERED',
                tenant_id: tId,
                anchor_verified: false,
                anchor_seq: anchorSeq,
                checked_count: 0,
                first_mismatch: {
                    event_id: null,
                    tenant_seq: anchorSeq,
                    reason: 'ANCHOR_SIGNATURE_INVALID',
                    expected_hash: resolvedAnchor.head_hash,
                    actual_hash: null
                },
                verified_at: verifiedAt
            });
        }

        if (maxAnchorAgeMs > 0) {
            const anchorAge = Date.now() - new Date(resolvedAnchor.anchored_at_utc || resolvedAnchor.anchored_at).getTime();
            if (anchorAge > maxAnchorAgeMs) {
                return emitTamper({
                    status: 'TAMPERED',
                    tenant_id: tId,
                    anchor_verified: false,
                    anchor_seq: anchorSeq,
                    checked_count: 0,
                    first_mismatch: {
                        event_id: null,
                        tenant_seq: anchorSeq,
                        reason: 'ANCHOR_STALE',
                        expected_hash: resolvedAnchor.head_hash,
                        actual_hash: null
                    },
                    verified_at: verifiedAt
                });
            }
        }

        if (latestSeq < anchorSeq) {
            return emitTamper({
                status: 'TAMPERED',
                tenant_id: tId,
                anchor_verified: false,
                anchor_seq: anchorSeq,
                checked_count: 0,
                first_mismatch: {
                    event_id: null,
                    tenant_seq: anchorSeq,
                    reason: 'TRUNCATED',
                    expected_hash: resolvedAnchor.head_hash,
                    actual_hash: null
                },
                verified_at: verifiedAt
            });
        }

        let anchorRow = rows.find((r) => Number(r.tenant_seq) === anchorSeq);
        if (!anchorRow && resolvedPg) {
            const r = await resolvedPg.query(`SELECT event_id, integrity_hash FROM audit_logs WHERE tenant_id = $1 AND tenant_seq = $2`, [tId, anchorSeq]);
            anchorRow = r.rows[0] || null;
        } else if (!anchorRow && !resolvedPg) {
            const targetSqlite = sqliteDb || (await (async () => { const d = getDefaultSqliteAuditDb(); await d.ready; return d.sqliteDb; })());
            anchorRow = await sqliteGet(targetSqlite, `SELECT event_id, integrity_hash FROM audit_logs WHERE tenant_id = ? AND tenant_seq = ?`, [tId, anchorSeq]);
        }

        if (!anchorRow || anchorRow.integrity_hash !== resolvedAnchor.head_hash) {
            return emitTamper({
                status: 'TAMPERED',
                tenant_id: tId,
                anchor_verified: false,
                anchor_seq: anchorSeq,
                checked_count: 0,
                first_mismatch: {
                    event_id: anchorRow?.event_id || null,
                    tenant_seq: anchorSeq,
                    reason: 'ANCHOR_MISMATCH',
                    expected_hash: resolvedAnchor.head_hash,
                    actual_hash: anchorRow?.integrity_hash || null
                },
                verified_at: verifiedAt
            });
        }

        anchorVerified = true;
    } else if (requireAnchor && latestSeq > 0) {
        return emitTamper({
            status: 'TAMPERED',
            tenant_id: tId,
            anchor_verified: false,
            anchor_seq: null,
            checked_count: 0,
            first_mismatch: {
                event_id: null,
                tenant_seq: latestSeq,
                reason: 'ANCHOR_MISSING',
                expected_hash: null,
                actual_hash: null
            },
            verified_at: verifiedAt
        });
    }

    // 2. Sequential hash-chain verification
    let expectedSeq = startSeq;
    let expectedPrevHash = expectedSeq === 1 ? computeGenesisHash(tId) : null;

    if (expectedSeq > 1 && rows.length > 0) {
        let priorRow = null;
        if (resolvedPg) {
            const r = await resolvedPg.query(`SELECT integrity_hash FROM audit_logs WHERE tenant_id = $1 AND tenant_seq = $2`, [tId, expectedSeq - 1]);
            priorRow = r.rows[0] || null;
        } else {
            const targetSqlite = sqliteDb || (await (async () => { const d = getDefaultSqliteAuditDb(); await d.ready; return d.sqliteDb; })());
            priorRow = await sqliteGet(targetSqlite, `SELECT integrity_hash FROM audit_logs WHERE tenant_id = ? AND tenant_seq = ?`, [tId, expectedSeq - 1]);
        }
        if (!priorRow) {
            return emitTamper({
                status: 'TAMPERED',
                tenant_id: tId,
                anchor_verified: anchorVerified,
                anchor_seq: anchorSeq,
                checked_count: 0,
                first_mismatch: {
                    event_id: null,
                    tenant_seq: expectedSeq - 1,
                    reason: 'PREV_ROW_MISSING',
                    expected_hash: null,
                    actual_hash: null
                },
                verified_at: verifiedAt
            });
        }
        expectedPrevHash = priorRow.integrity_hash;
    }

    let checkedCount = 0;
    let headHash = rows.length === 0 ? computeGenesisHash(tId) : null;

    for (const row of rows) {
        checkedCount += 1;
        const seq = Number(row.tenant_seq);

        if (seq !== expectedSeq) {
            return emitTamper({
                status: 'TAMPERED',
                tenant_id: tId,
                anchor_verified: anchorVerified,
                anchor_seq: anchorSeq,
                checked_count: checkedCount,
                first_mismatch: {
                    event_id: row.event_id,
                    tenant_seq: expectedSeq,
                    reason: 'SEQUENCE_GAP',
                    expected_hash: expectedPrevHash,
                    actual_hash: row.integrity_hash
                },
                verified_at: verifiedAt
            });
        }

        if (expectedPrevHash !== null && row.prev_hash !== expectedPrevHash) {
            return emitTamper({
                status: 'TAMPERED',
                tenant_id: tId,
                anchor_verified: anchorVerified,
                anchor_seq: anchorSeq,
                checked_count: checkedCount,
                first_mismatch: {
                    event_id: row.event_id,
                    tenant_seq: seq,
                    reason: 'PREV_HASH_MISMATCH',
                    expected_hash: expectedPrevHash,
                    actual_hash: row.prev_hash
                },
                verified_at: verifiedAt
            });
        }

        const recomputed = computeIntegrityHash(row, row.prev_hash);
        if (recomputed !== row.integrity_hash) {
            return emitTamper({
                status: 'TAMPERED',
                tenant_id: tId,
                anchor_verified: anchorVerified,
                anchor_seq: anchorSeq,
                checked_count: checkedCount,
                first_mismatch: {
                    event_id: row.event_id,
                    tenant_seq: seq,
                    reason: 'INTEGRITY_HASH_MISMATCH',
                    expected_hash: recomputed,
                    actual_hash: row.integrity_hash
                },
                verified_at: verifiedAt
            });
        }

        expectedPrevHash = row.integrity_hash;
        headHash = row.integrity_hash;
        expectedSeq += 1;
    }

    return {
        status: 'VERIFIED',
        tenant_id: tId,
        verified_range: { from_seq: startSeq, to_seq: rows.length > 0 ? Number(rows[rows.length - 1].tenant_seq) : 0 },
        anchor_verified: anchorVerified,
        anchor_seq: anchorSeq,
        checked_count: checkedCount,
        head_hash: headHash,
        verified_at: verifiedAt
    };
}

// ---------------------------------------------------------------------------
// 7. Role-Based Scope Enforcement & Queries (Ch6 §4.2 & §4.3)
// ---------------------------------------------------------------------------

function resolveAuditScope(authCtx, requested = {}) {
    if (!authCtx || !authCtx.assumedRole || !ALLOWED_AUDIT_ROLES.has(authCtx.assumedRole)) {
        throw new AuditScopeForbiddenError('Active administrative assumed_role is required for Audit Console access.');
    }

    const role = authCtx.assumedRole;
    const tenantId = normalizeUuidOrDeterministic(authCtx.tenantId, DEFAULT_TENANT_ID);
    const actorId = normalizeUuidOrDeterministic(authCtx.actorId, SYSTEM_SCHEDULER_ACTOR_ID);
    const workspaceId = authCtx.workspaceId ? normalizeUuidOrDeterministic(authCtx.workspaceId) : null;

    if (FULL_ACCESS_ROLES.has(role)) {
        return { mode: 'full', role, tenantId, actorId, workspaceId };
    }

    if (role === 'iam-admin') {
        if (requested.domain && requested.domain !== 'iam' && requested.domain !== 'auth') {
            throw new AuditScopeForbiddenError(`Role 'iam-admin' cannot query domain '${requested.domain}'.`);
        }
        return { mode: 'iam', role, tenantId, actorId, workspaceId };
    }

    const allowedDomain = DOMAIN_SCOPED_ROLES[role];
    if (allowedDomain) {
        if (!workspaceId) {
            throw new AuditScopeForbiddenError(`Role '${role}' requires an active workspace_id context.`);
        }
        if (requested.domain && requested.domain !== allowedDomain) {
            throw new AuditScopeForbiddenError(`Role '${role}' cannot query domain '${requested.domain}'.`);
        }
        if (requested.workspace_id) {
            const reqWs = normalizeUuidOrDeterministic(requested.workspace_id);
            if (reqWs !== workspaceId) {
                throw new AuditScopeForbiddenError(`Role '${role}' cannot query workspace '${requested.workspace_id}'.`);
            }
        }
        return { mode: 'domain', role, allowedDomain, tenantId, actorId, workspaceId };
    }

    throw new AuditScopeForbiddenError(`Unsupported role '${role}' for Audit Console.`);
}

function buildScopeWhereClause(scope, isPg) {
    const p = (idx) => (isPg ? `$${idx}` : '?');
    const params = [scope.tenantId];
    let clause = `tenant_id = ${p(1)}`;

    if (scope.mode === 'iam') {
        params.push(scope.actorId);
        clause += ` AND (domain = 'iam' OR (actor_id = ${p(2)} AND action LIKE 'role:%'))`;
    } else if (scope.mode === 'domain') {
        params.push(scope.allowedDomain, scope.workspaceId, scope.actorId);
        clause += ` AND (
            (domain = ${p(2)} AND workspace_id = ${p(3)} AND action NOT LIKE 'role:%' AND action NOT LIKE 'jit:%')
            OR (actor_id = ${p(4)} AND (action LIKE 'role:%' OR action LIKE 'jit:%'))
        )`;
    }

    return { clause, params };
}

function hydrateAuditRow(row) {
    if (!row) return null;
    const parseJson = (v) => {
        if (v === null || v === undefined) return null;
        if (typeof v === 'string') {
            try { return JSON.parse(v); } catch (_) { return v; }
        }
        return v;
    };
    return {
        ...row,
        timestamp: row.timestamp_utc || formatUtcMicros(row.timestamp),
        tenant_seq: Number(row.tenant_seq),
        policy_version: row.policy_version !== null && row.policy_version !== undefined ? Number(row.policy_version) : null,
        diff_before: parseJson(row.diff_before),
        diff_after: parseJson(row.diff_after)
    };
}

async function queryAuditLogs(authCtx, filters = {}, options = {}) {
    const { pgClient = null, sqliteDb = null } = options;
    const resolvedPg = unwrapPgClient(pgClient);
    const scope = resolveAuditScope(authCtx, filters);
    const isPg = Boolean(resolvedPg);
    const p = (idx) => (isPg ? `$${idx}` : '?');

    const { clause: scopeClause, params } = buildScopeWhereClause(scope, isPg);
    const conditions = [scopeClause];

    const addCond = (col, val, op = '=') => {
        if (val !== undefined && val !== null && val !== '') {
            params.push(val);
            conditions.push(`${col} ${op} ${p(params.length)}`);
        }
    };

    addCond('domain', filters.domain);
    if (filters.workspace_id) addCond('workspace_id', normalizeUuidOrDeterministic(filters.workspace_id));
    addCond('action', filters.action);
    addCond('decision', filters.decision ? String(filters.decision).toUpperCase() : null);
    if (filters.actor_id) addCond('actor_id', normalizeUuidOrDeterministic(filters.actor_id));
    addCond('trace_id', filters.trace_id);
    if (filters.jit_lease_id) addCond('jit_lease_id', normalizeUuidOrDeterministic(filters.jit_lease_id));
    addCond('timestamp', filters.from, '>=');
    addCond('timestamp', filters.to, '<=');

    const limit = Math.min(Math.max(Number.parseInt(filters.limit, 10) || 100, 1), 1000);
    const offset = Math.max(Number.parseInt(filters.offset, 10) || 0, 0);
    params.push(limit, offset);

    const selectCols = isPg
        ? `*, to_char(timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS timestamp_utc`
        : `*`;
    const sql = `SELECT ${selectCols} FROM audit_logs WHERE ${conditions.join(' AND ')} ORDER BY tenant_seq DESC LIMIT ${p(params.length - 1)} OFFSET ${p(params.length)}`;

    let rows = [];
    if (resolvedPg) {
        const res = await resolvedPg.query(sql, params);
        rows = res.rows;
    } else {
        const targetSqlite = sqliteDb || (await (async () => { const d = getDefaultSqliteAuditDb(); await d.ready; return d.sqliteDb; })());
        rows = await sqliteAll(targetSqlite, sql, params);
    }

    return {
        scope: { role: scope.role, mode: scope.mode, domain: scope.allowedDomain || 'all', workspace_id: scope.workspaceId },
        count: rows.length,
        logs: rows.map(hydrateAuditRow)
    };
}

async function getAuditSummary(authCtx, { period = '24h' } = {}, options = {}) {
    const { pgClient = null, sqliteDb = null } = options;
    const resolvedPg = unwrapPgClient(pgClient);
    const scope = resolveAuditScope(authCtx, {});
    const isPg = Boolean(resolvedPg);
    const p = (idx) => (isPg ? `$${idx}` : '?');

    const periodMsMap = { '24h': 24 * 3600e3, '7d': 7 * 24 * 3600e3, '30d': 30 * 24 * 3600e3 };
    const sinceIso = formatUtcMicros(new Date(Date.now() - (periodMsMap[period] || periodMsMap['24h'])));

    const { clause: scopeClause, params } = buildScopeWhereClause(scope, isPg);
    params.push(sinceIso);
    const sql = `SELECT domain, action, decision, COUNT(*) AS cnt FROM audit_logs WHERE ${scopeClause} AND timestamp >= ${p(params.length)} GROUP BY domain, action, decision`;

    let rows = [];
    if (resolvedPg) {
        const res = await resolvedPg.query(sql, params);
        rows = res.rows;
    } else {
        const targetSqlite = sqliteDb || (await (async () => { const d = getDefaultSqliteAuditDb(); await d.ready; return d.sqliteDb; })());
        rows = await sqliteAll(targetSqlite, sql, params);
    }

    const summary = {
        period,
        role: scope.role,
        total_events: 0,
        deny_count: 0,
        breakglass_count: 0,
        w12_alerts: {
            passkey_clone_detected: 0,
            session_hijack_suspected: 0,
            recovery_token_issued: 0,
            passkey_policy_violation: 0
        },
        by_domain: {}
    };

    for (const r of rows) {
        const c = Number(r.cnt);
        summary.total_events += c;
        if (r.decision === 'DENY') summary.deny_count += c;
        if (r.action === 'breakglass:used') summary.breakglass_count += c;
        if (r.action === 'auth:passkey_clone_detected') summary.w12_alerts.passkey_clone_detected += c;
        if (r.action === 'auth:session_hijack_suspected') summary.w12_alerts.session_hijack_suspected += c;
        if (r.action === 'auth:recovery_token_issued') summary.w12_alerts.recovery_token_issued += c;
        if (r.action === 'auth:passkey_policy_violation') summary.w12_alerts.passkey_policy_violation += c;
        summary.by_domain[r.domain] = (summary.by_domain[r.domain] || 0) + c;
    }

    return summary;
}

async function getAuditTrace(authCtx, traceId, options = {}) {
    const { pgClient = null, sqliteDb = null } = options;
    const resolvedPg = unwrapPgClient(pgClient);
    const scope = resolveAuditScope(authCtx, {});
    const isPg = Boolean(resolvedPg);
    const p = (idx) => (isPg ? `$${idx}` : '?');

    const { clause: scopeClause, params } = buildScopeWhereClause(scope, isPg);
    params.push(String(traceId));
    const selectCols = isPg
        ? `*, to_char(timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS timestamp_utc`
        : `*`;
    const sql = `SELECT ${selectCols} FROM audit_logs WHERE ${scopeClause} AND trace_id = ${p(params.length)} ORDER BY tenant_seq ASC`;

    let rows = [];
    if (resolvedPg) {
        const res = await resolvedPg.query(sql, params);
        rows = res.rows;
    } else {
        const targetSqlite = sqliteDb || (await (async () => { const d = getDefaultSqliteAuditDb(); await d.ready; return d.sqliteDb; })());
        rows = await sqliteAll(targetSqlite, sql, params);
    }

    if (rows.length === 0) {
        throw new AuditScopeForbiddenError(`Trace '${traceId}' is not accessible within your audit scope.`, 'TRACE_OUT_OF_SCOPE');
    }

    return {
        trace_id: traceId,
        count: rows.length,
        events: rows.map(hydrateAuditRow)
    };
}

function escapeCsvCell(val) {
    if (val === null || val === undefined) return '';
    let s = typeof val === 'object' ? JSON.stringify(val) : String(val);
    if (/^[=+\-@\t\r]/.test(s)) {
        s = `'${s}`;
    }
    if (/[",\n\r]/.test(s)) {
        return `"${s.replace(/"/g, '""')}"`;
    }
    return s;
}

async function exportAuditLogs(authCtx, filters = {}, { format = 'json', pgClient = null, sqliteDb = null } = {}) {
    if (!authCtx || !VERIFY_EXPORT_ROLES.has(authCtx.assumedRole)) {
        throw new AuditScopeForbiddenError('Export is restricted to audit-admin and pdp-admin.');
    }

    const result = await queryAuditLogs(authCtx, { ...filters, limit: filters.limit || 1000 }, { pgClient, sqliteDb });

    await appendAuditEvent({
        tenant_id: authCtx.tenantId,
        workspace_id: authCtx.workspaceId || null,
        actor_id: authCtx.actorId,
        actor_role: authCtx.actorRole || 'user',
        assumed_role: authCtx.assumedRole,
        role_session_id: authCtx.roleSessionId || null,
        operation_mode: authCtx.operationMode || 'solo',
        domain: 'audit',
        resource_type: 'audit_log',
        resource_id: null,
        action: 'audit:export',
        decision: 'ALLOW',
        diff_after: { format, exported_count: result.count, filters },
        trace_id: authCtx.traceId || generateUuidV7(),
        ip_address: authCtx.ipAddress || '127.0.0.1',
        user_agent: authCtx.userAgent || 'unknown'
    }, { pgClient, sqliteDb, failClosed: true });

    if (String(format).toLowerCase() === 'csv') {
        const columns = [
            'tenant_seq', 'event_id', 'timestamp', 'tenant_id', 'workspace_id',
            'actor_id', 'actor_role', 'assumed_role', 'role_session_id', 'jit_lease_id',
            'approved_by', 'approval_method', 'operation_mode', 'reason', 'domain',
            'resource_type', 'resource_id', 'action', 'decision', 'policy_version',
            'diff_before', 'diff_after',
            'trace_id', 'ip_address', 'user_agent', 'prev_hash', 'integrity_hash'
        ];
        const header = columns.join(',');
        const lines = result.logs.map((row) => columns.map((c) => escapeCsvCell(row[c])).join(','));
        return {
            contentType: 'text/csv; charset=utf-8',
            filename: `ea-audit-export-${Date.now()}.csv`,
            body: [header, ...lines].join('\n')
        };
    }

    return {
        contentType: 'application/json; charset=utf-8',
        filename: `ea-audit-export-${Date.now()}.json`,
        body: JSON.stringify({ exported_at: formatUtcMicros(new Date()), count: result.count, logs: result.logs }, null, 2)
    };
}

module.exports = {
    SYSTEM_SCHEDULER_ACTOR_ID,
    DEFAULT_TENANT_ID,
    VERIFY_EXPORT_ROLES,
    ALLOWED_AUDIT_ROLES,
    AuditScopeForbiddenError,
    AuditWriteError,
    sha256Hex,
    hashCredentialId,
    generateUuidV7,
    formatUtcMicros,
    normalizeUuidOrDeterministic,
    normalizeIpHost,
    jcsCanonicalize,
    computeGenesisHash,
    buildCanonicalEventObject,
    computeIntegrityHash,
    sanitizeAuditPayload,
    initSqliteAuditSchema,
    getDefaultSqliteAuditDb,
    appendAuditEvent,
    createAnchorCheckpoint,
    getLatestAnchor,
    verifyAnchorSignature,
    startAnchorScheduler,
    ensureAnchorSchedulerStarted,
    toWellFormedSafe,
    verifyAuditChain,
    resolveAuditScope,
    queryAuditLogs,
    getAuditSummary,
    getAuditTrace,
    exportAuditLogs
};
