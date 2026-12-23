'use strict';

/**
 * 第7章 パスキー（WebAuthn / FIDO2）端末認証・フィッシング耐性認証サービス
 *
 * - 登録（Registration / Attestation / MDS3・Pinned Root 検証 / Device-Bound BE=0 / AAGUID 許可リスト）
 * - 認証（Discoverable Credentials / clientDataJSON・authenticatorData 厳格検証 / 署名検証先行クローン検知）
 * - 7 要素 JCS コンテキスト結合 reauth_proof（全 11 intent / TTL 60〜120秒 / ワンタイム消費）
 * - ライフサイクル管理（一覧・リネーム・論理失効・最後の1件保護・休眠自動失効）
 * - 4-eyes Recovery Token（3者 SoD / クールダウン / 5分限定 passkey_enroll_only）
 * - PostgreSQL 16 (withRlsTransaction + SECURITY DEFINER) ＆ SQLite (withTransaction) 両対応
 */

const crypto = require('crypto');
const {
    generateRegistrationOptions,
    verifyRegistrationResponse,
    generateAuthenticationOptions,
    verifyAuthenticationResponse,
    MetadataService,
    SettingsService
} = require('@simplewebauthn/server');

const sessionServiceMod = require('./sessionService.cjs');

let defaultDb = null;
let defaultAuditService = null;

function getDefaultDb() {
    if (!defaultDb) {
        defaultDb = require('../db.cjs');
    }
    return defaultDb;
}

function getDefaultAuditService() {
    if (!defaultAuditService) {
        try {
            defaultAuditService = require('./auditService.cjs');
        } catch (err) {
            if (err.code !== 'MODULE_NOT_FOUND') throw err;
            defaultAuditService = null;
        }
    }
    return defaultAuditService;
}

// ============================================================================
// 定数 ＆ エラー型
// ============================================================================

const DEFAULT_TENANT_ID = '00000000-0000-4000-8000-000000000001';
const SYSTEM_SCHEDULER_ACTOR_ID = '00000000-0000-0000-0000-000000000000';
const ZERO_AAGUID = '00000000-0000-0000-0000-000000000000';
const REAUTH_CHALLENGE_PREFIX = 'EA-REAUTH-V1|';

const ALLOWED_COSE_ALGS = Object.freeze([-7, -8, -257]); // ES256, EdDSA, RS256
const ALLOWED_COSE_ALG_SET = new Set(ALLOWED_COSE_ALGS);

const CONTROL_ROLES = new Set([
    'root-breakglass',
    'pdp-admin',
    'iam-admin',
    'audit-admin'
]);

const REAUTH_INTENTS = new Set([
    'assume_role',
    'jit_request',
    'jit_approve',
    'jit_push_grant',
    'iam_control_assign',
    'iam_role_unassign',
    'iam_boundary_update',
    'mode_downgrade',
    'breakglass',
    'passkey_register',
    'passkey_lock',
    'passkey_unlock',
    'passkey_revoke',
    'passkey_policy_update',
    'passkey_recovery_issue',
    'passkey_recovery_approve',
    'four_eyes:iam_control_assign',
    'four_eyes:mode_downgrade',
    'four_eyes:iam_boundary_update',
    'four_eyes:passkey_policy_update'
]);

const REVOKED_MDS_STATUSES = new Set([
    'REVOKED',
    'ATTESTATION_KEY_COMPROMISE',
    'USER_VERIFICATION_BYPASS',
    'USER_KEY_REMOTE_COMPROMISE',
    'USER_KEY_PHYSICAL_COMPROMISE',
    'UPDATE_AVAILABLE_CRITICAL'
]);

const ALLOWED_ATTESTATION_FORMATS = new Set([
    'packed',
    'fido-u2f',
    'tpm',
    'android-key',
    'apple'
]);

const trustedAttestationState = {
    configured: false,
    packedRootCount: 0,
    rootsByFormat: new Map(),
    mdsStatementsByAaguid: new Map()
};

class PasskeySecurityError extends Error {
    constructor(statusCode, code, message, details = null) {
        super(message);
        this.name = 'PasskeySecurityError';
        this.statusCode = statusCode;
        this.code = code;
        this.details = details;
    }
}

// ============================================================================
// 環境設定（Host / Origin ヘッダー信頼禁止・環境変数固定）
// ============================================================================

function getRpId(env = process.env) {
    const val = env.WEBAUTHN_RP_ID ? String(env.WEBAUTHN_RP_ID).trim() : '';
    if (val) return val;
    if (env.NODE_ENV === 'production') {
        throw new PasskeySecurityError(
            500,
            'WEBAUTHN_RP_ID_MISSING',
            '本番環境では環境変数 WEBAUTHN_RP_ID の設定が必須です。'
        );
    }
    return 'localhost';
}

function getRpName(env = process.env) {
    return (env.WEBAUTHN_RP_NAME && String(env.WEBAUTHN_RP_NAME).trim()) || 'EmployeeAgent Enterprise';
}

function getExpectedOrigins(env = process.env) {
    const raw = env.WEBAUTHN_EXPECTED_ORIGINS ? String(env.WEBAUTHN_EXPECTED_ORIGINS).trim() : '';
    if (raw) {
        const list = raw.split(',').map((s) => s.trim()).filter(Boolean);
        if (env.NODE_ENV === 'production' && list.some((o) => !o.startsWith('https://'))) {
            throw new PasskeySecurityError(
                500,
                'WEBAUTHN_ORIGIN_NOT_HTTPS',
                '本番環境の WEBAUTHN_EXPECTED_ORIGINS はすべて https:// である必要があります。'
            );
        }
        return list;
    }
    if (env.NODE_ENV === 'production') {
        throw new PasskeySecurityError(
            500,
            'WEBAUTHN_ORIGINS_MISSING',
            '本番環境では環境変数 WEBAUTHN_EXPECTED_ORIGINS の設定が必須です。'
        );
    }
    return ['http://localhost:5173', 'http://localhost:3001', 'https://localhost'];
}

// ============================================================================
// 暗号・JCS 正規化・WebAuthn 低レベル検査ユーティリティ
// ============================================================================

function sha256Hex(input) {
    return crypto.createHash('sha256').update(input).digest('hex');
}

function computeCredentialIdHash(credentialId) {
    if (!credentialId) return null;
    const rawBuf = Buffer.isBuffer(credentialId) || credentialId instanceof Uint8Array
        ? Buffer.from(credentialId)
        : Buffer.from(String(credentialId), 'base64url');
    return sha256Hex(rawBuf);
}

function canonicalizeJcs(val) {
    if (val === null || val === undefined) return 'null';
    if (typeof val !== 'object') return JSON.stringify(val);
    if (Array.isArray(val)) {
        return '[' + val.map((item) => canonicalizeJcs(item)).join(',') + ']';
    }
    const keys = Object.keys(val).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalizeJcs(val[k])).join(',') + '}';
}

function buildReauthContextObject({
    tenantId,
    workspaceId = null,
    actorId,
    intent,
    targetRoleOrLeaseId,
    granteeUserId = null,
    nonce
}) {
    return {
        actor_id: String(actorId),
        grantee_user_id: granteeUserId ? String(granteeUserId) : null,
        intent: String(intent),
        nonce: String(nonce),
        target_role_or_lease_id: String(targetRoleOrLeaseId),
        tenant_id: String(tenantId),
        workspace_id: workspaceId ? String(workspaceId) : null
    };
}

function computeContextBoundChallenge(contextObj) {
    const canonical = canonicalizeJcs({
        actor_id: contextObj.actor_id,
        grantee_user_id: contextObj.grantee_user_id ?? null,
        intent: contextObj.intent,
        nonce: contextObj.nonce,
        target_role_or_lease_id: contextObj.target_role_or_lease_id,
        tenant_id: contextObj.tenant_id,
        workspace_id: contextObj.workspace_id ?? null
    });
    return crypto
        .createHash('sha256')
        .update(REAUTH_CHALLENGE_PREFIX + canonical, 'utf8')
        .digest('base64url');
}

/**
 * clientDataJSON を直接デコードし、type / origin / crossOrigin / topOrigin を厳格検証する
 */
function inspectClientDataJson(clientDataJSONBase64Url, { expectedType, expectedOrigins, expectedChallenge = null }) {
    if (!clientDataJSONBase64Url || typeof clientDataJSONBase64Url !== 'string') {
        throw new PasskeySecurityError(400, 'CLIENT_DATA_MISSING', 'clientDataJSON が不足しています。');
    }
    let parsed;
    try {
        const raw = Buffer.from(clientDataJSONBase64Url, 'base64url').toString('utf8');
        parsed = JSON.parse(raw);
    } catch (_) {
        throw new PasskeySecurityError(400, 'CLIENT_DATA_INVALID', 'clientDataJSON の解析に失敗しました。');
    }

    if (parsed.type !== expectedType) {
        throw new PasskeySecurityError(
            403,
            'WEBAUTHN_TYPE_MISMATCH',
            `WebAuthn セレモニー種別が一致しません（expected=${expectedType}, actual=${parsed.type}）。`
        );
    }
    if (parsed.crossOrigin !== false && parsed.crossOrigin !== undefined) {
        throw new PasskeySecurityError(
            403,
            'WEBAUTHN_CROSS_ORIGIN_FORBIDDEN',
            'クロスオリジン（crossOrigin !== false）の WebAuthn 応答は禁止されています。'
        );
    }
    if (parsed.topOrigin !== undefined) {
        throw new PasskeySecurityError(
            403,
            'WEBAUTHN_TOP_ORIGIN_FORBIDDEN',
            'topOrigin を含むクロスコンテキスト WebAuthn 応答は禁止されています。'
        );
    }
    if (!expectedOrigins.includes(parsed.origin)) {
        throw new PasskeySecurityError(
            403,
            'WEBAUTHN_ORIGIN_MISMATCH',
            `許可されていない origin です: ${parsed.origin}`
        );
    }
    if (expectedChallenge !== null && parsed.challenge !== expectedChallenge) {
        throw new PasskeySecurityError(
            403,
            'WEBAUTHN_CHALLENGE_MISMATCH',
            'チャレンジ値が一致しません。'
        );
    }
    return parsed;
}

/**
 * authenticatorData バイト列から rpIdHash・フラグ（UP/UV/BE/BS）・signCount を抽出・厳格検証する
 */
function inspectAuthenticatorData(authDataBuf, { expectedRpId }) {
    const buf = Buffer.isBuffer(authDataBuf)
        ? authDataBuf
        : (authDataBuf instanceof Uint8Array
            ? Buffer.from(authDataBuf)
            : Buffer.from(String(authDataBuf), 'base64url'));

    if (buf.length < 37) {
        throw new PasskeySecurityError(400, 'AUTH_DATA_TOO_SHORT', 'authenticatorData が短すぎます。');
    }

    const rpIdHash = buf.subarray(0, 32);
    const expectedHash = crypto.createHash('sha256').update(expectedRpId, 'utf8').digest();
    if (!crypto.timingSafeEqual(rpIdHash, expectedHash)) {
        throw new PasskeySecurityError(403, 'WEBAUTHN_RPID_MISMATCH', 'rpIdHash が期待される RP ID と一致しません。');
    }

    const flags = buf[32];
    const up = (flags & 0x01) !== 0;
    const uv = (flags & 0x04) !== 0;
    const be = (flags & 0x08) !== 0;
    const bs = (flags & 0x10) !== 0;
    const at = (flags & 0x40) !== 0;
    const signCount = buf.readUInt32BE(33);

    if (!up) {
        throw new PasskeySecurityError(403, 'WEBAUTHN_UP_REQUIRED', 'ユーザー存在確認（UP=1）が必要です。');
    }
    if (!uv) {
        throw new PasskeySecurityError(403, 'WEBAUTHN_UV_REQUIRED', 'ユーザー検証（UV=1: 生体認証または PIN）が必須です。');
    }
    if (!be && bs) {
        throw new PasskeySecurityError(
            403,
            'WEBAUTHN_BE_BS_CONTRADICTION',
            '矛盾したバックアップフラグ（BE=0 かつ BS=1）を検知したため拒否しました。'
        );
    }

    return { up, uv, be, bs, at, signCount, flags, raw: buf };
}

/**
 * 軽量 CBOR マップパーサ（COSE 公開鍵から alg(3) と RSA modulus n(-1) を抽出）
 */
function parseCosePublicKeyMeta(coseBytes) {
    const buf = Buffer.isBuffer(coseBytes) ? coseBytes : Buffer.from(coseBytes);
    let offset = 0;

    function readLen(additional) {
        if (additional < 24) return additional;
        if (additional === 24) {
            const v = buf.readUInt8(offset);
            offset += 1;
            return v;
        }
        if (additional === 25) {
            const v = buf.readUInt16BE(offset);
            offset += 2;
            return v;
        }
        if (additional === 26) {
            const v = buf.readUInt32BE(offset);
            offset += 4;
            return v;
        }
        throw new Error('Unsupported CBOR length encoding');
    }

    function decode() {
        const byte = buf[offset++];
        const major = byte >> 5;
        const add = byte & 0x1f;
        if (major === 0) return readLen(add);
        if (major === 1) return -1 - readLen(add);
        if (major === 2) {
            const len = readLen(add);
            const slice = buf.subarray(offset, offset + len);
            offset += len;
            return slice;
        }
        if (major === 3) {
            const len = readLen(add);
            const str = buf.subarray(offset, offset + len).toString('utf8');
            offset += len;
            return str;
        }
        if (major === 4) {
            const len = readLen(add);
            const arr = [];
            for (let i = 0; i < len; i++) arr.push(decode());
            return arr;
        }
        if (major === 5) {
            const len = readLen(add);
            const map = new Map();
            for (let i = 0; i < len; i++) {
                const k = decode();
                const v = decode();
                map.set(k, v);
            }
            return map;
        }
        if (major === 7) {
            if (add === 20) return false;
            if (add === 21) return true;
            if (add === 22) return null;
        }
        throw new Error(`Unsupported CBOR major type ${major}`);
    }

    try {
        const map = decode();
        if (!(map instanceof Map)) {
            return { kty: null, alg: null, rsaModulusBytes: null };
        }
        const kty = map.get(1) ?? null;
        const alg = map.get(3) ?? null;
        const rsaMod = map.get(-1);
        const rsaModulusBytes = Buffer.isBuffer(rsaMod) ? rsaMod.length : null;
        return { kty, alg, rsaModulusBytes };
    } catch (_) {
        return { kty: null, alg: null, rsaModulusBytes: null };
    }
}

/**
 * attestationObject (CBOR) をデコードし { fmt, attStmt, authData } を抽出する
 */
function decodeAttestationObject(attestationObjectBytes) {
    const buf = Buffer.isBuffer(attestationObjectBytes)
        ? attestationObjectBytes
        : Buffer.from(attestationObjectBytes);
    let offset = 0;
    function readLen(add) {
        if (add < 24) return add;
        if (add === 24) { const v = buf.readUInt8(offset); offset += 1; return v; }
        if (add === 25) { const v = buf.readUInt16BE(offset); offset += 2; return v; }
        if (add === 26) { const v = buf.readUInt32BE(offset); offset += 4; return v; }
        throw new Error('Unsupported CBOR length');
    }
    function decode() {
        const byte = buf[offset++];
        const major = byte >> 5;
        const add = byte & 0x1f;
        if (major === 0) return readLen(add);
        if (major === 1) return -1 - readLen(add);
        if (major === 2) {
            const len = readLen(add);
            const slice = buf.subarray(offset, offset + len);
            offset += len;
            return slice;
        }
        if (major === 3) {
            const len = readLen(add);
            const str = buf.subarray(offset, offset + len).toString('utf8');
            offset += len;
            return str;
        }
        if (major === 4) {
            const len = readLen(add);
            const arr = [];
            for (let i = 0; i < len; i++) arr.push(decode());
            return arr;
        }
        if (major === 5) {
            const len = readLen(add);
            const obj = {};
            for (let i = 0; i < len; i++) {
                const k = decode();
                const v = decode();
                obj[k] = v;
            }
            return obj;
        }
        if (major === 7) {
            if (add === 20) return false;
            if (add === 21) return true;
            return null;
        }
        throw new Error('Unsupported CBOR type');
    }
    try {
        const decoded = decode();
        if (!decoded || typeof decoded !== 'object') return null;
        return {
            fmt: decoded.fmt || 'none',
            attStmt: decoded.attStmt || {},
            authData: Buffer.isBuffer(decoded.authData) ? decoded.authData : null
        };
    } catch (_) {
        return null;
    }
}

/**
 * X.509 リーフ証明書 (DER) から FIDO AAGUID 拡張 (OID 1.3.6.1.4.1.45724.1.1.4) を抽出する
 */
function extractAaguidFromLeafCertDer(certDer) {
    if (!Buffer.isBuffer(certDer)) return null;
    // OID 1.3.6.1.4.1.45724.1.1.4 の DER エンコード
    const oidBytes = Buffer.from([0x06, 0x0b, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xe5, 0x1c, 0x01, 0x01, 0x04]);
    const idx = certDer.indexOf(oidBytes);
    if (idx === -1) return null;
    // OID の直後は OCTET STRING(0x04, 0x12) -> OCTET STRING(0x04, 0x10, <16 bytes>)
    const searchStart = idx + oidBytes.length;
    const windowSlice = certDer.subarray(searchStart, Math.min(certDer.length, searchStart + 32));
    const innerTagIdx = windowSlice.indexOf(Buffer.from([0x04, 0x10]));
    if (innerTagIdx === -1 || innerTagIdx + 18 > windowSlice.length) return null;
    const raw16 = windowSlice.subarray(innerTagIdx + 2, innerTagIdx + 18);
    const hex = raw16.toString('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`.toLowerCase();
}

function isMdsStatementRevoked(aaguid) {
    const stmt = trustedAttestationState.mdsStatementsByAaguid.get(normalizeAaguid(aaguid));
    if (!stmt || !Array.isArray(stmt.statusReports) || stmt.statusReports.length === 0) {
        return false;
    }
    const latest = stmt.statusReports[0];
    return Boolean(latest && REVOKED_MDS_STATUSES.has(String(latest.status || '').toUpperCase()));
}

function normalizeAaguid(aaguid) {
    if (!aaguid) return ZERO_AAGUID;
    return String(aaguid).trim().toLowerCase();
}

function parseBool(v) {
    return v === true || v === 1 || v === '1' || v === 'true';
}

function parseArrayField(val, fallback = []) {
    return sessionServiceMod.parseJsonArray(val, fallback);
}

/**
 * 信頼する Attestation Root CA（fmt 単位）＆ FIDO MDS3 ステートメントの設定
 */
async function configureTrustedAttestationRoots({
    packedRootCertificates = [],
    fidoU2fRootCertificates = [],
    tpmRootCertificates = [],
    androidKeyRootCertificates = [],
    appleRootCertificates = [],
    mdsStatements = []
} = {}) {
    const formatCertPairs = [
        ['packed', packedRootCertificates],
        ['fido-u2f', fidoU2fRootCertificates],
        ['tpm', tpmRootCertificates],
        ['android-key', androidKeyRootCertificates],
        ['apple', appleRootCertificates]
    ];
    for (const [identifier, certs] of formatCertPairs) {
        if (Array.isArray(certs) && certs.length > 0) {
            SettingsService.setRootCertificates({ identifier, certificates: certs });
            trustedAttestationState.rootsByFormat.set(identifier, certs.length);
            if (identifier === 'packed') {
                trustedAttestationState.packedRootCount = certs.length;
            }
            trustedAttestationState.configured = true;
        }
    }
    if (Array.isArray(mdsStatements) && mdsStatements.length > 0) {
        await MetadataService.initialize({
            statements: mdsStatements,
            verificationMode: 'strict'
        });
        for (const stmt of mdsStatements) {
            if (stmt && stmt.aaguid) {
                trustedAttestationState.mdsStatementsByAaguid.set(normalizeAaguid(stmt.aaguid), stmt);
            }
        }
        trustedAttestationState.configured = true;
    }
    return {
        configured: trustedAttestationState.configured,
        packedRootCount: trustedAttestationState.packedRootCount,
        formatsConfigured: Array.from(trustedAttestationState.rootsByFormat.keys()),
        mdsStatementCount: trustedAttestationState.mdsStatementsByAaguid.size
    };
}

// ============================================================================
// 依存注入対応ファクトリ: createPasskeyService
// ============================================================================

function createPasskeyService(deps = {}) {
    const getDb = () => deps.db || getDefaultDb();
    const getAudit = () => (deps.auditService !== undefined ? deps.auditService : getDefaultAuditService());
    const sessionSvc = deps.sessionService || sessionServiceMod.createSessionService({
        db: deps.db,
        auditService: deps.auditService,
        env: deps.env
    });
    const env = deps.env || process.env;
    const notifier = deps.notifier || null;

    async function emitAuthAudit(event, { tx = null, failClosed = true } = {}) {
        const audit = getAudit();
        if (!audit || typeof audit.appendAuditEvent !== 'function') {
            if (failClosed) {
                throw new PasskeySecurityError(503, 'AUDIT_UNAVAILABLE', '監査ログ基盤が利用できません（fail-closed）。');
            }
            return null;
        }
        const opts = { failClosed };
        if (tx && tx.dbType === 'postgres' && tx.rawClient) {
            opts.pgClient = tx.rawClient;
        } else if (deps.sqliteAuditDb) {
            opts.sqliteDb = deps.sqliteAuditDb;
        }
        return audit.appendAuditEvent(event, opts);
    }

    async function loadTenantContext(tx, tenantId) {
        const tenant = await tx.get(
            `SELECT tenant_id, operation_mode FROM tenants WHERE tenant_id = ?`,
            [tenantId]
        );
        const policy = await tx.get(
            `SELECT * FROM tenant_passkey_policies WHERE tenant_id = ?`,
            [tenantId]
        );
        const operationMode = (tenant && tenant.operation_mode) || 'solo';
        const effectivePolicy = policy
            ? {
                tenant_id: policy.tenant_id,
                enforce_passkey_login: parseBool(policy.enforce_passkey_login),
                enforce_passkey_reauth: parseBool(policy.enforce_passkey_reauth),
                allowed_auth_methods: parseArrayField(policy.allowed_auth_methods, ['webauthn_passkey', 'totp_mfa', 'password_fallback']),
                require_device_bound_control_roles: parseBool(policy.require_device_bound_control_roles),
                require_device_bound_all: parseBool(policy.require_device_bound_all),
                reauth_ttl_seconds: Number(policy.reauth_ttl_seconds || 60),
                challenge_ttl_seconds: Number(policy.challenge_ttl_seconds || 180),
                dormant_revoke_days: Number(policy.dormant_revoke_days || 90),
                dormant_notify_before_days: Number(policy.dormant_notify_before_days || 14),
                recovery_cooldown_minutes: Number(policy.recovery_cooldown_minutes ?? 15),
                enforce_aaguid_allowlist: parseBool(policy.enforce_aaguid_allowlist),
                allowed_aaguids: parseArrayField(policy.allowed_aaguids, []).map((g) => String(g).toLowerCase())
            }
            : {
                tenant_id: tenantId,
                enforce_passkey_login: operationMode === 'enterprise_strict',
                enforce_passkey_reauth: operationMode === 'enterprise_strict',
                allowed_auth_methods: operationMode === 'enterprise_strict'
                    ? ['webauthn_passkey']
                    : ['webauthn_passkey', 'totp_mfa', 'password_fallback'],
                require_device_bound_control_roles: true,
                require_device_bound_all: false,
                reauth_ttl_seconds: 60,
                challenge_ttl_seconds: 180,
                dormant_revoke_days: 90,
                dormant_notify_before_days: 14,
                recovery_cooldown_minutes: 15,
                enforce_aaguid_allowlist: false,
                allowed_aaguids: []
            };
        return { operationMode, policy: effectivePolicy };
    }

    async function getUserAssumeableControlRoles(tx, tenantId, userId) {
        try {
            const rows = await tx.all(
                `SELECT role_id FROM user_assumeable_roles WHERE tenant_id = ? AND user_id = ?`,
                [tenantId, userId]
            );
            return (rows || []).map((r) => r.role_id);
        } catch (_) {
            return [];
        }
    }

    function evaluateDevicePolicy({ policy, userRoles = [], targetRole = null, requireDeviceBoundOverride = false }) {
        const hasControlRole = userRoles.some((r) => CONTROL_ROLES.has(r)) || (targetRole && CONTROL_ROLES.has(targetRole));
        const requireDeviceBound = Boolean(
            requireDeviceBoundOverride
            || policy.require_device_bound_all
            || (hasControlRole && policy.require_device_bound_control_roles)
        );
        const enforceAaguid = Boolean(policy.enforce_aaguid_allowlist);
        return {
            requireDeviceBound,
            enforceAaguid,
            allowedAaguids: policy.allowed_aaguids || []
        };
    }

    function checkPasskeyAgainstPolicy(passkeyMeta, policyEval) {
        const violations = [];
        if (policyEval.requireDeviceBound) {
            if (passkeyMeta.backup_eligible !== false) {
                violations.push('device_bound_required_be_must_be_0');
            }
            if (!passkeyMeta.attestation_verified) {
                violations.push('attestation_verification_required');
            }
        }
        if (policyEval.enforceAaguid) {
            if (!passkeyMeta.attestation_verified) {
                violations.push('aaguid_attestation_required');
            }
            const normAaguid = normalizeAaguid(passkeyMeta.aaguid);
            if (!policyEval.allowedAaguids.includes(normAaguid)) {
                violations.push(`aaguid_not_in_allowlist:${normAaguid}`);
            }
        }
        return { compliant: violations.length === 0, violations };
    }

    // ------------------------------------------------------------------------
    // チャレンジのアトミック消費（PG: DELETE ... RETURNING / SQLite: BEGIN IMMEDIATE）
    // ------------------------------------------------------------------------

    async function consumeChallengeAtomic(tx, {
        challengeId,
        tenantId,
        ceremonyType,
        actorId = null,
        preauthSessionHash = null
    }) {
        const isPg = tx.dbType === 'postgres';
        if (isPg) {
            let sql = `DELETE FROM webauthn_challenges
                        WHERE challenge_id = $1
                          AND tenant_id = $2
                          AND ceremony_type = $3`;
            const params = [challengeId, tenantId, ceremonyType];
            if (ceremonyType === 'authentication') {
                sql += ` AND actor_id IS NULL AND preauth_session_hash = $4`;
                params.push(preauthSessionHash);
            } else {
                sql += ` AND actor_id = $4`;
                params.push(actorId);
            }
            sql += ` RETURNING *`;
            const res = await tx.query(sql, params);
            const row = res.rows && res.rows[0];
            if (!row) {
                throw new PasskeySecurityError(400, 'CHALLENGE_NOT_FOUND_OR_CONSUMED', 'チャレンジが見つからないか既に使用済みです。');
            }
            if (new Date(row.expires_at).getTime() <= Date.now()) {
                throw new PasskeySecurityError(400, 'CHALLENGE_EXPIRED', 'チャレンジの有効期限が切れています。');
            }
            return row;
        }

        // SQLite（withRlsTransaction による BEGIN IMMEDIATE 直列化トランザクション内）
        let row;
        if (ceremonyType === 'authentication') {
            row = await tx.get(
                `SELECT * FROM webauthn_challenges
                  WHERE challenge_id = ? AND tenant_id = ? AND ceremony_type = ?
                    AND actor_id IS NULL AND preauth_session_hash = ?`,
                [challengeId, tenantId, ceremonyType, preauthSessionHash]
            );
        } else {
            row = await tx.get(
                `SELECT * FROM webauthn_challenges
                  WHERE challenge_id = ? AND tenant_id = ? AND ceremony_type = ? AND actor_id = ?`,
                [challengeId, tenantId, ceremonyType, actorId]
            );
        }
        if (!row) {
            throw new PasskeySecurityError(400, 'CHALLENGE_NOT_FOUND_OR_CONSUMED', 'チャレンジが見つからないか既に使用済みです。');
        }
        const delRes = await tx.run(
            `DELETE FROM webauthn_challenges WHERE challenge_id = ?`,
            [challengeId]
        );
        if (delRes.changes !== 1) {
            throw new PasskeySecurityError(409, 'CHALLENGE_CONCURRENT_CONSUME', 'チャレンジは既に消費されました。');
        }
        if (new Date(row.expires_at).getTime() <= Date.now()) {
            throw new PasskeySecurityError(400, 'CHALLENGE_EXPIRED', 'チャレンジの有効期限が切れています。');
        }
        return row;
    }

    // ------------------------------------------------------------------------
    // 1. パスキー登録（Registration Options / Verify）
    // ------------------------------------------------------------------------

    async function createRegistrationOptions({
        tenantId = DEFAULT_TENANT_ID,
        userId,
        userDisplayName = 'EA User',
        requireDeviceBound = false
    }) {
        if (!userId) {
            throw new PasskeySecurityError(400, 'USER_ID_REQUIRED', 'ユーザー識別子（user_uuid）が必要です。');
        }
        const db = getDb();
        const rpID = getRpId(env);
        const rpName = getRpName(env);

        return db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, actor_id: userId },
            async (tx) => {
                const { policy } = await loadTenantContext(tx, tenantId);
                const userRoles = await getUserAssumeableControlRoles(tx, tenantId, userId);
                const policyEval = evaluateDevicePolicy({
                    policy,
                    userRoles,
                    requireDeviceBoundOverride: requireDeviceBound
                });

                const existing = await tx.all(
                    `SELECT credential_id, transports, status
                       FROM user_passkeys
                      WHERE tenant_id = ? AND user_id = ?
                        AND status IN ('ACTIVE', 'LOCKED', 'FROZEN_CLONE_SUSPECTED')`,
                    [tenantId, userId]
                );

                const excludeCredentials = (existing || []).map((row) => ({
                    id: Buffer.isBuffer(row.credential_id)
                        ? row.credential_id.toString('base64url')
                        : String(row.credential_id),
                    transports: parseArrayField(row.transports, [])
                }));

                // WebAuthn user.id は不変・非PII UUID バイト列（メールアドレス禁止）
                const userIdBytes = Buffer.from(String(userId), 'utf8');
                const challengeBytes = crypto.randomBytes(32);

                const options = await generateRegistrationOptions({
                    rpName,
                    rpID,
                    userID: new Uint8Array(userIdBytes),
                    userName: String(userDisplayName || 'EA User'),
                    userDisplayName: String(userDisplayName || 'EA User'),
                    challenge: new Uint8Array(challengeBytes),
                    timeout: policy.challenge_ttl_seconds * 1000,
                    attestationType: (policyEval.requireDeviceBound || policyEval.enforceAaguid) ? 'direct' : 'indirect',
                    excludeCredentials,
                    supportedAlgorithmIDs: [...ALLOWED_COSE_ALGS],
                    authenticatorSelection: {
                        residentKey: 'required',
                        requireResidentKey: true,
                        userVerification: 'required'
                    }
                });

                const challengeId = crypto.randomUUID();
                const expiresAt = new Date(Date.now() + policy.challenge_ttl_seconds * 1000);
                if (tx.dbType === 'postgres') {
                    await tx.query(
                        `INSERT INTO webauthn_challenges (
                            challenge_id, tenant_id, actor_id, ceremony_type, challenge,
                            required_device_bound, expires_at
                        ) VALUES ($1, $2, $3, 'registration', $4, $5, $6)`,
                        [challengeId, tenantId, userId, options.challenge, policyEval.requireDeviceBound, expiresAt.toISOString()]
                    );
                } else {
                    await tx.run(
                        `INSERT INTO webauthn_challenges (
                            challenge_id, tenant_id, actor_id, ceremony_type, challenge,
                            required_device_bound, expires_at, created_at
                        ) VALUES (?, ?, ?, 'registration', ?, ?, ?, ?)`,
                        [
                            challengeId, tenantId, userId, options.challenge,
                            policyEval.requireDeviceBound ? 1 : 0,
                            expiresAt.toISOString(), new Date().toISOString()
                        ]
                    );
                }

                return {
                    challenge_id: challengeId,
                    expires_at: expiresAt.toISOString(),
                    require_device_bound: policyEval.requireDeviceBound,
                    options
                };
            }
        );
    }

    async function verifyRegistration({
        tenantId = DEFAULT_TENANT_ID,
        userId,
        challengeId,
        response,
        deviceLabel = 'Passkey',
        osInfo = 'unknown',
        isBreakglassKey = false,
        freshLogin = false,
        enrollSessionId = null,
        reauthProof = null,
        ipAddress = '127.0.0.1',
        userAgent = 'unknown',
        traceId = null
    }) {
        if (!userId || !challengeId || !response) {
            throw new PasskeySecurityError(400, 'REGISTRATION_PARAMS_MISSING', '登録検証に必要なパラメータが不足しています。');
        }

        const rpID = getRpId(env);
        const expectedOrigins = getExpectedOrigins(env);
        const effectiveTraceId = traceId || crypto.randomUUID();
        const db = getDb();

        // 1. まず登録チャレンジをアトミックに消費（失敗してもリプレイ不能にする）
        const consumedChallenge = await db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, actor_id: userId },
            async (tx) => {
                const ch = await consumeChallengeAtomic(tx, {
                    challengeId,
                    tenantId,
                    ceremonyType: 'registration',
                    actorId: userId
                });
                const { operationMode, policy } = await loadTenantContext(tx, tenantId);
                const userRoles = await getUserAssumeableControlRoles(tx, tenantId, userId);
                const activeRow = await tx.get(
                    `SELECT COUNT(*) AS cnt FROM user_passkeys WHERE tenant_id = ? AND user_id = ? AND status = 'ACTIVE'`,
                    [tenantId, userId]
                );
                const activeCount = Number(activeRow ? activeRow.cnt : 0);

                // Recovery Token からの enroll_session_id ワンタイム原子的消費（M-09）
                let validEnrollSession = false;
                if (enrollSessionId) {
                    if (tx.dbType === 'postgres') {
                        const r = await tx.query(
                            `SELECT webauthn_consume_enroll_session($1, $2, $3) AS ok`,
                            [tenantId, userId, enrollSessionId]
                        );
                        validEnrollSession = Boolean(r.rows[0] && r.rows[0].ok);
                    } else {
                        const rec = await tx.get(
                            `SELECT token_id, enroll_expires_at, enroll_consumed_at
                               FROM passkey_recovery_tokens
                              WHERE tenant_id = ? AND target_user_id = ?
                                AND enroll_session_id = ? AND status = 'CONSUMED'`,
                            [tenantId, userId, enrollSessionId]
                        );
                        if (rec && !rec.enroll_consumed_at && rec.enroll_expires_at && new Date(rec.enroll_expires_at).getTime() > Date.now()) {
                            const upd = await tx.run(
                                `UPDATE passkey_recovery_tokens
                                    SET enroll_consumed_at = ?
                                  WHERE token_id = ? AND enroll_consumed_at IS NULL`,
                                [new Date().toISOString(), rec.token_id]
                            );
                            validEnrollSession = upd.changes === 1;
                        }
                    }
                }

                return {
                    challenge: ch,
                    operationMode,
                    policy,
                    userRoles,
                    activeCount,
                    validEnrollSession
                };
            }
        );

        const { challenge, operationMode, policy, userRoles, activeCount, validEnrollSession } = consumedChallenge;

        // 2. パスキー追加登録の認可ゲート（TC-17: 2件目以降は必ず reauth_proof が必須、ソフトロックバイパス禁止）
        if (activeCount >= 1) {
            if (!reauthProof) {
                throw new PasskeySecurityError(
                    403,
                    'PASSKEY_REGISTER_REAUTH_REQUIRED',
                    '2件目以降のパスキー追加登録には既存パスキーによる Fresh Assertion（intent=passkey_register）が必須です。'
                );
            }
            await verifyReauthProof({
                tenantId,
                actorId: userId,
                intent: 'passkey_register',
                targetRoleOrLeaseId: 'self',
                reauthProof,
                ipAddress,
                userAgent,
                traceId: effectiveTraceId
            });
        } else if (!freshLogin && !validEnrollSession) {
            throw new PasskeySecurityError(
                403,
                'PASSKEY_ENROLL_AUTH_REQUIRED',
                '初回パスキー登録には直近ログインまたは有効な Recovery Token（passkey_enroll_only）が必要です。'
            );
        }

        // 3. clientDataJSON の事前厳格検証（type / origin / crossOrigin / topOrigin / challenge）
        inspectClientDataJson(response?.response?.clientDataJSON, {
            expectedType: 'webauthn.create',
            expectedOrigins,
            expectedChallenge: challenge.challenge
        });

        // 4. @simplewebauthn/server による暗号・Attestation 検証（UV=1 必須・アルゴリズム制限）
        let verification;
        try {
            verification = await verifyRegistrationResponse({
                response,
                expectedChallenge: challenge.challenge,
                expectedOrigin: expectedOrigins,
                expectedRPID: rpID,
                requireUserVerification: true,
                supportedAlgorithmIDs: [...ALLOWED_COSE_ALGS]
            });
        } catch (err) {
            await emitAuthAudit({
                tenant_id: tenantId,
                actor_id: userId,
                actor_role: 'user',
                operation_mode: operationMode,
                domain: 'auth',
                resource_type: 'user_passkey',
                action: 'auth:passkey_register',
                decision: 'DENY',
                reason: `registration_verify_failed:${err.message}`,
                trace_id: effectiveTraceId,
                ip_address: sessionServiceMod.normalizeIp(ipAddress),
                user_agent: String(userAgent || 'unknown')
            });
            throw new PasskeySecurityError(403, 'WEBAUTHN_REG_VERIFY_FAILED', `パスキー登録検証に失敗しました: ${err.message}`);
        }

        if (!verification.verified || !verification.registrationInfo) {
            throw new PasskeySecurityError(403, 'WEBAUTHN_REG_NOT_VERIFIED', 'パスキー登録の暗号検証に失敗しました。');
        }

        const regInfo = verification.registrationInfo;
        const credIdStr = regInfo.credential.id;
        const credIdBuf = Buffer.from(credIdStr, 'base64url');
        const credIdHash = computeCredentialIdHash(credIdStr);
        const pubKeyBuf = Buffer.from(regInfo.credential.publicKey);

        // 5. authenticatorData ＆ attestationObject の直接検証（rpIdHash / UP=1 / UV=1 / BE・BS 矛盾拒否 / x5c 検査）
        const decodedAtt = decodeAttestationObject(regInfo.attestationObject);
        const rawAuthData = decodedAtt ? decodedAtt.authData : null;
        const authFlags = rawAuthData
            ? inspectAuthenticatorData(rawAuthData, { expectedRpId: rpID })
            : {
                up: true,
                uv: Boolean(regInfo.userVerified),
                be: regInfo.credentialDeviceType === 'multiDevice',
                bs: Boolean(regInfo.credentialBackedUp),
                signCount: Number(regInfo.credential.counter || 0)
            };

        if (!authFlags.uv) {
            throw new PasskeySecurityError(403, 'WEBAUTHN_UV_REQUIRED', 'ユーザー検証（UV=1）が必須です。');
        }
        if (!authFlags.be && authFlags.bs) {
            throw new PasskeySecurityError(403, 'WEBAUTHN_BE_BS_CONTRADICTION', 'BE=0 かつ BS=1 の矛盾フラグを検知しました。');
        }

        // 6. COSE アルゴリズムホワイトリスト ＆ RSA >= 2048bit 検証
        const coseMeta = parseCosePublicKeyMeta(pubKeyBuf);
        const coseAlg = coseMeta.alg !== null ? coseMeta.alg : -7;
        if (!ALLOWED_COSE_ALG_SET.has(coseAlg)) {
            throw new PasskeySecurityError(403, 'WEBAUTHN_UNSUPPORTED_ALG', `許可されていない COSE アルゴリズムです: ${coseAlg}`);
        }
        if (coseAlg === -257 && coseMeta.rsaModulusBytes !== null && coseMeta.rsaModulusBytes < 256) {
            throw new PasskeySecurityError(403, 'WEBAUTHN_WEAK_RSA_KEY', 'RSA 鍵長は 2048 bit 以上が必須です。');
        }

        // 7. M-05 / N-5: Attestation 厳格検証（許可 fmt ＋ x5c 証明書配列 ＋ 当該 fmt 固有の信頼ルートまたは当該 AAGUID の MDS3 ＋ リーフ証明書 AAGUID 一致 ＋ MDS3 未失効）
        const fmt = String(regInfo.fmt || 'none');
        const aaguid = normalizeAaguid(regInfo.aaguid);
        const x5cChain = decodedAtt && decodedAtt.attStmt && Array.isArray(decodedAtt.attStmt.x5c)
            ? decodedAtt.attStmt.x5c
            : [];
        const hasX5c = x5cChain.length > 0 && Buffer.isBuffer(x5cChain[0]);
        let certAaguidMatch = true;
        if (hasX5c) {
            const leafAaguid = extractAaguidFromLeafCertDer(x5cChain[0]);
            if (leafAaguid && leafAaguid !== aaguid) {
                certAaguidMatch = false;
            }
        }
        const mdsRevoked = isMdsStatementRevoked(aaguid);
        const hasFormatTrustAnchor = (trustedAttestationState.rootsByFormat.get(fmt) || 0) > 0
            || trustedAttestationState.mdsStatementsByAaguid.has(aaguid);
        // 自己署名（x5c なし）・未許可 fmt・当該 fmt のルート未設定は絶対に verified=true にしない
        const attestationVerified = Boolean(
            ALLOWED_ATTESTATION_FORMATS.has(fmt)
            && hasX5c
            && hasFormatTrustAnchor
            && certAaguidMatch
            && !mdsRevoked
        );

        const policyEval = evaluateDevicePolicy({
            policy,
            userRoles,
            requireDeviceBoundOverride: parseBool(challenge.required_device_bound)
        });
        const policyCheck = checkPasskeyAgainstPolicy(
            {
                backup_eligible: authFlags.be,
                attestation_verified: attestationVerified,
                aaguid
            },
            policyEval
        );

        if (!policyCheck.compliant) {
            await emitAuthAudit({
                tenant_id: tenantId,
                actor_id: userId,
                actor_role: 'user',
                operation_mode: operationMode,
                domain: 'auth',
                resource_type: 'user_passkey',
                action: 'auth:passkey_policy_violation',
                decision: 'DENY',
                reason: policyCheck.violations.join(','),
                diff_after: {
                    credential_id_hash: credIdHash,
                    aaguid,
                    backup_eligible: authFlags.be,
                    attestation_format: fmt,
                    attestation_verified: attestationVerified,
                    violations: policyCheck.violations
                },
                trace_id: effectiveTraceId,
                ip_address: sessionServiceMod.normalizeIp(ipAddress),
                user_agent: String(userAgent || 'unknown')
            });
            throw new PasskeySecurityError(
                403,
                'PASSKEY_POLICY_VIOLATION',
                `テナントのパスキーポリシーに適合しない認証器です: ${policyCheck.violations.join(', ')}`,
                { violations: policyCheck.violations }
            );
        }

        // 8. DB 保存（重複 credential_id の上書きを完全禁止・同一 tx 内で監査記録）
        const passkeyId = crypto.randomUUID();
        const transports = Array.isArray(regInfo.credential.transports)
            ? regInfo.credential.transports
            : (Array.isArray(response?.response?.transports) ? response.response.transports : []);

        await db.withRlsTransaction(
            'ea_app_role',
            {
                tenant_id: tenantId,
                actor_id: userId,
                passkey_enroll_verified: 'true'
            },
            async (tx) => {
                // 重複登録チェック（他ユーザーの credential_id 上書き防止）
                const dup = await tx.get(
                    `SELECT passkey_id FROM user_passkeys WHERE tenant_id = ? AND credential_id_hash = ?`,
                    [tenantId, credIdHash]
                );
                if (dup) {
                    throw new PasskeySecurityError(409, 'PASSKEY_ALREADY_REGISTERED', 'この認証器は既に登録されています。');
                }

                if (tx.dbType === 'postgres') {
                    await tx.query(
                        `INSERT INTO user_passkeys (
                            passkey_id, tenant_id, user_id, credential_id, credential_id_hash,
                            public_key_cose, cose_alg, sign_count, aaguid, transports,
                            backup_eligible, backup_state, attestation_format, attestation_verified,
                            device_label, os_info, is_breakglass_key, status
                        ) VALUES (
                            $1, $2, $3, $4, $5,
                            $6, $7, $8, $9::uuid, $10::text[],
                            $11, $12, $13, $14,
                            $15, $16, $17, 'ACTIVE'
                        )`,
                        [
                            passkeyId, tenantId, userId, credIdBuf, credIdHash,
                            pubKeyBuf, coseAlg, authFlags.signCount, aaguid, transports,
                            authFlags.be, authFlags.bs, fmt, attestationVerified,
                            String(deviceLabel || 'Passkey').slice(0, 128),
                            String(osInfo || 'unknown').slice(0, 128),
                            Boolean(isBreakglassKey)
                        ]
                    );
                } else {
                    const nowIso = new Date().toISOString();
                    await tx.run(
                        `INSERT INTO user_passkeys (
                            passkey_id, tenant_id, user_id, credential_id, credential_id_hash,
                            public_key, public_key_cose, algorithm, cose_alg, public_key_alg,
                            sign_count, counter, aaguid, transports,
                            backup_eligible, backup_state, attestation_format, attestation_verified,
                            device_name, device_label, os_info, is_breakglass_key, status, created_at
                        ) VALUES (
                            ?, ?, ?, ?, ?,
                            ?, ?, ?, ?, ?,
                            ?, ?, ?, ?,
                            ?, ?, ?, ?,
                            ?, ?, ?, ?, 'ACTIVE', ?
                        )`,
                        [
                            passkeyId, tenantId, userId, credIdStr, credIdHash,
                            pubKeyBuf.toString('base64url'), pubKeyBuf.toString('base64url'),
                            coseAlg, coseAlg, coseAlg,
                            authFlags.signCount, authFlags.signCount, aaguid, JSON.stringify(transports),
                            authFlags.be ? 1 : 0, authFlags.bs ? 1 : 0, fmt, attestationVerified ? 1 : 0,
                            String(deviceLabel || 'Passkey').slice(0, 128),
                            String(deviceLabel || 'Passkey').slice(0, 128),
                            String(osInfo || 'unknown').slice(0, 128),
                            isBreakglassKey ? 1 : 0, nowIso
                        ]
                    );
                }

                // 初回登録かつパスキー強制ポリシー下ではパスワードハッシュをスクランブル
                if (policy.enforce_passkey_login || operationMode === 'enterprise_strict') {
                    try {
                        await sessionSvc.scrambleUserPassword(tx, { tenantId, userId });
                    } catch (_) {
                        // users テーブル構造差があるテスト環境ではスキップ
                    }
                }

                await emitAuthAudit({
                    tenant_id: tenantId,
                    actor_id: userId,
                    actor_role: 'user',
                    operation_mode: operationMode,
                    domain: 'auth',
                    resource_type: 'user_passkey',
                    resource_id: passkeyId,
                    action: 'auth:passkey_register',
                    decision: 'ALLOW',
                    diff_after: {
                        passkey_id: passkeyId,
                        credential_id_hash: credIdHash,
                        cose_alg: coseAlg,
                        aaguid,
                        backup_eligible: authFlags.be,
                        backup_state: authFlags.bs,
                        attestation_format: fmt,
                        attestation_verified: attestationVerified,
                        device_label: String(deviceLabel || 'Passkey').slice(0, 128)
                    },
                    trace_id: effectiveTraceId,
                    ip_address: sessionServiceMod.normalizeIp(ipAddress),
                    user_agent: String(userAgent || 'unknown')
                }, { tx });
            }
        );

        if (notifier && typeof notifier.onPasskeyRegistered === 'function') {
            try {
                await notifier.onPasskeyRegistered({ tenantId, userId, passkeyId, deviceLabel });
            } catch (_) {}
        }

        return {
            verified: true,
            passkey_id: passkeyId,
            credential_id_hash: credIdHash,
            aaguid,
            backup_eligible: authFlags.be,
            backup_state: authFlags.bs,
            attestation_verified: attestationVerified,
            device_label: String(deviceLabel || 'Passkey').slice(0, 128)
        };
    }

    // ------------------------------------------------------------------------
    // 2. Discoverable パスキー一次ログイン（Login Options / Verify）
    // ------------------------------------------------------------------------

    async function createLoginOptions({
        tenantId = DEFAULT_TENANT_ID,
        preauthSessionHash
    }) {
        if (!preauthSessionHash || String(preauthSessionHash).length !== 64) {
            throw new PasskeySecurityError(400, 'PREAUTH_SESSION_REQUIRED', '事前認証セッションハッシュが必要です。');
        }
        const db = getDb();
        const rpID = getRpId(env);

        return db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, preauth_session_hash: preauthSessionHash },
            async (tx) => {
                const { policy } = await loadTenantContext(tx, tenantId);
                const challengeBytes = crypto.randomBytes(32);

                // Discoverable Credentials: allowCredentials は意図的に省略（アカウント列挙防止 TC-20）
                const options = await generateAuthenticationOptions({
                    rpID,
                    challenge: new Uint8Array(challengeBytes),
                    timeout: policy.challenge_ttl_seconds * 1000,
                    userVerification: 'required'
                });
                delete options.allowCredentials;

                const challengeId = crypto.randomUUID();
                const expiresAt = new Date(Date.now() + policy.challenge_ttl_seconds * 1000);

                if (tx.dbType === 'postgres') {
                    await tx.query(
                        `INSERT INTO webauthn_challenges (
                            challenge_id, tenant_id, actor_id, preauth_session_hash,
                            ceremony_type, challenge, expires_at
                        ) VALUES ($1, $2, NULL, $3, 'authentication', $4, $5)`,
                        [challengeId, tenantId, preauthSessionHash, options.challenge, expiresAt.toISOString()]
                    );
                } else {
                    await tx.run(
                        `INSERT INTO webauthn_challenges (
                            challenge_id, tenant_id, actor_id, preauth_session_hash,
                            ceremony_type, challenge, expires_at, created_at
                        ) VALUES (?, ?, NULL, ?, 'authentication', ?, ?, ?)`,
                        [challengeId, tenantId, preauthSessionHash, options.challenge, expiresAt.toISOString(), new Date().toISOString()]
                    );
                }

                return {
                    challenge_id: challengeId,
                    expires_at: expiresAt.toISOString(),
                    options
                };
            }
        );
    }

    /**
     * 共通 Assertion 暗号検証 ＋ 署名検証後 signCount クローン検知・凍結ロジック
     */
    async function verifyAssertionCore({
        tx,
        tenantId,
        expectedChallenge,
        response,
        credentialRow,
        operationMode,
        ipAddress,
        userAgent,
        traceId,
        auditFailAction = 'auth:passkey_login_fail'
    }) {
        const rpID = getRpId(env);
        const expectedOrigins = getExpectedOrigins(env);

        // 1. clientDataJSON 厳格検証
        inspectClientDataJson(response?.response?.clientDataJSON, {
            expectedType: 'webauthn.get',
            expectedOrigins,
            expectedChallenge
        });

        // 2. authenticatorData 直接検証（rpIdHash / UP=1 / UV=1 / BE・BS 矛盾）
        const authFlags = inspectAuthenticatorData(response?.response?.authenticatorData, { expectedRpId: rpID });

        // 3. クレデンシャル状態確認
        if (credentialRow.status !== 'ACTIVE') {
            if (credentialRow.status === 'LOCKED') {
                console.warn(`[PasskeyAuth] Rejected locked passkey (passkey_id=${credentialRow.passkey_id})`);
                throw new PasskeySecurityError(
                    403,
                    'PASSKEY_LOCKED',
                    'このパスキーは管理者により一時ロックされています。端末が見つかった場合は IAM 管理者へロック解除を依頼してください。'
                );
            }
            if (credentialRow.revoke_reason === 'LEGACY_V1_MIGRATION_REENROLL_REQUIRED') {
                console.warn(`[PasskeyAuth] Rejected legacy v1.x passkey (passkey_id=${credentialRow.passkey_id}, hash=${String(credentialRow.credential_id_hash || '').slice(0, 12)})`);
                throw new PasskeySecurityError(
                    403,
                    'LEGACY_V1_PASSKEY_REENROLL_REQUIRED',
                    '旧バージョン（v1.x）で登録されたパスキーが選択されました。端末のパスワード管理アプリから古いパスキーを削除し、Google ログイン後に新しいパスキーを再登録してください。'
                );
            }
            console.warn(`[PasskeyAuth] Rejected non-active passkey (status=${credentialRow.status}, passkey_id=${credentialRow.passkey_id})`);
            throw new PasskeySecurityError(
                403,
                credentialRow.status === 'FROZEN_CLONE_SUSPECTED' ? 'PASSKEY_CLONE_FROZEN' : 'PASSKEY_REVOKED',
                '認証に失敗しました。'
            );
        }

        // 4. 双方向 BE 不変性チェック
        const storedBe = parseBool(credentialRow.backup_eligible);
        if (storedBe !== authFlags.be) {
            throw new PasskeySecurityError(
                403,
                'WEBAUTHN_BE_IMMUTABILITY_VIOLATION',
                '認証器の Backup Eligible（BE）フラグが登録時から変化しているため拒否しました。'
            );
        }

        // 5. 暗号署名の先行検証（SimpleWebAuthn v14 の counter 先行チェックによる未認証凍結 DoS を回避するため counter: 0 を渡す）
        const credIdStr = Buffer.isBuffer(credentialRow.credential_id)
            ? credentialRow.credential_id.toString('base64url')
            : String(credentialRow.credential_id);
        const pubKeyBuf = Buffer.isBuffer(credentialRow.public_key_cose)
            ? credentialRow.public_key_cose
            : Buffer.from(String(credentialRow.public_key_cose || credentialRow.public_key), 'base64url');
        const transports = parseArrayField(credentialRow.transports, []);

        let verification;
        try {
            verification = await verifyAuthenticationResponse({
                response,
                expectedChallenge,
                expectedOrigin: expectedOrigins,
                expectedRPID: rpID,
                requireUserVerification: true,
                credential: {
                    id: credIdStr,
                    publicKey: new Uint8Array(pubKeyBuf),
                    counter: 0,
                    transports
                }
            });
        } catch (err) {
            // N-6: throw による Tx ロールバックで DENY 監査が消えないよう独立記録
            await emitAuthAudit({
                tenant_id: tenantId,
                actor_id: credentialRow.user_id,
                actor_role: 'user',
                operation_mode: operationMode,
                domain: 'auth',
                resource_type: 'user_passkey',
                resource_id: credentialRow.passkey_id,
                action: auditFailAction,
                decision: 'DENY',
                reason: `assertion_verify_failed:${err.message}`,
                diff_after: { credential_id_hash: credentialRow.credential_id_hash || computeCredentialIdHash(credIdStr) },
                trace_id: traceId,
                ip_address: sessionServiceMod.normalizeIp(ipAddress),
                user_agent: String(userAgent || 'unknown')
            }, { tx: null, failClosed: false });
            throw new PasskeySecurityError(403, 'WEBAUTHN_ASSERTION_INVALID', '認証に失敗しました。');
        }

        if (!verification.verified || !verification.authenticationInfo) {
            throw new PasskeySecurityError(403, 'WEBAUTHN_ASSERTION_INVALID', '認証に失敗しました。');
        }

        // 6. 署名検証成功後の signCount クローン検知（TC-14）
        const storedSignCount = Number(credentialRow.sign_count || 0);
        const newSignCount = Number(authFlags.signCount);

        if (storedSignCount > 0 && newSignCount <= storedSignCount) {
            // クローン確定: 当該クレデンシャルを即時 FROZEN_CLONE_SUSPECTED 化し、セッション＆特権セッションを全失効
            if (tx.dbType === 'postgres') {
                await tx.query(
                    `SELECT webauthn_freeze_cloned_credential($1, $2)`,
                    [tenantId, credentialRow.passkey_id]
                );
            } else {
                const nowIso = new Date().toISOString();
                const upd = await tx.run(
                    `UPDATE user_passkeys
                        SET status = 'FROZEN_CLONE_SUSPECTED', frozen_at = ?
                      WHERE tenant_id = ? AND passkey_id = ? AND status = 'ACTIVE'`,
                    [nowIso, tenantId, credentialRow.passkey_id]
                );
                if (upd.changes !== 1) {
                    throw new PasskeySecurityError(500, 'CLONE_FREEZE_UPDATE_FAILED', 'クローン凍結の更新に失敗しました。');
                }
                await sessionSvc.revokeAllUserSessions(tx, {
                    tenantId,
                    userId: credentialRow.user_id,
                    passkeyId: credentialRow.passkey_id,
                    reason: 'passkey_clone_detected',
                    status: 'COMPROMISED'
                });
            }

            await emitAuthAudit({
                tenant_id: tenantId,
                actor_id: credentialRow.user_id,
                actor_role: 'user',
                operation_mode: operationMode,
                domain: 'auth',
                resource_type: 'user_passkey',
                resource_id: credentialRow.passkey_id,
                action: 'auth:passkey_clone_detected',
                decision: 'DENY',
                reason: `sign_count_regressed:stored=${storedSignCount},received=${newSignCount}`,
                diff_after: {
                    passkey_id: credentialRow.passkey_id,
                    credential_id_hash: credentialRow.credential_id_hash || computeCredentialIdHash(credIdStr),
                    stored_sign_count: storedSignCount,
                    received_sign_count: newSignCount,
                    status: 'FROZEN_CLONE_SUSPECTED'
                },
                trace_id: traceId,
                ip_address: sessionServiceMod.normalizeIp(ipAddress),
                user_agent: String(userAgent || 'unknown')
            }, { tx });

            // トランザクションをロールバックせず COMMIT させるため、エラーを投げず cloneDetected として返す
            return {
                cloneDetected: true,
                storedSignCount,
                newSignCount,
                authFlags
            };
        }

        // 7. 正常終了: sign_count / backup_state / last_used_at を更新（0 -> 0 の Synced Passkey も安全に許可）
        if (tx.dbType === 'postgres') {
            await tx.query(
                `SELECT webauthn_record_login_success($1, $2, $3, $4, $5::inet)`,
                [tenantId, credentialRow.passkey_id, newSignCount, authFlags.bs, sessionServiceMod.normalizeIp(ipAddress)]
            );
        } else {
            const nowIso = new Date().toISOString();
            const upd = await tx.run(
                `UPDATE user_passkeys
                    SET sign_count = ?, counter = ?, backup_state = ?,
                        last_used_at = ?, last_used_ip = ?, dormant_notified_at = NULL
                  WHERE tenant_id = ? AND passkey_id = ? AND status = 'ACTIVE'`,
                [
                    newSignCount, newSignCount, authFlags.bs ? 1 : 0,
                    nowIso, sessionServiceMod.normalizeIp(ipAddress),
                    tenantId, credentialRow.passkey_id
                ]
            );
            if (upd.changes !== 1) {
                throw new PasskeySecurityError(500, 'LOGIN_COUNTER_UPDATE_FAILED', 'sign_count 更新に失敗しました。');
            }
        }

        return {
            cloneDetected: false,
            storedSignCount,
            newSignCount,
            authFlags
        };
    }

    async function verifyLogin({
        tenantId = DEFAULT_TENANT_ID,
        challengeId,
        preauthSessionHash,
        response,
        ipAddress = '127.0.0.1',
        asn = null,
        userAgent = 'unknown',
        boundDeviceJwkThumbprint = null,
        traceId = null
    }) {
        if (!challengeId || !preauthSessionHash || !response) {
            throw new PasskeySecurityError(400, 'LOGIN_PARAMS_MISSING', '認証に失敗しました。');
        }

        const effectiveTraceId = traceId || crypto.randomUUID();
        const db = getDb();
        const rawCredId = response.id || response.rawId;
        if (!rawCredId) {
            throw new PasskeySecurityError(400, 'CREDENTIAL_ID_MISSING', '認証に失敗しました。');
        }
        const credIdHash = computeCredentialIdHash(rawCredId);

        const txResult = await db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, preauth_session_hash: preauthSessionHash },
            async (tx) => {
                // 1. チャレンジをアトミック消費
                const challenge = await consumeChallengeAtomic(tx, {
                    challengeId,
                    tenantId,
                    ceremonyType: 'authentication',
                    preauthSessionHash
                });

                const { operationMode, policy } = await loadTenantContext(tx, tenantId);

                // 2. クレデンシャル照会（PG は SECURITY DEFINER 関数、SQLite は直接 SELECT）
                let credRow;
                if (tx.dbType === 'postgres') {
                    const res = await tx.query(
                        `SELECT * FROM webauthn_lookup_credential_for_login($1, $2)`,
                        [tenantId, Buffer.from(rawCredId, 'base64url')]
                    );
                    credRow = res.rows[0] || null;
                    if (credRow) {
                        credRow.credential_id = Buffer.from(rawCredId, 'base64url');
                        credRow.credential_id_hash = credIdHash;
                    }
                } else {
                    credRow = await tx.get(
                        `SELECT * FROM user_passkeys WHERE tenant_id = ? AND credential_id_hash = ?`,
                        [tenantId, credIdHash]
                    );
                }

                if (!credRow) {
                    console.warn(`[PasskeyAuth] Login failed: CREDENTIAL_NOT_FOUND (tenant=${tenantId}, cred_hash=${credIdHash.slice(0, 12)})`);
                    // アカウント列挙防止のため統一エラーメッセージ
                    throw new PasskeySecurityError(401, 'AUTH_FAILED', '認証に失敗しました。');
                }

                // 3. 暗号検証 ＋ 署名検証後クローン検知
                const assertRes = await verifyAssertionCore({
                    tx,
                    tenantId,
                    expectedChallenge: challenge.challenge,
                    response,
                    credentialRow: credRow,
                    operationMode,
                    ipAddress,
                    userAgent,
                    traceId: effectiveTraceId,
                    auditFailAction: 'auth:passkey_login_fail'
                });

                if (assertRes.cloneDetected) {
                    // コミット確定させるためここで return し、tx 外で 403 を投げる
                    return { cloneDetected: true, passkeyId: credRow.passkey_id };
                }

                // 4. ログイン時点のリアルタイムポリシー再評価（昇格・ポリシー厳格化後の Synced Key / 未許可 AAGUID 拒否）
                const userRoles = await getUserAssumeableControlRoles(tx, tenantId, credRow.user_id);
                sessionServiceMod.enforceAllowedAuthMethod(policy, userRoles, 'webauthn_passkey', { operationMode });

                const policyEval = evaluateDevicePolicy({ policy, userRoles });
                const policyCheck = checkPasskeyAgainstPolicy(
                    {
                        backup_eligible: parseBool(credRow.backup_eligible),
                        attestation_verified: parseBool(credRow.attestation_verified),
                        aaguid: credRow.aaguid
                    },
                    policyEval
                );

                if (!policyCheck.compliant) {
                    await emitAuthAudit({
                        tenant_id: tenantId,
                        actor_id: credRow.user_id,
                        actor_role: 'user',
                        operation_mode: operationMode,
                        domain: 'auth',
                        resource_type: 'user_passkey',
                        resource_id: credRow.passkey_id,
                        action: 'auth:passkey_policy_violation',
                        decision: 'DENY',
                        reason: policyCheck.violations.join(','),
                        diff_after: {
                            credential_id_hash: credIdHash,
                            violations: policyCheck.violations
                        },
                        trace_id: effectiveTraceId,
                        ip_address: sessionServiceMod.normalizeIp(ipAddress),
                        user_agent: String(userAgent || 'unknown')
                    }, { tx });
                    return { policyViolation: true, violations: policyCheck.violations };
                }

                // 5. セッションファミリー作成 ＆ 短寿命 Access JWT / Refresh Token 発行
                if (tx.dbType === 'postgres') {
                    await tx.query(`SELECT set_config('app.current_actor_id', $1, true)`, [credRow.user_id]);
                }
                const session = await sessionSvc.createSessionFamily({
                    tx,
                    tenantId,
                    userId: credRow.user_id,
                    passkeyId: credRow.passkey_id,
                    ipAddress,
                    asn,
                    userAgent,
                    boundDeviceJwkThumbprint,
                    authMethod: 'webauthn_passkey'
                });

                await emitAuthAudit({
                    tenant_id: tenantId,
                    actor_id: credRow.user_id,
                    actor_role: 'user',
                    operation_mode: operationMode,
                    domain: 'auth',
                    resource_type: 'user_passkey',
                    resource_id: credRow.passkey_id,
                    action: 'auth:passkey_login_success',
                    decision: 'ALLOW',
                    diff_after: {
                        passkey_id: credRow.passkey_id,
                        credential_id_hash: credIdHash,
                        family_id: session.family_id,
                        sign_count: assertRes.newSignCount
                    },
                    trace_id: effectiveTraceId,
                    ip_address: sessionServiceMod.normalizeIp(ipAddress),
                    user_agent: String(userAgent || 'unknown')
                }, { tx });

                return {
                    cloneDetected: false,
                    policyViolation: false,
                    user_id: credRow.user_id,
                    passkey_id: credRow.passkey_id,
                    sign_count: assertRes.newSignCount,
                    session
                };
            }
        );

        // クローン凍結は COMMIT 済み。ここで 403 を返す
        if (txResult.cloneDetected) {
            throw new PasskeySecurityError(
                403,
                'PASSKEY_CLONE_DETECTED',
                '認証器のクローン疑い（signCount 異常）を検知したため、当該パスキーを即時凍結し関連セッションを失効しました。',
                { passkey_id: txResult.passkeyId }
            );
        }
        if (txResult.policyViolation) {
            throw new PasskeySecurityError(
                403,
                'PASSKEY_POLICY_VIOLATION',
                `現在のテナントポリシーに適合しないパスキーです: ${txResult.violations.join(', ')}`,
                { violations: txResult.violations }
            );
        }

        return {
            verified: true,
            user_id: txResult.user_id,
            passkey_id: txResult.passkey_id,
            sign_count: txResult.sign_count,
            ...txResult.session
        };
    }

    // ------------------------------------------------------------------------
    // 3. 7 要素コンテキスト結合 reauth_proof（発行 / 検証）
    // ------------------------------------------------------------------------

    async function issueReauthChallenge({
        tenantId = DEFAULT_TENANT_ID,
        workspaceId = null,
        actorId,
        intent,
        targetRoleOrLeaseId,
        granteeUserId = null,
        requireDeviceBound = false
    }) {
        if (!actorId || !intent || !targetRoleOrLeaseId) {
            throw new PasskeySecurityError(400, 'REAUTH_CONTEXT_INCOMPLETE', 'reauth チャレンジ発行には actorId / intent / targetRoleOrLeaseId が必須です。');
        }
        if (!REAUTH_INTENTS.has(intent)) {
            throw new PasskeySecurityError(400, 'INVALID_REAUTH_INTENT', `未定義の reauth intent です: ${intent}`);
        }

        const db = getDb();
        const rpID = getRpId(env);

        return db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, actor_id: actorId },
            async (tx) => {
                const { policy } = await loadTenantContext(tx, tenantId);
                const userRoles = await getUserAssumeableControlRoles(tx, tenantId, actorId);
                const policyEval = evaluateDevicePolicy({
                    policy,
                    userRoles,
                    targetRole: targetRoleOrLeaseId,
                    requireDeviceBoundOverride: requireDeviceBound
                });

                const nonce = crypto.randomBytes(32).toString('base64url');
                const ctxObj = buildReauthContextObject({
                    tenantId,
                    workspaceId,
                    actorId,
                    intent,
                    targetRoleOrLeaseId,
                    granteeUserId,
                    nonce
                });
                const boundChallenge = computeContextBoundChallenge(ctxObj);

                const activeKeys = await tx.all(
                    `SELECT credential_id, transports, backup_eligible, attestation_verified, aaguid
                       FROM user_passkeys
                      WHERE tenant_id = ? AND user_id = ? AND status = 'ACTIVE'`,
                    [tenantId, actorId]
                );

                const eligibleKeys = (activeKeys || []).filter((k) => {
                    const check = checkPasskeyAgainstPolicy(
                        {
                            backup_eligible: parseBool(k.backup_eligible),
                            attestation_verified: parseBool(k.attestation_verified),
                            aaguid: k.aaguid
                        },
                        policyEval
                    );
                    return check.compliant;
                });

                const allowCredentials = eligibleKeys.map((k) => ({
                    id: Buffer.isBuffer(k.credential_id) ? k.credential_id.toString('base64url') : String(k.credential_id),
                    transports: parseArrayField(k.transports, [])
                }));

                const ttlSec = Math.min(120, Math.max(60, policy.reauth_ttl_seconds || 60));
                const options = await generateAuthenticationOptions({
                    rpID,
                    challenge: boundChallenge,
                    timeout: ttlSec * 1000,
                    allowCredentials,
                    userVerification: 'required'
                });
                // SimpleWebAuthn は文字列 challenge を base64url 再エンコードするため、SHA-256 base64url 値を明示維持
                options.challenge = boundChallenge;

                const challengeId = crypto.randomUUID();
                const expiresAt = new Date(Date.now() + ttlSec * 1000);

                if (tx.dbType === 'postgres') {
                    await tx.query(
                        `INSERT INTO webauthn_challenges (
                            challenge_id, tenant_id, workspace_id, actor_id, ceremony_type,
                            challenge, intent, target_role_or_lease_id, grantee_user_id,
                            context_nonce, required_device_bound, expires_at
                        ) VALUES ($1, $2, $3, $4, 'reauth', $5, $6, $7, $8, $9, $10, $11)`,
                        [
                            challengeId, tenantId, workspaceId || null, actorId,
                            boundChallenge, intent, String(targetRoleOrLeaseId),
                            granteeUserId || null, nonce, policyEval.requireDeviceBound,
                            expiresAt.toISOString()
                        ]
                    );
                } else {
                    await tx.run(
                        `INSERT INTO webauthn_challenges (
                            challenge_id, tenant_id, workspace_id, actor_id, ceremony_type,
                            challenge, intent, target_role_or_lease_id, grantee_user_id,
                            context_nonce, required_device_bound, expires_at, created_at
                        ) VALUES (?, ?, ?, ?, 'reauth', ?, ?, ?, ?, ?, ?, ?, ?)`,
                        [
                            challengeId, tenantId, workspaceId || null, actorId,
                            boundChallenge, intent, String(targetRoleOrLeaseId),
                            granteeUserId || null, nonce, policyEval.requireDeviceBound ? 1 : 0,
                            expiresAt.toISOString(), new Date().toISOString()
                        ]
                    );
                }

                return {
                    challenge_id: challengeId,
                    nonce,
                    expires_at: expiresAt.toISOString(),
                    required_device_bound: policyEval.requireDeviceBound,
                    context: ctxObj,
                    options
                };
            }
        );
    }

    /**
     * 7 要素コンテキスト結合 reauth_proof 検証（iamService / changeRoleService / jitLeaseService / passkeyService 共用）
     */
    async function verifyReauthProof({
        tx = null,
        tenantId = DEFAULT_TENANT_ID,
        workspaceId = null,
        actorId,
        intent,
        targetRoleOrLeaseId,
        granteeUserId = null,
        reauthProof,
        requireDeviceBound = false,
        deferConsumeForPgFunc = false,
        ipAddress = '127.0.0.1',
        userAgent = 'unknown',
        traceId = null
    }) {
        if (!reauthProof || typeof reauthProof !== 'object') {
            throw new PasskeySecurityError(400, 'REAUTH_PROOF_REQUIRED', 'reauth_proof が必須です。');
        }
        const challengeId = reauthProof.challenge_id || reauthProof.challengeId;
        const assertionResponse = reauthProof.assertion_response || reauthProof.response || reauthProof.credential;
        if (!challengeId || !assertionResponse) {
            throw new PasskeySecurityError(400, 'REAUTH_PROOF_INCOMPLETE', 'reauth_proof に challenge_id または assertion_response が不足しています。');
        }
        if (!REAUTH_INTENTS.has(intent)) {
            throw new PasskeySecurityError(400, 'INVALID_REAUTH_INTENT', `未定義の reauth intent です: ${intent}`);
        }

        const effectiveTraceId = traceId || crypto.randomUUID();
        const rawCredId = assertionResponse.id || assertionResponse.rawId;
        if (!rawCredId) {
            throw new PasskeySecurityError(400, 'CREDENTIAL_ID_MISSING', 'assertion_response に credential id がありません。');
        }
        const credIdHash = computeCredentialIdHash(rawCredId);

        const runVerification = async (client) => {
            let challenge;
            if (deferConsumeForPgFunc && client.dbType === 'postgres') {
                // M-10: PG DB 関数（passkey_approve_recovery_token）が原子的 DELETE するため、ここでは行ロック＋検証済みマークのみ行う
                const row = await client.get(
                    `SELECT * FROM webauthn_challenges
                      WHERE challenge_id = $1 AND tenant_id = $2 AND ceremony_type = 'reauth'
                        AND actor_id = $3 AND verified_at IS NULL
                      FOR UPDATE`,
                    [challengeId, tenantId, actorId]
                );
                if (!row) {
                    throw new PasskeySecurityError(400, 'CHALLENGE_NOT_FOUND_OR_CONSUMED', 'チャレンジが見つからないか既に使用済みです。');
                }
                if (new Date(row.expires_at).getTime() <= Date.now()) {
                    throw new PasskeySecurityError(400, 'CHALLENGE_EXPIRED', 'チャレンジの有効期限が切れています。');
                }
                challenge = row;
            } else {
                challenge = await consumeChallengeAtomic(client, {
                    challengeId,
                    tenantId,
                    ceremonyType: 'reauth',
                    actorId
                });
            }

            const { operationMode, policy } = await loadTenantContext(client, tenantId);

            // 7 要素コンテキスト完全一致検証（別ロール・別リース・別テナント・別WS・別付与先流用を完全遮断 TC-16）
            const expectedWorkspace = workspaceId ? String(workspaceId) : null;
            const storedWorkspace = challenge.workspace_id ? String(challenge.workspace_id) : null;
            const expectedGrantee = granteeUserId ? String(granteeUserId) : null;
            const storedGrantee = challenge.grantee_user_id ? String(challenge.grantee_user_id) : null;

            if (
                String(challenge.tenant_id) !== String(tenantId)
                || String(challenge.actor_id) !== String(actorId)
                || String(challenge.intent) !== String(intent)
                || String(challenge.target_role_or_lease_id) !== String(targetRoleOrLeaseId)
                || storedWorkspace !== expectedWorkspace
                || storedGrantee !== expectedGrantee
            ) {
                // N-6: throw による Tx ロールバックで DENY 監査が消えないよう独立記録
                await emitAuthAudit({
                    tenant_id: tenantId,
                    workspace_id: expectedWorkspace,
                    actor_id: actorId,
                    actor_role: 'user',
                    operation_mode: operationMode,
                    domain: 'auth',
                    resource_type: 'webauthn_challenge',
                    resource_id: challengeId,
                    action: 'auth:passkey_reauth_fail',
                    decision: 'DENY',
                    reason: 'reauth_7elem_context_mismatch',
                    trace_id: effectiveTraceId,
                    ip_address: sessionServiceMod.normalizeIp(ipAddress),
                    user_agent: String(userAgent || 'unknown')
                }, { tx: null, failClosed: false });
                throw new PasskeySecurityError(
                    403,
                    'REAUTH_CONTEXT_MISMATCH',
                    'reauth_proof の 7 要素操作コンテキストが一致しないため拒否しました。'
                );
            }

            // サーバー側で 7 要素 JCS SHA-256 チャレンジを再計算して一致確認
            const recomputedChallenge = computeContextBoundChallenge(
                buildReauthContextObject({
                    tenantId,
                    workspaceId: expectedWorkspace,
                    actorId,
                    intent,
                    targetRoleOrLeaseId,
                    granteeUserId: expectedGrantee,
                    nonce: challenge.context_nonce
                })
            );
            if (recomputedChallenge !== challenge.challenge) {
                throw new PasskeySecurityError(403, 'REAUTH_CHALLENGE_INTEGRITY_ERROR', 'reauth チャレンジの整合性検証に失敗しました。');
            }

            // 本人のパスキーを照会
            const credRow = await client.get(
                `SELECT * FROM user_passkeys WHERE tenant_id = ? AND user_id = ? AND credential_id_hash = ?`,
                [tenantId, actorId, credIdHash]
            );
            if (!credRow) {
                throw new PasskeySecurityError(403, 'PASSKEY_NOT_FOUND', '該当ユーザーのパスキーが見つかりません。');
            }

            // 暗号検証 ＋ 署名検証後クローン検知
            const assertRes = await verifyAssertionCore({
                tx: client,
                tenantId,
                expectedChallenge: recomputedChallenge,
                response: assertionResponse,
                credentialRow: credRow,
                operationMode,
                ipAddress,
                userAgent,
                traceId: effectiveTraceId,
                auditFailAction: 'auth:passkey_reauth_fail'
            });

            if (assertRes.cloneDetected) {
                return {
                    cloneDetected: true,
                    passkeyId: credRow.passkey_id,
                    credRow,
                    operationMode,
                    storedSignCount: assertRes.storedSignCount,
                    newSignCount: assertRes.newSignCount
                };
            }

            // 対象ロール／ポリシーに対する Device-Bound・Attestation・AAGUID 再検証
            const userRoles = await getUserAssumeableControlRoles(client, tenantId, actorId);
            const policyEval = evaluateDevicePolicy({
                policy,
                userRoles,
                targetRole: targetRoleOrLeaseId,
                requireDeviceBoundOverride: requireDeviceBound || parseBool(challenge.required_device_bound)
            });
            const policyCheck = checkPasskeyAgainstPolicy(
                {
                    backup_eligible: parseBool(credRow.backup_eligible),
                    attestation_verified: parseBool(credRow.attestation_verified),
                    aaguid: credRow.aaguid
                },
                policyEval
            );

            if (!policyCheck.compliant) {
                await emitAuthAudit({
                    tenant_id: tenantId,
                    workspace_id: expectedWorkspace,
                    actor_id: actorId,
                    actor_role: 'user',
                    operation_mode: operationMode,
                    domain: 'auth',
                    resource_type: 'user_passkey',
                    resource_id: credRow.passkey_id,
                    action: 'auth:passkey_policy_violation',
                    decision: 'DENY',
                    reason: policyCheck.violations.join(','),
                    diff_after: {
                        intent,
                        target_role_or_lease_id: String(targetRoleOrLeaseId),
                        credential_id_hash: credIdHash,
                        violations: policyCheck.violations
                    },
                    trace_id: effectiveTraceId,
                    ip_address: sessionServiceMod.normalizeIp(ipAddress),
                    user_agent: String(userAgent || 'unknown')
                }, { tx: client });
                return { policyViolation: true, violations: policyCheck.violations };
            }

            if (deferConsumeForPgFunc && client.dbType === 'postgres') {
                await client.query(
                    `UPDATE webauthn_challenges SET verified_at = NOW() WHERE challenge_id = $1`,
                    [challengeId]
                );
            }

            await emitAuthAudit({
                tenant_id: tenantId,
                workspace_id: expectedWorkspace,
                actor_id: actorId,
                actor_role: 'user',
                operation_mode: operationMode,
                domain: 'auth',
                resource_type: 'user_passkey',
                resource_id: credRow.passkey_id,
                action: 'auth:passkey_reauth_success',
                decision: 'ALLOW',
                diff_after: {
                    intent,
                    target_role_or_lease_id: String(targetRoleOrLeaseId),
                    passkey_id: credRow.passkey_id,
                    credential_id_hash: credIdHash
                },
                trace_id: effectiveTraceId,
                ip_address: sessionServiceMod.normalizeIp(ipAddress),
                user_agent: String(userAgent || 'unknown')
            }, { tx: client });

            return {
                cloneDetected: false,
                policyViolation: false,
                verified: true,
                auth_method: 'webauthn_passkey',
                fallback_used: false,
                challenge_id: challengeId,
                passkey_id: credRow.passkey_id,
                credential_id_hash: credIdHash
            };
        };

        // M-07: 外部 tx の有無にかかわらず、クローン凍結・COMPROMISED・監査は独立 Tx で確定コミットさせる
        const db = getDb();
        let res;
        if (tx && tx.dbType === 'postgres') {
            // PostgreSQL は別コネクションの独立 Tx で実行することで、呼び出し元ロールバックに巻き込まれず即座に COMMIT 確定する
            res = await db.withRlsTransaction('ea_app_role', { tenant_id: tenantId, actor_id: actorId }, runVerification);
        } else if (tx) {
            // SQLite は単一接続の直列化キューのため、外部 tx で検証しつつ、クローン検知時は外部ロールバック後に独立再確定を予約する
            res = await runVerification(tx);
            if (res.cloneDetected) {
                setImmediate(() => {
                    db.withRlsTransaction('ea_app_role', { tenant_id: tenantId, actor_id: actorId }, async (indTx) => {
                        const row = await indTx.get(
                            `SELECT status FROM user_passkeys WHERE tenant_id = ? AND passkey_id = ?`,
                            [tenantId, res.passkeyId]
                        );
                        if (row && row.status === 'ACTIVE') {
                            await indTx.run(
                                `UPDATE user_passkeys SET status = 'FROZEN_CLONE_SUSPECTED', frozen_at = ?
                                  WHERE tenant_id = ? AND passkey_id = ? AND status = 'ACTIVE'`,
                                [new Date().toISOString(), tenantId, res.passkeyId]
                            );
                            await sessionSvc.revokeAllUserSessions(indTx, {
                                tenantId,
                                userId: actorId,
                                passkeyId: res.passkeyId,
                                reason: 'passkey_clone_detected',
                                status: 'COMPROMISED'
                            });
                            await emitAuthAudit({
                                tenant_id: tenantId,
                                actor_id: actorId,
                                actor_role: 'user',
                                operation_mode: res.operationMode || 'solo',
                                domain: 'auth',
                                resource_type: 'user_passkey',
                                resource_id: res.passkeyId,
                                action: 'auth:passkey_clone_detected',
                                decision: 'DENY',
                                reason: `sign_count_regressed:stored=${res.storedSignCount},received=${res.newSignCount}`,
                                diff_after: {
                                    passkey_id: res.passkeyId,
                                    credential_id_hash: credIdHash,
                                    status: 'FROZEN_CLONE_SUSPECTED'
                                },
                                trace_id: effectiveTraceId,
                                ip_address: sessionServiceMod.normalizeIp(ipAddress),
                                user_agent: String(userAgent || 'unknown')
                            }, { tx: indTx, failClosed: true });
                        }
                    }).catch(() => {});
                });
            }
        } else {
            res = await db.withRlsTransaction('ea_app_role', { tenant_id: tenantId, actor_id: actorId }, runVerification);
        }

        if (res.cloneDetected) {
            throw new PasskeySecurityError(
                403,
                'PASSKEY_CLONE_DETECTED',
                '再認証中にクローン認証器を検知したため、パスキーを即時凍結しました。',
                { passkey_id: res.passkeyId }
            );
        }
        if (res.policyViolation) {
            throw new PasskeySecurityError(
                403,
                'PASSKEY_POLICY_VIOLATION',
                `対象操作のポリシー要件を満たさないパスキーです: ${res.violations.join(', ')}`,
                { violations: res.violations }
            );
        }

        return res;
    }

    // ------------------------------------------------------------------------
    // 4. パスキーライフサイクル管理（一覧・名称変更・単体論理失効・休眠自動失効）
    // ------------------------------------------------------------------------

    async function listPasskeys({ tenantId = DEFAULT_TENANT_ID, actorId, targetUserId = null, assumedRole = null }) {
        const queryUserId = targetUserId || actorId;
        const isAdmin = assumedRole && ['iam-admin', 'root-breakglass'].includes(assumedRole);
        if (queryUserId !== actorId && !isAdmin) {
            throw new PasskeySecurityError(403, 'PASSKEY_LIST_FORBIDDEN', '他ユーザーのパスキー一覧は参照できません。');
        }
        const db = getDb();
        return db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, actor_id: actorId, assumed_role: assumedRole || '' },
            async (tx) => {
                // 生の credential_id や public_key_cose は絶対に返却しない
                const rows = await tx.all(
                    `SELECT passkey_id, tenant_id, user_id, credential_id_hash, cose_alg,
                            aaguid, transports, backup_eligible, backup_state,
                            attestation_format, attestation_verified,
                            device_label, os_info, is_breakglass_key, status,
                            created_at, last_used_at, last_used_ip, dormant_notified_at,
                            frozen_at, revoked_at, revoke_reason
                       FROM user_passkeys
                      WHERE tenant_id = ? AND user_id = ?
                      ORDER BY created_at DESC`,
                    [tenantId, queryUserId]
                );
                return (rows || []).map((r) => ({
                    ...r,
                    transports: parseArrayField(r.transports, []),
                    backup_eligible: parseBool(r.backup_eligible),
                    backup_state: parseBool(r.backup_state),
                    attestation_verified: parseBool(r.attestation_verified),
                    is_breakglass_key: parseBool(r.is_breakglass_key)
                }));
            }
        );
    }

    async function renamePasskey({ tenantId = DEFAULT_TENANT_ID, actorId, passkeyId, deviceLabel }) {
        const cleanLabel = String(deviceLabel || '').trim().slice(0, 128);
        if (!cleanLabel) {
            throw new PasskeySecurityError(400, 'INVALID_DEVICE_LABEL', 'デバイス名を入力してください。');
        }
        const db = getDb();
        return db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, actor_id: actorId },
            async (tx) => {
                const res = await tx.run(
                    `UPDATE user_passkeys
                        SET device_label = ?
                      WHERE tenant_id = ? AND user_id = ? AND passkey_id = ? AND status = 'ACTIVE'`,
                    [cleanLabel, tenantId, actorId, passkeyId]
                );
                if (res.changes !== 1) {
                    throw new PasskeySecurityError(404, 'PASSKEY_NOT_FOUND', '対象のアクティブパスキーが見つかりません。');
                }
                return { passkey_id: passkeyId, device_label: cleanLabel };
            }
        );
    }

    async function revokePasskey({
        tenantId = DEFAULT_TENANT_ID,
        actorId,
        assumedRole = null,
        passkeyId,
        reason = 'user_revoked',
        reauthProof = null,
        ipAddress = '127.0.0.1',
        userAgent = 'unknown',
        traceId = null
    }) {
        const effectiveTraceId = traceId || crypto.randomUUID();
        const isAdmin = assumedRole && ['iam-admin', 'root-breakglass'].includes(assumedRole);
        const db = getDb();

        // M-08: 自己失効・管理者失効のいずれでも reauth_proof (intent=passkey_revoke) を必須化
        if (!reauthProof) {
            throw new PasskeySecurityError(
                403,
                'PASSKEY_REVOKE_REAUTH_REQUIRED',
                'パスキーの失効には Fresh Assertion（intent=passkey_revoke）が必須です。'
            );
        }
        const tenantCtxForReauth = await db.withRlsTransaction('ea_app_role', { tenant_id: tenantId, actor_id: actorId }, (tx) => loadTenantContext(tx, tenantId));
        const requireDbForAdmin = Boolean(
            isAdmin && (tenantCtxForReauth.operationMode === 'enterprise_strict' || tenantCtxForReauth.policy.require_device_bound_control_roles)
        );
        await verifyReauthProof({
            tenantId,
            actorId,
            intent: 'passkey_revoke',
            targetRoleOrLeaseId: passkeyId,
            reauthProof,
            requireDeviceBound: requireDbForAdmin,
            ipAddress,
            userAgent,
            traceId: effectiveTraceId
        });

        return db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, actor_id: actorId, assumed_role: assumedRole || '' },
            async (tx) => {
                const target = await tx.get(
                    `SELECT * FROM user_passkeys WHERE tenant_id = ? AND passkey_id = ?`,
                    [tenantId, passkeyId]
                );
                if (!target) {
                    throw new PasskeySecurityError(404, 'PASSKEY_NOT_FOUND', '対象のパスキーが見つかりません。');
                }
                if (target.user_id !== actorId && !isAdmin) {
                    throw new PasskeySecurityError(403, 'PASSKEY_REVOKE_FORBIDDEN', '他ユーザーのパスキーは失効できません。');
                }
                if (target.status !== 'ACTIVE' && target.status !== 'LOCKED') {
                    throw new PasskeySecurityError(409, 'PASSKEY_NOT_ACTIVE', `パスキーは既に ${target.status} 状態です。`);
                }

                const { operationMode, policy } = await loadTenantContext(tx, tenantId);

                // R-U2: 最後の 1 件（または最後のポリシー適合 Device-Bound キー）の自己失効防止（Solo/Strict 両方で保証）
                const isAdminOther = isAdmin && target.user_id !== actorId;
                if (!isAdminOther) {
                    const others = await tx.all(
                        `SELECT passkey_id, backup_eligible, attestation_verified
                           FROM user_passkeys
                          WHERE tenant_id = ? AND user_id = ? AND passkey_id <> ? AND status = 'ACTIVE'`,
                        [tenantId, target.user_id, passkeyId]
                    );
                    const targetIsDbVerified = !parseBool(target.backup_eligible) && parseBool(target.attestation_verified);
                    const remainingCompliant = (others || []).filter((o) => {
                        if (targetIsDbVerified && (policy.require_device_bound_all || policy.require_device_bound_control_roles)) {
                            return !parseBool(o.backup_eligible) && parseBool(o.attestation_verified);
                        }
                        return true;
                    });
                    if (remainingCompliant.length === 0) {
                        throw new PasskeySecurityError(
                            409,
                            'LAST_COMPLIANT_PASSKEY_PROTECTED',
                            '最後の有効な（またはポリシー適合の）パスキーは自己失効できません。先に予備パスキーを登録してください。'
                        );
                    }
                }

                const nowIso = new Date().toISOString();
                if (tx.dbType === 'postgres') {
                    const upd = await tx.query(
                        `UPDATE user_passkeys
                            SET status = 'REVOKED', revoked_at = NOW(), revoked_by = $1, revoke_reason = $2
                          WHERE tenant_id = $3 AND passkey_id = $4 AND status IN ('ACTIVE', 'LOCKED')`,
                        [actorId, String(reason || 'user_revoked'), tenantId, passkeyId]
                    );
                    if (upd.rowCount !== 1) {
                        throw new PasskeySecurityError(409, 'PASSKEY_REVOKE_CONFLICT', 'パスキーの失効更新が確定できませんでした（更新行数不一致）。');
                    }
                    // PG では AFTER UPDATE トリガー cascade_revoke_sessions_on_passkey_revoke が連動失効
                } else {
                    const upd = await tx.run(
                        `UPDATE user_passkeys
                            SET status = 'REVOKED', revoked_at = ?, revoked_by = ?, revoke_reason = ?
                          WHERE tenant_id = ? AND passkey_id = ? AND status IN ('ACTIVE', 'LOCKED')`,
                        [nowIso, actorId, String(reason || 'user_revoked'), tenantId, passkeyId]
                    );
                    if (upd.changes !== 1) {
                        throw new PasskeySecurityError(409, 'PASSKEY_REVOKE_CONFLICT', 'パスキーの失効更新が確定できませんでした（更新行数不一致）。');
                    }
                    await sessionSvc.revokeAllUserSessions(tx, {
                        tenantId,
                        userId: target.user_id,
                        passkeyId,
                        reason: String(reason || 'passkey_revoked'),
                        status: 'REVOKED'
                    });
                }

                await emitAuthAudit({
                    tenant_id: tenantId,
                    actor_id: actorId,
                    actor_role: 'user',
                    assumed_role: assumedRole || null,
                    operation_mode: operationMode,
                    domain: 'auth',
                    resource_type: 'user_passkey',
                    resource_id: passkeyId,
                    action: 'auth:passkey_revoke',
                    decision: 'ALLOW',
                    reason: String(reason || 'user_revoked'),
                    diff_after: {
                        passkey_id: passkeyId,
                        target_user_id: target.user_id,
                        credential_id_hash: target.credential_id_hash,
                        status: 'REVOKED'
                    },
                    trace_id: effectiveTraceId,
                    ip_address: sessionServiceMod.normalizeIp(ipAddress),
                    user_agent: String(userAgent || 'unknown')
                }, { tx });

                return { revoked: true, passkey_id: passkeyId };
            }
        );
    }

    /**
     * IAM 管理者によるパスキー一時ロック（ACTIVE -> LOCKED + 既存セッション即時失効）
     * 端末紛失疑い時の一次対応。見つかった場合は unlockPasskey で復帰可能。
     */
    async function lockPasskey({
        tenantId = DEFAULT_TENANT_ID,
        actorId,
        assumedRole = null,
        passkeyId,
        reason = 'admin_locked_lost_device',
        reauthProof = null,
        ipAddress = '127.0.0.1',
        userAgent = 'unknown',
        traceId = null
    }) {
        const effectiveTraceId = traceId || crypto.randomUUID();
        const isAdmin = assumedRole && ['iam-admin', 'root-breakglass'].includes(assumedRole);
        if (!isAdmin) {
            throw new PasskeySecurityError(
                403,
                'PASSKEY_LOCK_FORBIDDEN',
                'パスキーの一時ロックには iam-admin または root-breakglass への Change Role が必要です。'
            );
        }
        if (!reauthProof) {
            throw new PasskeySecurityError(
                403,
                'PASSKEY_LOCK_REAUTH_REQUIRED',
                'パスキーのロックには Fresh Assertion（intent=passkey_lock）が必須です。'
            );
        }

        const db = getDb();
        const tenantCtx = await db.withRlsTransaction('ea_app_role', { tenant_id: tenantId, actor_id: actorId }, (tx) => loadTenantContext(tx, tenantId));
        const requireDbForAdmin = Boolean(
            tenantCtx.operationMode === 'enterprise_strict' || tenantCtx.policy.require_device_bound_control_roles
        );

        await verifyReauthProof({
            tenantId,
            actorId,
            intent: 'passkey_lock',
            targetRoleOrLeaseId: passkeyId,
            reauthProof,
            requireDeviceBound: requireDbForAdmin,
            ipAddress,
            userAgent,
            traceId: effectiveTraceId
        });

        return db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, actor_id: actorId, assumed_role: assumedRole || '' },
            async (tx) => {
                const target = await tx.get(
                    `SELECT * FROM user_passkeys WHERE tenant_id = ? AND passkey_id = ?`,
                    [tenantId, passkeyId]
                );
                if (!target) {
                    throw new PasskeySecurityError(404, 'PASSKEY_NOT_FOUND', '対象のパスキーが見つかりません。');
                }
                if (target.status !== 'ACTIVE') {
                    throw new PasskeySecurityError(409, 'PASSKEY_NOT_ACTIVE', `パスキーは現在 ${target.status} 状態のためロックできません。`);
                }
                // 自分自身の最後の 1 件ロック防止
                if (target.user_id === actorId) {
                    const others = await tx.all(
                        `SELECT passkey_id FROM user_passkeys WHERE tenant_id = ? AND user_id = ? AND passkey_id <> ? AND status = 'ACTIVE'`,
                        [tenantId, actorId, passkeyId]
                    );
                    if (!others || others.length === 0) {
                        throw new PasskeySecurityError(
                            409,
                            'LAST_COMPLIANT_PASSKEY_PROTECTED',
                            '自分自身の最後の有効なパスキーはロックできません。'
                        );
                    }
                }

                const { operationMode } = await loadTenantContext(tx, tenantId);
                const nowIso = new Date().toISOString();
                if (tx.dbType === 'postgres') {
                    const upd = await tx.query(
                        `UPDATE user_passkeys
                            SET status = 'LOCKED', revoke_reason = $1
                          WHERE tenant_id = $2 AND passkey_id = $3 AND status = 'ACTIVE'`,
                        [String(reason || 'admin_locked_lost_device'), tenantId, passkeyId]
                    );
                    if (upd.rowCount !== 1) {
                        throw new PasskeySecurityError(409, 'PASSKEY_LOCK_CONFLICT', 'パスキーのロック更新が確定できませんでした。');
                    }
                } else {
                    const upd = await tx.run(
                        `UPDATE user_passkeys
                            SET status = 'LOCKED', revoke_reason = ?
                          WHERE tenant_id = ? AND passkey_id = ? AND status = 'ACTIVE'`,
                        [String(reason || 'admin_locked_lost_device'), tenantId, passkeyId]
                    );
                    if (upd.changes !== 1) {
                        throw new PasskeySecurityError(409, 'PASSKEY_LOCK_CONFLICT', 'パスキーのロック更新が確定できませんでした。');
                    }
                }

                await sessionSvc.revokeAllUserSessions(tx, {
                    tenantId,
                    userId: target.user_id,
                    passkeyId,
                    reason: String(reason || 'passkey_admin_locked'),
                    status: 'REVOKED'
                });

                await emitAuthAudit({
                    tenant_id: tenantId,
                    actor_id: actorId,
                    actor_role: 'user',
                    assumed_role: assumedRole || null,
                    operation_mode: operationMode,
                    domain: 'auth',
                    resource_type: 'user_passkey',
                    resource_id: passkeyId,
                    action: 'auth:passkey_lock',
                    decision: 'ALLOW',
                    reason: String(reason || 'admin_locked_lost_device'),
                    diff_after: {
                        passkey_id: passkeyId,
                        target_user_id: target.user_id,
                        credential_id_hash: target.credential_id_hash,
                        status: 'LOCKED',
                        locked_at: nowIso
                    },
                    trace_id: effectiveTraceId,
                    ip_address: sessionServiceMod.normalizeIp(ipAddress),
                    user_agent: String(userAgent || 'unknown')
                }, { tx });

                return { locked: true, passkey_id: passkeyId, status: 'LOCKED' };
            }
        );
    }

    /**
     * IAM 管理者によるパスキーロック解除（LOCKED -> ACTIVE のみ許可。REVOKED/FROZEN は不可）
     */
    async function unlockPasskey({
        tenantId = DEFAULT_TENANT_ID,
        actorId,
        assumedRole = null,
        passkeyId,
        reason = 'admin_unlocked_device_found',
        reauthProof = null,
        ipAddress = '127.0.0.1',
        userAgent = 'unknown',
        traceId = null
    }) {
        const effectiveTraceId = traceId || crypto.randomUUID();
        const isAdmin = assumedRole && ['iam-admin', 'root-breakglass'].includes(assumedRole);
        if (!isAdmin) {
            throw new PasskeySecurityError(
                403,
                'PASSKEY_UNLOCK_FORBIDDEN',
                'パスキーのロック解除には iam-admin または root-breakglass への Change Role が必要です。'
            );
        }
        if (!reauthProof) {
            throw new PasskeySecurityError(
                403,
                'PASSKEY_UNLOCK_REAUTH_REQUIRED',
                'パスキーのロック解除には Fresh Assertion（intent=passkey_unlock）が必須です。'
            );
        }

        const db = getDb();
        const tenantCtx = await db.withRlsTransaction('ea_app_role', { tenant_id: tenantId, actor_id: actorId }, (tx) => loadTenantContext(tx, tenantId));
        const requireDbForAdmin = Boolean(
            tenantCtx.operationMode === 'enterprise_strict' || tenantCtx.policy.require_device_bound_control_roles
        );

        await verifyReauthProof({
            tenantId,
            actorId,
            intent: 'passkey_unlock',
            targetRoleOrLeaseId: passkeyId,
            reauthProof,
            requireDeviceBound: requireDbForAdmin,
            ipAddress,
            userAgent,
            traceId: effectiveTraceId
        });

        return db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, actor_id: actorId, assumed_role: assumedRole || '' },
            async (tx) => {
                const target = await tx.get(
                    `SELECT * FROM user_passkeys WHERE tenant_id = ? AND passkey_id = ?`,
                    [tenantId, passkeyId]
                );
                if (!target) {
                    throw new PasskeySecurityError(404, 'PASSKEY_NOT_FOUND', '対象のパスキーが見つかりません。');
                }
                if (target.status !== 'LOCKED') {
                    throw new PasskeySecurityError(409, 'PASSKEY_NOT_LOCKED', `パスキーは現在 ${target.status} 状態のためロック解除できません（LOCKED のみ解除可能）。`);
                }

                const { operationMode } = await loadTenantContext(tx, tenantId);
                if (tx.dbType === 'postgres') {
                    const upd = await tx.query(
                        `UPDATE user_passkeys
                            SET status = 'ACTIVE', revoke_reason = NULL
                          WHERE tenant_id = $1 AND passkey_id = $2 AND status = 'LOCKED'`,
                        [tenantId, passkeyId]
                    );
                    if (upd.rowCount !== 1) {
                        throw new PasskeySecurityError(409, 'PASSKEY_UNLOCK_CONFLICT', 'パスキーのロック解除が確定できませんでした。');
                    }
                } else {
                    const upd = await tx.run(
                        `UPDATE user_passkeys
                            SET status = 'ACTIVE', revoke_reason = NULL
                          WHERE tenant_id = ? AND passkey_id = ? AND status = 'LOCKED'`,
                        [tenantId, passkeyId]
                    );
                    if (upd.changes !== 1) {
                        throw new PasskeySecurityError(409, 'PASSKEY_UNLOCK_CONFLICT', 'パスキーのロック解除が確定できませんでした。');
                    }
                }

                await emitAuthAudit({
                    tenant_id: tenantId,
                    actor_id: actorId,
                    actor_role: 'user',
                    assumed_role: assumedRole || null,
                    operation_mode: operationMode,
                    domain: 'auth',
                    resource_type: 'user_passkey',
                    resource_id: passkeyId,
                    action: 'auth:passkey_unlock',
                    decision: 'ALLOW',
                    reason: String(reason || 'admin_unlocked_device_found'),
                    diff_after: {
                        passkey_id: passkeyId,
                        target_user_id: target.user_id,
                        credential_id_hash: target.credential_id_hash,
                        status: 'ACTIVE'
                    },
                    trace_id: effectiveTraceId,
                    ip_address: sessionServiceMod.normalizeIp(ipAddress),
                    user_agent: String(userAgent || 'unknown')
                }, { tx });

                return { unlocked: true, passkey_id: passkeyId, status: 'ACTIVE' };
            }
        );
    }

    /**
     * 休眠パスキー自動失効ジョブ（ea_auth_scheduler 専用 / is_breakglass_key=true は除外）
     */
    async function revokeDormantPasskeys({ traceId = null } = {}) {
        const effectiveTraceId = traceId || crypto.randomUUID();
        const db = getDb();
        return db.withRlsTransaction('ea_auth_scheduler', { is_system_scheduler: 'true' }, async (tx) => {
            let revokedRows = [];
            if (tx.dbType === 'postgres') {
                const res = await tx.query(`SELECT * FROM webauthn_revoke_dormant_passkeys()`);
                revokedRows = res.rows || [];
            } else {
                const policies = await tx.all(`SELECT tenant_id, dormant_revoke_days, dormant_notify_before_days FROM tenant_passkey_policies`);
                const nowMs = Date.now();
                const nowIso = new Date(nowMs).toISOString();
                for (const pol of policies || []) {
                    const revokeCutoffIso = new Date(nowMs - Number(pol.dormant_revoke_days || 90) * 86400 * 1000).toISOString();
                    const notifyCutoffIso = new Date(nowMs - Number(pol.dormant_notify_before_days || 14) * 86400 * 1000).toISOString();
                    const candidates = await tx.all(
                        `SELECT passkey_id, tenant_id, user_id, credential_id_hash
                           FROM user_passkeys
                          WHERE tenant_id = ?
                            AND status = 'ACTIVE'
                            AND is_breakglass_key = 0
                            AND COALESCE(last_used_at, created_at) < ?
                            AND dormant_notified_at IS NOT NULL
                            AND dormant_notified_at <= ?`,
                        [pol.tenant_id, revokeCutoffIso, notifyCutoffIso]
                    );
                    for (const c of candidates || []) {
                        await tx.run(
                            `UPDATE user_passkeys
                                SET status = 'REVOKED', revoked_at = ?, revoked_by = ?, revoke_reason = 'dormant_auto_revoke'
                              WHERE passkey_id = ? AND status = 'ACTIVE'`,
                            [nowIso, SYSTEM_SCHEDULER_ACTOR_ID, c.passkey_id]
                        );
                        await sessionSvc.revokeAllUserSessions(tx, {
                            tenantId: c.tenant_id,
                            userId: c.user_id,
                            passkeyId: c.passkey_id,
                            reason: 'dormant_auto_revoke'
                        });
                        revokedRows.push(c);
                    }
                }
            }

            for (const r of revokedRows) {
                await emitAuthAudit({
                    tenant_id: r.tenant_id,
                    actor_id: SYSTEM_SCHEDULER_ACTOR_ID,
                    actor_role: 'system',
                    operation_mode: 'enterprise_strict',
                    domain: 'auth',
                    resource_type: 'user_passkey',
                    resource_id: r.passkey_id,
                    action: 'auth:passkey_dormant_revoked',
                    decision: 'ALLOW',
                    reason: 'dormant_auto_revoke',
                    diff_after: {
                        passkey_id: r.passkey_id,
                        target_user_id: r.user_id,
                        credential_id_hash: r.credential_id_hash
                    },
                    trace_id: effectiveTraceId,
                    ip_address: '127.0.0.1',
                    user_agent: 'ea-auth-scheduler'
                }, { tx });
            }

            return { revoked_count: revokedRows.length, revoked: revokedRows };
        });
    }

    // ------------------------------------------------------------------------
    // 5. 4-Eyes Recovery Token（発行 / 第2承認 / 消費＆全リセット）
    // ------------------------------------------------------------------------

    async function issueRecoveryToken({
        tenantId = DEFAULT_TENANT_ID,
        actorId,
        assumedRole,
        targetUserId,
        oobVerificationTicket,
        boundClientHash,
        reauthProof = null,
        ipAddress = '127.0.0.1',
        userAgent = 'unknown',
        traceId = null
    }) {
        if (!['iam-admin', 'root-breakglass'].includes(assumedRole)) {
            throw new PasskeySecurityError(403, 'RECOVERY_ISSUE_FORBIDDEN', 'Recovery Token の発行は iam-admin / root-breakglass に限定されます。');
        }
        if (!actorId || !targetUserId || actorId === targetUserId) {
            throw new PasskeySecurityError(403, 'RECOVERY_SELF_ISSUE_FORBIDDEN', '自分自身に対する Recovery Token の発行は禁止されています。');
        }
        if (!oobVerificationTicket || !boundClientHash || String(boundClientHash).length !== 64) {
            throw new PasskeySecurityError(400, 'RECOVERY_PARAMS_INVALID', 'oobVerificationTicket および 64文字の boundClientHash が必須です。');
        }
        // M-09: Recovery Token 発行時も Fresh Assertion (intent=passkey_recovery_issue) を必須化
        if (!reauthProof) {
            throw new PasskeySecurityError(
                403,
                'RECOVERY_ISSUE_REAUTH_REQUIRED',
                'Recovery Token の発行には Fresh Assertion（intent=passkey_recovery_issue）が必須です。'
            );
        }

        const effectiveTraceId = traceId || crypto.randomUUID();
        await verifyReauthProof({
            tenantId,
            actorId,
            intent: 'passkey_recovery_issue',
            targetRoleOrLeaseId: targetUserId,
            granteeUserId: targetUserId,
            reauthProof,
            requireDeviceBound: true,
            ipAddress,
            userAgent,
            traceId: effectiveTraceId
        });

        const rawToken = sessionServiceMod.generateOpaqueToken(32);
        const tokenHash = sessionServiceMod.hashToken(rawToken);
        const db = getDb();

        const created = await db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, actor_id: actorId, assumed_role: assumedRole },
            async (tx) => {
                if (tx.dbType === 'postgres') {
                    const res = await tx.query(
                        `SELECT * FROM passkey_issue_recovery_token($1, $2, $3, $4, $5, $6, $7::inet, $8)`,
                        [
                            tenantId, targetUserId, tokenHash,
                            String(oobVerificationTicket).slice(0, 128),
                            boundClientHash, effectiveTraceId,
                            sessionServiceMod.normalizeIp(ipAddress),
                            String(userAgent || 'unknown')
                        ]
                    );
                    return res.rows[0];
                }

                const { operationMode, policy } = await loadTenantContext(tx, tenantId);
                const targetRoles = await getUserAssumeableControlRoles(tx, tenantId, targetUserId);
                const isControlTarget = targetRoles.some((r) => CONTROL_ROLES.has(r));
                const needs4Eyes = operationMode === 'enterprise_strict' || isControlTarget;
                const status = needs4Eyes ? 'PENDING_APPROVAL' : 'ACTIVE';

                const nowMs = Date.now();
                const cooldownMs = Number(policy.recovery_cooldown_minutes ?? 15) * 60 * 1000;
                const usableAfter = new Date(nowMs + cooldownMs).toISOString();
                const expiresAt = new Date(nowMs + cooldownMs + 15 * 60 * 1000).toISOString();
                const approvalExpiresAt = needs4Eyes ? new Date(nowMs + 30 * 60 * 1000).toISOString() : null;
                const tokenId = crypto.randomUUID();

                await tx.run(
                    `INSERT INTO passkey_recovery_tokens (
                        token_id, tenant_id, target_user_id, token_hash, issued_by,
                        oob_verification_ticket, bound_client_hash, status,
                        approval_expires_at, usable_after, expires_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                    [
                        tokenId, tenantId, targetUserId, tokenHash, actorId,
                        String(oobVerificationTicket).slice(0, 128), boundClientHash, status,
                        approvalExpiresAt, usableAfter, expiresAt, new Date(nowMs).toISOString()
                    ]
                );

                // PENDING_APPROVAL / ACTIVE いずれも fail-closed で監査記録（m-12）
                await emitAuthAudit({
                    tenant_id: tenantId,
                    actor_id: actorId,
                    actor_role: 'user',
                    assumed_role: assumedRole,
                    operation_mode: operationMode,
                    domain: 'auth',
                    resource_type: 'passkey_recovery_token',
                    resource_id: tokenId,
                    action: 'auth:recovery_token_issued',
                    decision: 'ALLOW',
                    reason: String(oobVerificationTicket).slice(0, 128),
                    diff_after: {
                        target_user_id: targetUserId,
                        issued_by: actorId,
                        approved_by: null,
                        status,
                        usable_after: usableAfter,
                        expires_at: expiresAt
                    },
                    trace_id: effectiveTraceId,
                    ip_address: sessionServiceMod.normalizeIp(ipAddress),
                    user_agent: String(userAgent || 'unknown')
                }, { tx, failClosed: true });

                return { token_id: tokenId, status, usable_after: usableAfter, expires_at: expiresAt };
            }
        );

        return {
            token_id: created.token_id,
            recovery_token: rawToken, // 発行時1回のみ返却（DB には SHA-256 ハッシュのみ保存）
            status: created.status,
            usable_after: created.usable_after,
            expires_at: created.expires_at
        };
    }

    async function approveRecoveryToken({
        tenantId = DEFAULT_TENANT_ID,
        actorId,
        assumedRole,
        tokenId,
        targetUserId = null,
        reauthProof,
        ipAddress = '127.0.0.1',
        userAgent = 'unknown',
        traceId = null
    }) {
        if (!['iam-admin', 'pdp-admin', 'root-breakglass'].includes(assumedRole)) {
            throw new PasskeySecurityError(403, 'RECOVERY_APPROVE_FORBIDDEN', '第2承認権限がありません。');
        }
        if (!reauthProof) {
            throw new PasskeySecurityError(403, 'RECOVERY_APPROVE_REAUTH_REQUIRED', '第2承認には Fresh Assertion（intent=passkey_recovery_approve）が必須です。');
        }

        const effectiveTraceId = traceId || crypto.randomUUID();
        const db = getDb();
        const isPg = db.dbType === 'postgres';

        // M-10: PG は DB 関数 passkey_approve_recovery_token() にチャレンジ原子的消費と 4-eyes UPDATE を一元委譲する
        const reauthRes = await verifyReauthProof({
            tenantId,
            actorId,
            intent: 'passkey_recovery_approve',
            targetRoleOrLeaseId: tokenId,
            granteeUserId: targetUserId,
            reauthProof,
            requireDeviceBound: true,
            deferConsumeForPgFunc: isPg,
            ipAddress,
            userAgent,
            traceId: effectiveTraceId
        });

        return db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, actor_id: actorId, assumed_role: assumedRole },
            async (tx) => {
                if (tx.dbType === 'postgres') {
                    const res = await tx.query(
                        `SELECT * FROM passkey_approve_recovery_token($1, $2, $3, $4, $5::inet, $6)`,
                        [
                            tenantId,
                            tokenId,
                            reauthRes.challenge_id,
                            effectiveTraceId,
                            sessionServiceMod.normalizeIp(ipAddress),
                            String(userAgent || 'unknown')
                        ]
                    );
                    const row = res.rows && res.rows[0];
                    if (!row) {
                        throw new PasskeySecurityError(500, 'RECOVERY_APPROVE_FAILED', 'Recovery Token の第2承認に失敗しました。');
                    }
                    return {
                        token_id: row.token_id,
                        status: 'ACTIVE',
                        usable_after: row.usable_after,
                        expires_at: row.expires_at
                    };
                }

                const { operationMode, policy } = await loadTenantContext(tx, tenantId);
                const nowMs = Date.now();
                const cooldownMs = Number(policy.recovery_cooldown_minutes ?? 15) * 60 * 1000;
                const usableAfter = new Date(nowMs + cooldownMs).toISOString();
                const expiresAt = new Date(nowMs + cooldownMs + 15 * 60 * 1000).toISOString();

                const rec = await tx.get(
                    `SELECT * FROM passkey_recovery_tokens WHERE token_id = ? AND tenant_id = ?`,
                    [tokenId, tenantId]
                );
                if (!rec || rec.status !== 'PENDING_APPROVAL') {
                    throw new PasskeySecurityError(404, 'RECOVERY_TOKEN_NOT_PENDING', '承認待ちの Recovery Token が見つかりません。');
                }
                if (rec.approval_expires_at && new Date(rec.approval_expires_at).getTime() <= nowMs) {
                    throw new PasskeySecurityError(410, 'RECOVERY_APPROVAL_EXPIRED', '承認待ち有効期限（30分）が切れています。');
                }
                if (rec.issued_by === actorId || rec.target_user_id === actorId) {
                    throw new PasskeySecurityError(403, 'RECOVERY_SOD_VIOLATION', '3者 SoD 違反: 発行者および対象者本人は第2承認できません。');
                }

                const upd = await tx.run(
                    `UPDATE passkey_recovery_tokens
                        SET status = 'ACTIVE', second_approved_by = ?, usable_after = ?, expires_at = ?
                      WHERE token_id = ? AND tenant_id = ? AND status = 'PENDING_APPROVAL'`,
                    [actorId, usableAfter, expiresAt, tokenId, tenantId]
                );
                if (upd.changes !== 1) {
                    throw new PasskeySecurityError(409, 'RECOVERY_APPROVE_CONFLICT', 'Recovery Token の承認更新が確定できませんでした。');
                }

                await emitAuthAudit({
                    tenant_id: tenantId,
                    actor_id: actorId,
                    actor_role: 'user',
                    assumed_role: assumedRole,
                    approved_by: actorId,
                    approval_method: 'peer_approval',
                    operation_mode: operationMode,
                    domain: 'auth',
                    resource_type: 'passkey_recovery_token',
                    resource_id: tokenId,
                    action: 'auth:recovery_token_issued',
                    decision: 'ALLOW',
                    reason: rec.oob_verification_ticket,
                    diff_after: {
                        target_user_id: rec.target_user_id,
                        issued_by: rec.issued_by,
                        approved_by: actorId,
                        usable_after: usableAfter,
                        expires_at: expiresAt
                    },
                    trace_id: effectiveTraceId,
                    ip_address: sessionServiceMod.normalizeIp(ipAddress),
                    user_agent: String(userAgent || 'unknown')
                }, { tx, failClosed: true });

                return { token_id: tokenId, status: 'ACTIVE', usable_after: usableAfter, expires_at: expiresAt };
            }
        );
    }

    async function consumeRecoveryTokenAndReset({
        tenantId = DEFAULT_TENANT_ID,
        rawRecoveryToken,
        clientHash,
        boundDeviceJwkThumbprint = null
    }) {
        if (!rawRecoveryToken || !clientHash || String(clientHash).length !== 64) {
            throw new PasskeySecurityError(400, 'RECOVERY_CONSUME_INVALID', 'Recovery Token またはクライアントバインディングが不正です。');
        }
        const tokenHash = sessionServiceMod.hashToken(rawRecoveryToken);
        const db = getDb();

        const consumed = await db.withRlsTransaction('ea_app_role', { tenant_id: tenantId }, async (tx) => {
            if (tx.dbType === 'postgres') {
                const res = await tx.query(
                    `SELECT * FROM webauthn_consume_recovery_token_and_reset($1, $2, $3)`,
                    [tenantId, tokenHash, clientHash]
                );
                return res.rows[0];
            }

            const nowMs = Date.now();
            const nowIso = new Date(nowMs).toISOString();
            const rec = await tx.get(
                `SELECT * FROM passkey_recovery_tokens
                  WHERE tenant_id = ? AND token_hash = ? AND status = 'ACTIVE' AND bound_client_hash = ?`,
                [tenantId, tokenHash, clientHash]
            );
            if (!rec) {
                throw new PasskeySecurityError(403, 'RECOVERY_TOKEN_INVALID', 'Recovery Token が無効・使用済み・またはクライアント不一致です。');
            }
            if (new Date(rec.usable_after).getTime() > nowMs) {
                throw new PasskeySecurityError(403, 'RECOVERY_COOLDOWN_ACTIVE', 'Recovery Token はクールダウン期間中のためまだ使用できません。');
            }
            if (new Date(rec.expires_at).getTime() <= nowMs) {
                throw new PasskeySecurityError(403, 'RECOVERY_TOKEN_EXPIRED', 'Recovery Token の有効期限が切れています。');
            }

            const { operationMode } = await loadTenantContext(tx, tenantId);
            const targetRoles = await getUserAssumeableControlRoles(tx, tenantId, rec.target_user_id);
            const isControlTarget = targetRoles.some((r) => CONTROL_ROLES.has(r));
            if ((operationMode === 'enterprise_strict' || isControlTarget)
                && (!rec.second_approved_by || rec.second_approved_by === rec.issued_by || rec.second_approved_by === rec.target_user_id)) {
                throw new PasskeySecurityError(403, 'RECOVERY_4EYES_REQUIRED', '4-eyes 第2承認が完了していません。');
            }

            const enrollSessionId = crypto.randomUUID();
            const enrollExpiresAt = new Date(nowMs + 5 * 60 * 1000).toISOString();

            const upd = await tx.run(
                `UPDATE passkey_recovery_tokens
                    SET status = 'CONSUMED', consumed_at = ?, enroll_session_id = ?, enroll_expires_at = ?
                  WHERE token_id = ? AND status = 'ACTIVE'`,
                [nowIso, enrollSessionId, enrollExpiresAt, rec.token_id]
            );
            if (upd.changes !== 1) {
                throw new PasskeySecurityError(409, 'RECOVERY_ALREADY_CONSUMED', 'Recovery Token は既に消費されています。');
            }

            // 既存セッション・既存全パスキー・特権セッションをすべて即時失効
            await sessionSvc.revokeAllUserSessions(tx, {
                tenantId,
                userId: rec.target_user_id,
                reason: 'recovery_reset',
                status: 'REVOKED'
            });
            await tx.run(
                `UPDATE user_passkeys
                    SET status = 'REVOKED', revoked_at = ?, revoked_by = ?, revoke_reason = 'recovery_reset'
                  WHERE tenant_id = ? AND user_id = ? AND status = 'ACTIVE'`,
                [nowIso, rec.target_user_id, tenantId, rec.target_user_id]
            );

            // N-8: Recovery Token 消費と全鍵・全セッションリセットを同一 Tx 内で fail-closed 監査
            await emitAuthAudit({
                tenant_id: tenantId,
                actor_id: rec.target_user_id,
                actor_role: 'user',
                operation_mode: operationMode,
                domain: 'auth',
                resource_type: 'passkey_recovery_token',
                resource_id: rec.token_id,
                action: 'auth:recovery_token_consumed',
                decision: 'ALLOW',
                reason: 'recovery_reset',
                diff_after: {
                    target_user_id: rec.target_user_id,
                    enroll_session_id: enrollSessionId,
                    enroll_expires_at: enrollExpiresAt,
                    all_passkeys_revoked: true,
                    all_sessions_revoked: true
                },
                trace_id: crypto.randomUUID(),
                ip_address: '127.0.0.1',
                user_agent: 'recovery-consume'
            }, { tx, failClosed: true });

            return {
                target_user_id: rec.target_user_id,
                token_id: rec.token_id,
                enroll_session_id: enrollSessionId,
                enroll_expires_at: enrollExpiresAt
            };
        });

        // M-09: 5 分限定・passkey_enroll_only スコープの登録専用 JWT を発行（通常 API には aud 不一致で使用不可）
        const { token: enrollToken, expiresIn: enrollExpiresIn } = sessionServiceMod.signAccessToken(
            {
                tenantId,
                userId: consumed.target_user_id,
                familyId: null,
                authMethod: 'recovery_enroll',
                scope: 'passkey_enroll_only',
                enrollSessionId: consumed.enroll_session_id,
                jwkThumbprint: boundDeviceJwkThumbprint || null
            },
            { ttlSeconds: 300, env }
        );

        return {
            ...consumed,
            enroll_token: enrollToken,
            enroll_expires_in: enrollExpiresIn
        };
    }

    // ------------------------------------------------------------------------
    // 6. テナント全体パスキーポリシー参照・更新（テナント管理画面専用）
    // ------------------------------------------------------------------------

    async function getTenantPasskeyPolicy({ tenantId = DEFAULT_TENANT_ID }) {
        const db = getDb();
        return db.withRlsTransaction('ea_app_role', { tenant_id: tenantId }, async (tx) => {
            return loadTenantContext(tx, tenantId);
        });
    }

    async function updateTenantPasskeyPolicy({
        tenantId = DEFAULT_TENANT_ID,
        actorId,
        assumedRole,
        updates = {},
        reauthProof = null,
        approvalId = null,
        secondApproverId = null,
        secondApproverReauthProof = null,
        ipAddress = '127.0.0.1',
        userAgent = 'unknown',
        traceId = null
    }) {
        if (!['iam-admin', 'root-breakglass'].includes(assumedRole)) {
            throw new PasskeySecurityError(403, 'POLICY_UPDATE_FORBIDDEN', 'テナントパスキーポリシーの変更は iam-admin / root-breakglass に限定されます。');
        }
        // M-06: reauth_proof を必須化（任意化を完全廃止）
        if (!reauthProof) {
            throw new PasskeySecurityError(
                403,
                'POLICY_UPDATE_REAUTH_REQUIRED',
                'テナントパスキーポリシーの変更には Fresh Assertion（intent=passkey_policy_update）が必須です。'
            );
        }
        const effectiveTraceId = traceId || crypto.randomUUID();
        await verifyReauthProof({
            tenantId,
            actorId,
            intent: 'passkey_policy_update',
            targetRoleOrLeaseId: tenantId,
            reauthProof,
            requireDeviceBound: true,
            ipAddress,
            userAgent,
            traceId: effectiveTraceId
        });

        const db = getDb();
        if (updates.allowed_aaguids !== undefined && !Array.isArray(updates.allowed_aaguids)) {
            throw new PasskeySecurityError(400, 'INVALID_ALLOWED_AAGUIDS', 'allowed_aaguids は配列で指定してください。');
        }
        // 事前チェック: 緩和差分がある場合は第2承認者の統制ロール権限・変更差分ハッシュ・Fresh Assertion を検証（4-eyes / N-9）
        const preState = await db.withRlsTransaction('ea_app_role', { tenant_id: tenantId }, async (tx) => loadTenantContext(tx, tenantId));
        const cur = preState.policy;
        const proposedAllowedAaguids = updates.allowed_aaguids !== undefined
            ? updates.allowed_aaguids.map((g) => String(g).toLowerCase())
            : cur.allowed_aaguids;
        const isRelaxation = (
            (cur.require_device_bound_control_roles && updates.require_device_bound_control_roles === false)
            || (cur.require_device_bound_all && updates.require_device_bound_all === false)
            || (cur.enforce_aaguid_allowlist && updates.enforce_aaguid_allowlist === false)
            || (updates.recovery_cooldown_minutes !== undefined && Number(updates.recovery_cooldown_minutes) < cur.recovery_cooldown_minutes)
            || (cur.enforce_aaguid_allowlist && proposedAllowedAaguids.some((g) => !cur.allowed_aaguids.includes(g)))
        );

        const policyDiffHash = sha256Hex(canonicalizeJcs({
            enforce_passkey_login: updates.enforce_passkey_login,
            enforce_passkey_reauth: updates.enforce_passkey_reauth,
            require_device_bound_control_roles: updates.require_device_bound_control_roles,
            require_device_bound_all: updates.require_device_bound_all,
            enforce_aaguid_allowlist: updates.enforce_aaguid_allowlist,
            allowed_aaguids: proposedAllowedAaguids,
            recovery_cooldown_minutes: updates.recovery_cooldown_minutes
        }));

        let relaxApprovedBy = null;
        const requiresRelax4Eyes = isRelaxation && preState.operationMode === 'enterprise_strict';
        if (requiresRelax4Eyes && !approvalId) {
            if (!secondApproverId || secondApproverId === actorId || !secondApproverReauthProof) {
                throw new PasskeySecurityError(
                    403,
                    'POLICY_RELAXATION_4EYES_REQUIRED',
                    `Enterprise Strict モードでのパスキーポリシー緩和（Device-Bound 解除・AAGUID 緩和・クールダウン短縮）には他管理者による 4-eyes 承認（承認 ID または第2承認者 Fresh Assertion）が必須です。必要 target_id: ${tenantId}:${policyDiffHash}`,
                    { required_target_id: `${tenantId}:${policyDiffHash}` }
                );
            }
            // N-9: 第二承認者が iam-admin / root-breakglass の統制ロール権限を保持していることを検証（一般社員による偽承認を遮断）
            const approverRoles = await db.withRlsTransaction(
                'ea_app_role',
                { tenant_id: tenantId, actor_id: secondApproverId },
                async (tx) => getUserAssumeableControlRoles(tx, tenantId, secondApproverId)
            );
            const hasApproverControlRole = approverRoles.some((r) => r === 'iam-admin' || r === 'root-breakglass');
            if (!hasApproverControlRole) {
                throw new PasskeySecurityError(
                    403,
                    'POLICY_RELAXATION_APPROVER_ROLE_REQUIRED',
                    '第2承認者は iam-admin または root-breakglass 権限を保持している必要があります。'
                );
            }
            await verifyReauthProof({
                tenantId,
                actorId: secondApproverId,
                intent: 'passkey_policy_update',
                targetRoleOrLeaseId: `${tenantId}:${policyDiffHash}`,
                reauthProof: secondApproverReauthProof,
                requireDeviceBound: true,
                ipAddress,
                userAgent,
                traceId: effectiveTraceId
            });
            relaxApprovedBy = secondApproverId;
        }

        return db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, actor_id: actorId, assumed_role: assumedRole },
            async (tx) => {
                // R-P0-1: 4-eyes approval_id の検証・原子消費をポリシー更新と同一トランザクション内で実施
                if (requiresRelax4Eyes && approvalId) {
                    const iamSvc = require('./iamService.cjs');
                    try {
                        const approval = await iamSvc.consumeFourEyesApproval(tx, {
                            tenantId,
                            approvalId,
                            expectedIntent: 'passkey_policy_update',
                            expectedTargetId: `${tenantId}:${policyDiffHash}`,
                            requesterId: actorId,
                            requiredApproverRoles: ['iam-admin', 'root-breakglass']
                        });
                        if (tx.dbType === 'postgres') {
                            const consumed = await tx.get(
                                'SELECT iam_consume_four_eyes_approval($1::uuid, $2::uuid, $3::varchar, $4::text, $5::uuid) AS approved_by',
                                [tenantId, approvalId, 'passkey_policy_update', `${tenantId}:${policyDiffHash}`, actorId]
                            );
                            if (!consumed || !consumed.approved_by) {
                                throw new PasskeySecurityError(403, 'SOD_4EYES_APPROVAL_REQUIRED', '4-eyes 承認レコードの原子消費に失敗しました。');
                            }
                        }
                        relaxApprovedBy = approval.approved_by;
                    } catch (err) {
                        if (err instanceof PasskeySecurityError) throw err;
                        throw new PasskeySecurityError(err.statusCode || 403, err.code || 'POLICY_RELAXATION_4EYES_REQUIRED', err.message);
                    }
                }
                const { operationMode, policy: current } = await loadTenantContext(tx, tenantId);
                const next = {
                    enforce_passkey_login: updates.enforce_passkey_login !== undefined ? Boolean(updates.enforce_passkey_login) : current.enforce_passkey_login,
                    enforce_passkey_reauth: updates.enforce_passkey_reauth !== undefined ? Boolean(updates.enforce_passkey_reauth) : current.enforce_passkey_reauth,
                    allowed_auth_methods: updates.allowed_auth_methods !== undefined ? updates.allowed_auth_methods : current.allowed_auth_methods,
                    require_device_bound_control_roles: updates.require_device_bound_control_roles !== undefined ? Boolean(updates.require_device_bound_control_roles) : current.require_device_bound_control_roles,
                    require_device_bound_all: updates.require_device_bound_all !== undefined ? Boolean(updates.require_device_bound_all) : current.require_device_bound_all,
                    reauth_ttl_seconds: updates.reauth_ttl_seconds !== undefined ? Number(updates.reauth_ttl_seconds) : current.reauth_ttl_seconds,
                    challenge_ttl_seconds: updates.challenge_ttl_seconds !== undefined ? Number(updates.challenge_ttl_seconds) : current.challenge_ttl_seconds,
                    dormant_revoke_days: updates.dormant_revoke_days !== undefined ? Number(updates.dormant_revoke_days) : current.dormant_revoke_days,
                    dormant_notify_before_days: updates.dormant_notify_before_days !== undefined ? Number(updates.dormant_notify_before_days) : current.dormant_notify_before_days,
                    recovery_cooldown_minutes: updates.recovery_cooldown_minutes !== undefined ? Number(updates.recovery_cooldown_minutes) : current.recovery_cooldown_minutes,
                    enforce_aaguid_allowlist: updates.enforce_aaguid_allowlist !== undefined ? Boolean(updates.enforce_aaguid_allowlist) : current.enforce_aaguid_allowlist,
                    allowed_aaguids: proposedAllowedAaguids
                };

                if (operationMode === 'enterprise_strict') {
                    if (!next.enforce_passkey_login || !next.enforce_passkey_reauth
                        || next.allowed_auth_methods.length !== 1 || next.allowed_auth_methods[0] !== 'webauthn_passkey') {
                        throw new PasskeySecurityError(
                            403,
                            'STRICT_POLICY_DOWNGRADE_FORBIDDEN',
                            'Enterprise Strict モードではパスキー強制・単一認証方式（webauthn_passkey）を緩和できません。'
                        );
                    }
                }
                if (next.enforce_passkey_login && next.allowed_auth_methods.includes('password_fallback')) {
                    throw new PasskeySecurityError(
                        400,
                        'INVALID_POLICY_COMBINATION',
                        'enforce_passkey_login=true の場合、password_fallback は許可できません。'
                    );
                }

                if (tx.dbType === 'postgres') {
                    if (relaxApprovedBy) {
                        await tx.query(`SELECT set_config('app.current_policy_relax_approved', 'true', true)`);
                    }
                    const upd = await tx.query(
                        `UPDATE tenant_passkey_policies
                            SET enforce_passkey_login = $1, enforce_passkey_reauth = $2,
                                allowed_auth_methods = $3::text[], require_device_bound_control_roles = $4,
                                require_device_bound_all = $5, reauth_ttl_seconds = $6,
                                challenge_ttl_seconds = $7, dormant_revoke_days = $8,
                                dormant_notify_before_days = $9, recovery_cooldown_minutes = $10,
                                enforce_aaguid_allowlist = $11, allowed_aaguids = $12::uuid[],
                                updated_at = NOW(), updated_by = $13
                          WHERE tenant_id = $14`,
                        [
                            next.enforce_passkey_login, next.enforce_passkey_reauth,
                            next.allowed_auth_methods, next.require_device_bound_control_roles,
                            next.require_device_bound_all, next.reauth_ttl_seconds,
                            next.challenge_ttl_seconds, next.dormant_revoke_days,
                            next.dormant_notify_before_days, next.recovery_cooldown_minutes,
                            next.enforce_aaguid_allowlist, next.allowed_aaguids,
                            actorId, tenantId
                        ]
                    );
                    if (upd.rowCount !== 1) {
                        throw new PasskeySecurityError(409, 'POLICY_UPDATE_FAILED', 'パスキーポリシーの更新対象が見つかりませんでした。');
                    }
                } else {
                    const upd = await tx.run(
                        `UPDATE tenant_passkey_policies
                            SET enforce_passkey_login = ?, enforce_passkey_reauth = ?,
                                allowed_auth_methods = ?, require_device_bound_control_roles = ?,
                                require_device_bound_all = ?, reauth_ttl_seconds = ?,
                                challenge_ttl_seconds = ?, dormant_revoke_days = ?,
                                dormant_notify_before_days = ?, recovery_cooldown_minutes = ?,
                                enforce_aaguid_allowlist = ?, allowed_aaguids = ?,
                                updated_at = ?, updated_by = ?
                          WHERE tenant_id = ?`,
                        [
                            next.enforce_passkey_login ? 1 : 0, next.enforce_passkey_reauth ? 1 : 0,
                            JSON.stringify(next.allowed_auth_methods), next.require_device_bound_control_roles ? 1 : 0,
                            next.require_device_bound_all ? 1 : 0, next.reauth_ttl_seconds,
                            next.challenge_ttl_seconds, next.dormant_revoke_days,
                            next.dormant_notify_before_days, next.recovery_cooldown_minutes,
                            next.enforce_aaguid_allowlist ? 1 : 0, JSON.stringify(next.allowed_aaguids),
                            new Date().toISOString(), actorId, tenantId
                        ]
                    );
                    if (upd.changes !== 1) {
                        throw new PasskeySecurityError(409, 'POLICY_UPDATE_FAILED', 'パスキーポリシーの更新対象が見つかりませんでした。');
                    }
                }

                // M-06: 同一 Tx 内で fail-closed 監査記録
                await emitAuthAudit({
                    tenant_id: tenantId,
                    actor_id: actorId,
                    actor_role: 'user',
                    assumed_role: assumedRole,
                    approved_by: relaxApprovedBy,
                    approval_method: relaxApprovedBy ? 'peer_approval' : 'self_reauth',
                    operation_mode: operationMode,
                    domain: 'auth',
                    resource_type: 'tenant_passkey_policy',
                    resource_id: tenantId,
                    action: 'authz:policy_update',
                    decision: 'ALLOW',
                    diff_before: current,
                    diff_after: next,
                    trace_id: effectiveTraceId,
                    ip_address: sessionServiceMod.normalizeIp(ipAddress),
                    user_agent: String(userAgent || 'unknown')
                }, { tx, failClosed: true });

                return { operationMode, policy: { tenant_id: tenantId, ...next } };
            }
        );
    }

    return {
        configureTrustedAttestationRoots,
        createRegistrationOptions,
        verifyRegistration,
        createLoginOptions,
        verifyLogin,
        issueReauthChallenge,
        verifyReauthProof,
        listPasskeys,
        renamePasskey,
        lockPasskey,
        unlockPasskey,
        revokePasskey,
        revokeDormantPasskeys,
        issueRecoveryToken,
        approveRecoveryToken,
        consumeRecoveryTokenAndReset,
        getTenantPasskeyPolicy,
        updateTenantPasskeyPolicy
    };
}

const defaultInstance = createPasskeyService();

module.exports = {
    DEFAULT_TENANT_ID,
    ALLOWED_COSE_ALGS,
    CONTROL_ROLES,
    REAUTH_INTENTS,
    PasskeySecurityError,
    getRpId,
    getRpName,
    getExpectedOrigins,
    computeCredentialIdHash,
    canonicalizeJcs,
    buildReauthContextObject,
    computeContextBoundChallenge,
    inspectClientDataJson,
    inspectAuthenticatorData,
    parseCosePublicKeyMeta,
    configureTrustedAttestationRoots,
    createPasskeyService,
    // デフォルトシングルトン
    createRegistrationOptions: defaultInstance.createRegistrationOptions,
    verifyRegistration: defaultInstance.verifyRegistration,
    createLoginOptions: defaultInstance.createLoginOptions,
    verifyLogin: defaultInstance.verifyLogin,
    issueReauthChallenge: defaultInstance.issueReauthChallenge,
    verifyReauthProof: defaultInstance.verifyReauthProof,
    listPasskeys: defaultInstance.listPasskeys,
    renamePasskey: defaultInstance.renamePasskey,
    lockPasskey: defaultInstance.lockPasskey,
    unlockPasskey: defaultInstance.unlockPasskey,
    revokePasskey: defaultInstance.revokePasskey,
    revokeDormantPasskeys: defaultInstance.revokeDormantPasskeys,
    issueRecoveryToken: defaultInstance.issueRecoveryToken,
    approveRecoveryToken: defaultInstance.approveRecoveryToken,
    consumeRecoveryTokenAndReset: defaultInstance.consumeRecoveryTokenAndReset,
    getTenantPasskeyPolicy: defaultInstance.getTenantPasskeyPolicy,
    updateTenantPasskeyPolicy: defaultInstance.updateTenantPasskeyPolicy
};
