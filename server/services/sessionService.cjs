'use strict';

/**
 * 第7章 セッション管理・短寿命 Access JWT・Refresh Token Rotation / Reuse Detection・
 * DPoP (RFC 9449) / DBSC・認証方式単一ゲート・本番 fail-closed 起動ガード
 *
 * PostgreSQL 16 (withRlsTransaction + SECURITY DEFINER 関数) および SQLite (withTransaction) 両対応。
 */

const crypto = require('crypto');
const net = require('net');
const jwt = require('jsonwebtoken');

const JWT_ISSUER = 'ea-core-auth';
const JWT_ACCESS_AUDIENCE = 'ea-api';
const JWT_ENROLL_AUDIENCE = 'ea-passkey-enroll';
const DPOP_JTI_CACHE = new Map();
const DPOP_JTI_MAX_ENTRIES = 10000;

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
const ACCESS_TOKEN_TTL_SECONDS = 10 * 60; // 10分（最大 15分）
const MAX_ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
const MIN_ACCESS_TOKEN_TTL_SECONDS = 60;
const REFRESH_TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60; // 7日
const SCRAMBLED_PASSWORD_SENTINEL = '!PASSKEY_ONLY_SCRAMBLED!';

const CONTROL_ROLES = new Set([
    'root-breakglass',
    'pdp-admin',
    'iam-admin',
    'audit-admin'
]);

const FORBIDDEN_DEFAULT_JWT_SECRETS = new Set([
    'secret',
    'secret-123456-local',
    'changeme',
    'dev-secret',
    'development',
    'password',
    'jwt_secret'
]);

const FORBIDDEN_PROD_BYPASS_ENVS = Object.freeze([
    'DEV_AUTH_BYPASS',
    'ALLOW_PASSWORD_FALLBACK_IN_STRICT',
    'DISABLE_WEBAUTHN_UV',
    'SKIP_ATTESTATION_VERIFY',
    'WEBAUTHN_ALLOW_ANY_ORIGIN'
]);

const ALLOWED_DPOP_ALGS = new Set(['ES256', 'EdDSA', 'RS256']);

class SessionSecurityError extends Error {
    constructor(statusCode, code, message, details = null) {
        super(message);
        this.name = 'SessionSecurityError';
        this.statusCode = statusCode;
        this.code = code;
        this.details = details;
    }
}

// ============================================================================
// 本番 fail-closed 起動ガード ＆ JWT シークレット管理
// ============================================================================

function isTruthyEnv(val) {
    if (val === undefined || val === null) return false;
    const s = String(val).trim().toLowerCase();
    return s === '1' || s === 'true' || s === 'yes' || s === 'on';
}

function assertProductionAuthSafety(env = process.env) {
    if (env.NODE_ENV !== 'production') {
        return { ok: true, mode: env.NODE_ENV || 'development' };
    }

    const jwtSecret = env.JWT_SECRET ? String(env.JWT_SECRET).trim() : '';
    if (!jwtSecret || jwtSecret.length < 32 || FORBIDDEN_DEFAULT_JWT_SECRETS.has(jwtSecret.toLowerCase())) {
        throw new SessionSecurityError(
            500,
            'FATAL_WEAK_JWT_SECRET',
            '本番環境では 32 文字以上の安全な JWT_SECRET が必須です（デフォルト値や空値は禁止）。'
        );
    }

    for (const bypassKey of FORBIDDEN_PROD_BYPASS_ENVS) {
        if (isTruthyEnv(env[bypassKey])) {
            throw new SessionSecurityError(
                500,
                'FATAL_DEV_BYPASS_ENABLED',
                `本番環境では開発用バイパス環境変数 ${bypassKey} を有効化できません（fail-closed）。`
            );
        }
    }

    if (!env.WEBAUTHN_RP_ID || !String(env.WEBAUTHN_RP_ID).trim()) {
        throw new SessionSecurityError(
            500,
            'FATAL_MISSING_WEBAUTHN_RP_ID',
            '本番環境では環境変数 WEBAUTHN_RP_ID の明示設定が必須です。'
        );
    }

    const rawOrigins = env.WEBAUTHN_EXPECTED_ORIGINS ? String(env.WEBAUTHN_EXPECTED_ORIGINS).trim() : '';
    if (!rawOrigins) {
        throw new SessionSecurityError(
            500,
            'FATAL_MISSING_WEBAUTHN_ORIGINS',
            '本番環境では環境変数 WEBAUTHN_EXPECTED_ORIGINS（HTTPS 固定）の明示設定が必須です。'
        );
    }
    const origins = rawOrigins.split(',').map((s) => s.trim()).filter(Boolean);
    if (origins.length === 0 || origins.some((o) => !o.startsWith('https://'))) {
        throw new SessionSecurityError(
            500,
            'FATAL_INSECURE_WEBAUTHN_ORIGIN',
            '本番環境の WEBAUTHN_EXPECTED_ORIGINS はすべて https:// オリジンである必要があります。'
        );
    }

    return { ok: true, mode: 'production' };
}

function assertNoProductionAuthBackdoors(env = process.env) {
    if (env.NODE_ENV !== 'production') {
        return { ok: true };
    }
    for (const bypassKey of FORBIDDEN_PROD_BYPASS_ENVS) {
        if (isTruthyEnv(env[bypassKey])) {
            throw new SessionSecurityError(
                500,
                'FATAL_DEV_BYPASS_ENABLED',
                `本番環境では開発用バイパス環境変数 ${bypassKey} を有効化できません（production backdoor forbidden）。`
            );
        }
    }
    return { ok: true };
}

function getJwtSecret(env = process.env) {
    if (env.NODE_ENV === 'production') {
        const jwtSecret = env.JWT_SECRET ? String(env.JWT_SECRET).trim() : '';
        if (!jwtSecret || jwtSecret.length < 32 || FORBIDDEN_DEFAULT_JWT_SECRETS.has(jwtSecret.toLowerCase())) {
            throw new SessionSecurityError(
                500,
                'FATAL_WEAK_JWT_SECRET',
                '本番環境では 32 文字以上の安全な JWT_SECRET が必須です（production secret hardening）。'
            );
        }
        return jwtSecret;
    }
    const candidate = env.JWT_SECRET ? String(env.JWT_SECRET).trim() : '';
    if (candidate && candidate.length >= 16) {
        return candidate;
    }
    return 'ea-local-dev-ephemeral-jwt-secret-do-not-use-in-production-32b';
}

// ============================================================================
// 暗号・ハッシュ・IP サブネット・Cookie ユーティリティ
// ============================================================================

function sha256Hex(input) {
    return crypto.createHash('sha256').update(input).digest('hex');
}

function generateOpaqueToken(bytes = 32) {
    return crypto.randomBytes(bytes).toString('base64url');
}

function hashToken(rawToken) {
    if (!rawToken || typeof rawToken !== 'string') {
        throw new SessionSecurityError(400, 'INVALID_TOKEN', 'トークンが空または不正です。');
    }
    return sha256Hex(rawToken);
}

function hashUserAgent(userAgent) {
    return sha256Hex(String(userAgent || 'unknown').slice(0, 512));
}

function normalizeIp(ipAddress) {
    if (!ipAddress) return '127.0.0.1';
    let ip = String(ipAddress).trim();
    if (ip.includes(',')) {
        ip = ip.split(',')[0].trim();
    }
    if (ip.startsWith('::ffff:')) {
        ip = ip.slice(7);
    }
    if (net.isIP(ip) === 0) {
        return '127.0.0.1';
    }
    return ip;
}

function extractIpSubnet(ipAddress) {
    const ip = normalizeIp(ipAddress);
    // IPv4 -> /24
    const v4Match = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4Match) {
        const octets = v4Match.slice(1).map((n) => Number(n));
        if (octets.every((n) => n >= 0 && n <= 255)) {
            return `${octets[0]}.${octets[1]}.${octets[2]}.0/24`;
        }
    }
    // IPv6 -> /48
    if (ip.includes(':')) {
        const expanded = expandIpv6(ip);
        if (expanded) {
            const parts = expanded.split(':');
            return `${parts[0]}:${parts[1]}:${parts[2]}::/48`;
        }
        return '::1/128';
    }
    return '127.0.0.0/24';
}

function expandIpv6(ip) {
    try {
        const [left, right] = ip.split('::');
        if (ip.split('::').length > 2) return null;
        const leftParts = left ? left.split(':').filter(Boolean) : [];
        const rightParts = right ? right.split(':').filter(Boolean) : [];
        const missing = 8 - (leftParts.length + rightParts.length);
        if (missing < 0) return null;
        const full = [
            ...leftParts,
            ...Array(missing).fill('0000'),
            ...rightParts
        ].map((p) => p.padStart(4, '0').toLowerCase());
        return full.join(':');
    } catch (_) {
        return null;
    }
}

function isSecureCookieMode(req = null, env = process.env) {
    if (env.NODE_ENV === 'production') return true;
    if (isTruthyEnv(env.COOKIE_SECURE)) return true;
    if (req && (req.secure || req.headers?.['x-forwarded-proto'] === 'https')) return true;
    return false;
}

function getCookieNames(secure = true) {
    if (secure) {
        return {
            accessToken: '__Host-ea_at',
            refreshToken: '__Host-ea_rt',
            preauth: '__Host-ea_preauth'
        };
    }
    return {
        accessToken: 'ea_at',
        refreshToken: 'ea_rt',
        preauth: 'ea_preauth'
    };
}

function buildCookieOptions({ maxAgeSeconds, secure = true, path = '/' }) {
    // __Host- プレフィックス規約: Secure=true, Path=/, Domain 属性は絶対に設定しない
    return {
        httpOnly: true,
        secure: Boolean(secure),
        sameSite: 'strict',
        path,
        maxAge: Math.max(0, Math.floor(maxAgeSeconds * 1000))
    };
}

function parseCookieHeader(cookieHeader) {
    const out = {};
    if (!cookieHeader || typeof cookieHeader !== 'string') return out;
    const pairs = cookieHeader.split(';');
    for (const pair of pairs) {
        const idx = pair.indexOf('=');
        if (idx <= 0) continue;
        const key = pair.slice(0, idx).trim();
        const val = pair.slice(idx + 1).trim();
        if (key) {
            try {
                out[key] = decodeURIComponent(val);
            } catch (_) {
                out[key] = val;
            }
        }
    }
    return out;
}

function extractCookiesFromRequest(req, env = process.env) {
    const parsed = (req && req.cookies && typeof req.cookies === 'object')
        ? req.cookies
        : parseCookieHeader(req?.headers?.cookie || '');
    const strictHostPrefix = env.NODE_ENV === 'production' || isTruthyEnv(env.COOKIE_SECURE);
    if (strictHostPrefix) {
        return {
            accessToken: parsed['__Host-ea_at'] || null,
            refreshToken: parsed['__Host-ea_rt'] || null,
            preauth: parsed['__Host-ea_preauth'] || null,
            enrollToken: parsed['__Host-ea_enroll'] || null,
            raw: parsed
        };
    }
    return {
        accessToken: parsed['__Host-ea_at'] || parsed.ea_at || null,
        refreshToken: parsed['__Host-ea_rt'] || parsed.ea_rt || null,
        preauth: parsed['__Host-ea_preauth'] || parsed.ea_preauth || null,
        enrollToken: parsed['__Host-ea_enroll'] || parsed.ea_enroll || null,
        raw: parsed
    };
}

function setSessionCookies(res, {
    accessToken,
    refreshToken,
    accessTtlSeconds = ACCESS_TOKEN_TTL_SECONDS,
    refreshTtlSeconds = REFRESH_TOKEN_TTL_SECONDS,
    secure = true
}) {
    if (!res || typeof res.cookie !== 'function') return;
    const names = getCookieNames(secure);
    if (accessToken) {
        res.cookie(names.accessToken, accessToken, buildCookieOptions({ maxAgeSeconds: accessTtlSeconds, secure }));
    }
    if (refreshToken) {
        res.cookie(names.refreshToken, refreshToken, buildCookieOptions({ maxAgeSeconds: refreshTtlSeconds, secure }));
    }
}

function clearSessionCookies(res, { secure = true } = {}) {
    if (!res || typeof res.clearCookie !== 'function') return;
    const opts = { httpOnly: true, secure: Boolean(secure), sameSite: 'strict', path: '/' };
    res.clearCookie('__Host-ea_at', opts);
    res.clearCookie('__Host-ea_rt', opts);
    res.clearCookie('__Host-ea_preauth', opts);
    res.clearCookie('__Host-ea_enroll', opts);
    // レガシー Google OAuth セッション Cookie (token) も確実に破棄する
    res.clearCookie('token', { httpOnly: true, secure: Boolean(secure), sameSite: 'lax', path: '/' });
    if (!secure) {
        res.clearCookie('ea_at', opts);
        res.clearCookie('ea_rt', opts);
        res.clearCookie('ea_preauth', opts);
        res.clearCookie('ea_enroll', opts);
        res.clearCookie('token', { httpOnly: true, secure: false, sameSite: 'lax', path: '/' });
    }
}

function setDbscRegistrationHeader(res, { challenge, registrationUrl = '/api/auth/dbsc/register' }) {
    if (!res || typeof res.setHeader !== 'function' || !challenge) return;
    const safeChallenge = String(challenge).replace(/"/g, '');
    res.setHeader(
        'Sec-Session-Registration',
        `(ES256 RS256);path="${registrationUrl}";challenge="${safeChallenge}"`
    );
}

// ============================================================================
// DPoP (RFC 9449) 検証 ＆ JWK Thumbprint (RFC 7638)
// ============================================================================

function computeJwkThumbprint(jwk) {
    if (!jwk || typeof jwk !== 'object' || !jwk.kty) {
        throw new SessionSecurityError(400, 'INVALID_DPOP_JWK', 'DPoP JWK が不正です。');
    }
    let canonicalObj;
    if (jwk.kty === 'EC') {
        if (!jwk.crv || !jwk.x || !jwk.y) {
            throw new SessionSecurityError(400, 'INVALID_DPOP_JWK', 'EC JWK の必須フィールドが不足しています。');
        }
        canonicalObj = { crv: jwk.crv, kty: 'EC', x: jwk.x, y: jwk.y };
    } else if (jwk.kty === 'RSA') {
        if (!jwk.e || !jwk.n) {
            throw new SessionSecurityError(400, 'INVALID_DPOP_JWK', 'RSA JWK の必須フィールドが不足しています。');
        }
        canonicalObj = { e: jwk.e, kty: 'RSA', n: jwk.n };
    } else if (jwk.kty === 'OKP') {
        if (!jwk.crv || !jwk.x) {
            throw new SessionSecurityError(400, 'INVALID_DPOP_JWK', 'OKP JWK の必須フィールドが不足しています。');
        }
        canonicalObj = { crv: jwk.crv, kty: 'OKP', x: jwk.x };
    } else {
        throw new SessionSecurityError(400, 'UNSUPPORTED_DPOP_JWK', `未対応の JWK kty です: ${jwk.kty}`);
    }
    return crypto.createHash('sha256').update(JSON.stringify(canonicalObj), 'utf8').digest('base64url');
}

function verifyDpopProof(dpopHeader, { method, url, expectedMethod, expectedHtu, expectedJkt = null, maxAgeSeconds = 60 } = {}) {
    const targetMethod = method || expectedMethod || null;
    const targetUrl = url || expectedHtu || null;
    if (!dpopHeader || typeof dpopHeader !== 'string') {
        throw new SessionSecurityError(401, 'DPOP_REQUIRED', 'DPoP 証明ヘッダーが必要です。');
    }
    const parts = dpopHeader.trim().split('.');
    if (parts.length !== 3) {
        throw new SessionSecurityError(401, 'DPOP_INVALID_FORMAT', 'DPoP JWT の形式が不正です。');
    }
    let header;
    let payload;
    try {
        header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
        payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    } catch (_) {
        throw new SessionSecurityError(401, 'DPOP_DECODE_FAILED', 'DPoP JWT のデコードに失敗しました。');
    }

    if (header.typ !== 'dpop+jwt' || !ALLOWED_DPOP_ALGS.has(header.alg) || !header.jwk) {
        throw new SessionSecurityError(401, 'DPOP_INVALID_HEADER', 'DPoP ヘッダー（typ/alg/jwk）が不正です。');
    }

    const jkt = computeJwkThumbprint(header.jwk);
    if (expectedJkt && jkt !== expectedJkt) {
        throw new SessionSecurityError(401, 'DPOP_KEY_MISMATCH', 'DPoP 公開鍵サムプリントがセッションバインディングと一致しません。');
    }

    // 署名検証
    let keyObj;
    try {
        keyObj = crypto.createPublicKey({ key: header.jwk, format: 'jwk' });
    } catch (_) {
        throw new SessionSecurityError(401, 'DPOP_INVALID_KEY', 'DPoP 公開鍵の読み込みに失敗しました。');
    }

    const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');
    const signature = Buffer.from(parts[2], 'base64url');
    let verified = false;
    if (header.alg === 'ES256') {
        verified = crypto.verify('sha256', signingInput, { key: keyObj, dsaEncoding: 'ieee-p1363' }, signature);
    } else if (header.alg === 'RS256') {
        verified = crypto.verify('sha256', signingInput, keyObj, signature);
    } else if (header.alg === 'EdDSA') {
        verified = crypto.verify(null, signingInput, keyObj, signature);
    }
    if (!verified) {
        throw new SessionSecurityError(401, 'DPOP_SIGNATURE_INVALID', 'DPoP 署名の検証に失敗しました。');
    }

    if (targetMethod && String(payload.htm || '').toUpperCase() !== String(targetMethod).toUpperCase()) {
        throw new SessionSecurityError(401, 'DPOP_HTM_MISMATCH', 'DPoP HTTP メソッド（htm）が一致しません。');
    }
    if (targetUrl) {
        if (!payload.htu || typeof payload.htu !== 'string') {
            throw new SessionSecurityError(401, 'DPOP_HTU_MISSING', 'DPoP リクエスト URI（htu）が必須です。');
        }
        const cleanExpected = String(targetUrl).split('?')[0].split('#')[0];
        const cleanActual = String(payload.htu).split('?')[0].split('#')[0];
        if (cleanActual !== cleanExpected) {
            throw new SessionSecurityError(401, 'DPOP_HTU_MISMATCH', 'DPoP リクエスト URI（htu）が一致しません。');
        }
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.iat !== 'number' || Math.abs(nowSec - payload.iat) > maxAgeSeconds) {
        throw new SessionSecurityError(401, 'DPOP_EXPIRED', 'DPoP 証明の有効期限が切れています。');
    }

    if (!payload.jti || typeof payload.jti !== 'string') {
        throw new SessionSecurityError(401, 'DPOP_JTI_MISSING', 'DPoP 証明の jti が必須です。');
    }
    const jtiKey = `${jkt}:${payload.jti}`;
    const existingExp = DPOP_JTI_CACHE.get(jtiKey);
    if (existingExp && existingExp > nowSec) {
        throw new SessionSecurityError(401, 'DPOP_REPLAY_DETECTED', '使用済み DPoP 証明（jti）の再利用を検知しました。');
    }
    if (DPOP_JTI_CACHE.size >= DPOP_JTI_MAX_ENTRIES) {
        for (const [k, exp] of DPOP_JTI_CACHE.entries()) {
            if (exp <= nowSec) DPOP_JTI_CACHE.delete(k);
        }
    }
    DPOP_JTI_CACHE.set(jtiKey, nowSec + maxAgeSeconds + 5);

    return { valid: true, jkt, jti: payload.jti, iat: payload.iat };
}

// ============================================================================
// 短寿命 Access JWT（Zero Standing Privileges: base_role = 'user' 固定）
// ============================================================================

function signAccessToken({
    tenantId,
    userId,
    username = null,
    familyId,
    passkeyId = null,
    authMethod = 'webauthn_passkey',
    jwkThumbprint = null,
    scope = 'standard',
    enrollSessionId = null
}, { ttlSeconds = ACCESS_TOKEN_TTL_SECONDS, env = process.env } = {}) {
    const isEnroll = scope === 'passkey_enroll_only';
    const maxTtl = isEnroll ? 300 : MAX_ACCESS_TOKEN_TTL_SECONDS;
    const safeTtl = Math.min(
        maxTtl,
        Math.max(MIN_ACCESS_TOKEN_TTL_SECONDS, Number(ttlSeconds) || (isEnroll ? 300 : ACCESS_TOKEN_TTL_SECONDS))
    );
    const nowSec = Math.floor(Date.now() / 1000);
    const claims = {
        sub: userId,
        tenant_id: tenantId,
        user_id: userId,
        username: username || undefined,
        base_role: 'user', // Zero Standing Privileges: 通常時は常に一般ユーザー権限
        family_id: familyId || null,
        passkey_id: passkeyId || null,
        auth_method: authMethod,
        scope,
        typ: isEnroll ? 'enroll+jwt' : 'at+jwt',
        auth_time: nowSec,
        jti: crypto.randomUUID()
    };
    if (isEnroll && enrollSessionId) {
        claims.enroll_session_id = enrollSessionId;
    }
    if (jwkThumbprint) {
        claims.cnf = { jkt: jwkThumbprint };
    }
    const secret = getJwtSecret(env);
    return {
        token: jwt.sign(claims, secret, {
            algorithm: 'HS256',
            expiresIn: safeTtl,
            issuer: JWT_ISSUER,
            audience: isEnroll ? JWT_ENROLL_AUDIENCE : JWT_ACCESS_AUDIENCE
        }),
        expiresIn: safeTtl
    };
}

function verifyAccessToken(token, { env = process.env, expectedAudience = JWT_ACCESS_AUDIENCE } = {}) {
    if (!token || typeof token !== 'string') {
        throw new SessionSecurityError(401, 'ACCESS_TOKEN_MISSING', 'アクセストークンがありません。');
    }
    try {
        const decoded = jwt.verify(token, getJwtSecret(env), {
            algorithms: ['HS256'],
            issuer: JWT_ISSUER,
            audience: expectedAudience
        });
        if (expectedAudience === JWT_ACCESS_AUDIENCE && decoded.typ !== 'at+jwt') {
            throw new SessionSecurityError(401, 'ACCESS_TOKEN_TYPE_INVALID', 'アクセストークンの種別が不正です。');
        }
        if (expectedAudience === JWT_ENROLL_AUDIENCE && decoded.typ !== 'enroll+jwt') {
            throw new SessionSecurityError(401, 'ENROLL_TOKEN_TYPE_INVALID', '登録専用トークンの種別が不正です。');
        }
        return decoded;
    } catch (err) {
        if (err instanceof SessionSecurityError) throw err;
        const code = err.name === 'TokenExpiredError' ? 'ACCESS_TOKEN_EXPIRED' : 'ACCESS_TOKEN_INVALID';
        throw new SessionSecurityError(401, code, 'アクセストークンが無効または期限切れです。');
    }
}

function verifyEnrollToken(token, { env = process.env } = {}) {
    return verifyAccessToken(token, { env, expectedAudience: JWT_ENROLL_AUDIENCE });
}

// ============================================================================
// 認証方式単一ポリシーゲート ＆ パスワードハッシュ無効化
// ============================================================================

function parseJsonArray(val, fallback = []) {
    if (Array.isArray(val)) return val;
    if (typeof val === 'string') {
        try {
            const parsed = JSON.parse(val);
            return Array.isArray(parsed) ? parsed : fallback;
        } catch (_) {
            // PostgreSQL text[] リテラル "{a,b}" フォールバック
            const trimmed = val.trim();
            if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
                const inner = trimmed.slice(1, -1).trim();
                return inner ? inner.split(',').map((s) => s.replace(/^"|"$/g, '').trim()) : [];
            }
            return fallback;
        }
    }
    return fallback;
}

function enforceAllowedAuthMethod(tenantPolicy, userRoles = [], method, { operationMode = 'solo' } = {}) {
    const policy = tenantPolicy || {};
    const allowed = parseJsonArray(policy.allowed_auth_methods, ['webauthn_passkey', 'totp_mfa', 'password_fallback']);
    const enforcePasskeyLogin = Boolean(policy.enforce_passkey_login);
    const hasControlRole = Array.isArray(userRoles) && userRoles.some((r) => CONTROL_ROLES.has(r));

    if (operationMode === 'enterprise_strict') {
        if (method !== 'webauthn_passkey') {
            throw new SessionSecurityError(
                403,
                'PASSKEY_LOGIN_REQUIRED',
                'Enterprise Strict モードではパスキー（webauthn_passkey）ログインのみ許可されています。'
            );
        }
        return { allowed: true, method };
    }

    if (enforcePasskeyLogin && method === 'password_fallback') {
        throw new SessionSecurityError(
            403,
            'PASSWORD_FALLBACK_DISABLED',
            'パスキーログイン強制ポリシー下ではパスワードフォールバックは禁止されています。'
        );
    }

    if (hasControlRole && Boolean(policy.require_device_bound_control_roles) && method === 'password_fallback') {
        throw new SessionSecurityError(
            403,
            'CONTROL_ROLE_PASSKEY_REQUIRED',
            '統制系ロール保持者はパスワードフォールバックでログインできません。'
        );
    }

    if (!allowed.includes(method)) {
        throw new SessionSecurityError(
            403,
            'AUTH_METHOD_FORBIDDEN',
            `認証方式 '${method}' はテナントポリシーで許可されていません。`
        );
    }

    return { allowed: true, method };
}

async function scrambleUserPassword(tx, { tenantId, userId }) {
    if (!tx) throw new SessionSecurityError(500, 'DB_TX_REQUIRED', 'トランザクションが必要です。');
    const isPg = tx.dbType === 'postgres';
    if (isPg) {
        await tx.query(
            `UPDATE users SET password = $1 WHERE tenant_id = $2 AND (user_uuid = $3 OR id::TEXT = $3)`,
            [SCRAMBLED_PASSWORD_SENTINEL, tenantId, userId]
        );
    } else {
        await tx.run(
            `UPDATE users SET password = ? WHERE (user_uuid = ? OR CAST(id AS TEXT) = ?)`,
            [SCRAMBLED_PASSWORD_SENTINEL, userId, userId]
        );
    }
}

// ============================================================================
// セッション異常検知（IP サブネット / ASN / UA ハッシュ）
// ============================================================================

function detectSessionAnomaly(family, { ipAddress = null, asn = null, userAgent = null } = {}) {
    const reasons = [];
    if (!family) return { anomalous: false, reasons };

    if (ipAddress && family.ip_subnet) {
        const currentSubnet = extractIpSubnet(ipAddress);
        if (String(family.ip_subnet) !== currentSubnet) {
            reasons.push('ip_subnet_changed');
        }
    }
    if (asn !== null && asn !== undefined && family.asn !== null && family.asn !== undefined) {
        if (Number(family.asn) !== Number(asn)) {
            reasons.push('asn_changed');
        }
    }
    if (userAgent && family.user_agent_hash) {
        const currentUaHash = hashUserAgent(userAgent);
        if (String(family.user_agent_hash) !== currentUaHash) {
            reasons.push('user_agent_changed');
        }
    }

    return {
        anomalous: reasons.length > 0,
        highRisk: reasons.includes('ip_subnet_changed') && reasons.includes('user_agent_changed'),
        reasons
    };
}

// ============================================================================
// SQLite 用 特権セッション連動失効ヘルパー（PG は pdp_revoke_privileged_sessions()）
// ============================================================================

async function revokeSqlitePrivilegedSessions(tx, { tenantId, userId, passkeyId = null, reason = 'session_revoked' }) {
    const nowIso = new Date().toISOString();
    try {
        if (passkeyId) {
            await tx.run(
                `UPDATE active_role_sessions
                    SET status = 'REVOKED', revoked_at = ?, revoked_reason = ?
                  WHERE tenant_id = ? AND actor_id = ? AND status = 'ACTIVE'
                    AND (passkey_id = ? OR passkey_id IS NULL)`,
                [nowIso, reason, tenantId, userId, passkeyId]
            );
        } else {
            await tx.run(
                `UPDATE active_role_sessions
                    SET status = 'REVOKED', revoked_at = ?, revoked_reason = ?
                  WHERE tenant_id = ? AND actor_id = ? AND status = 'ACTIVE'`,
                [nowIso, reason, tenantId, userId]
            );
        }
    } catch (err) {
        if (!String(err?.message || '').includes('no such table')) {
            throw err;
        }
    }
    try {
        await tx.run(
            `UPDATE jit_leases
                SET status = 'REVOKED', revoked_at = ?
              WHERE tenant_id = ? AND grantee_user_id = ? AND status = 'ACTIVE'`,
            [nowIso, tenantId, userId]
        );
    } catch (err) {
        if (!String(err?.message || '').includes('no such table')) {
            throw err;
        }
    }
}

// ============================================================================
// 依存注入対応ファクトリ: createSessionService
// ============================================================================

function createSessionService(deps = {}) {
    const getDb = () => deps.db || getDefaultDb();
    const getAudit = () => (deps.auditService !== undefined ? deps.auditService : getDefaultAuditService());
    const env = deps.env || process.env;

    async function emitSessionAudit(event, { tx = null, failClosed = true } = {}) {
        const audit = getAudit();
        if (!audit || typeof audit.appendAuditEvent !== 'function') {
            if (failClosed) {
                throw new SessionSecurityError(503, 'AUDIT_UNAVAILABLE', '監査ログ基盤が利用できません（fail-closed）。');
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

    /**
     * セッションファミリー作成 ＋ 初期 Refresh Token ＆ 短寿命 Access JWT 発行
     */
    async function createSessionFamily({
        tx = null,
        tenantId = DEFAULT_TENANT_ID,
        userId,
        username = null,
        passkeyId = null,
        ipAddress = '127.0.0.1',
        asn = null,
        userAgent = 'unknown',
        boundDeviceJwkThumbprint = null,
        authMethod = 'webauthn_passkey',
        accessTtlSeconds = ACCESS_TOKEN_TTL_SECONDS,
        refreshTtlSeconds = REFRESH_TOKEN_TTL_SECONDS
    }) {
        if (!userId) {
            throw new SessionSecurityError(400, 'USER_ID_REQUIRED', 'userId が必要です。');
        }

        const runInTx = async (client) => {
            const isPg = client.dbType === 'postgres';
            const familyId = crypto.randomUUID();
            const rawRefreshToken = generateOpaqueToken(32);
            const refreshTokenHash = hashToken(rawRefreshToken);
            const ipSubnet = extractIpSubnet(ipAddress);
            const uaHash = hashUserAgent(userAgent);
            const refreshExpiresAt = new Date(Date.now() + refreshTtlSeconds * 1000);

            let refreshTokenId;
            if (isPg) {
                await client.query(
                    `INSERT INTO auth_session_families (
                        family_id, tenant_id, user_id, passkey_id,
                        bound_device_jwk_thumbprint, ip_subnet, asn, user_agent_hash, status
                    ) VALUES ($1, $2, $3, $4, $5, $6::cidr, $7, $8, 'ACTIVE')`,
                    [familyId, tenantId, userId, passkeyId || null, boundDeviceJwkThumbprint || null, ipSubnet, asn, uaHash]
                );
                const tokRes = await client.query(
                    `SELECT auth_issue_refresh_token($1, $2, $3, $4, $5, $6) AS token_id`,
                    [tenantId, userId, familyId, refreshTokenHash, null, refreshExpiresAt.toISOString()]
                );
                refreshTokenId = tokRes.rows[0].token_id;
            } else {
                const nowIso = new Date().toISOString();
                refreshTokenId = crypto.randomUUID();
                await client.run(
                    `INSERT INTO auth_session_families (
                        family_id, tenant_id, user_id, passkey_id,
                        bound_device_jwk_thumbprint, ip_subnet, asn, user_agent_hash,
                        status, created_at, last_rotated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)`,
                    [familyId, tenantId, userId, passkeyId || null, boundDeviceJwkThumbprint || null, ipSubnet, asn, uaHash, nowIso, nowIso]
                );
                await client.run(
                    `INSERT INTO auth_refresh_tokens (
                        token_id, family_id, tenant_id, user_id, token_hash,
                        parent_token_id, status, expires_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, NULL, 'ACTIVE', ?, ?)`,
                    [refreshTokenId, familyId, tenantId, userId, refreshTokenHash, refreshExpiresAt.toISOString(), nowIso]
                );
            }

            const { token: accessToken, expiresIn } = signAccessToken(
                {
                    tenantId,
                    userId,
                    username,
                    familyId,
                    passkeyId,
                    authMethod,
                    jwkThumbprint: boundDeviceJwkThumbprint
                },
                { ttlSeconds: accessTtlSeconds, env }
            );

            return {
                family_id: familyId,
                refresh_token_id: refreshTokenId,
                refresh_token: rawRefreshToken,
                refresh_expires_at: refreshExpiresAt.toISOString(),
                access_token: accessToken,
                access_expires_in: expiresIn
            };
        };

        if (tx) {
            return runInTx(tx);
        }
        const db = getDb();
        return db.withRlsTransaction('ea_app_role', { tenant_id: tenantId, actor_id: userId }, runInTx);
    }

    /**
     * Refresh Token Rotation ＆ Reuse Detection
     * 使用済みトークン再利用を検知した場合、同一セッションファミリー全体と第5章特権セッションを
     * アトミックに COMPROMISED / REVOKED 化し、コミット後に 401 REFRESH_TOKEN_REUSE_DETECTED を返す。
     */
    async function rotateRefreshToken({
        tenantId = DEFAULT_TENANT_ID,
        rawRefreshToken,
        ipAddress = '127.0.0.1',
        asn = null,
        userAgent = 'unknown',
        dpopHeader = null,
        requestMethod = 'POST',
        requestUrl = null,
        operationMode = 'solo',
        traceId = null,
        accessTtlSeconds = ACCESS_TOKEN_TTL_SECONDS,
        refreshTtlSeconds = REFRESH_TOKEN_TTL_SECONDS
    }) {
        if (!rawRefreshToken) {
            throw new SessionSecurityError(401, 'REFRESH_TOKEN_MISSING', 'リフレッシュトークンがありません。');
        }

        const oldHash = hashToken(rawRefreshToken);
        const newRawToken = generateOpaqueToken(32);
        const newHash = hashToken(newRawToken);
        const newExpiresAt = new Date(Date.now() + refreshTtlSeconds * 1000);
        const effectiveTraceId = traceId || crypto.randomUUID();
        const db = getDb();

        // トランザクション内で Rotation または COMPROMISED 永続化を行い、必ず COMMIT させる
        const txOutcome = await db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId },
            async (tx) => {
                const isPg = tx.dbType === 'postgres';
                let outcomeRow;
                let familyMeta = null;

                if (isPg) {
                    const res = await tx.query(
                        `SELECT * FROM auth_rotate_refresh_token($1, $2, $3, $4)`,
                        [tenantId, oldHash, newHash, newExpiresAt.toISOString()]
                    );
                    outcomeRow = res.rows[0];
                    if (outcomeRow && outcomeRow.family_id && outcomeRow.outcome === 'ROTATED') {
                        const fRes = await tx.query(
                            `SELECT family_id, bound_device_jwk_thumbprint, ip_subnet, asn, user_agent_hash
                               FROM auth_session_families
                              WHERE family_id = $1 AND tenant_id = $2`,
                            [outcomeRow.family_id, tenantId]
                        );
                        familyMeta = fRes.rows[0] || null;
                    }
                } else {
                    const tok = await tx.get(
                        `SELECT token_id, family_id, user_id, status, expires_at
                           FROM auth_refresh_tokens
                          WHERE tenant_id = ? AND token_hash = ?`,
                        [tenantId, oldHash]
                    );
                    if (!tok) {
                        outcomeRow = { outcome: 'NOT_FOUND', family_id: null, user_id: null, passkey_id: null, new_token_id: null };
                    } else {
                        const fam = await tx.get(
                            `SELECT family_id, user_id, passkey_id, bound_device_jwk_thumbprint,
                                    ip_subnet, asn, user_agent_hash, status
                               FROM auth_session_families
                              WHERE family_id = ? AND tenant_id = ?`,
                            [tok.family_id, tenantId]
                        );
                        familyMeta = fam;
                        const nowIso = new Date().toISOString();

                        if (['ROTATED', 'REVOKED', 'COMPROMISED'].includes(tok.status) || !fam || fam.status !== 'ACTIVE') {
                            await tx.run(
                                `UPDATE auth_session_families
                                    SET status = 'COMPROMISED', revoked_at = COALESCE(revoked_at, ?)
                                  WHERE family_id = ?`,
                                [nowIso, tok.family_id]
                            );
                            await tx.run(
                                `UPDATE auth_refresh_tokens
                                    SET status = 'COMPROMISED'
                                  WHERE family_id = ? AND status IN ('ACTIVE', 'ROTATED')`,
                                [tok.family_id]
                            );
                            await revokeSqlitePrivilegedSessions(tx, {
                                tenantId,
                                userId: tok.user_id,
                                passkeyId: fam ? fam.passkey_id : null,
                                reason: 'refresh_token_reuse_detected'
                            });
                            outcomeRow = {
                                outcome: 'REUSE_DETECTED',
                                family_id: tok.family_id,
                                user_id: tok.user_id,
                                passkey_id: fam ? fam.passkey_id : null,
                                new_token_id: null
                            };
                        } else if (new Date(tok.expires_at).getTime() <= Date.now()) {
                            await tx.run(
                                `UPDATE auth_refresh_tokens SET status = 'REVOKED' WHERE token_id = ?`,
                                [tok.token_id]
                            );
                            outcomeRow = {
                                outcome: 'EXPIRED',
                                family_id: tok.family_id,
                                user_id: tok.user_id,
                                passkey_id: fam.passkey_id,
                                new_token_id: null
                            };
                        } else {
                            // DPoP バインド検証（バインド済みセッションの場合はローテーション前に検証）
                            if (fam.bound_device_jwk_thumbprint) {
                                try {
                                    verifyDpopProof(dpopHeader, {
                                        method: requestMethod,
                                        url: requestUrl,
                                        expectedJkt: fam.bound_device_jwk_thumbprint
                                    });
                                } catch (dpopErr) {
                                    await tx.run(
                                        `UPDATE auth_session_families
                                            SET status = 'COMPROMISED', revoked_at = COALESCE(revoked_at, ?)
                                          WHERE family_id = ?`,
                                        [nowIso, tok.family_id]
                                    );
                                    await tx.run(
                                        `UPDATE auth_refresh_tokens
                                            SET status = 'COMPROMISED'
                                          WHERE family_id = ? AND status IN ('ACTIVE', 'ROTATED')`,
                                        [tok.family_id]
                                    );
                                    await revokeSqlitePrivilegedSessions(tx, {
                                        tenantId,
                                        userId: tok.user_id,
                                        passkeyId: fam.passkey_id,
                                        reason: 'dpop_binding_mismatch'
                                    });
                                    outcomeRow = {
                                        outcome: 'DPOP_COMPROMISED',
                                        family_id: tok.family_id,
                                        user_id: tok.user_id,
                                        passkey_id: fam.passkey_id,
                                        new_token_id: null,
                                        dpopError: dpopErr.code
                                    };
                                }
                            }

                            if (!outcomeRow) {
                                const newTokenId = crypto.randomUUID();
                                await tx.run(
                                    `UPDATE auth_refresh_tokens SET status = 'ROTATED', used_at = ? WHERE token_id = ?`,
                                    [nowIso, tok.token_id]
                                );
                                await tx.run(
                                    `INSERT INTO auth_refresh_tokens (
                                        token_id, family_id, tenant_id, user_id, token_hash,
                                        parent_token_id, status, expires_at, created_at
                                    ) VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)`,
                                    [newTokenId, tok.family_id, tenantId, tok.user_id, newHash, tok.token_id, newExpiresAt.toISOString(), nowIso]
                                );
                                await tx.run(
                                    `UPDATE auth_session_families SET last_rotated_at = ? WHERE family_id = ?`,
                                    [nowIso, tok.family_id]
                                );
                                outcomeRow = {
                                    outcome: 'ROTATED',
                                    family_id: tok.family_id,
                                    user_id: tok.user_id,
                                    passkey_id: fam.passkey_id,
                                    new_token_id: newTokenId
                                };
                            }
                        }
                    }
                }

                // N-7: PostgreSQL での DPoP バインド検証（専用 DEFINER 関数 auth_compromise_session_family で確実に COMPROMISED 化＆特権失効）
                if (isPg && outcomeRow && outcomeRow.outcome === 'ROTATED' && familyMeta && familyMeta.bound_device_jwk_thumbprint) {
                    try {
                        verifyDpopProof(dpopHeader, {
                            method: requestMethod,
                            url: requestUrl,
                            expectedJkt: familyMeta.bound_device_jwk_thumbprint
                        });
                    } catch (dpopErr) {
                        await tx.query(
                            `SELECT auth_compromise_session_family($1, $2, $3)`,
                            [tenantId, outcomeRow.family_id, `dpop_binding_mismatch:${dpopErr.code || 'invalid'}`]
                        );
                        outcomeRow.outcome = 'DPOP_COMPROMISED';
                        outcomeRow.dpopError = dpopErr.code;
                    }
                }

                // テナントの実際の operation_mode を取得
                const tenantRow = await tx.get(
                    `SELECT operation_mode FROM tenants WHERE tenant_id = ?`,
                    [tenantId]
                );
                const resolvedMode = (tenantRow && tenantRow.operation_mode) || operationMode || 'solo';

                // REUSE_DETECTED / DPOP_COMPROMISED は同一 Tx 内で fail-closed 監査を記録して確定コミット
                if (outcomeRow && (outcomeRow.outcome === 'REUSE_DETECTED' || outcomeRow.outcome === 'DPOP_COMPROMISED')) {
                    const reason = outcomeRow.outcome === 'DPOP_COMPROMISED'
                        ? `dpop_binding_mismatch:${outcomeRow.dpopError || 'invalid'}`
                        : 'refresh_token_reuse_detected';
                    await emitSessionAudit({
                        tenant_id: tenantId,
                        actor_id: outcomeRow.user_id,
                        actor_role: 'user',
                        operation_mode: resolvedMode,
                        domain: 'auth',
                        resource_type: 'auth_session_family',
                        resource_id: outcomeRow.family_id,
                        action: 'auth:session_hijack_suspected',
                        decision: 'DENY',
                        reason,
                        diff_after: {
                            family_id: outcomeRow.family_id,
                            passkey_id: outcomeRow.passkey_id,
                            family_status: 'COMPROMISED',
                            detection_type: outcomeRow.outcome
                        },
                        trace_id: effectiveTraceId,
                        ip_address: normalizeIp(ipAddress),
                        user_agent: String(userAgent || 'unknown')
                    }, { tx, failClosed: true });
                }

                return { outcomeRow, familyMeta, resolvedMode };
            }
        );

        const { outcomeRow, familyMeta, resolvedMode } = txOutcome;

        if (!outcomeRow || outcomeRow.outcome === 'NOT_FOUND') {
            throw new SessionSecurityError(401, 'REFRESH_TOKEN_INVALID', 'リフレッシュトークンが無効です。');
        }

        if (outcomeRow.outcome === 'REUSE_DETECTED' || outcomeRow.outcome === 'DPOP_COMPROMISED') {
            throw new SessionSecurityError(
                401,
                outcomeRow.outcome === 'DPOP_COMPROMISED' ? 'DPOP_KEY_MISMATCH' : 'REFRESH_TOKEN_REUSE_DETECTED',
                'セッション乗っ取りの疑いを検知したため、セッションファミリー全体を強制失効しました。再ログインしてください。',
                { family_id: outcomeRow.family_id }
            );
        }

        if (outcomeRow.outcome === 'EXPIRED') {
            throw new SessionSecurityError(401, 'REFRESH_TOKEN_EXPIRED', 'リフレッシュトークンの有効期限が切れました。再ログインしてください。');
        }

        const anomaly = detectSessionAnomaly(familyMeta, { ipAddress, asn, userAgent });
        if (anomaly.anomalous) {
            const denyAnomaly = anomaly.highRisk && resolvedMode === 'enterprise_strict';
            await emitSessionAudit({
                tenant_id: tenantId,
                actor_id: outcomeRow.user_id,
                actor_role: 'user',
                operation_mode: resolvedMode,
                domain: 'auth',
                resource_type: 'auth_session_family',
                resource_id: outcomeRow.family_id,
                action: 'auth:session_hijack_suspected',
                decision: denyAnomaly ? 'DENY' : 'ALLOW',
                reason: `session_context_anomaly:${anomaly.reasons.join(',')}`,
                diff_after: {
                    family_id: outcomeRow.family_id,
                    anomaly_reasons: anomaly.reasons,
                    high_risk: anomaly.highRisk
                },
                trace_id: effectiveTraceId,
                ip_address: normalizeIp(ipAddress),
                user_agent: String(userAgent || 'unknown')
            }, { failClosed: true });

            if (denyAnomaly) {
                throw new SessionSecurityError(
                    401,
                    'SESSION_ANOMALY_BLOCKED',
                    '高リスクなセッション環境変化を検知したため、トークン更新を拒否しました。再ログインしてください。',
                    { family_id: outcomeRow.family_id, reasons: anomaly.reasons }
                );
            }
        }

        const { token: accessToken, expiresIn } = signAccessToken(
            {
                tenantId,
                userId: outcomeRow.user_id,
                familyId: outcomeRow.family_id,
                passkeyId: outcomeRow.passkey_id,
                authMethod: 'webauthn_passkey',
                jwkThumbprint: familyMeta ? familyMeta.bound_device_jwk_thumbprint : null
            },
            { ttlSeconds: accessTtlSeconds, env }
        );

        return {
            outcome: 'ROTATED',
            family_id: outcomeRow.family_id,
            user_id: outcomeRow.user_id,
            passkey_id: outcomeRow.passkey_id,
            refresh_token_id: outcomeRow.new_token_id,
            refresh_token: newRawToken,
            refresh_expires_at: newExpiresAt.toISOString(),
            access_token: accessToken,
            access_expires_in: expiresIn,
            anomaly
        };
    }

    /**
     * セッションファミリーの失効（本人ログアウト or 管理者リモート強制失効）
     */
    async function revokeSessionFamily({
        tenantId = DEFAULT_TENANT_ID,
        familyId,
        actorId,
        assumedRole = null,
        reason = 'user_logout'
    }) {
        const db = getDb();
        return db.withRlsTransaction(
            'ea_app_role',
            { tenant_id: tenantId, actor_id: actorId, assumed_role: assumedRole || '' },
            async (tx) => {
                const isPg = tx.dbType === 'postgres';
                if (isPg && assumedRole && ['iam-admin', 'pdp-admin', 'root-breakglass'].includes(assumedRole)) {
                    await tx.query(
                        `SELECT auth_admin_revoke_session_family($1, $2, $3)`,
                        [tenantId, familyId, reason]
                    );
                    return { revoked: true, family_id: familyId };
                }

                const nowIso = new Date().toISOString();
                if (isPg) {
                    const res = await tx.query(
                        `UPDATE auth_session_families
                            SET status = 'REVOKED', revoked_at = NOW()
                          WHERE tenant_id = $1 AND family_id = $2 AND user_id = $3 AND status = 'ACTIVE'
                          RETURNING family_id`,
                        [tenantId, familyId, actorId]
                    );
                    if (res.rowCount === 0) {
                        throw new SessionSecurityError(404, 'SESSION_FAMILY_NOT_FOUND', '対象のアクティブセッションが見つかりません。');
                    }
                    return { revoked: true, family_id: familyId };
                }

                const fam = await tx.get(
                    `SELECT family_id, user_id, passkey_id, status
                       FROM auth_session_families
                      WHERE tenant_id = ? AND family_id = ?`,
                    [tenantId, familyId]
                );
                if (!fam || fam.status !== 'ACTIVE') {
                    throw new SessionSecurityError(404, 'SESSION_FAMILY_NOT_FOUND', '対象のアクティブセッションが見つかりません。');
                }
                const isAdmin = assumedRole && ['iam-admin', 'pdp-admin', 'root-breakglass'].includes(assumedRole);
                if (!isAdmin && fam.user_id !== actorId) {
                    throw new SessionSecurityError(403, 'SESSION_REVOKE_FORBIDDEN', '他ユーザーのセッションは失効できません。');
                }
                await tx.run(
                    `UPDATE auth_session_families SET status = 'REVOKED', revoked_at = ? WHERE family_id = ?`,
                    [nowIso, familyId]
                );
                await tx.run(
                    `UPDATE auth_refresh_tokens SET status = 'REVOKED' WHERE family_id = ? AND status = 'ACTIVE'`,
                    [familyId]
                );
                await revokeSqlitePrivilegedSessions(tx, {
                    tenantId,
                    userId: fam.user_id,
                    passkeyId: fam.passkey_id,
                    reason
                });
                return { revoked: true, family_id: familyId };
            }
        );
    }

    /**
     * 特定ユーザー（または特定パスキー）に紐づく全セッションファミリー＆特権セッションの一括失効（トランザクション内呼び出し用）
     */
    async function revokeAllUserSessions(tx, {
        tenantId = DEFAULT_TENANT_ID,
        userId,
        passkeyId = null,
        reason = 'sessions_revoked',
        status = 'REVOKED'
    }) {
        const nowIso = new Date().toISOString();
        const targetStatus = status === 'COMPROMISED' ? 'COMPROMISED' : 'REVOKED';
        if (tx.dbType === 'postgres') {
            if (passkeyId) {
                await tx.query(
                    `UPDATE auth_session_families SET status = $1, revoked_at = COALESCE(revoked_at, NOW())
                      WHERE tenant_id = $2 AND passkey_id = $3 AND status = 'ACTIVE'`,
                    [targetStatus, tenantId, passkeyId]
                );
            } else {
                await tx.query(
                    `UPDATE auth_session_families SET status = $1, revoked_at = COALESCE(revoked_at, NOW())
                      WHERE tenant_id = $2 AND user_id = $3 AND status = 'ACTIVE'`,
                    [targetStatus, tenantId, userId]
                );
            }
            return;
        }

        if (passkeyId) {
            await tx.run(
                `UPDATE auth_session_families
                    SET status = ?, revoked_at = COALESCE(revoked_at, ?)
                  WHERE tenant_id = ? AND passkey_id = ? AND status = 'ACTIVE'`,
                [targetStatus, nowIso, tenantId, passkeyId]
            );
            await tx.run(
                `UPDATE auth_refresh_tokens
                    SET status = ?
                  WHERE family_id IN (
                      SELECT family_id FROM auth_session_families
                       WHERE tenant_id = ? AND passkey_id = ?
                  ) AND status = 'ACTIVE'`,
                [targetStatus, tenantId, passkeyId]
            );
        } else {
            await tx.run(
                `UPDATE auth_session_families
                    SET status = ?, revoked_at = COALESCE(revoked_at, ?)
                  WHERE tenant_id = ? AND user_id = ? AND status = 'ACTIVE'`,
                [targetStatus, nowIso, tenantId, userId]
            );
            await tx.run(
                `UPDATE auth_refresh_tokens
                    SET status = ?
                  WHERE tenant_id = ? AND user_id = ? AND status = 'ACTIVE'`,
                [targetStatus, tenantId, userId]
            );
        }
        await revokeSqlitePrivilegedSessions(tx, { tenantId, userId, passkeyId, reason });
    }

    return {
        assertProductionAuthSafety: (e) => assertProductionAuthSafety(e || env),
        assertNoProductionAuthBackdoors: (e) => assertNoProductionAuthBackdoors(e || env),
        getJwtSecret: (e) => getJwtSecret(e || env),
        signAccessToken: (payload, opts = {}) => signAccessToken(payload, { ...opts, env: opts.env || env }),
        verifyAccessToken: (token, opts = {}) => verifyAccessToken(token, { ...opts, env: opts.env || env }),
        enforceAllowedAuthMethod,
        async checkAllowedAuthMethod({
            tenantId = DEFAULT_TENANT_ID,
            authMethod,
            allowedMethodsOverride = null,
            userRoles = [],
            operationMode = null
        }) {
            let policy = null;
            let mode = operationMode || 'solo';
            if (Array.isArray(allowedMethodsOverride)) {
                policy = {
                    allowed_auth_methods: allowedMethodsOverride,
                    enforce_passkey_login: !allowedMethodsOverride.includes('password_fallback'),
                    require_device_bound_control_roles: true
                };
            } else {
                const db = getDb();
                const loaded = await db.withRlsTransaction('ea_app_role', { tenant_id: tenantId }, async (tx) => {
                    const p = await tx.get(
                        `SELECT * FROM tenant_passkey_policies WHERE tenant_id = ?`,
                        [tenantId]
                    );
                    const t = await tx.get(
                        `SELECT operation_mode FROM tenants WHERE tenant_id = ?`,
                        [tenantId]
                    );
                    return { p, t };
                });
                policy = loaded.p || {};
                mode = operationMode || (loaded.t && loaded.t.operation_mode) || 'solo';
            }
            return enforceAllowedAuthMethod(policy, userRoles, authMethod, { operationMode: mode });
        },
        async verifySessionFamilyActive(tenantId, familyId, userId, { maxIdleSeconds = null, skipIdleRevoke = false } = {}) {
            if (!familyId) return { active: false, idleExpired: false, family: null };
            const idleLimitSec = maxIdleSeconds || Number(env.PASSKEY_SESSION_IDLE_SECONDS || 30 * 60);
            const db = getDb();
            const fam = await db.withRlsTransaction(
                'ea_app_role',
                { tenant_id: tenantId, actor_id: userId },
                async (tx) => tx.get(
                    `SELECT family_id, status, bound_device_jwk_thumbprint, passkey_id, last_rotated_at, created_at
                       FROM auth_session_families
                      WHERE tenant_id = ? AND family_id = ? AND user_id = ?`,
                    [tenantId, familyId, userId]
                )
            );
            if (!fam || fam.status !== 'ACTIVE') {
                return { active: false, idleExpired: false, family: fam || null };
            }
            // 統一アイドル判定（sessionIdleMinutes × sessionLockMaxCount）を利用する呼び出し元では
            // 30分固定の即時 REVOKED をスキップし、ソフトロック→ハードタイムアウトの統一ルールに委ねる
            if (!skipIdleRevoke) {
                const refTs = fam.last_rotated_at || fam.created_at;
                if (refTs && idleLimitSec > 0) {
                    const ageMs = Date.now() - new Date(refTs).getTime();
                    if (Number.isFinite(ageMs) && ageMs > idleLimitSec * 1000) {
                        await revokeSessionFamily({
                            tenantId,
                            familyId,
                            actorId: userId,
                            reason: 'session_idle_timeout'
                        }).catch(() => {});
                        return { active: false, idleExpired: true, family: fam };
                    }
                }
            }
            return { active: true, idleExpired: false, family: fam };
        },
        async inspectRefreshTokenFamily({ tenantId = DEFAULT_TENANT_ID, rawRefreshToken }) {
            if (!rawRefreshToken) return { active: false };
            const tokenHash = hashToken(rawRefreshToken);
            const db = getDb();
            return db.withRlsTransaction('ea_app_role', { tenant_id: tenantId }, async (tx) => {
                const tok = await tx.get(
                    `SELECT token_id, family_id, user_id, status, expires_at
                       FROM auth_refresh_tokens
                      WHERE tenant_id = ? AND token_hash = ?`,
                    [tenantId, tokenHash]
                );
                if (!tok || tok.status !== 'ACTIVE') {
                    return { active: false };
                }
                if (tok.expires_at && new Date(tok.expires_at).getTime() <= Date.now()) {
                    return { active: false };
                }
                const fam = await tx.get(
                    `SELECT family_id, user_id, passkey_id, status, created_at, last_rotated_at
                       FROM auth_session_families
                      WHERE tenant_id = ? AND family_id = ?`,
                    [tenantId, tok.family_id]
                );
                if (!fam || fam.status !== 'ACTIVE') {
                    return { active: false };
                }
                return {
                    active: true,
                    token_id: tok.token_id,
                    family_id: fam.family_id,
                    user_id: fam.user_id,
                    passkey_id: fam.passkey_id,
                    created_at: fam.created_at,
                    last_rotated_at: fam.last_rotated_at
                };
            });
        },
        async revokeOtherUserSessionFamilies({
            tenantId = DEFAULT_TENANT_ID,
            userId,
            excludeFamilyId = null,
            reason = 'superseded_by_reauth_unlock'
        }) {
            if (!userId) return { revoked_families: 0 };
            const db = getDb();
            return db.withRlsTransaction(
                'ea_app_role',
                { tenant_id: tenantId, actor_id: userId },
                async (tx) => {
                    const nowIso = new Date().toISOString();
                    const families = await tx.all(
                        `SELECT family_id FROM auth_session_families
                          WHERE tenant_id = ? AND user_id = ? AND status = 'ACTIVE'`,
                        [tenantId, userId]
                    );
                    const toRevoke = (families || []).filter((f) => !excludeFamilyId || String(f.family_id) !== String(excludeFamilyId));
                    for (const fam of toRevoke) {
                        if (tx.dbType === 'postgres') {
                            await tx.query(
                                `UPDATE auth_session_families
                                    SET status = 'REVOKED', revoked_at = COALESCE(revoked_at, NOW())
                                  WHERE tenant_id = $1 AND family_id = $2 AND status = 'ACTIVE'`,
                                [tenantId, fam.family_id]
                            );
                        } else {
                            await tx.run(
                                `UPDATE auth_session_families
                                    SET status = 'REVOKED', revoked_at = COALESCE(revoked_at, ?)
                                  WHERE tenant_id = ? AND family_id = ? AND status = 'ACTIVE'`,
                                [nowIso, tenantId, fam.family_id]
                            );
                            await tx.run(
                                `UPDATE auth_refresh_tokens
                                    SET status = 'REVOKED'
                                  WHERE family_id = ? AND status = 'ACTIVE'`,
                                [fam.family_id]
                            );
                        }
                    }
                    return { revoked_families: toRevoke.length, reason };
                }
            );
        },
        async authenticateRequest(req, _res, next) {
            try {
                const cookies = extractCookiesFromRequest(req, env);
                const authHeader = req?.headers?.authorization || '';
                const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
                const token = cookies.accessToken || bearerToken;
                if (!token) {
                    if (typeof next === 'function') return next();
                    return null;
                }
                const decoded = verifyAccessToken(token, { env });
                if (decoded.scope !== 'standard') {
                    if (typeof next === 'function') return next();
                    return null;
                }
                const actorId = decoded.user_id || decoded.sub;
                const tenantId = decoded.tenant_id || DEFAULT_TENANT_ID;

                // M-03 / N-4: セッションファミリー状態（ACTIVE + アイドル期限）と DPoP cnf.jkt をリクエストごとに検証
                if (decoded.family_id) {
                    const check = await this.verifySessionFamilyActive(tenantId, decoded.family_id, actorId);
                    if (!check.active || !check.family) {
                        if (typeof next === 'function') return next();
                        return null;
                    }
                    const expectedJkt = decoded.cnf?.jkt || check.family.bound_device_jwk_thumbprint || null;
                    if (expectedJkt) {
                        const fullUrl = `${req.protocol || 'http'}://${req.get?.('host') || 'localhost'}${req.originalUrl || req.url || '/'}`;
                        verifyDpopProof(req?.headers?.dpop, {
                            method: req.method,
                            url: fullUrl,
                            expectedJkt
                        });
                    }
                }

                const nowSec = Math.floor(Date.now() / 1000);
                const freshLogin = typeof decoded.auth_time === 'number' && (nowSec - decoded.auth_time) <= 300;

                req.user = {
                    user_uuid: actorId,
                    userId: actorId,
                    tenant_id: tenantId,
                    tenantId,
                    username: decoded.username || null,
                    role: 'user',
                    base_role: 'user',
                    family_id: decoded.family_id || null,
                    passkey_id: decoded.passkey_id || null,
                    auth_method: decoded.auth_method || 'webauthn_passkey',
                    scope: decoded.scope || 'standard',
                    fresh_login: freshLogin,
                    auth_time: decoded.auth_time || null,
                    cnf: decoded.cnf || null
                };
                if (typeof next === 'function') return next();
                return req.user;
            } catch (_err) {
                if (typeof next === 'function') return next();
                return null;
            }
        },
        verifyEnrollToken: (token, opts = {}) => verifyEnrollToken(token, { ...opts, env: opts.env || env }),
        scrambleUserPassword,
        detectSessionAnomaly,
        verifyDpopProof,
        computeJwkThumbprint,
        createSessionFamily,
        rotateRefreshToken,
        revokeSessionFamily,
        revokeAllUserSessions
    };
}

const defaultInstance = createSessionService();

module.exports = {
    DEFAULT_TENANT_ID,
    ACCESS_TOKEN_TTL_SECONDS,
    MAX_ACCESS_TOKEN_TTL_SECONDS,
    REFRESH_TOKEN_TTL_SECONDS,
    SCRAMBLED_PASSWORD_SENTINEL,
    CONTROL_ROLES,
    FORBIDDEN_PROD_BYPASS_ENVS,
    SessionSecurityError,
    assertProductionAuthSafety,
    assertNoProductionAuthBackdoors,
    getJwtSecret,
    sha256Hex,
    generateOpaqueToken,
    hashToken,
    hashUserAgent,
    normalizeIp,
    extractIpSubnet,
    isSecureCookieMode,
    getCookieNames,
    buildCookieOptions,
    parseCookieHeader,
    extractCookiesFromRequest,
    setSessionCookies,
    clearSessionCookies,
    setDbscRegistrationHeader,
    computeJwkThumbprint,
    verifyDpopProof,
    signAccessToken,
    verifyAccessToken,
    verifyEnrollToken,
    JWT_ISSUER,
    JWT_ACCESS_AUDIENCE,
    JWT_ENROLL_AUDIENCE,
    parseJsonArray,
    enforceAllowedAuthMethod,
    scrambleUserPassword,
    detectSessionAnomaly,
    revokeSqlitePrivilegedSessions,
    createSessionService,
    // デフォルトシングルトン
    checkAllowedAuthMethod: defaultInstance.checkAllowedAuthMethod,
    verifySessionFamilyActive: defaultInstance.verifySessionFamilyActive,
    inspectRefreshTokenFamily: defaultInstance.inspectRefreshTokenFamily,
    revokeOtherUserSessionFamilies: defaultInstance.revokeOtherUserSessionFamilies,
    authenticateRequest: defaultInstance.authenticateRequest,
    createSessionFamily: defaultInstance.createSessionFamily,
    rotateRefreshToken: defaultInstance.rotateRefreshToken,
    revokeSessionFamily: defaultInstance.revokeSessionFamily,
    revokeAllUserSessions: defaultInstance.revokeAllUserSessions
};
