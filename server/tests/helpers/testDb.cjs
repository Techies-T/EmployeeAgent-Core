'use strict';

/**
 * server/tests/helpers/testDb.cjs
 *
 * Phase 2〜4 セキュリティ検証用テストハーネス:
 *  1. SQLite 一時隔離 DB セットアップ（本番/開発 data/*.sqlite への汚染を物理防止）
 *  2. PostgreSQL 16 (localhost:55432 / docker-compose.test.yml) マルチロール・RLS 検証ヘルパー
 *  3. WebAuthn / FIDO2 モック認証器（COSE 鍵生成、X.509 v3 Attestation CA + FIDO AAGUID 拡張、
 *     packed [x5c / self] / none、UP/UV/BE/BS/signCount/origin/rpId/crossOrigin/type 自在制御）
 *  4. 7 要素 reauth_proof 操作コンテキスト JCS 正規化 & SHA-256 ヘルパー
 *  5. Express ルーター検証用 軽量 HTTP + Cookie Jar ハーネス（外部依存ゼロ）
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const net = require('node:net');

const {
    isoCBOR,
} = require('@simplewebauthn/server/helpers');

const SERVER_DIR = path.resolve(__dirname, '../..');
const REPO_ROOT = path.resolve(SERVER_DIR, '..');

const DEFAULT_TENANT_ID = '00000000-0000-4000-8000-000000000001';
const SECONDARY_TENANT_ID = '00000000-0000-4000-8000-000000000002';
const DEFAULT_WORKSPACE_ID = '00000000-0000-4000-8000-000000000101';
const SECONDARY_WORKSPACE_ID = '00000000-0000-4000-8000-000000000102';

const DEFAULT_RP_ID = 'ea.example.com';
const DEFAULT_ORIGIN = 'https://ea.example.com';
const TEST_JWT_SECRET = 'ea_test_jwt_secret_64_bytes_minimum_entropy_for_zta_verification_01';
const TEST_ENCRYPTION_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

// YubiKey 5 Series 相当のテスト用 Device-Bound AAGUID / Synced Passkey AAGUID
const HARDWARE_KEY_AAGUID = '2fc0579f-8113-47ea-b116-bb5a8db9202a';
const SYNCED_PASSKEY_AAGUID = 'fbfc3007-154e-4ecc-8c0b-6e020557d7bd';
const UNTRUSTED_KEY_AAGUID = 'deadbeef-dead-4eef-beef-deadbeef0001';

const PG_TEST_CONFIG = {
    host: process.env.PG_TEST_HOST || '127.0.0.1',
    port: Number(process.env.PG_TEST_PORT || 55432),
    database: process.env.PG_TEST_DB || 'ea_core_test',
    adminUser: process.env.PG_TEST_ADMIN_USER || 'postgres',
    adminPassword: process.env.PG_TEST_ADMIN_PASSWORD || 'postgres_test_admin_pw',
};

const PG_ROLE_PASSWORDS = {
    postgres: PG_TEST_CONFIG.adminPassword,
    ea_app_role: 'ea_app_role_dev_pw',
    ea_pdp_evaluator: 'ea_pdp_evaluator_dev_pw',
    ea_pdp_mcp_writer: 'ea_pdp_mcp_writer_dev_pw',
    ea_pdp_know_writer: 'ea_pdp_know_writer_dev_pw',
    ea_pdp_control_writer: 'ea_pdp_control_writer_dev_pw',
    ea_audit_reader: 'ea_audit_reader_dev_pw',
    ea_auth_scheduler: 'ea_auth_scheduler_dev_pw',
    ea_audit_scheduler: 'ea_audit_scheduler_dev_pw',
};

// ============================================================================
// 1. Base64URL / UUID / RFC 8785 JCS 正規化ユーティリティ
// ============================================================================

function toBase64Url(input) {
    const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
    return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(b64url) {
    if (Buffer.isBuffer(b64url)) return b64url;
    if (b64url instanceof Uint8Array) return Buffer.from(b64url);
    const str = String(b64url);
    const pad = '='.repeat((4 - (str.length % 4)) % 4);
    return Buffer.from((str + pad).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

function uuidToBytes(uuid) {
    const hex = String(uuid).replace(/-/g, '');
    if (hex.length !== 32) {
        throw new Error(`Invalid UUID string: ${uuid}`);
    }
    return Buffer.from(hex, 'hex');
}

function sha256Buffer(data) {
    return crypto.createHash('sha256').update(data).digest();
}

function sha256Hex(data) {
    return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) 互換シリアライザ
 */
function canonicalizeJcs(value) {
    if (value === null || typeof value !== 'object') {
        return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
        return '[' + value.map((item) => canonicalizeJcs(item === undefined ? null : item)).join(',') + ']';
    }
    const keys = Object.keys(value)
        .filter((k) => value[k] !== undefined)
        .sort();
    return (
        '{' +
        keys
            .map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(value[k])}`)
            .join(',') +
        '}'
    );
}

/**
 * 第5章・第7章統一の 7 要素 reauth_proof 操作コンテキスト正規化オブジェクトと SHA-256 算出
 */
function buildReauthContext(params) {
    const ctx = {
        actor_id: String(params.actor_id),
        grantee_user_id: params.grantee_user_id ?? null,
        intent: String(params.intent),
        nonce: String(params.nonce),
        target_role_or_lease_id: String(params.target_role_or_lease_id),
        tenant_id: String(params.tenant_id || DEFAULT_TENANT_ID),
        workspace_id: params.workspace_id ?? null,
    };
    const canonical = canonicalizeJcs(ctx);
    return {
        context: ctx,
        canonical,
        sha256Hex: sha256Hex(canonical),
        sha256Base64Url: toBase64Url(sha256Buffer(canonical)),
        prefixedChallengeBase64Url: toBase64Url(sha256Buffer(`EA-REAUTH-V1|${canonical}`)),
    };
}

// ============================================================================
// 2. ASN.1 DER エンコーダ & X.509 v3 Attestation CA 生成器（外部 openssl 不要）
// ============================================================================

function derLen(len) {
    if (len < 0x80) return Buffer.from([len]);
    const bytes = [];
    let n = len;
    while (n > 0) {
        bytes.unshift(n & 0xff);
        n >>= 8;
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag, content) {
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content);
    return Buffer.concat([Buffer.from([tag]), derLen(buf.length), buf]);
}

function derSeq(items) {
    return derTlv(0x30, Buffer.concat(items));
}

function derSet(items) {
    return derTlv(0x31, Buffer.concat(items));
}

function derOid(oidStr) {
    const parts = oidStr.split('.').map(Number);
    const out = [40 * parts[0] + parts[1]];
    for (let i = 2; i < parts.length; i++) {
        let v = parts[i];
        const stack = [v & 0x7f];
        v = Math.floor(v / 128);
        while (v > 0) {
            stack.unshift((v & 0x7f) | 0x80);
            v = Math.floor(v / 128);
        }
        out.push(...stack);
    }
    return derTlv(0x06, Buffer.from(out));
}

function derInt(bufOrNum) {
    let b;
    if (typeof bufOrNum === 'number') {
        b = Buffer.from([bufOrNum]);
    } else {
        b = Buffer.from(bufOrNum);
    }
    while (b.length > 1 && b[0] === 0x00 && (b[1] & 0x80) === 0) {
        b = b.subarray(1);
    }
    if (b[0] & 0x80) {
        b = Buffer.concat([Buffer.from([0x00]), b]);
    }
    return derTlv(0x02, b);
}

function derBool(val) {
    return derTlv(0x01, Buffer.from([val ? 0xff : 0x00]));
}

function derOctetString(buf) {
    return derTlv(0x04, buf);
}

function derBitString(buf) {
    return derTlv(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function derUtf8String(str) {
    return derTlv(0x0c, Buffer.from(str, 'utf8'));
}

function derPrintableString(str) {
    return derTlv(0x13, Buffer.from(str, 'ascii'));
}

function derGeneralizedTime(date) {
    const iso = date.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
    return derTlv(0x18, Buffer.from(iso, 'ascii'));
}

function derUtcTime(date) {
    const y = String(date.getUTCFullYear()).slice(-2);
    const m = String(date.getUTCMonth() + 1).padStart(2, '0');
    const d = String(date.getUTCDate()).padStart(2, '0');
    const hh = String(date.getUTCHours()).padStart(2, '0');
    const mm = String(date.getUTCMinutes()).padStart(2, '0');
    const ss = String(date.getUTCSeconds()).padStart(2, '0');
    return derTlv(0x17, Buffer.from(`${y}${m}${d}${hh}${mm}${ss}Z`, 'ascii'));
}

function derTime(date) {
    return date.getUTCFullYear() >= 2050 ? derGeneralizedTime(date) : derUtcTime(date);
}

function derExplicit(tagNum, inner) {
    return derTlv(0xa0 | tagNum, inner);
}

function buildX509Name(attrs) {
    const oidMap = {
        C: { oid: '2.5.4.6', printable: true },
        O: { oid: '2.5.4.10', printable: false },
        OU: { oid: '2.5.4.11', printable: false },
        CN: { oid: '2.5.4.3', printable: false },
    };
    const rdns = [];
    for (const [key, val] of Object.entries(attrs)) {
        if (!val) continue;
        const spec = oidMap[key];
        const strNode = spec.printable ? derPrintableString(val) : derUtf8String(val);
        rdns.push(derSet([derSeq([derOid(spec.oid), strNode])]));
    }
    return derSeq(rdns);
}

function derToPem(derBuf, label = 'CERTIFICATE') {
    const b64 = derBuf.toString('base64').match(/.{1,64}/g).join('\n');
    return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----`;
}

/**
 * FIDO2 Packed Full Attestation / MDS3 検証対応のテスト用 X.509 v3 Root CA & Leaf 証明書発行器
 */
function createTestAttestationCA(caOptions = {}) {
    const caKeyPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const caSpkiDer = caKeyPair.publicKey.export({ type: 'spki', format: 'der' });
    const caSubject = buildX509Name({
        C: caOptions.country || 'JP',
        O: caOptions.org || 'Techiespod FIDO Test Root CA',
        CN: caOptions.commonName || 'EA-Core Test Attestation Root CA',
    });

    const now = Date.now();
    const notBefore = caOptions.notBefore || new Date(now - 24 * 3600 * 1000);
    const notAfter = caOptions.notAfter || new Date(now + 3650 * 24 * 3600 * 1000);

    // ecdsa-with-SHA256: 1.2.840.10045.4.3.2
    const sigAlgSeq = derSeq([derOid('1.2.840.10045.4.3.2')]);

    // BasicConstraints (2.5.29.19): critical, CA=TRUE
    const bcCaTrue = derSeq([
        derOid('2.5.29.19'),
        derBool(true),
        derOctetString(derSeq([derBool(true)])),
    ]);
    // KeyUsage (2.5.29.15): keyCertSign (bit 5) | cRLSign (bit 6) -> unused bits = 1, byte = 0x06
    const keyUsageCa = derSeq([
        derOid('2.5.29.15'),
        derBool(true),
        derOctetString(derTlv(0x03, Buffer.from([0x01, 0x06]))),
    ]);

    const caTbs = derSeq([
        derExplicit(0, derInt(2)), // v3
        derInt(crypto.randomBytes(12)),
        sigAlgSeq,
        caSubject,
        derSeq([derTime(notBefore), derTime(notAfter)]),
        caSubject,
        caSpkiDer,
        derExplicit(3, derSeq([bcCaTrue, keyUsageCa])),
    ]);

    const caSig = crypto.sign('sha256', caTbs, caKeyPair.privateKey);
    const rootCertDer = derSeq([caTbs, sigAlgSeq, derBitString(caSig)]);
    const rootCertPem = derToPem(rootCertDer);
    const rootCertBase64 = rootCertDer.toString('base64');

    /**
     * 指定した AAGUID 拡張 (OID 1.3.6.1.4.1.45724.1.1.4) を持つ Authenticator Attestation Leaf 証明書を発行
     */
    function issueAuthenticatorCert(leafOptions = {}) {
        const leafKeyPair = leafOptions.keyPair || crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
        const leafSpkiDer = leafKeyPair.publicKey.export({ type: 'spki', format: 'der' });
        const certAaguid = leafOptions.aaguid || HARDWARE_KEY_AAGUID;
        const leafNotBefore = leafOptions.notBefore || new Date(now - 3600 * 1000);
        const leafNotAfter = leafOptions.notAfter || new Date(now + 365 * 24 * 3600 * 1000);

        // Packed|Full 必須 Subject 属性: C(2文字), O, OU="Authenticator Attestation", CN
        const leafSubject = buildX509Name({
            C: leafOptions.country || 'JP',
            O: leafOptions.org || 'Techiespod Security Key Corp',
            OU: leafOptions.ou || 'Authenticator Attestation',
            CN: leafOptions.commonName || 'EA-Core Device-Bound Authenticator',
        });

        // BasicConstraints: CA=FALSE (empty SEQUENCE)
        const bcLeaf = derSeq([
            derOid('2.5.29.19'),
            derBool(true),
            derOctetString(derSeq([])),
        ]);

        const exts = [bcLeaf];
        if (leafOptions.includeAaguidExtension !== false) {
            // id-fido-gen-ce-aaguid (1.3.6.1.4.1.45724.1.1.4), MUST NOT be critical
            const fidoAaguidExt = derSeq([
                derOid('1.3.6.1.4.1.45724.1.1.4'),
                derOctetString(derOctetString(uuidToBytes(certAaguid))),
            ]);
            exts.push(fidoAaguidExt);
        }

        const leafTbs = derSeq([
            derExplicit(0, derInt(2)),
            derInt(crypto.randomBytes(12)),
            sigAlgSeq,
            caSubject,
            derSeq([derTime(leafNotBefore), derTime(leafNotAfter)]),
            leafSubject,
            leafSpkiDer,
            derExplicit(3, derSeq(exts)),
        ]);

        const leafSig = crypto.sign('sha256', leafTbs, caKeyPair.privateKey);
        const leafCertDer = derSeq([leafTbs, sigAlgSeq, derBitString(leafSig)]);

        return {
            keyPair: leafKeyPair,
            certDer: leafCertDer,
            certPem: derToPem(leafCertDer),
            certBase64: leafCertDer.toString('base64'),
            aaguid: certAaguid,
        };
    }

    /**
     * FIDO MDS3 互換の Metadata Statement オブジェクトを生成
     */
    function buildMdsStatement(aaguid = HARDWARE_KEY_AAGUID, overrides = {}) {
        return {
            aaguid,
            description: overrides.description || 'EA-Core Certified Hardware Security Key',
            authenticatorVersion: 1,
            protocolFamily: 'fido2',
            schema: 3,
            upv: [{ major: 1, minor: 0 }],
            authenticationAlgorithms: ['secp256r1_ecdsa_sha256_raw'],
            publicKeyAlgAndEncodings: ['cose'],
            attestationTypes: overrides.attestationTypes || ['basic_full'],
            userVerificationDetails: [[{ userVerificationMethod: 'fingerprint_internal' }]],
            keyProtection: ['hardware', 'secure_element'],
            matcherProtection: ['on_chip'],
            cryptoStrength: 128,
            attachmentHint: ['external', 'wired'],
            tcDisplay: [],
            attestationRootCertificates: overrides.attestationRootCertificates || [rootCertBase64],
            statusReports: overrides.statusReports || [
                {
                    status: 'FIDO_CERTIFIED_L2',
                    effectiveDate: '2026-01-01',
                },
            ],
            timeOfLastStatusChange: '2026-01-01',
        };
    }

    return {
        caKeyPair,
        rootCertDer,
        rootCertPem,
        rootCertBase64,
        issueAuthenticatorCert,
        buildMdsStatement,
    };
}

// ============================================================================
// 3. COSE Public Key エンコーダ & WebAuthn モック認証器
// ============================================================================

function encodeCosePublicKey(publicKey, alg = -7) {
    const jwk = publicKey.export({ format: 'jwk' });
    const coseMap = new Map();
    if (alg === -7) {
        // EC2 P-256 (ES256)
        coseMap.set(1, 2); // kty: EC2
        coseMap.set(3, -7); // alg: ES256
        coseMap.set(-1, 1); // crv: P-256
        coseMap.set(-2, new Uint8Array(fromBase64Url(jwk.x)));
        coseMap.set(-3, new Uint8Array(fromBase64Url(jwk.y)));
    } else if (alg === -8) {
        // OKP Ed25519 (EdDSA)
        coseMap.set(1, 1); // kty: OKP
        coseMap.set(3, -8); // alg: EdDSA
        coseMap.set(-1, 6); // crv: Ed25519
        coseMap.set(-2, new Uint8Array(fromBase64Url(jwk.x)));
    } else if (alg === -257 || alg === -65535) {
        // RSA (RS256 = -257, RS1 = -65535 for downgrade negative tests)
        coseMap.set(1, 3); // kty: RSA
        coseMap.set(3, alg);
        coseMap.set(-1, new Uint8Array(fromBase64Url(jwk.n)));
        coseMap.set(-2, new Uint8Array(fromBase64Url(jwk.e)));
    } else {
        throw new Error(`Unsupported mock COSE alg: ${alg}`);
    }
    return Buffer.from(isoCBOR.encode(coseMap));
}

function signWithCoseAlg(dataBuffer, privateKey, alg = -7) {
    if (alg === -7) {
        return crypto.sign('sha256', dataBuffer, privateKey); // DER ECDSA signature
    }
    if (alg === -8) {
        return crypto.sign(null, dataBuffer, privateKey); // Ed25519
    }
    if (alg === -257) {
        return crypto.sign('RSA-SHA256', dataBuffer, privateKey);
    }
    if (alg === -65535) {
        return crypto.sign('RSA-SHA1', dataBuffer, privateKey);
    }
    throw new Error(`Unsupported mock signing alg: ${alg}`);
}

function buildAuthenticatorFlags({ up = true, uv = true, be = false, bs = false, at = false } = {}) {
    let flags = 0;
    if (up) flags |= 0x01;
    if (uv) flags |= 0x04;
    if (be) flags |= 0x08;
    if (bs) flags |= 0x10;
    if (at) flags |= 0x40;
    return flags;
}

/**
 * WebAuthn / FIDO2 テスト用モック認証器
 * 登録 (createRegistrationResponse) と 認証/再認証 (createAssertionResponse) の両方を生成し、
 * すべてのセキュリティフラグ・オリジン・RP ID・signCount・Attestation 形式をテストから制御可能。
 */
function createMockAuthenticator(opts = {}) {
    const alg = opts.alg ?? -7;
    let credentialKeyPair;
    if (opts.keyPair) {
        credentialKeyPair = opts.keyPair;
    } else if (alg === -7) {
        credentialKeyPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    } else if (alg === -8) {
        credentialKeyPair = crypto.generateKeyPairSync('ed25519');
    } else if (alg === -257 || alg === -65535) {
        credentialKeyPair = crypto.generateKeyPairSync('rsa', {
            modulusLength: opts.modulusLength || 2048,
        });
    } else {
        throw new Error(`Unsupported alg for key generation: ${alg}`);
    }

    const credentialIdBytes = opts.credentialIdBytes
        ? Buffer.from(opts.credentialIdBytes)
        : crypto.randomBytes(32);
    const credentialId = toBase64Url(credentialIdBytes);
    const credentialIdHash = sha256Hex(credentialIdBytes);
    const aaguid = opts.aaguid ?? (opts.backupEligible ? SYNCED_PASSKEY_AAGUID : HARDWARE_KEY_AAGUID);
    const backupEligible = opts.backupEligible ?? false;
    const backupState = opts.backupState ?? false;
    let internalSignCount = opts.initialSignCount ?? 0;
    const userHandleBytes = opts.userHandle
        ? (Buffer.isBuffer(opts.userHandle) ? opts.userHandle : fromBase64Url(opts.userHandle))
        : null;

    const attestationCA = opts.attestationCA || null;
    const leafAttestation = attestationCA
        ? attestationCA.issueAuthenticatorCert({
              aaguid: opts.certAaguid || aaguid,
              ...(opts.certOptions || {}),
          })
        : null;

    const cosePublicKey = encodeCosePublicKey(credentialKeyPair.publicKey, alg);

    function createRegistrationResponse(serverOptions = {}, overrides = {}) {
        const challenge = overrides.challenge ?? serverOptions.challenge;
        if (!challenge) throw new Error('Missing challenge for registration response');

        const rpId = overrides.rpId ?? serverOptions?.rp?.id ?? serverOptions?.rpId ?? DEFAULT_RP_ID;
        const origin = overrides.origin ?? DEFAULT_ORIGIN;
        const type = overrides.type ?? 'webauthn.create';
        const fmt = overrides.fmt ?? (leafAttestation ? 'packed' : 'none');

        const signCount =
            overrides.signCount !== undefined
                ? overrides.signCount
                : internalSignCount > 0
                ? internalSignCount
                : 0;
        internalSignCount = signCount;

        const clientDataObj = {
            type,
            challenge,
            origin,
            crossOrigin: overrides.crossOrigin ?? false,
        };
        if (overrides.topOrigin !== undefined) {
            clientDataObj.topOrigin = overrides.topOrigin;
        }
        const clientDataBuffer = Buffer.from(JSON.stringify(clientDataObj), 'utf8');
        const clientDataHash = sha256Buffer(clientDataBuffer);

        const rpIdHash = overrides.rpIdHash
            ? Buffer.from(overrides.rpIdHash)
            : sha256Buffer(Buffer.from(rpId, 'utf8'));

        const flagsByte =
            overrides.rawFlags !== undefined
                ? overrides.rawFlags
                : buildAuthenticatorFlags({
                      up: overrides.up ?? true,
                      uv: overrides.uv ?? true,
                      be: overrides.be ?? backupEligible,
                      bs: overrides.bs ?? backupState,
                      at: true,
                  });

        const counterBuf = Buffer.alloc(4);
        counterBuf.writeUInt32BE(signCount >>> 0, 0);

        const usedAaguidBytes = overrides.aaguid
            ? uuidToBytes(overrides.aaguid)
            : uuidToBytes(aaguid);
        const usedCredBytes = overrides.credentialIdBytes
            ? Buffer.from(overrides.credentialIdBytes)
            : credentialIdBytes;
        const credLenBuf = Buffer.alloc(2);
        credLenBuf.writeUInt16BE(usedCredBytes.length, 0);

        const authData = Buffer.concat([
            rpIdHash,
            Buffer.from([flagsByte]),
            counterBuf,
            usedAaguidBytes,
            credLenBuf,
            usedCredBytes,
            cosePublicKey,
        ]);

        const attObjMap = new Map();
        if (fmt === 'none') {
            attObjMap.set('fmt', 'none');
            attObjMap.set('attStmt', new Map());
            attObjMap.set('authData', new Uint8Array(authData));
        } else if (fmt === 'packed') {
            if (!leafAttestation && !overrides.selfAttestation) {
                throw new Error('fmt="packed" requires attestationCA or selfAttestation: true');
            }
            attObjMap.set('fmt', 'packed');
            const signatureBase = Buffer.concat([authData, clientDataHash]);
            const attStmt = new Map();
            if (overrides.selfAttestation) {
                attStmt.set('alg', alg);
                let sig = signWithCoseAlg(signatureBase, credentialKeyPair.privateKey, alg);
                if (overrides.corruptSignature) sig[sig.length - 1] ^= 0xff;
                attStmt.set('sig', new Uint8Array(sig));
            } else {
                attStmt.set('alg', -7);
                let sig = crypto.sign('sha256', signatureBase, leafAttestation.keyPair.privateKey);
                if (overrides.corruptSignature) sig[sig.length - 1] ^= 0xff;
                attStmt.set('sig', new Uint8Array(sig));
                attStmt.set('x5c', [new Uint8Array(leafAttestation.certDer)]);
            }
            attObjMap.set('attStmt', attStmt);
            attObjMap.set('authData', new Uint8Array(authData));
        } else {
            throw new Error(`Unsupported mock attestation fmt: ${fmt}`);
        }

        const attestationObjectBuffer = Buffer.from(isoCBOR.encode(attObjMap));
        const usedCredId = toBase64Url(usedCredBytes);

        return {
            id: overrides.id ?? usedCredId,
            rawId: overrides.rawId ?? usedCredId,
            type: overrides.credentialType ?? 'public-key',
            authenticatorAttachment: overrides.authenticatorAttachment ?? (backupEligible ? 'platform' : 'cross-platform'),
            clientExtensionResults: {},
            response: {
                clientDataJSON: toBase64Url(clientDataBuffer),
                attestationObject: toBase64Url(attestationObjectBuffer),
                authenticatorData: toBase64Url(authData),
                transports: overrides.transports ?? (backupEligible ? ['internal', 'hybrid'] : ['usb', 'nfc']),
            },
        };
    }

    function createAssertionResponse(serverOptions = {}, overrides = {}) {
        const challenge = overrides.challenge ?? serverOptions.challenge;
        if (!challenge) throw new Error('Missing challenge for assertion response');

        const rpId = overrides.rpId ?? serverOptions?.rpId ?? serverOptions?.rp?.id ?? DEFAULT_RP_ID;
        const origin = overrides.origin ?? DEFAULT_ORIGIN;
        const type = overrides.type ?? 'webauthn.get';

        let signCount;
        if (overrides.signCount !== undefined) {
            signCount = overrides.signCount;
        } else if (opts.zeroCounterOnly) {
            signCount = 0;
        } else {
            internalSignCount += 1;
            signCount = internalSignCount;
        }

        const clientDataObj = {
            type,
            challenge,
            origin,
            crossOrigin: overrides.crossOrigin ?? false,
        };
        if (overrides.topOrigin !== undefined) {
            clientDataObj.topOrigin = overrides.topOrigin;
        }
        const clientDataBuffer = Buffer.from(JSON.stringify(clientDataObj), 'utf8');
        const clientDataHash = sha256Buffer(clientDataBuffer);

        const rpIdHash = overrides.rpIdHash
            ? Buffer.from(overrides.rpIdHash)
            : sha256Buffer(Buffer.from(rpId, 'utf8'));

        const flagsByte =
            overrides.rawFlags !== undefined
                ? overrides.rawFlags
                : buildAuthenticatorFlags({
                      up: overrides.up ?? true,
                      uv: overrides.uv ?? true,
                      be: overrides.be ?? backupEligible,
                      bs: overrides.bs ?? backupState,
                      at: false,
                  });

        const counterBuf = Buffer.alloc(4);
        counterBuf.writeUInt32BE(signCount >>> 0, 0);

        const authData = Buffer.concat([rpIdHash, Buffer.from([flagsByte]), counterBuf]);
        const signatureBase = Buffer.concat([authData, clientDataHash]);
        let signature = signWithCoseAlg(signatureBase, credentialKeyPair.privateKey, alg);
        if (overrides.corruptSignature) {
            signature = Buffer.from(signature);
            signature[signature.length - 1] ^= 0xff;
        }

        const resolvedUserHandle =
            overrides.userHandle !== undefined
                ? overrides.userHandle
                : userHandleBytes
                ? toBase64Url(userHandleBytes)
                : undefined;

        const usedCredBytes = overrides.credentialIdBytes
            ? Buffer.from(overrides.credentialIdBytes)
            : credentialIdBytes;
        const usedCredId = toBase64Url(usedCredBytes);

        const responsePayload = {
            clientDataJSON: toBase64Url(clientDataBuffer),
            authenticatorData: toBase64Url(authData),
            signature: toBase64Url(signature),
        };
        if (resolvedUserHandle !== undefined && resolvedUserHandle !== null) {
            responsePayload.userHandle =
                typeof resolvedUserHandle === 'string'
                    ? resolvedUserHandle
                    : toBase64Url(resolvedUserHandle);
        }

        return {
            id: overrides.id ?? usedCredId,
            rawId: overrides.rawId ?? usedCredId,
            type: overrides.credentialType ?? 'public-key',
            authenticatorAttachment: overrides.authenticatorAttachment ?? (backupEligible ? 'platform' : 'cross-platform'),
            clientExtensionResults: {},
            response: responsePayload,
        };
    }

    return {
        credentialId,
        credentialIdBytes,
        credentialIdHash,
        cosePublicKey,
        keyPair: credentialKeyPair,
        alg,
        aaguid,
        backupEligible,
        backupState,
        leafAttestation,
        getSignCount: () => internalSignCount,
        setSignCount: (val) => {
            internalSignCount = val;
        },
        createRegistrationResponse,
        createAssertionResponse,
    };
}

// ============================================================================
// 4. SQLite 一時隔離テスト DB セットアップ
// ============================================================================

let sqliteRedirectInstalled = false;
let activeSqliteRedirectDir = null;

function installSqliteSafeRedirect() {
    if (sqliteRedirectInstalled) return;
    const sqlite3 = require('sqlite3');
    const OriginalDatabase = sqlite3.Database;
    const realDataDb = path.join(REPO_ROOT, 'data', 'database.sqlite');
    const realServerDb = path.join(SERVER_DIR, 'database.sqlite');
    const realDataAuditDb = path.join(REPO_ROOT, 'data', 'audit_database.sqlite');
    const realServerAuditDb = path.join(SERVER_DIR, 'audit_database.sqlite');

    function PatchedDatabase(filename, mode, callback) {
        let targetFile = filename;
        if (activeSqliteRedirectDir && typeof filename === 'string' && filename !== ':memory:') {
            const resolved = path.resolve(filename);
            if (resolved === realDataDb || resolved === realServerDb) {
                targetFile = path.join(activeSqliteRedirectDir, 'database.sqlite');
            } else if (resolved === realDataAuditDb || resolved === realServerAuditDb) {
                targetFile = path.join(activeSqliteRedirectDir, 'audit_database.sqlite');
            }
        }
        if (typeof mode === 'function') {
            return new OriginalDatabase(targetFile, mode);
        }
        if (mode !== undefined) {
            return new OriginalDatabase(targetFile, mode, callback);
        }
        return new OriginalDatabase(targetFile);
    }
    Object.setPrototypeOf(PatchedDatabase, OriginalDatabase);
    PatchedDatabase.prototype = OriginalDatabase.prototype;
    sqlite3.Database = PatchedDatabase;
    sqliteRedirectInstalled = true;
}

function clearServerModuleCache() {
    for (const cacheKey of Object.keys(require.cache)) {
        if (cacheKey.startsWith(SERVER_DIR) && !cacheKey.includes(`${path.sep}node_modules${path.sep}`)) {
            delete require.cache[cacheKey];
        }
    }
}

function promisifyDb(db) {
    return {
        run(sql, params = []) {
            return new Promise((resolve, reject) => {
                db.run(sql, params, function (err) {
                    if (err) return reject(err);
                    resolve({ lastID: this?.lastID, changes: this?.changes });
                });
            });
        },
        get(sql, params = []) {
            return new Promise((resolve, reject) => {
                db.get(sql, params, (err, row) => {
                    if (err) return reject(err);
                    resolve(row || null);
                });
            });
        },
        all(sql, params = []) {
            return new Promise((resolve, reject) => {
                db.all(sql, params, (err, rows) => {
                    if (err) return reject(err);
                    resolve(rows || []);
                });
            });
        },
    };
}

/**
 * SQLite 一時ディレクトリを用いた完全隔離テストコンテキストを生成
 */
async function setupSqliteTestEnv(envOverrides = {}) {
    installSqliteSafeRedirect();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ea-core-zta-test-'));
    activeSqliteRedirectDir = tmpDir;

    const savedEnv = { ...process.env };
    Object.assign(process.env, {
        NODE_ENV: 'test',
        DB_TYPE: 'sqlite',
        DATA_DIR: tmpDir,
        SQLITE_DB_PATH: path.join(tmpDir, 'database.sqlite'),
        AUDIT_SQLITE_DB_PATH: path.join(tmpDir, 'audit_database.sqlite'),
        DB_ENCRYPTION_KEY: TEST_ENCRYPTION_KEY,
        JWT_SECRET: TEST_JWT_SECRET,
        WEBAUTHN_RP_ID: DEFAULT_RP_ID,
        WEBAUTHN_RP_NAME: 'EmployeeAgent-Core Test',
        WEBAUTHN_EXPECTED_ORIGINS: DEFAULT_ORIGIN,
        ...envOverrides,
    });

    clearServerModuleCache();
    const db = require(path.join(SERVER_DIR, 'db.cjs'));
    const pdb = promisifyDb(db);

    // initDb() の非同期 serialize 完了を待機
    for (let attempt = 0; attempt < 40; attempt++) {
        try {
            const row = await pdb.get(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='users'"
            );
            if (row) break;
        } catch (_) {
            // retry
        }
        await new Promise((r) => setTimeout(r, 25));
    }
    // 追加の ZTA マイグレーション完了待機
    if (typeof db.ready?.then === 'function') {
        await db.ready;
    } else if (typeof db.readyPromise?.then === 'function') {
        await db.readyPromise;
    } else if (typeof db.waitForReady === 'function') {
        await db.waitForReady();
    } else {
        await new Promise((r) => setTimeout(r, 80));
    }

    async function seedTenant({
        tenantId = DEFAULT_TENANT_ID,
        slug = 'default',
        name = 'Default Tenant',
        operationMode = 'solo',
    } = {}) {
        await pdb.run(
            `INSERT OR REPLACE INTO tenants (tenant_id, slug, name, operation_mode)
             VALUES (?, ?, ?, ?)`,
            [tenantId, slug, name, operationMode]
        );
        return { tenantId, slug, name, operationMode };
    }

    async function seedWorkspace({
        workspaceId = DEFAULT_WORKSPACE_ID,
        tenantId = DEFAULT_TENANT_ID,
        slug = 'default',
        name = 'Default Workspace',
    } = {}) {
        await pdb.run(
            `INSERT OR REPLACE INTO workspaces (workspace_id, tenant_id, slug, name)
             VALUES (?, ?, ?, ?)`,
            [workspaceId, tenantId, slug, name]
        );
        return { workspaceId, tenantId, slug, name };
    }

    async function seedUser({
        userUuid = crypto.randomUUID(),
        tenantId = DEFAULT_TENANT_ID,
        email = `user-${userUuid.slice(0, 8)}@example.com`,
        name = 'Test User',
        role = 'user',
        status = 'ACTIVE',
        permissionBoundary = 'standard-user-boundary',
    } = {}) {
        const res = await pdb.run(
            `INSERT INTO users (user_uuid, tenant_id, google_id, email, name, role, status, permission_boundary, is_standing_admin)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)`,
            [userUuid, tenantId, `gid-${userUuid}`, email, name, role, status, permissionBoundary]
        );
        return {
            id: res.lastID,
            user_uuid: userUuid,
            tenant_id: tenantId,
            email,
            name,
            role,
            status,
            permission_boundary: permissionBoundary,
        };
    }

    async function cleanup() {
        try {
            if (typeof db.close === 'function') {
                await new Promise((resolve) => db.close(() => resolve()));
            }
        } catch (_) {
            // ignore close error
        }
        clearServerModuleCache();
        activeSqliteRedirectDir = null;
        for (const k of Object.keys(process.env)) {
            if (!(k in savedEnv)) delete process.env[k];
        }
        Object.assign(process.env, savedEnv);
        try {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        } catch (_) {
            // ignore tmp cleanup race
        }
    }

    return {
        tmpDir,
        db,
        pdb,
        seedTenant,
        seedWorkspace,
        seedUser,
        cleanup,
    };
}

// ============================================================================
// 5. PostgreSQL 16 (localhost:55432) テストハーネス & マルチロール RLS 実行器
// ============================================================================

async function isPostgresTestAvailable(timeoutMs = 1200) {
    const reachable = await new Promise((resolve) => {
        const sock = net.createConnection(
            { host: PG_TEST_CONFIG.host, port: PG_TEST_CONFIG.port },
            () => {
                sock.end();
                resolve(true);
            }
        );
        sock.setTimeout(timeoutMs);
        sock.on('error', () => resolve(false));
        sock.on('timeout', () => {
            sock.destroy();
            resolve(false);
        });
    });
    if (!reachable) {
        if (process.env.REQUIRE_PG_TESTS === '1') {
            throw new Error(
                `REQUIRE_PG_TESTS=1 is set, but PostgreSQL 16 test instance (${PG_TEST_CONFIG.host}:${PG_TEST_CONFIG.port}) is unreachable.`
            );
        }
        return false;
    }

    const { Client } = require('pg');
    const client = new Client({
        host: PG_TEST_CONFIG.host,
        port: PG_TEST_CONFIG.port,
        database: PG_TEST_CONFIG.database,
        user: PG_TEST_CONFIG.adminUser,
        password: PG_TEST_CONFIG.adminPassword,
        ssl: false,
        connectionTimeoutMillis: timeoutMs,
    });
    try {
        await client.connect();
        await client.query('SELECT 1');
        return true;
    } catch (_) {
        return false;
    } finally {
        await client.end().catch(() => {});
    }
}

async function setupPostgresTestEnv(envOverrides = {}) {
    const { Pool } = require('pg');
    const pools = new Map();

    function getPool(roleName = 'ea_app_role') {
        if (!pools.has(roleName)) {
            const password = PG_ROLE_PASSWORDS[roleName];
            if (!password) {
                throw new Error(`Unknown PostgreSQL test role: ${roleName}`);
            }
            pools.set(
                roleName,
                new Pool({
                    host: PG_TEST_CONFIG.host,
                    port: PG_TEST_CONFIG.port,
                    database: PG_TEST_CONFIG.database,
                    user: roleName,
                    password,
                    ssl: false,
                    max: 4,
                })
            );
        }
        return pools.get(roleName);
    }

    const ROLE_CONTEXT_GUC_MAP = Object.freeze({
        tenant_id: 'app.current_tenant_id',
        current_tenant_id: 'app.current_tenant_id',
        'app.current_tenant_id': 'app.current_tenant_id',
        workspace_id: 'app.current_workspace_id',
        current_workspace_id: 'app.current_workspace_id',
        'app.current_workspace_id': 'app.current_workspace_id',
        actor_id: 'app.current_actor_id',
        current_actor_id: 'app.current_actor_id',
        'app.current_actor_id': 'app.current_actor_id',
        assumed_role: 'app.current_assumed_role',
        current_assumed_role: 'app.current_assumed_role',
        'app.current_assumed_role': 'app.current_assumed_role',
        domain: 'app.current_allowed_domain',
        allowed_domain: 'app.current_allowed_domain',
        current_allowed_domain: 'app.current_allowed_domain',
        'app.current_allowed_domain': 'app.current_allowed_domain',
        jit_lease_id: 'app.current_jit_lease_id',
        current_jit_lease_id: 'app.current_jit_lease_id',
        'app.current_jit_lease_id': 'app.current_jit_lease_id',
        allow_all_domains: 'app.current_allow_all_domains',
        current_allow_all_domains: 'app.current_allow_all_domains',
        'app.current_allow_all_domains': 'app.current_allow_all_domains',
        allow_all_workspaces: 'app.current_allow_all_workspaces',
        current_allow_all_workspaces: 'app.current_allow_all_workspaces',
        'app.current_allow_all_workspaces': 'app.current_allow_all_workspaces',
        change_type: 'app.current_change_type',
        current_change_type: 'app.current_change_type',
        'app.current_change_type': 'app.current_change_type',
        change_reason: 'app.current_change_reason',
        current_change_reason: 'app.current_change_reason',
        'app.current_change_reason': 'app.current_change_reason',
        preauth_session_hash: 'app.current_preauth_session_hash',
        current_preauth_session_hash: 'app.current_preauth_session_hash',
        'app.current_preauth_session_hash': 'app.current_preauth_session_hash',
        passkey_enroll_verified: 'app.current_passkey_enroll_verified',
        current_passkey_enroll_verified: 'app.current_passkey_enroll_verified',
        'app.current_passkey_enroll_verified': 'app.current_passkey_enroll_verified',
        policy_relax_approved: 'app.current_policy_relax_approved',
        current_policy_relax_approved: 'app.current_policy_relax_approved',
        'app.current_policy_relax_approved': 'app.current_policy_relax_approved',
        is_system_scheduler: 'app.is_system_scheduler',
        'app.is_system_scheduler': 'app.is_system_scheduler',
    });

    /**
     * 指定した DB ロールでトランザクションを開始し、`server/db_postgres.cjs` の `ALLOWED_GUC_MAP` と同一の GUC (`app.current_*` 等) を `SET LOCAL` した上でクエリ群を実行
     */
    async function withRoleContext(roleName, gucs = {}, fn) {
        const pool = getPool(roleName);
        const client = await pool.connect();
        try {
            await client.query('BEGIN');
            for (const [key, val] of Object.entries(gucs)) {
                if (val !== undefined && val !== null) {
                    const fullKey = ROLE_CONTEXT_GUC_MAP[key];
                    if (!fullKey) {
                        throw new Error(`withRoleContext: 未許可または未知の GUC キーです (${key})`);
                    }
                    await client.query('SELECT set_config($1, $2, true)', [fullKey, String(val)]);
                }
            }
            const result = await fn(client);
            await client.query('COMMIT');
            return result;
        } catch (err) {
            await client.query('ROLLBACK').catch(() => {});
            throw err;
        } finally {
            client.release();
        }
    }

    const savedEnv = { ...process.env };
    Object.assign(process.env, {
        NODE_ENV: 'test',
        DB_TYPE: 'postgres',
        DB_HOST: PG_TEST_CONFIG.host,
        DB_PORT: String(PG_TEST_CONFIG.port),
        DB_NAME: PG_TEST_CONFIG.database,
        DB_USER: 'ea_app_role',
        DB_PASSWORD: PG_ROLE_PASSWORDS.ea_app_role,
        DB_SSL: 'false',
        DB_ENCRYPTION_KEY: TEST_ENCRYPTION_KEY,
        JWT_SECRET: TEST_JWT_SECRET,
        WEBAUTHN_RP_ID: DEFAULT_RP_ID,
        WEBAUTHN_RP_NAME: 'EmployeeAgent-Core Test',
        WEBAUTHN_EXPECTED_ORIGINS: DEFAULT_ORIGIN,
        ...envOverrides,
    });

    async function cleanup() {
        for (const pool of pools.values()) {
            await pool.end().catch(() => {});
        }
        pools.clear();
        clearServerModuleCache();
        for (const k of Object.keys(process.env)) {
            if (!(k in savedEnv)) delete process.env[k];
        }
        Object.assign(process.env, savedEnv);
    }

    return {
        getPool,
        withRoleContext,
        cleanup,
        close: cleanup,
        closeAll: cleanup,
    };
}

// ============================================================================
// 6. Express ルーター検証用 インプロセス HTTP + Cookie Jar ハーネス（TCP ポート不要・Sandbox 完全対応）
// ============================================================================

async function startExpressTestServer(configureApp) {
    const express = require('express');
    const cookieParser = require('cookie-parser');
    const { Duplex } = require('node:stream');

    const app = express();
    app.use((req, _res, next) => {
        if (req._preParsedBody !== undefined && req.body === undefined) {
            req.body = req._preParsedBody;
        }
        next();
    });
    app.use(cookieParser());
    await configureApp(app);

    function dispatchInProcess(method, reqPath, rawHeaders, bodyPayload) {
        return new Promise((resolve, reject) => {
            const dummySocket = new Duplex({
                read() {},
                write(_chunk, _enc, cb) {
                    cb();
                },
            });
            dummySocket.remoteAddress = '127.0.0.1';
            dummySocket.encrypted = true;

            const req = new http.IncomingMessage(dummySocket);
            req.method = method.toUpperCase();
            req.url = reqPath;
            req.originalUrl = reqPath;
            req.headers = {};
            for (const [k, v] of Object.entries(rawHeaders || {})) {
                if (v !== undefined && v !== null) {
                    req.headers[k.toLowerCase()] = String(v);
                }
            }
            if (bodyPayload !== undefined) {
                req._preParsedBody =
                    typeof bodyPayload === 'string' ? JSON.parse(bodyPayload) : bodyPayload;
                req.body = req._preParsedBody;
            } else {
                req._preParsedBody = {};
                req.body = {};
            }
            req.push(null);

            const res = new http.ServerResponse(req);
            const chunks = [];
            const origWrite = res.write.bind(res);
            const origEnd = res.end.bind(res);

            res.write = (chunk, encoding, cb) => {
                if (chunk) {
                    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), encoding || 'utf8'));
                }
                return origWrite(chunk, encoding, cb);
            };

            let settled = false;
            res.end = (chunk, encoding, cb) => {
                if (chunk && typeof chunk !== 'function') {
                    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), encoding || 'utf8'));
                }
                const ret = origEnd(chunk, encoding, cb);
                if (!settled) {
                    settled = true;
                    const text = Buffer.concat(chunks).toString('utf8');
                    let json = null;
                    try {
                        json = text ? JSON.parse(text) : null;
                    } catch (_) {
                        json = null;
                    }
                    const rawSetCookie = res.getHeader('set-cookie');
                    const setCookies = Array.isArray(rawSetCookie)
                        ? rawSetCookie
                        : rawSetCookie
                        ? [String(rawSetCookie)]
                        : [];
                    resolve({
                        status: res.statusCode,
                        ok: res.statusCode >= 200 && res.statusCode < 300,
                        headers: res.getHeaders(),
                        setCookies,
                        body: json,
                        text,
                    });
                }
                return ret;
            };

            app.handle(req, res, (err) => {
                if (err) {
                    if (!settled) {
                        settled = true;
                        const code = err.statusCode || err.status || 500;
                        resolve({
                            status: code,
                            ok: false,
                            headers: res.getHeaders(),
                            setCookies: [],
                            body: { error: err.message, code: err.code },
                            text: JSON.stringify({ error: err.message, code: err.code }),
                        });
                    } else {
                        reject(err);
                    }
                    return;
                }
                if (!settled) {
                    res.statusCode = 404;
                    res.setHeader('content-type', 'application/json');
                    res.end(JSON.stringify({ error: 'NOT_FOUND' }));
                }
            });
        });
    }

    function createAgent(defaultHeaders = {}) {
        const cookieJar = new Map();

        async function request(method, reqPath, { body, headers = {} } = {}) {
            const cookieHeader = Array.from(cookieJar.entries())
                .map(([k, v]) => `${k}=${v}`)
                .join('; ');
            const mergedHeaders = {
                Origin: DEFAULT_ORIGIN,
                Host: DEFAULT_RP_ID,
                'X-Forwarded-Proto': 'https',
                'User-Agent': 'EA-Core-SecurityTest/1.0',
                ...defaultHeaders,
                ...headers,
            };
            if (cookieHeader && !mergedHeaders.Cookie && !mergedHeaders.cookie) {
                mergedHeaders.Cookie = cookieHeader;
            }
            if (body !== undefined && !mergedHeaders['Content-Type']) {
                mergedHeaders['Content-Type'] = 'application/json';
            }

            const result = await dispatchInProcess(method, reqPath, mergedHeaders, body);

            for (const sc of result.setCookies) {
                const firstPair = sc.split(';')[0];
                const eqIdx = firstPair.indexOf('=');
                if (eqIdx > 0) {
                    const name = firstPair.slice(0, eqIdx).trim();
                    const val = firstPair.slice(eqIdx + 1).trim();
                    if (!val || /Max-Age=0/i.test(sc)) {
                        cookieJar.delete(name);
                    } else {
                        cookieJar.set(name, val);
                    }
                }
            }

            return result;
        }

        return {
            cookieJar,
            request,
            get: (p, opts) => request('GET', p, opts),
            post: (p, body, opts = {}) => request('POST', p, { ...opts, body }),
            put: (p, body, opts = {}) => request('PUT', p, { ...opts, body }),
            delete: (p, body, opts = {}) => request('DELETE', p, { ...opts, body }),
        };
    }

    async function close() {
        // インプロセスディスパッチャのためクローズ処理不要
    }

    return {
        app,
        port: 0,
        baseUrl: DEFAULT_ORIGIN,
        createAgent,
        close,
    };
}

module.exports = {
    DEFAULT_TENANT_ID,
    SECONDARY_TENANT_ID,
    DEFAULT_WORKSPACE_ID,
    SECONDARY_WORKSPACE_ID,
    DEFAULT_RP_ID,
    DEFAULT_ORIGIN,
    TEST_JWT_SECRET,
    TEST_ENCRYPTION_KEY,
    HARDWARE_KEY_AAGUID,
    SYNCED_PASSKEY_AAGUID,
    UNTRUSTED_KEY_AAGUID,
    PG_TEST_CONFIG,
    PG_ROLE_PASSWORDS,
    toBase64Url,
    fromBase64Url,
    uuidToBytes,
    sha256Buffer,
    sha256Hex,
    canonicalizeJcs,
    buildReauthContext,
    createTestAttestationCA,
    encodeCosePublicKey,
    createMockAuthenticator,
    clearServerModuleCache,
    promisifyDb,
    setupSqliteTestEnv,
    isPostgresTestAvailable,
    setupPostgresTestEnv,
    startExpressTestServer,
};
