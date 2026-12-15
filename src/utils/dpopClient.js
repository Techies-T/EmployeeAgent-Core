/**
 * RFC 9449 DPoP (Demonstrating Proof-of-Possession) クライアント (M-09 / M-03 対応)
 *
 * - WebCrypto API により `extractable: false`（JavaScript からの秘密鍵エクスポート物理禁止）の
 *   ECDSA P-256 鍵ペアを生成し、IndexedDB に CryptoKey オブジェクト参照として保持する。
 * - OOB 本人確認時には公開鍵サムプリント `jkt` (RFC 7638) の SHA-256 ハッシュのみを表示し、
 *   Recovery Token 消費時は非抽出秘密鍵で署名したワンタイム `DPoP` JWT (`dpop+jwt`) を送信する。
 *   これにより、万一トークンとハッシュ値が傍受されても、秘密鍵を持たない別端末からは絶対に消費できない。
 */

const IDB_NAME = 'ea_zta_dpop_keystore_v1';
const IDB_STORE = 'keys';
const IDB_KEY_ID = 'device_p256_dpop_keypair';

let memoryKeyPairPromise = null;

function bytesToBase64Url(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let bin = '';
    for (let i = 0; i < arr.byteLength; i += 1) {
        bin += String.fromCharCode(arr[i]);
    }
    return window.btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function stringToBase64Url(str) {
    return bytesToBase64Url(new TextEncoder().encode(str));
}

function bytesToHex(bytes) {
    return Array.from(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
}

function openKeyDb() {
    return new Promise((resolve, reject) => {
        if (typeof indexedDB === 'undefined') {
            reject(new Error('IndexedDB unavailable'));
            return;
        }
        const req = indexedDB.open(IDB_NAME, 1);
        req.onupgradeneeded = () => {
            const db = req.result;
            if (!db.objectStoreNames.contains(IDB_STORE)) {
                db.createObjectStore(IDB_STORE);
            }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error || new Error('IndexedDB open failed'));
    });
}

async function loadStoredKeyPair() {
    try {
        const db = await openKeyDb();
        return await new Promise((resolve) => {
            const tx = db.transaction(IDB_STORE, 'readonly');
            const getReq = tx.objectStore(IDB_STORE).get(IDB_KEY_ID);
            getReq.onsuccess = () => {
                db.close();
                const val = getReq.result;
                if (val && val.privateKey && val.publicKey) {
                    resolve(val);
                } else {
                    resolve(null);
                }
            };
            getReq.onerror = () => {
                db.close();
                resolve(null);
            };
        });
    } catch {
        return null;
    }
}

async function storeKeyPair(keyPair) {
    try {
        const db = await openKeyDb();
        await new Promise((resolve) => {
            const tx = db.transaction(IDB_STORE, 'readwrite');
            tx.objectStore(IDB_STORE).put(keyPair, IDB_KEY_ID);
            tx.oncomplete = () => {
                db.close();
                resolve();
            };
            tx.onerror = () => {
                db.close();
                resolve();
            };
        });
    } catch {
        // Fallback to in-memory non-extractable keyPair for private browsing contexts
    }
}

async function getOrCreateDpopKeyPair() {
    if (!memoryKeyPairPromise) {
        memoryKeyPairPromise = (async () => {
            const existing = await loadStoredKeyPair();
            if (existing) return existing;

            // privateKey is non-extractable; publicKey in WebCrypto generateKey shares extractability,
            // wait: in WebCrypto ECDSA generateKey(algo, extractable, usages), if extractable=false,
            // publicKey IS ALWAYS extractable per W3C WebCrypto spec (§14.3.6 step 11: publicKey [[extractable]] = true, privateKey [[extractable]] = extractable)!
            const generated = await window.crypto.subtle.generateKey(
                { name: 'ECDSA', namedCurve: 'P-256' },
                false,
                ['sign', 'verify']
            );
            await storeKeyPair(generated);
            return generated;
        })();
    }
    return memoryKeyPairPromise;
}

export async function getPublicJwkAndThumbprint() {
    const { publicKey } = await getOrCreateDpopKeyPair();
    const rawJwk = await window.crypto.subtle.exportKey('jwk', publicKey);
    const publicJwk = {
        crv: rawJwk.crv,
        kty: 'EC',
        x: rawJwk.x,
        y: rawJwk.y
    };
    // RFC 7638 canonical lexicographic JSON order: crv, kty, x, y
    const canonicalJson = JSON.stringify({
        crv: publicJwk.crv,
        kty: publicJwk.kty,
        x: publicJwk.x,
        y: publicJwk.y
    });
    const jktDigest = await window.crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(canonicalJson)
    );
    const jkt = bytesToBase64Url(jktDigest);
    const bindingHashDigest = await window.crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(jkt)
    );
    const bindingHashHex = bytesToHex(bindingHashDigest);

    return { publicJwk, jkt, bindingHashHex };
}

/**
 * OOB 本人確認時に IAM 管理者へ伝える公開鍵サムプリントハッシュ (`SHA-256(jkt)`, 64文字 hex) を取得する。
 * この値自体は公開情報であり、これを知っていても非抽出秘密鍵による DPoP 署名は偽造できない。
 */
export async function getDeviceDpopBindingHash() {
    const { bindingHashHex } = await getPublicJwkAndThumbprint();
    return bindingHashHex;
}

/**
 * 指定 HTTP メソッド・エンドポイントに対するワンタイム RFC 9449 `DPoP` 証明 JWT を生成する。
 */
export async function createDpopProof(method, targetUrl) {
    const { privateKey } = await getOrCreateDpopKeyPair();
    const { publicJwk } = await getPublicJwkAndThumbprint();
    const resolvedHtu = new URL(targetUrl, window.location.origin).href.split('?')[0].split('#')[0];

    const header = {
        typ: 'dpop+jwt',
        alg: 'ES256',
        jwk: publicJwk
    };
    const payload = {
        htm: String(method || 'POST').toUpperCase(),
        htu: resolvedHtu,
        iat: Math.floor(Date.now() / 1000),
        jti: window.crypto.randomUUID()
    };

    const signingInput = `${stringToBase64Url(JSON.stringify(header))}.${stringToBase64Url(JSON.stringify(payload))}`;
    // WebCrypto ECDSA signature is IEEE P1363 (r || s, 64 bytes), matching Node crypto dsaEncoding: 'ieee-p1363'
    const sigBuffer = await window.crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        privateKey,
        new TextEncoder().encode(signingInput)
    );
    return `${signingInput}.${bytesToBase64Url(sigBuffer)}`;
}
