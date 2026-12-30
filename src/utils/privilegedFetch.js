/**
 * ZTA 特権 API クライアント (C-4 完全対策)
 *
 * - モジュール初回評価時にネイティブの `window.fetch.bind(window)` を `nativeFetch` 定数へ固定保持し、
 *   実行時の `window.fetch` を一切参照しない（万一 `window.fetch` が差し替えられても特権トークンは漏洩しない）。
 * - Assumed-Role JWT (`x-assumed-role-token`) を ES モジュールのプライベートクロージャ内にのみ保持し、
 *   `window` / `globalThis` / `localStorage` / `sessionStorage` への露出および生トークン文字列 getter を一切持たない。
 * - 明示的に `privilegedFetch` を import した管理コンソール・Change Role コンポーネントのみが
 *   同一オリジン相対パス `/api/*` に対して特権トークンを送信できる。
 */

const nativeFetch =
    typeof window !== 'undefined' && typeof window.fetch === 'function'
        ? window.fetch.bind(window)
        : null;

let activeAssumedRoleToken = null;
let responseInterceptor = null;

export function setAssumedRoleToken(token) {
    if (typeof token === 'string' && token.trim().length > 0) {
        activeAssumedRoleToken = token.trim();
    } else {
        activeAssumedRoleToken = null;
    }
}

export function clearAssumedRoleToken() {
    activeAssumedRoleToken = null;
}

export function hasAssumedRoleToken() {
    return Boolean(activeAssumedRoleToken);
}

/**
 * App.jsx のセッション 423 ソフトロック / 401 サイレントリフレッシュ / 403 特権失効 /
 * X-Assumed-Role-Status ヘッダー検知ハンドラを登録する（1箇所のみ）。
 * ハンドラにも固定済みの `nativeFetch` のみを渡し、`window.fetch` は経由しない。
 */
export function registerPrivilegedResponseHandler(handler) {
    responseInterceptor = typeof handler === 'function' ? handler : null;
    return () => {
        if (responseInterceptor === handler) {
            responseInterceptor = null;
        }
    };
}

/**
 * 同一オリジン `/api/*` へのリクエストに限り、保持中の `x-assumed-role-token` を明示付与して
 * モジュール初期化時に固定した `nativeFetch` を直接呼び出す。
 */
export async function privilegedFetch(input, init = {}) {
    if (typeof input !== 'string' || !input.startsWith('/api/') || input.startsWith('//')) {
        throw new Error('ZTA Security Error: privilegedFetch accepts only relative /api/* endpoints.');
    }
    if (!nativeFetch) {
        throw new Error('ZTA Security Error: nativeFetch is unavailable in this environment.');
    }

    const headers = new Headers(init?.headers || {});
    if (activeAssumedRoleToken && !headers.has('x-assumed-role-token')) {
        headers.set('x-assumed-role-token', activeAssumedRoleToken);
    }

    const nextInit = {
        ...init,
        credentials: init?.credentials || 'include',
        headers
    };

    const reqStartedAt = Date.now();
    const response = await nativeFetch(input, nextInit);

    // 防御的クリア: ソフトロック (423) またはサーバーからの特権期限切れ/失効ヘッダーを受信したら
    // 即座にインメモリ特権トークンを破棄し、後続リクエストへの再送を遮断する
    const roleStatus = response.headers?.get?.('x-assumed-role-status')?.toLowerCase();
    if (response.status === 423 || roleStatus === 'expired' || roleStatus === 'revoked') {
        activeAssumedRoleToken = null;
    }

    if (responseInterceptor) {
        return responseInterceptor(input, nextInit, response, nativeFetch, reqStartedAt);
    }
    return response;
}
