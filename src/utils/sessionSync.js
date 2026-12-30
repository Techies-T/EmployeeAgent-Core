/**
 * マルチタブ セッション活動・ロック状態同期ユーティリティ
 *
 * - Primary: BroadcastChannel('ea_session_activity')
 * - Fallback: localStorage + window 'storage' イベント
 * - 操作時刻（スロットル同期）・ソフトロック・ロック解除・強制ログアウト・設定変更を全タブ間で同期し、
 *   別タブ作業中の裏タブ誤ロックを防止する。
 */

const CHANNEL_NAME = 'ea_session_activity';
const STORAGE_KEY = 'ea_session_activity_sync';
const ACTIVITY_BROADCAST_THROTTLE_MS = 2500;

const TAB_ID =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `tab-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;

let sharedChannel = null;
let lastActivityBroadcastAt = 0;

function getChannel() {
    if (typeof window === 'undefined' || typeof BroadcastChannel === 'undefined') {
        return null;
    }
    if (!sharedChannel) {
        try {
            sharedChannel = new BroadcastChannel(CHANNEL_NAME);
        } catch {
            sharedChannel = null;
        }
    }
    return sharedChannel;
}

/**
 * 他タブへセッションイベントを配信する。
 * @param {object} event { type: 'activity' | 'soft_lock' | 'unlocked' | 'force_logout' | 'config_updated', ... }
 */
export function broadcastSessionEvent(event) {
    if (!event || typeof event !== 'object' || typeof window === 'undefined') return;

    const now = Date.now();
    if (event.type === 'activity') {
        if (now - lastActivityBroadcastAt < ACTIVITY_BROADCAST_THROTTLE_MS) return;
        lastActivityBroadcastAt = now;
    }

    const payload = {
        ...event,
        tabId: TAB_ID,
        timestamp: event.timestamp || now
    };

    const ch = getChannel();
    if (ch) {
        try {
            ch.postMessage(payload);
            return;
        } catch {
            // BroadcastChannel 失敗時は localStorage フォールバックへ
        }
    }

    try {
        window.localStorage.setItem(STORAGE_KEY, JSON.stringify({ ...payload, _nonce: Math.random() }));
    } catch {
        // Private browsing / quota errors are safely ignored
    }
}

/**
 * 他タブからのセッションイベントを購読する。
 * @param {(event: object) => void} handler
 * @returns {() => void} unsubscribe
 */
export function subscribeSessionEvents(handler) {
    if (typeof window === 'undefined' || typeof handler !== 'function') {
        return () => {};
    }

    const dispatchIfRemote = (msg) => {
        if (!msg || typeof msg !== 'object' || !msg.type) return;
        if (msg.tabId === TAB_ID) return;
        handler(msg);
    };

    let localChannel = null;
    const onChannelMessage = (evt) => {
        dispatchIfRemote(evt?.data);
    };

    if (typeof BroadcastChannel !== 'undefined') {
        try {
            localChannel = new BroadcastChannel(CHANNEL_NAME);
            localChannel.addEventListener('message', onChannelMessage);
        } catch {
            localChannel = null;
        }
    }

    const onStorage = (evt) => {
        if (evt.key !== STORAGE_KEY || !evt.newValue) return;
        try {
            const parsed = JSON.parse(evt.newValue);
            dispatchIfRemote(parsed);
        } catch {
            // ignore malformed JSON
        }
    };
    window.addEventListener('storage', onStorage);

    return () => {
        window.removeEventListener('storage', onStorage);
        if (localChannel) {
            try {
                localChannel.removeEventListener('message', onChannelMessage);
                localChannel.close();
            } catch {
                // ignore
            }
        }
    };
}
