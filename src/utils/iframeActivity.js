/**
 * iframe 内のユーザー操作を親ウィンドウの無操作タイマーへ伝播するユーティリティ
 *
 * - 同一オリジン iframe には contentDocument へ軽量な passive イベントリスナーを登録（try/catch でクロスオリジン安全）
 * - サンドボックス iframe（allow-scripts のみ）には IFRAME_ACTIVITY_BRIDGE_SNIPPET を注入し、
 *   スロットル済み postMessage({ type: 'EA_USER_ACTIVITY' }, '*') を送信させる
 * - 2秒スロットリング＋3px未満の微小 mousemove ジッター除外で負荷を最小化
 */

const ACTIVITY_THROTTLE_MS = 2000;
const ACTIVITY_EVENTS = ['mousemove', 'mousedown', 'keydown', 'touchstart', 'wheel', 'click'];

let lastForwardedAt = 0;

/**
 * 検証済み iframe メッセージや LiveConcierge 発話等のアクティビティを App.jsx へ通知する（2秒スロットル）
 */
export function notifyIframeUserActivity(source = 'iframe') {
    if (typeof window === 'undefined') return;
    const now = Date.now();
    if (now - lastForwardedAt < ACTIVITY_THROTTLE_MS) return;
    lastForwardedAt = now;
    try {
        window.postMessage({ type: 'EA_USER_ACTIVITY', source }, window.location.origin);
    } catch {
        // ignore
    }
}

/**
 * 同一オリジン iframe の contentDocument へ軽量活動リスナーを登録する。
 * クロスオリジンまたは sandbox="allow-scripts"（allow-same-origin なし）では SecurityError を安全に握りつぶす。
 * @returns {() => void} クリーンアップ関数
 */
export function attachSameOriginIframeActivity(iframeEl, source = 'iframe-same-origin') {
    if (!iframeEl || typeof window === 'undefined') return () => {};
    let doc = null;
    try {
        doc = iframeEl.contentDocument || iframeEl.contentWindow?.document || null;
        if (!doc || typeof doc.addEventListener !== 'function') return () => {};
    } catch {
        // クロスオリジン / 不透明オリジン iframe は postMessage 経路に委譲
        return () => {};
    }

    const lastMousePos = { x: null, y: null };
    let lastLocalNotify = 0;

    const handleDocActivity = (evt) => {
        if (evt?.type === 'mousemove') {
            if (lastMousePos.x === null && lastMousePos.y === null) {
                lastMousePos.x = evt.clientX;
                lastMousePos.y = evt.clientY;
                return;
            }
            if (Math.abs(evt.clientX - lastMousePos.x) < 3 && Math.abs(evt.clientY - lastMousePos.y) < 3) {
                return;
            }
            lastMousePos.x = evt.clientX;
            lastMousePos.y = evt.clientY;
        }
        const now = Date.now();
        if (now - lastLocalNotify < ACTIVITY_THROTTLE_MS) return;
        lastLocalNotify = now;
        notifyIframeUserActivity(source);
    };

    try {
        ACTIVITY_EVENTS.forEach((evt) => {
            doc.addEventListener(evt, handleDocActivity, { passive: true, capture: true });
        });
    } catch {
        return () => {};
    }

    return () => {
        try {
            ACTIVITY_EVENTS.forEach((evt) => {
                doc.removeEventListener(evt, handleDocActivity, { capture: true });
            });
        } catch {
            // iframe が別オリジンへ遷移済み・破棄済みの場合を安全に無視
        }
    };
}

/**
 * サンドボックス iframe（/sandbox-preview-frame 等）の <script> 内に注入する
 * スロットル済み EA_USER_ACTIVITY 通知スニペット（<script> タグは呼び出し側で付与）
 */
export const IFRAME_ACTIVITY_BRIDGE_SNIPPET = `
(function(){
    var lastSent=0,lx=null,ly=null;
    function ping(e){
        if(e&&e.type==='mousemove'){
            if(lx===null&&ly===null){lx=e.clientX;ly=e.clientY;return;}
            if(Math.abs(e.clientX-lx)<3&&Math.abs(e.clientY-ly)<3)return;
            lx=e.clientX;ly=e.clientY;
        }
        var now=Date.now();
        if(now-lastSent<2000)return;
        lastSent=now;
        try{if(window.parent&&window.parent!==window){window.parent.postMessage({type:'EA_USER_ACTIVITY'},'*');}}catch(_){}
    }
    ['mousemove','mousedown','keydown','touchstart','wheel','click'].forEach(function(ev){
        document.addEventListener(ev,ping,{passive:true,capture:true});
    });
})();
`;
