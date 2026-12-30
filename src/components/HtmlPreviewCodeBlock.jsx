import React, { useState, useRef, useEffect } from 'react';
import {
    attachSameOriginIframeActivity,
    notifyIframeUserActivity,
    IFRAME_ACTIVITY_BRIDGE_SNIPPET
} from '../utils/iframeActivity';

// Generative UI: HTML Live Preview Component
const HtmlPreviewCodeBlock = ({ code, onSaveToKnowledge, onOpen }) => {
    const [viewMode, setViewMode] = useState('code'); // C-4: デフォルトはコード表示とし、明示クリック時のみ隔離サンドボックスで描画
    const [isExpanded, setIsExpanded] = useState(false);
    const [iframeHeight, setIframeHeight] = useState(520);
    const iframeRef = useRef(null);
    const cleanupIframeActivityRef = useRef(null);
    const latestHtmlRef = useRef('');

    useEffect(() => {
        return () => {
            cleanupIframeActivityRef.current?.();
            cleanupIframeActivityRef.current = null;
        };
    }, []);

    const postHtmlToSandbox = React.useCallback(() => {
        if (iframeRef.current?.contentWindow && latestHtmlRef.current) {
            iframeRef.current.contentWindow.postMessage(
                { type: 'EA_SANDBOX_RENDER', html: latestHtmlRef.current },
                '*'
            );
        }
    }, []);

    // m-9 & R-1b: 専用エンドポイント /sandbox-preview-frame (sandbox="allow-scripts") からの READY / 高さ通知のみを event.source 一致で受理
    useEffect(() => {
        if (viewMode !== 'preview') return undefined;
        const handleResizeMsg = (event) => {
            if (!iframeRef.current || event.source !== iframeRef.current.contentWindow) return;
            if (event.data && event.data.type === 'EA_USER_ACTIVITY') {
                notifyIframeUserActivity('html-preview');
                return;
            }
            if (event.data && event.data.type === 'EA_SANDBOX_READY') {
                postHtmlToSandbox();
                return;
            }
            if (event.data && event.data.type === 'EA_GENUI_RESIZE') {
                const rawH = Number(event.data.height);
                if (Number.isFinite(rawH) && rawH > 0) {
                    setIframeHeight(Math.max(360, Math.min(Math.round(rawH) + 24, 1200)));
                }
            }
        };
        window.addEventListener('message', handleResizeMsg);
        return () => window.removeEventListener('message', handleResizeMsg);
    }, [viewMode, postHtmlToSandbox]);

    // M-a / C-4: blob: text/html の window.open は同一オリジン・サンドボックスなしで実行されるため完全廃止し、
    // 安全なファイルダウンロード（ローカル保存）へ変更
    const downloadHtmlSafely = () => {
        const blob = new Blob([code || ''], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = url;
        anchor.download = `genui-widget-${Date.now()}.html`;
        anchor.rel = 'noopener noreferrer';
        document.body.appendChild(anchor);
        anchor.click();
        document.body.removeChild(anchor);
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    };

    const openInBrowserWindow = () => {
        if (onOpen) {
            const windowId = `analytics-dashboard-${Date.now()}`;
            let title = 'AI Analytics ダッシュボード';
            const titleMatch = code.match(/<title>([^<]+)<\/title>/i) || code.match(/<h[12][^>]*>([^<]+)<\/h[12]>/i);
            if (titleMatch && titleMatch[1]) {
                title = titleMatch[1].replace(/<[^>]+>/g, '').trim();
            }
            onOpen(windowId, 'browser', title, { liveContent: code });
        } else {
            downloadHtmlSafely();
        }
    };

    // R-1b: 専用サンドボックスフレーム (/sandbox-preview-frame) 用に未完結スクリプト補完および再描画・高さ通知ブリッジを注入
    const preparedCode = React.useMemo(() => {
        if (!code) return '';
        let sanitized = code;
        const scriptOpenCount = (sanitized.match(/<script\b[^>]*>/gi) || []).length;
        const scriptCloseCount = (sanitized.match(/<\/script>/gi) || []).length;
        if (scriptOpenCount > scriptCloseCount) {
            sanitized += '\n;/* unclosed block auto-recovery */\n</script></body></html>';
        }

        const headSafetyScript = `
<script>
window.addEventListener('message', function(e) {
    if (e.source === window.parent && e.data && e.data.type === 'EA_SANDBOX_RENDER' && typeof e.data.html === 'string') {
        document.open();
        document.write(e.data.html);
        document.close();
    }
});
window.onerror = function(msg, url, line, col, error) {
    console.warn("GenUI Widget script error intercepted:", msg);
    // スクリプトエラーでタブ切り替え等が停止した場合に備え、デフォルトで最初のタブコンテンツを表示
    setTimeout(function() {
        var panels = document.querySelectorAll('[id^="content-"], [id^="tab-content-"]');
        if (panels.length > 0) {
            var anyVisible = false;
            panels.forEach(function(p) {
                if (!p.classList.contains('hidden') && p.style.display !== 'none') anyVisible = true;
            });
            if (!anyVisible && panels[0]) {
                panels[0].classList.remove('hidden');
                panels[0].style.display = 'block';
            }
        }
    }, 150);
    return false;
};
(function() {
    function fireReady() {
        try {
            window.dispatchEvent(new Event('DOMContentLoaded'));
            window.dispatchEvent(new Event('load'));
            var h = Math.max(
                document.body ? document.body.scrollHeight : 0,
                document.documentElement ? document.documentElement.scrollHeight : 0
            );
            if (h > 0 && window.parent && window.parent !== window) {
                window.parent.postMessage({ type: 'EA_GENUI_RESIZE', height: h }, '*');
            }
        } catch (_) {}
    }
    if (document.readyState === 'complete' || document.readyState === 'interactive') {
        setTimeout(fireReady, 50);
        setTimeout(fireReady, 300);
    } else {
        document.addEventListener('DOMContentLoaded', () => setTimeout(fireReady, 50));
        window.addEventListener('load', () => setTimeout(fireReady, 50));
    }
})();
${IFRAME_ACTIVITY_BRIDGE_SNIPPET}
</script>
`;
        if (sanitized.includes('<head>')) {
            return sanitized.replace('<head>', `<head>${headSafetyScript}`);
        }
        if (sanitized.includes('</body>')) {
            return sanitized.replace('</body>', `${headSafetyScript}</body>`);
        }
        return headSafetyScript + sanitized;
    }, [code]);

    useEffect(() => {
        latestHtmlRef.current = preparedCode || '';
        if (viewMode === 'preview' && preparedCode) {
            postHtmlToSandbox();
        }
    }, [preparedCode, viewMode, postHtmlToSandbox]);

    return (
        <div className={`my-4 border border-gray-200 dark:border-gray-800 rounded-xl overflow-hidden shadow-sm bg-white dark:bg-[#1a1a1a] not-prose transition-all ${isExpanded ? 'ring-2 ring-indigo-400' : ''}`}>
            <div className="bg-gray-100/90 dark:bg-[#252526] backdrop-blur px-3 py-2 border-b border-gray-200 dark:border-gray-800 flex items-center justify-between text-xs">
                <div className="flex items-center gap-2">
                    <span className="text-base">⚡</span>
                    <span className="font-semibold text-gray-700 dark:text-gray-200">Generative UI Widget</span>
                    <span className="text-[10px] bg-indigo-50 dark:bg-indigo-950/50 text-indigo-600 dark:text-indigo-400 px-2 py-0.5 rounded border border-indigo-100 dark:border-indigo-800/40 font-medium">Interactive Preview</span>
                </div>
                <div className="flex items-center gap-2">
                    {onSaveToKnowledge && (
                        <button
                            type="button"
                            onClick={() => onSaveToKnowledge(code)}
                            className="px-2.5 py-1 rounded-md bg-indigo-50 hover:bg-indigo-100 dark:bg-indigo-900/40 dark:hover:bg-indigo-900/60 text-indigo-700 dark:text-indigo-300 text-xs font-semibold transition-colors border border-indigo-200 dark:border-indigo-700/50 flex items-center gap-1.5 shadow-xs"
                            title="このダッシュボードをナレッジベースに保存してチームで共有"
                        >
                            <span>📚</span>
                            <span>ナレッジに保存</span>
                        </button>
                    )}
                    <button
                        type="button"
                        onClick={() => setIsExpanded(!isExpanded)}
                        className="px-2 py-1 rounded-md text-gray-600 dark:text-gray-300 hover:text-indigo-600 dark:hover:text-indigo-400 hover:bg-white dark:hover:bg-gray-800 text-xs font-medium transition-colors border border-transparent hover:border-gray-200 dark:hover:border-gray-700"
                        title={isExpanded ? "通常サイズに戻す" : "ウィジェットを縦に拡大表示"}
                    >
                        {isExpanded ? "縮小" : "拡大"}
                    </button>
                    {onOpen && (
                        <button
                            type="button"
                            onClick={() => {
                                const titleMatch = code.match(/<title>([^<]+)<\/title>/i) || code.match(/<h[12][^>]*>([^<]+)<\/h[12]>/i);
                                const title = (titleMatch && titleMatch[1]) ? titleMatch[1].replace(/<[^>]+>/g, '').trim() : 'AI Analytics ダッシュボード';
                                onOpen('live-concierge', 'live-concierge', 'Live Concierge', {
                                    initialKnowledgeTitle: title,
                                    initialRawHtml: code,
                                    triggerTs: Date.now()
                                });
                            }}
                            className="px-2.5 py-1 rounded-md bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold transition-colors flex items-center gap-1.5 shadow-xs"
                            title="Live Concierge を起動し、この HTML/SVG ダッシュボードを画面表示しながら音声解説を聞く"
                        >
                            <span>🎙️</span>
                            <span>Live解説</span>
                        </button>
                    )}
                    {onOpen && (
                        <button
                            type="button"
                            onClick={openInBrowserWindow}
                            className="px-2.5 py-1 rounded-md bg-emerald-50 hover:bg-emerald-100 dark:bg-emerald-950/40 dark:hover:bg-emerald-900/60 text-emerald-700 dark:text-emerald-300 text-xs font-semibold transition-colors border border-emerald-200 dark:border-emerald-800/50 flex items-center gap-1.5 shadow-xs"
                            title="Employee Agent デスクトップ内のBrowserウィンドウとして開く（リサイズ・スクロール対応）"
                        >
                            <span>🖥️</span>
                            <span>デスクトップで開く</span>
                        </button>
                    )}
                    <button
                        type="button"
                        onClick={downloadHtmlSafely}
                        className="px-2 py-1 rounded-md text-gray-600 dark:text-gray-300 hover:text-indigo-600 dark:hover:text-indigo-400 hover:bg-white dark:hover:bg-gray-800 text-xs font-medium transition-colors border border-transparent hover:border-gray-200 dark:hover:border-gray-700"
                        title="HTMLファイルとして安全にダウンロード（同一オリジン実行防止）"
                    >
                        HTML保存
                    </button>
                    <div className="flex bg-gray-200 dark:bg-gray-800 p-0.5 rounded-lg text-xs">
                        <button
                            type="button"
                            onClick={() => setViewMode('preview')}
                            className={`px-3 py-1 rounded-md transition-all font-medium ${viewMode === 'preview' ? 'bg-white dark:bg-gray-700 text-indigo-600 dark:text-indigo-300 shadow-sm' : 'text-gray-600 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white'}`}
                        >
                            プレビュー
                        </button>
                        <button
                            type="button"
                            onClick={() => setViewMode('code')}
                            className={`px-3 py-1 rounded-md transition-all font-medium ${viewMode === 'code' ? 'bg-white dark:bg-gray-700 text-indigo-600 dark:text-indigo-300 shadow-sm' : 'text-gray-600 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white'}`}
                        >
                            HTMLコード
                        </button>
                    </div>
                </div>
            </div>
            {viewMode === 'preview' ? (
                <div className="w-full bg-slate-900/5 p-2 overflow-auto">
                    <iframe
                        ref={iframeRef}
                        src="/sandbox-preview-frame"
                        onLoad={() => {
                            postHtmlToSandbox();
                            cleanupIframeActivityRef.current?.();
                            cleanupIframeActivityRef.current = attachSameOriginIframeActivity(
                                iframeRef.current,
                                'html-preview'
                            );
                        }}
                        style={!isExpanded ? { height: `${iframeHeight}px` } : undefined}
                        className={`w-full rounded-lg border border-gray-200 dark:border-gray-800 bg-white transition-all ${isExpanded ? 'h-[800px]' : 'min-h-[500px]'}`}
                        sandbox="allow-scripts"
                        referrerPolicy="no-referrer"
                        title="GenUI Preview"
                    />
                </div>
            ) : (
                <pre className="p-4 bg-gray-900 text-gray-100 text-xs overflow-x-auto m-0">
                    <code>{code}</code>
                </pre>
            )}
        </div>
    );
};

export default React.memo(HtmlPreviewCodeBlock);
