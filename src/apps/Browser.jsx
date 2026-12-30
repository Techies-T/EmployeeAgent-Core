import React, { useState, useRef, useEffect } from 'react';
import {
    attachSameOriginIframeActivity,
    notifyIframeUserActivity,
    IFRAME_ACTIVITY_BRIDGE_SNIPPET
} from '../utils/iframeActivity';

const Browser = ({ initialUrl, driveFileId, liveContent }) => {
    const [url, setUrl] = useState('');
    const [src, setSrc] = useState(null);
    const [sandboxHtml, setSandboxHtml] = useState('');
    const [loading, setLoading] = useState(false);
    const iframeRef = useRef(null);
    const cleanupIframeActivityRef = useRef(null);
    const latestSandboxHtmlRef = useRef('');

    useEffect(() => {
        return () => {
            cleanupIframeActivityRef.current?.();
            cleanupIframeActivityRef.current = null;
        };
    }, []);

    const postSandboxHtml = React.useCallback(() => {
        if (iframeRef.current?.contentWindow && latestSandboxHtmlRef.current) {
            const bridge = `<script>window.addEventListener('message',function(e){if(e.source===window.parent&&e.data&&e.data.type==='EA_SANDBOX_RENDER'&&typeof e.data.html==='string'){document.open();document.write(e.data.html);document.close();}});${IFRAME_ACTIVITY_BRIDGE_SNIPPET}</script>`;
            const htmlPayload = latestSandboxHtmlRef.current.includes('<head>')
                ? latestSandboxHtmlRef.current.replace('<head>', `<head>${bridge}`)
                : `${bridge}${latestSandboxHtmlRef.current}`;
            iframeRef.current.contentWindow.postMessage(
                { type: 'EA_SANDBOX_RENDER', html: htmlPayload },
                '*'
            );
        }
    }, []);

    useEffect(() => {
        latestSandboxHtmlRef.current = sandboxHtml || '';
        if (sandboxHtml) {
            postSandboxHtml();
        }
    }, [sandboxHtml, postSandboxHtml]);

    useEffect(() => {
        const handleMsg = (event) => {
            if (!iframeRef.current || event.source !== iframeRef.current.contentWindow) return;
            if (event.data && event.data.type === 'EA_USER_ACTIVITY') {
                // サンドボックスプレビュー（内部ブリッジ注入済み）または同一オリジン表示時のみ受理し、任意外部 URL からの偽装延長を遮断
                if (Boolean(latestSandboxHtmlRef.current) || event.origin === window.location.origin) {
                    notifyIframeUserActivity('browser');
                }
                return;
            }
            if (event.data && event.data.type === 'EA_SANDBOX_READY') {
                postSandboxHtml();
            }
        };
        window.addEventListener('message', handleMsg);
        return () => window.removeEventListener('message', handleMsg);
    }, [postSandboxHtml]);

    useEffect(() => {
        if (liveContent) {
            setSandboxHtml(liveContent);
            setSrc(null);
            if (!url) setUrl('Live Preview');
            return;
        }
        if (driveFileId) {
            setLoading(true);
            fetch(`/api/drive/read?fileId=${driveFileId}`)
                .then(res => res.json())
                .then(data => {
                    if (data.content) {
                        setSandboxHtml(data.content);
                        setSrc(null);
                        setUrl(data.name || 'Google Drive File');
                    } else {
                        setSandboxHtml(`<h1>Error reading file</h1><p>${data.error || 'Unknown error'}</p>`);
                    }
                })
                .catch(err => {
                    setSandboxHtml(`<h1>Error</h1><p>${err.message}</p>`);
                })
                .finally(() => setLoading(false));
        } else if (initialUrl) {
            setUrl(initialUrl);
            if (initialUrl.startsWith('/') || initialUrl.match(/^[a-zA-Z]:\\/)) {
                fetch(`/api/fs/read?path=${encodeURIComponent(initialUrl)}`)
                    .then(res => res.json())
                    .then(data => {
                        if (data.content) {
                            setSandboxHtml(data.content);
                            setSrc(null);
                        }
                    })
                    .catch(console.error);
            } else {
                setSrc(initialUrl.startsWith('http') ? initialUrl : 'https://' + initialUrl);
                setSandboxHtml('');
            }
        }
    }, [initialUrl, driveFileId, liveContent]);

    const handleNavigate = async (e) => {
        e?.preventDefault();
        setLoading(true);
        setSandboxHtml('');

        let targetUrl = url;

        // Check if it's a local file path
        if (targetUrl.startsWith('/') || targetUrl.match(/^[a-zA-Z]:\\/)) {
            try {
                const res = await fetch(`/api/fs/read?path=${encodeURIComponent(targetUrl)}`);
                if (res.ok) {
                    const data = await res.json();
                    setSandboxHtml(data.content || '');
                    setSrc(null);
                } else {
                    setSandboxHtml(`<h1>Error reading file</h1><p>Status: ${res.status}</p>`);
                    setSrc(null);
                }
            } catch (err) {
                setSandboxHtml(`<h1>Error</h1><p>${err.message}</p>`);
                setSrc(null);
            }
        } else {
            // Assume web URL
            if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
                targetUrl = 'https://' + targetUrl;
            }
            setSrc(targetUrl);
        }
        setLoading(false);
    };

    const handleKeyDown = (e) => {
        if (e.key === 'Enter' && !e.nativeEvent.isComposing && e.keyCode !== 229) {
            handleNavigate();
        }
    };

    return (
        <div style={{ display: 'flex', flexDirection: 'column', height: '100%', backgroundColor: '#f0f0f0' }}>
            {/* Toolbar */}
            <div style={{
                display: 'flex',
                alignItems: 'center',
                padding: '8px',
                backgroundColor: '#e0e0e0',
                borderBottom: '1px solid #ccc',
                gap: '8px'
            }}>
                <div style={{ display: 'flex', gap: '4px' }}>
                    <button style={navBtnStyle}>{'<'}</button>
                    <button style={navBtnStyle}>{'>'}</button>
                </div>
                <input
                    type="text"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    onKeyDown={handleKeyDown}
                    style={{
                        flex: 1,
                        padding: '6px 12px',
                        borderRadius: '20px',
                        border: '1px solid #ccc',
                        outline: 'none',
                        fontSize: '14px'
                    }}
                    placeholder="Enter URL or file path"
                />
                <button onClick={handleNavigate} style={{
                    background: 'none',
                    border: 'none',
                    cursor: 'pointer',
                    fontSize: '16px'
                }} title="Reload">
                    🔄
                </button>
                <button onClick={() => window.open(url.startsWith('http') ? url : 'https://' + url, '_blank')} style={{
                    background: 'none',
                    border: 'none',
                    cursor: 'pointer',
                    fontSize: '16px'
                }} title="Open in New Tab">
                    ↗️
                </button>
            </div>

            {/* Content */}
            <div style={{ flex: 1, position: 'relative', backgroundColor: 'white', overflow: 'hidden' }}>
                {loading && (
                    <div style={{
                        position: 'absolute',
                        top: 0, left: 0, right: 0, bottom: 0,
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        backgroundColor: 'rgba(255,255,255,0.8)',
                        zIndex: 10
                    }}>
                        Loading...
                    </div>
                )}
                <iframe
                    ref={iframeRef}
                    src={sandboxHtml ? '/sandbox-preview-frame' : src}
                    onLoad={() => {
                        if (sandboxHtml) {
                            postSandboxHtml();
                        }
                        cleanupIframeActivityRef.current?.();
                        cleanupIframeActivityRef.current = attachSameOriginIframeActivity(
                            iframeRef.current,
                            'browser'
                        );
                    }}
                    style={{ width: '100%', height: '100%', border: 'none', display: 'block' }}
                    title="Browser"
                    sandbox={sandboxHtml ? 'allow-scripts' : 'allow-scripts allow-forms allow-popups'}
                    referrerPolicy="no-referrer"
                    allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share"
                />
            </div>
        </div>
    );
};

const navBtnStyle = {
    background: 'none',
    border: 'none',
    fontSize: '18px',
    color: '#555',
    cursor: 'pointer',
    padding: '0 4px'
};

class ErrorBoundary extends React.Component {
    constructor(props) {
        super(props);
        this.state = { hasError: false, error: null };
    }

    static getDerivedStateFromError(error) {
        return { hasError: true, error };
    }

    componentDidCatch(error, errorInfo) {
        console.error("Browser Error:", error, errorInfo);
    }

    render() {
        if (this.state.hasError) {
            return (
                <div style={{ padding: 20, color: 'red' }}>
                    <h3>Something went wrong in the Browser widget.</h3>
                    <pre>{this.state.error?.toString()}</pre>
                </div>
            );
        }

        return this.props.children;
    }
}

export default (props) => (
    <ErrorBoundary>
        <Browser {...props} />
    </ErrorBoundary>
);
