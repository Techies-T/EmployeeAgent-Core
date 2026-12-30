import React, { useEffect, useRef, useState, useMemo } from 'react';
import { attachSameOriginIframeActivity, notifyIframeUserActivity } from '../utils/iframeActivity';

const ExternalWidget = ({ url, title = "External Widget", widgetId = "unknown" }) => {
    const iframeRef = useRef(null);
    const cleanupIframeActivityRef = useRef(null);
    const [isLoading, setIsLoading] = useState(true);
    const [error, setError] = useState(null);
    const [agentToken, setAgentToken] = useState(null);

    const { trustedOrigin, isCrossOrigin } = useMemo(() => {
        try {
            const parsed = new URL(url, window.location.origin);
            return {
                trustedOrigin: parsed.origin,
                isCrossOrigin: parsed.origin !== 'null' && parsed.origin !== window.location.origin
            };
        } catch {
            return { trustedOrigin: null, isCrossOrigin: false };
        }
    }, [url]);

    // ZTA: Perform Token Exchange for A2A Auth
    useEffect(() => {
        const fetchAgentToken = async () => {
            try {
                const res = await fetch('/api/auth/token-exchange', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
                        audience: widgetId
                    })
                });
                
                if (res.status === 423) {
                    return;
                }
                if (!res.ok) {
                    if (res.status === 403) {
                        throw new Error(`Access Denied: You do not have permission to access ${title}.`);
                    }
                    throw new Error("Failed to obtain agent authentication token.");
                }
                
                const data = await res.json();
                setAgentToken(data.access_token);
            } catch (err) {
                console.error("Token Exchange Error:", err);
                setError(err.message);
                setIsLoading(false);
            }
        };

        if (widgetId && widgetId !== 'unknown') {
            fetchAgentToken();
        } else {
            // For generic widgets without explicit ZTA tracking (should be avoided in production)
            console.warn("ExternalWidget loaded without explicit widgetId for ZTA.");
        }
    }, [widgetId, title]);

    useEffect(() => {
        // sandbox="allow-scripts allow-forms"（allow-same-origin なし）の不透明オリジンおよび指定オリジンに対応し、event.source 一致を強制
        const handleMessage = async (event) => {
            const expectedWin = iframeRef.current?.contentWindow;
            if (!expectedWin || event.source !== expectedWin || !trustedOrigin) {
                return;
            }
            if (event.origin !== 'null' && event.origin !== trustedOrigin) {
                return;
            }

            const data = event.data;
            if (!data || typeof data !== 'object' || !data.type) return;

            if (data.type === 'EA_USER_ACTIVITY') {
                notifyIframeUserActivity(`external-widget:${widgetId}`);
                return;
            }

            // ZTA トークンの自動更新（サイレントリフレッシュ）要求の処理
            if (data.type === 'REQUEST_A2A_TOKEN') {
                try {
                    const res = await fetch('/api/auth/token-exchange', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
                            audience: widgetId
                        })
                    });

                    if (res.status === 423) {
                        return;
                    }
                    if (!res.ok) {
                        throw new Error("Failed to re-obtain agent authentication token during silent refresh.");
                    }

                    const tokenData = await res.json();
                    const newToken = tokenData.access_token;

                    setAgentToken(newToken);

                    if (iframeRef.current && iframeRef.current.contentWindow && trustedOrigin) {
                        iframeRef.current.contentWindow.postMessage({
                            type: 'ZTA_AUTH_TOKEN',
                            payload: { token: newToken }
                        }, trustedOrigin);
                    }
                } catch (refreshErr) {
                    console.error("[Host] Token silent refresh exchange error:", refreshErr);
                }
            }

            if (data.source === 'demo-skill' && data.type === 'AI_REQUEST') {
                try {
                    const response = await fetch('/api/gemini', {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json'
                        },
                        body: JSON.stringify({
                            message: data.payload?.prompt || '',
                            history: [],
                            config: { mode: 'normal', grounding: false }
                        })
                    });

                    const result = await response.json();

                    if (result.jobId) {
                        const pollInterval = setInterval(async () => {
                            try {
                                const jobRes = await fetch(`/api/gemini/job/${result.jobId}`);
                                const jobData = await jobRes.json();
                                if (jobData.state === 'completed') {
                                    clearInterval(pollInterval);
                                    if (iframeRef.current && iframeRef.current.contentWindow && trustedOrigin) {
                                        iframeRef.current.contentWindow.postMessage({
                                            type: 'AI_RESPONSE',
                                            payload: { result: jobData.reply }
                                        }, trustedOrigin);
                                    }
                                } else if (jobData.state === 'failed') {
                                    clearInterval(pollInterval);
                                    if (iframeRef.current && iframeRef.current.contentWindow && trustedOrigin) {
                                        iframeRef.current.contentWindow.postMessage({
                                            type: 'AI_RESPONSE',
                                            payload: { error: jobData.error || 'Job failed' }
                                        }, trustedOrigin);
                                    }
                                }
                            } catch (e) {
                                clearInterval(pollInterval);
                                console.error("Job polling error", e);
                            }
                        }, 2000);
                    } else if (result.reply) {
                        if (iframeRef.current && iframeRef.current.contentWindow && trustedOrigin) {
                            iframeRef.current.contentWindow.postMessage({
                                type: 'AI_RESPONSE',
                                payload: { result: result.reply }
                            }, trustedOrigin);
                        }
                    }

                } catch (err) {
                    console.error("[Host] AI request failed", err);
                    if (iframeRef.current && iframeRef.current.contentWindow && trustedOrigin) {
                        iframeRef.current.contentWindow.postMessage({
                            type: 'AI_RESPONSE',
                            payload: { error: err.message }
                        }, trustedOrigin);
                    }
                }
            }
        };

        window.addEventListener('message', handleMessage);
        return () => window.removeEventListener('message', handleMessage);
    }, [widgetId, trustedOrigin]);

    useEffect(() => {
        return () => {
            cleanupIframeActivityRef.current?.();
            cleanupIframeActivityRef.current = null;
        };
    }, []);

    const handleIframeLoad = () => {
        setIsLoading(false);
        cleanupIframeActivityRef.current?.();
        cleanupIframeActivityRef.current = attachSameOriginIframeActivity(
            iframeRef.current,
            `external-widget:${widgetId}`
        );
        // Send the agent token only to verified cross-origin targetOrigin (never '*')
        if (iframeRef.current && iframeRef.current.contentWindow && agentToken && isCrossOrigin && trustedOrigin) {
            iframeRef.current.contentWindow.postMessage({
                type: 'ZTA_AUTH_TOKEN',
                payload: { token: agentToken }
            }, trustedOrigin);
        }
    };

    const handleIframeError = () => {
        setIsLoading(false);
        setError("Failed to load widget.");
    };

    return (
        <div className="w-full h-full flex flex-col bg-white dark:bg-gray-900 relative">
            {isLoading && (
                <div className="absolute inset-0 flex items-center justify-center bg-white/50 dark:bg-gray-900/50 z-10 backdrop-blur-sm">
                    <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-500"></div>
                </div>
            )}
            {error ? (
                <div className="flex-1 flex items-center justify-center text-red-500 p-4 text-center">
                    {error}
                </div>
            ) : (
                <iframe
                    ref={iframeRef}
                    src={url}
                    title={title}
                    className="w-full h-full border-0"
                    sandbox="allow-scripts allow-forms"
                    referrerPolicy="no-referrer"
                    onLoad={handleIframeLoad}
                    onError={handleIframeError}
                />
            )}
        </div>
    );
};

export default ExternalWidget;
