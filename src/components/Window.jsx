import React, { useRef, useState, useEffect } from 'react';
import Draggable from 'react-draggable';
import { Resizable } from 'react-resizable';

const Window = ({ id: _id, title, children, initialX, initialY, initialWidth, initialHeight, zIndex, onFocus, onClose, onMinimize, onUpdate, minimized }) => {
    const nodeRef = useRef(null);
    const [width, setWidth] = useState(initialWidth);
    const [height, setHeight] = useState(initialHeight);
    const [pos, setPos] = useState({ x: initialX, y: Math.max(28, initialY) });
    const [prevInitialBounds, setPrevInitialBounds] = useState({
        initialWidth,
        initialHeight,
        initialX,
        initialY
    });
    const [viewport, setViewport] = useState(() => ({
        width: typeof window !== 'undefined' ? window.innerWidth : 1280,
        height: typeof window !== 'undefined' ? window.innerHeight : 800
    }));
    const [isResizing, setIsResizing] = useState(false);
    const [isDragging, setIsDragging] = useState(false);
    const [isMaximized, setIsMaximized] = useState(false);
    const [preMaximizeState, setPreMaximizeState] = useState(null);

    // Sync clamped dimensions/position when parent adjusts for viewport size without remounting or effect cascades
    if (
        prevInitialBounds.initialWidth !== initialWidth ||
        prevInitialBounds.initialHeight !== initialHeight ||
        prevInitialBounds.initialX !== initialX ||
        prevInitialBounds.initialY !== initialY
    ) {
        const sizeChanged = prevInitialBounds.initialWidth !== initialWidth || prevInitialBounds.initialHeight !== initialHeight;
        const posChanged = prevInitialBounds.initialX !== initialX || prevInitialBounds.initialY !== initialY;
        setPrevInitialBounds({ initialWidth, initialHeight, initialX, initialY });
        if (sizeChanged && !isResizing && !isMaximized) {
            setWidth(initialWidth);
            setHeight(initialHeight);
        }
        if (posChanged && !isDragging && !isMaximized) {
            setPos({ x: initialX, y: Math.max(28, initialY) });
        }
    }

    // Track viewport resize so maximized windows stay fitted to window.innerWidth / window.innerHeight - 100
    useEffect(() => {
        if (typeof window === 'undefined') return undefined;
        const handleViewportResize = () => {
            const vw = window.innerWidth;
            const vh = window.innerHeight;
            setViewport({ width: vw, height: vh });
            if (isMaximized) {
                setWidth(vw);
                setHeight(Math.max(200, vh - 100));
            }
        };
        window.addEventListener('resize', handleViewportResize);
        return () => window.removeEventListener('resize', handleViewportResize);
    }, [isMaximized]);

    const onResize = (event, { size }) => {
        if (isMaximized) return;
        setWidth(size.width);
        setHeight(size.height);
    };

    const onResizeStop = (event, { size }) => {
        setIsResizing(false);
        if (isMaximized) return;
        if (onUpdate) {
            onUpdate(_id, { width: size.width, height: size.height });
        }
    };

    const onDrag = (e, data) => {
        if (isMaximized) return;
        setPos({ x: data.x, y: Math.max(28, data.y) });
    };

    const onDragStop = (e, data) => {
        setIsDragging(false);
        if (isMaximized) return;
        const clampedY = Math.max(28, data.y);
        setPos({ x: data.x, y: clampedY });
        if (onUpdate) {
            onUpdate(_id, { x: data.x, y: clampedY });
        }
    };

    const toggleMaximize = () => {
        if (isMaximized) {
            if (preMaximizeState) {
                setWidth(preMaximizeState.width);
                setHeight(preMaximizeState.height);
                if (preMaximizeState.pos) {
                    setPos(preMaximizeState.pos);
                }
            }
            setIsMaximized(false);
        } else {
            const vw = typeof window !== 'undefined' ? window.innerWidth : viewport.width;
            const vh = typeof window !== 'undefined' ? window.innerHeight : viewport.height;
            setPreMaximizeState({ width, height, pos });
            setViewport({ width: vw, height: vh });
            setWidth(vw);
            setHeight(Math.max(200, vh - 100)); // Minus menubar (30) and dock (70)
            setIsMaximized(true);
        }
    };

    const effectiveWidth = isMaximized ? viewport.width : width;
    const effectiveHeight = isMaximized ? Math.max(200, viewport.height - 100) : height;
    const effectivePosition = isMaximized ? { x: 0, y: 30 } : pos;

    const maxWinWidth = isMaximized
        ? Math.max(320, viewport.width)
        : Math.max(320, viewport.width - 16);
    const maxWinHeight = isMaximized
        ? Math.max(240, viewport.height - 100)
        : Math.max(240, viewport.height - 108);

    // Single unified React tree (<Draggable> -> <div ref={nodeRef}> -> <Resizable> -> <div> -> {children})
    // Preserves child DOM & plugin iframes across minimize / maximize / restore transitions without unmounting.
    return (
        <Draggable
            nodeRef={nodeRef}
            disabled={isMaximized}
            handle=".window-header"
            cancel=".no-drag"
            position={effectivePosition}
            bounds={isMaximized ? undefined : {
                top: 28,
                left: 0,
                right: Math.max(0, viewport.width - 100),
                bottom: Math.max(60, viewport.height - 60)
            }}
            enableUserSelectHack={false}
            onStart={() => {
                onFocus(_id);
                if (!isMaximized) {
                    setIsDragging(true);
                }
            }}
            onDrag={onDrag}
            onStop={onDragStop}
        >
            <div
                ref={nodeRef}
                id={_id}
                style={{
                    position: 'absolute',
                    top: 0,
                    left: 0,
                    zIndex: zIndex,
                    display: minimized ? 'none' : 'block',
                    pointerEvents: minimized ? 'none' : 'auto'
                }}
                onClick={() => onFocus(_id)}
            >
                <Resizable
                    width={effectiveWidth}
                    height={effectiveHeight}
                    onResize={isMaximized ? undefined : onResize}
                    onResizeStart={isMaximized ? undefined : () => setIsResizing(true)}
                    onResizeStop={isMaximized ? undefined : onResizeStop}
                    resizeHandles={isMaximized ? [] : ['se']}
                    minConstraints={[300, 200]}
                    maxConstraints={[maxWinWidth, maxWinHeight]}
                >
                    <div
                        className="react-resizable"
                        style={{
                            width: effectiveWidth,
                            height: effectiveHeight,
                            backgroundColor: '#fff',
                            borderRadius: isMaximized ? '0px' : '10px',
                            boxShadow: isMaximized ? 'none' : '0 10px 30px rgba(0,0,0,0.2)',
                            display: 'flex',
                            flexDirection: 'column',
                            overflow: 'hidden',
                            position: 'relative'
                        }}
                    >
                        {(isResizing || isDragging) && (
                            <style>{`
                                #${_id} iframe { pointer-events: none !important; }
                            `}</style>
                        )}
                        <div
                            className="window-header"
                            style={{
                                height: '30px',
                                backgroundColor: '#f0f0f0',
                                borderBottom: '1px solid #ddd',
                                display: 'flex',
                                alignItems: 'center',
                                padding: '0 10px',
                                cursor: 'default',
                                position: 'relative',
                                zIndex: 10000
                            }}
                            onDoubleClick={toggleMaximize}
                        >
                            <div style={{ display: 'flex', gap: '8px' }}>
                                <div
                                    className="no-drag"
                                    role="button"
                                    tabIndex={0}
                                    aria-label="ウィンドウを閉じる"
                                    title="閉じる"
                                    onClick={(e) => { e.stopPropagation(); onClose(_id); }}
                                    onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); onClose(_id); } }}
                                    onMouseDown={(e) => e.stopPropagation()}
                                    style={{ width: '12px', height: '12px', borderRadius: '50%', backgroundColor: '#ff5f56', cursor: 'pointer' }}
                                ></div>
                                <div
                                    className="no-drag"
                                    role="button"
                                    tabIndex={0}
                                    aria-label="ウィンドウを最小化"
                                    title="最小化"
                                    onClick={(e) => { e.stopPropagation(); onMinimize(_id); }}
                                    onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); onMinimize(_id); } }}
                                    onMouseDown={(e) => e.stopPropagation()}
                                    style={{ width: '12px', height: '12px', borderRadius: '50%', backgroundColor: '#ffbd2e', cursor: 'pointer' }}
                                ></div>
                                <div
                                    className="no-drag"
                                    role="button"
                                    tabIndex={0}
                                    aria-label={isMaximized ? "元のサイズに戻す" : "ウィンドウを最大化"}
                                    title={isMaximized ? "元のサイズに戻す" : "最大化"}
                                    onClick={(e) => { e.stopPropagation(); toggleMaximize(); }}
                                    onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); toggleMaximize(); } }}
                                    onMouseDown={(e) => e.stopPropagation()}
                                    style={{ width: '12px', height: '12px', borderRadius: '50%', backgroundColor: '#27c93f', cursor: 'pointer' }}
                                ></div>
                            </div>
                            <div style={{ flex: 1, textAlign: 'center', fontSize: '13px', fontWeight: '600', color: '#333' }}>
                                {title}
                            </div>
                            <div style={{ width: '52px' }}></div>
                        </div>
                        <div style={{ flex: 1, overflow: 'hidden', position: 'relative' }}>
                            {children}
                        </div>
                    </div>
                </Resizable>
            </div>
        </Draggable>
    );
};

export default React.memo(Window);
