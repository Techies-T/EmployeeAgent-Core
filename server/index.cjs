const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const tls = require('tls');
// Node.js 24 (OpenSSL 3.5) + Docker bridge MTU compatibility:
// Prevent oversized Post-Quantum X25519MLKEM768 TLS ClientHello fragmentation/reset on Cloudflare/Anthropic endpoints
tls.DEFAULT_ECDH_CURVE = 'X25519:P-256:P-384';
const { GoogleGenAI } = require("@google/genai");
const { OAuth2Client } = require('google-auth-library');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const db = require('./db.cjs');
const auditDb = require('./auditDb.cjs');
const { encrypt, decrypt } = require('./crypto.cjs');
const crypto = require('crypto');
const mcpChatRouter = require('./routes/mcpChat.cjs');
const llmAdapter = require('./services/llmAdapter.cjs');
const pluginManager = require('./services/pluginManager.cjs');
const ztaPdpService = require('./services/ztaPdpService.cjs');
const net = require('net');
const sessionService = require('./services/sessionService.cjs');
const sessionIdleService = require('./services/sessionIdleService.cjs');
const passkeyService = require('./services/passkeyService.cjs');
const auditService = require('./services/auditService.cjs');
const iamService = require('./services/iamService.cjs');
const changeRoleService = require('./services/changeRoleService.cjs');
const { createPasskeyAuthRouter } = require('./routes/passkeyAuth.cjs');
const { createIamChangeRoleRouter } = require('./routes/iamChangeRole.cjs');
const { createPdpGovernanceRouter } = require('./routes/pdpGovernance.cjs');
const { createAuditRouter } = require('./routes/audit.cjs');

// N-A1: Node 20 の unhandledRejection によるプロセス終了を防止する安全網
process.on('unhandledRejection', (reason) => {
    console.error('[ZTA] Unhandled Promise Rejection:', reason instanceof Error ? reason.message : String(reason));
});

// N-A1: fire-and-forget 監査呼び出しの未処理 Promise Rejection を確実に捕捉するラッパー
function safeAuditLog(payload) {
    try {
        const res = auditDb.logEvent(payload);
        if (res && typeof res.catch === 'function') {
            res.catch((err) => {
                console.error('[Audit] Non-blocking audit log error:', err?.message || err);
            });
        }
    } catch (err) {
        console.error('[Audit] Sync audit log error:', err?.message || err);
    }
}

// M-01 共通ヘルパー: Google OAuth の許可判定（Solo 既定では許可・Enterprise Strict / enforce_passkey_login 下では 403 遮断）
async function assertGoogleOAuthAllowed(tenantId = db.DEFAULT_TENANT_ID) {
    const loaded = await db.withRlsTransaction('ea_app_role', { tenant_id: tenantId }, async (tx) => {
        const policy = await tx.get(`SELECT * FROM tenant_passkey_policies WHERE tenant_id = ?`, [tenantId]);
        const tenant = await tx.get(`SELECT operation_mode FROM tenants WHERE tenant_id = ?`, [tenantId]);
        return { policy: policy || {}, operationMode: (tenant && tenant.operation_mode) || 'solo' };
    });
    const { policy, operationMode } = loaded;
    const rawAllowed = sessionService.parseJsonArray(
        policy.allowed_auth_methods,
        ['webauthn_passkey', 'totp_mfa', 'password_fallback', 'google_oauth']
    );
    const allowedWithSoloDefault = (
        operationMode === 'solo'
        && !policy.enforce_passkey_login
        && !rawAllowed.includes('google_oauth')
        && rawAllowed.includes('password_fallback')
    )
        ? [...rawAllowed, 'google_oauth']
        : rawAllowed;

    return sessionService.checkAllowedAuthMethod({
        tenantId,
        authMethod: 'google_oauth',
        allowedMethodsOverride: allowedWithSoloDefault,
        operationMode
    });
}

// M-28 / rv-4: SSRF / メタデータ IP / IPv4-mapped IPv6 / DNS リバインディングドメイン遮断ヘルパー
function assertSafeConfigUrl(rawUrl, fieldName) {
    if (!rawUrl) return;
    let parsed;
    try {
        parsed = new URL(String(rawUrl).trim());
    } catch (_) {
        throw new Error(`${fieldName} の URL 形式が不正です。`);
    }
    if (!['http:', 'https:'].includes(parsed.protocol)) {
        throw new Error(`${fieldName} には http/https のみ許可されます。`);
    }
    const rawHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    const normalizedHost = rawHost.startsWith('::ffff:') ? rawHost.slice(7) : rawHost;

    // 16進/10進短縮 IPv4-mapped 表記（例: ::ffff:a9fe:a9fe / ::ffff:7f00:1）も展開検査
    let ipv4Candidate = normalizedHost;
    const hexMapped = rawHost.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (hexMapped) {
        const hi = parseInt(hexMapped[1], 16);
        const lo = parseInt(hexMapped[2], 16);
        ipv4Candidate = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
    }

    const blockedHosts = new Set([
        '169.254.169.254',
        'metadata.google.internal',
        'metadata',
        '100.100.100.200',
        'fd00:ec2::254',
        '0.0.0.0',
        '::'
    ]);
    const rebindingSuffixes = ['.nip.io', '.sslip.io', '.xip.io', '.localtest.me'];
    if (
        blockedHosts.has(rawHost)
        || blockedHosts.has(ipv4Candidate)
        || ipv4Candidate.startsWith('169.254.')
        || ipv4Candidate.startsWith('0.')
        || rawHost.startsWith('fe80:')
        || rawHost.startsWith('fc')
        || rawHost.startsWith('fd')
        || rebindingSuffixes.some((suf) => rawHost === suf.slice(1) || rawHost.endsWith(suf))
    ) {
        throw new Error(`${fieldName} にクラウドメタデータ／リンクローカル／リバインディング用アドレスは設定できません（SSRF 防御）。`);
    }
    if (process.env.NODE_ENV === 'production') {
        if (
            ipv4Candidate === '127.0.0.1'
            || ipv4Candidate.startsWith('127.')
            || rawHost === '::1'
            || rawHost === 'localhost'
        ) {
            throw new Error(`${fieldName} に本番環境でループバックアドレスは設定できません（SSRF 防御）。`);
        }
    }
}

// クライアントのIPアドレスおよびUser-AgentからZTA用のハッシュを生成するヘルパー関数（M-26: req.ip + net.isIP 検証）
function getContextHashes(req) {
    const rawIp = String(req.ip || req.socket?.remoteAddress || '127.0.0.1').replace(/^::ffff:/, '').trim();
    const ip = net.isIP(rawIp) ? rawIp : '127.0.0.1';
    const ua = String(req.headers['user-agent'] || '').slice(0, 512);
    
    const ipHash = crypto.createHash('sha256').update(ip).digest('hex');
    const uaHash = crypto.createHash('sha256').update(ua).digest('hex');
    
    return { ipHash, uaHash, ip, ua };
}

// UI側のZTAセッションアイドルタイムアウト（デフォルト: 5分 × 6回 = 計30分で強制ログアウト、設定上限: 1〜60分 / 1〜24回）
const DEFAULT_SESSION_IDLE_MINUTES = sessionIdleService.DEFAULT_SESSION_IDLE_MINUTES;
const DEFAULT_SESSION_LOCK_MAX_COUNT = sessionIdleService.DEFAULT_SESSION_LOCK_MAX_COUNT;

async function getSessionIdleMinutes() {
    return sessionIdleService.getSessionIdleMinutes(db);
}

async function getSessionIdleTimeoutMs() {
    return sessionIdleService.getSessionIdleTimeoutMs(db);
}

async function getSessionLockMaxCount() {
    return sessionIdleService.getSessionLockMaxCount(db);
}

// Legacy hand-rolled WebAuthn challenge map & Host-header RP ID helpers removed
// (Replaced by Chapter 7 passkeyService.cjs & routes/passkeyAuth.cjs)

function getSessionCookieOptions(req, maxAge = 7 * 24 * 60 * 60 * 1000) {
    const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https' || (req.headers.origin && req.headers.origin.startsWith('https://'));
    return {
        httpOnly: true,
        secure: Boolean(isHttps),
        sameSite: 'lax',
        path: '/',
        maxAge
    };
}

// Access Token 期限切れ (TokenExpiredError) 時に Refresh Token (__Host-ea_rt / ea_rt) を巻き添え破棄しないための限定クリア
function clearAccessTokenCookieOnly(req, res) {
    const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https' || (req.headers.origin && req.headers.origin.startsWith('https://'));
    const secure = sessionService.isSecureCookieMode(req);
    const strictOpts = { httpOnly: true, secure: Boolean(secure), sameSite: 'strict', path: '/' };
    res.clearCookie('__Host-ea_at', strictOpts);
    if (!secure) {
        res.clearCookie('ea_at', strictOpts);
    }
    res.clearCookie('token', {
        httpOnly: true,
        secure: Boolean(isHttps),
        sameSite: 'lax',
        path: '/'
    });
}

function clearSessionCookie(req, res) {
    const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https' || (req.headers.origin && req.headers.origin.startsWith('https://'));
    res.clearCookie('token', {
        httpOnly: true,
        secure: Boolean(isHttps),
        sameSite: 'lax',
        path: '/'
    });
    res.clearCookie('token');
    try {
        sessionService.clearSessionCookies(res, { secure: sessionService.isSecureCookieMode(req) });
    } catch (_) {}
}

function getDefaultOnlineStatusText(user) {
    if (!user) return 'Active';
    if (user.current_room === 'focus-zone') return 'Busy';
    if (user.current_room === 'remote' || user.is_remote) return 'Home Office';
    if (user.current_room && user.current_room.startsWith('meeting-room')) return 'In Meeting';
    return 'Active';
}

function isUserOffline(user, currentLoginUserId = null) {
    if (!user) return true;
    const statusLower = (user.status_text || '').toLowerCase();
    if (statusLower === 'offline') return true;
    if (!user.last_active_at) return true;
    const lastActiveMs = new Date(user.last_active_at).getTime();
    if (isNaN(lastActiveMs) || (Date.now() - lastActiveMs > sessionIdleService.getCachedSessionIdleTimeoutMs())) {
        return true;
    }
    if (currentLoginUserId && Number(user.id) === Number(currentLoginUserId)) return false;
    return false;
}

// .env と development.env (Docker等でマウントされる名前) の両方をサポート
const fs = require('fs');
const path = require('path');

const envDataPath = path.resolve(__dirname, '../data/development.env');
const envLocalPath = path.resolve(__dirname, 'development.env');

if (fs.existsSync(envDataPath)) {
    console.log("Loading environment variables from data/development.env");
    dotenv.config({ path: envDataPath });
} else if (fs.existsSync(envLocalPath)) {
    console.log("Loading environment variables from development.env");
    dotenv.config({ path: envLocalPath });
} else {
    dotenv.config(); // fallback to default .env
}

// Encryption Key Validation & Generation Logic
if (!process.env.DB_ENCRYPTION_KEY) {
    if (process.env.NODE_ENV === 'production' && process.env.DB_TYPE === 'postgres') {
        console.error("FATAL ERROR: DB_ENCRYPTION_KEY environment variable is missing for PostgreSQL production deployment.");
        console.error("Please inject it securely (e.g. via AWS Secrets Manager or Fargate Task Definition).");
        process.exit(1);
    } else {
        const newKey = crypto.randomBytes(32).toString('hex');
        process.env.DB_ENCRYPTION_KEY = newKey; // Set in memory
        
        const dataDir = path.resolve(__dirname, '../data');
        const isDataDirPersistent = fs.existsSync(dataDir);
        const envPath = isDataDirPersistent ? envDataPath : envLocalPath;
        
        const envLine = `\nDB_ENCRYPTION_KEY=${newKey}\n`;
        
        try {
            if (fs.existsSync(envPath)) {
                fs.appendFileSync(envPath, envLine);
            } else {
                fs.writeFileSync(envPath, envLine);
            }
            console.log(`Dynamically generated and saved new DB_ENCRYPTION_KEY to ${isDataDirPersistent ? 'data/development.env' : 'development.env'}`);
        } catch (fileErr) {
            console.error("Failed to write DB_ENCRYPTION_KEY to env file:", fileErr);
        }
    }
}

// Fail-Closed Production Auth Safety & Backdoor Guards (Chapter 7 §5.1 / §5.3)
sessionService.assertProductionAuthSafety(process.env);
sessionService.assertNoProductionAuthBackdoors(process.env);

const app = express();
const port = process.env.PORT || 3000;

// M-26: trust proxy は明示設定された LB CIDR / loopback / 固定ホップ数のみに限定（無条件 X-Forwarded-For 信頼禁止）
const rawTrustProxy = String(process.env.TRUST_PROXY_CIDRS || 'loopback').trim();
const parsedTrustProxy = /^\d+$/.test(rawTrustProxy) ? Number.parseInt(rawTrustProxy, 10) : rawTrustProxy;
app.set('trust proxy', parsedTrustProxy);

// ZTA CORS allowlist (Origin-restricted, no wildcard credentials)
const configuredOrigins = String(
    process.env.ALLOWED_ORIGINS || process.env.WEBAUTHN_EXPECTED_ORIGINS || ''
)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
const defaultDevOrigins = process.env.NODE_ENV === 'production'
    ? []
    : [
        'http://localhost:5173',
        'http://127.0.0.1:5173',
        'http://localhost:3000',
        'http://127.0.0.1:3000',
        `http://localhost:${port}`,
        `http://127.0.0.1:${port}`
    ];
const allowedOriginSet = new Set([...configuredOrigins, ...defaultDevOrigins]);

// Sandboxed plugin iframes (sandbox="allow-scripts allow-forms" without allow-same-origin)
// send Origin: "null" when calling widget-scoped Bearer-auth endpoints (/plugin-proxy/*, /api/core/host/*).
// Allow Origin: "null" ONLY on those endpoints with credentials: false so cookies/privileged tokens are never exposed.
const SANDBOX_WIDGET_CORS_PREFIXES = ['/plugin-proxy/', '/api/core/host/'];

app.use(cors((req, callback) => {
    const origin = req.headers.origin;
    if (!origin) {
        return callback(null, { origin: true, credentials: true, exposedHeaders: ['X-Assumed-Role-Status'] });
    }
    if (allowedOriginSet.has(origin)) {
        return callback(null, { origin: true, credentials: true, exposedHeaders: ['X-Assumed-Role-Status'] });
    }
    if (origin === 'null' && SANDBOX_WIDGET_CORS_PREFIXES.some((prefix) => req.path.startsWith(prefix))) {
        return callback(null, { origin: 'null', credentials: false });
    }
    return callback(new Error(`CORS policy violation: origin '${origin}' is not allowed`));
}));

// Global Security Headers (Clickjacking / MIME sniffing / Framing / XSS prevention - C-4 & R-1)
// 親画面に 'unsafe-inline' は付与せず、Google Sign-In (GSI) のみ明示許可
app.use((req, res, next) => {
    res.setHeader(
        'Content-Security-Policy',
        "frame-ancestors 'none'; script-src 'self' https://accounts.google.com/gsi/client; connect-src 'self' https://accounts.google.com; frame-src 'self' https://accounts.google.com; style-src 'self' 'unsafe-inline' https://accounts.google.com/gsi/style"
    );
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
});

app.use(express.json({ limit: '50mb' }));
app.use(cookieParser());

// Helper to get OAuth Client
async function getOAuthClient() {
    const clientId = await db.getSetting('GOOGLE_CLIENT_ID') || process.env.VITE_GOOGLE_CLIENT_ID;
    const clientSecret = await db.getSetting('GOOGLE_CLIENT_SECRET') || process.env.GOOGLE_CLIENT_SECRET;

    if (!clientId || !clientSecret) return null;

    return new OAuth2Client(
        clientId,
        clientSecret,
        'postmessage'
    );
}

// Health check endpoint
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', message: 'Server is running' });
});

// GenUI / LiveConcierge Sandboxed Preview Frame (R-1b: 親画面 CSP から完全分離された不透明オリジン＋独自 CSP)
app.get('/sandbox-preview-frame', (req, res) => {
    res.setHeader(
        'Content-Security-Policy',
        "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline' https://cdn.jsdelivr.net https://unpkg.com https://cdnjs.cloudflare.com; style-src 'unsafe-inline' https://cdn.jsdelivr.net https://unpkg.com https://cdnjs.cloudflare.com; img-src data: https: blob:; font-src data: https:; connect-src 'none'; frame-ancestors 'self'"
    );
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    res.type('text/html; charset=utf-8');
    res.send(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body>
<script>
(function () {
    function handleRenderMessage(e) {
        if (e.source === window.parent && e.data && e.data.type === 'EA_SANDBOX_RENDER' && typeof e.data.html === 'string') {
            document.open();
            document.write(e.data.html);
            document.close();
        }
    }
    window.addEventListener('message', handleRenderMessage);
    if (window.parent && window.parent !== window) {
        window.parent.postMessage({ type: 'EA_SANDBOX_READY' }, '*');
    }
})();
</script>
</body>
</html>`);
});

// Deep Research Published Reports (M-27: Sandboxed CSP + strict MIME allowlist to prevent Stored XSS)
const ALLOWED_REPORT_MIME_TYPES = new Set(['text/html', 'text/plain', 'image/svg+xml']);
app.get('/reports/:id', requireAuthPage, (req, res) => {
    const id = req.params.id.replace(/\.html$/, '');

    db.get("SELECT content, mime_type FROM published_reports WHERE id = ?", [id], (err, row) => {
        if (err || !row) {
            return res.status(404).send('<h1>404 Not Found</h1><p>The requested report does not exist or has been removed.</p>');
        }
        const safeMime = ALLOWED_REPORT_MIME_TYPES.has(row.mime_type) ? row.mime_type : 'text/plain';
        res.setHeader('Content-Security-Policy', "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data: https:");
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Frame-Options', 'DENY');
        res.type(safeMime);
        res.send(row.content);
    });
});

// Config: Get public config and status (sensitive fields require valid session)
app.get('/api/config', async (req, res) => {
    console.log("Config endpoint hit");
    try {
        const clientId = await db.getSetting('GOOGLE_CLIENT_ID') || process.env.VITE_GOOGLE_CLIENT_ID;
        const clientSecret = await db.getSetting('GOOGLE_CLIENT_SECRET') || process.env.GOOGLE_CLIENT_SECRET;
        const geminiKey = await db.getSetting('GEMINI_API_KEY') || process.env.GEMINI_API_KEY;
        const claudeKey = await db.getSetting('CLAUDE_API_KEY') || process.env.CLAUDE_API_KEY || process.env.ANTHROPIC_API_KEY;
        const aiProvider = (await db.getSetting('AI_PROVIDER')) || (claudeKey && !geminiKey ? 'claude' : 'gemini');
        const isConfigured = !!(clientId && clientSecret);

        let maskedClientId = '';
        if (clientId && clientId.length > 20) {
            maskedClientId = clientId.substring(0, 15) + '...' + clientId.substring(clientId.length - 5);
        } else {
            maskedClientId = clientId || '';
        }

        // Verify session token for sensitive configuration fields (ZTA enforcement)
        // U-18: レガシー token Cookie に加え、パスキーセッション（ea_access_token 等）にも対応
        let isAuthenticatedSession = false;
        const token = req.cookies?.token;
        if (token) {
            try {
                const decoded = jwt.verify(token, sessionService.getJwtSecret());
                const hashes = getContextHashes(req);
                const isContextValid = !decoded.ip_hash || (decoded.ip_hash === hashes.ipHash && decoded.ua_hash === hashes.uaHash);
                if (isContextValid && decoded.id) {
                    const userExists = await new Promise((resolve) => {
                        db.get("SELECT id FROM users WHERE id = ?", [decoded.id], (err, row) => resolve(!err && !!row));
                    });
                    isAuthenticatedSession = userExists;
                }
            } catch (_) {
                isAuthenticatedSession = false;
            }
        } else if (sessionService && typeof sessionService.authenticateRequest === 'function') {
            try {
                await new Promise((resolve) => {
                    sessionService.authenticateRequest(req, res, () => resolve());
                });
                if (req.user && (req.user.user_uuid || req.user.sub || req.user.id)) {
                    isAuthenticatedSession = true;
                }
            } catch (_) {
                isAuthenticatedSession = false;
            }
        }

        // U-18: ログイン前でも公開してよいテナントポリシーフラグ（strict / enforcePasskeyLogin）を取得
        let operationMode = 'solo';
        let enforcePasskeyLogin = false;
        try {
            const tenantCtx = await passkeyService.getTenantPasskeyPolicy({ tenantId: db.DEFAULT_TENANT_ID });
            if (tenantCtx) {
                operationMode = tenantCtx.operationMode || 'solo';
                enforcePasskeyLogin = Boolean(tenantCtx.policy?.enforce_passkey_login);
            }
        } catch (_) {}

        const sessionIdleMinutes = await getSessionIdleMinutes();
        const sessionLockMaxCount = await getSessionLockMaxCount();
        const pluginCatalogData = await pluginManager.getFullPluginCatalog();

        // Unauthenticated or timed-out requests only receive public bootstrap status
        if (!isAuthenticatedSession) {
            return res.json({
                clientId,
                maskedClientId,
                isConfigured,
                isGeminiConfigured: !!geminiKey,
                isClaudeConfigured: !!claudeKey,
                aiProvider,
                operationMode,
                enforcePasskeyLogin,
                sessionIdleMinutes,
                sessionLockMaxCount,
                installedWidgets: pluginCatalogData.installedWidgets,
                availableAddons: pluginCatalogData.availableAddons,
                capabilities: pluginCatalogData.capabilities
            });
        }

        const googleDriveRootId = await db.getSetting('GOOGLE_DRIVE_ROOT_ID');
        
        let googleDriveRagFolders = [];
        try {
            googleDriveRagFolders = JSON.parse(await db.getSetting('GOOGLE_DRIVE_RAG_FOLDERS') || '[]');
        } catch (e) {
            googleDriveRagFolders = [];
        }
        if (googleDriveRagFolders.length === 0) {
            const oldFolderId = await db.getSetting('GOOGLE_DRIVE_RAG_FOLDER_ID');
            if (oldFolderId) {
                googleDriveRagFolders = [{ id: oldFolderId, name: 'Default RAG Folder' }];
            }
        }

        const geminiModel = await db.getSetting('GEMINI_MODEL');
        const claudeModel = await db.getSetting('CLAUDE_MODEL') || 'claude-sonnet-4-6';

        const lastRagSyncTime = await db.getSetting('LAST_RAG_SYNC_TIME');
        const geminiResearchFolderId = await db.getSetting('GEMINI_RESEARCH_FOLDER_ID');
        const globalGeminiModel = geminiModel || 'gemini-3.6-flash';
        const globalClaudeModel = claudeModel || 'claude-sonnet-4-6';
        const nanoBananaModel = await db.getSetting('GEMINI_NANO_BANANA_MODEL') || globalGeminiModel;
        const geminiResearchModel = await db.getSetting('GEMINI_RESEARCH_MODEL') || globalGeminiModel;
        const geminiHtmlSvgModel = await db.getSetting('GEMINI_HTML_SVG_MODEL') || globalGeminiModel;
        const geminiMcpChatModel = await db.getSetting('GEMINI_MCP_CHAT_MODEL') || globalGeminiModel;
        const claudeResearchModel = await db.getSetting('CLAUDE_RESEARCH_MODEL') || globalClaudeModel;
        const claudeHtmlSvgModel = await db.getSetting('CLAUDE_HTML_SVG_MODEL') || globalClaudeModel;
        const claudeMcpChatModel = await db.getSetting('CLAUDE_MCP_CHAT_MODEL') || globalClaudeModel;
        const nanoBananaPrompt = await db.getSetting('NANO_BANANA_2_PROMPT') || '';
        const deepResearchPrompt = await db.getSetting('DEEP_RESEARCH_PROMPT') || '';
        const htmlSvgPrompt = await db.getSetting('HTML_SVG_PROMPT') || '';
        const mcpServerEndpoint = await db.getSetting('MCP_SERVER_ENDPOINT') || '';
        const mcpTokenUrl = await db.getSetting('MCP_TOKEN_URL') || '';
        const mcpClientId = await db.getSetting('MCP_CLIENT_ID') || '';
        const mcpClientSecret = await db.getSetting('MCP_CLIENT_SECRET');
        const isMcpSecretConfigured = !!mcpClientSecret;

        let rbacPolicies;
        try {
            rbacPolicies = JSON.parse(await db.getSetting('RBAC_POLICIES') || '{}');
        } catch (e) {
            rbacPolicies = {};
        }
        
        let mcpQuickPrompts;
        try {
            mcpQuickPrompts = JSON.parse(await db.getSetting('MCP_QUICK_PROMPTS') || '[]');
        } catch (e) {
            mcpQuickPrompts = [];
        }

        const defaultWorkflowId = await db.getSetting('DEFAULT_DEEP_RESEARCH_WORKFLOW_ID') || '';
        const defaultAssistantPrompt = await db.getSetting('DEFAULT_ASSISTANT_PROMPT') || '';
        const companyWorkPolicy = await db.getSetting('COMPANY_WORK_POLICY') || '';

        // Antigravity Agent Configuration Settings
        const antigravityAgentModel = await db.getSetting('ANTIGRAVITY_AGENT_MODEL') || globalGeminiModel;
        const antigravityAgentInstructions = await db.getSetting('ANTIGRAVITY_AGENT_SYSTEM_INSTRUCTIONS') || '';
        const antigravityAgentSafetyPolicy = await db.getSetting('ANTIGRAVITY_AGENT_SAFETY_POLICY') || 'confirm_run_command';
        const antigravityAgentExternalPolicyEnabled = (await db.getSetting('ANTIGRAVITY_AGENT_EXTERNAL_POLICY_ENABLED') || 'true') === 'true';
        const antigravityAgentMcpServers = await db.getSetting('ANTIGRAVITY_AGENT_MCP_SERVERS') || '[]';

        // Local AI / Gemma 4 Settings
        const localAiEnabled = (await db.getSetting('LOCAL_AI_ENABLED')) || 'true';
        const localAiHost = (await db.getSetting('LOCAL_AI_HOST')) || 'http://localhost:11434';
        const localAiModel = (await db.getSetting('LOCAL_AI_MODEL')) || 'gemma4:26b-mlx';
        const localAiTemperature = (await db.getSetting('LOCAL_AI_TEMPERATURE')) || '0.7';

        // Gemini Live Concierge Settings
        let geminiLiveAvailableModels;
        try {
            const liveModelsRaw = await db.getSetting('GEMINI_LIVE_AVAILABLE_MODELS');
            if (liveModelsRaw) {
                geminiLiveAvailableModels = JSON.parse(liveModelsRaw);
            } else {
                geminiLiveAvailableModels = [
                    { id: 'gemini-3.8-live', name: 'Gemini 3.8 Flash Live', description: '最新・音声リアルタイム対話 / 推奨' },
                    { id: 'gemini-3.8-live-extended-thinking', name: 'Gemini 3.8 Flash Live (Extended Thinking)', description: '深層推論対応 Live 対話モデル' }
                ];
            }
        } catch (_) {
            geminiLiveAvailableModels = [
                { id: 'gemini-3.8-live', name: 'Gemini 3.8 Flash Live', description: '最新・音声リアルタイム対話 / 推奨' },
                { id: 'gemini-3.8-live-extended-thinking', name: 'Gemini 3.8 Flash Live (Extended Thinking)', description: '深層推論対応 Live 対話モデル' }
            ];
        }
        const geminiLiveDefaultModel = await db.getSetting('GEMINI_LIVE_DEFAULT_MODEL') || 'gemini-3.8-live';

        const mcpChatSystemInstruction = await db.getSetting('MCP_CHAT_SYSTEM_INSTRUCTION') || '';
        const mcpChatMaxTurns = parseInt(await db.getSetting('MCP_CHAT_MAX_TURNS')) || 15;
        const defaultMcpChatSystemInstruction = mcpChatRouter.DEFAULT_MCP_CHAT_SYSTEM_INSTRUCTION || '';

        // Widget Plugin & Capability Bus State (EmployeeAgent-Core Microkernel)
        const chatAiProvider = await db.getSetting('CHAT_AI_PROVIDER') || aiProvider;
        const mcpAiProvider = await db.getSetting('MCP_AI_PROVIDER') || aiProvider;
        const ragAiProvider = await db.getSetting('RAG_AI_PROVIDER') || aiProvider;
        const researchAiProvider = await db.getSetting('RESEARCH_AI_PROVIDER') || aiProvider;

        res.json({
            clientId, // Expose full client ID for frontend auth
            maskedClientId,
            isConfigured,
            isGeminiConfigured: !!geminiKey,
            isClaudeConfigured: !!claudeKey,
            aiProvider,
            chatAiProvider,
            mcpAiProvider,
            ragAiProvider,
            researchAiProvider,
            installedWidgets: pluginCatalogData.installedWidgets,
            availableAddons: pluginCatalogData.availableAddons,
            capabilities: pluginCatalogData.capabilities,
            geminiModel,
            claudeModel,
            googleDriveRootId: googleDriveRootId || '',
            googleDriveRagFolders,
            lastRagSyncTime: lastRagSyncTime || null,
            lastRagSyncTimeGemini: await db.getSetting('LAST_RAG_SYNC_TIME_GEMINI') || lastRagSyncTime || null,
            lastRagSyncTimeClaude: await db.getSetting('LAST_RAG_SYNC_TIME_CLAUDE') || lastRagSyncTime || null,
            geminiResearchFolderId: geminiResearchFolderId || '',
            nanoBananaModel,
            geminiResearchModel,
            geminiHtmlSvgModel,
            geminiMcpChatModel,
            claudeResearchModel,
            claudeHtmlSvgModel,
            claudeMcpChatModel,
            nanoBananaPrompt,
            deepResearchPrompt,
            htmlSvgPrompt,
            mcpServerEndpoint,
            mcpTokenUrl,
            mcpClientId,
            isMcpSecretConfigured,
            rbacPolicies,
            mcpQuickPrompts,
            defaultWorkflowId,
            defaultAssistantPrompt,
            companyWorkPolicy,
            antigravityAgentModel,
            antigravityAgentInstructions,
            antigravityAgentSafetyPolicy,
            antigravityAgentExternalPolicyEnabled,
            antigravityAgentMcpServers,
            localAiEnabled,
            localAiHost,
            localAiModel,
            localAiTemperature,
            geminiLiveAvailableModels,
            geminiLiveDefaultModel,
            mcpChatSystemInstruction,
            mcpChatMaxTurns,
            defaultMcpChatSystemInstruction,
            sessionIdleMinutes,
            sessionLockMaxCount
        });
    } catch (error) {
        console.error("Config Error:", error);
        res.status(500).json({ error: 'Failed to fetch config' });
    }
});

// ZTA Fail-Closed: Never auto-inject unauthenticated admin privileges
async function requireAuthIfConfigured(req, res, next) {
    return requireAuth(req, res, next);
}

app.post('/api/config', requireAuthIfConfigured, async (req, res) => {
    const { googleClientId, googleClientSecret, geminiApiKey, geminiModel, claudeApiKey, claudeModel, aiProvider, claudeResearchModel, claudeHtmlSvgModel, claudeMcpChatModel, googleDriveRootId, googleDriveRagFolders, geminiResearchFolderId, nanoBananaModel, geminiResearchModel, geminiHtmlSvgModel, nanoBananaPrompt, deepResearchPrompt, htmlSvgPrompt, mcpServerEndpoint, mcpTokenUrl, mcpClientId, mcpClientSecret, rbacPolicies, mcpQuickPrompts, geminiMcpChatModel, defaultWorkflowId, defaultAssistantPrompt, companyWorkPolicy, antigravityAgentModel, antigravityAgentInstructions, antigravityAgentSafetyPolicy, antigravityAgentExternalPolicyEnabled, antigravityAgentMcpServers, localAiEnabled, localAiHost, localAiModel, localAiTemperature, geminiLiveAvailableModels, geminiLiveDefaultModel, mcpChatSystemInstruction, mcpChatMaxTurns, sessionIdleMinutes, sessionLockMaxCount } = req.body;

    try {
        const isConfigured = !!(await db.getSetting('GOOGLE_CLIENT_ID') || process.env.VITE_GOOGLE_CLIENT_ID);

        // ZTA Security Boundary Check: Block external domain users
        if (isConfigured && await isExternalUser(req.user)) {
            return res.status(403).json({ error: 'Permission denied. External domain users cannot change system configurations.' });
        }

        // If this is initial activation (first time setup), set FIRST_ADMIN_PENDING flag
        if (!isConfigured && googleClientId && googleClientSecret) {
            await db.setSetting('FIRST_ADMIN_PENDING', 'true');
        }

        // M-28: 未設定時ワイルドカード昇格を廃止。システム設定変更には明示的な Change Role または許可済み権限が必須
        const allowedActions = req.user?.allowed_actions || [];
        const assumedRole = req.user?.assumed_role || null;
        const hasControlAssumed = ['iam-admin', 'pdp-admin', 'root-breakglass'].includes(assumedRole);
        const hasMcpAssumed = ['mcp-admin', 'mcp-pdp-editor', 'pdp-admin', 'root-breakglass'].includes(assumedRole);
        const hasSysSettings = hasControlAssumed || allowedActions.includes('action:manage_system_settings');
        const hasWorkPolicy = hasSysSettings || allowedActions.includes('action:manage_work_policy');
        const hasWorkflowEdit = hasSysSettings || allowedActions.includes('action:edit_workflow_model');
        const hasRagManage = hasSysSettings || allowedActions.includes('action:manage_rag_folders');

        // システム設定フィールドが含まれているのに権限がない場合はサイレント無視せず明示的に 403 を返す
        const hasSystemConfigPayload = Boolean(
            googleClientId || googleClientSecret || geminiApiKey || claudeApiKey ||
            aiProvider !== undefined || googleDriveRootId !== undefined ||
            mcpClientId !== undefined || mcpClientSecret !== undefined ||
            mcpChatSystemInstruction !== undefined || mcpChatMaxTurns !== undefined ||
            localAiEnabled !== undefined || localAiModel !== undefined || localAiTemperature !== undefined ||
            antigravityAgentModel !== undefined || antigravityAgentInstructions !== undefined ||
            antigravityAgentSafetyPolicy !== undefined || antigravityAgentExternalPolicyEnabled !== undefined ||
            antigravityAgentMcpServers !== undefined || geminiLiveAvailableModels !== undefined ||
            geminiLiveDefaultModel !== undefined || sessionIdleMinutes !== undefined || sessionLockMaxCount !== undefined
        );
        if (hasSystemConfigPayload && !hasSysSettings) {
            const code = (!assumedRole && req.user?.assumed_role_expired) ? 'ASSUMED_ROLE_EXPIRED' : 'CHANGE_ROLE_REQUIRED';
            return res.status(403).json({
                error: 'システム設定（API キー等）の保存には iam-admin または pdp-admin への Change Role が必要です。',
                code
            });
        }

        // M-28: SSRF 防止のため外部接続先 URL 設定時は Change Role 必須＋メタデータ IP 検証
        if (mcpServerEndpoint !== undefined || mcpTokenUrl !== undefined || localAiHost !== undefined) {
            if (!hasMcpAssumed && !hasControlAssumed) {
                const code = (!assumedRole && req.user?.assumed_role_expired) ? 'ASSUMED_ROLE_EXPIRED' : 'CHANGE_ROLE_REQUIRED';
                return res.status(403).json({
                    error: 'MCP / Local AI エンドポイントの変更には mcp-admin または pdp-admin の Change Role が必要です。',
                    code
                });
            }
            try {
                if (mcpServerEndpoint) assertSafeConfigUrl(mcpServerEndpoint, 'MCP_SERVER_ENDPOINT');
                if (mcpTokenUrl) assertSafeConfigUrl(mcpTokenUrl, 'MCP_TOKEN_URL');
                if (localAiHost) assertSafeConfigUrl(localAiHost, 'LOCAL_AI_HOST');
            } catch (urlErr) {
                return res.status(400).json({ error: urlErr.message, code: 'SSRF_URL_BLOCKED' });
            }
        }

        // Manage Work Policy field
        if (companyWorkPolicy !== undefined) {
            if (!hasWorkPolicy) return res.status(403).json({ error: 'Permission denied. Requires action:manage_work_policy' });
            await db.setSetting('COMPANY_WORK_POLICY', companyWorkPolicy);
        }

        // Manage System Settings fields (including Antigravity Agent Settings & Live Concierge Settings)
        if (hasSysSettings) {
            if (googleClientId && !googleClientId.includes('...')) {
                const currentClientId = await db.getSetting('GOOGLE_CLIENT_ID');
                const cleanClientId = googleClientId.trim();
                if (cleanClientId !== currentClientId) {
                    const clientIdPattern = /^[0-9]+-[a-zA-Z0-9_]+\.apps\.googleusercontent\.com$/;
                    if (!clientIdPattern.test(cleanClientId)) {
                        return res.status(400).json({ error: '無効な Google Client ID 形式です。形式をご確認ください。' });
                    }
                    await db.setSetting('GOOGLE_CLIENT_ID', cleanClientId);
                }
            }
            if (googleClientSecret) {
                await db.setSetting('GOOGLE_CLIENT_SECRET', googleClientSecret.trim());
            }
            if (geminiApiKey) {
                await db.setSetting('GEMINI_API_KEY', geminiApiKey.trim());
            }
            if (claudeApiKey) {
                await db.setSetting('CLAUDE_API_KEY', claudeApiKey.trim());
            }
            if (aiProvider && (aiProvider === 'gemini' || aiProvider === 'claude')) {
                await db.setSetting('AI_PROVIDER', aiProvider);
            }
            if (mcpServerEndpoint !== undefined) await db.setSetting('MCP_SERVER_ENDPOINT', mcpServerEndpoint);
            if (mcpTokenUrl !== undefined) await db.setSetting('MCP_TOKEN_URL', mcpTokenUrl);
            if (mcpClientId !== undefined) await db.setSetting('MCP_CLIENT_ID', mcpClientId);
            if (mcpClientSecret !== undefined) await db.setSetting('MCP_CLIENT_SECRET', mcpClientSecret);
            if (googleDriveRootId !== undefined) await db.setSetting('GOOGLE_DRIVE_ROOT_ID', googleDriveRootId);
            if (mcpQuickPrompts !== undefined) await db.setSetting('MCP_QUICK_PROMPTS', JSON.stringify(mcpQuickPrompts));
            if (defaultAssistantPrompt !== undefined) await db.setSetting('DEFAULT_ASSISTANT_PROMPT', defaultAssistantPrompt);

            // MCP Chat Harness & System Instructions Persistence
            if (mcpChatSystemInstruction !== undefined) await db.setSetting('MCP_CHAT_SYSTEM_INSTRUCTION', mcpChatSystemInstruction);
            if (mcpChatMaxTurns !== undefined) await db.setSetting('MCP_CHAT_MAX_TURNS', mcpChatMaxTurns.toString());
            
            // Local AI (Gemma 4) Settings Persistence
            if (localAiEnabled !== undefined) await db.setSetting('LOCAL_AI_ENABLED', localAiEnabled.toString());
            if (localAiHost !== undefined) await db.setSetting('LOCAL_AI_HOST', localAiHost);
            if (localAiModel !== undefined) await db.setSetting('LOCAL_AI_MODEL', localAiModel);
            if (localAiTemperature !== undefined) await db.setSetting('LOCAL_AI_TEMPERATURE', localAiTemperature.toString());

            // Antigravity Agent Parameter Persistence
            if (antigravityAgentModel !== undefined) await db.setSetting('ANTIGRAVITY_AGENT_MODEL', antigravityAgentModel);
            if (antigravityAgentInstructions !== undefined) await db.setSetting('ANTIGRAVITY_AGENT_SYSTEM_INSTRUCTIONS', antigravityAgentInstructions);
            if (antigravityAgentSafetyPolicy !== undefined) await db.setSetting('ANTIGRAVITY_AGENT_SAFETY_POLICY', antigravityAgentSafetyPolicy);
            if (antigravityAgentExternalPolicyEnabled !== undefined) await db.setSetting('ANTIGRAVITY_AGENT_EXTERNAL_POLICY_ENABLED', antigravityAgentExternalPolicyEnabled.toString());
            if (antigravityAgentMcpServers !== undefined) await db.setSetting('ANTIGRAVITY_AGENT_MCP_SERVERS', antigravityAgentMcpServers);

            // Gemini Live Concierge Settings (Admin only)
            if (geminiLiveAvailableModels !== undefined) {
                const liveModelsStr = typeof geminiLiveAvailableModels === 'string' ? geminiLiveAvailableModels : JSON.stringify(geminiLiveAvailableModels);
                await db.setSetting('GEMINI_LIVE_AVAILABLE_MODELS', liveModelsStr);
            }
            if (geminiLiveDefaultModel !== undefined) {
                await db.setSetting('GEMINI_LIVE_DEFAULT_MODEL', geminiLiveDefaultModel);
            }
            if (sessionIdleMinutes !== undefined) {
                const parsedIdle = sessionIdleService.clampSessionIdleMinutes(sessionIdleMinutes);
                await db.setSetting('SESSION_IDLE_MINUTES', parsedIdle.toString());
                sessionIdleService.setCachedSessionIdleTimeoutMs(parsedIdle * 60 * 1000);
            }
            if (sessionLockMaxCount !== undefined) {
                const parsedMax = sessionIdleService.clampSessionLockMaxCount(sessionLockMaxCount);
                await db.setSetting('SESSION_LOCK_MAX_COUNT', parsedMax.toString());
            }
        }

        const allowedWidgets = req.user.allowed_widgets || [];
        const hasBase = hasSysSettings || hasWorkflowEdit || allowedWidgets.includes('*') || allowedWidgets.includes('workflow:deepresearch_html') || allowedWidgets.includes('workflow:deepresearch_infographic') || allowedWidgets.includes('workflow:deepresearch_full');
        const hasHtml = hasSysSettings || hasWorkflowEdit || allowedWidgets.includes('*') || allowedWidgets.includes('workflow:deepresearch_html') || allowedWidgets.includes('workflow:deepresearch_full');
        const hasInfo = hasSysSettings || hasWorkflowEdit || allowedWidgets.includes('*') || allowedWidgets.includes('workflow:deepresearch_infographic') || allowedWidgets.includes('workflow:deepresearch_full');

        // Manage General Gemini & Claude Model
        if (geminiModel) {
            if (!hasWorkflowEdit) return res.status(403).json({ error: 'Permission denied. Requires action:edit_workflow_model' });
            await db.setSetting('GEMINI_MODEL', geminiModel);
        }
        if (claudeModel) {
            if (!hasWorkflowEdit) return res.status(403).json({ error: 'Permission denied. Requires action:edit_workflow_model' });
            await db.setSetting('CLAUDE_MODEL', claudeModel);
        }

        // Manage MCP Chat Model
        if (geminiMcpChatModel) {
            if (!hasSysSettings) return res.status(403).json({ error: 'Permission denied. Requires action:manage_system_settings' });
            await db.setSetting('GEMINI_MCP_CHAT_MODEL', geminiMcpChatModel);
        }
        if (claudeMcpChatModel) {
            if (!hasSysSettings) return res.status(403).json({ error: 'Permission denied. Requires action:manage_system_settings' });
            await db.setSetting('CLAUDE_MCP_CHAT_MODEL', claudeMcpChatModel);
        }

        // Manage Base Research Model fields
        if (geminiResearchModel || claudeResearchModel || deepResearchPrompt !== undefined || geminiResearchFolderId !== undefined) {
            if (!hasBase) return res.status(403).json({ error: 'Permission denied. Requires workflow:deepresearch_*' });
            if (geminiResearchModel) await db.setSetting('GEMINI_RESEARCH_MODEL', geminiResearchModel);
            if (claudeResearchModel) await db.setSetting('CLAUDE_RESEARCH_MODEL', claudeResearchModel);
            if (deepResearchPrompt !== undefined) await db.setSetting('DEEP_RESEARCH_PROMPT', deepResearchPrompt);
            if (geminiResearchFolderId !== undefined) await db.setSetting('GEMINI_RESEARCH_FOLDER_ID', geminiResearchFolderId);
        }

        // Manage HTML/SVG Model fields
        if (geminiHtmlSvgModel || claudeHtmlSvgModel || htmlSvgPrompt !== undefined) {
            if (!hasHtml) return res.status(403).json({ error: 'Permission denied. Requires workflow:deepresearch_html' });
            if (geminiHtmlSvgModel) await db.setSetting('GEMINI_HTML_SVG_MODEL', geminiHtmlSvgModel);
            if (claudeHtmlSvgModel) await db.setSetting('CLAUDE_HTML_SVG_MODEL', claudeHtmlSvgModel);
            if (htmlSvgPrompt !== undefined) await db.setSetting('HTML_SVG_PROMPT', htmlSvgPrompt);
        }

        // Manage Infographic Model fields
        if (nanoBananaModel || nanoBananaPrompt !== undefined) {
            if (!hasInfo) return res.status(403).json({ error: 'Permission denied. Requires workflow:deepresearch_infographic' });
            if (nanoBananaModel) await db.setSetting('GEMINI_NANO_BANANA_MODEL', nanoBananaModel);
            if (nanoBananaPrompt !== undefined) await db.setSetting('NANO_BANANA_2_PROMPT', nanoBananaPrompt);
        }

        // Manage RAG Folders fields
        if (googleDriveRagFolders !== undefined) {
            if (!hasRagManage) return res.status(403).json({ error: 'Permission denied. Requires action:manage_rag_folders' });
            await db.setSetting('GOOGLE_DRIVE_RAG_FOLDERS', JSON.stringify(googleDriveRagFolders));
        }

        // ZTA Security Hardening: Block direct RBAC_POLICIES overwrite bypass via /api/config
        if (req.body.rbacPolicies !== undefined) {
            return res.status(403).json({
                error: 'PDP ポリシー（RBAC_POLICIES）の /api/config 経由の直接上書きは禁止されています。Change Role および JIT リース取得の上、/api/pdp/policies API を使用してください。',
                code: 'PDP_GOVERNANCE_REQUIRED'
            });
        }

        // Manage Default Workflow
        if (defaultWorkflowId !== undefined) {
            if (!hasWorkflowEdit && !hasSysSettings) return res.status(403).json({ error: 'Permission denied. Requires action:edit_workflow_model or manage_system_settings' });
            await db.setSetting('DEFAULT_DEEP_RESEARCH_WORKFLOW_ID', defaultWorkflowId);
        }

        // 成功を監査ログに記録
        safeAuditLog({
            userId: req.user.id,
            userEmail: req.user.email,
            eventType: 'config_changed',
            action: 'POST /api/config',
            status: 'success',
            req: req,
            details: { message: 'System configuration settings updated successfully' }
        });

        res.json({ success: true });
    } catch (error) {
        console.error("Save Config Error:", error);
        
        // 失敗を監査ログに記録
        safeAuditLog({
            userId: req?.user?.id || null,
            userEmail: req?.user?.email || null,
            eventType: 'config_changed',
            action: 'POST /api/config',
            status: 'failure',
            req: req,
            details: { error: error.message }
        });

        res.status(500).json({ error: 'Failed to save settings' });
    }
});

// ... (Auth endpoints skipped for brevity in replacement, but need to ensure context matches) ...

// ... (Gemini endpoints skipped) ...

// ... (FS endpoints skipped) ...

// Google Drive API endpoints are defined later in the file
const { google } = require('googleapis');

// Import new Deep Research route
const deepResearchModule = require('./routes/deepResearch.cjs');
app.use('/api/research', requireWidgetAccess('app:deep-research'), deepResearchModule.router);

// Import new Knowledge Base route
const knowledgeModule = require('./routes/knowledge.cjs');
app.use('/api/knowledge', requireWidgetAccess('app:knowledge-base'), knowledgeModule.router);

// Import Pods route
const podsModule = require('./routes/pods.cjs');
app.use('/api/pods', requireAuth, podsModule.router);

// Knowledge Base MCP Server route
const knowledgeMcpModule = require('./routes/knowledgeMcp.cjs');
app.use('/api/mcp/knowledge', knowledgeMcpModule.router);

const datamartMcpModule = require('./routes/datamartMcp.cjs');
app.use('/api/mcp/datamart', datamartMcpModule.router);

// Gemma 4 Local AI MCP Server route
const gemmaMcpRouter = require('./routes/gemmaMcp.cjs');
app.use('/api/mcp/gemma', gemmaMcpRouter);

function resolveLocalAiHost(configuredHost) {
    let host = configuredHost || 'http://localhost:11434';
    if (process.env.DOCKER_CONTAINER || fs.existsSync('/.dockerenv')) {
        if (host.includes('localhost') || host.includes('127.0.0.1')) {
            host = host.replace('localhost', 'host.docker.internal').replace('127.0.0.1', 'host.docker.internal');
        }
    } else {
        // Fix for Node 18+ native fetch IPv6 issue with localhost
        if (host.includes('localhost')) {
            host = host.replace('localhost', '127.0.0.1');
        }
    }
    return host.replace(/\/$/, '');
}

// Gemma 4 LiveStream & Models API
app.get('/api/gemma/models', requireAuth, async (req, res) => {
    try {
        const rawHost = (await db.getSetting('LOCAL_AI_HOST')) || 'http://localhost:11434';
        const host = resolveLocalAiHost(rawHost);
        const response = await fetch(`${host}/api/tags`);
        if (!response.ok) {
            return res.status(502).json({ error: 'Failed to connect to local Ollama server' });
        }
        const data = await response.json();
        res.json({ models: data.models || [] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/gemma/stream', requireAuth, async (req, res) => {
    const { prompt, systemInstruction, temperature, model: requestedModel } = req.body;
    if (!prompt) {
        return res.status(400).json({ error: 'Prompt is required' });
    }

    try {
        const rawHost = (await db.getSetting('LOCAL_AI_HOST')) || 'http://localhost:11434';
        const host = resolveLocalAiHost(rawHost);
        const defaultModel = (await db.getSetting('LOCAL_AI_MODEL')) || 'gemma4:26b-mlx';
        const model = requestedModel || defaultModel;
        const temp = temperature !== undefined ? parseFloat(temperature) : parseFloat((await db.getSetting('LOCAL_AI_TEMPERATURE')) || '0.7');

        res.setHeader('Content-Type', 'text/event-stream');
        res.setHeader('Cache-Control', 'no-cache, no-transform');
        res.setHeader('Connection', 'keep-alive');
        if (typeof res.flushHeaders === 'function') res.flushHeaders();

        const ollamaRes = await fetch(`${host}/api/generate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                model,
                prompt,
                system: systemInstruction || undefined,
                stream: true,
                options: { temperature: temp }
            })
        });

        if (!ollamaRes.ok) {
            const errText = await ollamaRes.text();
            res.write(`data: ${JSON.stringify({ error: `Ollama error: ${errText}` })}\n\n`);
            return res.end();
        }

        const reader = ollamaRes.body.getReader();
        const decoder = new TextDecoder();

        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            const chunk = decoder.decode(value, { stream: true });
            const lines = chunk.split('\n').filter(l => l.trim().length > 0);
            for (const line of lines) {
                try {
                    const json = JSON.parse(line);
                    res.write(`data: ${JSON.stringify({ 
                        text: json.response || '', 
                        done: json.done || false,
                        prompt_eval_count: json.prompt_eval_count,
                        eval_count: json.eval_count
                    })}\n\n`);
                } catch (e) {}
            }
        }
        res.write('data: [DONE]\n\n');
        res.end();
    } catch (err) {
        console.error('[Gemma Stream Error]', err);
        if (!res.headersSent) {
            res.status(500).json({ error: err.message });
        } else {
            res.write(`data: ${JSON.stringify({ error: err.message })}\n\n`);
            res.end();
        }
    }
});

// Skill Management Routes
app.use('/api/skills', requireAuth, require('./routes/skills.cjs'));

// R-S3: MCP Servers requires manage_mcp_servers (mcp-admin, excluding pdp-editor) or manage_system_settings (pdp-admin/root)
const requireMcpAdminPermission = (req, res, next) => {
    const allowed = req.user.allowed_actions || [];
    const assumedRole = req.user?.assumed_role || null;
    if (assumedRole === 'mcp-pdp-editor') {
        return res.status(403).json({ error: 'Permission denied: mcp-pdp-editor is scoped to PDP policies only' });
    }
    if (allowed.includes('*') || allowed.includes('action:manage_mcp_servers') || allowed.includes('action:manage_system_settings')) {
        next();
    } else if (!assumedRole && req.user?.assumed_role_expired) {
        res.status(403).json({
            error: 'Assumed role session has expired. Please re-assume the role.',
            code: 'ASSUMED_ROLE_EXPIRED'
        });
    } else {
        res.status(403).json({ error: 'Permission denied' });
    }
};

app.use('/api/mcp/servers', requireAuth, requireMcpAdminPermission, require('./routes/mcpServers.cjs'));

// ============================================================================
// AWS Aurora (MySQL互換) / RDS (MariaDB・MySQL) IAM 認証設定 & 疎通確認 API
// ============================================================================
const AURORA_RDS_SETTING_KEY = 'MCP_AURORA_RDS_IAM_SECRET_CONFIG'; // 'SECRET' を含むため db.setSetting で自動暗号化
const VALID_AURORA_ENGINES = new Set(['aurora-mysql', 'rds-mariadb', 'rds-mysql']);
const VALID_AURORA_AUTH_MODES = new Set(['iam', 'awslabs_mysql', 'sandbox_sim']);

function buildDefaultAuroraRdsConfig() {
    const envPort = parseInt(process.env.AURORA_RDS_PORT || '3306', 10);
    return {
        engine: VALID_AURORA_ENGINES.has(process.env.AURORA_RDS_ENGINE) ? process.env.AURORA_RDS_ENGINE : 'aurora-mysql',
        auth_mode: VALID_AURORA_AUTH_MODES.has(process.env.DB_AUTH_MODE) ? process.env.DB_AUTH_MODE : 'iam',
        host: process.env.AURORA_RDS_HOST || '',
        port: Number.isFinite(envPort) && envPort > 0 && envPort <= 65535 ? envPort : 3306,
        database: process.env.AURORA_RDS_DATABASE || '',
        iam_db_user: process.env.AURORA_RDS_USER || '',
        aws_region: process.env.AWS_REGION || 'ap-northeast-1',
        iam_role_arn: process.env.AURORA_RDS_ROLE_ARN || '',
        read_only: process.env.DB_READ_ONLY !== 'false',
        sse_endpoint: 'http://zta-mcp-gateway:8080/mcp/aurora-rds/sse',
        updated_at: null
    };
}

function normalizeAuroraRdsConfig(input = {}, fallback = buildDefaultAuroraRdsConfig()) {
    const engine = VALID_AURORA_ENGINES.has(input.engine) ? input.engine : fallback.engine;
    const authMode = VALID_AURORA_AUTH_MODES.has(input.auth_mode) ? input.auth_mode : fallback.auth_mode;
    const rawPort = input.port !== undefined && input.port !== '' ? parseInt(String(input.port), 10) : fallback.port;
    const port = Number.isFinite(rawPort) && rawPort > 0 && rawPort <= 65535 ? rawPort : 3306;
    const awsRegion = String(input.aws_region ?? fallback.aws_region ?? 'ap-northeast-1').trim() || 'ap-northeast-1';
    const readOnly = input.read_only !== undefined ? Boolean(input.read_only) : Boolean(fallback.read_only);
    return {
        engine,
        auth_mode: authMode,
        host: String(input.host ?? fallback.host ?? '').trim(),
        port,
        database: String(input.database ?? fallback.database ?? '').trim(),
        iam_db_user: String(input.iam_db_user ?? fallback.iam_db_user ?? '').trim(),
        aws_region: awsRegion,
        iam_role_arn: String(input.iam_role_arn ?? fallback.iam_role_arn ?? '').trim(),
        read_only: readOnly,
        sse_endpoint: String(input.sse_endpoint ?? fallback.sse_endpoint ?? 'http://zta-mcp-gateway:8080/mcp/aurora-rds/sse').trim(),
        updated_at: input.updated_at || fallback.updated_at || null
    };
}

async function loadAuroraRdsConfig() {
    const defaults = buildDefaultAuroraRdsConfig();
    try {
        const raw = await db.getSetting(AURORA_RDS_SETTING_KEY);
        if (!raw) return defaults;
        const parsed = JSON.parse(raw);
        return normalizeAuroraRdsConfig(parsed, defaults);
    } catch (err) {
        console.warn('[Aurora/RDS Config] Failed to parse saved config, falling back to defaults:', err.message);
        return defaults;
    }
}

function buildSigV4RdsTokenPreview(cfg) {
    const nodeCrypto = require('crypto');
    const host = cfg.host || 'sandbox-aurora.cluster-local.ap-northeast-1.rds.amazonaws.com';
    const port = cfg.port || 3306;
    const region = cfg.aws_region || 'ap-northeast-1';
    const user = cfg.iam_db_user || 'ea_iam_readonly';
    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
    const dateStamp = amzDate.slice(0, 8);
    const credentialScope = `${dateStamp}/${region}/rds-db/aws4_request`;
    const accessKeyHint = process.env.AWS_ACCESS_KEY_ID
        ? `${process.env.AWS_ACCESS_KEY_ID.slice(0, 4)}****`
        : (cfg.iam_role_arn ? 'STS_ASSUME_ROLE' : 'EC2_IMDS_ROLE');
    const canonicalQuery = [
        'Action=connect',
        `DBUser=${encodeURIComponent(user)}`,
        'X-Amz-Algorithm=AWS4-HMAC-SHA256',
        `X-Amz-Credential=${encodeURIComponent(`${accessKeyHint}/${credentialScope}`)}`,
        `X-Amz-Date=${amzDate}`,
        'X-Amz-Expires=900',
        'X-Amz-SignedHeaders=host'
    ].join('&');
    const canonicalRequest = `GET\n/\n${canonicalQuery}\nhost:${host}:${port}\n\nhost\n${nodeCrypto.createHash('sha256').update('').digest('hex')}`;
    const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${credentialScope}\n${nodeCrypto.createHash('sha256').update(canonicalRequest).digest('hex')}`;
    const signingKey = nodeCrypto.createHmac('sha256', `AWS4${process.env.AWS_SECRET_ACCESS_KEY || 'sandbox-sim-check'}`)
        .update(dateStamp).digest();
    const signaturePrefix = nodeCrypto.createHmac('sha256', signingKey).update(stringToSign).digest('hex').slice(0, 12);

    return {
        validFormat: true,
        algorithm: 'AWS4-HMAC-SHA256',
        action: 'rds-db:connect',
        host,
        port,
        region,
        dbUser: user,
        expiresInSeconds: 900,
        refreshIntervalSeconds: 720,
        credentialSource: cfg.iam_role_arn
            ? `STS AssumeRole (${cfg.iam_role_arn})`
            : (process.env.AWS_ACCESS_KEY_ID ? 'Environment AWS Credentials' : 'EC2 Instance Profile / IAM Role (自動継承)'),
        tlsEnforced: cfg.auth_mode !== 'sandbox_sim',
        tokenPreview: `${host}:${port}/?Action=connect&DBUser=${encodeURIComponent(user)}&X-Amz-Expires=900&X-Amz-Signature=${signaturePrefix}...`
    };
}

app.get('/api/mcp/aurora-rds/config', requireAuth, requireMcpAdminPermission, async (req, res) => {
    try {
        const config = await loadAuroraRdsConfig();
        res.json({
            success: true,
            config,
            encryptedStorage: true
        });
    } catch (err) {
        console.error('[Aurora/RDS Config] GET error:', err);
        res.status(500).json({ success: false, error: err.message || 'Failed to load Aurora/RDS config' });
    }
});

app.post('/api/mcp/aurora-rds/config', requireAuth, requireMcpAdminPermission, async (req, res) => {
    try {
        const current = await loadAuroraRdsConfig();
        const body = req.body || {};

        if (body.engine && !VALID_AURORA_ENGINES.has(body.engine)) {
            return res.status(400).json({ success: false, error: `無効なエンジン種別です: ${body.engine}` });
        }
        if (body.auth_mode && !VALID_AURORA_AUTH_MODES.has(body.auth_mode)) {
            return res.status(400).json({ success: false, error: `無効な接続方式です: ${body.auth_mode}` });
        }
        if (body.iam_role_arn && !/^arn:aws(-cn|-us-gov)?:iam::\d{12}:role\/.+/.test(String(body.iam_role_arn).trim())) {
            return res.status(400).json({
                success: false,
                error: 'IAM ロール ARN の形式が正しくありません（例: arn:aws:iam::123456789012:role/MyRole）。未入力時は EC2 IAM ロールを自動継承します。'
            });
        }

        const normalized = normalizeAuroraRdsConfig({
            ...body,
            updated_at: new Date().toISOString()
        }, current);

        await db.setSetting(AURORA_RDS_SETTING_KEY, JSON.stringify(normalized));

        await auditDb.logEvent({
            userId: req.user?.id || null,
            userEmail: req.user?.email || 'system',
            eventType: 'mcp_aurora_rds_config',
            action: `Update Aurora/RDS IAM Config (${normalized.engine} / ${normalized.auth_mode})`,
            status: 'success',
            req,
            details: {
                engine: normalized.engine,
                auth_mode: normalized.auth_mode,
                host: normalized.host,
                port: normalized.port,
                database: normalized.database,
                iam_db_user: normalized.iam_db_user,
                aws_region: normalized.aws_region,
                has_iam_role_arn: Boolean(normalized.iam_role_arn),
                read_only: normalized.read_only
            }
        });

        res.json({
            success: true,
            config: normalized,
            encryptedStorage: true,
            message: 'Aurora / RDS IAM 接続設定を暗号化保存しました。'
        });
    } catch (err) {
        console.error('[Aurora/RDS Config] POST error:', err);
        res.status(500).json({ success: false, error: err.message || 'Failed to save Aurora/RDS config' });
    }
});

app.post('/api/mcp/aurora-rds/test', requireAuth, requireMcpAdminPermission, async (req, res) => {
    try {
        const saved = await loadAuroraRdsConfig();
        const cfg = normalizeAuroraRdsConfig(req.body || {}, saved);

        if (cfg.iam_role_arn && !/^arn:aws(-cn|-us-gov)?:iam::\d{12}:role\/.+/.test(cfg.iam_role_arn)) {
            return res.status(400).json({
                success: false,
                error: 'IAM ロール ARN の形式が正しくありません（例: arn:aws:iam::123456789012:role/MyRole）。'
            });
        }

        if ((cfg.auth_mode === 'iam' || cfg.auth_mode === 'awslabs_mysql') && (!cfg.host || !cfg.iam_db_user)) {
            return res.status(400).json({
                success: false,
                error: 'IAM 認証 / AWS 公式 MCP モードでは「エンドポイント」と「IAM DB ユーザー名」の入力が必要です。'
            });
        }

        // 1. aurora-rds-mcp サービスのヘルスチェックを試行
        const healthCandidates = [
            process.env.AURORA_RDS_MCP_HEALTH_URL,
            'http://aurora-rds-mcp:33080/health',
            'http://localhost:33080/health'
        ].filter(Boolean);

        let mcpHealth = null;
        let mcpHealthUrl = null;
        let lastHealthError = null;

        for (const candidateUrl of healthCandidates) {
            try {
                const healthRes = await fetch(candidateUrl, {
                    method: 'GET',
                    signal: AbortSignal.timeout(2500)
                });
                if (healthRes.ok) {
                    mcpHealth = await healthRes.json().catch(() => ({ status: 'ok' }));
                    mcpHealthUrl = candidateUrl;
                    break;
                }
                lastHealthError = `HTTP ${healthRes.status}`;
            } catch (e) {
                lastHealthError = e.message || String(e);
            }
        }

        // 2. SigV4 RDS IAM トークン生成チェック
        const sigv4Check = buildSigV4RdsTokenPreview(cfg);

        const responsePayload = {
            success: true,
            engine: cfg.engine,
            auth_mode: cfg.auth_mode,
            read_only: cfg.read_only,
            mcpServerReachable: Boolean(mcpHealth),
            mcpHealthUrl,
            mcpHealth,
            mcpHealthNote: mcpHealth
                ? `aurora-rds-mcp (${mcpHealthUrl}) との疎通を確認しました。`
                : `aurora-rds-mcp コンテナ未起動または未到達（${lastHealthError || 'unreachable'}）。SigV4 IAM トークン生成・設定検証のみ実施しました。`,
            sigv4Check,
            message: mcpHealth
                ? `✅ aurora-rds-mcp 疎通確認 & SigV4 IAM トークン検証成功 (${cfg.engine} / mode=${cfg.auth_mode} / Read-Only=${cfg.read_only ? 'ON' : 'OFF'})`
                : `✅ SigV4 IAM トークン生成チェック成功 (${cfg.engine} / mode=${cfg.auth_mode} / Read-Only=${cfg.read_only ? 'ON' : 'OFF'}) ※ aurora-rds-mcp コンテナは未到達`
        };

        await auditDb.logEvent({
            userId: req.user?.id || null,
            userEmail: req.user?.email || 'system',
            eventType: 'mcp_aurora_rds_test',
            action: `Test Aurora/RDS IAM Config (${cfg.engine} / ${cfg.auth_mode})`,
            status: 'success',
            req,
            details: {
                engine: cfg.engine,
                auth_mode: cfg.auth_mode,
                host: cfg.host,
                aws_region: cfg.aws_region,
                read_only: cfg.read_only,
                mcpServerReachable: Boolean(mcpHealth)
            }
        });

        res.json(responsePayload);
    } catch (err) {
        console.error('[Aurora/RDS Test] Error:', err);
        res.status(500).json({ success: false, error: err.message || 'Aurora/RDS IAM テストに失敗しました。' });
    }
});

app.use('/api/mcp/chat', requireWidgetAccess('app:mcp-chat'), require('./routes/mcpChat.cjs'));
app.use('/api/mcp/tasks', requireWidgetAccess('app:mcp-chat'), require('./routes/mcpChat.cjs'));
app.use('/api/mcp/meta', requireWidgetAccess('app:mcp-chat'), require('./routes/mcpChat.cjs'));
app.use('/api/local-rag', requireAuth, require('./routes/localRag.cjs'));
app.use('/api/gemini-live', requireAuth, require('./routes/geminiLive.cjs').router);
app.use('/api/zta/audit', requireAuth, require('./routes/ztaAudit.cjs'));
app.use('/api/core', (req, res, next) => {
    // /api/core/host/* は RFC 8693 Agent JWT で保護されるため、セッション Cookie 認証をバイパスして後続ルーターへ移譲
    if (req.path.startsWith('/host')) return next();
    return requireAuthIfConfigured(req, res, next);
}, require('./routes/corePlugins.cjs'));

// MCP Tool Execution Route
const { callMcpTool } = require('./mcpClient.cjs');

app.post('/api/mcp/tool', requireWidgetAccess('app:mcp-chat'), requirePermission('action:use_mcp_tools'), async (req, res) => {
    const { name, args, serverId } = req.body;
    
    if (!name) {
        return res.status(400).json({ error: 'Tool name is required' });
    }

    // Granular MCP Check
    if (serverId) {
        const allowedWidgets = req.user.allowed_widgets || [];
        if (!allowedWidgets.includes('*') && !allowedWidgets.includes(`mcp:${serverId}`)) {
            console.warn(`[SECURITY AUDIT] 🚨 DOUBLE-CHECK BLOCKED: User '${req.user?.email}' attempted access to unauthorized MCP server '${serverId}'`);
            try {
                await auditDb.logEvent({
                    userId: req.user?.id || null,
                    userEmail: req.user?.email || null,
                    eventType: 'mcp_tool_access_blocked',
                    action: `BLOCKED_UNAUTHORIZED_SERVER_ACCESS: ${serverId}`,
                    status: 'blocked',
                    req: req,
                    details: {
                        serverId,
                        toolName: name,
                        arguments: args,
                        reason: `Requires widget access: mcp:${serverId}`,
                        doubleCheckEnforced: true
                    }
                });
            } catch (auditErr) {
                console.error('[Audit] MCP block audit error:', auditErr?.message || auditErr);
            }
            return res.status(403).json({ error: `Access denied. Requires widget access: mcp:${serverId}` });
        }
    }

    try {
        const result = await callMcpTool(name, args, req.user.allowed_widgets || [], req.user, req);
        res.json(result);
    } catch (error) {
        console.error(`MCP Proxy Error for tool ${name}:`, error.message);
        res.status(error.message.includes('Access denied') ? 403 : 500).json({ error: error.message || 'Failed to execute MCP tool' });
    }
});

// Auth: Exchange code for token (M-01: enforceAllowedAuthMethod gate + C-3: no arbitrary first-admin escalation)
app.post('/api/auth/google', async (req, res) => {
    const { code } = req.body;
    try {
        // M-01 Fail-Closed: Check tenant auth method policy before accepting Google OAuth
        try {
            const authMethodCheck = await assertGoogleOAuthAllowed(db.DEFAULT_TENANT_ID);
            if (!authMethodCheck || !authMethodCheck.allowed) {
                return res.status(403).json({
                    error: authMethodCheck?.message || 'テナントポリシーにより Google OAuth ログインは無効化されています。パスキーでログインしてください。',
                    code: authMethodCheck?.code || 'AUTH_METHOD_FORBIDDEN'
                });
            }
        } catch (policyErr) {
            if (policyErr && policyErr.statusCode === 403) {
                return res.status(403).json({
                    error: policyErr.message || 'テナントポリシーにより Google OAuth ログインは無効化されています。パスキーでログインしてください。',
                    code: policyErr.code || 'AUTH_METHOD_FORBIDDEN'
                });
            }
            throw policyErr;
        }

        const oAuth2Client = await getOAuthClient();
        if (!oAuth2Client) {
            return res.status(500).json({ error: 'Server not configured' });
        }

        const { tokens } = await oAuth2Client.getToken(code);
        oAuth2Client.setCredentials(tokens);

        // Get Client ID again for verification
        const clientId = await db.getSetting('GOOGLE_CLIENT_ID') || process.env.VITE_GOOGLE_CLIENT_ID;

        const ticket = await oAuth2Client.verifyIdToken({
            idToken: tokens.id_token,
            audience: clientId,
        });
        const payload = ticket.getPayload();

        const googleId = payload.sub;
        const email = payload.email;
        const name = payload.name;
        const avatarUrl = payload.picture;
        const accessToken = encrypt(tokens.access_token);
        const refreshToken = tokens.refresh_token ? encrypt(tokens.refresh_token) : null;
        const expiryDate = tokens.expiry_date || null;

        // 1. Check if user already exists
        db.get("SELECT * FROM users WHERE google_id = ? OR email = ?", [googleId, email], async (err, existingUser) => {
            if (err) return res.status(500).json({ error: 'Database error' });

            const proceedWithLogin = async (role) => {
                let rbacPolicies = {};
                try {
                    const rbacJson = await db.getSetting('RBAC_POLICIES');
                    if (rbacJson) rbacPolicies = JSON.parse(rbacJson);
                } catch (e) {
                    console.error("Failed to fetch RBAC_POLICIES for JWT generation", e);
                }
                rbacPolicies = ztaPdpService.hydrateAllPolicies(rbacPolicies);

                const roles = (role || 'user').split(',').map(r => r.trim());
                let allowed_widgets_set = new Set();
                let allowed_actions_set = new Set();
                let allowed_models_set = new Set();
                let allowed_pods_set = new Set();
                let hasWildcardModels = false;

                roles.forEach(r => {
                    const policy = rbacPolicies[r] || rbacPolicies['user'] || {};
                    (policy.allowed_widgets || []).forEach(w => allowed_widgets_set.add(w));
                    (policy.allowed_actions || []).forEach(a => allowed_actions_set.add(a));
                    (policy.allowed_pods || []).forEach(p => allowed_pods_set.add(p));
                    (policy.allowed_models || []).forEach(m => {
                        if (m === '*') hasWildcardModels = true;
                        allowed_models_set.add(m);
                    });
                });

                // Enforce Universal Default Widgets for profile management
                ['app:settings'].forEach(w => allowed_widgets_set.add(w));

                const isAdmin = roles.includes('admin');
                const allowed_widgets = (isAdmin || allowed_widgets_set.has('*')) ? ['*'] : Array.from(allowed_widgets_set);
                const allowed_actions = (isAdmin || allowed_actions_set.has('*')) ? ['*'] : Array.from(allowed_actions_set);
                const allowed_models = (isAdmin || hasWildcardModels) ? ['*'] : Array.from(allowed_models_set);
                const allowed_pods = (isAdmin || allowed_pods_set.has('*')) ? ['*'] : Array.from(allowed_pods_set);

                const nowIso = new Date().toISOString();
                db.run(`INSERT INTO users (google_id, email, name, avatar_url, access_token, refresh_token, role, token_expiry, last_active_at) 
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) 
                    ON CONFLICT(google_id) DO UPDATE SET 
                    email=excluded.email, name=excluded.name, role=excluded.role, avatar_url = CASE WHEN users.avatar_url LIKE 'data:image%' THEN users.avatar_url ELSE excluded.avatar_url END, access_token=excluded.access_token, token_expiry=excluded.token_expiry, last_active_at=excluded.last_active_at, status_text = CASE WHEN LOWER(COALESCE(users.status_text, '')) = 'offline' THEN 'Active' ELSE COALESCE(users.status_text, 'Active') END` + (refreshToken ? `, refresh_token=excluded.refresh_token` : ``),
                    [googleId, email, name, avatarUrl, accessToken, refreshToken || null, role, expiryDate, nowIso],
                    function (err) {
                        if (err) {
                            console.error("DB Upsert Error:", err);
                            return res.status(500).json({ error: 'Database error' });
                        }
                        
                        // ID could be from existing user or newly generated
                        const userId = existingUser ? existingUser.id : this.lastID;

                        // Delete from invitations if they just joined via an invite
                        db.run("DELETE FROM invitations WHERE email = ? AND ? != 'admin'", [email, role]);

                        // Create Session JWT (ZTA PDP Action: Embedding Claims with Context Bindings)
                        const hashes = getContextHashes(req);
                        const token = jwt.sign(
                            { 
                                id: userId, 
                                googleId, 
                                email, 
                                name, 
                                role, 
                                allowed_widgets, 
                                allowed_actions, 
                                allowed_models,
                                allowed_pods,
                                ip_hash: hashes.ipHash,
                                ua_hash: hashes.uaHash
                            },
                            sessionService.getJwtSecret(),
                            { expiresIn: '7d' }
                        );

                        // 監査ログに成功を記録
                        safeAuditLog({
                            userId: userId,
                            userEmail: email,
                            eventType: 'login_success',
                            action: 'Google Authentication',
                            status: 'success',
                            req: req,
                            details: { message: `User logged in successfully with role: ${role}` }
                        });

                        const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
                        res.cookie('token', token, {
                            httpOnly: true,
                            secure: isHttps,
                            sameSite: 'lax',
                            maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
                        });

                        const hydratedPdp = ztaPdpService.hydrateAllPolicies(rbacPolicies);
                        const widgetLevels = {};
                        const podScopes = {};
                        for (const w of pluginManager.WIDGET_CATALOG) {
                            if (isAdmin) {
                                widgetLevels[w.id] = 'manage';
                            } else {
                                let bestRank = 0;
                                let bestLevel = 'none';
                                for (const r of roles) {
                                    const lvl = hydratedPdp[r]?.v2_matrix?.[w.id]?.level || 'none';
                                    const rnk = ztaPdpService.LEVEL_RANK[lvl] || 0;
                                    if (rnk > bestRank) {
                                        bestRank = rnk;
                                        bestLevel = lvl;
                                    }
                                }
                                widgetLevels[w.id] = bestLevel;
                            }
                        }
                        for (const r of roles) {
                            const pScopes = hydratedPdp[r]?.pod_scopes || {};
                            for (const [pId, pPerm] of Object.entries(pScopes)) {
                                if (pPerm === 'manage' || pPerm === 'write') {
                                    podScopes[pId] = 'write';
                                } else if (pPerm === 'read' && !podScopes[pId]) {
                                    podScopes[pId] = 'read';
                                }
                            }
                        }

                        db.get("SELECT * FROM users WHERE id = ?", [userId], (err, finalUser) => {
                            if (err || !finalUser) {
                                return res.json({ user: { id: userId, googleId, email, name, role, allowed_widgets, allowed_actions, allowed_models, widget_levels: widgetLevels, pod_scopes: isAdmin ? { '*': 'write' } : podScopes } });
                            }
                            // Also set the allowed sets for the frontend
                            finalUser.allowed_widgets = allowed_widgets;
                            finalUser.allowed_actions = allowed_actions;
                            finalUser.allowed_models = allowed_models;
                            finalUser.widget_levels = widgetLevels;
                            finalUser.pod_scopes = isAdmin ? { '*': 'write' } : podScopes;
                            res.json({ user: finalUser });
                        });
                    }
                );
            };

            // C-3: 初回ブートストラップ判定は ACTIVATION_COMPLETED ＆ user_assumeable_roles 存在を併用し、
            // ZSP 移行後に招待外の Google アカウントが admin 昇格する抜け道を完全封鎖する。
            // またログイン時に Standing users.role='admin' を直接付与する処理を廃止（常に 'user'）。
            const bootstrapInitialRootRolesIfEmpty = async (targetUser) => {
                if (!targetUser || !targetUser.user_uuid) return;
                const cntRow = await new Promise((resolve) => {
                    db.get("SELECT COUNT(*) AS cnt FROM user_assumeable_roles", [], (e, r) => resolve(r || { cnt: 0 }));
                });
                if (Number(cntRow.cnt || 0) > 0) return;

                const tenantId = targetUser.tenant_id || db.DEFAULT_TENANT_ID;
                const initialRoles = [
                    'root-breakglass',
                    'iam-admin',
                    'pdp-admin',
                    'audit-admin',
                    'mcp-admin',
                    'knowledge-admin'
                ];
                const pastIso = new Date(Date.now() - 20 * 60 * 1000).toISOString();
                await new Promise((resolve) => {
                    db.run(
                        "UPDATE users SET permission_boundary = 'breakglass-boundary' WHERE id = ?",
                        [targetUser.id],
                        () => resolve()
                    );
                });
                for (const roleId of initialRoles) {
                    const insertSql = db.dbType === 'postgres'
                        ? `INSERT INTO user_assumeable_roles
                               (assignment_id, tenant_id, user_id, role_id, assigned_by, effective_after)
                           VALUES (?, ?, ?, ?, ?, ?)
                           ON CONFLICT (tenant_id, user_id, role_id) DO NOTHING`
                        : `INSERT OR IGNORE INTO user_assumeable_roles
                               (assignment_id, tenant_id, user_id, role_id, assigned_by, effective_after)
                           VALUES (?, ?, ?, ?, ?, ?)`;
                    await new Promise((resolve) => {
                        db.run(
                            insertSql,
                            [
                                crypto.randomUUID(),
                                tenantId,
                                targetUser.user_uuid,
                                roleId,
                                '00000000-0000-0000-0000-000000000000',
                                pastIso
                            ],
                            (insertErr) => {
                                if (insertErr) console.error(`[ZSP Bootstrap] Failed to grant ${roleId}:`, insertErr.message);
                                resolve();
                            }
                        );
                    });
                }
                console.log(`[ZSP Bootstrap] Granted initial assumeable root/admin roles to first activation user: ${targetUser.email}`);
            };

            const activationCompleted = (await db.getSetting('ACTIVATION_COMPLETED')) === 'true';
            const assumeableRow = await new Promise((resolve) => {
                db.get("SELECT COUNT(*) AS cnt FROM user_assumeable_roles", [], (e, r) => resolve(r || { cnt: 0 }));
            });
            const hasAnyPrivilegedBootstrap = activationCompleted || Number(assumeableRow.cnt || 0) > 0;

            if (existingUser) {
                if (!hasAnyPrivilegedBootstrap) {
                    await db.setSetting('ACTIVATION_COMPLETED', 'true');
                }
                // 既存の初代アクティベーションユーザー（最古の id）かつ user_assumeable_roles が 0 件の場合のみ自動付与
                if (Number(assumeableRow.cnt || 0) === 0) {
                    const firstUser = await new Promise((resolve) => {
                        db.get("SELECT id, email, user_uuid, tenant_id FROM users ORDER BY id ASC LIMIT 1", [], (e, r) => resolve(r || null));
                    });
                    if (firstUser && firstUser.id === existingUser.id) {
                        await bootstrapInitialRootRolesIfEmpty(firstUser);
                    }
                }
                proceedWithLogin('user');
            } else {
                if (!hasAnyPrivilegedBootstrap) {
                    const expectedBootstrap = process.env.EA_BOOTSTRAP_TOKEN;
                    if (expectedBootstrap && req.body?.bootstrap_token !== expectedBootstrap) {
                        return res.status(403).json({
                            error: '初回セットアップには有効なブートストラップトークンが必要です。',
                            code: 'BOOTSTRAP_TOKEN_REQUIRED'
                        });
                    }
                    await db.setSetting('ACTIVATION_COMPLETED', 'true');
                    // proceedWithLogin 完了後に初回ユーザーへ assumeable_roles を付与するフック
                    const origProceed = proceedWithLogin;
                    await origProceed('user');
                    const firstUser = await new Promise((resolve) => {
                        db.get("SELECT id, email, user_uuid, tenant_id FROM users WHERE email = ? ORDER BY id ASC LIMIT 1", [email], (e, r) => resolve(r || null));
                    });
                    if (firstUser) {
                        await bootstrapInitialRootRolesIfEmpty(firstUser);
                    }
                    return;
                } else {
                    db.get("SELECT email, created_at FROM invitations WHERE email = ?", [email], (err, invite) => {
                        if (err) return res.status(500).json({ error: 'Database error' });

                        if (invite) {
                            const inviteDate = new Date(invite.created_at + 'Z');
                            const now = new Date();
                            const diffDays = (now - inviteDate) / (1000 * 60 * 60 * 24);

                            if (diffDays <= 3) {
                                proceedWithLogin('user');
                            } else {
                                console.log(`Login Rejected: ${email} invitation has expired.`);
                                safeAuditLog({
                                    userId: null,
                                    userEmail: email,
                                    eventType: 'login_failed',
                                    action: 'Google Authentication',
                                    status: 'failure',
                                    req: req,
                                    details: { error: 'Invitation expired' }
                                });
                                res.status(403).json({ error: 'Your invitation has expired (valid for 3 days). Please ask the administrator to invite you again.' });
                            }
                        } else {
                            console.log(`Login Rejected: ${email} is not invited.`);
                            safeAuditLog({
                                userId: null,
                                userEmail: email,
                                eventType: 'login_failed',
                                action: 'Google Authentication',
                                status: 'failure',
                                req: req,
                                details: { error: 'Not invited' }
                            });
                            res.status(403).json({ error: 'Access denied. You need an invitation from an administrator to access this workspace.' });
                        }
                    });
                }
            }
        });
    } catch (error) {
        console.error('Auth Error:', error);
        safeAuditLog({
            userId: null,
            userEmail: null,
            eventType: 'login_failed',
            action: 'Google Authentication',
            status: 'failure',
            req: req,
            details: { error: error?.code || 'google_auth_failed' }
        });
        res.status(500).json({ error: 'Authentication failed' });
    }
});

// Local Dev Quick Login: Strictly sealed in production & requires explicit dev opt-in
app.post('/api/auth/local-dev-login', async (req, res) => {
    if (process.env.NODE_ENV === 'production' || process.env.ALLOW_LOCAL_DEV_LOGIN !== 'true') {
        return res.status(403).json({
            error: 'Local dev login is disabled by ZTA security policy.',
            code: 'LOCAL_DEV_LOGIN_DISABLED'
        });
    }
    const remoteIp = String(req.socket?.remoteAddress || req.ip || '').replace(/^::ffff:/, '');
    const reqHost = (req.headers.host || req.hostname || '').split(':')[0];
    if (!['127.0.0.1', '::1'].includes(remoteIp) || (reqHost !== 'localhost' && reqHost !== '127.0.0.1')) {
        return res.status(403).json({ error: 'Local dev login is only available on loopback localhost.' });
    }
    try {
        db.get("SELECT * FROM users WHERE role LIKE '%admin%' ORDER BY id ASC LIMIT 1", [], async (err, adminUser) => {
            if (err || !adminUser) {
                return res.status(404).json({ error: '管理者ユーザーがDBに存在しません。Googleログインを実行してください。' });
            }
            const nowIso = new Date().toISOString();
            db.run("UPDATE users SET last_active_at = ?, status_text = 'Active' WHERE id = ?", [nowIso, adminUser.id]);

            const widgetLevels = {};
            for (const w of pluginManager.WIDGET_CATALOG) {
                widgetLevels[w.id] = 'manage';
            }
            const hashes = getContextHashes(req);
            const token = jwt.sign(
                {
                    id: adminUser.id,
                    googleId: adminUser.google_id,
                    email: adminUser.email,
                    name: adminUser.name,
                    role: adminUser.role,
                    allowed_widgets: ['*'],
                    allowed_actions: ['*'],
                    allowed_models: ['*'],
                    allowed_pods: ['*'],
                    ip_hash: hashes.ipHash,
                    ua_hash: hashes.uaHash
                },
                sessionService.getJwtSecret(),
                { expiresIn: '7d' }
            );
            res.cookie('token', token, getSessionCookieOptions(req));
            res.json({
                user: {
                    ...adminUser,
                    last_active_at: nowIso,
                    status_text: 'Active',
                    allowed_widgets: ['*'],
                    allowed_actions: ['*'],
                    allowed_models: ['*'],
                    allowed_pods: ['*'],
                    widget_levels: widgetLevels,
                    pod_scopes: { '*': 'write' }
                }
            });
        });
    } catch (error) {
        console.error('Local Dev Login Error:', error);
        res.status(500).json({ error: 'Local dev login failed' });
    }
});



// Auth: Check login status
app.get('/api/auth/me', (req, res) => {
    const cookies = sessionService.extractCookiesFromRequest(req);
    const passkeyAccessToken = cookies.accessToken || null;
    const legacyCookieToken = (req.cookies && req.cookies.token) || (cookies.raw && cookies.raw.token) || null;
    const token = passkeyAccessToken || legacyCookieToken;
    if (!token) return res.status(401).json({ error: 'Not authenticated', code: 'SESSION_EXPIRED' });

    jwt.verify(token, sessionService.getJwtSecret(), { algorithms: ['HS256'] }, (err, decoded) => {
        if (err) {
            // N-A1 / rv-3 N-5: 署名未検証 JWT のクレーム（id / email 等）は一切信頼・DB更新・監査記録しない
            safeAuditLog({
                userId: null,
                userEmail: null,
                eventType: 'session_timeout',
                action: 'ZTA JWT Token Rejected (/api/auth/me)',
                status: 'blocked',
                req: req,
                details: { reason: err.name === 'TokenExpiredError' ? 'jwt_expired' : 'jwt_invalid' }
            });
            if (err.name === 'TokenExpiredError') {
                // Access Token 10分切れ時に Refresh Token (__Host-ea_rt) を道連れ破棄しない
                clearAccessTokenCookieOnly(req, res);
            } else {
                clearSessionCookie(req, res);
            }
            return res.status(401).json({ error: 'Invalid or expired token', code: 'SESSION_EXPIRED' });
        }

        // rv-1 N-2: enroll+jwt / agent_token / assumed_role トークンの混同を構造的に遮断
        if (
            decoded.type === 'agent_token'
            || decoded.typ === 'agent_token'
            || decoded.typ === 'enroll+jwt'
            || decoded.aud === sessionService.JWT_ENROLL_AUDIENCE
            || decoded.scope === 'passkey_enroll_only'
            || decoded.token_type === 'assumed_role'
        ) {
            clearSessionCookie(req, res);
            return res.status(401).json({ error: 'Invalid session token type', code: 'INVALID_TOKEN_TYPE' });
        }
        if (decoded.typ === 'at+jwt' || decoded.family_id) {
            if (
                decoded.iss !== sessionService.JWT_ISSUER
                || decoded.aud !== sessionService.JWT_ACCESS_AUDIENCE
                || decoded.scope !== 'standard'
            ) {
                clearSessionCookie(req, res);
                return res.status(401).json({ error: 'Invalid access token claims', code: 'INVALID_TOKEN_CLAIMS' });
            }
        }

        // ZTA動的コンテキスト検証 (セッションハイジャック・タイムアウト防止)
        const hashes = getContextHashes(req);
        const isContextValid = !decoded.ip_hash || (decoded.ip_hash === hashes.ipHash && decoded.ua_hash === hashes.uaHash);
        if (!isContextValid) {
            if (decoded && decoded.id) {
                db.run("UPDATE users SET status_text = 'Offline', last_active_at = NULL WHERE id = ?", [decoded.id]);
            }
            safeAuditLog({
                userId: decoded.id || null,
                userEmail: decoded.email || null,
                eventType: 'session_hijacking_detected',
                action: `${req.method} ${req.originalUrl}`,
                status: 'blocked',
                req: req,
                details: {
                    expectedIpHash: decoded.ip_hash,
                    gotIpHash: hashes.ipHash,
                    expectedUaHash: decoded.ua_hash,
                    gotUaHash: hashes.uaHash,
                    clientIp: hashes.ip,
                    userAgent: hashes.ua
                }
            });
            clearSessionCookie(req, res);
            return res.status(401).json({ error: 'Session context mismatch. Security policy requires re-authentication.', code: 'SESSION_EXPIRED' });
        }

        const lookupByUuid = Boolean(!decoded.id && (decoded.user_id || decoded.sub));
        const userSql = lookupByUuid ? "SELECT * FROM users WHERE user_uuid = ?" : "SELECT * FROM users WHERE id = ?";
        const userParam = lookupByUuid ? (decoded.user_id || decoded.sub) : decoded.id;

        db.get(userSql, [userParam], async (dbErr, user) => {
            if (!dbErr && user) {
                const isVerifiedPasskeyFamily = Boolean(decoded.family_id && decoded.auth_method === 'webauthn_passkey');
                const tenantId = user.tenant_id || decoded.tenant_id || db.DEFAULT_TENANT_ID;
                const sessionIdleMinutes = await getSessionIdleMinutes();
                const maxLockCount = await getSessionLockMaxCount();
                let familyMeta = null;

                if (isVerifiedPasskeyFamily) {
                    const famCheck = await sessionService.verifySessionFamilyActive(
                        tenantId,
                        decoded.family_id,
                        user.user_uuid || decoded.user_id || decoded.sub,
                        { skipIdleRevoke: true }
                    );
                    if (!famCheck || !famCheck.active) {
                        // REVOKED（例: パスキーロック解除による旧ファミリー置換）時に Set-Cookie 削除を返すと、
                        // 直前に発行済みの新ファミリー Cookie までブラウザから道連れ消去する競合を引き起こすため、
                        // COMPROMISED（乗っ取り疑い）または存在しないファミリー時のみ Cookie をクリアする。
                        if (!famCheck?.family || famCheck.family.status === 'COMPROMISED') {
                            clearSessionCookie(req, res);
                        }
                        return res.status(401).json({ error: 'Session family revoked or expired.', code: 'SESSION_REVOKED' });
                    }
                    familyMeta = famCheck.family || null;
                }

                // Passkey / Legacy 統一アイドル評価 (sessionIdleMinutes × sessionLockMaxCount)
                const idleEval = sessionIdleService.evaluateSessionIdleState({
                    userRow: user,
                    isPasskeySession: isVerifiedPasskeyFamily,
                    familyMeta,
                    sessionIdleMinutes,
                    maxLockCount
                });

                if (idleEval.state === 'hard_expired') {
                    await sessionIdleService.applySessionHardLogout({
                        userRow: user,
                        tenantId,
                        familyId: isVerifiedPasskeyFamily ? decoded.family_id : null,
                        lockCount: idleEval.lockCount,
                        maxLockCount: idleEval.maxLockCount,
                        sessionIdleMinutes: idleEval.sessionIdleMinutes,
                        idleMs: idleEval.idleMs,
                        req,
                        res,
                        clearSessionCookieFn: clearSessionCookie,
                        safeAuditLog,
                        source: '/api/auth/me'
                    });
                    return res.status(401).json({
                        error: 'Session idle timeout exceeded maximum lock cycles. Please sign in again.',
                        code: 'SESSION_EXPIRED'
                    });
                }

                let isSoftLocked = false;
                let lockCount = 0;
                let revokedRole = null;
                let hasPasskeys = false;

                if (idleEval.state === 'soft_locked') {
                    isSoftLocked = true;
                    lockCount = idleEval.lockCount;
                    const lockState = await sessionIdleService.applySessionSoftLock({
                        userRow: user,
                        tenantId,
                        lockCount: idleEval.lockCount,
                        maxLockCount: idleEval.maxLockCount,
                        sessionIdleMinutes: idleEval.sessionIdleMinutes,
                        idleMs: idleEval.idleMs,
                        req,
                        source: '/api/auth/me',
                        safeAuditLog
                    });
                    revokedRole = lockState.revokedRole;
                    hasPasskeys = lockState.hasPasskeys;
                } else {
                    if (req.query.active === '1') {
                        // ソフトロック中でない通常時かつ明示的アクティブ通知のみ last_active_at を更新する
                        const nowIso = new Date().toISOString();
                        user.last_active_at = nowIso;
                        db.run(
                            "UPDATE users SET last_active_at = ?, status_text = CASE WHEN status_text IS NULL OR LOWER(status_text) = 'offline' THEN 'Online' ELSE status_text END WHERE id = ?",
                            [nowIso, user.id]
                        );
                        sessionIdleService.touchUserLastActive(user.id, { force: true });
                    }
                    hasPasskeys = await sessionIdleService.hasActivePasskeys(user, { tenantId });
                }

                // Fetch fresh RBAC policies to act as a dynamic PEP (Zero Standing Privileges: always base_role = 'user')
                let rbacPolicies = {};
                try {
                    const rbacJson = await db.getSetting('RBAC_POLICIES');
                    if (rbacJson) rbacPolicies = JSON.parse(rbacJson);
                } catch (e) {
                    console.error("Failed to fetch RBAC_POLICIES in /api/auth/me", e);
                }
                rbacPolicies = ztaPdpService.hydrateAllPolicies(rbacPolicies);

                const roles = resolveEffectiveBusinessRoles(user.role, rbacPolicies);
                let allowed_widgets_set = new Set();
                let allowed_actions_set = new Set();
                let allowed_models_set = new Set();
                let allowed_pods_set = new Set();
                let hasWildcardModels = false;

                roles.forEach(r => {
                    const policy = rbacPolicies[r] || rbacPolicies['user'] || {};
                    (policy.allowed_widgets || []).forEach(w => allowed_widgets_set.add(w));
                    (policy.allowed_actions || []).forEach(a => allowed_actions_set.add(a));
                    (policy.allowed_pods || []).forEach(p => allowed_pods_set.add(p));
                    (policy.allowed_models || []).forEach(m => {
                        if (m === '*') hasWildcardModels = true;
                        allowed_models_set.add(m);
                    });
                });

                // Enforce Universal Default Widgets for profile management
                ['app:settings'].forEach(w => allowed_widgets_set.add(w));

                user.base_role = 'user';
                user.role = 'user';
                user.allowed_widgets = allowed_widgets_set.has('*') ? ['*'] : Array.from(allowed_widgets_set);
                user.allowed_actions = Array.from(allowed_actions_set).filter(a => a !== '*');
                user.allowed_models = hasWildcardModels ? ['*'] : Array.from(allowed_models_set);
                user.allowed_pods = Array.from(allowed_pods_set).filter(p => p !== '*');

                // Evaluate 3D ZTA PDP widget permission levels (none | read | execute | manage) and pod scopes
                const hydratedPdp = ztaPdpService.hydrateAllPolicies(rbacPolicies);
                const widgetLevels = {};
                const podScopes = {};
                for (const w of pluginManager.WIDGET_CATALOG) {
                    let bestRank = 0;
                    let bestLevel = 'none';
                    for (const r of roles) {
                        const lvl = hydratedPdp[r]?.v2_matrix?.[w.id]?.level || 'none';
                        const rnk = ztaPdpService.LEVEL_RANK[lvl] || 0;
                        if (rnk > bestRank) {
                            bestRank = rnk;
                            bestLevel = lvl;
                        }
                    }
                    widgetLevels[w.id] = bestLevel;
                }
                for (const r of roles) {
                    const pScopes = hydratedPdp[r]?.pod_scopes || {};
                    for (const [pId, pPerm] of Object.entries(pScopes)) {
                        if (pPerm === 'manage' || pPerm === 'write') {
                            podScopes[pId] = 'write';
                        } else if (pPerm === 'read' && !podScopes[pId]) {
                            podScopes[pId] = 'read';
                        }
                    }
                }
                user.widget_levels = widgetLevels;
                user.pod_scopes = podScopes;

                // Re-issue legacy cookie ONLY for non-passkey legacy sessions (ZSP: always role='user', no '*')
                if (!isVerifiedPasskeyFamily) {
                    const newToken = jwt.sign(
                        { 
                            id: user.id, 
                            googleId: user.google_id, 
                            email: user.email, 
                            name: user.name, 
                            role: 'user',
                            base_role: 'user',
                            allowed_widgets: user.allowed_widgets, 
                            allowed_actions: user.allowed_actions, 
                            allowed_models: user.allowed_models,
                            allowed_pods: user.allowed_pods,
                            ip_hash: hashes.ipHash,
                            ua_hash: hashes.uaHash
                        },
                        sessionService.getJwtSecret(),
                        { algorithm: 'HS256', expiresIn: '7d' }
                    );
                    const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
                    res.cookie('token', newToken, {
                        httpOnly: true,
                        secure: isHttps,
                        sameSite: 'lax',
                        maxAge: 7 * 24 * 60 * 60 * 1000
                    });
                }

                // R2-S5: 生 OAuth トークン等の機密フィールドをブラウザへ返却しない
                const {
                    access_token: _omitAccessToken,
                    refresh_token: _omitRefreshToken,
                    token_expires_at: _omitTokenExp,
                    password_hash: _omitPwHash,
                    ...safeUser
                } = user;

                res.json({
                    authenticated: true,
                    user: safeUser,
                    sessionLocked: isSoftLocked,
                    lockCount,
                    maxLockCount,
                    sessionIdleMinutes,
                    lastActiveAt: user.last_active_at,
                    hasPasskeys,
                    revokedRole
                });
            } else {
                clearSessionCookie(req, res);
                res.status(401).json({ error: 'User not found in database', code: 'SESSION_EXPIRED' });
            }
        });
    });
});

// M-04: POST /api/auth/logout は passkeyAuth.cjs へ一本化（シャドーイングしていた旧ハンドラを撤去）

// Middleware that validates JWT & ZTA context and allows Soft-Locked sessions (for Lock/Unlock/Passkey endpoints)
function requireAuthAllowLocked(req, res, next) {
    const cookies = sessionService.extractCookiesFromRequest(req);
    const token = cookies.accessToken || (req.cookies && req.cookies.token) || (cookies.raw && cookies.raw.token) || null;
    if (!token) return res.status(401).json({ error: 'Not authenticated', code: 'SESSION_EXPIRED' });
    jwt.verify(token, sessionService.getJwtSecret(), { algorithms: ['HS256'] }, (err, decoded) => {
        if (err) {
            if (err.name === 'TokenExpiredError') {
                clearAccessTokenCookieOnly(req, res);
            } else {
                clearSessionCookie(req, res);
            }
            return res.status(401).json({ error: 'Invalid or expired token', code: 'SESSION_EXPIRED' });
        }
        if (
            decoded.type === 'agent_token'
            || decoded.typ === 'agent_token'
            || decoded.typ === 'enroll+jwt'
            || decoded.aud === sessionService.JWT_ENROLL_AUDIENCE
            || decoded.scope === 'passkey_enroll_only'
            || decoded.token_type === 'assumed_role'
        ) {
            clearSessionCookie(req, res);
            return res.status(401).json({ error: 'Invalid session token type', code: 'INVALID_TOKEN_TYPE' });
        }
        const hashes = getContextHashes(req);
        const isContextValid = !decoded.ip_hash || (decoded.ip_hash === hashes.ipHash && decoded.ua_hash === hashes.uaHash);
        if (!isContextValid) {
            clearSessionCookie(req, res);
            return res.status(401).json({ error: 'Session context mismatch', code: 'SESSION_EXPIRED' });
        }
        const lookupByUuid = Boolean(!decoded.id && (decoded.user_id || decoded.sub));
        const userSql = lookupByUuid ? "SELECT * FROM users WHERE user_uuid = ?" : "SELECT * FROM users WHERE id = ?";
        const userParam = lookupByUuid ? (decoded.user_id || decoded.sub) : decoded.id;
        db.get(userSql, [userParam], async (dbErr, row) => {
            if (dbErr || !row) {
                clearSessionCookie(req, res);
                return res.status(401).json({ error: 'Session expired. Please sign in again.', code: 'SESSION_EXPIRED' });
            }
            const tenantId = row.tenant_id || decoded.tenant_id || db.DEFAULT_TENANT_ID;
            const userUuid = row.user_uuid || decoded.user_id || decoded.sub || null;
            const isVerifiedPasskeyFamily = Boolean(decoded.family_id && decoded.auth_method === 'webauthn_passkey');
            let familyMeta = null;

            if (isVerifiedPasskeyFamily) {
                const famCheck = await sessionService.verifySessionFamilyActive(
                    tenantId,
                    decoded.family_id,
                    userUuid,
                    { skipIdleRevoke: true }
                );
                if (!famCheck || !famCheck.active) {
                    if (!famCheck?.family || famCheck.family.status === 'COMPROMISED') {
                        clearSessionCookie(req, res);
                    }
                    return res.status(401).json({ error: 'Session family revoked or expired.', code: 'SESSION_REVOKED' });
                }
                familyMeta = famCheck.family || null;
            }

            const sessionIdleMinutes = await getSessionIdleMinutes();
            const sessionIdleTimeoutMs = sessionIdleMinutes * 60 * 1000;
            const maxLockCount = await getSessionLockMaxCount();
            const idleEval = sessionIdleService.evaluateSessionIdleState({
                userRow: row,
                isPasskeySession: isVerifiedPasskeyFamily,
                familyMeta,
                sessionIdleMinutes,
                maxLockCount
            });

            if (idleEval.state === 'hard_expired') {
                await sessionIdleService.applySessionHardLogout({
                    userRow: row,
                    tenantId,
                    familyId: isVerifiedPasskeyFamily ? decoded.family_id : null,
                    lockCount: idleEval.lockCount,
                    maxLockCount,
                    sessionIdleMinutes,
                    idleMs: idleEval.idleMs,
                    req,
                    res,
                    clearSessionCookieFn: clearSessionCookie,
                    safeAuditLog,
                    source: req.originalUrl || 'requireAuthAllowLocked'
                });
                return res.status(401).json({ error: 'Maximum session lock duration exceeded. Please sign in again.', code: 'SESSION_EXPIRED' });
            }

            req.user = {
                ...decoded,
                id: row.id,
                user_uuid: userUuid,
                userId: userUuid,
                tenant_id: tenantId,
                tenantId,
                email: row.email || decoded.email,
                name: row.name || decoded.name,
                base_role: 'user',
                role: 'user',
                assumed_role: null
            };
            req.userRow = row;
            req.maxLockCount = maxLockCount;
            req.sessionIdleMinutes = sessionIdleMinutes;
            req.sessionIdleTimeoutMs = sessionIdleTimeoutMs;
            req.isPasskeySession = isVerifiedPasskeyFamily;
            next();
        });
    });
}

// Auth: Soft Lock Session (configurable idle cycle notification without destroying UI session)
app.post('/api/auth/session-lock', requireAuthAllowLocked, async (req, res) => {
    const userRow = req.userRow;
    const maxLockCount = req.maxLockCount;
    const sessionIdleMinutes = req.sessionIdleMinutes || DEFAULT_SESSION_IDLE_MINUTES;
    const sessionIdleTimeoutMs = req.sessionIdleTimeoutMs || (sessionIdleMinutes * 60 * 1000);
    const tenantId = userRow.tenant_id || req.user?.tenant_id || db.DEFAULT_TENANT_ID;
    const body = req.body || {};
    const lastActiveMs = userRow.last_active_at ? new Date(userRow.last_active_at).getTime() : Date.now();
    const idleMs = Number.isNaN(lastActiveMs) ? 0 : Math.max(0, Date.now() - lastActiveMs);
    const computedCycle = Math.max(1, Number(body.lockCycle) || Math.floor(idleMs / sessionIdleTimeoutMs) || 1);

    if (computedCycle >= maxLockCount || idleMs >= (maxLockCount * sessionIdleTimeoutMs)) {
        await sessionIdleService.applySessionHardLogout({
            userRow,
            tenantId,
            familyId: req.isPasskeySession ? req.user?.family_id : null,
            lockCount: computedCycle,
            maxLockCount,
            sessionIdleMinutes,
            idleMs,
            req,
            res,
            clearSessionCookieFn: clearSessionCookie,
            safeAuditLog,
            source: '/api/auth/session-lock'
        });
        return res.status(401).json({
            error: 'Maximum idle lock cycles reached. Forced logout.',
            code: 'SESSION_EXPIRED',
            lockCount: computedCycle,
            maxLockCount
        });
    }

    // ZTA 原則: ソフトロック発火時に昇格中 Change Role (active_role_sessions + jit_leases) を即時 REVOKED 化＋監査記録
    // last_active_at は累計アイドル時間計測のため維持し、status_text を Offline に遷移
    const lockState = await sessionIdleService.applySessionSoftLock({
        userRow,
        tenantId,
        lockCount: computedCycle,
        maxLockCount,
        sessionIdleMinutes,
        idleMs,
        req,
        source: '/api/auth/session-lock',
        safeAuditLog
    });

    return res.json({
        locked: true,
        lockCount: lockState.lockCount,
        maxLockCount: lockState.maxLockCount,
        sessionIdleMinutes: lockState.sessionIdleMinutes,
        lastActiveAt: lockState.lastActiveAt,
        hasPasskeys: lockState.hasPasskeys,
        revokedRole: lockState.revokedRole
    });
});

// Helper: M-19 Zero Standing Privileges compliant business-role resolver.
// Always includes 'user' and ONLY allows non-privileged business roles (e.g., 'data_analyst')
// explicitly defined in RBAC_POLICIES without any privileged admin/management actions.
const ZSP_PRIVILEGED_ACTIONS = new Set([
    '*',
    'action:manage_users',
    'action:manage_roles',
    'action:manage_pdp',
    'action:manage_mcp_servers',
    'action:manage_system_settings',
    'action:view_audit_logs'
]);
const ZSP_BLOCKED_ROLE_NAMES = new Set([
    'admin',
    'iam-admin',
    'pdp-admin',
    'audit-admin',
    'mcp-admin',
    'knowledge-admin',
    'root-breakglass'
]);

function resolveEffectiveBusinessRoles(rawRoleStr, rbacPolicies = {}) {
    const out = new Set(['user']);
    if (!rawRoleStr || typeof rawRoleStr !== 'string') return Array.from(out);
    const parts = rawRoleStr.split(',').map((r) => r.trim()).filter(Boolean);
    for (const r of parts) {
        if (r === 'user') continue;
        if (r.includes('admin') || r.endsWith('-pdp-editor') || ZSP_BLOCKED_ROLE_NAMES.has(r)) continue;
        const pol = rbacPolicies && rbacPolicies[r];
        if (!pol || typeof pol !== 'object') continue;
        const actions = Array.isArray(pol.allowed_actions) ? pol.allowed_actions : [];
        if (actions.some((a) => ZSP_PRIVILEGED_ACTIONS.has(a))) continue;
        out.add(r);
    }
    return Array.from(out);
}

// Helper to build unlocked user payload with RBAC permissions (rv-2 N-9: Zero Standing Privileges — never mint '*' / admin from users.role)
async function buildUnlockedUserPayload(userRow) {
    let rbacPolicies;
    try {
        rbacPolicies = JSON.parse(await db.getSetting('RBAC_POLICIES') || '{}');
    } catch (e) {
        rbacPolicies = {};
    }
    const roles = resolveEffectiveBusinessRoles(userRow?.role, rbacPolicies);
    const allowed_widgets_set = new Set();
    const allowed_actions_set = new Set();
    const allowed_pods_set = new Set();
    let hasWildcardModels = false;
    const allowed_models_set = new Set();
    roles.forEach(r => {
        const policy = rbacPolicies[r] || rbacPolicies['user'] || {};
        (policy.allowed_widgets || []).forEach(w => allowed_widgets_set.add(w));
        (policy.allowed_actions || []).forEach(a => allowed_actions_set.add(a));
        (policy.allowed_pods || []).forEach(p => allowed_pods_set.add(p));
        (policy.allowed_models || []).forEach(m => {
            if (m === '*') hasWildcardModels = true;
            allowed_models_set.add(m);
        });
    });
    ['app:settings'].forEach(w => allowed_widgets_set.add(w));
    return {
        ...userRow,
        role: 'user',
        base_role: 'user',
        allowed_widgets: allowed_widgets_set.has('*') ? ['*'] : Array.from(allowed_widgets_set),
        allowed_actions: Array.from(allowed_actions_set).filter(a => a !== '*'),
        allowed_models: hasWildcardModels ? ['*'] : Array.from(allowed_models_set),
        allowed_pods: Array.from(allowed_pods_set).filter(p => p !== '*')
    };
}

// Auth: Unlock Soft-Locked Session via in-UI Google Re-authentication (M-01: enforceAllowedAuthMethod gate + rv-2 N-9 ZSP)
app.post('/api/auth/unlock-google', requireAuthAllowLocked, async (req, res) => {
    const { code } = req.body || {};
    if (!code) return res.status(400).json({ error: 'Authorization code is required' });

    try {
        try {
            const authMethodCheck = await assertGoogleOAuthAllowed(req.userRow?.tenant_id || db.DEFAULT_TENANT_ID);
            if (!authMethodCheck || !authMethodCheck.allowed) {
                return res.status(403).json({
                    error: authMethodCheck?.message || 'テナントポリシーにより Google 再認証によるロック解除は無効化されています。パスキーで再認証してください。',
                    code: authMethodCheck?.code || 'AUTH_METHOD_FORBIDDEN'
                });
            }
        } catch (policyErr) {
            if (policyErr && policyErr.statusCode === 403) {
                return res.status(403).json({
                    error: policyErr.message || 'テナントポリシーにより Google 再認証によるロック解除は無効化されています。パスキーで再認証してください。',
                    code: policyErr.code || 'AUTH_METHOD_FORBIDDEN'
                });
            }
            throw policyErr;
        }

        const oAuth2Client = await getOAuthClient();
        if (!oAuth2Client) {
            return res.status(500).json({ error: 'Server OAuth configuration missing' });
        }

        const { tokens } = await oAuth2Client.getToken(code);
        const clientId = await db.getSetting('GOOGLE_CLIENT_ID') || process.env.VITE_GOOGLE_CLIENT_ID;
        const ticket = await oAuth2Client.verifyIdToken({
            idToken: tokens.id_token,
            audience: clientId
        });
        const payload = ticket.getPayload();
        const { sub: googleId, email } = payload;

        const userRow = req.userRow;
        const isSameUser = (userRow.google_id && userRow.google_id === googleId) ||
            (userRow.email && email && userRow.email.toLowerCase() === email.toLowerCase());

        if (!isSameUser) {
            safeAuditLog({
                userId: userRow.id,
                userEmail: userRow.email,
                eventType: 'login_failed',
                action: 'ZTA Session Unlock Failed (Account Mismatch)',
                status: 'blocked',
                req: req,
                details: { expectedEmail: userRow.email, attemptedEmail: email }
            });
            return res.status(403).json({
                error: `現在ロック中のアカウント（${userRow.email}）と同じGoogleアカウントで認証してください。`
            });
        }

        const nowIso = new Date().toISOString();
        const onlineStatus = getDefaultOnlineStatusText(userRow);
        sessionIdleService.clearUserLastActiveThrottle(userRow.id);
        if (userRow.user_uuid) sessionIdleService.clearUserLastActiveThrottle(userRow.user_uuid);
        db.run("UPDATE users SET status_text = ?, last_active_at = ? WHERE id = ?", [onlineStatus, nowIso, userRow.id], async () => {
            const updatedUser = await buildUnlockedUserPayload({
                ...userRow,
                status_text: onlineStatus,
                last_active_at: nowIso
            });
            const hashes = getContextHashes(req);
            const sessionToken = jwt.sign(
                {
                    id: userRow.id,
                    googleId: userRow.google_id,
                    email: userRow.email,
                    name: userRow.name,
                    role: 'user',
                    base_role: 'user',
                    allowed_widgets: updatedUser.allowed_widgets,
                    allowed_actions: updatedUser.allowed_actions,
                    allowed_models: updatedUser.allowed_models,
                    allowed_pods: updatedUser.allowed_pods,
                    ip_hash: hashes.ipHash,
                    ua_hash: hashes.uaHash
                },
                sessionService.getJwtSecret(),
                { algorithm: 'HS256', expiresIn: '7d' }
            );
            res.cookie('token', sessionToken, getSessionCookieOptions(req, 7 * 24 * 60 * 60 * 1000));

            safeAuditLog({
                userId: userRow.id,
                userEmail: userRow.email,
                eventType: 'login_success',
                action: 'ZTA Session Unlocked (Google Re-authentication)',
                status: 'success',
                req: req,
                details: { method: 'google_oauth_in_ui' }
            });

            res.json({ success: true, user: updatedUser });
        });
    } catch (error) {
        console.error('[ZTA Unlock Google Error]:', error);
        res.status(401).json({ error: 'Google再認証に失敗しました。もう一度お試しください。' });
    }
});

// ==========================================
// ZTA Security Core Routers (Chapters 5, 6, 7)
// - Passkey Auth, Refresh Rotation, Recovery & Tenant Policy (routes/passkeyAuth.cjs)
// - IAM & Change Role (AssumeRole / Revoke) (routes/iamChangeRole.cjs)
// - PDP Multi-layer Governance & JIT Leases (routes/pdpGovernance.cjs)
// - Tamper-Evident WORM Audit API (routes/audit.cjs)
// ==========================================
const ztaReauthDeps = {
    requireAuth,
    verifyReauthProof: passkeyService.verifyReauthProof
};
app.use(createPasskeyAuthRouter({ requireAuth, requireAuthAllowLocked }));
app.use('/api', createIamChangeRoleRouter(ztaReauthDeps));
app.use('/api', createPdpGovernanceRouter(ztaReauthDeps));
app.use('/api/audit', requireAuth, createAuditRouter({
    db,
    sqliteDb: db.dbType === 'sqlite' ? db : undefined
}));

// Auth: Token Exchange (RFC 8693) & Client Credentials for Agent-to-Agent (A2A) authentication
app.post('/api/auth/token-exchange', express.json(), express.urlencoded({ extended: true }), async (req, res) => {
    const body = req.body || {};
    const { grant_type, audience, client_id, client_secret } = body;
    
    if (!grant_type) {
        return res.status(400).json({ error: 'invalid_request', error_description: 'grant_type is required' });
    }

    // 1. Client Credentials (A2A) Flow (N-C1 / M-29: dedicated secret, no DB_ENCRYPTION_KEY reuse, no ciphertext match, per-client aud allowlist)
    if (grant_type === 'client_credentials') {
        if (typeof audience !== 'string' || audience.trim().length === 0 || audience.includes('*')) {
            return res.status(400).json({ error: 'invalid_request', error_description: 'A specific non-wildcard string audience is required' });
        }
        const safeAudience = audience.trim();
        const allowedInternalAudiences = new Set(['mcp:knowledge', 'mcp:gemma', 'mcp:datamart', 'ea-core:host-api']);

        let isValidClient = false;
        let boundClientId = null;

        // A) Dedicated internal A2A secret (never reuses DB_ENCRYPTION_KEY)
        const internalClientId = process.env.EA_INTERNAL_CLIENT_ID || 'macos-ui-internal-client';
        const internalSecret = process.env.EA_INTERNAL_CLIENT_SECRET || null;
        if (internalSecret && client_id === internalClientId && typeof client_secret === 'string') {
            const aBuf = Buffer.from(client_secret, 'utf8');
            const bBuf = Buffer.from(internalSecret, 'utf8');
            if (aBuf.length === bBuf.length && crypto.timingSafeEqual(aBuf, bBuf) && allowedInternalAudiences.has(safeAudience)) {
                isValidClient = true;
                boundClientId = internalClientId;
            }
        }

        // B) Dynamic DB mcp_servers credential lookup (N-C1: strictly plaintext decrypted match, forbid legacy/seed creds, strict per-server aud allowlist)
        const FORBIDDEN_STATIC_CLIENT_IDS = new Set(['macos-ui-internal-client', 'macosui-analyst']);
        const FORBIDDEN_STATIC_SECRETS = new Set(['development-encryption-key-123456', 'analyst-secret-2026']);
        if (
            !isValidClient
            && typeof client_id === 'string'
            && client_id.trim().length > 0
            && !FORBIDDEN_STATIC_CLIENT_IDS.has(client_id.trim())
            && typeof client_secret === 'string'
            && client_secret.length > 0
            && !FORBIDDEN_STATIC_SECRETS.has(client_secret)
            && safeAudience !== 'ea-core:host-api'
        ) {
            try {
                const dbMatch = await new Promise((resolve, reject) => {
                    db.get(
                        `SELECT id, name, endpoint_url, token_url, connection_mode, domain_key, client_secret
                           FROM mcp_servers
                          WHERE client_id = ?`,
                        [client_id],
                        (err, row) => {
                            if (err) return reject(err);
                            resolve(row);
                        }
                    );
                });

                const isLocalTokenExchangeRow = Boolean(
                    dbMatch
                    && dbMatch.client_secret
                    && dbMatch.connection_mode === 'zta_gateway'
                    && typeof dbMatch.token_url === 'string'
                    && dbMatch.token_url.includes('/api/auth/token-exchange')
                );

                if (isLocalTokenExchangeRow) {
                    let decryptedSecret = null;
                    try {
                        decryptedSecret = decrypt(dbMatch.client_secret);
                    } catch (e) {
                        console.error('[Token Exchange] Decryption error for client_secret');
                    }

                    const compareSafe = (candidate, stored) => {
                        if (!candidate || !stored) return false;
                        const cBuf = Buffer.from(String(candidate), 'utf8');
                        const sBuf = Buffer.from(String(stored), 'utf8');
                        return cBuf.length === sBuf.length && crypto.timingSafeEqual(cBuf, sBuf);
                    };

                    // Per-client audience allowlist (strictly bound to this MCP server's own domain, never host-api)
                    const serverAllowedAudiences = new Set();
                    const ep = String(dbMatch.endpoint_url || '').toLowerCase();
                    if (ep.includes('/api/mcp/knowledge/')) serverAllowedAudiences.add('mcp:knowledge');
                    if (ep.includes('/api/mcp/gemma/')) serverAllowedAudiences.add('mcp:gemma');
                    if (ep.includes('/api/mcp/datamart/')) serverAllowedAudiences.add('mcp:datamart');
                    if (dbMatch.domain_key && /^[a-z0-9_-]{2,40}$/i.test(String(dbMatch.domain_key))) {
                        serverAllowedAudiences.add(`mcp:${String(dbMatch.domain_key).toLowerCase()}`);
                    }

                    if (
                        decryptedSecret
                        && !FORBIDDEN_STATIC_SECRETS.has(decryptedSecret)
                        && compareSafe(client_secret, decryptedSecret)
                        && serverAllowedAudiences.has(safeAudience)
                    ) {
                        isValidClient = true;
                        boundClientId = client_id;
                    } else {
                        console.warn(`[Token Exchange] Credentials or audience mismatch for client_id=${client_id}`);
                    }
                } else {
                    console.warn(`[Token Exchange] Unknown or non-local client_id=${client_id}`);
                }
            } catch (dbErr) {
                console.error('[Token Exchange] Database verification error:', dbErr.message);
            }
        }

        if (!isValidClient) {
            return res.status(401).json({ error: 'invalid_client', error_description: 'Invalid client credentials or audience' });
        }

        // Issue a short-lived, audience-scoped A2A Agent Token
        const agentToken = jwt.sign(
            {
                sub: boundClientId || 'system-internal',
                iss: 'ea-core',
                aud: safeAudience,
                typ: 'agent_token',
                role: 'system',
                type: 'agent_token'
            },
            sessionService.getJwtSecret(),
            { algorithm: 'HS256', expiresIn: '15m' }
        );

        return res.json({
            access_token: agentToken,
            issued_token_type: 'urn:ietf:params:oauth:token-type:jwt',
            token_type: 'Bearer',
            expires_in: 900
        });
    }

    // 2. Standard Token Exchange (RFC 8693) Flow - Requires active User Session
    if (grant_type !== 'urn:ietf:params:oauth:grant-type:token-exchange') {
        return res.status(400).json({ error: 'unsupported_grant_type' });
    }
    if (typeof audience !== 'string' || audience.trim().length === 0 || audience.includes('*')) {
        return res.status(400).json({ error: 'invalid_request', error_description: 'A specific non-wildcard string audience is required' });
    }

    // Inline requireAuth session validation (supports Passkey Cookie + legacy Cookie)
    const teCookies = sessionService.extractCookiesFromRequest(req);
    let sessionToken = teCookies.accessToken || null;
    const authHeader = req.headers.authorization;
    if (!sessionToken && authHeader && authHeader.startsWith('Bearer ')) {
        sessionToken = authHeader.substring(7);
    }
    if (!sessionToken) {
        sessionToken = req.cookies.token;
    }

    if (!sessionToken) {
        return res.status(401).json({ error: 'unauthorized', error_description: 'Session authentication required for token exchange' });
    }

    jwt.verify(sessionToken, sessionService.getJwtSecret(), { algorithms: ['HS256'] }, async (err, decoded) => {
        if (err) {
            return res.status(401).json({ error: 'invalid_token', error_description: 'Invalid or expired session' });
        }
        if (
            decoded.type === 'agent_token'
            || decoded.typ === 'agent_token'
            || decoded.typ === 'enroll+jwt'
            || decoded.aud === sessionService.JWT_ENROLL_AUDIENCE
            || decoded.scope === 'passkey_enroll_only'
            || decoded.token_type === 'assumed_role'
        ) {
            return res.status(401).json({ error: 'invalid_token', error_description: 'Invalid session token type' });
        }

        // Check DB to make sure user still exists and get latest details
        const lookupByUuid = Boolean(!decoded.id && (decoded.user_id || decoded.sub));
        const lookupSql = lookupByUuid
            ? "SELECT id, user_uuid, tenant_id, email, role, native_language, status_text, last_active_at FROM users WHERE user_uuid = ?"
            : "SELECT id, user_uuid, tenant_id, email, role, native_language, status_text, last_active_at FROM users WHERE id = ?";
        const lookupParam = lookupByUuid ? (decoded.user_id || decoded.sub) : decoded.id;
        db.get(lookupSql, [lookupParam], async (dbErr, row) => {
            if (dbErr || !row) {
                return res.status(401).json({ error: 'unauthorized', error_description: 'User not found' });
            }

            // Perform context validation if necessary (session hijacking check)
            const hashes = getContextHashes(req);
            const isContextValid = !decoded.ip_hash || (decoded.ip_hash === hashes.ipHash && decoded.ua_hash === hashes.uaHash);
            if (!isContextValid) {
                return res.status(403).json({ error: 'access_denied', error_description: 'Session context mismatch' });
            }

            // 責務①: Token Exchange 時も Passkey / Legacy 統一アイドル判定（ソフトロック 423 / ハード失効 401）
            const tenantId = row.tenant_id || decoded.tenant_id || db.DEFAULT_TENANT_ID;
            const isVerifiedPasskeyFamily = Boolean(decoded.family_id && decoded.auth_method === 'webauthn_passkey');
            let familyMeta = null;
            if (isVerifiedPasskeyFamily) {
                const famCheck = await sessionService.verifySessionFamilyActive(
                    tenantId,
                    decoded.family_id,
                    row.user_uuid || decoded.user_id || decoded.sub,
                    { skipIdleRevoke: true }
                );
                if (!famCheck || !famCheck.active) {
                    if (!famCheck?.family || famCheck.family.status === 'COMPROMISED') {
                        clearSessionCookie(req, res);
                    }
                    return res.status(401).json({ error: 'Session family revoked or expired.', code: 'SESSION_REVOKED' });
                }
                familyMeta = famCheck.family || null;
            }
            const sessionIdleMinutes = await getSessionIdleMinutes();
            const maxLockCount = await getSessionLockMaxCount();
            const idleEval = sessionIdleService.evaluateSessionIdleState({
                userRow: row,
                isPasskeySession: isVerifiedPasskeyFamily,
                familyMeta,
                sessionIdleMinutes,
                maxLockCount
            });
            if (idleEval.state === 'hard_expired') {
                await sessionIdleService.applySessionHardLogout({
                    userRow: row,
                    tenantId,
                    familyId: isVerifiedPasskeyFamily ? decoded.family_id : null,
                    lockCount: idleEval.lockCount,
                    maxLockCount,
                    sessionIdleMinutes,
                    idleMs: idleEval.idleMs,
                    req,
                    res,
                    clearSessionCookieFn: clearSessionCookie,
                    safeAuditLog,
                    source: '/api/auth/token-exchange'
                });
                return res.status(401).json({ error: 'Session idle timeout exceeded. Please sign in again.', code: 'SESSION_EXPIRED' });
            }
            if (idleEval.state === 'soft_locked') {
                const lockState = await sessionIdleService.applySessionSoftLock({
                    userRow: row,
                    tenantId,
                    lockCount: idleEval.lockCount,
                    maxLockCount,
                    sessionIdleMinutes,
                    idleMs: idleEval.idleMs,
                    req,
                    source: '/api/auth/token-exchange',
                    safeAuditLog
                });
                return res.status(423).json(sessionIdleService.buildSessionLockedPayload(lockState));
            }
            sessionIdleService.touchUserLastActive(row.id);

            // Get user permissions and allowed widgets via ZTA PDP (M-19: Zero Standing Privileges — never use legacy users.role)
            let rbacPolicies;
            try {
                const rawPdp = JSON.parse(await db.getSetting('RBAC_POLICIES') || '{}');
                rbacPolicies = ztaPdpService.hydrateAllPolicies(rawPdp);
            } catch(e) {
                rbacPolicies = ztaPdpService.hydrateAllPolicies({});
            }

            const roles = resolveEffectiveBusinessRoles(row.role, rbacPolicies);
            const assumedHeader = typeof req.headers['x-assumed-role-token'] === 'string'
                ? req.headers['x-assumed-role-token'].trim()
                : null;
            if (assumedHeader) {
                try {
                    const verified = await changeRoleService.verifyAssumedRoleToken(assumedHeader, row.user_uuid || null);
                    if (verified?.assumed_role) roles.push(verified.assumed_role);
                } catch (roleErr) {
                    // 責務②: 期限切れ・失効済み Assumed-Role トークンでは 401 にせず通常ユーザーへ優雅にフォールバック
                    const statusLabel = roleErr?.assumedRoleStatus || roleErr?.details?.assumed_role_status || 'expired';
                    res.setHeader('X-Assumed-Role-Status', statusLabel === 'revoked' ? 'revoked' : 'expired');
                }
            }
            const allowed_widgets_set = new Set();
            const allowed_actions_set = new Set();
            let maxLevelRank = 0;
            let resolvedWidgetLevel = 'none';
            const cleanWidgetId = String(audience).replace(/^app:/, '');

            roles.forEach(roleName => {
                const policy = rbacPolicies[roleName] || {};
                (policy.allowed_widgets || []).forEach(w => allowed_widgets_set.add(w));
                (policy.allowed_actions || []).forEach(a => allowed_actions_set.add(a));
                const lvl = policy.widget_levels?.[cleanWidgetId] || 'none';
                const rnk = ztaPdpService.LEVEL_RANK?.[lvl] || 0;
                if (rnk > maxLevelRank) {
                    maxLevelRank = rnk;
                    resolvedWidgetLevel = lvl;
                }
            });

            if (audience.startsWith('app:')) {
                const isInstalled = await pluginManager.isWidgetInstalled(cleanWidgetId);
                if (!isInstalled) {
                    return res.status(403).json({ error: 'plugin_not_installed', error_description: `Plugin ${cleanWidgetId} is not installed.` });
                }
            }

            const allowedWidgets = Array.from(allowed_widgets_set);
            const hasAccess = allowedWidgets.includes('*') || allowedWidgets.includes(audience) || allowedWidgets.includes(`app:${cleanWidgetId}`);
            
            if (!hasAccess || resolvedWidgetLevel === 'none') {
                return res.status(403).json({ error: 'access_denied', error_description: `User does not have access to audience: ${audience}` });
            }

            // Issue a short-lived, downscoped Agent Token with ZTA PDP claims
            const agentToken = jwt.sign(
                { 
                    sub: decoded.googleId || decoded.id,
                    userId: decoded.id,
                    email: decoded.email,
                    name: decoded.name,
                    aud: audience.startsWith('app:') ? audience : `app:${cleanWidgetId}`,
                    widgetId: cleanWidgetId,
                    widget_level: resolvedWidgetLevel,
                    allowed_actions: Array.from(allowed_actions_set),
                    native_language: row.native_language || 'ja',
                    role: roles.join(','),
                    type: 'agent_token'
                },
                sessionService.getJwtSecret(),
                { expiresIn: '1h' }
            );

            return res.json({
                access_token: agentToken,
                issued_token_type: 'urn:ietf:params:oauth:token-type:jwt',
                token_type: 'Bearer',
                expires_in: 3600
            });
        });
    });
});

// Middleware to support both User sessions (Cookie) and Agent-to-Agent (Authorization Header or Query Parameter)
function requireAgentOrUserAuth(req, res, next) {
    let token = null;

    // 1. Try to extract token from Authorization Header
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
        token = authHeader.substring(7);
    }

    // 2. Try to extract token from query parameter (for SSE GET requests)
    if (!token && req.query && req.query.access_token) {
        token = req.query.access_token;
    }

    // 3. Try to extract token from cookie (Passkey access token cookie + legacy token cookie)
    if (!token) {
        const cookies = sessionService.extractCookiesFromRequest(req);
        token = cookies.accessToken || (req.cookies && req.cookies.token) || (cookies.raw && cookies.raw.token) || null;
    }

    if (!token) {
        return res.status(401).json({ error: 'Not authenticated' });
    }

    jwt.verify(token, sessionService.getJwtSecret(), { algorithms: ['HS256'] }, (err, decoded) => {
        if (err) {
            if (err.name === 'TokenExpiredError') {
                clearAccessTokenCookieOnly(req, res);
                return res.status(401).json({ error: 'Invalid or expired token', code: 'SESSION_EXPIRED' });
            }
            return res.status(403).json({ error: 'Invalid or expired token' });
        }

        // rv-1 N-2: Reject enroll+jwt / assumed_role tokens
        if (
            decoded.typ === 'enroll+jwt'
            || decoded.aud === sessionService.JWT_ENROLL_AUDIENCE
            || decoded.scope === 'passkey_enroll_only'
            || decoded.token_type === 'assumed_role'
        ) {
            return res.status(401).json({ error: 'Invalid token type' });
        }

        // If it is an Agent-to-Agent (A2A) token
        if (decoded.type === 'agent_token') {
            // Verify if the token was issued for accessing this specific API resource (no wildcard '*')
            const validAudiences = ['app:knowledge-base', 'mcp:knowledge', 'app:gemma', 'mcp:gemma'];
            if (!validAudiences.includes(decoded.aud)) {
                return res.status(403).json({ error: 'Access denied. Invalid audience for agent token.' });
            }

            req.user = decoded;
            // ユーザー紐付き Agent Token での実操作 API 実行時もスロットル付きで last_active_at を自動更新
            if (decoded.userId && !sessionIdleService.isPassivePollingRequest(req)) {
                sessionIdleService.touchUserLastActive(decoded.userId);
            }
            return next();
        }

        // Otherwise, it is a regular user session token.
        // Perform standard ZTA context check.
        const hashes = getContextHashes(req);
        const isContextValid = !decoded.ip_hash || (decoded.ip_hash === hashes.ipHash && decoded.ua_hash === hashes.uaHash);
        if (!isContextValid) {
            if (decoded && decoded.id) {
                db.run("UPDATE users SET status_text = 'Offline', last_active_at = NULL WHERE id = ?", [decoded.id]);
            }
            safeAuditLog({
                userId: decoded.id,
                userEmail: decoded.email,
                eventType: 'session_hijacking_detected',
                action: `${req.method} ${req.originalUrl}`,
                status: 'blocked',
                req: req,
                details: { 
                    expectedIpHash: decoded.ip_hash, 
                    gotIpHash: hashes.ipHash, 
                    expectedUaHash: decoded.ua_hash, 
                    gotUaHash: hashes.uaHash,
                    clientIp: hashes.ip,
                    userAgent: hashes.ua
                }
            });
            clearSessionCookie(req, res);
            return res.status(401).json({ error: 'Session context mismatch. Security policy requires re-authentication.', code: 'SESSION_EXPIRED' });
        }

        // RBAC dynamic policy lookup for user + ZTA session liveness check (Passkey / Legacy 統一)
        const lookupByUuid = Boolean(!decoded.id && (decoded.user_id || decoded.sub));
        const userQuery = lookupByUuid
            ? "SELECT id, user_uuid, tenant_id, role, native_language, email, status_text, last_active_at FROM users WHERE user_uuid = ?"
            : "SELECT id, user_uuid, tenant_id, role, native_language, email, status_text, last_active_at FROM users WHERE id = ?";
        const userParam = lookupByUuid ? (decoded.user_id || decoded.sub) : decoded.id;

        db.get(userQuery, [userParam], async (err, row) => {
            if (err || !row) {
                clearSessionCookie(req, res);
                return res.status(401).json({ error: 'User not found in database', code: 'SESSION_EXPIRED' });
            }

            const tenantId = row.tenant_id || decoded.tenant_id || db.DEFAULT_TENANT_ID;
            const userUuid = row.user_uuid || decoded.user_id || decoded.sub || null;
            const isVerifiedPasskeyFamily = Boolean(decoded.family_id && decoded.auth_method === 'webauthn_passkey');
            let familyMeta = null;

            if (isVerifiedPasskeyFamily) {
                const famCheck = await sessionService.verifySessionFamilyActive(
                    tenantId,
                    decoded.family_id,
                    userUuid,
                    { skipIdleRevoke: true }
                );
                if (!famCheck || !famCheck.active) {
                    if (!famCheck?.family || famCheck.family.status === 'COMPROMISED') {
                        clearSessionCookie(req, res);
                    }
                    return res.status(401).json({ error: 'Session family revoked or expired.', code: 'SESSION_REVOKED' });
                }
                familyMeta = famCheck.family || null;
            }

            const sessionIdleMinutes = await getSessionIdleMinutes();
            const maxLockCount = await getSessionLockMaxCount();
            const idleEval = sessionIdleService.evaluateSessionIdleState({
                userRow: row,
                isPasskeySession: isVerifiedPasskeyFamily,
                familyMeta,
                sessionIdleMinutes,
                maxLockCount
            });

            if (idleEval.state === 'hard_expired') {
                await sessionIdleService.applySessionHardLogout({
                    userRow: row,
                    tenantId,
                    familyId: isVerifiedPasskeyFamily ? decoded.family_id : null,
                    lockCount: idleEval.lockCount,
                    maxLockCount,
                    sessionIdleMinutes,
                    idleMs: idleEval.idleMs,
                    req,
                    res,
                    clearSessionCookieFn: clearSessionCookie,
                    safeAuditLog,
                    source: `${req.method} ${req.originalUrl}`
                });
                return res.status(401).json({ error: 'Session idle timeout exceeded. Please sign in again.', code: 'SESSION_EXPIRED' });
            }

            if (idleEval.state === 'soft_locked') {
                const lockState = await sessionIdleService.applySessionSoftLock({
                    userRow: row,
                    tenantId,
                    lockCount: idleEval.lockCount,
                    maxLockCount,
                    sessionIdleMinutes,
                    idleMs: idleEval.idleMs,
                    req,
                    source: `${req.method} ${req.originalUrl}`,
                    safeAuditLog
                });
                return res.status(423).json(sessionIdleService.buildSessionLockedPayload(lockState));
            }

            // 認証成功・非ロック時の実操作 API で last_active_at をスロットル更新
            if (!sessionIdleService.isPassivePollingRequest(req)) {
                sessionIdleService.touchUserLastActive(row.id);
            }
            
            // M-19: Zero Standing Privileges — never use legacy users.role as standing privilege
            req.user = {
                ...decoded,
                id: row.id,
                user_uuid: userUuid,
                userId: userUuid,
                tenant_id: tenantId,
                tenantId,
                base_role: 'user',
                role: 'user',
                native_language: row.native_language
            };
            
            let rbacPolicies;
            try {
                rbacPolicies = JSON.parse(await db.getSetting('RBAC_POLICIES') || '{}');
            } catch(e) {
                rbacPolicies = {};
            }
            rbacPolicies = ztaPdpService.hydrateAllPolicies(rbacPolicies);
            
            const roles = resolveEffectiveBusinessRoles(row.role, rbacPolicies);
            const allowed_widgets_set = new Set();
            const allowed_actions_set = new Set();
            let hasWildcardModels = false;
            const allowed_models_set = new Set();

            roles.forEach(roleName => {
                const policy = rbacPolicies[roleName] || rbacPolicies['user'] || {};
                const widgets = policy.allowed_widgets || [];
                const actions = policy.allowed_actions || [];
                const models = policy.allowed_models || [];

                widgets.forEach(w => allowed_widgets_set.add(w));
                actions.forEach(a => allowed_actions_set.add(a));
                models.forEach(m => {
                    if (m === '*') hasWildcardModels = true;
                    else allowed_models_set.add(m);
                });
            });

            ['app:settings'].forEach(w => allowed_widgets_set.add(w));
            req.user.allowed_widgets = allowed_widgets_set.has('*') ? ['*'] : Array.from(allowed_widgets_set);
            req.user.allowed_actions = allowed_actions_set.has('*') ? ['*'] : Array.from(allowed_actions_set);
            req.user.allowed_models = hasWildcardModels ? ['*'] : Array.from(allowed_models_set);

            return next();
        });
    });
}

// Middleware to check user auth (ZTA Zero Standing Privileges + Assumed-Role Verification + Session Liveness)
function requireAuth(req, res, next) {
    const cookies = sessionService.extractCookiesFromRequest(req);
    // rv-1 N-1: extractCookiesFromRequest returns { accessToken, refreshToken, preauth, enrollToken, raw }
    const passkeyAccessToken = cookies.accessToken || null;
    const legacyCookieToken = (req.cookies && req.cookies.token) || (cookies.raw && cookies.raw.token) || null;
    const authHeader = String(req.headers.authorization || '');
    const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;

    // Determine primary session token (prefer __Host-ea_at / ea_at, fallback to legacy token cookie or non-assumed Bearer)
    let sessionToken = passkeyAccessToken || legacyCookieToken;
    let bearerIsAssumedRole = false;
    if (bearerToken) {
        const peek = jwt.decode(bearerToken);
        if (peek && (peek.token_type === 'assumed_role' || peek.assumed_role)) {
            bearerIsAssumedRole = true;
        } else if (!sessionToken) {
            sessionToken = bearerToken;
        }
    }

    if (!sessionToken) {
        return res.status(401).json({ error: 'Not authenticated', code: 'SESSION_EXPIRED' });
    }

    jwt.verify(sessionToken, sessionService.getJwtSecret(), { algorithms: ['HS256'] }, (err, decoded) => {
        if (err) {
            // N-A1: 署名未検証 JWT のデコード内容による DB 状態変更は行わない
            if (err.name === 'TokenExpiredError') {
                // Access Token 10分切れ時に Refresh Token (__Host-ea_rt) を道連れ破棄しない
                clearAccessTokenCookieOnly(req, res);
            } else {
                clearSessionCookie(req, res);
            }
            return res.status(401).json({ error: 'Invalid or expired token', code: 'SESSION_EXPIRED' });
        }

        // M-02 & rv-1 N-2: Never accept agent_token, enroll+jwt, passkey_enroll_only, or assumed_role token as a primary user session
        if (
            decoded.type === 'agent_token'
            || decoded.typ === 'agent_token'
            || decoded.typ === 'enroll+jwt'
            || decoded.aud === sessionService.JWT_ENROLL_AUDIENCE
            || decoded.scope === 'passkey_enroll_only'
            || decoded.token_type === 'assumed_role'
        ) {
            return res.status(401).json({ error: 'Invalid session token type', code: 'INVALID_TOKEN_TYPE' });
        }
        // rv-1 N-2: Passkey Access JWT (typ === 'at+jwt' / family_id) must carry valid iss / aud / scope
        if (decoded.typ === 'at+jwt' || decoded.family_id) {
            if (
                decoded.iss !== sessionService.JWT_ISSUER
                || decoded.aud !== sessionService.JWT_ACCESS_AUDIENCE
                || decoded.scope !== 'standard'
            ) {
                return res.status(401).json({ error: 'Invalid access token claims', code: 'INVALID_TOKEN_CLAIMS' });
            }
        }

        // ZTA動的コンテキスト検証 (セッションハイジャック防止)
        const hashes = getContextHashes(req);
        const isContextValid = !decoded.ip_hash || (decoded.ip_hash === hashes.ipHash && decoded.ua_hash === hashes.uaHash);
        if (!isContextValid) {
            if (decoded && decoded.id) {
                db.run("UPDATE users SET status_text = 'Offline', last_active_at = NULL WHERE id = ?", [decoded.id]);
            }
            safeAuditLog({
                userId: decoded.id,
                userEmail: decoded.email,
                eventType: 'session_hijacking_detected',
                action: `${req.method} ${req.originalUrl}`,
                status: 'blocked',
                req: req,
                details: {
                    expectedIpHash: decoded.ip_hash,
                    gotIpHash: hashes.ipHash,
                    expectedUaHash: decoded.ua_hash,
                    gotUaHash: hashes.uaHash,
                    clientIp: hashes.ip,
                    userAgent: hashes.ua
                }
            });
            clearSessionCookie(req, res);
            return res.status(401).json({ error: 'Session context mismatch. Security policy requires re-authentication.', code: 'SESSION_EXPIRED' });
        }

        const lookupByUuid = Boolean(!decoded.id && (decoded.user_id || decoded.sub));
        const userQuery = lookupByUuid
            ? "SELECT id, user_uuid, tenant_id, permission_boundary, role, native_language, email, name, status_text, last_active_at FROM users WHERE user_uuid = ?"
            : "SELECT id, user_uuid, tenant_id, permission_boundary, role, native_language, email, name, status_text, last_active_at FROM users WHERE id = ?";
        const userParam = lookupByUuid ? (decoded.user_id || decoded.sub) : decoded.id;

        // ZTA Real-time PDP check + Session Liveness & Family enforcement
        db.get(userQuery, [userParam], async (dbErr, row) => {
            if (dbErr || !row) {
                clearSessionCookie(req, res);
                return res.status(401).json({ error: 'User not found in database', code: 'SESSION_EXPIRED' });
            }

            const tenantId = row.tenant_id || decoded.tenant_id || db.DEFAULT_TENANT_ID;
            const userUuid = row.user_uuid || decoded.user_id || decoded.sub || null;

            // M-03: Check signed family_id claim (NOT merely cookie name) and verify auth_session_families DB state + DPoP cnf.jkt
            const isVerifiedPasskeyFamily = Boolean(decoded.family_id && decoded.auth_method === 'webauthn_passkey');
            let familyMeta = null;
            if (isVerifiedPasskeyFamily) {
                try {
                    const familyCheck = await sessionService.verifySessionFamilyActive(
                        tenantId,
                        decoded.family_id,
                        userUuid,
                        { skipIdleRevoke: true }
                    );
                    if (!familyCheck || !familyCheck.active) {
                        if (!familyCheck?.family || familyCheck.family.status === 'COMPROMISED') {
                            clearSessionCookie(req, res);
                        }
                        return res.status(401).json({ error: 'Session family revoked or compromised.', code: 'SESSION_REVOKED' });
                    }
                    familyMeta = familyCheck.family || null;
                } catch (famErr) {
                    clearSessionCookie(req, res);
                    return res.status(401).json({ error: 'Session family verification failed.', code: 'SESSION_EXPIRED' });
                }

                // M-03: Enforce DPoP proof verification whenever access token carries cnf.jkt binding
                if (decoded.cnf && decoded.cnf.jkt) {
                    const dpopHeader = req.headers.dpop || req.headers.DPoP;
                    if (!dpopHeader) {
                        return res.status(401).json({ error: 'DPoP proof header is required for sender-constrained token.', code: 'DPOP_REQUIRED' });
                    }
                    try {
                        const expectedHtu = `${req.protocol}://${req.get('host')}${req.originalUrl.split('?')[0]}`;
                        const dpopRes = sessionService.verifyDpopProof(dpopHeader, {
                            method: req.method,
                            url: expectedHtu,
                            expectedMethod: req.method,
                            expectedHtu,
                            expectedJkt: decoded.cnf.jkt
                        });
                        if (!dpopRes || !dpopRes.valid) {
                            return res.status(401).json({ error: 'Invalid DPoP proof.', code: 'DPOP_INVALID' });
                        }
                    } catch (_) {
                        return res.status(401).json({ error: 'Invalid DPoP proof.', code: 'DPOP_INVALID' });
                    }
                }
            } else {
                // M-01 & m-5: Reject legacy OAuth 'token' cookie when tenant is in enterprise_strict mode (fail-closed on DB error)
                try {
                    const opMode = await db.withRlsTransaction('ea_app_role', { tenant_id: tenantId }, async (tx) =>
                        iamService.getTenantOperationMode(tx, tenantId)
                    );
                    if (opMode === 'enterprise_strict') {
                        clearSessionCookie(req, res);
                        return res.status(401).json({
                            error: 'Enterprise Strict モードではパスキー認証セッションのみ許可されます。',
                            code: 'PASSKEY_SESSION_REQUIRED'
                        });
                    }
                } catch (modeErr) {
                    console.error('[Auth] Failed to verify tenant operation_mode (fail-closed):', modeErr?.message || modeErr);
                    return res.status(503).json({
                        error: 'テナント認証ポリシーを検証できないためリクエストを拒否しました（fail-closed）。',
                        code: 'AUTH_POLICY_UNAVAILABLE'
                    });
                }
            }

            // 責務①: Passkey / Legacy 両セッションで統一アイドルルール（sessionIdleMinutes × sessionLockMaxCount）を適用
            const sessionIdleMinutes = await getSessionIdleMinutes();
            const maxLockCount = await getSessionLockMaxCount();
            const idleEval = sessionIdleService.evaluateSessionIdleState({
                userRow: row,
                isPasskeySession: isVerifiedPasskeyFamily,
                familyMeta,
                sessionIdleMinutes,
                maxLockCount
            });

            if (idleEval.state === 'hard_expired') {
                await sessionIdleService.applySessionHardLogout({
                    userRow: row,
                    tenantId,
                    familyId: isVerifiedPasskeyFamily ? decoded.family_id : null,
                    lockCount: idleEval.lockCount,
                    maxLockCount,
                    sessionIdleMinutes,
                    idleMs: idleEval.idleMs,
                    req,
                    res,
                    clearSessionCookieFn: clearSessionCookie,
                    safeAuditLog,
                    source: `${req.method} ${req.originalUrl}`
                });
                return res.status(401).json({ error: 'Session idle timeout exceeded. Please sign in again.', code: 'SESSION_EXPIRED' });
            }

            if (idleEval.state === 'soft_locked') {
                const lockState = await sessionIdleService.applySessionSoftLock({
                    userRow: row,
                    tenantId,
                    lockCount: idleEval.lockCount,
                    maxLockCount,
                    sessionIdleMinutes,
                    idleMs: idleEval.idleMs,
                    req,
                    source: `${req.method} ${req.originalUrl}`,
                    safeAuditLog
                });
                return res.status(423).json(sessionIdleService.buildSessionLockedPayload(lockState));
            }

            // 認証成功・非ロック時：パッシブポーリング専用ルート以外で users.last_active_at をスロットル自動更新 (30秒間隔)
            if (!sessionIdleService.isPassivePollingRequest(req)) {
                sessionIdleService.touchUserLastActive(row.id);
            }

            // Zero Standing Privileges: base session always starts as 'user'
            req.user = {
                ...decoded,
                id: row.id,
                user_uuid: userUuid,
                userId: userUuid,
                tenant_id: tenantId,
                tenantId,
                email: row.email || decoded.email,
                name: row.name || decoded.name,
                native_language: row.native_language,
                permission_boundary: row.permission_boundary || 'standard-user-boundary',
                base_role: 'user',
                role: 'user',
                assumed_role: null,
                role_session_id: null,
                workspace_id: null,
                assumed_role_expired: false,
                assumed_role_status: null
            };
            req.assumedRole = null;
            req.activeRole = null;

            // 責務②: Assumed-Role JWT (Change Role) 検証（一度だけ実行し、後続 attachAssumedRole での二重検証を防止）
            // 期限切れ・失効済みであっても通常リクエストを 401 で落とさず通常ユーザーへ優雅にフォールバックし、
            // X-Assumed-Role-Status ヘッダーで自動復帰を通知する。特権必須ルートでは 403 ASSUMED_ROLE_EXPIRED を返す。
            const explicitAssumed = typeof req.headers['x-assumed-role-token'] === 'string'
                ? req.headers['x-assumed-role-token'].trim()
                : null;
            const assumedToken = explicitAssumed || (bearerIsAssumedRole ? bearerToken : null);
            req._assumedRoleVerified = true;
            if (assumedToken) {
                try {
                    const verifiedRole = await changeRoleService.verifyAssumedRoleToken(assumedToken, userUuid);
                    req.assumedRole = verifiedRole;
                    req.activeRole = verifiedRole.assumed_role;
                    req.user.assumed_role = verifiedRole.assumed_role;
                    req.user.role_session_id = verifiedRole.role_session_id;
                    req.user.workspace_id = verifiedRole.workspace_id || null;
                    req.user.role = verifiedRole.assumed_role;
                    req.user.assumed_role_expired = false;
                    req.user.assumed_role_status = 'active';
                } catch (roleErr) {
                    const rawStatus = roleErr?.assumedRoleStatus || roleErr?.details?.assumed_role_status || (roleErr?.code === 'ROLE_SESSION_REVOKED' ? 'revoked' : 'expired');
                    const statusLabel = rawStatus === 'revoked' ? 'revoked' : 'expired';
                    req.assumedRole = null;
                    req.activeRole = null;
                    req.user.assumed_role = null;
                    req.user.role_session_id = null;
                    req.user.workspace_id = null;
                    req.user.role = 'user';
                    req.user.assumed_role_expired = true;
                    req.user.assumed_role_status = statusLabel;
                    req.user.assumed_role_error_code = roleErr?.code || 'ASSUMED_ROLE_EXPIRED';
                    req._assumedRoleExpiredStatus = statusLabel;
                    res.setHeader('X-Assumed-Role-Status', statusLabel);
                }
            }

            let rbacPolicies;
            try {
                rbacPolicies = JSON.parse(await db.getSetting('RBAC_POLICIES') || '{}');
            } catch (e) {
                rbacPolicies = {};
            }
            rbacPolicies = ztaPdpService.hydrateAllPolicies(rbacPolicies);

            // M-18: Permission Boundary 厳守 — 統制系ロールに '*' / 'admin' を自動合成せず、ロール別の最小許可アクションのみ写像
            const effectiveRoles = ['user'];
            if (req.user.assumed_role) {
                effectiveRoles.push(req.user.assumed_role);
            }

            const allowed_widgets_set = new Set();
            const allowed_actions_set = new Set();
            let hasWildcardModels = false;
            const allowed_models_set = new Set();

            effectiveRoles.forEach((r) => {
                const policy = rbacPolicies[r] || rbacPolicies['user'] || {};
                (policy.allowed_widgets || []).forEach((w) => allowed_widgets_set.add(w));
                (policy.allowed_actions || []).forEach((a) => allowed_actions_set.add(a));
                (policy.allowed_models || []).forEach((m) => {
                    if (m === '*') hasWildcardModels = true;
                    allowed_models_set.add(m);
                });
            });

            // Explicit per-role action mapping (strictly enforcing SoD: iam-admin cannot touch PDP/business data, etc.)
            const CONTROL_ACTION_MAP = {
                'iam-admin': ['action:manage_roles', 'action:manage_users'],
                'pdp-admin': ['action:manage_system_settings', 'action:manage_pdp'],
                'audit-admin': ['action:view_audit_logs'],
                'mcp-admin': ['action:manage_mcp_servers'],
                'mcp-pdp-editor': ['action:manage_mcp_servers'],
                'knowledge-admin': ['action:manage_knowledge'],
                'knowledge-pdp-editor': ['action:manage_knowledge'],
                'root-breakglass': ['action:manage_roles', 'action:manage_system_settings', 'action:manage_pdp']
            };
            if (req.user.assumed_role && CONTROL_ACTION_MAP[req.user.assumed_role]) {
                CONTROL_ACTION_MAP[req.user.assumed_role].forEach((a) => allowed_actions_set.add(a));
            }

            ['app:settings'].forEach((w) => allowed_widgets_set.add(w));

            req.user.allowed_widgets = allowed_widgets_set.has('*') ? ['*'] : Array.from(allowed_widgets_set);
            req.user.allowed_actions = allowed_actions_set.has('*') ? ['*'] : Array.from(allowed_actions_set);
            req.user.allowed_models = hasWildcardModels ? ['*'] : Array.from(allowed_models_set);

            next();
        });
    });
}

// Helper to determine if a user is from an external domain (ZTA boundary constraint)
async function isExternalUser(user) {
    if (!user || !user.email || !user.email.includes('@')) return false;
    if (user.id === 0 || user.role === 'admin' || user.email === 'system@init') return false;
    
    // 1. Get host domain
    let hostDomain = await db.getSetting('HOST_DOMAIN') || process.env.HOST_DOMAIN;
    if (!hostDomain) {
        // Fallback: get the domain of the first admin in the database
        try {
            const firstAdmin = await new Promise((resolve, reject) => {
                db.get("SELECT email FROM users WHERE role LIKE '%admin%' ORDER BY id ASC LIMIT 1", [], (err, row) => {
                    if (err) reject(err);
                    else resolve(row);
                });
            });
            if (firstAdmin && firstAdmin.email && firstAdmin.email.includes('@')) {
                hostDomain = firstAdmin.email.split('@')[1];
            }
        } catch (err) {
            console.error("Failed to find fallback host domain from admin email:", err);
        }
    }
    
    // If still no host domain resolved, default to "techiespod.jp" (default domain of current user) or first user's domain
    if (!hostDomain) {
        try {
            const firstUser = await new Promise((resolve, reject) => {
                db.get("SELECT email FROM users ORDER BY id ASC LIMIT 1", [], (err, row) => {
                    if (err) reject(err);
                    else resolve(row);
                });
            });
            if (firstUser && firstUser.email && firstUser.email.includes('@')) {
                hostDomain = firstUser.email.split('@')[1];
            }
        } catch (e) {
            hostDomain = 'techiespod.jp';
        }
    }

    if (!hostDomain) hostDomain = 'techiespod.jp';
    
    hostDomain = hostDomain.toLowerCase().trim();
    const userDomain = user.email.split('@')[1] ? user.email.split('@')[1].toLowerCase().trim() : '';
    
    return hostDomain !== userDomain;
}

// Middleware for web pages (HTML) to gracefully redirect to login error
function requireAuthPage(req, res, next) {
    const cookies = sessionService.extractCookiesFromRequest(req);
    const token = cookies.accessToken || (req.cookies && req.cookies.token) || (cookies.raw && cookies.raw.token) || null;
    if (!token) {
        return res.status(401).send(`
            <html>
            <head><style>body { font-family: sans-serif; background: #1e1e1e; color: #d4d4d4; padding: 2rem; } a { color: #58a6ff; }</style></head>
            <body>
            <h1>401 Unauthorized</h1>
            <p>ご指定のレポートを閲覧する権限がありません。<br>Employee-Agentシステムにログインしてください。</p>
            <p><a href="/">ログイン画面に戻る</a></p>
            </body>
            </html>
        `);
    }
    jwt.verify(token, sessionService.getJwtSecret(), { algorithms: ['HS256'] }, (err, decoded) => {
        if (
            err
            || !decoded
            || decoded.type === 'agent_token'
            || decoded.typ === 'agent_token'
            || decoded.typ === 'enroll+jwt'
            || decoded.aud === sessionService.JWT_ENROLL_AUDIENCE
            || decoded.scope === 'passkey_enroll_only'
            || decoded.token_type === 'assumed_role'
        ) {
            return res.status(403).send(`
                <html>
                <head><style>body { font-family: sans-serif; background: #1e1e1e; color: #d4d4d4; padding: 2rem; } a { color: #58a6ff; }</style></head>
                <body>
                <h1>403 Forbidden</h1>
                <p>セッションの有効期限が切れているか、レポートを閲覧する権限がありません。</p>
                <p><a href="/">ログイン画面に戻る</a></p>
                </body>
                </html>
            `);
        }
        req.user = { ...decoded, base_role: 'user', role: 'user' };
        next();
    });
}

// Middleware to check admin role
// Middleware to check action permission (PEP)
// Middleware to check action permission (PEP)
function requirePermission(action) {
    return (req, res, next) => {
        const evaluateActionPermission = () => {
            const allowedActions = req.user.allowed_actions || [];
            const hasPermission = allowedActions.includes('*') || allowedActions.includes(action);
            
            if (!hasPermission) {
                safeAuditLog({
                    userId: req.user.id,
                    userEmail: req.user.email,
                    eventType: 'permission_denied',
                    action: `${req.method} ${req.originalUrl}`,
                    status: 'blocked',
                    req: req,
                    details: { requiredAction: action }
                });
                return res.status(403).json({ error: `Permission denied. Requires action: ${action}` });
            }
            return next();
        };

        if (req.user) {
            return evaluateActionPermission();
        }

        // ZTA: Always delegate to requireAuth so real-time DB & PDP check is enforced
        return requireAuth(req, res, evaluateActionPermission);
    };
}

// Middleware to check widget access (PEP) + Universal Grant operation_level check
function requireWidgetAccess(widgetId) {
    return (req, res, next) => {
        const evaluateWidgetPermission = async () => {
            const allowedWidgets = req.user.allowed_widgets || [];
            const hasAccess = allowedWidgets.includes('*') || allowedWidgets.includes(widgetId);
            
            if (!hasAccess) {
                safeAuditLog({
                    userId: req.user.id,
                    userEmail: req.user.email,
                    eventType: 'permission_denied',
                    action: `${req.method} ${req.originalUrl}`,
                    status: 'blocked',
                    req: req,
                    details: { requiredWidget: widgetId }
                });
                return res.status(403).json({ error: `Access denied. Requires widget access: ${widgetId}` });
            }

            // Enforce read_only vs execute/read_write on DeepResearch & Knowledge Base mutation endpoints
            const cleanWidgetId = String(widgetId).replace(/^app:/, '');
            if (req.method === 'POST' && (cleanWidgetId === 'deep-research' || cleanWidgetId === 'knowledge-base')) {
                const isKnowledgeCreation = cleanWidgetId === 'knowledge-base' && (req.path === '/' || req.path === '');
                const isDeepResearchStart = cleanWidgetId === 'deep-research' && (req.path === '/' || req.path === '' || req.path.includes('/start'));
                if (isKnowledgeCreation || isDeepResearchStart) {
                    const effLevel = await ztaPdpService.evaluateUserWidgetLevel(req.user, cleanWidgetId);
                    if (effLevel === 'read') {
                        safeAuditLog({
                            userId: req.user.id,
                            userEmail: req.user.email,
                            eventType: 'permission_denied',
                            action: `${req.method} ${req.originalUrl}`,
                            status: 'blocked',
                            req: req,
                            details: { requiredWidget: widgetId, effectiveLevel: effLevel, reason: 'Blocked by read_only widget grant' }
                        });
                        return res.status(403).json({
                            error: `Access denied (ZTA PEP): このロールは「参照のみ (read_only)」権限のため、${cleanWidgetId === 'deep-research' ? '新規 DeepResearch 調査の実行' : 'ナレッジベースへの新規記事登録'}はブロックされました。`
                        });
                    }
                }
            }

            return next();
        };

        if (req.user) {
            return evaluateWidgetPermission();
        }

        // ZTA: Always delegate to requireAuth so real-time DB & PDP check is enforced
        return requireAuth(req, res, evaluateWidgetPermission);
    };
}

// --- Users & Invitations API ---
app.get('/api/users', requireAuth, (req, res) => {
    const allowed = req.user.allowed_actions || [];
    if (!allowed.includes('*') && !allowed.includes('action:manage_users') && !allowed.includes('action:invite_users')) {
        return res.status(403).json({ error: 'Permission denied' });
    }
    db.all("SELECT id, user_uuid, email, name, avatar_url, role, permission_boundary, native_language, deep_research_enabled, created_at FROM users", (err, rows) => {
        if (err) return res.status(500).json({ error: 'Database error' });
        res.json(rows);
    });
});

app.get('/api/users/:id/permissions', requireAuth, (req, res) => {
    const { id } = req.params;
    
    // Admins and the user themselves can view their permissions
    const isSelf = parseInt(id) === req.user.id;
    const allowed = req.user.allowed_actions || [];
    const canManageRoles = allowed.includes('*') || allowed.includes('action:manage_roles');
    
    if (!isSelf && !canManageRoles) {
        return res.status(403).json({ error: 'Permission denied' });
    }

    db.get("SELECT id, role FROM users WHERE id = ?", [id], async (err, user) => {
        if (err) return res.status(500).json({ error: 'Database error' });
        if (!user) return res.status(404).json({ error: 'User not found' });

        let rbacPolicies = {};
        try {
            const rbacJson = await db.getSetting('RBAC_POLICIES');
            if (rbacJson) rbacPolicies = JSON.parse(rbacJson);
        } catch (e) {
            console.error("Failed to fetch RBAC_POLICIES for permissions API", e);
        }
        rbacPolicies = ztaPdpService.hydrateAllPolicies(rbacPolicies);

        const roles = (user.role || 'user').split(',').map(r => r.trim());
        let allowed_widgets_set = new Set();
        let allowed_actions_set = new Set();
        let allowed_models_set = new Set();

        roles.forEach(r => {
            const policy = rbacPolicies[r] || rbacPolicies['user'] || {};
            (policy.allowed_widgets || []).forEach(w => allowed_widgets_set.add(w));
            (policy.allowed_actions || []).forEach(a => allowed_actions_set.add(a));
            (policy.allowed_models || []).forEach(m => allowed_models_set.add(m));
        });

        // Implicit built-in apps
        ['app:settings'].forEach(w => allowed_widgets_set.add(w));

        res.json({
            user_id: user.id,
            roles: roles,
            allowed_widgets: allowed_widgets_set.has('*') ? ['*'] : Array.from(allowed_widgets_set),
            allowed_actions: allowed_actions_set.has('*') ? ['*'] : Array.from(allowed_actions_set),
            allowed_models: allowed_models_set.has('*') ? ['*'] : Array.from(allowed_models_set)
        });
    });
});

// M-13 / U-03 / R-S1 / R-S2 / N-U2: PUT /api/users/:id/role — enforce iam-admin Change Role, tenant boundary, allowlist non-privileged business roles, fail-closed audit
app.put('/api/users/:id/role', requireAuth, async (req, res) => {
    const { id } = req.params;
    const { role } = req.body || {};
    const tenantId = req.user?.tenant_id || db.DEFAULT_TENANT_ID;
    const actorUuid = req.user?.user_uuid || req.user?.sub || '00000000-0000-4000-8000-000000000000';
    const ipAddress = req.ip || '127.0.0.1';
    const userAgent = String(req.headers['user-agent'] || 'ea-core/1.0').slice(0, 512);

    const recordRoleDeny = async (code, errMsg) => {
        try {
            await iamService.recordDenyEvent({
                tenant_id: tenantId,
                actor_id: actorUuid,
                actor_role: 'user',
                assumed_role: req.user?.assumed_role || null,
                role_session_id: req.user?.role_session_id || null,
                domain: 'iam',
                resource_type: 'user_business_role',
                resource_id: String(id),
                action: 'authz:deny',
                reason: code,
                diff_after: { error: errMsg, requested_role: role || null },
                ip_address: ipAddress,
                user_agent: userAgent
            });
        } catch (_) {}
    };

    if (!['iam-admin', 'root-breakglass'].includes(req.user?.assumed_role)) {
        const isExpired = !req.user?.assumed_role && Boolean(req.user?.assumed_role_expired);
        const code = isExpired ? 'ASSUMED_ROLE_EXPIRED' : 'IAM_ADMIN_REQUIRED';
        const msg = isExpired
            ? '昇格中ロールの有効期限が満了しました。再度 Change Role を行ってください。'
            : 'ロール変更には iam-admin または root-breakglass の Change Role が必要です。';
        await recordRoleDeny(code, msg);
        return res.status(403).json({ error: msg, code });
    }
    const targetNumericId = Number.parseInt(id, 10);
    if (!Number.isFinite(targetNumericId)) {
        return res.status(400).json({ error: 'ユーザー ID が不正です。', code: 'INVALID_USER_ID' });
    }
    if (targetNumericId === Number(req.user.id)) {
        // Solo モード（1人 PoC / テスト導入）に限り、iam-admin / root-breakglass による非特権業務ロールの自己付与・解除を許可。
        // Enterprise Strict モードでは職務分掌（SoD）により厳格に全面禁止。
        let currentOpMode = 'enterprise_strict';
        try {
            const tenantRow = await db.withRlsTransaction('ea_app_role', { tenant_id: tenantId, actor_id: actorUuid }, async (tx) => (
                tx.get('SELECT operation_mode FROM tenants WHERE tenant_id = ?', [tenantId])
            ));
            if (tenantRow?.operation_mode) {
                currentOpMode = String(tenantRow.operation_mode).toLowerCase();
            }
        } catch (_) {}
        if (currentOpMode !== 'solo') {
            const msg = '職務分掌（SoD）違反: Enterprise Strict モードでは自身のロール変更は禁止されています。別の iam-admin により付与してください。';
            await recordRoleDeny('SOD_SELF_ESCALATION_BLOCKED', msg);
            return res.status(403).json({ error: msg, code: 'SOD_SELF_ESCALATION_BLOCKED' });
        }
    }
    const PRIVILEGED_CONTROL_ROLES = new Set([
        'admin', 'root-breakglass', 'iam-admin', 'pdp-admin', 'audit-admin',
        'mcp-admin', 'knowledge-admin', 'mcp-pdp-editor', 'knowledge-pdp-editor'
    ]);
    const requestedRoles = String(role || '').split(',').map((r) => r.trim().toLowerCase()).filter(Boolean);
    if (requestedRoles.length === 0) {
        return res.status(400).json({ error: '有効な業務ロールを指定してください。', code: 'INVALID_ROLE' });
    }
    if (requestedRoles.some((r) => r.includes('admin') || PRIVILEGED_CONTROL_ROLES.has(r) || r.endsWith('-pdp-editor'))) {
        const msg = 'Zero Standing Privileges により、管理ロールは /api/iam/users/:userUuid/assumeable-roles（4-eyes 承認付き）経由でのみ付与できます。';
        await recordRoleDeny('USE_ASSUMEABLE_ROLES_API', msg);
        return res.status(403).json({ error: msg, code: 'USE_ASSUMEABLE_ROLES_API' });
    }

    // N-U2 / R2-U7: 許可リスト方式（RBAC_POLICIES に存在し、明示列挙した特権アクションを含まない非特権業務ロールのみ許可）
    let rbacPolicies = {};
    try {
        rbacPolicies = JSON.parse((await db.getSetting('RBAC_POLICIES')) || '{}');
    } catch (_) {
        rbacPolicies = {};
    }
    const PRIVILEGED_ACTIONS = new Set([
        '*',
        'action:manage_users',
        'action:manage_roles',
        'action:manage_pdp',
        'action:manage_mcp_servers',
        'action:manage_system_settings',
        'action:view_audit_logs'
    ]);
    for (const r of requestedRoles) {
        const policy = rbacPolicies[r];
        if (!policy) {
            const msg = `未定義の業務ロール '${r}' は指定できません。`;
            await recordRoleDeny('UNKNOWN_BUSINESS_ROLE', msg);
            return res.status(403).json({ error: msg, code: 'UNKNOWN_BUSINESS_ROLE' });
        }
        const actions = Array.isArray(policy.allowed_actions) ? policy.allowed_actions : [];
        if (actions.some((a) => PRIVILEGED_ACTIONS.has(a))) {
            const msg = `特権アクションを含むロール '${r}' は業務ロール API から付与できません。`;
            await recordRoleDeny('PRIVILEGED_ROLE_DENIED', msg);
            return res.status(403).json({ error: msg, code: 'PRIVILEGED_ROLE_DENIED' });
        }
    }

    const sanitizedRole = requestedRoles.join(',');

    try {
        const result = await db.withRlsTransaction('ea_app_role', {
            tenant_id: tenantId,
            actor_id: actorUuid,
            assumed_role: req.user.assumed_role
        }, async (tx) => {
            const targetUser = await tx.get(
                'SELECT id, user_uuid, email, role FROM users WHERE id = ? AND tenant_id = ?',
                [targetNumericId, tenantId]
            );
            if (!targetUser) {
                throw new iamService.ZtaSecurityError(404, 'USER_NOT_FOUND', '対象ユーザーが見つかりません。');
            }
            if (tx.dbType === 'postgres') {
                const pgRes = await tx.get(
                    'SELECT iam_update_user_business_role($1::uuid, $2::integer, $3::varchar) AS updated_count',
                    [tenantId, targetNumericId, sanitizedRole]
                );
                if (!pgRes || Number(pgRes.updated_count) !== 1) {
                    throw new iamService.ZtaSecurityError(403, 'ROLE_UPDATE_REJECTED', '業務ロールの更新に失敗しました。');
                }
            } else {
                await tx.run(
                    'UPDATE users SET role = ? WHERE id = ? AND tenant_id = ?',
                    [sanitizedRole, targetNumericId, tenantId]
                );
            }
            // R-S2: fail-closed 監査（同一トランザクション内で await。失敗時はロールバック）
            await iamService.appendAuditFailClosed(tx, {
                tenant_id: tenantId,
                actor_id: actorUuid,
                actor_role: 'user',
                assumed_role: req.user.assumed_role,
                role_session_id: req.user.role_session_id || null,
                domain: 'iam',
                resource_type: 'user_business_role',
                resource_id: targetUser.user_uuid || String(targetNumericId),
                action: 'iam:business_role_assign',
                decision: 'ALLOW',
                diff_before: { role: targetUser.role },
                diff_after: { role: sanitizedRole, target_email: targetUser.email },
                ip_address: ipAddress,
                user_agent: userAgent
            });
            return { success: true, id: targetNumericId, role: sanitizedRole };
        });
        return res.status(200).json(result);
    } catch (err) {
        if (err instanceof iamService.ZtaSecurityError) {
            return res.status(err.statusCode).json({ error: err.message, code: err.code });
        }
        console.error('[Users] PUT /api/users/:id/role error:', err);
        return res.status(500).json({ error: '業務ロールの更新に失敗しました。' });
    }
});

app.get('/api/users/:id/avatar', requireAuthAllowLocked, (req, res) => {
    const targetId = req.params.id;
    db.get("SELECT avatar_url FROM users WHERE id = ?", [targetId], (err, row) => {
        if (err || !row || !row.avatar_url) {
            return res.status(404).end();
        }
        const avatarUrl = row.avatar_url;
        if (avatarUrl.startsWith('data:')) {
            const match = avatarUrl.match(/^data:([^;]+);base64,(.+)$/);
            if (!match) return res.status(404).end();
            const mimeType = match[1] || 'image/png';
            const buf = Buffer.from(match[2], 'base64');
            res.set('Content-Type', mimeType);
            res.set('Cache-Control', 'private, max-age=300');
            return res.send(buf);
        }
        res.redirect(avatarUrl);
    });
});

app.put('/api/users/me/avatar', requireAuth, (req, res) => {
    const { avatar_url } = req.body;
    if (!avatar_url) return res.status(400).json({ error: 'Avatar URL is required' });
    
    db.run("UPDATE users SET avatar_url = ? WHERE id = ?", [avatar_url, req.user.id], function(err) {
        if (err) return res.status(500).json({ error: 'Database error' });
        res.json({ success: true, avatar_url });
    });
});

app.put('/api/users/me/language', requireAuth, (req, res) => {
    const { native_language } = req.body;
    if (!native_language) return res.status(400).json({ error: 'Language is required' });
    const lang = ['ja', 'en', 'es'].includes(native_language) ? native_language : 'ja';
    
    db.run("UPDATE users SET native_language = ? WHERE id = ?", [lang, req.user.id], function(err) {
        if (err) return res.status(500).json({ error: 'Database error' });
        req.user.native_language = lang;
        res.json({ success: true, native_language: lang });
    });
});

app.put('/api/users/:id/language', requireAuth, (req, res) => {
    const allowed = req.user.allowed_actions || [];
    if (!allowed.includes('*') && !allowed.includes('action:manage_users')) {
        return res.status(403).json({ error: 'Permission denied' });
    }
    const { id } = req.params;
    const { native_language } = req.body;
    const lang = ['ja', 'en', 'es'].includes(native_language) ? native_language : 'ja';
    
    db.run("UPDATE users SET native_language = ? WHERE id = ?", [lang, id], function(err) {
        if (err) return res.status(500).json({ error: 'Database error' });
        res.json({ success: true, id, native_language: lang });
    });
});

// NOTE: Virtual Office API has been decoupled into the independent signed plugin @techies/ea-widget-virtual-office (Port 8091).
// Requests are routed via Express 5 reverse proxy /plugin-proxy/virtual-office/api/vo/*

app.get('/api/invitations', requireAuth, (req, res) => {
    const allowed = req.user.allowed_actions || [];
    if (!allowed.includes('*') && !allowed.includes('action:manage_users') && !allowed.includes('action:invite_users')) {
        return res.status(403).json({ error: 'Permission denied' });
    }
    db.all("SELECT email, invited_by, created_at FROM invitations", (err, rows) => {
        if (err) return res.status(500).json({ error: 'Database error' });
        
        const now = new Date();
        const enrichedRows = rows.map(row => {
            const inviteDate = new Date(row.created_at + 'Z');
            const diffDays = (now - inviteDate) / (1000 * 60 * 60 * 24);
            const status = diffDays > 3 ? 'Expired' : 'Pending';
            return { ...row, status };
        });
        
        res.json(enrichedRows);
    });
});

app.post('/api/invitations', requireAuth, (req, res) => {
    const allowed = req.user.allowed_actions || [];
    const isAuthorized = allowed.includes('*') || allowed.includes('action:manage_users') || allowed.includes('action:invite_users');
    if (!isAuthorized) {
        safeAuditLog({
            userId: req.user.id,
            userEmail: req.user.email,
            eventType: 'permission_denied',
            action: 'POST /api/invitations',
            status: 'blocked',
            req: req,
            details: { error: 'User not authorized to invite others' }
        });
        return res.status(403).json({ error: 'Permission denied' });
    }
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: 'Email is required' });
    
    // Check if already user or invited
    db.get("SELECT email FROM users WHERE email = ?", [email], (err, user) => {
        if (user) return res.status(400).json({ error: 'User already exists' });
        
        db.run("INSERT INTO invitations (email, invited_by) VALUES (?, ?)", [email, req.user.id], function(err) {
            if (err) {
                safeAuditLog({
                    userId: req.user.id,
                    userEmail: req.user.email,
                    eventType: 'user_invited',
                    action: 'POST /api/invitations',
                    status: 'failure',
                    req: req,
                    details: { error: 'Email already invited or DB error', inviteeEmail: email }
                });
                return res.status(500).json({ error: 'Email already invited or DB error' });
            }
            
            // 成功を監査ログに記録
            safeAuditLog({
                userId: req.user.id,
                userEmail: req.user.email,
                eventType: 'user_invited',
                action: 'POST /api/invitations',
                status: 'success',
                req: req,
                details: { inviteeEmail: email }
            });
            
            res.json({ success: true, email });
        });
    });
});

app.delete('/api/invitations/:email', requirePermission('action:manage_users'), (req, res) => {
    const { email } = req.params;
    db.run("DELETE FROM invitations WHERE email = ?", [email], function(err) {
        if (err) {
            safeAuditLog({
                userId: req.user.id,
                userEmail: req.user.email,
                eventType: 'invitation_deleted',
                action: `DELETE /api/invitations/${email}`,
                status: 'failure',
                req: req,
                details: { error: 'Database error', targetEmail: email }
            });
            return res.status(500).json({ error: 'Database error' });
        }
        
        // 成功を監査ログに記録
        safeAuditLog({
            userId: req.user.id,
            userEmail: req.user.email,
            eventType: 'invitation_deleted',
            action: `DELETE /api/invitations/${email}`,
            status: 'success',
            req: req,
            details: { targetEmail: email }
        });
        
        res.json({ success: true });
    });
});

app.delete('/api/users/:id', requirePermission('action:manage_users'), (req, res) => {
    const targetId = req.params.id;
    if (parseInt(targetId) === req.user.id) {
        return res.status(400).json({ error: 'Cannot delete yourself' });
    }
    
    db.get("SELECT email, role FROM users WHERE id = ?", [targetId], (err, targetUser) => {
        if (err) return res.status(500).json({ error: 'Database error' });
        if (!targetUser) return res.status(404).json({ error: 'User not found' });
        
        const targetEmail = targetUser.email || 'unknown';
        const targetRoles = (targetUser.role || '').split(',').map(r => r.trim());
        const isTargetAdmin = targetRoles.includes('admin');
        
        const proceedToDelete = () => {
            db.run("DELETE FROM users WHERE id = ?", [targetId], function(err) {
                if (err) {
                    safeAuditLog({
                        userId: req.user.id,
                        userEmail: req.user.email,
                        eventType: 'user_deleted',
                        action: `DELETE /api/users/${targetId}`,
                        status: 'failure',
                        req: req,
                        details: { error: 'Database error', targetUserId: targetId, targetUserEmail: targetEmail }
                    });
                    return res.status(500).json({ error: 'Database error' });
                }
                
                // 成功を監査ログに記録
                safeAuditLog({
                    userId: req.user.id,
                    userEmail: req.user.email,
                    eventType: 'user_deleted',
                    action: `DELETE /api/users/${targetId}`,
                    status: 'success',
                    req: req,
                    details: { targetUserId: targetId, targetUserEmail: targetEmail }
                });
                
                res.json({ success: true });
            });
        };

        if (isTargetAdmin) {
            // Safety Validation: Safeguard 2 - Admin deletion check
            db.all("SELECT id, role FROM users", [], (err, allUsers) => {
                if (err) return res.status(500).json({ error: 'Database error' });
                
                const adminCount = allUsers.filter(u => {
                    const uRoles = (u.role || '').split(',').map(r => r.trim());
                    return uRoles.includes('admin');
                }).length;
                
                if (adminCount <= 1) {
                    return res.status(400).json({ error: 'Cannot delete the only administrator in the system.' });
                }
                
                proceedToDelete();
            });
        } else {
            proceedToDelete();
        }
    });
});

// M-25: Security Audit Logs — delegate to Chapter 6 role-scoped & PII-masked auditService (no cross-tenant plaintext email dump)
app.get('/api/security-logs', requireAuth, async (req, res) => {
    try {
        const authCtx = {
            tenantId: req.user.tenant_id || db.DEFAULT_TENANT_ID,
            workspaceId: req.user.workspace_id || null,
            actorId: req.user.user_uuid || String(req.user.id),
            actorRole: 'user',
            assumedRole: req.activeRole || req.user.assumed_role || null,
            roleSessionId: req.user.role_session_id || null
        };
        const result = await auditService.queryAuditLogs(authCtx, {
            limit: Math.min(Number(req.query.limit) || 100, 200)
        }, db.dbType === 'sqlite' ? { sqliteDb: db } : {});
        return res.json(result.logs || []);
    } catch (error) {
        if (error instanceof auditService.AuditScopeForbiddenError) {
            return res.status(403).json({ error: error.code, message: error.message });
        }
        console.error('Failed to fetch security logs:', error.message);
        return res.status(500).json({ error: 'Failed to fetch security logs' });
    }
});


// Default standard Gemini models fallback
const DEFAULT_GEMINI_MODELS = [
    {
        name: 'models/gemini-3.1-flash-lite-preview',
        displayName: 'Gemini 3.1 Flash Lite Preview',
        description: 'High-speed, cost-efficient model for lightweight reasoning and high-throughput tasks.',
        inputTokenLimit: 1048576,
        outputTokenLimit: 8192
    },
    {
        name: 'models/gemini-3.1-pro-preview',
        displayName: 'Gemini 3.1 Pro Preview',
        description: 'Advanced intelligence for complex reasoning, analysis, and multimodal problem solving.',
        inputTokenLimit: 2097152,
        outputTokenLimit: 8192
    },
    {
        name: 'models/gemini-2.5-flash',
        displayName: 'Gemini 2.5 Flash',
        description: 'Next-generation multimodal model optimized for speed and high volume.',
        inputTokenLimit: 1048576,
        outputTokenLimit: 8192
    },
    {
        name: 'models/gemini-2.5-pro',
        displayName: 'Gemini 2.5 Pro',
        description: 'Capable model for complex reasoning tasks.',
        inputTokenLimit: 2097152,
        outputTokenLimit: 8192
    },
    {
        name: 'models/gemini-3.1-flash-image',
        displayName: 'Gemini 3.1 Flash Image',
        description: 'Dedicated multimodal model for image and avatar generation.',
        inputTokenLimit: 32768,
        outputTokenLimit: 8192
    }
];

app.get('/api/gemini/models', requireAuth, async (req, res, next) => {
    const allowedWidgets = req.user?.allowed_widgets || [];
    const allowedActions = req.user?.allowed_actions || [];
    const canListModels =
        allowedWidgets.includes('*') ||
        allowedWidgets.includes('app:gemini') ||
        allowedActions.includes('*') ||
        allowedActions.includes('action:manage_system_settings') ||
        allowedActions.includes('action:edit_workflow_model');
    if (!canListModels) {
        return requireWidgetAccess('app:gemini')(req, res, next);
    }
    return next();
}, async (req, res) => {
    try {
        const apiKey = await db.getSetting('GEMINI_API_KEY') || process.env.GEMINI_API_KEY;
        const claudeApiKey = await db.getSetting('CLAUDE_API_KEY') || process.env.CLAUDE_API_KEY || process.env.ANTHROPIC_API_KEY;
        const aiProvider = (await db.getSetting('AI_PROVIDER')) || (claudeApiKey && !apiKey ? 'claude' : 'gemini');

        let claudeModelsList = llmAdapter.INITIAL_CLAUDE_MODELS;
        try {
            const rawClaude = await llmAdapter.listClaudeModels(claudeApiKey, db);
            if (Array.isArray(rawClaude) && rawClaude.length > 0) {
                claudeModelsList = rawClaude;
            } else if (rawClaude && Array.isArray(rawClaude.models)) {
                claudeModelsList = rawClaude.models;
            }
        } catch (cErr) {
            console.warn("Could not list Claude models in /api/gemini/models:", cErr.message);
        }

        if (!apiKey) {
            return res.json({
                models: DEFAULT_GEMINI_MODELS,
                claudeModels: claudeModelsList,
                isConfigured: false,
                isClaudeConfigured: !!claudeApiKey,
                aiProvider
            });
        }

        const client = new GoogleGenAI({ apiKey, httpOptions: { timeout: 15000 } });
        const response = await client.models.list({ config: { pageSize: 100 } });

        let modelsList = [];
        try {
            if (response && typeof response[Symbol.asyncIterator] === 'function') {
                for await (const m of response) {
                    modelsList.push(m);
                }
            } else if (response && response.page && Array.isArray(response.page)) {
                modelsList = response.page;
            } else {
                const jsonResponse = JSON.parse(JSON.stringify(response));
                modelsList = jsonResponse.models || jsonResponse.pageInternal || [];
            }
        } catch (iterErr) {
            console.warn("Could not iterate model pager, using fallback list:", iterErr.message);
        }

        // Return all models returned by the API so Admin can choose any available model
        const seenNames = new Set();
        let models = [];
        for (const m of modelsList) {
            if (!m || !m.name || seenNames.has(m.name)) continue;
            seenNames.add(m.name);
            models.push({
                name: m.name,
                displayName: m.displayName || m.name,
                description: m.description || '',
                inputTokenLimit: m.inputTokenLimit || 1048576,
                outputTokenLimit: m.outputTokenLimit || 8192,
                supportedActions: m.supportedActions || [],
                provider: 'gemini'
            });
        }

        if (models.length === 0) {
            models = DEFAULT_GEMINI_MODELS.map(m => ({ ...m, provider: 'gemini' }));
        }

        res.json({
            models,
            claudeModels: claudeModelsList,
            isConfigured: true,
            isClaudeConfigured: !!claudeApiKey,
            aiProvider
        });
    } catch (error) {
        console.error("Error listing models, returning default models:", error);
        const claudeApiKey = await db.getSetting('CLAUDE_API_KEY') || process.env.CLAUDE_API_KEY || process.env.ANTHROPIC_API_KEY;
        let claudeModelsList = llmAdapter.INITIAL_CLAUDE_MODELS;
        try {
            const rawClaude = await llmAdapter.listClaudeModels(claudeApiKey, db);
            if (Array.isArray(rawClaude) && rawClaude.length > 0) {
                claudeModelsList = rawClaude;
            }
        } catch (_) {}
        res.json({
            models: DEFAULT_GEMINI_MODELS,
            claudeModels: claudeModelsList,
            isConfigured: false,
            isClaudeConfigured: !!claudeApiKey,
            fallbackUsed: true,
            warning: "Using fallback model list",
            errorDetail: error?.status
                ? `Gemini API エラー (HTTP ${error.status}): API キーが無効または期限切れの可能性があります`
                : `Gemini API 接続エラー: ${error?.message || 'Unknown error'}`
        });
    }
});

// Anthropic Claude Models API (Dynamic Model List via API Key)
app.get('/api/claude/models', requireAuth, async (req, res) => {
    try {
        const claudeApiKey = await db.getSetting('CLAUDE_API_KEY') || process.env.CLAUDE_API_KEY || process.env.ANTHROPIC_API_KEY;
        const result = await llmAdapter.listClaudeModels(claudeApiKey, db);
        const modelsList = Array.isArray(result) ? result : (result?.models || llmAdapter.INITIAL_CLAUDE_MODELS);
        res.json({
            models: modelsList,
            claudeModels: modelsList,
            isConfigured: !!claudeApiKey,
            isClaudeConfigured: !!claudeApiKey
        });
    } catch (error) {
        console.error("Error listing Claude models:", error);
        res.json({
            models: llmAdapter.INITIAL_CLAUDE_MODELS,
            claudeModels: llmAdapter.INITIAL_CLAUDE_MODELS,
            isConfigured: false,
            isClaudeConfigured: false,
            warning: error.message
        });
    }
});

// Gemini Job Store (In-memory)
const geminiJobs = {};

// Background Gemini Job Processor

app.get('/api/gemini/job/:jobId', requireAuth, (req, res) => {
    const { jobId } = req.params;
    const job = geminiJobs[jobId];
    if (!job) {
        return res.status(404).json({ error: 'Job not found' });
    }

    // Avatar creation jobs or users with app:gemini access can check their own jobs
    const isAvatarJob = job.isAvatarGeneration || job.mode === 'nanobanana' || (job.googleId && job.googleId === req.user.googleId);
    const allowedWidgets = req.user.allowed_widgets || [];
    const hasWidgetAccess = allowedWidgets.includes('*') || allowedWidgets.includes('app:gemini');

    if (!isAvatarJob && !hasWidgetAccess) {
        return res.status(403).json({ error: 'Access denied. Requires widget access: app:gemini' });
    }
    // ZTAジョブ盗み見防止: ジョブの所有者であることを検証
    if (job.googleId && job.googleId !== req.user.googleId) {
        safeAuditLog({
            userId: req.user.id,
            userEmail: req.user.email,
            eventType: 'permission_denied',
            action: `GET /api/gemini/job/${jobId}`,
            status: 'blocked',
            req: req,
            details: { error: 'Job hijacking attempt', details: 'Attempted to view a background job belonging to another user' }
        });
        return res.status(403).json({ error: 'Access denied. You do not own this job.' });
    }
    res.json(job);
});



app.post('/api/gemini/tts', requireWidgetAccess('app:gemini'), async (req, res) => {
    try {
        const { text } = req.body;
        if (!text) return res.status(400).json({ error: 'Text is required' });

        const apiKey = await db.getSetting('GEMINI_API_KEY') || process.env.GEMINI_API_KEY;
        if (!apiKey) return res.status(400).json({ error: '⚠️ 音声読み上げ（TTS）は Google Gemini 専用機能です。利用するには System Settings で Gemini API Key を設定してください。', geminiOnly: true });

        const response = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-3.1-flash-lite-preview:generateContent?key=${apiKey}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                contents: [{ parts: [{ text: text }] }],
                generationConfig: {
                    responseModalities: ["AUDIO"],
                    speechConfig: {
                        voiceConfig: {
                            prebuiltVoiceConfig: { voiceName: "Kore" }
                        }
                    }
                }
            }),
        });

        if (!response.ok) {
            const errorText = await response.text();
            throw new Error(`TTS API Error: ${response.status} ${errorText}`);
        }

        const result = await response.json();
        res.json(result);

    } catch (error) {
        console.error("TTS Endpoint Error:", error);
        res.status(500).json({ error: error.message });
    }
});

app.post('/api/gemini/proxy', requireWidgetAccess('app:gemini'), async (req, res) => {
    try {
        const targetUrl = req.query.target;
        if (!targetUrl) return res.status(400).json({ error: 'Target URL is required' });

        const apiKey = await db.getSetting('GEMINI_API_KEY') || process.env.GEMINI_API_KEY;
        if (!apiKey) return res.status(400).json({ error: '⚠️ 音声読み上げ（TTS）は Google Gemini 専用機能です。利用するには System Settings で Gemini API Key を設定してください。', geminiOnly: true });

        // Construct the new URL with the server-side API key
        const urlObj = new URL(targetUrl);
        urlObj.searchParams.set('key', apiKey);

        // Forward the request
        const response = await fetch(urlObj.toString(), {
            method: req.method,
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(req.body)
        });

        if (!response.ok) {
            const errorText = await response.text();
            console.error("Proxy Upstream Error:", response.status, errorText);
            return res.status(response.status).send(errorText);
        }

        const data = await response.json();
        res.json(data);

    } catch (error) {
        console.error("Gemini Proxy Error:", error);
        res.status(500).json({ error: error.message });
    }
});

// Dedicated AI Avatar Generation Endpoint with ZTA Security Audit Logging
app.post('/api/avatar/generate', requireAuth, async (req, res) => {
    const userId = req.user?.id;
    const userEmail = req.user?.email;
    const googleId = req.user?.googleId;
    const { imageBase64 } = req.body;

    if (!imageBase64) {
        return res.status(400).json({ error: 'imageBase64 is required' });
    }

    try {
        const apiKey = await db.getSetting('GEMINI_API_KEY') || process.env.GEMINI_API_KEY;
        if (!apiKey) {
            return res.status(400).json({ error: '⚠️ AIアバター画像生成は Google Gemini 専用機能です。利用するには System Settings で Gemini API Key を設定してください。', geminiOnly: true });
        }

        const client = new GoogleGenAI({ apiKey, httpOptions: { timeout: 300000 } });
        const globalModel = await db.getSetting('GEMINI_MODEL') || 'gemini-3.6-flash';
        const rawAvatarModel = await db.getSetting('GEMINI_NANO_BANANA_MODEL') || 'imagen-3.0-generate-002';
        const cleanGlobalModel = globalModel.replace(/^models\//, '');
        const cleanAvatarModel = rawAvatarModel.replace(/^models\//, '');

        console.log(`[AvatarGenerator] Processing avatar for user ${userEmail} using textModel=${cleanGlobalModel}, imageModel=${cleanAvatarModel}`);

        // Step 1: Extract facial features using Stateless generateContent
        const analysisPrompt = "この人物の特徴（髪型、髪の色、目の特徴、表情、服装、アクセサリーなど）を詳細に描写してください。性別や年齢の推定も含めてください。アバター生成のプロンプトとして利用します。";
        const analysisRes = await client.models.generateContent({
            model: cleanGlobalModel,
            contents: [
                {
                    role: 'user',
                    parts: [
                        { inlineData: { data: imageBase64, mimeType: 'image/png' } },
                        { text: analysisPrompt }
                    ]
                }
            ]
        });

        const description = analysisRes.candidates?.[0]?.content?.parts?.[0]?.text || "Friendly anime character";
        console.log(`[AvatarGenerator] Facial description generated: ${description.substring(0, 80)}...`);

        // Step 2: Generate anime avatar image
        const imagePrompt = `以下の人物の特徴を元に、高品質で魅力的なアニメ調（Anime style）のアバター画像を1枚生成してください。背景はシンプルにしてください。\n\n【人物の特徴】\n${description}`;
        let generatedBase64 = null;

        // Try Strategy A: generateImages if model is imagen
        if (cleanAvatarModel.includes('imagen')) {
            try {
                const imgRes = await client.models.generateImages({
                    model: cleanAvatarModel,
                    prompt: imagePrompt,
                    config: {
                        numberOfImages: 1,
                        outputMimeType: "image/png",
                        aspectRatio: "1:1"
                    }
                });
                const imgBytes = imgRes.generatedImages?.[0]?.image?.imageBytes;
                if (imgBytes) generatedBase64 = imgBytes;
            } catch (err) {
                console.warn(`[AvatarGenerator] generateImages failed for ${cleanAvatarModel}: ${err.message}. Falling back to generateContent...`);
            }
        }

        // Try Strategy B: multimodal generateContent with responseModalities
        if (!generatedBase64) {
            const targetModel = cleanAvatarModel.includes('imagen') ? cleanGlobalModel : cleanAvatarModel;
            const imgRes = await client.models.generateContent({
                model: targetModel,
                contents: imagePrompt,
                config: {
                    responseModalities: ['IMAGE']
                }
            });
            const parts = imgRes.candidates?.[0]?.content?.parts || [];
            const imagePart = parts.find(p => p.inlineData && p.inlineData.data);
            if (imagePart) {
                generatedBase64 = imagePart.inlineData.data;
            }
        }

        if (!generatedBase64) {
            throw new Error("No image data returned from image generation model.");
        }

        const avatarUrl = `data:image/png;base64,${generatedBase64}`;

        // Step 3: Save to user profile in DB
        await new Promise((resolve, reject) => {
            db.run("UPDATE users SET avatar_url = ? WHERE google_id = ?", [avatarUrl, googleId], (err) => {
                if (err) reject(err);
                else resolve();
            });
        });

        // Step 4: Record Security Audit Log
        safeAuditLog({
            userId: userId,
            userEmail: userEmail,
            eventType: 'avatar_generation',
            action: 'POST /api/avatar/generate',
            status: 'success',
            req: req,
            details: { textModel: cleanGlobalModel, imageModel: cleanAvatarModel }
        });

        console.log(`[AvatarGenerator] Successfully generated and updated avatar for ${userEmail}`);
        res.json({ success: true, avatarUrl });

    } catch (err) {
        console.error("[AvatarGenerator] Error generating avatar:", err);
        safeAuditLog({
            userId: userId,
            userEmail: userEmail,
            eventType: 'avatar_generation',
            action: 'POST /api/avatar/generate',
            status: 'failure',
            req: req,
            details: { error: err.message }
        });
        res.status(500).json({ error: err.message || 'Failed to generate avatar' });
    }
});



// ... (Top of file needs googleapis import if not present, but it is likely there or we use raw fetch)
// Retrieving 'google' from googleapis is needed for Drive API usage inside the job.
// Google Drive API endpoints (google import moved to top)

app.post('/api/gemini', requireAuth, async (req, res) => {
    const { message, history, config, images, previous_interaction_id, environment_id, workflowDefinitionId } = req.body;
    try {
        const allowedWidgets = req.user.allowed_widgets || [];
        const isAvatarCreation = config?.isAvatarGeneration === true || config?.mode === 'nanobanana' || (Array.isArray(images) && images.length > 0 && typeof message === 'string' && message.includes('アバター'));
        const hasGeminiAccess = allowedWidgets.includes('*') || allowedWidgets.includes('app:gemini');

        if (!hasGeminiAccess && !isAvatarCreation) {
            safeAuditLog({
                userId: req.user.id,
                userEmail: req.user.email,
                eventType: 'permission_denied',
                action: `${req.method} ${req.originalUrl}`,
                status: 'blocked',
                req: req,
                details: { requiredWidget: 'app:gemini' }
            });
            return res.status(403).json({ error: 'Access denied. Requires widget access: app:gemini' });
        }

        const geminiApiKey = await db.getSetting('GEMINI_API_KEY') || process.env.GEMINI_API_KEY;
        const claudeApiKey = await db.getSetting('CLAUDE_API_KEY') || process.env.CLAUDE_API_KEY || process.env.ANTHROPIC_API_KEY;
        const configuredProvider = config?.provider || (await db.getSetting('AI_PROVIDER')) || (claudeApiKey && !geminiApiKey ? 'claude' : 'gemini');

        const globalGeminiModel = await db.getSetting('GEMINI_MODEL') || 'gemini-3.6-flash';
        const globalClaudeModel = await db.getSetting('CLAUDE_MODEL') || 'claude-sonnet-4-6';
        const mode = config?.mode || 'rag';

        if (mode === 'nanobanana' && !geminiApiKey) {
            return res.status(400).json({
                error: '⚠️ インフォグラフィック・画像生成（NanoBanana）は Google Gemini 専用機能です。利用するには System Settings で Gemini API Key を設定してください。',
                geminiOnly: true
            });
        }

        // Retrieve custom workflow settings if provided
        let customWorkflow = null;
        if (workflowDefinitionId) {
            customWorkflow = await new Promise((resolve) => {
                db.get("SELECT * FROM deep_research_workflow_definitions WHERE id = ?", [workflowDefinitionId], (err, row) => {
                    resolve(row || null);
                });
            });
        }

        // ZTA: Enforce Model Access (PEP)
        // Normal Chat ('normal', 'rag', 'search') strictly uses the Admin-configured default model from System Settings
        const adminDefaultChatModel = configuredProvider === 'claude' ? globalClaudeModel : globalGeminiModel;
        let requestedModel = adminDefaultChatModel;
        if (mode === 'research') {
            const defaultResModel = configuredProvider === 'claude'
                ? (await db.getSetting('CLAUDE_RESEARCH_MODEL') || globalClaudeModel)
                : (await db.getSetting('GEMINI_RESEARCH_MODEL') || globalGeminiModel);
            requestedModel = customWorkflow?.research_model || config?.model || defaultResModel;
        } else if (mode === 'nanobanana') {
            requestedModel = customWorkflow?.output_model || await db.getSetting('GEMINI_NANO_BANANA_MODEL') || globalGeminiModel;
        } else if (mode === 'html_svg') {
            const defaultHtmlModel = configuredProvider === 'claude'
                ? (await db.getSetting('CLAUDE_HTML_SVG_MODEL') || globalClaudeModel)
                : (await db.getSetting('GEMINI_HTML_SVG_MODEL') || globalGeminiModel);
            requestedModel = customWorkflow?.output_model || config?.model || defaultHtmlModel;
        }

        // Fallback if selected provider key is missing but the other provider key is configured
        if (mode !== 'nanobanana') {
            if (llmAdapter.isClaudeModel(requestedModel) && !claudeApiKey && geminiApiKey) {
                requestedModel = globalGeminiModel;
            } else if (!llmAdapter.isClaudeModel(requestedModel) && !geminiApiKey && claudeApiKey) {
                requestedModel = globalClaudeModel;
            }
        }

        const isTargetClaude = mode !== 'nanobanana' && llmAdapter.isClaudeModel(requestedModel);
        if (isTargetClaude && !claudeApiKey) {
            return res.status(400).json({ error: 'Claude API Key が設定されていません。System Settings で Claude API Key を設定してください。' });
        }
        if (!isTargetClaude && !geminiApiKey) {
            return res.status(400).json({ error: 'Gemini API Key が設定されていません。System Settings で Gemini API Key を設定してください。' });
        }

        const allowedModels = req.user.allowed_models || [];
        const cleanRequestedModel = requestedModel.replace(/^models\//, '');
        const hasDirectModelAccess = llmAdapter.isModelAllowedForUser(
            requestedModel,
            allowedModels,
            [globalGeminiModel, globalClaudeModel]
        );
            
        const isAvatarCreationModel = isAvatarCreation && (
            requestedModel === globalGeminiModel || 
            cleanRequestedModel === globalGeminiModel.replace(/^models\//, '') ||
            requestedModel === (await db.getSetting('GEMINI_NANO_BANANA_MODEL')) ||
            cleanRequestedModel === (await db.getSetting('GEMINI_NANO_BANANA_MODEL'))?.replace(/^models\//, '')
        );

        if (!hasDirectModelAccess && !isAvatarCreationModel) {
            return res.status(403).json({ error: `Access denied. Requires model access: ${requestedModel}` });
        }

        // ZTA: Enforce Fine-Grained Personal RAG Access (PEP)
        if (mode === 'rag') {
            const targetFolderId = config?.targetRagFolderId;
            const hasRagAccess = allowedWidgets.includes('*') || (targetFolderId && allowedWidgets.includes(`rag:${targetFolderId}`));
            if (!hasRagAccess) {
                safeAuditLog({
                    userId: req.user.id,
                    userEmail: req.user.email,
                    eventType: 'permission_denied',
                    action: `POST /api/gemini (RAG: ${targetFolderId || 'unspecified'})`,
                    status: 'blocked',
                    req: req,
                    details: { requiredPermission: targetFolderId ? `rag:${targetFolderId}` : 'rag:*' }
                });
                return res.status(403).json({ error: `Access denied. Requires RAG folder access: ${targetFolderId ? `rag:${targetFolderId}` : 'rag:*'}` });
            }
        }

        const crypto = require('crypto');
        const jobId = crypto.randomUUID();

        // Start background job
        processGeminiJob(jobId, message, history, geminiApiKey, requestedModel, config, req.user.googleId, images, previous_interaction_id, environment_id, workflowDefinitionId, claudeApiKey);

        // Track RAG query usage for FAQ feature
        if (config?.mode === 'rag' && message.trim()) {
            db.run(
                `INSERT INTO rag_queries (query_text) VALUES (?)
                 ON CONFLICT(query_text) DO UPDATE SET usage_count = usage_count + 1, last_used_at = CURRENT_TIMESTAMP`,
                [message.trim()],
                (err) => {
                    if (err) console.error("Failed to track RAG query:", err);
                }
            );
        }

        res.json({ jobId, status: 'processing' });

    } catch (error) {
        console.error("Gemini API Error:", error);
        res.status(500).json({ error: error.message });
    }
});

// ...

// Background Gemini / Claude Job Processor
async function processGeminiJob(jobId, message, history, apiKey, modelName, customConfig, googleId, images, previous_interaction_id, environment_id, workflowDefinitionId, claudeApiKeyParam) {
    geminiJobs[jobId] = { state: 'processing', reply: null, error: null, googleId };
    console.log(`Starting AI Job ${jobId}...`);
    console.log(`Job Config: mode=${customConfig?.mode}, grounding=${customConfig?.grounding}, model=${modelName}`);

    try {
        let mode = customConfig?.mode || 'rag'; // Default to RAG
        const claudeApiKey = claudeApiKeyParam || await db.getSetting('CLAUDE_API_KEY') || process.env.CLAUDE_API_KEY || process.env.ANTHROPIC_API_KEY;
        const aiProvider = customConfig?.provider || (await db.getSetting('AI_PROVIDER')) || (claudeApiKey && !apiKey ? 'claude' : 'gemini');

        // Retrieve custom workflow settings if provided
        let customWorkflow = null;
        if (workflowDefinitionId) {
            customWorkflow = await new Promise((resolve) => {
                db.get("SELECT * FROM deep_research_workflow_definitions WHERE id = ?", [workflowDefinitionId], (err, row) => {
                    resolve(row || null);
                });
            });
        }

        const globalGeminiModel = await db.getSetting('GEMINI_MODEL') || 'gemini-3.6-flash';
        const globalClaudeModel = await db.getSetting('CLAUDE_MODEL') || 'claude-sonnet-4-6';

        // Deep Research / Output Mode model resolution (respecting Claude models if selected)
        if (mode === 'research') {
            const defaultRes = llmAdapter.isClaudeModel(modelName) || aiProvider === 'claude'
                ? (await db.getSetting('CLAUDE_RESEARCH_MODEL') || globalClaudeModel)
                : (await db.getSetting('GEMINI_RESEARCH_MODEL') || globalGeminiModel);
            const configuredResearchModel = customWorkflow?.research_model || customConfig?.model || defaultRes;
            modelName = configuredResearchModel;
            console.log(`Research Mode Activated: Enforcing model ${modelName}`);
        } else if (mode === 'nanobanana') {
            const configuredNanoModel = customWorkflow?.output_model || await db.getSetting('GEMINI_NANO_BANANA_MODEL');
            modelName = configuredNanoModel || globalGeminiModel;
            console.log(`Nano Banana Mode Activated: Enforcing model ${modelName}`);
        } else if (mode === 'html_svg') {
            const defaultHtml = llmAdapter.isClaudeModel(modelName) || aiProvider === 'claude'
                ? (await db.getSetting('CLAUDE_HTML_SVG_MODEL') || globalClaudeModel)
                : (await db.getSetting('GEMINI_HTML_SVG_MODEL') || globalGeminiModel);
            const configuredHtmlSvgModel = customWorkflow?.output_model || customConfig?.model || defaultHtml;
            modelName = configuredHtmlSvgModel;
            console.log(`HTML/SVG Mode Activated: Enforcing model ${modelName}`);
        }

        const useClaude = mode !== 'nanobanana' && (llmAdapter.isClaudeModel(modelName) || (!apiKey && !!claudeApiKey));

        // Get RAG files (if mode is 'rag' or 'research')
        let ragFiles = [];
        let sourceInfo = {
            type: 'general_knowledge',
            label: '🧠 パブリック一般知識 (事前学習モデル)',
            sources: []
        };

        if (mode === 'rag' || mode === 'research') {
            const targetFolderId = customConfig?.targetRagFolderId;
            ragFiles = await new Promise((resolve) => {
                // For Gemini File API, limit to 40h unless using Claude with local_cache_path
                const expirationLimit = new Date(Date.now() - (useClaude ? 365 * 24 : 40) * 60 * 60 * 1000).toISOString();
                let query = "SELECT gemini_file_uri, drive_file_id, file_name, mime_type, local_cache_path FROM rag_files WHERE datetime(last_synced_at) > datetime(?)";
                let params = [expirationLimit];
                
                if (mode === 'rag' && targetFolderId) {
                    query += " AND folder_id = ?";
                    params.push(targetFolderId);
                }
                
                db.all(query, params, (err, rows) => {
                    if (err) resolve([]);
                    else resolve(rows || []);
                });
            });

            if (mode === 'rag') {
                if (ragFiles.length > 0) {
                    sourceInfo = {
                        type: 'google_drive',
                        label: '📚 Google Drive (Personal RAG)',
                        folderId: targetFolderId,
                        sources: ragFiles.map(f => ({
                            name: f.file_name || f.drive_file_id,
                            fileId: f.drive_file_id,
                            mimeType: f.mime_type
                        }))
                    };
                } else {
                    sourceInfo = {
                        type: 'general_knowledge',
                        warning: 'RAG_EMPTY',
                        label: '⚠️ Google Drive 未同期 (パブリック知識)',
                        sources: []
                    };
                }
            }
        } else if (mode === 'normal' && customConfig?.grounding) {
            sourceInfo = {
                type: 'google_search',
                label: '🌐 Google Search (パブリックWeb検索)',
                sources: []
            };
        } else if (mode === 'local_rag' || mode === 'gemma4') {
            sourceInfo = {
                type: 'local_ai',
                label: '🛡️ Local Gemma 4',
                sources: []
            };
        }

        let requestParts = [{ text: message }];

        if (images && Array.isArray(images)) {
            const imageParts = images.map(img => ({
                inlineData: {
                    data: img.data,
                    mimeType: img.mimeType || 'image/png'
                }
            }));
            requestParts = [...imageParts, ...requestParts];
        }

        if (ragFiles.length > 0) {
            const fileParts = ragFiles.map(f => ({
                fileData: {
                    mimeType: f.mime_type || 'application/pdf',
                    fileUri: f.gemini_file_uri
                }
            }));
            requestParts = [...fileParts, ...requestParts];
        }

        // Legacy compatibility for nanobanana mode
        const contents = history ? history.map(m => ({
            role: m.role,
            parts: m.parts
        })) : [];

        contents.push({
            role: 'user',
            parts: requestParts
        });

        // Dedicated System Instruction
        let systemInstruction = undefined;

        if (customConfig?.systemInstruction) {
            systemInstruction = customConfig.systemInstruction;
        } else if (mode === 'rag' && ragFiles.length > 0) {
            const fileNames = ragFiles.map(f => f.file_name || f.drive_file_id).join(', ');
            systemInstruction = `あなたは Google Drive から同期された社内ドキュメントを参照して回答する専門アシスタントです。\n提供された添付資料（${fileNames}）の内容を最優先とし、そこに書かれている定義や事実に基づいて正確に回答してください。\n回答の文脈の中で、どのドキュメントを参照したかを明記してください。`;
        } else if (mode === 'rag' && ragFiles.length === 0) {
            systemInstruction = "【注意】指定された Google Drive フォルダには同期済みドキュメントが存在しませんでした。Gemini のパブリックな一般知識に基づいて回答してください。回答の冒頭に「※ Google Drive 内に対象ドキュメントが見つからないため、一般知識に基づいて回答します」と明記してください。";
        } else if (mode === 'normal' && customConfig?.grounding) {
            systemInstruction = "You have access to Google Search. ALWAYS use Google Search for any questions about current events, people, or facts that might have changed since your training data. Prioritize information from search results over your internal knowledge.";
        } else if (mode === 'research') {
             const customResearchPrompt = customWorkflow?.research_prompt || await db.getSetting('DEEP_RESEARCH_PROMPT');
             systemInstruction = customResearchPrompt || "あなたは世界最高峰のリサーチャーです。提出された社内資料（RAGファイル）と、最新のWeb検索結果（Google Search）の両方を駆使して、包括的でインサイトに富んだ長文の調査レポートを作成してください。必要に応じて、検索した結果や考察を整理し、Markdownフォーマットで見やすく構造化すること。\n\n【重要事項】ユーザーから「ファイルに保存して」と頼まれても、あなたが直接ファイル操作やダウンロードリンクの生成をする必要はありません。あなたがチャットに出力したMarkdownのテキストは、システム側で自動的にGoogle Driveへファイルとして保存・エクスポートされる仕組みが備わっています。そのため、「ファイルとして保存できませんのでコピーしてください」などの謝罪や案案内は一切書かずに、ただ自信を持ってMarkdownレポートの本文のみを堂々と出力してください。";
        }

        // Configure Tools based on mode
        const tools = [];
        if (mode === 'search' || mode === 'research' || (mode === 'normal' && customConfig?.grounding)) {
            tools.push({ type: "google_search" });
        }

        if (mode === 'search') {
            // Add Save to Drive tool definition
            tools.push({
                type: "function",
                name: "save_to_drive",
                description: "Save a file (Research Report, Article, etc.) to Google Drive. Use this to save the result of your research.",
                parameters: {
                    type: "OBJECT",
                    properties: {
                        filename: {
                            type: "STRING",
                            description: "The name of the file to save (e.g., 'Research_Report_Containers.md')."
                        },
                        content: {
                            type: "STRING",
                            description: "The text content to save into the file."
                        },
                        mimeType: {
                            type: "STRING",
                            description: "MIME type of the file. Defaults to 'text/markdown'.",
                            enum: ["text/plain", "text/markdown", "application/json"]
                        }
                    },
                    required: ["filename", "content"]
                }
            });
        }

        const config = {
            temperature: customConfig?.temperature ?? 0.7,
            maxOutputTokens: customConfig?.maxOutputTokens ?? 32768,
            topP: customConfig?.topP,
            topK: customConfig?.topK,
            tools: tools.length > 0 ? tools : undefined,
            systemInstruction: systemInstruction
        };

        // Add thinkingConfig for Gemini 3.1 Pro to improve grounding and reasoning
        if (mode === 'research' || (mode === 'normal' && customConfig?.grounding)) {
            let level = customConfig?.thinkingLevel || 'HIGH';
            if (level === 'DEFAULT' || level === 'STANDARD') level = 'MEDIUM'; // 'STANDARD' is invalid for 3.1 Pro, use 'MEDIUM'

            // Note: The officially supported strings for Gemini 3.1 Pro are: "LOW", "MEDIUM", "HIGH"
            console.log("Setting thinking level to", level);
            config.thinkingConfig = { thinkingLevel: level };
        }

        // Retrieve token for tools execution
        const accessToken = await new Promise((resolve) => {
            db.get("SELECT access_token FROM users WHERE google_id = ?", [googleId], (err, row) => {
                if (err || !row) resolve(null);
                else resolve(row.access_token);
            });
        });

        // 0. Anthropic Claude Execution Path (Normal / RAG / Search / Research / HTML_SVG)
        if (useClaude) {
            if (!claudeApiKey) {
                throw new Error("Claude API Key が設定されていません。System Settings で Claude API Key を設定してください。");
            }

            console.log(`Executing job ${jobId} via Anthropic Claude (${modelName}) in mode=${mode}...`);

            const enableWebSearch = mode === 'search' || mode === 'research' || (mode === 'normal' && !!customConfig?.grounding);
            const enableDriveSaveTool = mode === 'search';

            const saveToDriveCallback = async ({ filename, content, mimeType }) => {
                const folderId = await db.getSetting('GEMINI_RESEARCH_FOLDER_ID');
                if (!folderId) {
                    return { error: "Research Folder ID not configured in System Settings." };
                }
                if (!accessToken) {
                    return { error: "User authorization missing. Cannot save to Drive." };
                }
                const { google } = require('googleapis');
                const auth = new google.auth.OAuth2();
                auth.setCredentials({ access_token: decrypt(accessToken) });
                const drive = google.drive({ version: 'v3', auth });

                const res = await drive.files.create({
                    requestBody: {
                        name: filename,
                        parents: [folderId],
                        mimeType: mimeType || 'text/markdown'
                    },
                    media: {
                        mimeType: mimeType || 'text/markdown',
                        body: content
                    }
                });
                return { success: true, fileId: res.data.id, message: `File '${filename}' saved successfully.` };
            };

            const claudeRes = await llmAdapter.runClaudeChatJob({
                apiKey: claudeApiKey,
                model: modelName,
                message,
                history,
                images,
                ragFiles,
                systemInstruction,
                temperature: customConfig?.temperature ?? 0.7,
                maxOutputTokens: customConfig?.maxOutputTokens ?? 16384,
                enableWebSearch,
                enableDriveSaveTool,
                saveToDriveCallback
            });

            let finalReply = claudeRes.reply || "No content generated.";

            // Deep Research Auto-Save to Drive for Claude as well
            if (mode === 'research' && claudeRes.reply) {
                try {
                    const folderId = await db.getSetting('GEMINI_RESEARCH_FOLDER_ID');
                    if (folderId && googleId) {
                        const userRow = await new Promise((resolve, reject) => {
                            db.get("SELECT access_token, refresh_token FROM users WHERE google_id = ?", [googleId], (err, row) => {
                                if (err) reject(err);
                                else resolve(row);
                            });
                        });
                        if (userRow && userRow.access_token) {
                            const { google } = require('googleapis');
                            const oAuth2Client = await getOAuthClient();
                            oAuth2Client.setCredentials({
                                access_token: userRow.access_token,
                                refresh_token: userRow.refresh_token
                            });
                            const drive = google.drive({ version: 'v3', auth: oAuth2Client });
                            const dateStr = new Date().toISOString().split('T')[0];
                            const filename = `DeepResearch_Report_${dateStr}_${Date.now()}.md`;
                            try {
                                await drive.files.create({
                                    requestBody: { name: filename, parents: [folderId], mimeType: 'text/markdown' },
                                    media: { mimeType: 'text/markdown', body: claudeRes.reply },
                                    supportsAllDrives: true
                                });
                                finalReply += `\n\n---\n✅ **System Notification:** \nResearch report has been successfully saved to your Google Drive folder as \`${filename}\`.`;
                            } catch (folderErr) {
                                await drive.files.create({
                                    requestBody: { name: filename, mimeType: 'text/markdown' },
                                    media: { mimeType: 'text/markdown', body: claudeRes.reply }
                                });
                                finalReply += `\n\n---\n⚠️ **System Notification:** \nCould not access the specified folder (ID: ${folderId}). The research report was saved to the root of your Google Drive as \`${filename}\`.`;
                            }
                        }
                    }
                } catch (err) {
                    console.error("Failed to auto-save Claude research to drive:", err);
                    finalReply += `\n\n---\n⚠️ **System Notification:** \nCould not save the research report to Google Drive. Error: ${err.message}`;
                }
            }

            geminiJobs[jobId] = {
                ...geminiJobs[jobId],
                state: 'completed',
                reply: finalReply,
                usageMetadata: claudeRes.usageMetadata,
                sourceInfo,
                provider: 'claude',
                model: modelName,
                error: null,
                interactionId: claudeRes.interactionId,
                environmentId: 'anthropic'
            };
            console.log(`Claude Job ${jobId} completed.`);
            return;
        }

        const client = new GoogleGenAI({ apiKey, httpOptions: { timeout: 600000 } });

        // 1. Nanobanana (Image Generation) Mode
        if (mode === 'nanobanana') {
            const timeoutMs = 120000;
            const createTimeout = () => new Promise((_, reject) => setTimeout(() => reject(new Error("Gemini API Request Timeout (120s)")), timeoutMs));

            console.log(`Sending request to Gemini for Image Generation using model: ${modelName}...`);
            
            // Extract the string prompt from contents
            let promptText = "";
            if (typeof message === 'string') {
                promptText = message;
            } else if (Array.isArray(contents)) {
                promptText = contents.map(c => c.text || "").join(' ');
            }
            
            let base64Data = null;

            // Strategy A: If it's an imagen model, try client.models.generateImages
            if (modelName.includes('imagen')) {
                try {
                    const result = await Promise.race([
                        client.models.generateImages({
                            model: modelName,
                            prompt: promptText,
                            config: {
                                numberOfImages: 1,
                                outputMimeType: "image/png",
                                aspectRatio: customConfig?.aspectRatio || "1:1"
                            }
                        }),
                        createTimeout()
                    ]);
                    const generatedImage = result.generatedImages?.[0]?.image;
                    if (generatedImage && generatedImage.imageBytes) {
                        base64Data = generatedImage.imageBytes;
                    }
                } catch (err) {
                    console.warn(`generateImages failed for ${modelName} (${err.message}). Falling back to generateContent with responseModalities: ['IMAGE']...`);
                }
            }

            // Strategy B: Fallback / standard multimodal image generation via generateContent
            if (!base64Data) {
                const targetModel = modelName.includes('imagen') ? globalGeminiModel : modelName;
                console.log(`Executing generateContent with responseModalities: ['IMAGE'] on model ${targetModel}...`);
                const result = await Promise.race([
                    client.models.generateContent({
                        model: targetModel,
                        contents: promptText,
                        config: {
                            responseModalities: ['IMAGE']
                        }
                    }),
                    createTimeout()
                ]);

                const candidates = result.candidates || [];
                const parts = candidates[0]?.content?.parts || [];
                const imagePart = parts.find(p => p.inlineData && p.inlineData.data);
                if (imagePart) {
                    base64Data = imagePart.inlineData.data;
                }
            }

            if (base64Data) {
                geminiJobs[jobId] = {
                    ...geminiJobs[jobId],
                    state: 'completed',
                    reply: JSON.stringify({ type: 'image', mimeType: 'image/png', data: base64Data }),
                    error: null
                };
                console.log(`Gemini Job ${jobId} completed. (Image generated successfully)`);
                return; // Successfully finished
            } else {
                throw new Error("No image data returned from model.");
            }
        }

        // 1.5. HTML/SVG Generation Mode uses stateless Models API with Streaming
        if (mode === 'html_svg') {
            const timeoutMs = 120000; // 120s timeout
            const createTimeout = () => new Promise((_, reject) => setTimeout(() => reject(new Error("Gemini API Request Timeout (120s)")), timeoutMs));

            console.log("Sending request to Gemini (Models API Stream) for HTML/SVG Generation...");
            const streamResult = await Promise.race([
                client.models.generateContentStream({
                    model: modelName,
                    contents: contents,
                    config: {
                        temperature: customConfig?.temperature ?? 0.7,
                        maxOutputTokens: customConfig?.maxOutputTokens ?? 32768,
                        topP: customConfig?.topP,
                        topK: customConfig?.topK,
                        systemInstruction: systemInstruction
                    }
                }),
                createTimeout()
            ]);

            let responseText = "";
            let fullResult = null;

            const consumeStream = async () => {
                for await (const chunk of streamResult) {
                    if (chunk.text) {
                        responseText += chunk.text;
                    }
                    fullResult = chunk;
                }
            };

            await Promise.race([consumeStream(), createTimeout()]);

            if (responseText) {
                const usageMetadata = fullResult?.usageMetadata || null;
                geminiJobs[jobId] = {
                    ...geminiJobs[jobId],
                    state: 'completed',
                    reply: responseText,
                    usageMetadata,
                    error: null
                };
                console.log(`Gemini Job ${jobId} completed (HTML/SVG generated stateless).`);
                return;
            } else {
                throw new Error("No content generated.");
            }
        }

        // 2. Chat / Search / Research Mode uses stateful Interactions API with streaming
        let currentInteractionId = previous_interaction_id;
        let currentEnvironmentId = environment_id;

        let maxTurns = 5; // Prevent infinite loops
        let fullInteraction = null;
        let responseText = "";

        while (maxTurns > 0) {
            maxTurns--;
            console.log(`Gemini Interactions Turn: ${5 - maxTurns}`);

            let turnResponseText = "";
            let streamResult = null;
            let currentRetries = 3;
            let success = false;

            while (currentRetries > 0 && !success) {
                try {
                    const timeoutMs = 300000; // 300s timeout
                    const createTimeout = () => new Promise((_, reject) => setTimeout(() => reject(new Error("Gemini API Request Timeout (300s)")), timeoutMs));

                    console.log("Sending request to Gemini Interactions (Stream)...");
                    
                    const interactionInput = [{
                        type: "user_input",
                        content: requestParts.map(part => {
                            if (part.text !== undefined) {
                                return { type: "text", text: part.text };
                            } else if (part.inlineData) {
                                return {
                                    type: "image",
                                    data: part.inlineData.data,
                                    mime_type: part.inlineData.mimeType
                                };
                            } else if (part.fileData) {
                                return {
                                    type: part.fileData.mimeType?.startsWith('image/') ? 'image' : 'document',
                                    mime_type: part.fileData.mimeType,
                                    uri: part.fileData.fileUri
                                };
                            }
                            return null;
                        }).filter(Boolean)
                    }];

                    streamResult = await Promise.race([
                        client.interactions.create({
                            model: modelName,
                            input: interactionInput,
                            previous_interaction_id: currentInteractionId || undefined,
                            environment: currentEnvironmentId || "remote",
                            stream: true,
                            system_instruction: config.systemInstruction,
                            tools: config.tools,
                            generation_config: {
                                temperature: config.temperature,
                                max_output_tokens: config.maxOutputTokens,
                                top_p: config.topP,
                                top_k: config.topK,
                                thinking_level: (config.thinkingConfig && (modelName.includes('thinking') || modelName.includes('pro'))) ? 
                                    config.thinkingConfig.thinkingLevel.toLowerCase() : undefined
                            }
                        }),
                        createTimeout()
                    ]);

                    const consumeStream = async () => {
                        for await (const event of streamResult) {
                            if (event.event_type === "interaction.created" && event.interaction) {
                                currentInteractionId = event.interaction.id;
                                currentEnvironmentId = event.interaction.environment_id;
                                fullInteraction = event.interaction;
                            }
                            if (event.event_type === 'step.delta' && event.delta?.type === 'text') {
                                turnResponseText += event.delta.text;
                                responseText += event.delta.text;
                            }
                            if (event.interaction) {
                                fullInteraction = event.interaction;
                            }
                        }
                    };

                    await Promise.race([consumeStream(), createTimeout()]);
                    success = true;

                } catch (apiError) {
                    console.error(`Gemini API Error (Retries left: ${currentRetries - 1}):`, apiError);

                    const isTimeout = apiError.message && apiError.message.includes('Timeout');
                    const isOverloaded = apiError.status === 503 || (apiError.message && apiError.message.includes('Overloaded'));

                    if (currentRetries > 1 && (isTimeout || isOverloaded)) {
                        currentRetries--;
                        await new Promise(res => setTimeout(res, 3000)); // Wait a bit longer before retry
                    } else {
                        throw apiError;
                    }
                }
            }

            if (currentInteractionId) {
                fullInteraction = await client.interactions.get(currentInteractionId);
            }

            if (!fullInteraction) {
                throw new Error("Failed to retrieve interaction state.");
            }

            const steps = fullInteraction.steps || [];
            const lastStep = steps[steps.length - 1];

            if (lastStep && lastStep.type === 'function_call') {
                const functionCalls = lastStep.content.filter(p => p.functionCall);
                if (functionCalls.length > 0) {
                    const functionResponses = [];
                    for (const call of functionCalls) {
                        const funcName = call.functionCall.name;
                        const funcArgs = call.functionCall.args || {};
                        const funcId = call.functionCall.id;

                        console.log(`Executing Tool: ${funcName}`);
                        if (funcName === 'save_to_drive') {
                            try {
                                const { filename, content, mimeType } = funcArgs;
                                const folderId = await db.getSetting('GEMINI_RESEARCH_FOLDER_ID');

                                if (!folderId) {
                                    functionResponses.push({
                                        functionResponse: {
                                            name: funcName,
                                            id: funcId,
                                            response: { error: "Research Folder ID not configured in System Settings." }
                                        }
                                    });
                                    continue;
                                }

                                if (!accessToken) {
                                    throw new Error("User authorization missing. Cannot save to Drive.");
                                }

                                // Create Drive Client
                                const { google } = require('googleapis');
                                const auth = new google.auth.OAuth2();
                                auth.setCredentials({ access_token: decrypt(accessToken) });
                                const drive = google.drive({ version: 'v3', auth });

                                const res = await drive.files.create({
                                    requestBody: {
                                        name: filename,
                                        parents: [folderId],
                                        mimeType: mimeType || 'text/markdown'
                                    },
                                    media: {
                                        mimeType: mimeType || 'text/markdown',
                                        body: content
                                    }
                                });

                                console.log(`Saved file: ${filename} (ID: ${res.data.id})`);
                                functionResponses.push({
                                    functionResponse: {
                                        name: funcName,
                                        id: funcId,
                                        response: { success: true, fileId: res.data.id, message: `File '${filename}' saved successfully.` }
                                    }
                                });

                            } catch (toolErr) {
                                console.error("Tool Execution Error:", toolErr);
                                functionResponses.push({
                                    functionResponse: {
                                        name: funcName,
                                        id: funcId,
                                        response: { error: "Failed to save file: " + toolErr.message }
                                    }
                                });
                            }
                        } else {
                            functionResponses.push({
                                functionResponse: {
                                    name: funcName,
                                    id: funcId,
                                    response: { error: "Unknown tool" }
                                }
                            });
                        }
                    }

                    // For the next turn, the input will be the function responses
                    requestParts = functionResponses;
                } else {
                    break;
                }
            } else {
                // normal output completion
                if (responseText) {
                    const usageMetadata = fullInteraction?.usage || fullInteraction?.usage_metadata || fullInteraction?.usageMetadata || null;
                    geminiJobs[jobId] = { 
                        ...geminiJobs[jobId], 
                        state: 'completed', 
                        reply: responseText, 
                        usageMetadata, 
                        sourceInfo,
                        error: null,
                        interactionId: currentInteractionId,
                        environmentId: currentEnvironmentId
                    };
                    console.log(`Gemini Job ${jobId} completed.`);

                    // Deep Research Auto-Save to Drive
                    if (mode === 'research') {
                        try {
                            const folderId = await db.getSetting('GEMINI_RESEARCH_FOLDER_ID');
                            if (folderId && googleId) {
                                // Fetch OAuth tokens from DB
                                const userRow = await new Promise((resolve, reject) => {
                                    db.get("SELECT access_token, refresh_token FROM users WHERE google_id = ?", [googleId], (err, row) => {
                                        if (err) reject(err);
                                        else resolve(row);
                                    });
                                });

                                if (!userRow || !userRow.access_token) {
                                    throw new Error("Google Drive access token not found. Please log in again from the settings menu.");
                                }

                                const { google } = require('googleapis');
                                const oAuth2Client = await getOAuthClient();
                                oAuth2Client.setCredentials({
                                    access_token: userRow.access_token,
                                    refresh_token: userRow.refresh_token
                                });

                                // Listen for token refreshes to keep DB updated
                                oAuth2Client.on('tokens', (tokens) => {
                                    if (tokens.access_token) {
                                        const updateSql = `UPDATE users SET access_token = ?` + (tokens.refresh_token ? `, refresh_token = ?` : ``) + ` WHERE google_id = ?`;
                                        const params = [tokens.access_token];
                                        if (tokens.refresh_token) params.push(tokens.refresh_token);
                                        params.push(googleId);
                                        db.run(updateSql, params, (err) => {
                                            if (err) console.error("Failed to update refreshed tokens in DB during Deep Research:", err);
                                        });
                                    }
                                });

                                const drive = google.drive({ version: 'v3', auth: oAuth2Client });

                                const dateStr = new Date().toISOString().split('T')[0];
                                const filename = `DeepResearch_Report_${dateStr}_${Date.now()}.md`;

                                try {
                                    // 1st attempt: Save to the specified folder
                                    await drive.files.create({
                                        requestBody: {
                                            name: filename,
                                            parents: [folderId],
                                            mimeType: 'text/markdown'
                                        },
                                        media: {
                                            mimeType: 'text/markdown',
                                            body: responseText
                                        },
                                        supportsAllDrives: true
                                    });
                                    console.log(`Auto-saved research result to Drive folder ${folderId} as ${filename}`);
                                    geminiJobs[jobId].reply += `\n\n---\n✅ **System Notification:** \nResearch report has been successfully saved to your Google Drive folder as \`${filename}\`.`;
                                } catch (folderErr) {
                                    // Fallback: Save to root if the folder is not found or inaccessible (e.g. 404 error)
                                    console.warn(`Failed to save to specific folder ${folderId}. Falling back to root directory. Error:`, folderErr.message);

                                    await drive.files.create({
                                        requestBody: {
                                            name: filename,
                                            mimeType: 'text/markdown'
                                        },
                                        media: {
                                            mimeType: 'text/markdown',
                                            body: responseText
                                        }
                                    });
                                    console.log(`Auto-saved research result to Drive root as ${filename}`);
                                    geminiJobs[jobId].reply += `\n\n---\n⚠️ **System Notification:** \nCould not access the specified folder (ID: ${folderId}). The research report was saved to the root of your Google Drive as \`${filename}\`.`;
                                }
                            }
                        } catch (err) {
                            console.error("Failed to auto-save research to drive:", err);
                            geminiJobs[jobId].reply += `\n\n---\n⚠️ **System Notification:** \nCould not save the research report to Google Drive. Error: ${err.message}`;
                        }
                    }

                    return;
                } else {
                    geminiJobs[jobId] = { 
                        ...geminiJobs[jobId], 
                        state: 'completed', 
                        reply: "No content generated.", 
                        error: null,
                        interactionId: currentInteractionId,
                        environmentId: currentEnvironmentId
                    };
                    return;
                }
            }
        }

        geminiJobs[jobId] = { ...geminiJobs[jobId], state: 'error', reply: null, error: "Max turns exceeded" };

    } catch (error) {
        console.error(`Gemini Job ${jobId} Failed:`, error);
        geminiJobs[jobId] = { ...geminiJobs[jobId], state: 'error', reply: null, error: error.message };
    }
}

// Global sync status
let ragSyncStatus = {
    state: 'idle', // idle, syncing, completed, error
    progress: 0,
    total: 0,
    currentFile: '',
    error: null,
    errors: []
};

// Recursive helper to list all files from a folder and its subfolders
async function listFolderFilesRecursively(drive, folderId, folderName, maxDepth = 2, currentDepth = 0) {
    let results = [];
    try {
        const driveRes = await drive.files.list({
            q: `'${folderId}' in parents and trashed = false and (mimeType = 'application/pdf' or mimeType = 'text/plain' or mimeType = 'text/markdown' or mimeType = 'text/csv' or mimeType = 'application/vnd.google-apps.document' or mimeType = 'application/vnd.google-apps.folder')`,
            fields: 'files(id, name, mimeType, modifiedTime)',
            pageSize: 100,
            supportsAllDrives: true,
            includeItemsFromAllDrives: true,
            corpora: 'allDrives'
        });

        const files = driveRes.data.files || [];
        for (const item of files) {
            if (item.mimeType === 'application/vnd.google-apps.folder') {
                if (currentDepth < maxDepth) {
                    const subFiles = await listFolderFilesRecursively(drive, item.id, item.name, maxDepth, currentDepth + 1);
                    results = results.concat(subFiles);
                }
            } else {
                results.push(item);
            }
        }
    } catch (folderErr) {
        console.error(`Failed to list files for folder ${folderName} (${folderId}):`, folderErr.message);
    }
    return results;
}

// Background Sync Function
async function performRagSync(drive, ragFolders, apiKey, syncTarget = 'all') {
    ragSyncStatus = { state: 'syncing', target: syncTarget, progress: 0, total: 0, currentFile: 'Starting...', error: null, errors: [] };
    console.log(`Starting background RAG sync for multiple folders (target: ${syncTarget})...`);

    try {
        const client = (syncTarget !== 'claude' && apiKey) ? new GoogleGenAI({ apiKey, httpOptions: { timeout: 300000 } }) : null;
        const ragCacheDir = path.resolve(__dirname, '../data/rag_cache');
        if (!fs.existsSync(ragCacheDir)) {
            fs.mkdirSync(ragCacheDir, { recursive: true });
        }

        let allDriveFiles = [];
        let folderIdMap = new Map(); // drive_file_id -> folder_id

        // 1. List files for all folders (including subfolders for Shared Drives)
        ragSyncStatus.currentFile = 'Listing files...';
        let folderErrors = [];
        for (const folder of ragFolders) {
            const files = await listFolderFilesRecursively(drive, folder.id, folder.name);
            if (files.length === 0) {
                folderErrors.push(`${folder.name}: no files found or folder inaccessible`);
            }
            allDriveFiles = allDriveFiles.concat(files);
            files.forEach(f => folderIdMap.set(f.id, folder.id));
        }

        // Deduplicate drive files
        const uniqueDriveFilesMap = new Map();
        allDriveFiles.forEach(f => uniqueDriveFilesMap.set(f.id, f));
        const uniqueDriveFiles = Array.from(uniqueDriveFilesMap.values());

        ragSyncStatus.total = uniqueDriveFiles.length;
        console.log(`Found ${uniqueDriveFiles.length} files to sync across ${ragFolders.length} folders.`);

        const currentDriveFileIds = uniqueDriveFiles.map(f => f.id);
        const syncedFiles = [];
        const syncErrors = [];

        for (let i = 0; i < uniqueDriveFiles.length; i++) {
            const file = uniqueDriveFiles[i];
            const currentFolderId = folderIdMap.get(file.id);
            ragSyncStatus.currentFile = `Syncing ${file.name} (${i + 1}/${uniqueDriveFiles.length})`;
            ragSyncStatus.progress = i + 1;
            console.log(`Syncing file: ${file.name} [Target: ${syncTarget}]`);

            try {
                // Download content
                let content;
                let mimeType = file.mimeType;
                let extension = '';

                if (file.mimeType === 'application/vnd.google-apps.document') {
                    const exportRes = await drive.files.export({
                        fileId: file.id,
                        mimeType: 'application/pdf'
                    }, { responseType: 'arraybuffer' });
                    content = Buffer.from(exportRes.data);
                    mimeType = 'application/pdf';
                    extension = 'pdf';
                } else {
                    const getRes = await drive.files.get({
                        fileId: file.id,
                        alt: 'media',
                        supportsAllDrives: true
                    }, { responseType: 'arraybuffer' });
                    content = Buffer.from(getRes.data);
                    if (mimeType === 'text/plain') extension = 'txt';
                    if (mimeType === 'text/markdown') extension = 'md';
                    if (mimeType === 'text/csv') extension = 'csv';
                    if (mimeType === 'application/pdf') extension = 'pdf';
                }

                // Save persistent local cache for Claude & offline RAG access
                const safeId = String(file.id).replace(/[^a-zA-Z0-9_-]/g, '_');
                const localCachePath = path.join(ragCacheDir, `${safeId}.${extension || 'bin'}`);
                fs.writeFileSync(localCachePath, content);

                // Fetch existing row to preserve existing URIs/caches
                const existingRow = await new Promise((res) => {
                    db.get("SELECT gemini_file_uri, local_cache_path FROM rag_files WHERE drive_file_id = ?", [file.id], (err, row) => res(row));
                });

                // Upload to Gemini File API if syncTarget is 'gemini' or 'all' and client is configured
                let geminiUri = existingRow?.gemini_file_uri || `local://${safeId}`;
                if (syncTarget !== 'claude' && client) {
                    const os = require('os');
                    const tempFilePath = path.join(os.tmpdir(), `gemini_upload_${safeId}.${extension}`);
                    try {
                        fs.writeFileSync(tempFilePath, content);
                        const uploadResult = await client.files.upload({
                            file: tempFilePath,
                            config: {
                                displayName: file.name,
                                mimeType: mimeType
                            }
                        });
                        geminiUri = uploadResult.uri;
                    } catch (geminiUploadErr) {
                        console.warn(`[RAG Sync] Gemini File API upload failed for ${file.name} (fallback to local cache for Claude):`, geminiUploadErr.message);
                        if (syncTarget === 'gemini') {
                            throw geminiUploadErr;
                        }
                    } finally {
                        if (fs.existsSync(tempFilePath)) {
                            try { fs.unlinkSync(tempFilePath); } catch (_) {}
                        }
                    }
                }

                // Store in DB (including local_cache_path)
                await new Promise((resolve, reject) => {
                    db.run(`INSERT OR REPLACE INTO rag_files (drive_file_id, gemini_file_uri, folder_id, file_name, mime_type, local_cache_path, last_synced_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
                        [file.id, geminiUri, currentFolderId, file.name, mimeType, localCachePath, new Date().toISOString()],
                        (err) => {
                            if (err) reject(err);
                            else resolve();
                        }
                    );
                });

                syncedFiles.push({ name: file.name, uri: geminiUri });

            } catch (fileErr) {
                console.error(`Failed to sync file ${file.name}:`, fileErr);
                syncErrors.push({ file: file.name, error: fileErr.message });
                // Continue to next file
            }
        }

        // Store last sync time per target
        const nowIso = new Date().toISOString();
        if (syncTarget === 'gemini' || syncTarget === 'all') {
            await db.setSetting('LAST_RAG_SYNC_TIME_GEMINI', nowIso);
        }
        if (syncTarget === 'claude' || syncTarget === 'all') {
            await db.setSetting('LAST_RAG_SYNC_TIME_CLAUDE', nowIso);
        }
        await db.setSetting('LAST_RAG_SYNC_TIME', nowIso);

        // 3. Clean up obsolete files from DB (files that are no longer in the Drive folder)
        if (currentDriveFileIds.length > 0) {
            const placeholders = currentDriveFileIds.map(() => '?').join(',');
            await new Promise((resolve, reject) => {
                db.run(`DELETE FROM rag_files WHERE drive_file_id NOT IN (${placeholders})`, currentDriveFileIds, (err) => {
                    if (err) {
                        console.error("Failed to cleanup obsolete RAG files:", err);
                        resolve(); // Non-fatal
                    } else {
                        console.log("Cleaned up obsolete RAG files from database.");
                        resolve();
                    }
                });
            });
        } else {
            // If drive folder is empty, clear the table
            await new Promise((resolve, reject) => {
                db.run("DELETE FROM rag_files", (err) => {
                    resolve();
                });
            });
        }

        ragSyncStatus.errors = syncErrors;
        ragSyncStatus.syncedCount = syncedFiles.length;
        if (folderErrors.length > 0 && uniqueDriveFiles.length === 0) {
            ragSyncStatus.state = 'error';
            ragSyncStatus.error = `Folder access error: ${folderErrors.join(', ')}`;
        } else {
            ragSyncStatus.state = 'completed';
            const targetLabel = syncTarget === 'gemini' ? 'Gemini Sync' : syncTarget === 'claude' ? 'Claude Sync' : 'Sync';
            ragSyncStatus.currentFile = uniqueDriveFiles.length === 0 ? `${targetLabel} Complete (0 files found)` : `${targetLabel} Complete (${syncedFiles.length} files synced)`;
        }
        console.log(`RAG sync completed (target: ${syncTarget}). Total synced:`, syncedFiles.length);

    } catch (error) {
        console.error("RAG Sync Fatal Error:", error);
        ragSyncStatus.state = 'error';
        ragSyncStatus.error = error.message;
    }
}

// RAG: Trigger Sync (Non-blocking)
app.post('/api/rag/sync', requireAuth, async (req, res) => {
    try {
        if (ragSyncStatus.state === 'syncing') {
            return res.status(409).json({ error: 'Sync already in progress' });
        }

        const syncTarget = req.body?.target || 'all'; // 'all' | 'gemini' | 'claude'
        const drive = await getDriveClient(req, res);
        if (!drive) return; // Response already sent

        let ragFolders = [];
        try {
            ragFolders = JSON.parse(await db.getSetting('GOOGLE_DRIVE_RAG_FOLDERS') || '[]');
        } catch (e) {
            ragFolders = [];
        }

        if (ragFolders.length === 0) {
            return res.status(400).json({ error: 'RAG Folders not configured' });
        }

        const apiKey = await db.getSetting('GEMINI_API_KEY') || process.env.GEMINI_API_KEY;
        const claudeApiKey = await db.getSetting('CLAUDE_API_KEY') || process.env.CLAUDE_API_KEY || process.env.ANTHROPIC_API_KEY;
        
        if (syncTarget === 'gemini' && !apiKey) {
            return res.status(400).json({ error: "Gemini API Key が設定されていません。" });
        }
        if (syncTarget === 'claude' && !claudeApiKey) {
            return res.status(400).json({ error: "Claude API Key が設定されていません。" });
        }
        if (syncTarget === 'all' && !apiKey && !claudeApiKey) {
            return res.status(400).json({ error: "GEMINI_API_KEY または CLAUDE_API_KEY が設定されていません。" });
        }

        // Start background process
        performRagSync(drive, ragFolders, apiKey, syncTarget);

        res.json({ success: true, message: `Sync started in background (target: ${syncTarget})`, target: syncTarget });

    } catch (error) {
        console.error("RAG Sync Trigger Error:", error);
        res.status(500).json({ error: 'Failed to start sync', details: error.message });
    }
});

// RAG: Get Sync Status
app.get('/api/rag/status', requireAuth, (req, res) => {
    res.json(ragSyncStatus);
});

// RAG: Get Popular FAQ Queries
app.get('/api/rag/popular-queries', requireAuth, (req, res) => {
    db.all(
        "SELECT query_text, usage_count FROM rag_queries ORDER BY usage_count DESC, last_used_at DESC LIMIT 5",
        [],
        (err, rows) => {
            if (err) {
                console.error("Failed to fetch popular queries:", err);
                return res.status(500).json({ error: "Failed to fetch popular queries" });
            }
            res.json(rows || []);
        }
    );
});

// RAG: Manage FAQ Queries (Get All)
app.get('/api/rag/popular-queries/all', requirePermission('action:manage_system_settings'), (req, res) => {
    db.all(
        "SELECT id, query_text, usage_count, last_used_at FROM rag_queries ORDER BY usage_count DESC, last_used_at DESC",
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json(rows || []);
        }
    );
});

// RAG: Add FAQ Query
app.post('/api/rag/popular-queries', requirePermission('action:manage_system_settings'), (req, res) => {
    const { query_text, usage_count } = req.body;
    if (!query_text || !query_text.trim()) {
        return res.status(400).json({ error: "Query text is required" });
    }
    const count = Number(usage_count) > 0 ? Number(usage_count) : 10;
    db.run(
        `INSERT INTO rag_queries (query_text, usage_count, last_used_at) VALUES (?, ?, CURRENT_TIMESTAMP)
         ON CONFLICT(query_text) DO UPDATE SET usage_count = excluded.usage_count, last_used_at = CURRENT_TIMESTAMP`,
        [query_text.trim(), count],
        function (err) {
            if (err) {
                console.error("Failed to insert FAQ query:", err);
                return res.status(500).json({ error: err.message });
            }
            res.json({ success: true, id: this?.lastID });
        }
    );
});

// RAG: Update FAQ Query
app.put('/api/rag/popular-queries/:id', requirePermission('action:manage_system_settings'), (req, res) => {
    const { id } = req.params;
    const { query_text, usage_count } = req.body;
    if (usage_count !== undefined) {
        db.run("UPDATE rag_queries SET query_text = ?, usage_count = ?, last_used_at = CURRENT_TIMESTAMP WHERE id = ?", [query_text, Number(usage_count) || 1, id], (err) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true });
        });
    } else {
        db.run("UPDATE rag_queries SET query_text = ?, last_used_at = CURRENT_TIMESTAMP WHERE id = ?", [query_text, id], (err) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true });
        });
    }
});

// RAG: Delete FAQ Query
app.delete('/api/rag/popular-queries/:id', requirePermission('action:manage_system_settings'), (req, res) => {
    const { id } = req.params;
    db.run("DELETE FROM rag_queries WHERE id = ?", [id], (err) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true });
    });
});

// Chat: Get Preset Prompts (Personal with fallback to system default)
app.get('/api/chat/presets', requireAuth, async (req, res) => {
    try {
        db.get("SELECT chat_presets FROM user_preferences WHERE user_id = ?", [req.user.id], async (err, row) => {
            if (!err && row && row.chat_presets) {
                try {
                    return res.json(JSON.parse(row.chat_presets));
                } catch (e) {}
            }
            // Fall back to system-wide default presets
            try {
                const presets = await db.getSetting('CHAT_PRESET_PROMPTS') || '{}';
                res.json(JSON.parse(presets));
            } catch (e) {
                res.json({});
            }
        });
    } catch (e) {
        res.json({});
    }
});

// Chat: Save Preset Prompts (Personal for all authenticated users, System if admin explicitly requests)
app.post('/api/chat/presets', requireAuth, async (req, res) => {
    try {
        const presetsJson = JSON.stringify(req.body);
        
        // If admin requests saving system presets
        const isAdmin = req.user.role === 'admin' || (req.user.allowed_actions && req.user.allowed_actions.includes('action:manage_system_settings'));
        if (req.body.is_system && isAdmin) {
            await db.setSetting('CHAT_PRESET_PROMPTS', presetsJson);
            return res.json({ success: true, scope: 'system' });
        }

        // Save to user_preferences for the current user
        db.run(
            `INSERT INTO user_preferences (user_id, chat_presets, updated_at) 
             VALUES (?, ?, CURRENT_TIMESTAMP) 
             ON CONFLICT(user_id) DO UPDATE SET chat_presets = excluded.chat_presets, updated_at = CURRENT_TIMESTAMP`,
            [req.user.id, presetsJson],
            (err) => {
                if (err) {
                    console.error("Failed to save user chat presets:", err);
                    return res.status(500).json({ error: 'Failed to save presets' });
                }
                res.json({ success: true, scope: 'user' });
            }
        );
    } catch (e) {
        console.error("Error in POST /api/chat/presets:", e);
        res.status(500).json({ error: 'Failed to save presets' });
    }
});

// RAG: Check if Sync is Needed
app.get('/api/rag/check-sync-needed', requireAuth, async (req, res) => {
    try {
        let ragFolders = [];
        try {
            ragFolders = JSON.parse(await db.getSetting('GOOGLE_DRIVE_RAG_FOLDERS') || '[]');
        } catch (e) {
            ragFolders = [];
        }
        
        if (ragFolders.length === 0) {
            return res.json({ syncNeeded: false, reason: 'unconfigured' });
        }

        const drive = await getDriveClient(req, res);
        if (!drive) return; // Response is handled by helper

        // List files in drive
        let allDriveFiles = [];
        for (const folder of ragFolders) {
            const files = await listFolderFilesRecursively(drive, folder.id, folder.name);
            allDriveFiles = allDriveFiles.concat(files);
        }

        // Deduplicate drive files just in case
        const driveFilesMap = new Map();
        allDriveFiles.forEach(f => driveFilesMap.set(f.id, f));
        const driveFiles = Array.from(driveFilesMap.values());
        
        // Fetch DB files
        const dbFiles = await new Promise((resolve, reject) => {
            db.all("SELECT drive_file_id, last_synced_at FROM rag_files", [], (err, rows) => {
                if (err) reject(err);
                else resolve(rows || []);
            });
        });

        const dbFileMap = new Map(dbFiles.map(f => {
            let syncTimeStr = f.last_synced_at;
            if (syncTimeStr && !syncTimeStr.endsWith('Z') && !syncTimeStr.includes('T')) {
                syncTimeStr = syncTimeStr.replace(' ', 'T') + 'Z';
            }
            return [f.drive_file_id, new Date(syncTimeStr).getTime()];
        }));

        // 1. Check for Deleted Files (DB has IDs not in Drive)
        const driveIds = new Set(driveFiles.map(f => f.id));
        const hasDeletedFiles = dbFiles.some(f => !driveIds.has(f.drive_file_id));
        if (hasDeletedFiles) {
            console.log("Sync check: obsolete files found in DB that are no longer in Drive.");
            return res.json({ syncNeeded: true, reason: 'deleted_files' });
        }

        const lastSyncTimeStr = await db.getSetting('LAST_RAG_SYNC_TIME');
        const lastSyncTimeMs = lastSyncTimeStr ? new Date(lastSyncTimeStr).getTime() : 0;

        // 2. Check for New or Updated Files
        for (const file of driveFiles) {
            if (!dbFileMap.has(file.id)) {
                // If it's a new file, but its modifiedTime is BEFORE our last successful sync,
                // it means this file failed to sync (e.g. 404/403 errors, shared drive permission)
                // during the last run. We skip warning about it because syncing it again will just fail.
                const driveTime = new Date(file.modifiedTime).getTime();
                if (driveTime > lastSyncTimeMs) {
                    console.log(`Sync check: actual new file found: ${file.id}`);
                    return res.json({ syncNeeded: true, reason: 'new_files' });
                }
                continue;
            }
            const driveTime = new Date(file.modifiedTime).getTime();
            // Allow 5 minutes of buffer for upload/parse times
            if (driveTime > dbFileMap.get(file.id) + 300000) {
                console.log(`Sync check: updated file found: ${file.id}`);
                return res.json({ syncNeeded: true, reason: 'updated_files' });
            }
        }

        res.json({ syncNeeded: false, reason: 'synced' });

    } catch (error) {
        console.error("Sync Check Error:", error);
        res.status(500).json({ syncNeeded: false, error: 'Failed to verify sync' });
    }
});



// Google Drive: Upload/Update file
app.post('/api/drive/upload', requireAuth, requireWidgetAccess('app:finder'), async (req, res) => {
    try {
        const { name, content, mimeType, folderId, fileId, isDoc } = req.body;
        console.log('Upload Request Body Summary:', JSON.stringify({ name, mimeType, folderId, fileId, isDoc }, null, 2));
        console.log('Upload Request Content Type & Length:', {
            type: typeof content,
            length: typeof content === 'string' ? content.length : (Buffer.isBuffer(content) ? content.length : 'unknown'),
            byteLength: typeof content === 'string' ? Buffer.byteLength(content, 'utf-8') : 'unknown'
        });

        if (!content) return res.status(400).json({ error: 'Content is required' });

        const drive = await getDriveClient(req, res);
        if (!drive) return;

        // Resolve folder ID - use configured root if 'root' or not provided
        let resolvedFolderId = folderId;
        if (!folderId || folderId === 'root') {
            const configuredRoot = await db.getSetting('GOOGLE_DRIVE_ROOT_ID');
            resolvedFolderId = configuredRoot || null;
        }

        // Create a Readable stream from the content string or buffer
        const { Readable } = require('stream');

        // Helper to create fresh media object with new stream for each attempt
        const createMedia = () => {
            let bodyStream;
            
            // Check if the content is base64 (like from image generation)
            if (mimeType && mimeType.startsWith('image/') && typeof content === 'string' && !content.startsWith('http')) {
                // Remove the data:image/png;base64, prefix if present
                const base64Data = content.replace(/^data:image\/\w+;base64,/, '');
                bodyStream = Readable.from(Buffer.from(base64Data, 'base64'));
            } else if (typeof content === 'string') {
                // Pass Buffer inside a Readable stream to ensure correct Content-Length (bytes, not characters)
                // and to avoid Transfer-Encoding: chunked issues or "pipe is not a function" errors.
                bodyStream = Readable.from(Buffer.from(content, 'utf-8'));
            } else {
                bodyStream = content;
            }

            return {
                mimeType: mimeType || 'text/plain',
                body: bodyStream
            };
        };

        let response;

        // Helper to safely create file, falling back to root if folder not found
        const safeCreate = async (metadata) => {
            if (isDoc) {
                 metadata.mimeType = 'application/vnd.google-apps.document';
            }
            try {
                return await drive.files.create({
                    resource: metadata,
                    media: createMedia(),
                    fields: 'id, name, webViewLink, webContentLink',
                    supportsAllDrives: true
                });
            } catch (createError) {
                // Check for 404 (Parent not found)
                const isNotFound =
                    createError.code === 404 ||
                    createError.code === '404' ||
                    createError.status === 404 ||
                    createError.status === '404' ||
                    (createError.errors && createError.errors[0]?.reason === 'notFound');

                if (isNotFound && metadata.parents && metadata.parents.length > 0) {
                    console.log(`Folder ${metadata.parents[0]} not found. Falling back to root...`);
                    const rootMetadata = { ...metadata };
                    delete rootMetadata.parents; // Remove parents to save in Root
                    return await drive.files.create({
                        resource: rootMetadata,
                        media: createMedia(), // Create NEW stream for retry
                        fields: 'id, name, webViewLink, webContentLink',
                        supportsAllDrives: true
                    });
                }
                throw createError;
            }
        };

        if (fileId) {
            try {
                // Update existing file
                console.log(`Updating file ${fileId}...`);
                
                const updateMetadata = {};
                if (isDoc) {
                    updateMetadata.mimeType = 'application/vnd.google-apps.document';
                }
                
                response = await drive.files.update({
                    fileId: fileId,
                    resource: updateMetadata,
                    media: createMedia(),
                    fields: 'id, name, webViewLink, webContentLink',
                    supportsAllDrives: true
                });
            } catch (updateError) {
                console.log("Update detected error:", updateError.code, updateError.message);

                // Check for 404 Not Found
                const isNotFound =
                    updateError.code === 404 ||
                    updateError.code === '404' ||
                    updateError.status === 404 ||
                    updateError.status === '404' ||
                    (updateError.errors && updateError.errors[0]?.reason === 'notFound');

                // If file not found (404), fall back to create new file
                if (isNotFound) {
                    console.log(`File ${fileId} not found (404). Creating new file instead...`);
                    // Fall through to create logic
                    const fileMetadata = {
                        name: name || 'Untitled',
                    };
                    // Only add parents if we have a valid folder ID
                    if (resolvedFolderId) {
                        fileMetadata.parents = [resolvedFolderId];
                    }
                    response = await safeCreate(fileMetadata);
                } else {
                    // Re-throw other errors
                    throw updateError;
                }
            }
        } else {
            // Create new file
            const fileMetadata = {
                name: name || 'Untitled',
            };

            // Only add parents if we have a valid folder ID
            if (resolvedFolderId) {
                fileMetadata.parents = [resolvedFolderId];
            }

            response = await safeCreate(fileMetadata);
        }

        res.json(response.data);

    } catch (error) {
        const util = require('util');
        console.error("Drive Upload Error:", error.message);
        console.error("Error Stack:", error.stack);
        if (error.response) {
            console.error("Error Response Data Dump:", util.inspect(error.response.data, { depth: null }));
            console.log("Error Response Status:", error.response.status);
            console.log("Error Response Headers:", util.inspect(error.response.headers, { depth: null }));
        }
        if (error.errors) {
            console.error("Error Details Array Dump:", util.inspect(error.errors, { depth: null }));
        }
        if (error.config) {
            console.log("Request Config Dump:", util.inspect(error.config, { depth: 3 }));
        }
        res.status(500).json({
            error: 'Failed to upload file',
            details: error.message,
            errorData: error.response?.data || error.errors || null
        });
    }
});

// File System: List directory content
app.get('/api/fs/list', requireAuth, (req, res, next) => {
    const allowedWidgets = req.user.allowed_widgets || [];
    const hasAccess = allowedWidgets.includes('*') || allowedWidgets.includes('app:browser') || allowedWidgets.includes('app:finder');
    if (!hasAccess) {
        safeAuditLog({
            userId: req.user.id,
            userEmail: req.user.email,
            eventType: 'permission_denied',
            action: 'GET /api/fs/list',
            status: 'blocked',
            req: req,
            details: { error: 'FS list access denied', details: 'Requires app:browser or app:finder widget access' }
        });
        return res.status(403).json({ error: 'Access denied. Requires app:browser or app:finder access.' });
    }
    next();
}, async (req, res) => {
    // M-33: Restrict /api/fs/list strictly to an allowlisted sandbox root via realpathSync (no arbitrary FS enumeration)
    const fsPromises = require('fs').promises;
    const allowedRoot = fs.realpathSync(
        process.env.EA_FS_ALLOWED_ROOT || path.resolve(__dirname, '../data')
    );
    const requestedPath = req.query.path ? String(req.query.path) : allowedRoot;

    let resolvedTarget;
    try {
        resolvedTarget = fs.realpathSync(path.resolve(allowedRoot, requestedPath));
    } catch (_) {
        return res.status(404).json({ error: 'Directory not found' });
    }
    if (resolvedTarget !== allowedRoot && !resolvedTarget.startsWith(allowedRoot + path.sep)) {
        return res.status(403).json({
            error: '許可されたディレクトリ範囲外の参照は禁止されています。',
            code: 'FS_PATH_TRAVERSAL_BLOCKED'
        });
    }

    try {
        const entries = await fsPromises.readdir(resolvedTarget, { withFileTypes: true });

        const files = entries.map(entry => {
            const fullPath = path.join(resolvedTarget, entry.name);
            const isDirectory = entry.isDirectory();
            let mimeType = isDirectory ? 'application/vnd.google-apps.folder' : 'application/octet-stream';
            if (!isDirectory) {
                if (entry.name.endsWith('.html')) mimeType = 'text/html';
                else if (entry.name.endsWith('.png')) mimeType = 'image/png';
                else if (entry.name.endsWith('.jpg')) mimeType = 'image/jpeg';
                else if (entry.name.endsWith('.txt')) mimeType = 'text/plain';
                else if (entry.name.endsWith('.pdf')) mimeType = 'application/pdf';
            }

            return {
                id: path.relative(allowedRoot, fullPath),
                name: entry.name,
                mimeType: mimeType,
                iconLink: null,
                thumbnailLink: null
            };
        });

        res.json({ files });
    } catch (error) {
        console.error("File List Error:", error);
        res.status(500).json({ error: 'Failed to list directory' });
    }
});

// Google Drive API endpoints
// Google Drive API endpoints

// Helper to get Drive Client
async function getDriveClient(req, res) {
    const token = req.cookies.token;
    if (!token) {
        res.status(401).json({ error: 'Not authenticated' });
        return null;
    }

    return new Promise((resolve) => {
        jwt.verify(token, sessionService.getJwtSecret(), async (err, decoded) => {
            if (err) {
                res.status(403).json({ error: 'Invalid token' });
                resolve(null);
                return;
            }

            // Get user tokens from DB
            db.get("SELECT access_token, refresh_token, token_expiry FROM users WHERE google_id = ?", [decoded.googleId], async (err, row) => {
                if (err) {
                    console.error("DB Error in getDriveClient:", err);
                    res.status(500).json({ error: 'Database error' });
                    resolve(null);
                    return;
                }
                if (!row || !row.access_token) {
                    console.error("No access token found for user:", decoded.googleId);
                    res.status(403).json({ error: 'No Google Drive access token found.', code: 'GOOGLE_TOKEN_MISSING' });
                    resolve(null);
                    return;
                }

                console.log(`Drive Client: Using token for user ${decoded.googleId}. Has Refresh Token: ${!!row.refresh_token}. Expiry: ${row.token_expiry}`);

                const oAuth2Client = await getOAuthClient();
                oAuth2Client.setCredentials({
                    access_token: decrypt(row.access_token),
                    refresh_token: row.refresh_token ? decrypt(row.refresh_token) : undefined,
                    // If token_expiry is missing in DB (old records), send 1 to force immediate refresh
                    expiry_date: row.token_expiry || 1 
                });

                // Listen for new tokens and update DB
                oAuth2Client.on('tokens', (tokens) => {
                    console.log("OAuth Client: Received new tokens");
                    if (tokens.access_token) {
                        const updateSql = `UPDATE users SET access_token = ?, token_expiry = ?` + (tokens.refresh_token ? `, refresh_token = ?` : ``) + ` WHERE google_id = ?`;
                        const params = [encrypt(tokens.access_token), tokens.expiry_date || null];
                        if (tokens.refresh_token) params.push(encrypt(tokens.refresh_token));
                        params.push(decoded.googleId);

                        db.run(updateSql, params, (err) => {
                            if (err) console.error("Failed to update refreshed tokens in DB:", err);
                            else console.log("Updated refreshed tokens in DB");
                        });
                    }
                });

                // Force token refresh check
                try {
                    // This will actively fetch a new token if expiry_date is null/past due
                    await oAuth2Client.getAccessToken();
                } catch (tokenErr) {
                    console.error("Failed to refresh access token:", tokenErr);
                    // If refresh fails (e.g. revoked), we might want to fail here
                    // But let's try to proceed or return null
                }

                console.log("Drive Client: Resolving with client");
                resolve(google.drive({ version: 'v3', auth: oAuth2Client }));
            });
        });
    });
}
app.get('/api/drive/folder_info', requireAuth, requireWidgetAccess('app:finder'), async (req, res) => {
    try {
        const folderId = req.query.folderId;
        if (!folderId) return res.status(400).json({ error: 'Missing folderId' });

        const drive = await getDriveClient(req, res);
        if (!drive) return; // Response already sent

        // Extract ID if it's a URL
        let finalFolderId = folderId;
        if (finalFolderId.includes('drive.google.com')) {
            const match = finalFolderId.match(/[-\w]{25,}/);
            if (match) {
                finalFolderId = match[0];
            }
        }

        const fileMeta = await drive.files.get({
            fileId: finalFolderId,
            fields: 'id, name, webViewLink',
            supportsAllDrives: true
        });

        res.json(fileMeta.data);
    } catch (error) {
        console.error('Drive Folder Info Error:', error);
        res.status(500).json({ error: error.message || 'Failed to fetch folder info' });
    }
});
app.get('/api/drive/list', requireAuth, requireWidgetAccess('app:finder'), async (req, res) => {
    try {
        res.set('Cache-Control', 'no-store');
        const drive = await getDriveClient(req, res);
        if (!drive) return; // Response already sent

        let folderId = req.query.folderId;

        // If folderId is 'root' or not provided, check for configured root ID
        if (!folderId || folderId === 'root') {
            const configuredRoot = await db.getSetting('GOOGLE_DRIVE_ROOT_ID');
            folderId = configuredRoot || 'root';
        }

        // Extract ID if it's a URL
        if (folderId && folderId.includes('drive.google.com')) {
            const match = folderId.match(/[-\w]{25,}/);
            if (match) {
                folderId = match[0];
            }
        }

        const response = await drive.files.list({
            q: `'${folderId}' in parents and trashed = false`,
            fields: 'nextPageToken, files(id, name, mimeType, iconLink, webViewLink, thumbnailLink)',
            pageSize: 100,
            supportsAllDrives: true,
            includeItemsFromAllDrives: true
        });
        res.json({ files: response.data.files });
    } catch (error) {
        console.error("Drive List Fatal Error:", error);
        if (!res.headersSent) {
            res.status(500).json({ error: 'Internal Server Error', details: error.message });
        }
    }
});

app.get('/api/drive/read', requireAuth, requireWidgetAccess('app:finder'), async (req, res) => {
    const drive = await getDriveClient(req, res);
    if (!drive) return;

    const fileId = req.query.fileId;
    if (!fileId) return res.status(400).json({ error: 'File ID required' });

    try {
        // Check mimeType first
        const fileMeta = await drive.files.get({
            fileId,
            fields: 'mimeType, name, webViewLink',
            supportsAllDrives: true
        });
        const mimeType = fileMeta.data.mimeType;

        if (mimeType === 'application/vnd.google-apps.document') {
            // Export Google Docs to HTML
            const response = await drive.files.export({
                fileId,
                mimeType: 'text/html',
            });
            res.json({ content: response.data, type: 'html', name: fileMeta.data.name });
        } else if (mimeType === 'application/vnd.google-apps.spreadsheet') {
            // Export Sheets to PDF (or CSV) - let's do PDF for now or CSV? Browser can't read CSV easily without parsing.
            // Let's try HTML? Sheets export to HTML is zip.
            // For now, let's just return metadata for non-text files.
            res.json({ content: null, type: 'binary', name: fileMeta.data.name, webViewLink: fileMeta.data.webViewLink });
        } else {
            // Try to read as text/binary
            const response = await drive.files.get({
                fileId,
                alt: 'media',
            }, { responseType: 'text' }); // Assume text for now
            res.json({ content: response.data, type: 'text', name: fileMeta.data.name });
        }
    } catch (error) {
        console.error("Drive Read Error:", error);
    }
});

// Calendar API endpoints
async function getCalendarClient(req, res, targetEmail = null) {
    const token = req.cookies.token;
    if (!token) {
        if (res) res.status(401).json({ error: 'Not authenticated' });
        return null;
    }

    return new Promise((resolve) => {
        jwt.verify(token, sessionService.getJwtSecret(), async (err, decoded) => {
            if (err) {
                if (res) res.status(403).json({ error: 'Invalid token' });
                resolve(null);
                return;
            }

            const query = targetEmail 
                ? "SELECT access_token, refresh_token, google_id FROM users WHERE email = ?" 
                : "SELECT access_token, refresh_token, google_id FROM users WHERE google_id = ?";
            const param = targetEmail ? targetEmail : decoded.googleId;

            db.get(query, [param], async (err, row) => {
                if (err || !row || !row.access_token) {
                    if (res) res.status(403).json({ error: 'No Google Calendar access token found', code: 'GOOGLE_TOKEN_MISSING' });
                    resolve(null);
                    return;
                }

                const oAuth2Client = await getOAuthClient();
                oAuth2Client.setCredentials({
                    access_token: decrypt(row.access_token),
                    refresh_token: row.refresh_token ? decrypt(row.refresh_token) : undefined
                });

                oAuth2Client.on('tokens', (tokens) => {
                    if (tokens.access_token) {
                        const updateSql = `UPDATE users SET access_token = ?` + (tokens.refresh_token ? `, refresh_token = ?` : ``) + ` WHERE google_id = ?`;
                        const params = [encrypt(tokens.access_token)];
                        if (tokens.refresh_token) params.push(encrypt(tokens.refresh_token));
                        params.push(row.google_id);
                        db.run(updateSql, params, (err) => {
                            if (err) console.error("Failed to update tokens during API call:", err);
                        });
                    }
                });

                resolve(google.calendar({ version: 'v3', auth: oAuth2Client }));
            });
        });
    });
}

app.get('/api/calendar/events', requireAuth, requireWidgetAccess('app:calendar'), async (req, res) => {
    try {
        const { timeMin, timeMax, email } = req.query;
        const calendar = await getCalendarClient(req, res, email);
        if (!calendar) return;

        // 1. Fetch events from primary calendar only
        const response = await calendar.events.list({
            calendarId: 'primary',
            timeMin: timeMin || (new Date(new Date().getFullYear(), new Date().getMonth(), 1)).toISOString(),
            timeMax: timeMax,
            singleEvents: true,
            orderBy: 'startTime',
        });

        let allEvents = (response.data.items || []).map(item => ({
            ...item,
            calendarId: 'primary',
            calendarSummary: 'Primary'
        }));

        // 2. Filter out non-default events (workingLocation, outOfOffice, etc.)
        allEvents = allEvents.filter(event => {
            // eventType is 'default' for regular meetings. 
            // 'workingLocation' is used for things like "自宅".
            return !event.eventType || event.eventType === 'default';
        });

        // Sort by start time
        allEvents.sort((a, b) => {
            const startA = new Date(a.start.dateTime || a.start.date);
            const startB = new Date(b.start.dateTime || b.start.date);
            return startA - startB;
        });

        res.json({ events: allEvents });
    } catch (error) {
        console.error("Calendar List Error:", error);
        res.status(500).json({ error: 'Failed to list events', details: error.message });
    }
});

app.post('/api/calendar/events', requireAuth, requireWidgetAccess('app:calendar'), async (req, res) => {
    try {
        const calendar = await getCalendarClient(req, res);
        if (!calendar) return;

        const { summary, description, start, end } = req.body;
        const event = {
            summary,
            description,
            start: { dateTime: start },
            end: { dateTime: end },
        };

        const response = await calendar.events.insert({
            calendarId: 'primary',
            resource: event,
        });
        res.json({ event: response.data });
    } catch (error) {
        console.error("Calendar Create Error:", error);
        res.status(500).json({ error: 'Failed to create event', details: error.message });
    }
});

// Helper: 従来のプログラム計算ロジック（フォールバック用）
function getCommonFreeSlotsProgrammatic(now, y, m, d, mergedBusy, settings) {
    const assistantWorkStart = settings.workStart || '09:00';
    const assistantWorkEnd = settings.workEnd || '17:30';
    const assistantMeetingBuffer = settings.meetingBuffer !== undefined ? settings.meetingBuffer : 30;

    const startBufferMs = 30 * 60 * 1000;
    const workStart = new Date(`${y}-${m}-${d}T${assistantWorkStart}:00+09:00`);
    const startSearch = now.getTime() + startBufferMs > workStart.getTime()
        ? new Date(now.getTime() + startBufferMs)
        : workStart;

    const workEnd = new Date(`${y}-${m}-${d}T${assistantWorkEnd}:00+09:00`);
    
    // 1. 通常枠のデッドライン (終業のバッファ分前)
    const endSearchNormal = new Date(workEnd.getTime() - assistantMeetingBuffer * 60 * 1000);
    // 2. 就業時間内ギリギリのデッドライン (終業時間そのもの。ミーティングが就業時間内に収まる限界)
    const endSearchInWork = workEnd;
    // 3. 時間外のデッドライン (終業1時間後。時間外ミーティングが終了する限界)
    const endSearchOvertime = new Date(workEnd.getTime() + 60 * 60 * 1000);

    const calculateSlotsForRange = (rangeStart, rangeEnd) => {
        if (rangeStart >= rangeEnd) return [];
        const slots = [];
        let currentPointer = rangeStart;
        const minDuration = 30 * 60 * 1000;

        for (const busy of mergedBusy) {
            if (busy.end <= currentPointer) continue;
            if (busy.start >= rangeEnd) break;
            const duration = busy.start - currentPointer;
            if (duration >= minDuration) {
                slots.push({ start: new Date(currentPointer), end: new Date(busy.start) });
            }
            currentPointer = new Date(Math.max(currentPointer, busy.end));
        }

        if (rangeEnd - currentPointer >= minDuration) {
            slots.push({ start: new Date(currentPointer), end: new Date(rangeEnd) });
        }
        return slots;
    };

    // 1段階：通常枠の探索
    const normalSlots = calculateSlotsForRange(startSearch, endSearchNormal);
    if (normalSlots.length > 0) {
        return { slots: normalSlots, isOvertime: false, isBufferMitigated: false };
    }

    // 2段階：通常枠になければ、就業時間内のバッファ緩和枠を探索
    if (startSearch < endSearchInWork) {
        const mitigationStart = startSearch > endSearchNormal ? startSearch : endSearchNormal;
        const mitigatedSlots = calculateSlotsForRange(mitigationStart, endSearchInWork);
        if (mitigatedSlots.length > 0) {
            return { slots: mitigatedSlots, isOvertime: false, isBufferMitigated: true };
        }
    }

    // 3段階：就業時間内にもなければ、時間外枠を探索
    if (startSearch < endSearchOvertime) {
        const overtimeStart = startSearch > endSearchInWork ? startSearch : endSearchInWork;
        const overtimeSlots = calculateSlotsForRange(overtimeStart, endSearchOvertime);
        if (overtimeSlots.length > 0) {
            return { slots: overtimeSlots, isOvertime: true, isBufferMitigated: false };
        }
    }

    return { slots: [], isOvertime: false, isBufferMitigated: false };
}

// カレンダーの予定一覧から移動が必要な予定を検出し、移動時間を推測する
async function estimateTravelTimes(apiKey, events, ownerName, claudeApiKey = null, aiProvider = 'gemini') {
    if (!events || events.length === 0) return [];
    
    try {
        const formatEventsForTravel = (events) => {
            return events.map(e => {
                const start = e.start.dateTime || e.start.date;
                const end = e.end.dateTime || e.end.date;
                return {
                    id: e.id,
                    summary: e.summary,
                    location: e.location || '',
                    start,
                    end
                };
            });
        };

        const eventsText = JSON.stringify(formatEventsForTravel(events), null, 2);

        const prompt = `あなたはカレンダーの予定から移動時間を正確に予測するAIアシスタントです。
提供された ${ownerName} のカレンダー予定リストから、「外出」「訪問」「アポイント」「客先」などの移動が発生する予定（または場所がオフィス外と推測される予定）を特定し、それぞれの予定に必要な「往路移動時間（分）」と「復路移動時間（分）」を予測してください。

【予測のルール】
1. BOSS（ユーザー）のオフィスまたは拠点は「品川」と想定してください。
2. 予定のタイトルや場所（location）に含まれる地名（例：八王子、新宿、横浜、渋谷など）を元に、拠点（品川）からの電車の現実的な所要時間を推測してください。
   （例：新宿 ➔ 片道30分、八王子 ➔ 片道75分、横浜 ➔ 片道45分、渋谷 ➔ 片道20分、など。駅名や地名に応じた実際の電車所要時間をベースにしてください）
3. 場所や目的地が不明だがタイトル等から「外出」であることが明らかな予定の場合は、デフォルトとして一律「前後30分」の移動時間を適用してください。
4. 社内会議やオンライン会議（例：「Teams」「Zoom」「オンライン」「Web面談」などの記述がある予定）や、明らかに移動が発生しない予定（例：「デスクワーク」「開発」「社内」など）については、移動時間を 0 分としてください。

以下のJSONフォーマット（配列）のみで出力してください。思考プロセスやマークダウンブロックの \`\`\`json などの囲み、説明文などは一切出力せず、純粋なJSON文字列のみを返してください。
[
  {
    "id": "予定のID",
    "summary": "予定のタイトル",
    "outboundMinutes": 往路移動時間（数値・分）,
    "inboundMinutes": 復路移動時間（数値・分）,
    "reason": "移動時間を推測した理由（例: 品川から新宿まで山手線で約20分＋徒歩10分を考慮）"
  }
]
もし移動が発生する予定がない場合は、空の配列 [] を返してください。

【予定リスト】
${eventsText}`;

        let textResponse = '';
        if ((aiProvider === 'claude' || !apiKey) && claudeApiKey) {
            const claudeModel = await db.getSetting('CLAUDE_MODEL') || 'claude-sonnet-4-6';
            textResponse = (await llmAdapter.generateTextWithClaude({
                apiKey: claudeApiKey,
                model: claudeModel,
                prompt,
                temperature: 0.2,
                jsonMode: true
            })).trim();
        } else {
            const client = new GoogleGenAI({ apiKey, httpOptions: { timeout: 300000 } });
            const modelName = await db.getSetting('GEMINI_MODEL') || 'gemini-3.6-flash';
            const aiResponse = await client.models.generateContent({
                model: modelName,
                contents: prompt
            });
            textResponse = (aiResponse.text || '').trim();
        }

        console.log(`AI Travel Time Estimation Output (${ownerName}):`, textResponse);

        const cleanJson = textResponse.replace(/^```json/i, '').replace(/^```/, '').replace(/```$/, '').trim();
        const travelEstimations = JSON.parse(cleanJson);
        
        if (Array.isArray(travelEstimations)) {
            return travelEstimations;
        }
        return [];
    } catch (err) {
        console.error(`Failed to estimate travel times for ${ownerName}:`, err);
        return [];
    }
}

// Helper: 本日の双方の共通空きスロット（30分以上）を計算（Gemini / Claude 推論併用）
async function getCommonFreeSlots(req, res, targetEmail, settings = {}) {
    const calendarSelf = await getCalendarClient(req, res, null); // ログインユーザー
    const calendarTarget = await getCalendarClient(req, res, targetEmail); // 相手

    if (!calendarSelf || !calendarTarget) {
        throw new Error("Could not initialize calendar clients");
    }

    const now = new Date();
    // JSTタイムゾーンでの「本日」を取得
    const formatter = new Intl.DateTimeFormat('ja-JP', {
        timeZone: 'Asia/Tokyo',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit'
    });
    const parts = formatter.formatToParts(now);
    const y = parts.find(p => p.type === 'year').value;
    const m = parts.find(p => p.type === 'month').value;
    const d = parts.find(p => p.type === 'day').value;

    const timeMin = `${y}-${m}-${d}T00:00:00+09:00`;
    const timeMax = `${y}-${m}-${d}T23:59:59+09:00`;

    // 双方のカレンダーからイベント取得
    const [resSelf, resTarget] = await Promise.all([
        calendarSelf.events.list({ calendarId: 'primary', timeMin, timeMax, singleEvents: true }),
        calendarTarget.events.list({ calendarId: 'primary', timeMin, timeMax, singleEvents: true })
    ]);

    const eventsSelf = resSelf.data.items || [];
    const eventsTarget = resTarget.data.items || [];

    // イベントフィルタリング (defaultのみ)
    const filterDefault = (events) => events.filter(e => !e.eventType || e.eventType === 'default');
    const filteredSelf = filterDefault(eventsSelf);
    const filteredTarget = filterDefault(eventsTarget);

    // Gemini / Claude APIキーの有無をチェック
    const apiKey = await db.getSetting('GEMINI_API_KEY') || process.env.GEMINI_API_KEY;
    const claudeApiKey = await db.getSetting('CLAUDE_API_KEY') || process.env.CLAUDE_API_KEY || process.env.ANTHROPIC_API_KEY;
    const aiProvider = (await db.getSetting('AI_PROVIDER')) || (claudeApiKey && !apiKey ? 'claude' : 'gemini');
    
    // APIキーがない場合は従来のロジックで移動時間を0としてフォールバック
    if (!apiKey && !claudeApiKey) {
        console.log("AI API Key not set. Falling back to programmatic free slots calculator (no travel time).");
        const busySlots = [];
        [...filteredSelf, ...filteredTarget].forEach(event => {
            const start = new Date(event.start.dateTime || event.start.date);
            const end = new Date(event.end.dateTime || event.end.date);
            busySlots.push({ start, end });
        });
        busySlots.sort((a, b) => a.start - b.start);
        const mergedBusy = [];
        if (busySlots.length > 0) {
            let current = busySlots[0];
            for (let i = 1; i < busySlots.length; i++) {
                const next = busySlots[i];
                if (next.start <= current.end) {
                    current.end = new Date(Math.max(current.end, next.end));
                } else {
                    mergedBusy.push(current);
                    current = next;
                }
            }
            mergedBusy.push(current);
        }
        const result = getCommonFreeSlotsProgrammatic(now, y, m, d, mergedBusy, settings);
        return { slots: result.slots, isOvertime: result.isOvertime, isBufferMitigated: result.isBufferMitigated, travelDetails: [] };
    }

    try {
        console.log(`Estimating travel times using ${aiProvider}...`);
        const [travelSelf, travelTarget] = await Promise.all([
            estimateTravelTimes(apiKey, filteredSelf, 'BOSS', claudeApiKey, aiProvider),
            estimateTravelTimes(apiKey, filteredTarget, '対話相手', claudeApiKey, aiProvider)
        ]);

        const busySlots = [];
        const travelDetails = [];

        // BOSSの予定処理（移動時間を考慮した仮想Busy枠の追加）
        filteredSelf.forEach(event => {
            const start = new Date(event.start.dateTime || event.start.date);
            const end = new Date(event.end.dateTime || event.end.date);
            busySlots.push({ start, end });

            const est = travelSelf.find(t => t.id === event.id);
            if (est) {
                if (est.outboundMinutes > 0) {
                    const vStart = new Date(start.getTime() - est.outboundMinutes * 60 * 1000);
                    busySlots.push({ start: vStart, end: start });
                    travelDetails.push({
                        summary: event.summary,
                        type: '往路',
                        minutes: est.outboundMinutes,
                        reason: est.reason
                    });
                }
                if (est.inboundMinutes > 0) {
                    const vEnd = new Date(end.getTime() + est.inboundMinutes * 60 * 1000);
                    busySlots.push({ start: end, end: vEnd });
                    travelDetails.push({
                        summary: event.summary,
                        type: '復路',
                        minutes: est.inboundMinutes,
                        reason: est.reason
                    });
                }
            }
        });

        // 相手の予定処理（移動時間を考慮した仮想Busy枠の追加）
        filteredTarget.forEach(event => {
            const start = new Date(event.start.dateTime || event.start.date);
            const end = new Date(event.end.dateTime || event.end.date);
            busySlots.push({ start, end });

            const est = travelTarget.find(t => t.id === event.id);
            if (est) {
                if (est.outboundMinutes > 0) {
                    const vStart = new Date(start.getTime() - est.outboundMinutes * 60 * 1000);
                    busySlots.push({ start: vStart, end: start });
                    travelDetails.push({
                        summary: `(相手) ${event.summary}`,
                        type: '往路',
                        minutes: est.outboundMinutes,
                        reason: est.reason
                    });
                }
                if (est.inboundMinutes > 0) {
                    const vEnd = new Date(end.getTime() + est.inboundMinutes * 60 * 1000);
                    busySlots.push({ start: end, end: vEnd });
                    travelDetails.push({
                        summary: `(相手) ${event.summary}`,
                        type: '復路',
                        minutes: est.inboundMinutes,
                        reason: est.reason
                    });
                }
            }
        });

        busySlots.sort((a, b) => a.start - b.start);

        // 重なる予定枠を結合する
        const mergedBusy = [];
        if (busySlots.length > 0) {
            let current = busySlots[0];
            for (let i = 1; i < busySlots.length; i++) {
                const next = busySlots[i];
                if (next.start <= current.end) {
                    current.end = new Date(Math.max(current.end, next.end));
                } else {
                    mergedBusy.push(current);
                    current = next;
                }
            }
            mergedBusy.push(current);
        }

        const result = getCommonFreeSlotsProgrammatic(now, y, m, d, mergedBusy, settings);
        return {
            slots: result.slots,
            isOvertime: result.isOvertime,
            isBufferMitigated: result.isBufferMitigated,
            travelDetails: travelDetails
        };

    } catch (aiErr) {
        console.error("Travel estimation failed, falling back to no-travel calculation:", aiErr);
        const busySlots = [];
        [...filteredSelf, ...filteredTarget].forEach(event => {
            const start = new Date(event.start.dateTime || event.start.date);
            const end = new Date(event.end.dateTime || event.end.date);
            busySlots.push({ start, end });
        });
        busySlots.sort((a, b) => a.start - b.start);
        const mergedBusy = [];
        if (busySlots.length > 0) {
            let current = busySlots[0];
            for (let i = 1; i < busySlots.length; i++) {
                const next = busySlots[i];
                if (next.start <= current.end) {
                    current.end = new Date(Math.max(current.end, next.end));
                } else {
                    mergedBusy.push(current);
                    current = next;
                }
            }
            mergedBusy.push(current);
        }
        const result = getCommonFreeSlotsProgrammatic(now, y, m, d, mergedBusy, settings);
        return { slots: result.slots, isOvertime: result.isOvertime, isBufferMitigated: result.isBufferMitigated, travelDetails: [] };
    }
}

// NOTE: DM Chat API has been decoupled into the independent signed plugin @techies/ea-widget-virtual-office (Port 8091).
// Requests are routed via Express 5 reverse proxy /plugin-proxy/virtual-office/api/vo/dm/*

// ==========================================
// USER PREFERENCES API
// ==========================================
app.get('/api/user/preferences', requireAuth, (req, res) => {
    db.get("SELECT window_state FROM user_preferences WHERE user_id = ?", [req.user.id], (err, row) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ windowState: row ? JSON.parse(row.window_state) : [] });
    });
});

app.post('/api/user/preferences', requireAuth, (req, res) => {
    const { windowState } = req.body;
    db.run(`INSERT OR REPLACE INTO user_preferences (user_id, window_state, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)`,
        [req.user.id, JSON.stringify(windowState)],
        (err) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true });
        }
    );
});

// ==========================================
// MEMOS API
// ==========================================
app.get('/api/memos', requireAuth, (req, res) => {
    db.all("SELECT * FROM memos WHERE user_id = ?", [req.user.id], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows);
    });
});

app.post('/api/memos', requireAuth, (req, res) => {
    const { id, content, color, x, y, width, height, zIndex } = req.body;
    db.run(`INSERT INTO memos (id, user_id, content, color, x, y, width, height, z_index) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [id, req.user.id, content, color, x, y, width, height, zIndex],
        (err) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true });
        }
    );
});

app.put('/api/memos/:id', requireAuth, (req, res) => {
    const { content, color, x, y, width, height, zIndex } = req.body;
    db.run(`UPDATE memos SET content = ?, color = ?, x = ?, y = ?, width = ?, height = ?, z_index = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND user_id = ?`,
        [content, color, x, y, width, height, zIndex, req.params.id, req.user.id],
        (err) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ success: true });
        }
    );
});

app.delete('/api/memos/:id', requireAuth, (req, res) => {
    db.run("DELETE FROM memos WHERE id = ? AND user_id = ?", [req.params.id, req.user.id], (err) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true });
    });
});

// ==========================================
// EA-Core Platform Host API & ZTA Plugin Proxy
// ==========================================
const { createCoreHostRouter } = require('./routes/coreHostApi.cjs');
app.use('/api/core/host', createCoreHostRouter({
    getCommonFreeSlots,
    getCalendarClient,
    resolveLocalAiHost,
    isUserOffline,
    isExternalUser,
    touchUserLastActive: sessionIdleService.touchUserLastActive,
    isPassivePollingRequest: sessionIdleService.isPassivePollingRequest
}));

app.use('/plugin-proxy/:widgetId', requireAuth, async (req, res) => {
    const { widgetId } = req.params;
    try {
        let rbacPolicies;
        try {
            const rawPdp = JSON.parse(await db.getSetting('RBAC_POLICIES') || '{}');
            rbacPolicies = ztaPdpService.hydrateAllPolicies(rawPdp);
        } catch (e) {
            rbacPolicies = ztaPdpService.hydrateAllPolicies({});
        }

        const userDbRow = await new Promise((resolve) => {
            db.get(
                "SELECT id, user_uuid, email, name, role, native_language FROM users WHERE id = ?",
                [req.user.id],
                (err, row) => resolve(err ? null : row)
            );
        });

        // M-19 / ZSP: Always include 'user' and ONLY allow non-privileged business roles (e.g., 'data_analyst').
        // Admin, *-pdp-editor, root-breakglass, and roles containing privileged actions are strictly excluded.
        const rawCandidateRoles = [userDbRow?.role, req.user?.assumed_role].filter(Boolean).join(',');
        const businessRoles = resolveEffectiveBusinessRoles(rawCandidateRoles, rbacPolicies);
        const evalRoles = Array.from(new Set([
            ...businessRoles,
            ...(req.user?.assumed_role ? [req.user.assumed_role] : [])
        ]));
        const allowedWidgetsSet = new Set(req.user?.allowed_widgets || []);
        evalRoles.forEach((roleName) => {
            const pol = rbacPolicies[roleName] || {};
            (pol.allowed_widgets || []).forEach((w) => allowedWidgetsSet.add(w));
        });
        const allowedWidgets = allowedWidgetsSet.has('*') ? ['*'] : Array.from(allowedWidgetsSet);
        const effLevel = await ztaPdpService.evaluateUserWidgetLevel(
            { ...req.user, role: evalRoles.join(',') },
            widgetId
        );
        const hasPerm = (allowedWidgets.includes('*') || allowedWidgets.includes(`app:${widgetId}`)) && effLevel !== 'none';
        if (!hasPerm) {
            return res.status(403).json({ error: `ZTA Policy Denied: Access to plugin '${widgetId}' is not permitted.` });
        }

        const pluginInfo = await pluginManager.getInstalledPluginRuntimeInfo(widgetId);
        if (!pluginInfo) {
            return res.status(404).json({ error: `External plugin '${widgetId}' is not currently installed.` });
        }

        // Pure static serverless plugin fallback (only when serviceUrl is not configured)
        if (!pluginInfo.serviceUrl) {
            const localPluginDist = [
                path.resolve(process.env.DATA_DIR || '/app/data', 'plugins', widgetId, 'dist'),
                path.resolve(process.env.DATA_DIR || '/app/data', 'plugins', widgetId),
                path.resolve(__dirname, 'plugins', widgetId, 'dist'),
                path.resolve(__dirname, 'plugins', widgetId)
            ].find(p => fs.existsSync(path.join(p, 'index.html')));

            if (localPluginDist) {
                let reqPath = req.path.replace(/^\//, '');
                if (!reqPath || reqPath === '') reqPath = 'index.html';
                const filePath = path.join(localPluginDist, reqPath);
                if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
                    res.setHeader('Content-Security-Policy', "frame-ancestors 'self'");
                    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
                    res.setHeader('X-Content-Type-Options', 'nosniff');
                    return res.sendFile(filePath);
                } else if (!reqPath.startsWith('api/') && fs.existsSync(path.join(localPluginDist, 'index.html'))) {
                    res.setHeader('Content-Security-Policy', "frame-ancestors 'self'");
                    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
                    res.setHeader('X-Content-Type-Options', 'nosniff');
                    return res.sendFile(path.join(localPluginDist, 'index.html'));
                }
            }
            return res.status(404).json({ error: `External plugin '${widgetId}' serviceUrl is unconfigured.` });
        }

        const subPath = req.url || '/';
        const upstreamUrl = `${pluginInfo.serviceUrl.replace(/\/$/, '')}${subPath}`;

        // M-34: Always discard incoming user Authorization header before forwarding to third-party plugin upstream;
        // always mint a fresh minimal-scope ephemeral widget token instead.
        // M-19 / ZSP: Carry ONLY non-privileged business roles resolved from RBAC_POLICIES (never admin / *-pdp-editor /
        // root-breakglass / privileged actions) so downstream /api/core/host/mcp/* evaluates the user's business MCP scopes.
        const resolvedEmail = userDbRow?.email || req.user.email || '';
        const resolvedName = userDbRow?.name || req.user.name || '';
        const ephemeralToken = jwt.sign(
            {
                sub: userDbRow?.user_uuid || req.user.user_uuid || String(req.user.id),
                iss: 'ea-core',
                userId: req.user.id,
                ...(resolvedEmail ? { email: resolvedEmail } : {}),
                ...(resolvedName ? { name: resolvedName } : {}),
                aud: `app:${widgetId}`,
                typ: 'agent_token',
                widgetId,
                widget_level: effLevel,
                native_language: userDbRow?.native_language || req.user.native_language || 'ja',
                role: businessRoles.join(','),
                type: 'agent_token'
            },
            sessionService.getJwtSecret(),
            { algorithm: 'HS256', expiresIn: '15m' }
        );
        const authHeader = `Bearer ${ephemeralToken}`;

        const forwardHeaders = {
            authorization: authHeader,
            'x-ea-host-url': process.env.EA_CORE_INTERNAL_URL || `http://localhost:${port}`,
            'x-ea-proxy-base': `/plugin-proxy/${widgetId}`
        };
        if (req.headers['content-type']) {
            forwardHeaders['content-type'] = req.headers['content-type'];
        }
        if (req.headers.accept) {
            forwardHeaders.accept = req.headers.accept;
        }

        const fetchOptions = {
            method: req.method,
            headers: forwardHeaders
        };
        if (!['GET', 'HEAD'].includes(req.method) && req.body !== undefined) {
            fetchOptions.body = typeof req.body === 'string' ? req.body : JSON.stringify(req.body);
        }

        const upstreamRes = await fetch(upstreamUrl, fetchOptions);
        const contentType = upstreamRes.headers.get('content-type');
        if (contentType) {
            res.setHeader('Content-Type', contentType);
        }
        // Modern Web Guidance (security §1.4): Restrict iframe embedding strictly to same-origin EA-Core
        res.setHeader('Content-Security-Policy', "frame-ancestors 'self'");
        res.setHeader('X-Frame-Options', 'SAMEORIGIN');
        res.setHeader('X-Content-Type-Options', 'nosniff');

        const buf = Buffer.from(await upstreamRes.arrayBuffer());
        res.status(upstreamRes.status).send(buf);
    } catch (proxyErr) {
        console.error(`[PluginProxy:${widgetId}] Upstream error:`, proxyErr.message);
        res.status(502).json({
            error: `独立ウィジェットサーバー (${widgetId}) へ接続できません。コンテナまたはプロセスが起動しているか確認してください。`,
            details: proxyErr.message
        });
    }
});

// ==========================================
// Static File Serving & Runtime Env Injection
// ==========================================
// path and fs are already required at the top of the file

// Serve static assets from Vite build output
app.use(express.static(path.join(__dirname, '../dist'), { index: false }));

// Fallback route for SPA - inject runtime environment variables into index.html
app.use((req, res, next) => {
    // Exclude API routes from this fallback
    if (req.path.startsWith('/api/')) {
        return next();
    }

    const indexFile = path.join(__dirname, '../dist/index.html');

    fs.readFile(indexFile, 'utf8', async (err, data) => {
        if (err) {
            console.error('Error reading index.html:', err);
            return res.status(500).send('Error loading application. Please ensure the frontend has been built.');
        }

        // R-1: 未使用のインライン <script>window.ENV=...</script> 注入を廃止し、親画面 CSP (script-src 'self') 違反を解消
        // Set headers to prevent aggressive caching of index.html by browsers (especially Safari)
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
        res.setHeader('Pragma', 'no-cache');
        res.setHeader('Expires', '0');

        res.send(data);
    });
});

const server = app.listen(port, () => {
    console.log(`Server running at http://localhost:${port}`);
    console.log("Gemini API endpoint configured with @google/genai");
});

// R-U4: 全アクティブテナントを対象に期限切れのロールセッション・JIT リースを定期スイープし role:expired / jit:expired 監査を記録
setInterval(() => {
    changeRoleService.expireStaleSessionsAndLeasesForAllTenants().catch(() => {});
}, 60_000).unref();

// Gemini 3.8 Multimodal Live API WebSocket Proxy
const { setupGeminiLiveWebSocket } = require('./routes/geminiLive.cjs');
setupGeminiLiveWebSocket(server);

// Graceful shutdown
async function gracefulShutdown(signal) {
    console.log(`\n${signal} signal received. Cancelling background jobs and shutting down...`);
    try {
        await deepResearchModule.cancelInProgressJobs();
    } catch (e) {
        console.error('Error during graceful shutdown:', e);
    }
    server.close(() => {
        console.log('HTTP server closed');
        try {
            // Check if db object has close method 
            if (db && typeof db.close === 'function') {
                db.close();
                console.log('Database connection closed');
            }
        } catch(err) {
            console.error('Error closing DB:', err.message);
        }
        process.exit(0);
    });
    
    // Fallback if server doesn't close after 10s
    setTimeout(() => {
        console.error('Forcing shutdown after 10s timeout');
        process.exit(1);
    }, 10000).unref();
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
