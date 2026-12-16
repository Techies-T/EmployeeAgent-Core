/**
 * Built-in External Data Mart & Organizational RSI MCP Server (ZTA SSE + A2A JWT)
 * Mount path: /api/mcp/datamart (GET /sse, POST /message)
 *
 * Security (ZTA):
 *  - Requires valid Bearer agent_token JWT
 *  - All AI writes strictly go to ea_datamart as status='draft' (human approves in Scenario RSI widget)
 *  - Core MariaDB (testdb) is never written to by this MCP
 */

const express = require('express');
const { Server } = require('@modelcontextprotocol/sdk/server/index.js');
const { SSEServerTransport } = require('@modelcontextprotocol/sdk/server/sse.js');
const { CallToolRequestSchema, ListToolsRequestSchema } = require('@modelcontextprotocol/sdk/types.js');
const jwt = require('jsonwebtoken');
const sessionService = require('../services/sessionService.cjs');
const datamartDb = require('../services/datamartDb.cjs');
const externalDataFetcher = require('../services/externalDataFetcher.cjs');

const router = express.Router();
const authedSessions = new Map();
const transports = new Map();

function extractBearerToken(req) {
    const authHeader = req.headers && req.headers.authorization;
    if (authHeader && /^Bearer\s+/i.test(authHeader)) {
        return authHeader.replace(/^Bearer\s+/i, '').trim();
    }
    return null;
}

// M-30 & M-31: Strict OAuth JWT A2A verification (sessionService.getJwtSecret, HS256, strict aud: mcp:datamart)
const ALLOWED_DATAMART_AUDS = new Set(['mcp:datamart', 'app:datamart', 'app:datamart-rsi']);
function verifyAgentTokenValue(token) {
    let decoded;
    try {
        decoded = jwt.verify(token, sessionService.getJwtSecret(), { algorithms: ['HS256'] });
    } catch (e) {
        return { ok: false, reason: e.name === 'TokenExpiredError' ? 'Token expired' : 'Invalid token' };
    }
    if (!decoded || decoded.type !== 'agent_token') {
        return { ok: false, reason: 'Invalid token type (agent_token required)' };
    }
    if (!decoded.aud || typeof decoded.aud !== 'string' || !ALLOWED_DATAMART_AUDS.has(decoded.aud)) {
        return { ok: false, reason: 'Invalid audience (expected mcp:datamart)' };
    }
    return { ok: true, decoded };
}

function verifyZtaMcpAuth(req, res, next) {
    const token = extractBearerToken(req);
    if (!token) {
        res.set('WWW-Authenticate', 'Bearer realm="datamart-rsi-mcp"');
        return res.status(401).json({ error: 'Unauthorized', message: 'Missing Bearer agent_token' });
    }
    const verified = verifyAgentTokenValue(token);
    if (!verified.ok) {
        res.set('WWW-Authenticate', 'Bearer realm="datamart-rsi-mcp"');
        return res.status(401).json({ error: 'Unauthorized', message: verified.reason });
    }
    req.ztaClaims = verified.decoded;
    next();
}

function createMcpServer() {
    const server = new Server(
        { name: 'ea-datamart-rsi-mcp', version: '1.0.0' },
        { capabilities: { tools: {} } }
    );

    server.setRequestHandler(ListToolsRequestSchema, async () => ({
        tools: [
            {
                name: 'list_external_datasets',
                description: '補助データマート(ea_datamart)に登録されている外部データセット一覧と承認済み・ドラフト件数を取得します。',
                inputSchema: { type: 'object', properties: {} }
            },
            {
                name: 'query_external_dataset',
                description: '補助データマート(ea_datamart)から為替・MLB成績・NPBオフ編成などの承認済み(またはドラフト)レコードを検索します。',
                inputSchema: {
                    type: 'object',
                    properties: {
                        dataset_key: { type: 'string', description: 'fx_usd_jpy / mlb_player_stats / npb_offseason_moves など' },
                        team_or_org: { type: 'string', description: '球団コード(T, G, DB, H 等)または組織名' },
                        effective_season: { type: 'string', description: '対象シーズン(例: 2027)' },
                        status: { type: 'string', enum: ['approved', 'draft', 'all'], default: 'approved' },
                        limit: { type: 'number', default: 50 }
                    }
                }
            },
            {
                name: 'fetch_fx_rate',
                description: '公開為替APIから最新のUSD/JPYレートを動的取得し、出典URL付きで補助データマート(ea_datamart)へdraft登録します。',
                inputSchema: {
                    type: 'object',
                    properties: {
                        save_draft: { type: 'boolean', default: true, description: 'trueの場合 ea_datamart.external_records へdraft保存する' }
                    }
                }
            },
            {
                name: 'fetch_mlb_player_stats',
                description: '公式MLB Stats API (statsapi.mlb.com) からMLB/AAA選手の最新WHIP・ERA・OPS・投球回・打席数を取得し、出典URL付きでea_datamartへdraft登録します。',
                inputSchema: {
                    type: 'object',
                    required: ['player_name'],
                    properties: {
                        player_name: { type: 'string', description: '選手の英語表記名 (例: Trevor Bauer, Tyler Austin)' },
                        season: { type: 'number', description: '取得対象シーズン西暦 (省略時は直近シーズンを自動探索)' },
                        role: { type: 'string', enum: ['auto', 'pitcher', 'batter'], default: 'auto' },
                        level: { type: 'string', enum: ['auto', 'MLB', 'AAA'], default: 'auto' },
                        team_or_org: { type: 'string', description: '関連付けるNPB球団コード (例: T, G, DB)' },
                        save_draft: { type: 'boolean', default: true }
                    }
                }
            },
            {
                name: 'propose_external_record',
                description: 'NPBオフ移籍・新外国人年俸・新規調達見積もり等の外部データを、出典URL付きでea_datamartへstatus=draftとして提案登録します（承認はウィジェットUIで人間が実施）。',
                inputSchema: {
                    type: 'object',
                    required: ['dataset_key', 'entity_key', 'payload', 'source_url'],
                    properties: {
                        dataset_key: { type: 'string', description: 'npb_offseason_moves 等' },
                        entity_key: { type: 'string', description: '一意識別子 (例: tigers_2027_sato_mlb_out)' },
                        team_or_org: { type: 'string', description: '球団コード(T, G, DB 等)または組織名' },
                        effective_season: { type: 'string', default: '2027' },
                        payload: { type: 'object', description: '構造化データJSON' },
                        source_url: { type: 'string', description: 'ファクトソースURL（必須）' },
                        notes: { type: 'string' }
                    }
                }
            },
            {
                name: 'list_corporate_insights',
                description: '組織RSI知見（MLB/AAA→NPB勝利数換算係数、円安警戒ルール等の承認済み前提条件）を取得します。',
                inputSchema: {
                    type: 'object',
                    properties: {
                        domain: { type: 'string', description: 'npb_2027 等（省略時は全ドメイン）' },
                        status: { type: 'string', enum: ['verified', 'draft', 'all'], default: 'verified' }
                    }
                }
            },
            {
                name: 'propose_corporate_insight',
                description: 'ユーザーとの対話やデータ分析から得られた新しい会社知見・換算係数・前提条件をdraftとして登録します（人間承認後に公式化）。',
                inputSchema: {
                    type: 'object',
                    required: ['insight_key', 'title', 'parameters'],
                    properties: {
                        domain: { type: 'string', default: 'npb_2027' },
                        insight_key: { type: 'string' },
                        title: { type: 'string' },
                        rule_type: { type: 'string', enum: ['conversion_factor', 'business_assumption', 'risk_alert'], default: 'business_assumption' },
                        description: { type: 'string' },
                        parameters: { type: 'object' },
                        preconditions: { type: 'object' },
                        owner_department: { type: 'string', default: 'analytics' },
                        evidence_urls: { type: 'array', items: { type: 'string' } }
                    }
                }
            }
        ]
    }));

    server.setRequestHandler(CallToolRequestSchema, async (request) => {
        const { name, arguments: args } = request.params;
        try {
            if (name === 'list_external_datasets') {
                const datasets = await datamartDb.listDatasets();
                return { content: [{ type: 'text', text: JSON.stringify({ datasets }, null, 2) }] };
            }

            if (name === 'query_external_dataset') {
                const records = await datamartDb.queryRecords(args || {});
                return { content: [{ type: 'text', text: JSON.stringify({ count: records.length, records }, null, 2) }] };
            }

            if (name === 'fetch_fx_rate') {
                const fx = await externalDataFetcher.fetchUsdJpyRate();
                let draft = null;
                if (args?.save_draft !== false) {
                    draft = await datamartDb.insertDraftRecord({
                        dataset_key: 'fx_usd_jpy',
                        entity_key: `USD_JPY_${fx.date}`,
                        team_or_org: 'MACRO',
                        effective_season: fx.date.slice(0, 4),
                        payload: fx,
                        source_url: fx.source_url,
                        notes: `Fetched from ${fx.provider}`
                    });
                }
                return {
                    content: [{
                        type: 'text',
                        text: JSON.stringify({
                            fx,
                            draft_saved: draft,
                            next_step: 'ウィジェット（Scenario RSI Studio）の承認キューから承認すると公式レートとして分析に反映されます。'
                        }, null, 2)
                    }]
                };
            }

            if (name === 'fetch_mlb_player_stats') {
                const stats = await externalDataFetcher.fetchMlbPlayerStats(args?.player_name, {
                    season: args?.season,
                    role: args?.role,
                    level: args?.level
                });
                let draft = null;
                if (args?.save_draft !== false) {
                    draft = await datamartDb.insertDraftRecord({
                        dataset_key: 'mlb_player_stats',
                        entity_key: `mlb_${stats.mlb_id}_${stats.season}_${stats.level}`,
                        team_or_org: args?.team_or_org || 'MLB',
                        effective_season: '2027',
                        payload: stats,
                        source_url: stats.source_url,
                        notes: `MLB Stats API (${stats.level} ${stats.season})`
                    });
                }
                return {
                    content: [{
                        type: 'text',
                        text: JSON.stringify({ stats, draft_saved: draft }, null, 2)
                    }]
                };
            }

            if (name === 'propose_external_record') {
                const saved = await datamartDb.insertDraftRecord({
                    dataset_key: args?.dataset_key,
                    entity_key: args?.entity_key,
                    team_or_org: args?.team_or_org || null,
                    effective_season: args?.effective_season || '2027',
                    payload: args?.payload,
                    source_url: args?.source_url,
                    notes: args?.notes || null
                });
                return { content: [{ type: 'text', text: JSON.stringify({ status: 'draft_created', record: saved }, null, 2) }] };
            }

            if (name === 'list_corporate_insights') {
                const insights = await datamartDb.listCorporateInsights(args || {});
                return { content: [{ type: 'text', text: JSON.stringify({ count: insights.length, insights }, null, 2) }] };
            }

            if (name === 'propose_corporate_insight') {
                const saved = await datamartDb.insertDraftInsight(args || {});
                return { content: [{ type: 'text', text: JSON.stringify({ status: 'draft_created', insight: saved }, null, 2) }] };
            }

            throw new Error(`Unknown tool: ${name}`);
        } catch (err) {
            return {
                content: [{ type: 'text', text: `Error executing ${name}: ${err.message}` }],
                isError: true
            };
        }
    });

    return server;
}

router.get('/sse', verifyZtaMcpAuth, async (req, res) => {
    try {
        const server = createMcpServer();
        const transport = new SSEServerTransport('/api/mcp/datamart/message', res);
        const sessionId = transport.sessionId;
        transports.set(sessionId, transport);
        const claims = req.ztaClaims || null;
        authedSessions.set(sessionId, { claims, exp: claims && claims.exp ? claims.exp * 1000 : null });

        await server.connect(transport);
        req.on('close', () => {
            transports.delete(sessionId);
            authedSessions.delete(sessionId);
        });
    } catch (e) {
        console.error('[Datamart MCP] Failed to connect SSE:', e);
        if (!res.headersSent) res.status(500).send('Failed to start Datamart MCP SSE');
    }
});

router.post('/message', verifyZtaMcpAuth, async (req, res) => {
    const sessionId = req.query.sessionId;
    const transport = transports.get(sessionId);
    if (!transport) {
        return res.status(400).send('SSE session not found');
    }
    await transport.handlePostMessage(req, res, req.body);
});

module.exports = { router, verifyZtaMcpAuth };
