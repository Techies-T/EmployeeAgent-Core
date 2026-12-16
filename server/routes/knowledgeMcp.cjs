const express = require('express');
const { Server } = require('@modelcontextprotocol/sdk/server/index.js');
const { SSEServerTransport } = require('@modelcontextprotocol/sdk/server/sse.js');
const { CallToolRequestSchema, ListToolsRequestSchema } = require('@modelcontextprotocol/sdk/types.js');
const jwt = require('jsonwebtoken');

const router = express.Router();

// db.cjs は副作用（実DB接続）を伴うため遅延ロードする（インメモリDBでのテスト容易性のため）
let _defaultDb = null;
function getDefaultDb() {
    if (!_defaultDb) _defaultDb = require('../db.cjs');
    return _defaultDb;
}

// ============================================================================
// モデル名の正規化抽出（db_sqlite.cjs のバックフィルと同一ロジック）
// ============================================================================
const MODEL_LINE_REGEX = /(?:🤖\s*)?\*\*対象モデル:\*\*\s*([^\r\n]+)/;
const MODEL_SKIP_REGEX = /^(?:スキップ|skip|skipped|none|n\/a|na|なし|無し|未指定|不明|unknown|-|ー|—)$/i;

/**
 * 本文中の「**対象モデル:** ...」行からモデル名を正規化抽出する。
 * 例: 'スキップ (Task1) / models/gemini-2.5-pro (Task2)' -> 'gemini-2.5-pro'
 *     'models/gemini-3.8-flash' -> 'gemini-3.8-flash'
 * 該当行が無い／有効なモデル名が無い場合は 'manual' を返す。
 */
function extractModelNameFromContent(content) {
    if (!content || typeof content !== 'string') return 'manual';
    const m = content.match(MODEL_LINE_REGEX);
    if (!m) return 'manual';
    const segments = m[1].split(/\s+\/\s+|\s*[,、，;；]\s*|\s+\+\s+|\s*&\s*/);
    for (let seg of segments) {
        seg = seg
            .replace(/[（(][^）)]*[）)]/g, ' ')
            .replace(/[`*_]/g, '')
            .trim();
        if (!seg) continue;
        const tail = seg.split('/').pop().trim();
        if (!tail || MODEL_SKIP_REGEX.test(tail) || MODEL_SKIP_REGEX.test(seg)) continue;
        const firstToken = tail.split(/\s+/)[0];
        if (!firstToken || MODEL_SKIP_REGEX.test(firstToken)) continue;
        return firstToken.toLowerCase();
    }
    return 'manual';
}

/**
 * 明示指定された model_name を正規化（'models/' 接頭辞除去・小文字化）。未指定なら本文から抽出。
 */
function resolveModelName(modelName, content) {
    if (typeof modelName === 'string' && modelName.trim()) {
        const tail = modelName.trim().split('/').pop().trim();
        if (tail) return tail.toLowerCase();
    }
    return extractModelNameFromContent(content);
}

// ============================================================================
// ZTA 認証ミドルウェア（OAuth Client Credentials → 発行された Agent JWT を検証）
// ============================================================================
const authedSessions = new Map(); // sessionId -> { claims, exp }

function extractBearerToken(req) {
    const authHeader = req.headers && req.headers.authorization;
    if (authHeader && /^Bearer\s+/i.test(authHeader)) return authHeader.replace(/^Bearer\s+/i, '').trim();
    return null;
}

// M-30 & M-31: Strict OAuth JWT A2A verification (sessionService.getJwtSecret, HS256, no wildcard aud, no query token)
const sessionService = require('../services/sessionService.cjs');
const ALLOWED_KNOWLEDGE_AUDS = new Set(['mcp:knowledge', 'app:knowledge-base']);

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
    if (!decoded.aud || typeof decoded.aud !== 'string' || !ALLOWED_KNOWLEDGE_AUDS.has(decoded.aud)) {
        return { ok: false, reason: 'Invalid audience (expected mcp:knowledge)' };
    }
    return { ok: true, decoded };
}

function rejectUnauthorized(res, message) {
    res.set('WWW-Authenticate', 'Bearer realm="knowledge-base-mcp"');
    return res.status(401).json({ error: 'Unauthorized', message });
}

/**
 * GET /sse : Authorization: Bearer <agent_token> を必須検証（クエリ文字列トークン禁止）。
 * POST /message : Authorization ヘッダの JWT、または認証済み sessionId への紐付けで検証。
 * 不正・期限切れトークンは 401 Unauthorized。
 */
function verifyZtaMcpAuth(req, res, next) {
    if (req.query && req.query.access_token) {
        return rejectUnauthorized(res, 'Query string access_token is forbidden by ZTA policy; use Authorization: Bearer header');
    }
    const token = extractBearerToken(req);

    if (token) {
        const result = verifyAgentTokenValue(token);
        if (!result.ok) return rejectUnauthorized(res, result.reason);

        // rv-4: POST /message に Bearer トークンが併送された場合、確立済み SSE セッションの sub と厳格照合
        const sessionId = req.query && req.query.sessionId;
        if (req.method === 'POST' && sessionId && authedSessions.has(sessionId)) {
            const sess = authedSessions.get(sessionId);
            if (sess.exp && Date.now() >= sess.exp) {
                authedSessions.delete(sessionId);
                return rejectUnauthorized(res, 'Session token expired');
            }
            const sessSub = sess.claims && sess.claims.sub;
            const reqSub = result.decoded && result.decoded.sub;
            if (!sessSub || !reqSub || String(sessSub) !== String(reqSub)) {
                return res.status(403).json({
                    error: 'Forbidden',
                    code: 'MCP_SESSION_SUBJECT_MISMATCH',
                    message: 'Bearer token subject does not match authenticated SSE session subject'
                });
            }
        }

        req.ztaClaims = result.decoded;
        return next();
    }

    // トークン無し: POST /message のみ、認証済みセッションに紐付く場合に許可
    const sessionId = req.query && req.query.sessionId;
    if (req.method === 'POST' && sessionId && authedSessions.has(sessionId)) {
        const sess = authedSessions.get(sessionId);
        if (sess.exp && Date.now() >= sess.exp) {
            authedSessions.delete(sessionId);
            return rejectUnauthorized(res, 'Session token expired');
        }
        req.ztaClaims = sess.claims;
        return next();
    }
    return rejectUnauthorized(res, 'Missing bearer token');
}

// ============================================================================
// 分析サービス（任意の sqlite3 互換 DB インスタンスで実行可能）
// ============================================================================
function bucketExpr(period, col) {
    if (period === 'yearly') return `strftime('%Y', ${col})`;
    if (period === 'quarterly') return `(strftime('%Y-Q', ${col}) || ((cast(strftime('%m', ${col}) as integer) + 2) / 3))`;
    if (period === 'half-yearly') return `(strftime('%Y-H', ${col}) || ((cast(strftime('%m', ${col}) as integer) + 5) / 6))`;
    return `strftime('%Y-%m', ${col})`;
}

function normalizeUsagePeriod(val) {
    if (!val || typeof val !== 'string') return 'all';
    const v = val.toLowerCase().trim();
    if (v === 'all' || v === '全期間' || v === '全て') return 'all';
    if (['month', 'monthly', '月別', '月次'].includes(v)) return 'monthly';
    if (['quarter', 'quarterly', '四半期', '四半期別'].includes(v)) return 'quarterly';
    if (['half', 'half-yearly', 'half_yearly', '半期', '半期別'].includes(v)) return 'half-yearly';
    if (['year', 'yearly', 'annual', '年別', '年次'].includes(v)) return 'yearly';
    return 'all';
}

function podFilterClause(allowedPods, alias = 'k') {
    const pods = Array.isArray(allowedPods) && allowedPods.length ? allowedPods : [];
    if (pods.includes('*')) return { sql: '', params: [] };
    if (pods.length === 0) return { sql: ` AND (${alias}.pod_id IS NULL OR ${alias}.pod_id = '')`, params: [] };
    const ph = pods.map(() => '?').join(',');
    return { sql: ` AND (${alias}.pod_id IN (${ph}) OR ${alias}.pod_id IS NULL OR ${alias}.pod_id = '')`, params: pods };
}

function parseTags(raw) {
    if (!raw) return [];
    if (Array.isArray(raw)) return raw.map(t => String(t).trim()).filter(Boolean);
    try {
        const arr = JSON.parse(raw);
        if (Array.isArray(arr)) return arr.map(t => String(t).trim()).filter(Boolean);
    } catch (e) { /* fallthrough */ }
    return String(raw).split(/[,、]/).map(t => t.trim()).filter(Boolean);
}

function articleTotalTokens(row) {
    const inp = Number(row.input_tokens) || 0;
    const out = Number(row.output_tokens) || 0;
    return (inp + out) > 0 ? (inp + out) : (Number(row.token_count) || 0);
}

function buildKnowledgeAnalyticsService(dbInstance) {
    const dbi = dbInstance || getDefaultDb();
    const all = (sql, params = []) => new Promise((resolve, reject) => {
        dbi.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows || [])));
    });

    async function getAiUsageByAuthorAndModel(args = {}, opts = {}) {
        const allowedPods = opts.allowedPods || ['*'];
        const period = normalizeUsagePeriod(args.period);
        let groupByPeriod = typeof args.groupByPeriod === 'boolean' ? args.groupByPeriod : (period !== 'all');
        if (period === 'all') groupByPeriod = false;

        const pf = podFilterClause(allowedPods, 'k');
        let where = `WHERE 1=1${pf.sql}`;
        const params = [...pf.params];
        let filterDesc = 'all';
        // 期間指定かつ展開しない場合は「現在の期間」のみに絞り込む
        if (period !== 'all' && !groupByPeriod) {
            where += ` AND ${bucketExpr(period, 'k.created_at')} = ${bucketExpr(period, "'now'")}`;
            filterDesc = `current_${period}`;
        }
        const periodSelect = bucketExpr(period === 'all' ? 'monthly' : period, 'k.created_at');

        const rows = await all(`
            SELECT k.id, COALESCE(NULLIF(u.name, ''), 'Unknown') AS author,
                   NULLIF(k.model_name, '') AS model_name,
                   CASE WHEN k.model_name IS NULL OR k.model_name = '' THEN k.content ELSE NULL END AS content_for_fallback,
                   k.token_count, k.input_tokens, k.output_tokens,
                   ${periodSelect} AS period
            FROM knowledge_articles k
            LEFT JOIN users u ON k.author_id = u.id
            ${where}
        `, params);

        const cells = new Map(); // key: period|author|model
        const authorTotals = new Map();
        const modelTotals = new Map();
        const grand = { post_count: 0, input_tokens: 0, output_tokens: 0, total_tokens: 0 };
        const add = (t, inp, out, tot) => {
            t.post_count += 1; t.input_tokens += inp; t.output_tokens += out; t.total_tokens += tot;
        };
        const zero = () => ({ post_count: 0, input_tokens: 0, output_tokens: 0, total_tokens: 0 });

        for (const r of rows) {
            let model = r.model_name ? String(r.model_name).toLowerCase().trim() : extractModelNameFromContent(r.content_for_fallback);
            if (!model) model = 'manual';
            const inp = Number(r.input_tokens) || 0;
            const out = Number(r.output_tokens) || 0;
            const tot = articleTotalTokens(r);
            const p = groupByPeriod ? (r.period || 'unknown') : null;
            const key = `${p || ''}\u0000${r.author}\u0000${model}`;
            if (!cells.has(key)) cells.set(key, { period: p, author: r.author, model, ...zero() });
            add(cells.get(key), inp, out, tot);
            const ak = `${p || ''}\u0000${r.author}`;
            if (!authorTotals.has(ak)) authorTotals.set(ak, { period: p, author: r.author, ...zero() });
            add(authorTotals.get(ak), inp, out, tot);
            const mk = `${p || ''}\u0000${model}`;
            if (!modelTotals.has(mk)) modelTotals.set(mk, { period: p, model, ...zero() });
            add(modelTotals.get(mk), inp, out, tot);
            add(grand, inp, out, tot);
        }

        const models = Array.from(new Set(Array.from(cells.values()).map(c => c.model))).sort();
        const periods = groupByPeriod ? Array.from(new Set(Array.from(cells.values()).map(c => c.period))).sort() : [null];
        const authors = Array.from(new Set(Array.from(cells.values()).map(c => c.author))).sort();

        const columns = ['Author'];
        if (groupByPeriod) columns.unshift('Period');
        models.forEach(m => {
            columns.push(`${m} (Posts)`, `${m} (Input)`, `${m} (Output)`, `${m} (Total)`);
        });
        columns.push('Total Posts', 'Total Input', 'Total Output', 'Total Tokens');

        const matrixRows = [];
        for (const p of periods) {
            for (const a of authors) {
                const at = authorTotals.get(`${p || ''}\u0000${a}`);
                if (!at) continue;
                const row = {};
                if (groupByPeriod) row.Period = p;
                row.Author = a;
                models.forEach(m => {
                    const c = cells.get(`${p || ''}\u0000${a}\u0000${m}`) || zero();
                    row[`${m} (Posts)`] = c.post_count;
                    row[`${m} (Input)`] = c.input_tokens;
                    row[`${m} (Output)`] = c.output_tokens;
                    row[`${m} (Total)`] = c.total_tokens;
                });
                row['Total Posts'] = at.post_count;
                row['Total Input'] = at.input_tokens;
                row['Total Output'] = at.output_tokens;
                row['Total Tokens'] = at.total_tokens;
                matrixRows.push(row);
            }
        }

        const sortFn = (a, b) => b.total_tokens - a.total_tokens || b.post_count - a.post_count;
        return {
            instruction: 'You MUST output exactly ONE markdown table based on matrix_rows using the exact columns provided (Author x Model cross-tab). Show zeros for missing data. Optionally follow with a short summary of author_totals / model_totals.',
            period,
            groupByPeriod,
            filter: filterDesc,
            authors,
            models,
            periods: groupByPeriod ? periods : [],
            columns,
            matrix_rows: matrixRows,
            author_totals: Array.from(authorTotals.values()).sort(sortFn),
            model_totals: Array.from(modelTotals.values()).sort(sortFn),
            grand_total: grand
        };
    }

    async function analyzeKnowWho(args = {}, opts = {}) {
        const allowedPods = opts.allowedPods || ['*'];
        const topTagsLimit = Math.max(1, Math.min(50, parseInt(args.topTagsLimit, 10) || 5));
        const keyword = typeof args.topicKeyword === 'string' ? args.topicKeyword.trim() : '';
        const podId = typeof args.podId === 'string' ? args.podId.trim() : '';

        const pf = podFilterClause(allowedPods, 'k');
        let where = `WHERE 1=1${pf.sql}`;
        const params = [...pf.params];
        if (podId) {
            if (['public', 'null', 'none'].includes(podId.toLowerCase())) {
                where += ` AND (k.pod_id IS NULL OR k.pod_id = '')`;
            } else {
                where += ` AND k.pod_id = ?`;
                params.push(podId);
            }
        }

        const rows = await all(`
            SELECT k.id, k.title, k.tags, SUBSTR(k.content, 1, 20000) AS content, k.created_at,
                   k.token_count, k.input_tokens, k.output_tokens, k.pod_id, k.author_id,
                   COALESCE(NULLIF(u.name, ''), 'Unknown') AS author, COALESCE(u.role, 'user') AS role,
                   p.name AS pod_name
            FROM knowledge_articles k
            LEFT JOIN users u ON k.author_id = u.id
            LEFT JOIN pods p ON k.pod_id = p.id
            ${where}
            ORDER BY k.created_at DESC, k.id DESC
        `, params);

        const terms = keyword ? Array.from(new Set(keyword.toLowerCase().split(/[\s,、　]+/).filter(Boolean))) : [];
        const authorMap = new Map();
        const topicMap = new Map(); // tagKey -> { topic, articles, authors:Set, tokens }

        for (const r of rows) {
            const tags = parseTags(r.tags);
            const tokens = articleTotalTokens(r);
            let a = authorMap.get(r.author);
            if (!a) {
                a = { author: r.author, role: r.role, article_count: 0, total_tokens: 0, tagMap: new Map(), podMap: new Map(), samples: [], score: 0, matched: [] };
                authorMap.set(r.author, a);
            }
            a.article_count += 1;
            a.total_tokens += tokens;
            tags.forEach(t => {
                const k = t.toLowerCase();
                const e = a.tagMap.get(k) || { tag: t, article_count: 0, token_score: 0 };
                e.article_count += 1; e.token_score += tokens;
                a.tagMap.set(k, e);
                const te = topicMap.get(k) || { topic: t, article_count: 0, authors: new Map(), total_tokens: 0 };
                te.article_count += 1; te.total_tokens += tokens;
                te.authors.set(r.author, (te.authors.get(r.author) || 0) + 1);
                topicMap.set(k, te);
            });
            const podKey = r.pod_id || 'public';
            const pe = a.podMap.get(podKey) || { pod_id: r.pod_id || null, pod_name: r.pod_id ? (r.pod_name || r.pod_id) : '共通 (パブリック)', article_count: 0 };
            pe.article_count += 1;
            a.podMap.set(podKey, pe);
            if (a.samples.length < 3) a.samples.push({ id: r.id, title: r.title, created_at: r.created_at });

            if (terms.length) {
                const title = (r.title || '').toLowerCase();
                const tagLower = tags.map(t => t.toLowerCase());
                const content = r.content || '';
                const lines = content.split(/\r?\n/);
                const headingText = lines.filter(l => /^\s{0,3}#{1,6}\s+/.test(l) || /調査クエリ|query/i.test(l)).join('\n').toLowerCase();
                const bodyLower = content.toLowerCase();
                let s = 0;
                const evidence = new Set();
                for (const term of terms) {
                    if (title.includes(term)) { s += 5; evidence.add('title'); }
                    if (tagLower.some(t => t === term)) { s += 6; evidence.add('tag'); }
                    else if (tagLower.some(t => t.includes(term))) { s += 4; evidence.add('tag'); }
                    if (headingText.includes(term)) { s += 3; evidence.add('heading/query'); }
                    let hits = 0, idx = 0;
                    while (hits < 5 && (idx = bodyLower.indexOf(term, idx)) !== -1) { hits++; idx += term.length; }
                    if (hits) { s += hits; evidence.add('body'); }
                }
                if (s > 0) {
                    a.score += s;
                    a.matched.push({ id: r.id, title: r.title, score: s, evidence: Array.from(evidence), created_at: r.created_at });
                }
            }
        }

        const experts = Array.from(authorMap.values()).map(a => ({
            author: a.author,
            role: a.role,
            article_count: a.article_count,
            total_tokens: a.total_tokens,
            top_tags: Array.from(a.tagMap.values())
                .sort((x, y) => y.article_count - x.article_count || y.token_score - x.token_score)
                .slice(0, topTagsLimit),
            active_pods: Array.from(a.podMap.values()).sort((x, y) => y.article_count - x.article_count),
            sample_articles: a.samples.map(s => ({ title: s.title, created_at: s.created_at, id: s.id }))
        })).sort((x, y) => y.article_count - x.article_count || y.total_tokens - x.total_tokens);

        const result = { topicKeyword: keyword || null, podId: podId || null, total_articles: rows.length, experts };

        if (terms.length) {
            result.matched_experts_ranking = Array.from(authorMap.values())
                .filter(a => a.score > 0)
                .sort((x, y) => y.score - x.score || y.matched.length - x.matched.length)
                .map((a, i) => ({
                    rank: i + 1,
                    author: a.author,
                    role: a.role,
                    match_score: a.score,
                    matched_article_count: a.matched.length,
                    matched_articles: a.matched.sort((x, y) => y.score - x.score).slice(0, 5),
                    top_tags: Array.from(a.tagMap.values()).sort((x, y) => y.article_count - x.article_count).slice(0, topTagsLimit)
                }));
        }

        const topics = Array.from(topicMap.values());
        result.organization_insights = {
            top_topics: topics
                .sort((x, y) => y.article_count - x.article_count || y.total_tokens - x.total_tokens)
                .slice(0, 10)
                .map(t => ({ topic: t.topic, article_count: t.article_count, author_count: t.authors.size, total_tokens: t.total_tokens })),
            single_expert_topics: topics
                .filter(t => t.authors.size === 1)
                .sort((x, y) => y.article_count - x.article_count || y.total_tokens - x.total_tokens)
                .slice(0, 30)
                .map(t => ({ topic: t.topic, sole_expert: Array.from(t.authors.keys())[0], article_count: t.article_count, total_tokens: t.total_tokens }))
        };
        return result;
    }

    return { getAiUsageByAuthorAndModel, analyzeKnowWho };
}

function createMcpServer(options = {}) {
    const analytics = buildKnowledgeAnalyticsService(options.db);
    const dbi = options.db || getDefaultDb();
    // ZTA fail-closed: Pod 境界が明示されない接続は共通(パブリック)Podのみ。ホスト(mcpClient)が _allowedPods を常時注入する
    const allowedPods = Array.isArray(options.allowedPods) ? options.allowedPods : [];
    const server = new Server({
        name: 'knowledge-base-mcp',
        version: '1.0.0'
    }, {
        capabilities: {
            tools: {}
        }
    });

    server.setRequestHandler(ListToolsRequestSchema, async () => {
        return {
            tools: [
                {
                    name: 'get_author_post_counts',
                    description: 'ナレッジベース（Knowledge Base）の記事投稿数を著者別（Author別）および期間別（月別 monthly / 四半期別 quarterly / 半期別 half-yearly / 年別 yearly）に集計します。Get the number of knowledge base posts grouped by author and time period.',
                    inputSchema: {
                        type: 'object',
                        properties: {
                            period: {
                                type: 'string',
                                enum: ['monthly', 'quarterly', 'half-yearly', 'yearly'],
                                description: 'The time period to group by (monthly, quarterly, half-yearly, yearly)'
                            }
                        },
                        required: ['period']
                    }
                },
                {
                    name: 'get_knowledge_token_counts',
                    description: 'ナレッジベース記事のトークン数（合計トークン・インプットトークン・アウトプットトークン）を記事別（article）、著者別（author）、または期間別（月別 monthly 等）に集計します。Get the token counts for knowledge base articles.',
                    inputSchema: {
                        type: 'object',
                        properties: {
                            groupBy: {
                                type: 'string',
                                enum: ['article', 'author', 'monthly', 'quarterly', 'half-yearly', 'yearly'],
                                description: 'How to group the token counts (article, author, monthly, quarterly, half-yearly, yearly)'
                            }
                        },
                        required: ['groupBy']
                    }
                },
                {
                    name: 'get_knowledge_token_crosstab',
                    description: 'ナレッジベース記事のインプットトークン（Input Tokens）とアウトプットトークン（Output Tokens）を、期間別（月別・四半期別・半期別・年別：行）× 著者別（Author別：列）でクロス集計（ピボットテーブル形式）して返します。「月別と著者別のインプットトークンとアウトプットトークンをクロス集計して表にして」といったリクエストには必ずこのツールを使用してください。',
                    inputSchema: {
                        type: 'object',
                        properties: {
                            period: {
                                type: 'string',
                                enum: ['monthly', 'quarterly', 'half-yearly', 'yearly'],
                                description: 'The time period for rows (monthly, quarterly, half-yearly, yearly)'
                            }
                        },
                        required: ['period']
                    }
                },
                {
                    name: 'get_ai_usage_by_author_and_model',
                    description: 'ナレッジベース記事のAI活用状況を「著者（Author）× AIモデル別」にクロス集計します（投稿数 post_count・インプット/アウトプット/合計トークン）。period（all/monthly/quarterly/half-yearly/yearly）で期間別に展開できます。「モデル別のトークン」「誰がどのAIモデルをどれだけ使ったか」「AI活用状況」「AI利用状況」といったリクエストには必ずこのツールを使用してください。',
                    inputSchema: {
                        type: 'object',
                        properties: {
                            period: {
                                type: 'string',
                                enum: ['all', 'monthly', 'quarterly', 'half-yearly', 'yearly'],
                                description: '期間区分。all=全期間合計。monthly等を指定すると期間別に展開（groupByPeriod=false の場合は現在の期間のみに絞り込み）'
                            },
                            groupByPeriod: {
                                type: 'boolean',
                                description: 'true で period 単位の行に展開。period が all 以外の場合の既定値は true'
                            }
                        }
                    }
                },
                {
                    name: 'analyze_know_who',
                    description: 'ナレッジ記事の内容・タグ・投稿実績から「誰がどの分野に詳しいか（Know-Who）」を分析します。各Authorの得意タグ・活動Pod・代表記事、topicKeyword指定時はキーワード関連度の専門家ランキング、全社の主要トピックTop10と属人化トピック（執筆者が1名のみ）を返します。「詳しい人」「専門家」「エキスパート」「Know-Who」「知見」を尋ねる場合に使用してください。',
                    inputSchema: {
                        type: 'object',
                        properties: {
                            topicKeyword: { type: 'string', description: '専門家を探したいトピック/キーワード（例: 契約, NPB, 生成AI）' },
                            podId: { type: 'string', description: '対象Podを限定する場合のPod ID（public で共通Podのみ）' },
                            topTagsLimit: { type: 'number', description: '各Authorの得意タグ表示件数（既定5）' }
                        }
                    }
                }
            ]
        };
    });

    function normalizePeriod(val, defaultVal = 'monthly') {
        if (!val || typeof val !== 'string') return defaultVal;
        const v = val.toLowerCase().trim();
        if (v === 'month' || v === 'monthly' || v === '月別' || v === '月次') return 'monthly';
        if (v === 'quarter' || v === 'quarterly' || v === '四半期' || v === '四半期別') return 'quarterly';
        if (v === 'half' || v === 'half-yearly' || v === 'half_yearly' || v === '半期' || v === '半期別') return 'half-yearly';
        if (v === 'year' || v === 'yearly' || v === 'annual' || v === '年別' || v === '年次') return 'yearly';
        if (v === 'article' || v === '記事' || v === '記事別') return 'article';
        if (v === 'author' || v === 'user' || v === '著者' || v === '著者別') return 'author';
        return defaultVal;
    }

    server.setRequestHandler(CallToolRequestSchema, async (request) => {
        const { name, arguments: rawArgs } = request.params;
        // rv-4: ユーザー／呼び出し元引数 _allowedPods は一切信頼せず破棄し、認証済みセッション由来の allowedPods のみ適用する（Pod 境界バイパス防止）
        const args = { ...(rawArgs || {}) };
        delete args._allowedPods;
        delete args._zta_context;
        const callAllowedPods = Array.isArray(allowedPods)
            ? allowedPods.filter(p => typeof p === 'string')
            : [];
        const pf = podFilterClause(callAllowedPods, 'k');

        if (name === 'get_author_post_counts') {
            const period = normalizePeriod(args?.period, 'monthly');
            let dateModifier = "strftime('%Y-%m', k.created_at)";
            if (period === 'yearly') dateModifier = "strftime('%Y', k.created_at)";
            else if (period === 'quarterly') dateModifier = "strftime('%Y-Q', k.created_at) || ((cast(strftime('%m', k.created_at) as integer) + 2) / 3)";
            else if (period === 'half-yearly') dateModifier = "strftime('%Y-H', k.created_at) || ((cast(strftime('%m', k.created_at) as integer) + 5) / 6)";

            return new Promise((resolve, reject) => {
                dbi.all(`
                    SELECT u.name as author, ${dateModifier} as period, COUNT(k.id) as post_count
                    FROM knowledge_articles k
                    LEFT JOIN users u ON k.author_id = u.id
                    WHERE 1=1${pf.sql}
                    GROUP BY u.name, period
                    ORDER BY period DESC, post_count DESC
                `, pf.params, (err, rows) => {
                    if (err) resolve({ content: [{ type: 'text', text: `Error: ${err.message}` }] });
                    else resolve({ content: [{ type: 'text', text: JSON.stringify(rows, null, 2) }] });
                });
            });
        }

        if (name === 'get_knowledge_token_counts') {
            const groupBy = normalizePeriod(args?.groupBy, 'article');
            
            let query = '';
            if (groupBy === 'article') {
                query = `SELECT k.id, k.title, u.name as author, k.token_count, k.input_tokens, k.output_tokens FROM knowledge_articles k LEFT JOIN users u ON k.author_id = u.id WHERE 1=1${pf.sql} ORDER BY k.token_count DESC`;
            } else if (groupBy === 'author') {
                query = `SELECT u.name as author, SUM(k.token_count) as total_tokens, SUM(k.input_tokens) as total_input_tokens, SUM(k.output_tokens) as total_output_tokens FROM knowledge_articles k LEFT JOIN users u ON k.author_id = u.id WHERE 1=1${pf.sql} GROUP BY u.name ORDER BY total_tokens DESC`;
            } else {
                let dateModifier = "strftime('%Y-%m', k.created_at)";
                if (groupBy === 'yearly') dateModifier = "strftime('%Y', k.created_at)";
                else if (groupBy === 'quarterly') dateModifier = "strftime('%Y-Q', k.created_at) || ((cast(strftime('%m', k.created_at) as integer) + 2) / 3)";
                else if (groupBy === 'half-yearly') dateModifier = "strftime('%Y-H', k.created_at) || ((cast(strftime('%m', k.created_at) as integer) + 5) / 6)";
                
                query = `SELECT ${dateModifier} as period, u.name as author, SUM(k.token_count) as total_tokens, SUM(k.input_tokens) as total_input_tokens, SUM(k.output_tokens) as total_output_tokens FROM knowledge_articles k LEFT JOIN users u ON k.author_id = u.id WHERE 1=1${pf.sql} GROUP BY period, u.name ORDER BY period DESC, total_tokens DESC`;
            }

            return new Promise((resolve, reject) => {
                dbi.all(query, pf.params, (err, rows) => {
                    if (err) resolve({ content: [{ type: 'text', text: `Error: ${err.message}` }] });
                    else resolve({ content: [{ type: 'text', text: JSON.stringify(rows, null, 2) }] });
                });
            });
        }

        if (name === 'get_knowledge_token_crosstab') {
            const period = normalizePeriod(args?.period, 'monthly');
            
            let dateModifier = "strftime('%Y-%m', k.created_at)";
            if (period === 'yearly') dateModifier = "strftime('%Y', k.created_at)";
            else if (period === 'quarterly') dateModifier = "strftime('%Y-Q', k.created_at) || ((cast(strftime('%m', k.created_at) as integer) + 2) / 3)";
            else if (period === 'half-yearly') dateModifier = "strftime('%Y-H', k.created_at) || ((cast(strftime('%m', k.created_at) as integer) + 5) / 6)";

            const query = `
                SELECT 
                    ${dateModifier} as period, 
                    u.name as author, 
                    SUM(k.input_tokens) as input_tokens,
                    SUM(k.output_tokens) as output_tokens
                FROM knowledge_articles k 
                LEFT JOIN users u ON k.author_id = u.id 
                WHERE 1=1${pf.sql}
                GROUP BY period, u.name 
                ORDER BY period ASC
            `;

            return new Promise((resolve, reject) => {
                dbi.all(query, pf.params, (err, rows) => {
                    if (err) {
                        resolve({ content: [{ type: 'text', text: `Error: ${err.message}` }] });
                        return;
                    }
                    
                    const authorsSet = new Set();
                    const periodsMap = new Map();

                    rows.forEach(row => {
                        const author = row.author || 'Unknown';
                        authorsSet.add(author);
                        if (!periodsMap.has(row.period)) {
                            periodsMap.set(row.period, {});
                        }
                        periodsMap.get(row.period)[author] = {
                            input: row.input_tokens || 0,
                            output: row.output_tokens || 0
                        };
                    });

                    const authors = Array.from(authorsSet).sort();
                    
                    const columns = ['Period'];
                    authors.forEach(author => {
                        columns.push(`${author} (Input)`);
                        columns.push(`${author} (Output)`);
                    });
                    
                    const structuredData = {
                        instruction: "You MUST output exactly ONE markdown table. The table should represent a cross-tabulation where the rows are periods and the columns are the Input and Output tokens for each author. Use the exact columns provided. Show zeros for missing data.",
                        columns: columns,
                        table_data: []
                    };

                    const sortedPeriods = Array.from(periodsMap.keys()).sort();
                    sortedPeriods.forEach(period => {
                        const row = { Period: period };
                        
                        authors.forEach(author => {
                            const data = periodsMap.get(period)[author] || { input: 0, output: 0 };
                            row[`${author} (Input)`] = data.input;
                            row[`${author} (Output)`] = data.output;
                        });
                        
                        structuredData.table_data.push(row);
                    });

                    resolve({ content: [{ type: 'text', text: JSON.stringify(structuredData, null, 2) }] });
                });
            });
        }

        if (name === 'get_ai_usage_by_author_and_model') {
            try {
                const data = await analytics.getAiUsageByAuthorAndModel(args || {}, { allowedPods: callAllowedPods });
                return { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }] };
            } catch (e) {
                return { content: [{ type: 'text', text: `Error: ${e.message}` }], isError: true };
            }
        }

        if (name === 'analyze_know_who') {
            try {
                const data = await analytics.analyzeKnowWho(args || {}, { allowedPods: callAllowedPods });
                return { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }] };
            } catch (e) {
                return { content: [{ type: 'text', text: `Error: ${e.message}` }], isError: true };
            }
        }

        throw new Error(`Unknown tool: ${name}`);
    });

    return server;
}

let transports = new Map();

router.get('/sse', verifyZtaMcpAuth, async (req, res) => {
    try {
        const claims = req.ztaClaims || null;
        // rv-4: 認証済み JWT クレーム由来の allowed_pods のみをセッションへバインド（未指定時は fail-closed で共通 Pod のみ）
        const sessionAllowedPods = Array.isArray(claims?.allowed_pods)
            ? claims.allowed_pods.filter((p) => typeof p === 'string')
            : [];
        const server = createMcpServer({ allowedPods: sessionAllowedPods });
        const transport = new SSEServerTransport('/api/mcp/knowledge/message', res);
        const sessionId = transport.sessionId;

        transports.set(sessionId, transport);
        authedSessions.set(sessionId, { claims, exp: claims && claims.exp ? claims.exp * 1000 : null });

        // Connect transport to server
        await server.connect(transport);

        req.on('close', () => {
            transports.delete(sessionId);
            authedSessions.delete(sessionId);
            console.log(`SSE connection closed for session: ${sessionId}`);
        });
    } catch (e) {
        console.error("Failed to connect MCP server:", e);
        if (!res.headersSent) res.status(500).send("Failed to start SSE");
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

module.exports = { router, buildKnowledgeAnalyticsService, extractModelNameFromContent, verifyZtaMcpAuth, resolveModelName };
