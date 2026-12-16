/**
 * MariaDB Auxiliary Data Mart Client (ea_datamart)
 * ZTA Least-Privilege Connection Layer:
 *   - AI Draft Mode (default for MCP): uses DATAMART_AI_USER (SELECT + INSERT draft only)
 *   - Admin Mode (for approved / update operations): uses DATAMART_ADMIN_USER
 */

let mysql = null;
function getMysql() {
    if (!mysql) {
        mysql = require('mysql2/promise');
    }
    return mysql;
}

let aiPool = null;
let adminPool = null;

function getBaseConfig() {
    return {
        host: process.env.DATAMART_DB_HOST || process.env.MARIADB_HOST || 'host.docker.internal',
        port: Number(process.env.DATAMART_DB_PORT || process.env.MARIADB_PORT || 3306),
        database: process.env.DATAMART_DB_NAME || 'ea_datamart',
        waitForConnections: true,
        connectionLimit: 5,
        queueLimit: 0,
        connectTimeout: 8000,
        charset: 'utf8mb4'
    };
}

function getAiPool() {
    if (!aiPool) {
        const m = getMysql();
        const cfg = getBaseConfig();
        aiPool = m.createPool({
            ...cfg,
            user: process.env.DATAMART_AI_USER || 'datamart_ai',
            password: process.env.DATAMART_AI_PASSWORD || 'datamart_ai_pw'
        });
    }
    return aiPool;
}

function getAdminPool() {
    if (!adminPool) {
        const m = getMysql();
        const cfg = getBaseConfig();
        adminPool = m.createPool({
            ...cfg,
            user: process.env.DATAMART_ADMIN_USER || 'datamart_admin',
            password: process.env.DATAMART_ADMIN_PASSWORD || 'datamart_admin_pw'
        });
    }
    return adminPool;
}

function safeParseJson(str, fallback = null) {
    if (str === null || str === undefined) return fallback;
    if (typeof str === 'object') return str;
    try {
        return JSON.parse(str);
    } catch {
        return fallback;
    }
}

async function listDatasets() {
    const pool = getAiPool();
    const [rows] = await pool.query(
        `SELECT d.dataset_key, d.display_name, d.domain, d.description, d.refresh_cron, d.refresh_enabled, d.last_synced_at,
                SUM(CASE WHEN r.status = 'approved' THEN 1 ELSE 0 END) AS approved_count,
                SUM(CASE WHEN r.status = 'draft' THEN 1 ELSE 0 END) AS draft_count
         FROM external_datasets d
         LEFT JOIN external_records r ON d.dataset_key = r.dataset_key
         GROUP BY d.dataset_key
         ORDER BY d.dataset_key ASC`
    );
    return rows.map(r => ({
        ...r,
        approved_count: Number(r.approved_count || 0),
        draft_count: Number(r.draft_count || 0)
    }));
}

async function queryRecords({ dataset_key, team_or_org, effective_season, status = 'approved', limit = 50 } = {}) {
    const pool = getAiPool();
    const where = [];
    const params = [];
    if (dataset_key) {
        where.push('dataset_key = ?');
        params.push(dataset_key);
    }
    if (team_or_org) {
        where.push('team_or_org = ?');
        params.push(team_or_org);
    }
    if (effective_season) {
        where.push('effective_season = ?');
        params.push(String(effective_season));
    }
    if (status && status !== 'all') {
        where.push('status = ?');
        params.push(status);
    }
    const safeLimit = Math.min(Math.max(Number(limit) || 50, 1), 200);
    const sql = `SELECT id, dataset_key, entity_key, team_or_org, effective_season, payload_json, source_url, fetched_at, status, approved_by, approved_at, notes
                 FROM external_records
                 ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
                 ORDER BY fetched_at DESC, id DESC
                 LIMIT ${safeLimit}`;
    const [rows] = await pool.query(sql, params);
    return rows.map(r => ({
        ...r,
        payload: safeParseJson(r.payload_json, {})
    }));
}

/**
 * ZTA-Enforced AI Draft INSERT:
 * Always forces status='draft' regardless of caller input.
 */
async function insertDraftRecord({ dataset_key, entity_key, team_or_org = null, effective_season = '2027', payload, source_url = null, notes = null }) {
    if (!dataset_key || !entity_key || !payload) {
        throw new Error('dataset_key, entity_key, and payload are required');
    }
    const pool = getAiPool();
    const payloadStr = typeof payload === 'string' ? payload : JSON.stringify(payload);
    const [result] = await pool.query(
        `INSERT INTO external_records (dataset_key, entity_key, team_or_org, effective_season, payload_json, source_url, fetched_at, status, notes)
         VALUES (?, ?, ?, ?, ?, ?, NOW(), 'draft', ?)`,
        [dataset_key, entity_key, team_or_org, String(effective_season), payloadStr, source_url, notes]
    );
    return {
        id: result.insertId,
        dataset_key,
        entity_key,
        team_or_org,
        effective_season: String(effective_season),
        status: 'draft',
        source_url
    };
}

async function listCorporateInsights({ domain = null, status = 'verified' } = {}) {
    const pool = getAiPool();
    const where = [];
    const params = [];
    if (domain) {
        where.push('domain = ?');
        params.push(domain);
    }
    if (status && status !== 'all') {
        where.push('status = ?');
        params.push(status);
    }
    const sql = `SELECT id, domain, insight_key, title, rule_type, description, parameters_json, preconditions_json, owner_department, confidence, status, supersedes_id, evidence_urls_json, created_by, approved_by, updated_at
                 FROM corporate_insights
                 ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
                 ORDER BY updated_at DESC, id DESC`;
    const [rows] = await pool.query(sql, params);
    return rows.map(r => ({
        ...r,
        parameters: safeParseJson(r.parameters_json, {}),
        preconditions: safeParseJson(r.preconditions_json, {}),
        evidence_urls: safeParseJson(r.evidence_urls_json, [])
    }));
}

async function insertDraftInsight({ domain = 'npb_2027', insight_key, title, rule_type = 'business_assumption', description = '', parameters = {}, preconditions = null, owner_department = 'analytics', confidence = 0.7, supersedes_id = null, evidence_urls = [], created_by = 'ai-agent' }) {
    if (!insight_key || !title) {
        throw new Error('insight_key and title are required');
    }
    const pool = getAiPool();
    const [result] = await pool.query(
        `INSERT INTO corporate_insights (domain, insight_key, title, rule_type, description, parameters_json, preconditions_json, owner_department, confidence, status, supersedes_id, evidence_urls_json, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?, ?)`,
        [
            domain,
            insight_key,
            title,
            rule_type,
            description,
            JSON.stringify(parameters || {}),
            preconditions ? JSON.stringify(preconditions) : null,
            owner_department,
            Number(confidence) || 0.7,
            supersedes_id ? Number(supersedes_id) : null,
            JSON.stringify(Array.isArray(evidence_urls) ? evidence_urls : []),
            created_by
        ]
    );
    return {
        id: result.insertId,
        domain,
        insight_key,
        title,
        status: 'draft'
    };
}

module.exports = {
    getAiPool,
    getAdminPool,
    listDatasets,
    queryRecords,
    insertDraftRecord,
    listCorporateInsights,
    insertDraftInsight
};
