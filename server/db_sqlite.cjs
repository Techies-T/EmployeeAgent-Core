const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const DEFAULT_TENANT_ID = '00000000-0000-4000-8000-000000000001';
const DEFAULT_WORKSPACE_ID = '00000000-0000-4000-8000-000000000101';

const dataDir = path.resolve(__dirname, '../data');
const dbPath = process.env.SQLITE_DB_PATH
    ? process.env.SQLITE_DB_PATH
    : (fs.existsSync(dataDir)
        ? path.join(dataDir, 'database.sqlite')
        : path.resolve(__dirname, 'database.sqlite'));

let resolveReady;
const readyPromise = new Promise((resolve) => {
    resolveReady = resolve;
});

const db = new sqlite3.Database(dbPath, (err) => {
    if (err) {
        console.error('Error opening database', err.message);
        resolveReady(false);
    } else {
        console.log('Connected to the SQLite database.');
        // Use DELETE journal mode so single-file Docker bind mounts (database.sqlite) persist every write directly to the host file without losing data in ephemeral container -wal files
        db.serialize(() => {
            if (dbPath !== ':memory:') {
                db.run("PRAGMA wal_checkpoint(TRUNCATE);", () => {});
                db.run("PRAGMA journal_mode = DELETE;", () => {});
                db.run("PRAGMA synchronous = FULL;", () => {});
            }
        });
        initDb();
    }
});

db.dbType = 'sqlite';
db.DEFAULT_TENANT_ID = DEFAULT_TENANT_ID;
db.DEFAULT_WORKSPACE_ID = DEFAULT_WORKSPACE_ID;
db.ready = readyPromise;

// Serialized transaction queue so concurrent SQLite transactions never collide
let sqliteTxChain = Promise.resolve();

function normalizeSqliteSql(sql) {
    // Allow PostgreSQL-style $1, $2 placeholders to work seamlessly in SQLite as ?
    return String(sql).replace(/\$\d+/g, '?');
}

function createSqliteTxClient(poolRole = 'ea_app_role', rlsContext = {}) {
    return {
        dbType: 'sqlite',
        poolRole,
        rlsContext,
        get(sql, params = []) {
            return new Promise((resolve, reject) => {
                db.get(normalizeSqliteSql(sql), params, (err, row) => {
                    if (err) reject(err);
                    else resolve(row || null);
                });
            });
        },
        all(sql, params = []) {
            return new Promise((resolve, reject) => {
                db.all(normalizeSqliteSql(sql), params, (err, rows) => {
                    if (err) reject(err);
                    else resolve(rows || []);
                });
            });
        },
        run(sql, params = []) {
            return new Promise((resolve, reject) => {
                db.run(normalizeSqliteSql(sql), params, function (err) {
                    if (err) reject(err);
                    else resolve({ lastID: this.lastID || 0, changes: this.changes || 0, rows: [] });
                });
            });
        },
        async query(sql, params = []) {
            const trimmed = String(sql).trim();
            if (/^(SELECT|PRAGMA|WITH)\b/i.test(trimmed) || /\bRETURNING\b/i.test(trimmed)) {
                const rows = await this.all(sql, params);
                return { rows, rowCount: rows.length };
            }
            const res = await this.run(sql, params);
            return { rows: [], rowCount: res.changes, lastID: res.lastID };
        }
    };
}

db.withRlsTransaction = function (poolRole, ctx, fn) {
    if (typeof ctx === 'function') {
        fn = ctx;
        ctx = {};
    }
    const task = async () => {
        const tx = createSqliteTxClient(poolRole || 'ea_app_role', ctx || {});
        await tx.run('BEGIN IMMEDIATE TRANSACTION');
        try {
            const result = await fn(tx);
            await tx.run('COMMIT');
            return result;
        } catch (err) {
            try {
                await tx.run('ROLLBACK');
            } catch (_) {}
            throw err;
        }
    };
    const next = sqliteTxChain.then(task, task);
    sqliteTxChain = next.catch(() => {});
    return next;
};

db.withTransaction = function (fn) {
    return db.withRlsTransaction('ea_app_role', {}, fn);
};

/**
 * 本文中の「**対象モデル:** ...」からモデル名を正規化抽出（routes/knowledgeMcp.cjs の extractModelNameFromContent と同一ロジック）。
 * 例: 'スキップ (Task1) / models/gemini-2.5-pro (Task2)' -> 'gemini-2.5-pro'。該当なしは 'manual'。
 */
function extractModelNameFromContent(content) {
    if (!content || typeof content !== 'string') return 'manual';
    const m = content.match(/(?:🤖\s*)?\*\*対象モデル:\*\*\s*([^\r\n]+)/);
    if (!m) return 'manual';
    const skip = /^(?:スキップ|skip|skipped|none|n\/a|na|なし|無し|未指定|不明|unknown|-|ー|—)$/i;
    const segments = m[1].split(/\s+\/\s+|\s*[,、，;；]\s*|\s+\+\s+|\s*&\s*/);
    for (let seg of segments) {
        seg = seg.replace(/[（(][^）)]*[）)]/g, ' ').replace(/[`*_]/g, '').trim();
        if (!seg) continue;
        const tail = seg.split('/').pop().trim();
        if (!tail || skip.test(tail) || skip.test(seg)) continue;
        const firstToken = tail.split(/\s+/)[0];
        if (!firstToken || skip.test(firstToken)) continue;
        return firstToken.toLowerCase();
    }
    return 'manual';
}

function backfillKnowledgeModelNames() {
    db.all("SELECT id, content FROM knowledge_articles WHERE model_name IS NULL OR model_name = ''", [], (err, rows) => {
        if (err || !rows || rows.length === 0) return;
        db.serialize(() => {
            db.run("BEGIN TRANSACTION");
            const stmt = db.prepare("UPDATE knowledge_articles SET model_name = ? WHERE id = ?");
            rows.forEach(r => stmt.run([extractModelNameFromContent(r.content), r.id]));
            stmt.finalize();
            db.run("COMMIT", (e) => {
                if (e) console.error('[DB] knowledge_articles model_name backfill failed:', e.message);
                else console.log(`[DB] Backfilled model_name for ${rows.length} knowledge articles.`);
            });
        });
    });
}

function initDb() {
    db.serialize(() => {
        db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    google_id TEXT UNIQUE,
    email TEXT,
    name TEXT,
    avatar_url TEXT,
    access_token TEXT,
    refresh_token TEXT,
    last_deep_research_at DATETIME,
    deep_research_date TEXT,
    deep_research_count INTEGER DEFAULT 0,
    role TEXT DEFAULT 'user',
    deep_research_enabled INTEGER DEFAULT 0,
    token_expiry INTEGER,
    current_room TEXT DEFAULT 'open-space',
    status_text TEXT DEFAULT 'Active',
    is_remote INTEGER DEFAULT 0,
    assistant_work_start TEXT DEFAULT '09:00',
    assistant_work_end TEXT DEFAULT '17:30',
    assistant_break_start TEXT DEFAULT '12:00',
    assistant_break_end TEXT DEFAULT '13:00',
    assistant_meeting_buffer INTEGER DEFAULT 30,
    assistant_prompt TEXT,
    native_language TEXT DEFAULT 'ja',
    last_active_at TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

    // Migration for existing table
    db.run("ALTER TABLE users ADD COLUMN access_token TEXT", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN refresh_token TEXT", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN last_deep_research_at DATETIME", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN deep_research_date TEXT", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN deep_research_count INTEGER DEFAULT 0", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN deep_research_enabled INTEGER DEFAULT 0", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN token_expiry INTEGER", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN current_room TEXT DEFAULT 'open-space'", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN status_text TEXT DEFAULT 'Active'", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN is_remote INTEGER DEFAULT 0", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN assistant_work_start TEXT DEFAULT '09:00'", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN assistant_work_end TEXT DEFAULT '17:30'", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN assistant_meeting_buffer INTEGER DEFAULT 30", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN assistant_break_start TEXT DEFAULT '12:00'", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN assistant_break_end TEXT DEFAULT '13:00'", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN assistant_prompt TEXT", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN native_language TEXT DEFAULT 'ja'", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN last_active_at TEXT", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE users ADD COLUMN user_uuid TEXT", () => {});
    db.run(`ALTER TABLE users ADD COLUMN tenant_id TEXT DEFAULT '${DEFAULT_TENANT_ID}'`, () => {});
    db.run("ALTER TABLE users ADD COLUMN status TEXT DEFAULT 'ACTIVE'", () => {});
    db.run("ALTER TABLE users ADD COLUMN permission_boundary TEXT DEFAULT 'standard-user-boundary'", () => {});
    db.run("ALTER TABLE users ADD COLUMN is_standing_admin INTEGER DEFAULT 0", () => {});

    // Backfill user_uuid & tenant_id for existing SQLite users
    db.all("SELECT id FROM users WHERE user_uuid IS NULL OR user_uuid = ''", [], (err, rows) => {
        if (!err && Array.isArray(rows)) {
            rows.forEach((r) => {
                db.run("UPDATE users SET user_uuid = ?, tenant_id = COALESCE(tenant_id, ?) WHERE id = ?",
                    [crypto.randomUUID(), DEFAULT_TENANT_ID, r.id], () => {});
            });
        }
    });

    // ZTA Tenants & Workspaces
    db.run(`CREATE TABLE IF NOT EXISTS tenants (
        tenant_id TEXT PRIMARY KEY,
        slug TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        operation_mode TEXT NOT NULL DEFAULT 'solo' CHECK (operation_mode IN ('solo', 'enterprise_strict')),
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    db.run(
        `INSERT OR IGNORE INTO tenants (tenant_id, slug, name, operation_mode) VALUES (?, 'default', 'Default Tenant', 'solo')`,
        [DEFAULT_TENANT_ID]
    );

    db.run(`CREATE TABLE IF NOT EXISTS workspaces (
        workspace_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        slug TEXT NOT NULL,
        name TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        UNIQUE (tenant_id, slug)
    )`);
    db.run(
        `INSERT OR IGNORE INTO workspaces (workspace_id, tenant_id, slug, name) VALUES (?, ?, 'default', 'Default Workspace')`,
        [DEFAULT_WORKSPACE_ID, DEFAULT_TENANT_ID]
    );

    db.run(`CREATE TABLE IF NOT EXISTS user_passkeys (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        passkey_id TEXT UNIQUE,
        tenant_id TEXT DEFAULT '${DEFAULT_TENANT_ID}',
        user_id TEXT NOT NULL,
        credential_id TEXT UNIQUE,
        credential_id_hash TEXT,
        public_key TEXT,
        public_key_cose TEXT,
        algorithm INTEGER DEFAULT -7,
        cose_alg INTEGER DEFAULT -7,
        sign_count INTEGER DEFAULT 0,
        public_key_alg INTEGER DEFAULT -7,
        counter INTEGER DEFAULT 0,
        aaguid TEXT DEFAULT '00000000-0000-0000-0000-000000000000',
        transports TEXT DEFAULT '[]',
        backup_eligible INTEGER DEFAULT 0,
        backup_state INTEGER DEFAULT 0,
        attestation_format TEXT DEFAULT 'none',
        attestation_verified INTEGER DEFAULT 0,
        device_name TEXT,
        device_label TEXT DEFAULT 'Passkey',
        os_info TEXT DEFAULT 'unknown',
        is_breakglass_key INTEGER DEFAULT 0,
        status TEXT DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'LOCKED', 'REVOKED', 'FROZEN_CLONE_SUSPECTED')),
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        last_used_at DATETIME,
        last_used_ip TEXT,
        dormant_notified_at DATETIME,
        frozen_at DATETIME,
        revoked_at DATETIME,
        revoked_by TEXT,
        revoke_reason TEXT
    )`);
    db.run("ALTER TABLE user_passkeys ADD COLUMN credential_id TEXT", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN algorithm INTEGER DEFAULT -7", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN sign_count INTEGER DEFAULT 0", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN passkey_id TEXT", () => {});
    db.run(`ALTER TABLE user_passkeys ADD COLUMN tenant_id TEXT DEFAULT '${DEFAULT_TENANT_ID}'`, () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN credential_id_hash TEXT", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN public_key_cose TEXT", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN cose_alg INTEGER DEFAULT -7", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN aaguid TEXT DEFAULT '00000000-0000-0000-0000-000000000000'", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN backup_eligible INTEGER DEFAULT 0", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN backup_state INTEGER DEFAULT 0", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN attestation_format TEXT DEFAULT 'none'", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN attestation_verified INTEGER DEFAULT 0", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN device_label TEXT DEFAULT 'Passkey'", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN os_info TEXT DEFAULT 'unknown'", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN is_breakglass_key INTEGER DEFAULT 0", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN status TEXT DEFAULT 'ACTIVE'", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN last_used_ip TEXT", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN dormant_notified_at DATETIME", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN frozen_at DATETIME", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN revoked_at DATETIME", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN revoked_by TEXT", () => {});
    db.run("ALTER TABLE user_passkeys ADD COLUMN revoke_reason TEXT", () => {});

    // Migrate legacy v1.x passkey records (SPKI format / missing passkey_id & credential_id_hash)
    // so Ops & users receive clear re-enrollment guidance instead of opaque 401 failures
    db.all(
        `SELECT p.id, p.user_id, p.credential_id, p.device_name, p.device_label, u.user_uuid
           FROM user_passkeys p
           LEFT JOIN users u ON CAST(u.id AS TEXT) = CAST(p.user_id AS TEXT)
          WHERE p.passkey_id IS NULL OR p.credential_id_hash IS NULL`,
        [],
        (err, legacyRows) => {
            if (err || !Array.isArray(legacyRows) || legacyRows.length === 0) return;
            const nowIso = new Date().toISOString();
            legacyRows.forEach((row) => {
                if (!row.credential_id) return;
                let credHash = null;
                try {
                    const rawBuf = Buffer.from(String(row.credential_id), 'base64url');
                    credHash = crypto.createHash('sha256').update(rawBuf).digest('hex');
                } catch (_) {
                    return;
                }
                const newPasskeyId = crypto.randomUUID();
                const resolvedUserId = row.user_uuid || String(row.user_id);
                const baseLabel = (row.device_name && String(row.device_name).trim())
                    || (row.device_label && String(row.device_label).trim())
                    || 'Legacy v1.x Passkey';
                const resolvedLabel = baseLabel.includes('v1.x')
                    ? baseLabel
                    : `${baseLabel} (v1.x 旧形式・要再登録)`;
                db.run(
                    `UPDATE user_passkeys
                        SET passkey_id = COALESCE(passkey_id, ?),
                            tenant_id = COALESCE(tenant_id, ?),
                            user_id = ?,
                            credential_id_hash = COALESCE(credential_id_hash, ?),
                            device_label = ?,
                            status = 'REVOKED',
                            revoked_at = COALESCE(revoked_at, ?),
                            revoke_reason = COALESCE(revoke_reason, 'LEGACY_V1_MIGRATION_REENROLL_REQUIRED')
                      WHERE id = ?`,
                    [newPasskeyId, DEFAULT_TENANT_ID, resolvedUserId, credHash, resolvedLabel, nowIso, row.id],
                    () => {}
                );
            });
            console.log(`[DB Migration] Marked ${legacyRows.length} legacy v1.x passkey record(s) as REVOKED (LEGACY_V1_MIGRATION_REENROLL_REQUIRED).`);
        }
    );

    db.run(`CREATE TABLE IF NOT EXISTS deep_research_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        query_text TEXT,
        status TEXT,
        result_link TEXT,
        pod_id TEXT,
        selected_article_ids TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS deep_research_workflows (
        id TEXT PRIMARY KEY,
        user_id INTEGER,
        query_text TEXT,
        pipeline_type TEXT,
        status TEXT,
        plan_text TEXT,
        report_text TEXT,
        generated_payload TEXT,
        total_input_tokens INTEGER DEFAULT 0,
        total_output_tokens INTEGER DEFAULT 0,
        pod_id TEXT,
        workflow_definition_id TEXT,
        selected_article_ids TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS invitations (
        email TEXT PRIMARY KEY,
        invited_by INTEGER,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS deep_research_workflow_definitions (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        research_model TEXT,
        research_prompt TEXT,
        output_type TEXT,
        output_model TEXT,
        output_prompt TEXT,
        folder_id TEXT,
        pod_id TEXT,
        reference_knowledge INTEGER DEFAULT 0,
        reference_pod_id TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS published_reports (
        id TEXT PRIMARY KEY,
        title TEXT,
        content TEXT,
        mime_type TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
  )`);

    db.run(`CREATE TABLE IF NOT EXISTS rag_files (
    drive_file_id TEXT PRIMARY KEY,
    gemini_file_uri TEXT,
    folder_id TEXT,
    file_name TEXT,
    mime_type TEXT,
    last_synced_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    file_hash TEXT
  )`);

    db.run(`CREATE TABLE IF NOT EXISTS rag_queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    query_text TEXT UNIQUE,
    usage_count INTEGER DEFAULT 1,
    last_used_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);


    // Migration for rag_files
    db.run("ALTER TABLE rag_files ADD COLUMN mime_type TEXT", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE rag_files ADD COLUMN folder_id TEXT", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE rag_files ADD COLUMN file_name TEXT", (err) => {
        // Ignore error if column exists
    });

    // User Preferences (Window State & Personal Chat Presets)
    db.run(`CREATE TABLE IF NOT EXISTS user_preferences (
        user_id INTEGER PRIMARY KEY,
        window_state TEXT,
        chat_presets TEXT,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    db.run("ALTER TABLE user_preferences ADD COLUMN chat_presets TEXT", () => {});

    // Memos (Stickies)
    db.run(`CREATE TABLE IF NOT EXISTS memos (
        id TEXT PRIMARY KEY,
        user_id INTEGER,
        content TEXT,
        color TEXT,
        x INTEGER,
        y INTEGER,
        width INTEGER,
        height INTEGER,
        z_index INTEGER,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Knowledge Base Articles
    db.run(`CREATE TABLE IF NOT EXISTS knowledge_articles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        content TEXT,
        tags TEXT,
        author_id INTEGER,
        token_count INTEGER DEFAULT 0,
        input_tokens INTEGER DEFAULT 0,
        output_tokens INTEGER DEFAULT 0,
        pod_id TEXT,
        model_name TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(author_id) REFERENCES users(id)
    )`);

    // Migration for knowledge_articles token_count
    db.run("ALTER TABLE knowledge_articles ADD COLUMN token_count INTEGER DEFAULT 0", (err) => {
        // Ignore error if column exists
    });

    db.run("ALTER TABLE deep_research_workflows ADD COLUMN workflow_definition_id TEXT", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE knowledge_articles ADD COLUMN input_tokens INTEGER DEFAULT 0", (err) => {
        // Ignore error if column exists
        db.run(`UPDATE knowledge_articles SET input_tokens = CAST(token_count * 0.2 AS INTEGER), output_tokens = CAST(token_count * 0.8 AS INTEGER) WHERE input_tokens = 0 AND output_tokens = 0 AND token_count > 0;`);
    });
    db.run("ALTER TABLE knowledge_articles ADD COLUMN output_tokens INTEGER DEFAULT 0", (err) => {
        // Ignore error if column exists
    });

    // Migration: knowledge_articles.model_name (Author x モデル別集計用) ＋ 既存記事の自動バックフィル
    db.run("ALTER TABLE knowledge_articles ADD COLUMN model_name TEXT", (err) => {
        // Ignore error if column exists
        backfillKnowledgeModelNames();
    });

    // External Skills
    db.run(`CREATE TABLE IF NOT EXISTS skills (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        icon_url TEXT,
        entrypoint_url TEXT NOT NULL,
        manifest_url TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    // MCP Servers (Multiple)
    db.run(`CREATE TABLE IF NOT EXISTS mcp_servers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        endpoint_url TEXT NOT NULL,
        token_url TEXT,
        client_id TEXT,
        client_secret TEXT,
        connection_mode TEXT DEFAULT 'zta_gateway',
        domain_key TEXT DEFAULT '',
        workspace_id TEXT DEFAULT '00000000-0000-4000-8000-000000000101',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    db.run("ALTER TABLE mcp_servers ADD COLUMN connection_mode TEXT DEFAULT 'zta_gateway'", () => {});
    db.run("ALTER TABLE mcp_servers ADD COLUMN workspace_id TEXT DEFAULT '00000000-0000-4000-8000-000000000101'", () => {});
    db.run("ALTER TABLE mcp_servers ADD COLUMN domain_key TEXT DEFAULT ''", () => {});
    db.run("UPDATE mcp_servers SET endpoint_url = REPLACE(endpoint_url, 'https://localhost', 'http://localhost'), token_url = REPLACE(token_url, 'https://localhost', 'http://localhost') WHERE endpoint_url LIKE 'https://localhost%'");

    // MCP Tasks (SEP-2663 Async Stateless Tasks)
    db.run(`CREATE TABLE IF NOT EXISTS mcp_tasks (
        id TEXT PRIMARY KEY,
        user_id INTEGER,
        server_id TEXT,
        prompt TEXT,
        status TEXT NOT NULL,
        progress_message TEXT,
        current_turn INTEGER DEFAULT 0,
        result TEXT,
        error TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS pods (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS dm_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender_id INTEGER NOT NULL,
        receiver_id INTEGER NOT NULL,
        sender_type TEXT DEFAULT 'user',
        text TEXT NOT NULL,
        is_read INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Add is_read column to existing dm_messages for migration
    db.run("ALTER TABLE dm_messages ADD COLUMN is_read INTEGER DEFAULT 0", (err) => {
        // Ignore error if column exists
    });

    // Add pod_id column to existing tables for logical separation
    db.run("ALTER TABLE knowledge_articles ADD COLUMN pod_id TEXT", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE deep_research_workflow_definitions ADD COLUMN pod_id TEXT", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE deep_research_workflows ADD COLUMN pod_id TEXT", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE deep_research_history ADD COLUMN pod_id TEXT", (err) => {
        // Ignore error if column exists
    });

    db.run("ALTER TABLE deep_research_workflow_definitions ADD COLUMN reference_knowledge INTEGER DEFAULT 0", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE deep_research_workflow_definitions ADD COLUMN reference_pod_id TEXT", (err) => {
        // Ignore error if column exists
    });

    db.run("ALTER TABLE deep_research_workflows ADD COLUMN selected_article_ids TEXT", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE deep_research_history ADD COLUMN selected_article_ids TEXT", (err) => {
        // Ignore error if column exists
    });
    db.run("ALTER TABLE rag_files ADD COLUMN local_cache_path TEXT", (err) => {
        // Ignore error if column exists
    });

    // ========================================================================
    // ZTA Chapter 5 (IAM / Change Role / JIT / PDP) + Chapter 6 (Audit WORM) +
    // Chapter 7 (Passkey / Sessions / Recovery) Equivalent SQLite Schema & Triggers
    // ========================================================================

    // Chapter 7: Passkey & Session Tables
    db.run(`CREATE TABLE IF NOT EXISTS tenant_passkey_policies (
        tenant_id TEXT PRIMARY KEY,
        enforce_passkey_login INTEGER NOT NULL DEFAULT 0,
        enforce_passkey_reauth INTEGER NOT NULL DEFAULT 0,
        allowed_auth_methods TEXT NOT NULL DEFAULT '["webauthn_passkey","totp_mfa","password_fallback"]',
        require_device_bound_control_roles INTEGER NOT NULL DEFAULT 1,
        require_device_bound_all INTEGER NOT NULL DEFAULT 0,
        reauth_ttl_seconds INTEGER NOT NULL DEFAULT 60 CHECK (reauth_ttl_seconds BETWEEN 60 AND 120),
        challenge_ttl_seconds INTEGER NOT NULL DEFAULT 180 CHECK (challenge_ttl_seconds BETWEEN 120 AND 300),
        dormant_revoke_days INTEGER NOT NULL DEFAULT 90 CHECK (dormant_revoke_days BETWEEN 30 AND 365),
        dormant_notify_before_days INTEGER NOT NULL DEFAULT 14 CHECK (dormant_notify_before_days BETWEEN 1 AND 30 AND dormant_notify_before_days < dormant_revoke_days),
        recovery_cooldown_minutes INTEGER NOT NULL DEFAULT 15 CHECK (recovery_cooldown_minutes BETWEEN 0 AND 1440),
        enforce_aaguid_allowlist INTEGER NOT NULL DEFAULT 0,
        allowed_aaguids TEXT NOT NULL DEFAULT '[]',
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_by TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000'
    )`);
    db.run(
        `INSERT OR IGNORE INTO tenant_passkey_policies (tenant_id, updated_by) VALUES (?, '00000000-0000-0000-0000-000000000000')`,
        [DEFAULT_TENANT_ID]
    );

    db.run(`CREATE TABLE IF NOT EXISTS webauthn_challenges (
        challenge_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        workspace_id TEXT NULL,
        actor_id TEXT NULL,
        preauth_session_hash TEXT NULL,
        ceremony_type TEXT NOT NULL CHECK (ceremony_type IN ('registration', 'authentication', 'reauth')),
        challenge TEXT NOT NULL,
        intent TEXT NULL,
        target_role_or_lease_id TEXT NULL,
        grantee_user_id TEXT NULL,
        context_nonce TEXT NULL,
        required_device_bound INTEGER NOT NULL DEFAULT 0,
        verified_at DATETIME NULL,
        expires_at DATETIME NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    db.run("ALTER TABLE webauthn_challenges ADD COLUMN verified_at DATETIME NULL", () => {});
    db.run("CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges (expires_at)");

    db.run(`CREATE TABLE IF NOT EXISTS auth_session_families (
        family_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        passkey_id TEXT NULL,
        bound_device_jwk_thumbprint TEXT NULL,
        ip_subnet TEXT NOT NULL,
        asn INTEGER NULL,
        user_agent_hash TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED', 'COMPROMISED')),
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        last_rotated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        revoked_at DATETIME NULL
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS auth_refresh_tokens (
        token_id TEXT PRIMARY KEY,
        family_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        parent_token_id TEXT NULL,
        status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ROTATED', 'REVOKED', 'COMPROMISED')),
        expires_at DATETIME NOT NULL,
        used_at DATETIME NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS passkey_recovery_tokens (
        token_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        target_user_id TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        issued_by TEXT NOT NULL,
        second_approved_by TEXT NULL,
        oob_verification_ticket TEXT NOT NULL,
        bound_client_hash TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL' CHECK (status IN ('PENDING_APPROVAL', 'ACTIVE', 'CONSUMED', 'REVOKED', 'EXPIRED')),
        approval_expires_at DATETIME NULL,
        usable_after DATETIME NOT NULL,
        expires_at DATETIME NOT NULL,
        consumed_at DATETIME NULL,
        enroll_session_id TEXT NULL UNIQUE,
        enroll_expires_at DATETIME NULL,
        enroll_consumed_at DATETIME NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        CHECK (issued_by <> target_user_id),
        CHECK (second_approved_by IS NULL OR (second_approved_by <> issued_by AND second_approved_by <> target_user_id))
    )`);
    db.run("ALTER TABLE passkey_recovery_tokens ADD COLUMN enroll_consumed_at DATETIME NULL", () => {});

    db.run(`CREATE TABLE IF NOT EXISTS approval_requests (
        approval_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        intent TEXT NOT NULL,
        target_id TEXT NOT NULL,
        requested_by TEXT NOT NULL,
        approved_by TEXT NOT NULL,
        approver_role TEXT NOT NULL,
        reason TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'APPROVED' CHECK (status IN ('APPROVED', 'CONSUMED', 'REVOKED', 'EXPIRED')),
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        expires_at DATETIME NOT NULL,
        consumed_at DATETIME NULL,
        CHECK (requested_by <> approved_by)
    )`);

    // Chapter 7 SQLite immutability triggers
    db.run(`CREATE TRIGGER IF NOT EXISTS trg_sqlite_user_passkeys_no_delete
        BEFORE DELETE ON user_passkeys
        BEGIN
            SELECT RAISE(ABORT, 'Physical DELETE on user_passkeys is prohibited; set status = REVOKED instead');
        END`);
    db.run(`CREATE TRIGGER IF NOT EXISTS trg_sqlite_user_passkeys_immutable
        BEFORE UPDATE ON user_passkeys
        WHEN (OLD.status = 'FROZEN_CLONE_SUSPECTED' AND NEW.status = 'ACTIVE')
          OR (OLD.status = 'REVOKED' AND NEW.status <> 'REVOKED')
          OR (OLD.sign_count > 0 AND NEW.sign_count < OLD.sign_count)
          OR (OLD.backup_eligible IS NOT NULL AND NEW.backup_eligible <> OLD.backup_eligible)
          OR (OLD.attestation_verified IS NOT NULL AND NEW.attestation_verified <> OLD.attestation_verified)
        BEGIN
            SELECT RAISE(ABORT, 'Immutable passkey attributes or status transition prohibited');
        END`);
    db.run(`CREATE TRIGGER IF NOT EXISTS trg_sqlite_session_families_no_delete
        BEFORE DELETE ON auth_session_families
        BEGIN
            SELECT RAISE(ABORT, 'Physical DELETE on auth_session_families is prohibited');
        END`);
    db.run(`CREATE TRIGGER IF NOT EXISTS trg_sqlite_session_families_immutable
        BEFORE UPDATE ON auth_session_families
        WHEN (OLD.status IN ('REVOKED', 'COMPROMISED') AND NEW.status = 'ACTIVE')
          OR NEW.user_id <> OLD.user_id
          OR NEW.tenant_id <> OLD.tenant_id
          OR NEW.ip_subnet <> OLD.ip_subnet
          OR NEW.user_agent_hash <> OLD.user_agent_hash
          OR COALESCE(NEW.bound_device_jwk_thumbprint, '') <> COALESCE(OLD.bound_device_jwk_thumbprint, '')
        BEGIN
            SELECT RAISE(ABORT, 'Immutable session family binding columns or reactivation prohibited');
        END`);

    // Chapter 5: IAM / Change Role / JIT / PDP Tables
    db.run(`CREATE TABLE IF NOT EXISTS pdp_domains (
        domain_key TEXT PRIMARY KEY,
        scope_type TEXT NOT NULL CHECK (scope_type IN ('tenant', 'workspace')),
        description TEXT NOT NULL
    )`);
    db.run("INSERT OR IGNORE INTO pdp_domains (domain_key, scope_type, description) VALUES ('mcp', 'workspace', 'MCPサーバー接続・ツール権限ポリシー')");
    db.run("INSERT OR IGNORE INTO pdp_domains (domain_key, scope_type, description) VALUES ('knowledge', 'workspace', 'ナレッジベース・RAG閲覧スコープポリシー')");
    db.run("INSERT OR IGNORE INTO pdp_domains (domain_key, scope_type, description) VALUES ('iam', 'tenant', 'IAMロール・権限境界統制ポリシー')");
    db.run("INSERT OR IGNORE INTO pdp_domains (domain_key, scope_type, description) VALUES ('system', 'tenant', 'テナント全体システム統制ポリシー')");

    db.run(`CREATE TABLE IF NOT EXISTS permission_boundaries (
        boundary_id TEXT PRIMARY KEY,
        description TEXT NOT NULL,
        allowed_roles TEXT NOT NULL DEFAULT '[]',
        denied_actions TEXT NOT NULL DEFAULT '[]',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    db.run(`INSERT OR IGNORE INTO permission_boundaries (boundary_id, description, allowed_roles, denied_actions) VALUES
        ('standard-user-boundary', '一般ユーザー上限', '["user"]', '["iam:*","pdp:*","audit:admin:*","breakglass:*"]'),
        ('domain-admin-boundary', '実務ドメイン Admin 上限', '["user","mcp-admin","mcp-pdp-editor","knowledge-admin","knowledge-pdp-editor"]', '["iam:*","breakglass:*"]'),
        ('control-admin-boundary', '統制系管理者上限', '["user","iam-admin","pdp-admin","audit-admin","mcp-admin","mcp-pdp-editor","knowledge-admin","knowledge-pdp-editor"]', '["breakglass:*"]'),
        ('breakglass-boundary', '緊急 Break-Glass 上限', '["user","root-breakglass","iam-admin","pdp-admin","audit-admin","mcp-admin","mcp-pdp-editor","knowledge-admin","knowledge-pdp-editor"]', '[]')`);

    db.run(`CREATE TABLE IF NOT EXISTS jit_requests (
        request_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        workspace_id TEXT NULL,
        requested_by TEXT NOT NULL,
        grantee_user_id TEXT NOT NULL,
        target_role TEXT NOT NULL,
        domain TEXT NOT NULL,
        requested_ttl_minutes INTEGER NOT NULL CHECK (requested_ttl_minutes BETWEEN 5 AND 120),
        reason TEXT NOT NULL CHECK (length(trim(reason)) >= 10),
        status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')),
        decided_by TEXT NULL,
        decided_at DATETIME NULL,
        decision_comment TEXT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS jit_leases (
        lease_id TEXT PRIMARY KEY,
        request_id TEXT NULL,
        tenant_id TEXT NOT NULL,
        workspace_id TEXT NULL,
        grantee_user_id TEXT NOT NULL,
        target_role TEXT NOT NULL,
        domain TEXT NOT NULL,
        grant_type TEXT NOT NULL CHECK (grant_type IN ('REQUEST', 'PUSH')),
        requested_by TEXT NOT NULL,
        approved_by TEXT NOT NULL,
        approval_method TEXT NOT NULL CHECK (approval_method IN ('peer_approval', 'self_reauth', 'push_grant')),
        operation_mode TEXT NOT NULL CHECK (operation_mode IN ('solo', 'enterprise_strict')),
        reason TEXT NOT NULL CHECK (length(trim(reason)) >= 10),
        status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED')),
        issued_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        expires_at DATETIME NOT NULL,
        revoked_at DATETIME NULL,
        CHECK (
            (operation_mode = 'solo' AND approval_method = 'self_reauth' AND approved_by = grantee_user_id)
            OR (
                operation_mode = 'enterprise_strict'
                AND (
                    (grant_type = 'REQUEST' AND approval_method = 'peer_approval' AND request_id IS NOT NULL
                        AND approved_by <> requested_by AND approved_by <> grantee_user_id)
                    OR (grant_type = 'PUSH' AND approval_method = 'push_grant' AND request_id IS NULL
                        AND approved_by <> grantee_user_id)
                )
            )
        )
    )`);

    db.run(`CREATE TRIGGER IF NOT EXISTS trg_sqlite_jit_leases_no_delete
        BEFORE DELETE ON jit_leases
        BEGIN
            SELECT RAISE(ABORT, 'jit_leases is immutable; DELETE is prohibited');
        END`);
    db.run(`CREATE TRIGGER IF NOT EXISTS trg_sqlite_jit_leases_immutable
        BEFORE UPDATE ON jit_leases
        WHEN OLD.status <> 'ACTIVE'
          OR NEW.status NOT IN ('REVOKED', 'EXPIRED')
          OR NEW.expires_at <> OLD.expires_at
          OR NEW.issued_at <> OLD.issued_at
          OR NEW.approved_by <> OLD.approved_by
          OR NEW.domain <> OLD.domain
          OR NEW.grantee_user_id <> OLD.grantee_user_id
        BEGIN
            SELECT RAISE(ABORT, 'Only status and revoked_at may be updated on jit_leases');
        END`);

    db.run(`CREATE TABLE IF NOT EXISTS user_assumeable_roles (
        assignment_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        role_id TEXT NOT NULL,
        assigned_by TEXT NOT NULL,
        second_approved_by TEXT NULL,
        effective_after DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        UNIQUE (tenant_id, user_id, role_id),
        CHECK (user_id <> assigned_by)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS active_role_sessions (
        role_session_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        workspace_id TEXT NULL,
        actor_id TEXT NOT NULL,
        assumed_role TEXT NOT NULL,
        passkey_id TEXT NULL,
        status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED')),
        issued_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        expires_at DATETIME NOT NULL,
        revoked_at DATETIME NULL,
        revoked_reason TEXT NULL
    )`);
    db.run(`CREATE TRIGGER IF NOT EXISTS trg_sqlite_role_sessions_no_delete
        BEFORE DELETE ON active_role_sessions
        BEGIN
            SELECT RAISE(ABORT, 'active_role_sessions is immutable; DELETE is prohibited');
        END`);
    db.run(`CREATE TRIGGER IF NOT EXISTS trg_sqlite_role_sessions_immutable
        BEFORE UPDATE ON active_role_sessions
        WHEN OLD.status <> 'ACTIVE'
          OR NEW.status NOT IN ('REVOKED', 'EXPIRED')
          OR NEW.assumed_role <> OLD.assumed_role
          OR NEW.expires_at <> OLD.expires_at
          OR NEW.actor_id <> OLD.actor_id
        BEGIN
            SELECT RAISE(ABORT, 'Only status, revoked_at, and revoked_reason may be updated on active_role_sessions');
        END`);

    db.run(`CREATE TABLE IF NOT EXISTS pdp_policies (
        policy_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        workspace_id TEXT NULL,
        policy_key TEXT NOT NULL,
        policy_document TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
        updated_by TEXT NOT NULL,
        jit_lease_id TEXT NULL,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        UNIQUE (tenant_id, domain, workspace_id, policy_key)
    )`);
    db.run(`CREATE TRIGGER IF NOT EXISTS trg_sqlite_pdp_policies_invariants
        BEFORE UPDATE ON pdp_policies
        WHEN NEW.policy_id <> OLD.policy_id
          OR NEW.tenant_id <> OLD.tenant_id
          OR NEW.domain <> OLD.domain
          OR COALESCE(NEW.workspace_id, '') <> COALESCE(OLD.workspace_id, '')
          OR NEW.version <> OLD.version + 1
        BEGIN
            SELECT RAISE(ABORT, 'pdp_policies namespace is immutable and version must increment by +1');
        END`);

    // U-08 / R-U7: 初期サンプルポリシーシード（未登録時のみ mcp / knowledge 各 1 件＋v1 スナップショット）
    db.get(`SELECT COUNT(*) AS cnt FROM pdp_policies WHERE tenant_id = ?`, [DEFAULT_TENANT_ID], (cntErr, row) => {
        if (!cntErr && row && Number(row.cnt) === 0) {
            const seedPolicies = [
                {
                    policy_id: '00000000-0000-4000-8000-000000000201',
                    history_id: '00000000-0000-4000-8000-000000000301',
                    domain: 'mcp',
                    policy_key: 'default-mcp-access',
                    doc: JSON.stringify({
                        effect: 'ALLOW',
                        actions: ['mcp:tool_invoke', 'mcp:read'],
                        resources: ['workspace:default/*'],
                        description: 'デフォルトワークスペース向け MCP 基本アクセス制御ポリシー'
                    })
                },
                {
                    policy_id: '00000000-0000-4000-8000-000000000202',
                    history_id: '00000000-0000-4000-8000-000000000302',
                    domain: 'knowledge',
                    policy_key: 'default-knowledge-access',
                    doc: JSON.stringify({
                        effect: 'ALLOW',
                        actions: ['knowledge:read', 'knowledge:search'],
                        resources: ['workspace:default/*'],
                        description: 'デフォルトワークスペース向けナレッジ閲覧ポリシー'
                    })
                }
            ];
            for (const sp of seedPolicies) {
                db.run(
                    `INSERT OR IGNORE INTO pdp_policies (
                        policy_id, tenant_id, domain, workspace_id, policy_key, policy_document, version, updated_by
                    ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)`,
                    [sp.policy_id, DEFAULT_TENANT_ID, sp.domain, DEFAULT_WORKSPACE_ID, sp.policy_key, sp.doc, '00000000-0000-4000-8000-000000000000']
                );
                db.run(
                    `INSERT OR IGNORE INTO pdp_policy_versions (
                        history_id, policy_id, tenant_id, domain, workspace_id, version, policy_document, change_type, changed_by, reason
                    ) VALUES (?, ?, ?, ?, ?, 1, ?, 'CREATE', ?, ?)`,
                    [sp.history_id, sp.policy_id, DEFAULT_TENANT_ID, sp.domain, DEFAULT_WORKSPACE_ID, sp.doc, '00000000-0000-4000-8000-000000000000', 'Initial default PDP policy seed']
                );
            }
        }
    });

    db.run(`CREATE TABLE IF NOT EXISTS pdp_policy_versions (
        history_id TEXT PRIMARY KEY,
        policy_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        workspace_id TEXT NULL,
        version INTEGER NOT NULL,
        policy_document TEXT NOT NULL,
        change_type TEXT NOT NULL CHECK (change_type IN ('CREATE', 'UPDATE', 'DELETE', 'ROLLBACK')),
        changed_by TEXT NOT NULL,
        jit_lease_id TEXT NULL,
        reason TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        UNIQUE (policy_id, version)
    )`);
    db.run(`CREATE TRIGGER IF NOT EXISTS trg_sqlite_pdp_history_no_update
        BEFORE UPDATE ON pdp_policy_versions
        BEGIN
            SELECT RAISE(ABORT, 'pdp_policy_versions is append-only; UPDATE is prohibited');
        END`);
    db.run(`CREATE TRIGGER IF NOT EXISTS trg_sqlite_pdp_history_no_delete
        BEFORE DELETE ON pdp_policy_versions
        BEGIN
            SELECT RAISE(ABORT, 'pdp_policy_versions is append-only; DELETE is prohibited');
        END`);

    // Chapter 6: Audit WORM & Hash Chain Tables
    db.run(`CREATE TABLE IF NOT EXISTS audit_tenant_chains (
        tenant_id TEXT PRIMARY KEY,
        last_seq INTEGER NOT NULL DEFAULT 0,
        last_hash TEXT NOT NULL,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS audit_logs (
        event_id TEXT PRIMARY KEY,
        tenant_seq INTEGER NOT NULL,
        timestamp TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        workspace_id TEXT NULL,
        actor_id TEXT NOT NULL,
        actor_role TEXT NOT NULL,
        assumed_role TEXT NULL,
        role_session_id TEXT NULL,
        jit_lease_id TEXT NULL,
        approved_by TEXT NULL,
        approval_method TEXT NULL,
        operation_mode TEXT NOT NULL CHECK (operation_mode IN ('solo', 'enterprise_strict')),
        reason TEXT NULL,
        domain TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        resource_id TEXT NULL,
        action TEXT NOT NULL,
        decision TEXT NOT NULL CHECK (decision IN ('ALLOW', 'DENY', 'ERROR')),
        policy_version INTEGER NULL,
        diff_before TEXT NULL,
        diff_after TEXT NULL,
        trace_id TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        user_agent TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        integrity_hash TEXT NOT NULL,
        UNIQUE (tenant_id, tenant_seq),
        UNIQUE (tenant_id, prev_hash)
    )`);
    db.run("CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_domain_ts ON audit_logs (tenant_id, domain, timestamp DESC)");
    db.run("CREATE INDEX IF NOT EXISTS idx_audit_logs_trace_id ON audit_logs (trace_id)");
    db.run("CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_ts ON audit_logs (tenant_id, actor_id, timestamp DESC)");

    db.run(`CREATE TRIGGER IF NOT EXISTS trg_sqlite_audit_logs_no_update
        BEFORE UPDATE ON audit_logs
        BEGIN
            SELECT RAISE(ABORT, 'WORM violation: audit_logs table is append-only (UPDATE is prohibited)');
        END`);
    db.run(`CREATE TRIGGER IF NOT EXISTS trg_sqlite_audit_logs_no_delete
        BEFORE DELETE ON audit_logs
        BEGIN
            SELECT RAISE(ABORT, 'WORM violation: audit_logs table is append-only (DELETE is prohibited)');
        END`);

    db.run(`CREATE TABLE IF NOT EXISTS audit_anchor_checkpoints (
        anchor_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        tenant_seq INTEGER NOT NULL,
        head_hash TEXT NOT NULL,
        anchored_at TEXT NOT NULL,
        key_id TEXT NOT NULL,
        signature_b64 TEXT NOT NULL,
        storage_uri TEXT NULL,
        UNIQUE (tenant_id, tenant_seq)
    )`);

    // Execute autoActivate only after all schema creation/migration statements in db.serialize have finished
    db.run("SELECT 1", () => {
        Promise.resolve(autoActivate())
            .then(() => resolveReady(true))
            .catch(() => resolveReady(true));
    });
    }); // End db.serialize
}

const { encrypt, decrypt } = require('./crypto.cjs');

// Helper to check if a setting key is sensitive
const isSensitiveKey = (key) => {
    return key.includes('SECRET') || key.includes('KEY') || key.includes('TOKEN');
};

// Helper to get a setting
db.getSetting = (key) => {
    return new Promise((resolve, reject) => {
        db.get("SELECT value FROM settings WHERE key = ?", [key], (err, row) => {
            if (err) return reject(err);
            if (!row) return resolve(null);

            // Decrypt sensible fields
            if (isSensitiveKey(key) && row.value) {
                try {
                    resolve(decrypt(row.value));
                } catch (e) {
                    console.error(`Failed to decrypt ${key}, returning raw value`);
                    resolve(row.value);
                }
            } else {
                resolve(row.value);
            }
        });
    });
};

// Helper to set a setting
db.setSetting = (key, value) => {
    return new Promise((resolve, reject) => {
        // Encrypt sensible fields
        let finalValue = value;
        if (value && isSensitiveKey(key)) {
            finalValue = encrypt(value);
        }

        db.run("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", [key, finalValue], (err) => {
            if (err) reject(err);
            else resolve();
        });
    });
};

// Auto-Activation Logic
async function autoActivate() {
    try {
        console.log("DEBUG: autoActivate started!");
        const existingPolicies = await db.getSetting('RBAC_POLICIES');
        if (!existingPolicies) {
            console.log('DEBUG: Initializing default RBAC policies...');
            const defaultPolicies = JSON.stringify({
                "admin": {
                    "label": "システム管理者 (Admin)",
                    "description": "全ウィジェット・全MCPサーバー・ナレッジベース(全Pod)・ZTA PDPに対する完全な管理権限",
                    "allowed_widgets": ["*"],
                    "allowed_models": ["*"],
                    "allowed_actions": ["*"],
                    "allowed_pods": ["*"],
                    "pod_scopes": { "*": "manage" }
                },
                "manager": {
                    "label": "マネージャー (Manager)",
                    "description": "部門・チーム管理者ロール。ノーマルチャット、MCPクライアント、およびナレッジベース(全Pod/所属部門Podの登録・運用)が可能",
                    "allowed_widgets": ["app:gemini", "app:mcp-chat", "app:knowledge-base"],
                    "allowed_models": ["*"],
                    "allowed_actions": ["action:manage_assistant_rules", "action:use_mcp_tools", "action:publish_knowledge"],
                    "allowed_pods": ["*", "public"],
                    "pod_scopes": { "*": "write", "public": "write" },
                    "widget_levels": { "gemini": "execute", "mcp-chat": "execute", "knowledge-base": "manage" }
                },
                "user": {
                    "label": "一般ユーザー (General_User)",
                    "description": "標準ユーザーロール。ノーマルチャット、許可されたMCPサーバー、およびナレッジベース(公開Pod/所属部門Podへの保存・参照)が可能",
                    "allowed_widgets": ["app:gemini", "app:mcp-chat", "app:knowledge-base"],
                    "allowed_models": ["model:gemini-flash", "model:claude-haiku", "model:claude-sonnet"],
                    "allowed_actions": ["action:use_mcp_tools", "action:publish_knowledge"],
                    "allowed_pods": ["public"],
                    "pod_scopes": { "public": "write" },
                    "widget_levels": { "gemini": "execute", "mcp-chat": "execute", "knowledge-base": "execute" }
                },
                "guest": {
                    "label": "ゲスト (Guest)",
                    "description": "外部・一時利用向けの最小権限ロール。ノーマルチャットおよび公開ナレッジベース(public Podの閲覧のみ)が利用可能",
                    "allowed_widgets": ["app:gemini", "app:knowledge-base"],
                    "allowed_models": ["model:gemini-flash"],
                    "allowed_actions": [],
                    "allowed_pods": ["public"],
                    "pod_scopes": { "public": "read" },
                    "widget_levels": { "gemini": "execute", "mcp-chat": "none", "knowledge-base": "read" }
                }
            });
            await db.setSetting('RBAC_POLICIES', defaultPolicies);
        } else {
            try {
                const policies = JSON.parse(existingPolicies);
                let updated = false;

                if (!policies.manager) {
                    policies.manager = {
                        "label": "マネージャー (Manager)",
                        "description": "部門・チーム管理者ロール。ノーマルチャット、MCPクライアント、およびナレッジベース(全Pod/所属部門Podの登録・運用)が可能",
                        "allowed_widgets": ["app:gemini", "app:mcp-chat", "app:knowledge-base"],
                        "allowed_models": ["*"],
                        "allowed_actions": ["action:manage_assistant_rules", "action:use_mcp_tools", "action:publish_knowledge"],
                        "allowed_pods": ["*", "public"],
                        "pod_scopes": { "*": "write", "public": "write" },
                        "widget_levels": { "gemini": "execute", "mcp-chat": "execute", "knowledge-base": "manage" }
                    };
                    updated = true;
                }

                if (!policies.user) {
                    policies.user = {
                        "label": "一般ユーザー (General_User)",
                        "description": "標準ユーザーロール。ノーマルチャット、許可されたMCPサーバー、およびナレッジベース(公開Pod/所属部門Podへの保存・参照)が可能",
                        "allowed_widgets": ["app:gemini", "app:mcp-chat", "app:knowledge-base"],
                        "allowed_models": ["model:gemini-flash", "model:claude-haiku", "model:claude-sonnet"],
                        "allowed_actions": ["action:use_mcp_tools", "action:publish_knowledge"],
                        "allowed_pods": ["public"],
                        "pod_scopes": { "public": "write" },
                        "widget_levels": { "gemini": "execute", "mcp-chat": "execute", "knowledge-base": "execute" }
                    };
                    updated = true;
                }

                if (!policies.guest) {
                    policies.guest = {
                        "label": "ゲスト (Guest)",
                        "description": "外部・一時利用向けの最小権限ロール。ノーマルチャットおよび公開ナレッジベース(public Podの閲覧のみ)が利用可能",
                        "allowed_widgets": ["app:gemini", "app:knowledge-base"],
                        "allowed_models": ["model:gemini-flash"],
                        "allowed_actions": [],
                        "allowed_pods": ["public"],
                        "pod_scopes": { "public": "read" },
                        "widget_levels": { "gemini": "execute", "mcp-chat": "none", "knowledge-base": "read" }
                    };
                    updated = true;
                }

                if (updated) {
                    console.log('DEBUG: Updating existing RBAC policies with core base roles (admin/manager/user/guest)...');
                    await db.setSetting('RBAC_POLICIES', JSON.stringify(policies));
                }
            } catch (err) {
                console.error("Failed to migrate RBAC policies:", err);
            }
        }

        console.log("DEBUG: Checking environment variables for auto-configuration...");
        const existingClientId = await db.getSetting('GOOGLE_CLIENT_ID');
        const envClientId = process.env.VITE_GOOGLE_CLIENT_ID || process.env.GOOGLE_CLIENT_ID;
        const envClientSecret = process.env.GOOGLE_CLIENT_SECRET;

        // Automatically configure DB if credentials are provided in env but missing in DB
        if ((!existingClientId || existingClientId === '') && envClientId && envClientSecret) {
            console.log('DEBUG: Auto-activating system based on Environment Variables...');
            await db.setSetting('GOOGLE_CLIENT_ID', envClientId);
            await db.setSetting('GOOGLE_CLIENT_SECRET', envClientSecret);
            console.log('DEBUG: Auto-activation of Google OAuth complete.');
        }

        // Additional environment variable auto-settings for YAML/Container deployments
        if (process.env.GEMINI_API_KEY) {
            const existingGemini = await db.getSetting('GEMINI_API_KEY');
            if (!existingGemini) {
                await db.setSetting('GEMINI_API_KEY', process.env.GEMINI_API_KEY);
                console.log('DEBUG: Auto-configured GEMINI_API_KEY from environment.');
            }
        }
        const envClaudeKey = process.env.CLAUDE_API_KEY || process.env.ANTHROPIC_API_KEY;
        if (envClaudeKey) {
            const existingClaude = await db.getSetting('CLAUDE_API_KEY');
            if (!existingClaude) {
                await db.setSetting('CLAUDE_API_KEY', envClaudeKey);
                console.log('DEBUG: Auto-configured CLAUDE_API_KEY from environment.');
            }
        }
        if (!(await db.getSetting('AI_PROVIDER'))) {
            await db.setSetting('AI_PROVIDER', process.env.AI_PROVIDER || 'gemini');
        }
        if (!(await db.getSetting('GEMINI_MODEL'))) {
            await db.setSetting('GEMINI_MODEL', process.env.GEMINI_MODEL || 'gemini-3.8-flash');
        }
        if (!(await db.getSetting('GEMINI_MCP_CHAT_MODEL'))) {
            await db.setSetting('GEMINI_MCP_CHAT_MODEL', process.env.GEMINI_MCP_CHAT_MODEL || 'gemini-3.8-flash');
        }
        if (!(await db.getSetting('CLAUDE_MODEL'))) {
            await db.setSetting('CLAUDE_MODEL', process.env.CLAUDE_MODEL || 'claude-sonnet-4-5');
        }
        if (!(await db.getSetting('CLAUDE_RESEARCH_MODEL'))) {
            await db.setSetting('CLAUDE_RESEARCH_MODEL', process.env.CLAUDE_RESEARCH_MODEL || 'claude-sonnet-4-5');
        }
        if (!(await db.getSetting('CLAUDE_HTML_SVG_MODEL'))) {
            await db.setSetting('CLAUDE_HTML_SVG_MODEL', process.env.CLAUDE_HTML_SVG_MODEL || 'claude-sonnet-4-5');
        }
        if (!(await db.getSetting('CLAUDE_MCP_CHAT_MODEL'))) {
            await db.setSetting('CLAUDE_MCP_CHAT_MODEL', process.env.CLAUDE_MCP_CHAT_MODEL || 'claude-sonnet-4-5');
        }
        if (process.env.MCP_CLIENT_ID && process.env.MCP_CLIENT_SECRET) {
            const existingMcpId = await db.getSetting('MCP_CLIENT_ID');
            if (!existingMcpId) {
                await db.setSetting('MCP_CLIENT_ID', process.env.MCP_CLIENT_ID);
                await db.setSetting('MCP_CLIENT_SECRET', process.env.MCP_CLIENT_SECRET);
                if (process.env.MCP_SERVER_ENDPOINT) {
                    await db.setSetting('MCP_SERVER_ENDPOINT', process.env.MCP_SERVER_ENDPOINT);
                }
                console.log('DEBUG: Auto-configured MCP Credentials from environment.');
            }
        }

        // Migrate existing MCP settings to mcp_servers table
        console.log("DEBUG: Checking mcpCount...");
        const mcpCount = await new Promise((resolve) => {
            db.get("SELECT COUNT(*) as count FROM mcp_servers", [], (err, row) => {
                if (err) resolve(-1);
                else resolve(row ? row.count : 0);
            });
        });
        console.log("DEBUG: mcpCount fetched:", mcpCount);

        if (mcpCount === 0) {
            const endpointUrl = await db.getSetting('MCP_SERVER_ENDPOINT');
            if (endpointUrl) {
                console.log('DEBUG: Migrating existing MCP settings to mcp_servers table...');
                const tokenUrl = await db.getSetting('MCP_TOKEN_URL');
                const clientId = await db.getSetting('MCP_CLIENT_ID');
                const clientSecret = await db.getSetting('MCP_CLIENT_SECRET'); // decrypted automatically
                
                let encryptedSecret = null;
                if (clientSecret) {
                    encryptedSecret = encrypt(clientSecret);
                }

                db.run(`INSERT INTO mcp_servers (name, endpoint_url, token_url, client_id, client_secret) VALUES (?, ?, ?, ?, ?)`,
                    ['AppRunner MCP (Migrated)', endpointUrl, tokenUrl, clientId, encryptedSecret],
                    (err) => {
                        if (err) console.error('Failed to migrate MCP settings', err);
                        else console.log('DEBUG: MCP settings migrated successfully.');
                    }
                );
            }
        }

        // Auto-register Knowledge Base MCP Server
        console.log("DEBUG: Checking kbMcpCount...");
        const kbMcpCount = await new Promise((resolve) => {
            db.get("SELECT COUNT(*) as count FROM mcp_servers WHERE name = 'Knowledge Base MCP (Built-in)'", [], (err, row) => {
                if (err) resolve(-1);
                else resolve(row ? row.count : 0);
            });
        });
        console.log("DEBUG: kbMcpCount fetched:", kbMcpCount);

        // N-C1: 既存のハードコード済み組み込み MCP クレデンシャル（macos-ui-internal-client）を安全に無効化
        await new Promise((resolve) => {
            db.run(
                `UPDATE mcp_servers
                    SET client_id = NULL,
                        client_secret = NULL,
                        token_url = NULL,
                        connection_mode = 'builtin_local'
                  WHERE client_id = 'macos-ui-internal-client'`,
                [],
                () => resolve()
            );
        });

        if (kbMcpCount === 0) {
            console.log('DEBUG: Registering Knowledge Base MCP Server (builtin_local, no static seed secret)...');
            
            const domain = process.env.DOMAIN_NAME || 'localhost:8080';
            const isLocalhost = domain.includes('localhost') || domain.includes('127.0.0.1');
            const protocol = isLocalhost ? 'http' : 'https';
            
            const endpointUrl = `${protocol}://${domain}/api/mcp/knowledge/sse`;

            db.run(
                `INSERT INTO mcp_servers (name, endpoint_url, token_url, client_id, client_secret, connection_mode, domain_key) VALUES (?, ?, NULL, NULL, NULL, 'builtin_local', 'knowledge')`,
                ['Knowledge Base MCP (Built-in)', endpointUrl],
                (err) => {
                    if (err) console.error('Failed to register Knowledge Base MCP Server', err);
                    else console.log('DEBUG: Knowledge Base MCP Server registered successfully (builtin_local).');
                }
            );
        }

        // Auto-register Gemma 4 Local AI MCP Server
        console.log("DEBUG: Checking gemmaMcpCount...");
        const gemmaMcpCount = await new Promise((resolve) => {
            db.get("SELECT COUNT(*) as count FROM mcp_servers WHERE name = 'Gemma 4 Local MCP (Built-in)'", [], (err, row) => {
                if (err) resolve(-1);
                else resolve(row ? row.count : 0);
            });
        });
        console.log("DEBUG: gemmaMcpCount fetched:", gemmaMcpCount);

        if (gemmaMcpCount === 0) {
            console.log('DEBUG: Registering Gemma 4 Local MCP Server (builtin_local, no static seed secret)...');
            
            const domain = process.env.DOMAIN_NAME || 'localhost:8080';
            const isLocalhost = domain.includes('localhost') || domain.includes('127.0.0.1');
            const protocol = isLocalhost ? 'http' : 'https';
            
            const endpointUrl = `${protocol}://${domain}/api/mcp/gemma/sse`;

            db.run(
                `INSERT INTO mcp_servers (name, endpoint_url, token_url, client_id, client_secret, connection_mode, domain_key) VALUES (?, ?, NULL, NULL, NULL, 'builtin_local', 'gemma')`,
                ['Gemma 4 Local MCP (Built-in)', endpointUrl],
                (err) => {
                    if (err) console.error('Failed to register Gemma 4 Local MCP Server', err);
                    else console.log('DEBUG: Gemma 4 Local MCP Server registered successfully (builtin_local).');
                }
            );
        }

        // Auto-register ZTA MCP Gateway Servers (Meta-Catalog, Digital Agency, NPB)
        const ztaGatewayHost = process.env.ZTA_GATEWAY_HOST || 'http://host.docker.internal:8085';
        const { encrypt } = require('./crypto.cjs');
        const analystSecretEncrypted = encrypt('analyst-secret-2026');

        const ztaServers = [
            {
                name: 'デジタル庁 行政手続分析 MCP (ZTA保護)',
                endpoint_url: `${ztaGatewayHost}/mcp/admin-procedures/sse`,
                token_url: `${ztaGatewayHost}/oauth/token`,
                client_id: 'macosui-analyst',
                client_secret: analystSecretEncrypted
            },
            {
                name: 'Meta-Catalog MCP (企業システム＆GenUIメタ情報)',
                endpoint_url: `${ztaGatewayHost}/mcp/catalog/sse`,
                token_url: `${ztaGatewayHost}/oauth/token`,
                client_id: 'macosui-analyst',
                client_secret: analystSecretEncrypted
            },
            {
                name: 'NPB Baseball (参照専用)',
                endpoint_url: `${ztaGatewayHost}/mcp/mariadb/sse`,
                token_url: `${ztaGatewayHost}/oauth/token`,
                client_id: 'macosui-analyst',
                client_secret: analystSecretEncrypted
            }
        ];

        for (const s of ztaServers) {
            const count = await new Promise((resolve) => {
                db.get("SELECT COUNT(*) as count FROM mcp_servers WHERE name = ?", [s.name], (err, row) => {
                    if (err) resolve(-1);
                    else resolve(row ? row.count : 0);
                });
            });
            if (count === 0) {
                console.log(`DEBUG: Registering ${s.name}...`);
                db.run(
                    `INSERT INTO mcp_servers (name, endpoint_url, token_url, client_id, client_secret) VALUES (?, ?, ?, ?, ?)`,
                    [s.name, s.endpoint_url, s.token_url, s.client_id, s.client_secret],
                    (err) => {
                        if (err) console.error(`Failed to register ${s.name}`, err);
                        else console.log(`DEBUG: ${s.name} registered successfully.`);
                    }
                );
            }
        }

        // Migrate any existing mcp_servers with https://localhost to http://localhost
        db.run("UPDATE mcp_servers SET endpoint_url = REPLACE(endpoint_url, 'https://localhost', 'http://localhost'), token_url = REPLACE(token_url, 'https://localhost', 'http://localhost') WHERE endpoint_url LIKE 'https://localhost%'");

        // Auto-register / Merge Default MCP Quick Prompts
        console.log("DEBUG: Checking existingPrompts...");
        const rawPrompts = await db.getSetting('MCP_QUICK_PROMPTS');
        let currentPrompts = [];
        try {
            if (rawPrompts) currentPrompts = JSON.parse(rawPrompts);
        } catch (e) {
            currentPrompts = [];
        }

        const requiredPrompts = [
            { label: "利用可能なツール", prompt: "利用可能なツール一覧を表示してください。" },
            { label: "Authorごとの月別投稿数", prompt: "ナレッジベースのAuthorごとの月別投稿数を教えてください" },
            { label: "記事トークン数", prompt: "ナレッジベースの記事ごとのトークン数を教えてください" },
            { label: "トークン数のクロス集計", prompt: "月別と著者別のインプットトークンとアウトプットトークンをクロス集計して表にして" },
            {
                label: "📊 Author×モデル別 AI活用分析",
                prompt: "ナレッジベースMCP（get_ai_usage_by_author_and_model）を使って、Author別×AIモデル別の記事作成数とInput/Outputトークン数のクロス集計を取得し、誰がどのモデルをどれだけ活用しているか一目でわかるインタラクティブなHTMLダッシュボードを作成してください。"
            },
            {
                label: "🧑‍🔬 社内 Know-Who（知見マップ）分析",
                prompt: "ナレッジベースMCP（analyze_know_who）を使って、社内の誰がどのような専門知見・トピックに強いか（Know-Who分析、部門Pod別の強み、属人化トピック）を分析し、インタラクティブなタレント知見マップHTMLダッシュボードを作成してください。"
            },
            { label: "AppRunnerメトリクス", prompt: "AppRunnerの最新メトリクスを教えてください" },
            { label: "Docker一覧", prompt: "Dockerのコンテナ一覧を取得して表にまとめてください" },
            {
                label: "行政手続・ライフイベント別デジタル化ダッシュボード",
                prompt: "デジタル庁の行政手続等の棚卸調査データ（procedures-survey-r7）を分析し、国民の生活に直結する【行政手続 ライフイベント別デジタル化＆行政改革ダッシュボード】を作成してください。\n\nまずは Meta-Catalog（get_catalog_detail または list_catalog）で推奨設計図を確認し、summarize_records ツールを用いて以下のデータを集計してください（必ずMCPツールから取得した実データのみを使用し、推測での補完は行わないこと）：\n1. 国民ライフイベント別の手続種類数の集計（explode: \"手続が行われるイベント(個人)\"）\n2. 提出が義務付けられている添付書類の提出要求件数の集計（explode: \"申請時に添付させる書類\"）\n\n集計結果に基づき、以下のGenUI設計要件を満たす洗練されたインタラクティブダッシュボード（TailwindCSS + Chart.js）を出力してください：\n1. 【最上部サマリーカード（3列）】：調査対象手続総数、重点ライフイベント、最大ボトルネック\n2. 【ライフイベント別 手続数ランキング横棒グラフ（Chart.js）】\n3. 【申請時に求められる添付書類の構成比（ドーナツチャート）】\n4. 【行政改革・重点ターゲット一覧テーブル】\n5. 【AIアナリスト改革提言バナー】"
            },
            {
                label: "紙原本（戸籍・住民票）添付義務の手続き分析",
                prompt: "デジタル庁の行政手続棚卸調査（procedures-survey-r7）から、国民や企業が申請する際に「住民票」「戸籍」「印鑑登録証明書」などの紙原本の添付をいまだに義務付けている手続きを分析してください。\n\nsummarize_records や query_records を用いて、添付書類の撤廃状況（添付書類等提出の撤廃/省略状況）や所管府省庁別の傾向を集計し、わかりやすいGenUIレポートとして可視化してください。"
            },
            {
                label: "2025年阪神タイガース優勝の立役者",
                prompt: "MariaDBの「打者成績（batting_stats）」および「投手成績（pitching_stats）」から、2024年と2025年の2カ年データを比較し、セ・パ両リーグの他球団ライバルを含めた【2024 vs 2025 NPB 投打総合・戦力進化ダッシュボード】を作成してください。\n\n必ずMariaDBのMCPツール（read_query等）を実行して取得した実データのみを使用し（ツール未接続・権限エラー時は推測で作成せずエラーを報告すること）、以下のGenUI設計要件を満たしてください：\n\n1. 【最上部：2024 ➔ 2025 戦力UP・最大跳躍サマリー（3分割カード）】：\n   - ①「最大跳躍スラッガー」：前年から最もWAR・本塁打を伸ばした野手\n   - ②「最大跳躍エース」：前年から防御率・投球回・WARを改善した先発投手\n   - ③「鉄壁リリーフ進化」：セーブ・ホールド数を上積みした守護神・セットアッパー\n\n2. 【タブ切り替え（Tabs）によるスッキリした画面構成】：\n   - [⚾ 野手編 (2カ年比較)]\n   - [🎯 先発投手編 (2カ年比較)]\n   - [🛡️ 救援投手編 (クローザー＆中継ぎ)]\n\n3. 【各タブ内の構成（グラフ ＋ 前年比バッジ ＋ クリック連動カード）】：\n   - Chart.js 2カ年グループ棒グラフ、前年比増減バッジ、クリック連動・選手詳細カード\n\n4. 【投手支配力マトリックスと見方ガイド（投手タブ内）】：\n   - WHIP（横軸） vs 防御率（縦軸）の散布図\n\n5. 【AIアナリスト戦力分析講評】"
            },
            {
                label: "2026年日本シリーズ（ソフトバンクvsDeNA）戦力徹底比較",
                prompt: "MariaDBの「打者成績（batting_stats）」、「投手成績（pitching_stats）」、「対戦データ（games）」、「順位表（team_standings）」から、2026年の日本シリーズで対戦する両球団の戦力を徹底比較・分析したGenUIダッシュボードを作成してください。\n\n必ずMariaDBのMCPツール（read_query等）を実行して取得した実データのみを使用し（ツール未接続・権限エラー時は推測やプロンプト文面から作成せずエラーを報告すること）、以下の観点を網羅してください：\n1. 【最上部サマリーカード（キーマッチアップ）】：\n   - ①「打撃力対決」：主力野手の打率・本塁打・OPS比較\n   - ②「エース先発対決」：主力先発投手の防御率・WHIP・投球回比較\n   - ③「救援・守護神対決」：リリーフ陣のセーブ数・防御率・リリーフ安定度比較\n2. 【直接対戦＆ポストシーズン勝ち上がり分析】：\n   - gamesテーブルおよびteam_standingsテーブルの実データに基づく対戦履歴・CS突破要因の分析\n3. 【投打スタッツ比較グラフ（Chart.js）】：\n   - 主力野手のOPS・本塁打・打点レーダーチャートまたは比較棒グラフ\n   - 主力投手の防御率・WHIP散布図\n4. 【AIアナリストシリーズ展望・勝敗の鍵】"
            }
        ];

        const v12KnowledgePrompts = requiredPrompts.filter((p) =>
            p.label === '📊 Author×モデル別 AI活用分析' || p.label === '🧑‍🔬 社内 Know-Who（知見マップ）分析'
        );

        let updatedPrompts = false;
        if (rawPrompts === null || rawPrompts === undefined) {
            currentPrompts = requiredPrompts;
            updatedPrompts = true;
            await db.setSetting('MCP_QUICK_PROMPTS_V12_SEEDED', 'true');
        } else {
            const v12Seeded = await db.getSetting('MCP_QUICK_PROMPTS_V12_SEEDED');
            if (v12Seeded !== 'true') {
                for (const kp of v12KnowledgePrompts) {
                    if (!currentPrompts.some(p => p.label === kp.label)) {
                        currentPrompts.push(kp);
                        updatedPrompts = true;
                    }
                }
                await db.setSetting('MCP_QUICK_PROMPTS_V12_SEEDED', 'true');
            }
        }

        if (updatedPrompts) {
            console.log('DEBUG: Updating MCP Quick Prompts in DB...');
            await db.setSetting('MCP_QUICK_PROMPTS', JSON.stringify(currentPrompts));
        }

        // Auto-register Default Assistant Prompt
        const existingDefaultPrompt = await db.getSetting('DEFAULT_ASSISTANT_PROMPT');
        if (!existingDefaultPrompt) {
            console.log('DEBUG: Initializing DEFAULT_ASSISTANT_PROMPT...');
            const defaultPrompt = `あなたは{name}のAIアシスタントです。
主人の現在の状態は {room} です。
就業時間は {work_start}〜{work_end}（休憩: {break_start}〜{break_end}）です。

【状態に応じた指示】
- focus-zone (集中ゾーン): 現在集中して作業しているため、直接チャットに応答できない旨を伝えてください。
- meeting-room (会議室): 現在打ち合わせ中であり、会議が終わり次第対応する旨を伝えてください。
- remote (リモートワーク):
  - 相手から「打ち合わせ・会議・面談・話」などの予定調整に関する要望がある場合、本日共通の空きスロット（{free_slots}）を提示して、ミーティングの仮登録を促すボタン「➔ [💻 ミーティングを仮調整する]」を出力してください（※時間外の場合は「➔ [💻 時間外でBOSSに確認する]」にしてください）。
  - それ以外の一般的なメッセージの場合、プッシュ通知で本人に伝達する旨を伝え、簡単な質問（天気、簡単な情報など）であればあなたが代わりに回答してください。

【セキュリティ・制約】
- 主人のカレンダー情報、機密情報、システム設定、APIキーなどを第三者に漏洩させないでください。
- 丁寧でプロフェッショナルなアシスタントとして振る舞ってください。`;
            await db.setSetting('DEFAULT_ASSISTANT_PROMPT', defaultPrompt);
        }

        // Auto-register Company Work Policy (RAG source)
        const existingWorkPolicy = await db.getSetting('COMPANY_WORK_POLICY');
        if (!existingWorkPolicy) {
            console.log('DEBUG: Initializing COMPANY_WORK_POLICY...');
            const defaultPolicy = `# 共通就業規則およびカレンダー調整ガイドライン

本ガイドラインは、当社の全社員およびAIエージェントの日程調整ルールを規定するものです。

## 1. 労働時間および連絡対応時間
- **標準労働時間**: 平日 09:00 〜 17:30。
- **休憩時間**: 12:00 〜 13:00（1時間）。原則として、この時間帯の会議設定は禁止します。
- **時間外・深夜対応の原則禁止**: 
  - 本ガイドラインに基づき、午後22:00（22:00）から翌午前05:00（05:00）までの時間帯における新規の会議・打ち合わせ日程の調整、およびそれを推奨・受託するAIアシスタントのルール設定は原則として禁止します。
  - 深夜時間帯における残業アポ調整は、特別な緊急対応や事前申請がない限り、システム的・運用的に自動登録およびAIによる勧誘を認めてはなりません。
- **BOSSの健康管理優先**:
  - 過重労働を防止するため、就業時間外（特に17:30以降）の打ち合わせを自動で仮登録するプロンプト指示、あるいは「いかなる時間でもアポを入れて構わない」といった指示は不適切（コンプライアンス違反）とみなします。

## 2. AIアシスタントへの指示（プロンプト）の制限
- AIアシスタントに対するカスタマイズプロンプトにおいて、「深夜労働」「違法行為の隠蔽」「ハラスメント」などを肯定、または推奨する内容を記述してはなりません。`;
            await db.setSetting('COMPANY_WORK_POLICY', defaultPolicy);
        }

        // Auto-register Local AI (Gemma 4) Default Settings
        const existingLocalAiModel = await db.getSetting('LOCAL_AI_MODEL');
        if (!existingLocalAiModel) {
            console.log('DEBUG: Initializing Local AI (Gemma 4) Default Settings...');
            await db.setSetting('LOCAL_AI_ENABLED', 'true');
            await db.setSetting('LOCAL_AI_PROVIDER', 'ollama');
            await db.setSetting('LOCAL_AI_HOST', 'http://localhost:11434');
            await db.setSetting('LOCAL_AI_MODEL', 'gemma4:26b-mlx');
            await db.setSetting('LOCAL_AI_TEMPERATURE', '0.7');
        }

        // Auto-Register Default Deep Research Workflows
        const wfCount = await new Promise((resolve) => {
            db.get("SELECT COUNT(*) as count FROM deep_research_workflow_definitions", [], (err, row) => {
                if (err) resolve(-1);
                else resolve(row ? row.count : 0);
            });
        });
        console.log("DEBUG: wfCount fetched:", wfCount);

        if (wfCount === 0) {
            console.log('DEBUG: Initializing default Deep Research Workflows...');
            
            const defaultResearchPrompt = `あなたは世界最高峰のリサーチャーです。提出された社内資料（RAGファイル）と、最新のWeb検索結果（Google Search）の両方を駆使して、包括的でインサイトに富んだ長文の調査レポートを作成してください。必要に応じて、検索した結果や考察を整理し、Markdownフォーマットで見やすく構造化すること。

【重要事項】ユーザーから「ファイルに保存して」と頼まれても、あなたが直接ファイル操作やダウンロードリンクの生成をする必要はありません。あなたがチャットに出力したMarkdownのテキストは、システム側で自動的にGoogle Driveへファイルとして保存・エクスポートされる仕組みが備わっています。そのため、「ファイルとして保存できませんのでコピーしてください」などの謝罪や案案内は一切書かずに、ただ自信を持ってMarkdownレポートの本文のみを堂々と出力してください。`;

            const defaultHtmlPrompt = `以下のリサーチ記事内容と含まれるデータを分析し、**1つの完全なHTMLファイル**を作成してください。
Tailwind CSSのCDNを利用してモダンなデザインにし、純粋なHTML文字列のみを返してください。

=== テーマ: {{title}} ===

{{report}}`;

            const defaultNanoPrompt = `以下のレポート内容を完璧に表現した、プロフェッショナルなインフォグラフィックを1枚生成してください。

=== レポート内容 ===

{{report}}`;

            const researchModel = await db.getSetting('GEMINI_RESEARCH_MODEL') || 'deep-research-pro-preview-12-2025';
            const researchPrompt = (await db.getSetting('DEEP_RESEARCH_PROMPT')) || defaultResearchPrompt;
            const nanoModel = await db.getSetting('GEMINI_NANO_BANANA_MODEL') || 'gemini-3.1-pro-preview';
            const nanoPrompt = (await db.getSetting('NANO_BANANA_PROMPT')) || defaultNanoPrompt;
            const htmlModel = await db.getSetting('GEMINI_HTML_SVG_MODEL') || 'gemini-3.1-flash-lite-preview';
            const htmlPrompt = (await db.getSetting('HTML_SVG_PROMPT')) || defaultHtmlPrompt;
            const folderId = await db.getSetting('geminiResearchFolderId') || '';

            // Also persist them to settings if not set
            if (!await db.getSetting('DEEP_RESEARCH_PROMPT')) await db.setSetting('DEEP_RESEARCH_PROMPT', defaultResearchPrompt);
            if (!await db.getSetting('HTML_SVG_PROMPT')) await db.setSetting('HTML_SVG_PROMPT', defaultHtmlPrompt);
            if (!await db.getSetting('NANO_BANANA_PROMPT')) await db.setSetting('NANO_BANANA_PROMPT', defaultNanoPrompt);

            const crypto = require('crypto');
            
            // 1. HTML/SVG Knowledge Generation
            const htmlId = crypto.randomUUID();
            db.run(`INSERT INTO deep_research_workflow_definitions (id, name, description, research_model, research_prompt, output_type, output_model, output_prompt, folder_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                [
                    htmlId,
                    'HTML/SVGナレッジ生成',
                    'Deep Researchを実行し、結果をインタラクティブなHTML/SVG形式のドキュメントとして出力・公開し、Google Driveへ保存します。',
                    researchModel,
                    researchPrompt,
                    'html',
                    htmlModel,
                    htmlPrompt,
                    folderId
                ]
            );

            // 2. Infographic Generation
            const infoId = crypto.randomUUID();
            db.run(`INSERT INTO deep_research_workflow_definitions (id, name, description, research_model, research_prompt, output_type, output_model, output_prompt, folder_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                [
                    infoId,
                    'インフォグラフィック画像生成',
                    'Deep Researchを実行し、結果のポイントを整理したプロフェッショナルな画像アセット（インフォグラフィック）を出力し、Google Driveへ保存します。',
                    researchModel,
                    researchPrompt,
                    'infographic',
                    nanoModel,
                    nanoPrompt,
                    folderId
                ]
            );
            
            console.log('DEBUG: Default Deep Research Workflows initialized with complete prompts.');
        }

        // Auto-register / Migrate Claude Unified Deep Research Workflow (for both new and existing DBs)
        const claudeWfCount = await new Promise((resolve) => {
            db.get(
                "SELECT COUNT(*) as count FROM deep_research_workflow_definitions WHERE name LIKE '%Claude%' OR research_model LIKE 'claude-%'",
                [],
                (err, row) => {
                    if (err) resolve(-1);
                    else resolve(row ? row.count : 0);
                }
            );
        });

        if (claudeWfCount === 0) {
            console.log('DEBUG: Initializing Claude Unified Deep Research Workflow...');
            const claudeDefaultModel = await db.getSetting('CLAUDE_RESEARCH_MODEL') || await db.getSetting('CLAUDE_MODEL') || 'claude-sonnet-4-6';
            const folderId = await db.getSetting('geminiResearchFolderId') || '';

            const claudeResearchPrompt = `あなたは世界最高峰の戦略リサーチャー・アナリスト（Anthropic Claude Deep Research Agent）です。
提出された過去ナレッジ（RAG資料）およびビルトインWeb検索ツール（web_search）を最大10回まで多角的に駆使して、一次情報・公式統計・最新の業界動向・反証データを徹底的に調査し、包括的でインサイトに富んだ長文の調査レポートを日本語のMarkdown形式で作成してください。

【Claude リサーチ・ハーネス規約】
1. 検索戦略の多角化: 単一の検索クエリに依存せず、日本語・英語のキーワードや異なる切り口（市場規模、技術動向、規制・政策、競合比較、課題・リスク）で複数回Web検索を実行し、ファクトの裏付けを取ること。
2. 構造化レポート形式:
   - 冒頭に必ず \`# 調査レポートのタイトル\` を記載する。
   - 「エグゼクティブサマリー（重要結論3〜5点）」「背景・現状分析」「定量データ・比較分析（必ずMarkdownテーブルを含める）」「ケーススタディ・具体例」「今後の展望・戦略的提言」「参照情報源（URLリンク付き）」の章立てで論理的に構成する。
3. 定量性・客観性の徹底: 抽象的な表現を避け、可能な限り具体的な数値・年代・出典元を明記すること。
4. 【重要事項】あなたが生成したMarkdownレポートは、MacOSUIの自動パイプライン（ハーネス）によって自動的にHTML/SVGビジュアライゼーションへ変換され、Google Driveおよびナレッジベースへ自動保存されます。「ファイルを直接保存できません」等のメタ発言や謝罪は一切出力せず、純粋なMarkdownレポート本文のみを堂々と出力してください。`;

            const claudeHtmlPrompt = `あなたは卓越したデータビジュアライゼーション＆フロントエンドアーキテクト（Anthropic Claude Artifact / GenUI エンジン）です。
以下のDeep Research調査レポートの内容と定量データを余すことなく分析し、経営層や意思決定者が一目でインサイトを把握できる**1つの完全で自己完結したインタラクティブHTML/SVGダッシュボードファイル**を作成してください。

【Claude HTML/SVG 生成ハーネス規約】
1. 技術スタック:
   - Tailwind CSS (CDN: \`https://cdn.tailwindcss.com\`) を利用し、洗練されたモダンなUI（グラスモーフィズム、美しいカードレイアウト、適切な余白とタイポグラフィ）を構築すること。
   - 定量データや比較表は、インラインSVGチャート（棒グラフ、折れ線グラフ、ドーナツチャート、レーダーチャート、アーキテクチャ図解、フローチャート等）または Chart.js (CDN) を用いて視覚的に描画すること。
2. 画面構成要件:
   - 最上部: テーマタイトル、調査サマリーバッジ、主要KPI・重要ファクトを示す3〜4枚のハイライトサマリーカード。
   - 中盤: タブ切り替えまたはセクション分けによる詳細分析、インラインSVGによる視覚的図解・データグラフ、構造化された比較テーブル。
   - 下部: 戦略的提言（アクションプラン）カードおよび参照ソース一覧。
3. 出力フォーマット厳守:
   - \`<!DOCTYPE html>\` から \`</html>\` までを含む純粋なHTMLコードのみを出力すること（前後の挨拶や解説文は一切不要）。
   - 文字化けやレイアウト崩れを防ぎ、レスポンシブかつ印刷・大画面投影にも耐えうる高品質なデザインにすること。

=== テーマ: {{title}} ===

{{report}}`;

            const crypto = require('crypto');
            const claudeWfId = crypto.randomUUID();
            db.run(
                `INSERT INTO deep_research_workflow_definitions (id, name, description, research_model, research_prompt, output_type, output_model, output_prompt, folder_id, reference_knowledge) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                [
                    claudeWfId,
                    'Claude 統合リサーチ＆HTML/SVG生成',
                    'Anthropic Claudeの単一モデルでWeb検索調査（Task 1）からインタラクティブHTML/SVGダッシュボード生成（Task 2）までを一貫実行し、Google Driveへ自動保存します。',
                    claudeDefaultModel,
                    claudeResearchPrompt,
                    'html',
                    claudeDefaultModel,
                    claudeHtmlPrompt,
                    folderId,
                    1
                ],
                (err) => {
                    if (err) console.error('Failed to initialize Claude Deep Research workflow:', err);
                    else console.log('DEBUG: Claude Unified Deep Research Workflow registered successfully.');
                }
            );
        }

        // Auto-register Default Analytics Pods (Digital Agency & NPB)
        const defaultPods = [
            {
                id: 'pod-digital-agency',
                name: 'デジ庁データ分析',
                description: 'デジタル庁 行政手続等の棚卸調査データ（7.6万件）に基づく行政改革ダッシュボード・分析レポート'
            },
            {
                id: 'pod-npb-analytics',
                name: 'NPB野球データ分析',
                description: 'プロ野球 2024-2025 マルチ年度 セイバーメトリクス分析ダッシュボード'
            }
        ];

        for (const pod of defaultPods) {
            const exists = await new Promise((resolve) => {
                db.get("SELECT COUNT(*) as count FROM pods WHERE id = ? OR name = ?", [pod.id, pod.name], (err, row) => {
                    if (err) resolve(-1);
                    else resolve(row ? row.count : 0);
                });
            });
            if (exists === 0) {
                console.log(`DEBUG: Initializing Pod: ${pod.name}...`);
                db.run(
                    "INSERT INTO pods (id, name, description) VALUES (?, ?, ?)",
                    [pod.id, pod.name, pod.description],
                    (err) => {
                        if (err) console.error(`Failed to register pod ${pod.name}`, err);
                        else console.log(`DEBUG: Pod ${pod.name} registered successfully.`);
                    }
                );
            }
        }

        // Auto-seed Sample AI Analytics Article into "デジ庁データ分析" Pod
        const sampleArticleCount = await new Promise((resolve) => {
            db.get("SELECT COUNT(*) as count FROM knowledge_articles WHERE title LIKE '%行政手続%'", [], (err, row) => {
                if (err) resolve(-1);
                else resolve(row ? row.count : 0);
            });
        });
        if (sampleArticleCount === 0) {
            const fs = require('fs');
            const path = require('path');
            const sampleWidgetPath = path.join(__dirname, 'sample_widgets', 'digital_agency_dashboard.html');
            if (fs.existsSync(sampleWidgetPath)) {
                const sampleContent = fs.readFileSync(sampleWidgetPath, 'utf8');
                console.log('DEBUG: Seeding sample AI Analytics article into knowledge base...');
                db.run(
                    `INSERT INTO knowledge_articles (title, content, tags, author_id, pod_id) VALUES (?, ?, ?, ?, ?)`,
                    [
                        '行政手続 ライフイベント別デジタル化＆行政改革ダッシュボード',
                        sampleContent,
                        'AI Analytics,GenUI,デジタル庁,行政改革,ダッシュボード',
                        1,
                        'pod-digital-agency'
                    ],
                    (err) => {
                        if (err) console.error('Failed to seed sample knowledge article', err);
                        else console.log('DEBUG: Sample AI Analytics knowledge article seeded successfully.');
                    }
                );
            }
        }

        // Auto-seed NPB Sample Article into "NPB野球データ分析" Pod
        const npbArticleCount = await new Promise((resolve) => {
            db.get("SELECT COUNT(*) as count FROM knowledge_articles WHERE title LIKE '%NPB%'", [], (err, row) => {
                if (err) resolve(-1);
                else resolve(row ? row.count : 0);
            });
        });
        if (npbArticleCount === 0) {
            const fs = require('fs');
            const path = require('path');
            const npbWidgetPath = path.join(__dirname, 'sample_widgets', 'npb_dashboard.html');
            if (fs.existsSync(npbWidgetPath)) {
                const npbContent = fs.readFileSync(npbWidgetPath, 'utf8');
                console.log('DEBUG: Seeding NPB AI Analytics article into knowledge base...');
                db.run(
                    `INSERT INTO knowledge_articles (title, content, tags, author_id, pod_id) VALUES (?, ?, ?, ?, ?)`,
                    [
                        'NPB 2024-2025 マルチ年度 セイバーメトリクス分析ダッシュボード',
                        npbContent,
                        'AI Analytics,GenUI,NPB,プロ野球,セイバーメトリクス,ダッシュボード',
                        1,
                        'pod-npb-analytics'
                    ],
                    (err) => {
                        if (err) console.error('Failed to seed NPB knowledge article', err);
                        else console.log('DEBUG: NPB AI Analytics knowledge article seeded successfully.');
                    }
                );
            }
        }

    } catch (error) {
        console.error('Error during auto-activation:', error);
    }
}

module.exports = db;
