const express = require('express');
const router = express.Router();
const db = require('../db.cjs');
const { encrypt, decrypt } = require('../crypto.cjs');
const { refreshConnections, disconnectServer, testMcpConnection, classifyServerDomain } = require('../mcpClient.cjs');
const mcpHarnessService = require('../services/mcpHarnessService.cjs');
const auditService = require('../services/auditService.cjs');

function recordMcpAudit(req, action, resourceType, resourceId, diffAfter = null) {
    if (!auditService || typeof auditService.appendAuditEvent !== 'function') return;
    auditService.appendAuditEvent({
        tenant_id: req.user?.tenant_id || db.DEFAULT_TENANT_ID,
        workspace_id: req.user?.workspace_id || null,
        actor_id: req.user?.user_uuid || req.user?.sub || '00000000-0000-4000-8000-000000000000',
        actor_role: 'user',
        assumed_role: req.user?.assumed_role || null,
        role_session_id: req.user?.role_session_id || null,
        domain: 'mcp',
        resource_type: resourceType,
        resource_id: resourceId !== undefined && resourceId !== null ? String(resourceId) : null,
        action,
        decision: 'ALLOW',
        diff_after: diffAfter,
        ip_address: req.ip || '127.0.0.1',
        user_agent: String(req.headers['user-agent'] || 'ea-core/1.0').slice(0, 512)
    }).catch(() => {});
}

// Safe auto-migration for connection_mode & domain_key columns
db.all("PRAGMA table_info(mcp_servers)", [], (err, cols) => {
    if (err || !Array.isArray(cols)) return;
    const colNames = cols.map(c => c.name);
    if (!colNames.includes('connection_mode')) {
        db.run("ALTER TABLE mcp_servers ADD COLUMN connection_mode TEXT DEFAULT 'zta_gateway'", () => {});
    }
    if (!colNames.includes('domain_key')) {
        db.run("ALTER TABLE mcp_servers ADD COLUMN domain_key TEXT DEFAULT ''", () => {});
    }
    if (!colNames.includes('workspace_id')) {
        db.run(`ALTER TABLE mcp_servers ADD COLUMN workspace_id TEXT DEFAULT '${db.DEFAULT_WORKSPACE_ID}'`, () => {});
    }
});

// Helper function to enforce ZTA HTTPS compliance & SSRF protection for MCP URLs (rv-4)
function validateZtaUrls(endpointUrl, tokenUrl, connectionMode = 'zta_gateway') {
    const isBlockedSsrfHost = (hostname) => {
        const rawHost = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
        let ipv4Candidate = rawHost.startsWith('::ffff:') ? rawHost.slice(7) : rawHost;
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
        return (
            blockedHosts.has(rawHost)
            || blockedHosts.has(ipv4Candidate)
            || ipv4Candidate.startsWith('169.254.')
            || ipv4Candidate.startsWith('0.')
            || rawHost.startsWith('fe80:')
            || rawHost.startsWith('fc')
            || rawHost.startsWith('fd')
            || rebindingSuffixes.some((suf) => rawHost === suf.slice(1) || rawHost.endsWith(suf))
        );
    };

    const checkUrl = (urlStr) => {
        if (!urlStr) return true;
        try {
            const parsed = new URL(urlStr);
            if (!['http:', 'https:'].includes(parsed.protocol)) {
                return false;
            }
            if (isBlockedSsrfHost(parsed.hostname)) {
                return false;
            }
            if (parsed.protocol === 'https:') {
                return true;
            }
            const isLocal = parsed.hostname === 'localhost' || 
                            parsed.hostname === '127.0.0.1' || 
                            parsed.hostname === 'host.docker.internal' ||
                            parsed.hostname === 'zta-mcp-gateway' ||
                            parsed.hostname === 'aurora-rds-mcp' ||
                            parsed.hostname === 'mariadb-mcp' ||
                            parsed.hostname === 'admin-procedures-mcp';
            if (isLocal) {
                return true;
            }
            // Allow HTTP for explicit direct_public open data endpoints if needed in dev/test
            if (connectionMode === 'direct_public' && parsed.protocol === 'http:') {
                return true;
            }
            return false;
        } catch (e) {
            return false;
        }
    };

    if (!checkUrl(endpointUrl)) {
        return 'ZTA Security Policy requires HTTPS for MCP endpoints and forbids metadata/SSRF hosts. Non-secure HTTP is only permitted on localhost or explicit Direct Public mode.';
    }
    if (connectionMode === 'zta_gateway' && tokenUrl && !checkUrl(tokenUrl)) {
        return 'ZTA Security Policy requires HTTPS for OAuth token endpoints and forbids metadata/SSRF hosts. Non-secure HTTP is only permitted on localhost.';
    }
    return null;
}

// ============================================================================
// Dynamic MCP Harness (mcp-harness.yaml) GUI Editor & 0-Second Hot-Reload API
// ============================================================================
router.get('/harness', async (req, res) => {
    try {
        await mcpHarnessService.initMcpHarness();
        const yaml = mcpHarnessService.getHarnessYamlText();
        const config = mcpHarnessService.getHarnessConfig();
        res.json({
            yaml,
            yamlText: yaml,
            config,
            parsed: config,
            filePath: mcpHarnessService.HARNESS_FILE_PATH
        });
    } catch (e) {
        res.status(500).json({ error: e.message || 'Failed to load MCP harness configuration' });
    }
});

router.post('/harness', async (req, res) => {
    const assumedRole = req.user?.assumed_role || null;
    if (!['pdp-admin', 'root-breakglass'].includes(assumedRole)) {
        return res.status(403).json({
            error: 'mcp-harness.yaml の変更には pdp-admin または root-breakglass の Change Role が必要です。',
            code: 'HARNESS_WRITE_FORBIDDEN'
        });
    }
    try {
        const rawYaml = req.body?.yaml ?? req.body?.yamlText;
        if (!rawYaml || typeof rawYaml !== 'string') {
            return res.status(400).json({ error: 'yaml content is required' });
        }
        const saved = await mcpHarnessService.saveAndHotReloadHarness(rawYaml);
        // Trigger background connection & classification refresh (0-second hot reload)
        refreshConnections().catch(err => console.warn('[MCP Harness] Refresh error:', err.message));
        recordMcpAudit(req, 'mcp:harness_update', 'mcp_harness', 'mcp-harness.yaml');
        res.json({
            success: true,
            message: '✅ mcp-harness.yaml を保存し、0秒ホットリロードを適用しました。',
            yaml: saved.yaml,
            yamlText: saved.yaml,
            config: saved.config,
            parsed: saved.config,
            ...saved
        });
    } catch (e) {
        res.status(400).json({ error: e.message || 'Invalid YAML configuration' });
    }
});

router.post('/harness/reset', async (req, res) => {
    const assumedRole = req.user?.assumed_role || null;
    if (!['pdp-admin', 'root-breakglass'].includes(assumedRole)) {
        return res.status(403).json({
            error: 'mcp-harness.yaml のリセットには pdp-admin または root-breakglass の Change Role が必要です。',
            code: 'HARNESS_WRITE_FORBIDDEN'
        });
    }
    try {
        const resetData = await mcpHarnessService.resetHarnessToDefault();
        refreshConnections().catch(err => console.warn('[MCP Harness] Refresh error:', err.message));
        recordMcpAudit(req, 'mcp:harness_reset', 'mcp_harness', 'mcp-harness.yaml');
        res.json({
            success: true,
            message: 'MCP ハーネス定義をデフォルト設定に復元しました。',
            ...resetData
        });
    } catch (e) {
        res.status(500).json({ error: e.message || 'Failed to reset harness' });
    }
});

function inferMcpConnectionMode({ connection_mode, endpoint_url, token_url, client_id }) {
    if (connection_mode) return connection_mode;
    if (token_url && client_id) return 'zta_gateway';
    const ep = String(endpoint_url || '').toLowerCase();
    if (ep.includes('/api/mcp/knowledge') || ep.includes('/api/mcp/gemma') || ep.includes('/api/mcp/datamart')) {
        return 'builtin_local';
    }
    return token_url ? 'zta_gateway' : 'direct_public';
}

// POST to test an existing MCP server connection (by ID)
router.post('/:id/test', async (req, res) => {
    const { id } = req.params;
    const assumedRole = req.user?.assumed_role || null;
    const sessionWs = req.user?.workspace_id || null;
    if (assumedRole === 'mcp-admin' && !sessionWs) {
        return res.status(403).json({ error: 'Workspace scope is required', code: 'WORKSPACE_REQUIRED' });
    }
    db.get("SELECT * FROM mcp_servers WHERE id = ?", [id], async (err, row) => {
        if (err || !row) {
            return res.status(404).json({ error: 'Server not found' });
        }
        if (assumedRole === 'mcp-admin' && (!row.workspace_id || String(row.workspace_id) !== String(sessionWs))) {
            return res.status(404).json({ error: 'Server not found' });
        }
        
        let clientSecret = row.client_secret;
        if (clientSecret) {
            try {
                clientSecret = decrypt(clientSecret);
            } catch (e) {
                console.error("Failed to decrypt secret for test:", e);
                clientSecret = null;
            }
        }
        
        const result = await testMcpConnection({
            endpoint_url: row.endpoint_url,
            token_url: row.token_url,
            client_id: row.client_id,
            client_secret: clientSecret,
            connection_mode: inferMcpConnectionMode(row)
        }, req.user, req);
        
        if (result.success) {
            res.json(result);
        } else {
            res.status(400).json(result);
        }
    });
});

// POST to test a new or edited MCP server connection
router.post('/test', async (req, res) => {
    const { id, endpoint_url, token_url, client_id, client_secret, connection_mode } = req.body;
    
    if (!endpoint_url) {
        return res.status(400).json({ error: 'Endpoint URL is required' });
    }

    const mode = inferMcpConnectionMode({ connection_mode, endpoint_url, token_url, client_id });

    const validationError = validateZtaUrls(endpoint_url, token_url, mode);
    if (validationError) {
        return res.status(400).json({ error: validationError });
    }

    let finalSecret = client_secret;
    let effectiveEndpointUrl = endpoint_url;
    let effectiveTokenUrl = token_url;
    let effectiveClientId = client_id;
    const assumedRole = req.user?.assumed_role || null;
    const sessionWs = req.user?.workspace_id || null;

    // M-32 / R2-S1: 保存済み client_secret を再利用する場合は DB 保存済みの endpoint_url / token_url / client_id に厳格固定し、WS 一致も照合
    if (!finalSecret && id && mode === 'zta_gateway') {
        if (assumedRole === 'mcp-admin' && !sessionWs) {
            return res.status(403).json({ error: 'Workspace scope is required', code: 'WORKSPACE_REQUIRED' });
        }
        try {
            const row = await new Promise((resolve, reject) => {
                db.get("SELECT endpoint_url, token_url, client_id, client_secret, workspace_id FROM mcp_servers WHERE id = ?", [id], (err, row) => {
                    if (err) reject(err); else resolve(row);
                });
            });
            if (!row || (assumedRole === 'mcp-admin' && (!row.workspace_id || String(row.workspace_id) !== String(sessionWs)))) {
                return res.status(404).json({ error: 'MCP server not found' });
            }
            if ((endpoint_url && row.endpoint_url && endpoint_url.trim() !== row.endpoint_url.trim())
                || (token_url && row.token_url && token_url.trim() !== row.token_url.trim())) {
                return res.status(400).json({
                    error: '接続先 URL またはトークン URL を変更してテストする場合は、セキュリティ保護のため client_secret を再入力してください。',
                    code: 'SECRET_REENTRY_REQUIRED_FOR_URL_CHANGE'
                });
            }
            effectiveEndpointUrl = row.endpoint_url;
            effectiveTokenUrl = row.token_url;
            effectiveClientId = row.client_id;
            if (row.client_secret) {
                finalSecret = decrypt(row.client_secret);
            }
        } catch (e) {
            console.error("Failed to fetch/decrypt existing secret for test:", e);
            return res.status(500).json({ error: 'Failed to load stored server credentials' });
        }
    }

    const result = await testMcpConnection({
        endpoint_url: effectiveEndpointUrl,
        token_url: mode === 'direct_public' ? null : effectiveTokenUrl,
        client_id: mode === 'direct_public' ? null : effectiveClientId,
        client_secret: mode === 'direct_public' ? null : finalSecret,
        connection_mode: mode
    }, req.user, req);

    if (result.success) {
        res.json(result);
    } else {
        res.status(400).json(result);
    }
});

// GET all MCP servers (client_secret is NOT returned; R-S3 / R2-P0-3: mcp-admin is strictly scoped to session workspace_id)
router.get('/', (req, res) => {
    const assumedRole = req.user?.assumed_role || null;
    const sessionWs = req.user?.workspace_id || null;
    if (assumedRole === 'mcp-admin' && !sessionWs) {
        return res.status(403).json({ error: 'Workspace scope is required', code: 'WORKSPACE_REQUIRED' });
    }
    const sql = assumedRole === 'mcp-admin'
        ? "SELECT id, name, endpoint_url, token_url, client_id, connection_mode, domain_key, workspace_id, created_at FROM mcp_servers WHERE workspace_id = ?"
        : "SELECT id, name, endpoint_url, token_url, client_id, connection_mode, domain_key, workspace_id, created_at FROM mcp_servers";
    const params = assumedRole === 'mcp-admin' ? [sessionWs] : [];
    db.all(sql, params, (err, rows) => {
        if (err) {
            return res.status(500).json({ error: 'Failed to fetch MCP servers' });
        }
        const enriched = (rows || []).map(row => {
            const inferredMode = row.connection_mode || (
                (row.endpoint_url || '').includes('localhost:8080/api/mcp/')
                    ? 'builtin_local'
                    : (row.token_url && row.client_id)
                        ? 'zta_gateway'
                        : 'direct_public'
            );
            const domainInfo = classifyServerDomain(row);
            return {
                ...row,
                connection_mode: inferredMode,
                domain_key: row.domain_key || domainInfo.domain || 'general',
                domain_icon: domainInfo.icon || '⚡',
                domain_category: domainInfo.category || 'システム・汎用'
            };
        });
        res.json(enriched);
    });
});

// POST a new MCP server
router.post('/', (req, res) => {
    const { name, endpoint_url, token_url, client_id, client_secret, connection_mode, domain_key } = req.body;

    if (!name || !endpoint_url) {
        return res.status(400).json({ error: 'Name and Endpoint URL are required' });
    }

    const mode = connection_mode || ((token_url && client_id) ? 'zta_gateway' : 'direct_public');

    const validationError = validateZtaUrls(endpoint_url, token_url, mode);
    if (validationError) {
        return res.status(400).json({ error: validationError });
    }

    let encryptedSecret = null;
    if (client_secret && mode !== 'direct_public') {
        encryptedSecret = encrypt(client_secret);
    }

    const targetWorkspaceId = req.user?.workspace_id || req.body?.workspace_id || db.DEFAULT_WORKSPACE_ID;
    db.run(
        `INSERT INTO mcp_servers (name, endpoint_url, token_url, client_id, client_secret, connection_mode, domain_key, workspace_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [
            name,
            endpoint_url,
            mode === 'direct_public' ? null : (token_url || null),
            mode === 'direct_public' ? null : (client_id || null),
            encryptedSecret,
            mode,
            domain_key || '',
            targetWorkspaceId
        ],
        function (err) {
            if (err) {
                console.error("Error creating MCP server:", err);
                return res.status(500).json({ error: 'Failed to create MCP server' });
            }
            refreshConnections().catch(e => console.error("Error refreshing MCP connections:", e));
            recordMcpAudit(req, 'mcp:server_create', 'mcp_server', this.lastID, { name, connection_mode: mode });
            res.status(201).json({ id: this.lastID, connection_mode: mode, message: 'MCP server created successfully' });
        }
    );
});

// PUT (update) an existing MCP server (rv-4: M-32 URL 変更時の保存済みシークレット再利用・窃取バイパスを防止)
router.put('/:id', (req, res) => {
    const { id } = req.params;
    const { name, endpoint_url, token_url, client_id, client_secret, connection_mode, domain_key } = req.body;

    if (!name || !endpoint_url) {
        return res.status(400).json({ error: 'Name and Endpoint URL are required' });
    }

    const mode = connection_mode || ((token_url && client_id) ? 'zta_gateway' : 'direct_public');

    const validationError = validateZtaUrls(endpoint_url, token_url, mode);
    if (validationError) {
        return res.status(400).json({ error: validationError });
    }

    db.get("SELECT id, endpoint_url, token_url, client_secret, workspace_id FROM mcp_servers WHERE id = ?", [id], (lookupErr, existing) => {
        if (lookupErr) {
            return res.status(500).json({ error: 'Failed to load existing MCP server' });
        }
        if (!existing) {
            return res.status(404).json({ error: 'MCP server not found' });
        }
        if (req.user?.assumed_role === 'mcp-admin' && req.user?.workspace_id && (existing.workspace_id || db.DEFAULT_WORKSPACE_ID) !== req.user.workspace_id) {
            return res.status(403).json({ error: '他ワークスペースの MCP サーバーは編集できません。', code: 'WORKSPACE_SCOPE_MISMATCH' });
        }

        const nextEndpoint = String(endpoint_url || '').trim();
        const prevEndpoint = String(existing.endpoint_url || '').trim();
        const nextTokenUrl = (mode === 'direct_public' || mode === 'builtin_local') ? '' : String(token_url || '').trim();
        const prevTokenUrl = String(existing.token_url || '').trim();
        const urlChanged = nextEndpoint !== prevEndpoint || nextTokenUrl !== prevTokenUrl;

        // M-32 / rv-4: 保存済み client_secret がある状態で URL を変更する場合、新しい client_secret の再入力を必須とし、
        // PUT /:id → POST /:id/test 経由で既存シークレットを攻撃者 URL へ送出する経路を完全遮断する。
        if (!client_secret && existing.client_secret && mode === 'zta_gateway' && urlChanged) {
            return res.status(400).json({
                error: '接続先 URL またはトークン URL を変更する場合は、セキュリティ保護のため client_secret を再入力してください。',
                code: 'SECRET_REENTRY_REQUIRED_FOR_URL_CHANGE'
            });
        }

        if (client_secret && mode !== 'direct_public' && mode !== 'builtin_local') {
            const encryptedSecret = encrypt(client_secret);
            db.run(
                `UPDATE mcp_servers SET name = ?, endpoint_url = ?, token_url = ?, client_id = ?, client_secret = ?, connection_mode = ?, domain_key = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
                [name, endpoint_url, token_url || null, client_id || null, encryptedSecret, mode, domain_key || '', id],
                function (err) {
                    if (err) return res.status(500).json({ error: 'Failed to update MCP server' });
                    
                    disconnectServer(parseInt(id));
                    refreshConnections().catch(e => console.error("Error refreshing MCP connections:", e));
                    recordMcpAudit(req, 'mcp:server_update', 'mcp_server', id, { name, connection_mode: mode });
                    res.json({ message: 'MCP server updated successfully' });
                }
            );
        } else if (mode === 'direct_public' || mode === 'builtin_local') {
            // direct_public / builtin_local へ切り替えた場合は保存済みシークレットも確実にクリアする
            db.run(
                `UPDATE mcp_servers SET name = ?, endpoint_url = ?, token_url = NULL, client_id = NULL, client_secret = NULL, connection_mode = ?, domain_key = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
                [name, endpoint_url, mode, domain_key || '', id],
                function (err) {
                    if (err) return res.status(500).json({ error: 'Failed to update MCP server' });
                    
                    disconnectServer(parseInt(id));
                    refreshConnections().catch(e => console.error("Error refreshing MCP connections:", e));
                    recordMcpAudit(req, 'mcp:server_update', 'mcp_server', id, { name, connection_mode: mode });
                    res.json({ message: 'MCP server updated successfully' });
                }
            );
        } else {
            db.run(
                `UPDATE mcp_servers SET name = ?, endpoint_url = ?, token_url = ?, client_id = ?, connection_mode = ?, domain_key = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
                [
                    name,
                    endpoint_url,
                    token_url || null,
                    client_id || null,
                    mode,
                    domain_key || '',
                    id
                ],
                function (err) {
                    if (err) return res.status(500).json({ error: 'Failed to update MCP server' });
                    
                    disconnectServer(parseInt(id));
                    refreshConnections().catch(e => console.error("Error refreshing MCP connections:", e));
                    recordMcpAudit(req, 'mcp:server_update', 'mcp_server', id, { name, connection_mode: mode });
                    res.json({ message: 'MCP server updated successfully' });
                }
            );
        }
    });
});

// DELETE an MCP server
router.delete('/:id', (req, res) => {
    const { id } = req.params;
    db.get("SELECT id, workspace_id FROM mcp_servers WHERE id = ?", [id], (lookupErr, existing) => {
        if (lookupErr) return res.status(500).json({ error: 'Failed to load MCP server' });
        if (!existing) return res.status(404).json({ error: 'MCP server not found' });
        if (req.user?.assumed_role === 'mcp-admin' && req.user?.workspace_id && (existing.workspace_id || db.DEFAULT_WORKSPACE_ID) !== req.user.workspace_id) {
            return res.status(403).json({ error: '他ワークスペースの MCP サーバーは削除できません。', code: 'WORKSPACE_SCOPE_MISMATCH' });
        }
        db.run(`DELETE FROM mcp_servers WHERE id = ?`, [id], function (err) {
            if (err) return res.status(500).json({ error: 'Failed to delete MCP server' });

            disconnectServer(parseInt(id));
            recordMcpAudit(req, 'mcp:server_delete', 'mcp_server', id);
            res.json({ message: 'MCP server deleted successfully' });
        });
    });
});

module.exports = router;
