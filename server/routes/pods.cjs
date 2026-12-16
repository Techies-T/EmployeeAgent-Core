const express = require('express');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const db = require('../db.cjs');
const sessionService = require('../services/sessionService.cjs');

const router = express.Router();

const POD_MANAGE_ASSUMED_ROLES = new Set([
    'knowledge-admin',
    'knowledge-pdp-editor',
    'pdp-admin',
    'root-breakglass'
]);

function canManagePods(user) {
    return Boolean(user && user.assumed_role && POD_MANAGE_ASSUMED_ROLES.has(user.assumed_role));
}

// ユーザー情報とRBACポリシーを取得する共通ヘルパー（M-19/M-31: Zero Standing Privileges & getJwtSecret 統一）
async function getUserAndPolicy(req) {
    let user = req.user || null;
    if (!user) {
        const cookies = sessionService.extractCookiesFromRequest(req);
        const token = cookies['__Host-ea_at'] || cookies.ea_at || (req.cookies && req.cookies.token) || cookies.token;
        if (!token) return null;
        try {
            const decoded = jwt.verify(token, sessionService.getJwtSecret(), { algorithms: ['HS256'] });
            user = await new Promise((resolve, reject) => {
                const sql = decoded.id
                    ? "SELECT * FROM users WHERE id = ?"
                    : "SELECT * FROM users WHERE user_uuid = ?";
                const param = decoded.id || decoded.user_id || decoded.sub;
                db.get(sql, [param], (err, row) => {
                    if (err) reject(err);
                    else resolve(row);
                });
            });
            if (!user) return null;
            user.assumed_role = null;
        } catch (e) {
            console.error("Auth error in pods API:", e.message);
            return null;
        }
    }

    const rbacPolicies = JSON.parse(await db.getSetting('RBAC_POLICIES') || '{}');
    const effectiveRoles = ['user'];
    if (user.assumed_role) effectiveRoles.push(user.assumed_role);

    let allowed_pods = [];
    if (canManagePods(user)) {
        allowed_pods = ['*'];
    } else {
        effectiveRoles.forEach(r => {
            const policy = rbacPolicies[r] || {};
            (policy.allowed_pods || []).forEach(p => {
                if (!allowed_pods.includes(p)) allowed_pods.push(p);
            });
        });
    }

    return { user, rolePolicy: { allowed_pods } };
}

// GET: アクセス可能なPod一覧の取得
router.get('/', async (req, res) => {
    try {
        const authData = await getUserAndPolicy(req);
        if (!authData) return res.status(401).json({ error: 'Not authenticated' });
        
        const { user, rolePolicy } = authData;
        const allowedPods = rolePolicy.allowed_pods || [];
        
        db.all("SELECT * FROM pods ORDER BY name ASC", [], (err, rows) => {
            if (err) {
                console.error("Fetch pods error:", err);
                return res.status(500).json({ error: "Failed to fetch pods" });
            }
            
            // allowed_podsが '*' の場合は全件、そうでない場合はフィルタリング
            const filteredPods = rows.filter(pod => {
                return allowedPods.includes('*') || allowedPods.includes(pod.id);
            });
            
            res.json({ pods: filteredPods });
        });
    } catch (e) {
        console.error(e);
        res.status(500).json({ error: "Server error" });
    }
});

// POST: 新規Podの作成 (管理者限定)
router.post('/', async (req, res) => {
    try {
        const authData = await getUserAndPolicy(req);
        if (!authData) return res.status(401).json({ error: 'Not authenticated' });
        
        const { user } = authData;
        if (!canManagePods(user)) {
            return res.status(403).json({ error: 'Podの作成には knowledge-admin または pdp-admin の Change Role が必要です。', code: 'CHANGE_ROLE_REQUIRED' });
        }
        
        const { name, description } = req.body;
        if (!name) return res.status(400).json({ error: 'Name is required' });
        
        const id = crypto.randomUUID();
        
        db.run(
            "INSERT INTO pods (id, name, description) VALUES (?, ?, ?)",
            [id, name, description || ''],
            (err) => {
                if (err) {
                    console.error("Create pod error:", err);
                    return res.status(500).json({ error: err.message });
                }
                res.status(201).json({ success: true, pod: { id, name, description } });
            }
        );
    } catch (e) {
        console.error(e);
        res.status(500).json({ error: "Server error" });
    }
});

// PUT: Pod情報の更新 (管理者限定)
router.put('/:id', async (req, res) => {
    try {
        const authData = await getUserAndPolicy(req);
        if (!authData) return res.status(401).json({ error: 'Not authenticated' });
        
        const { user } = authData;
        if (!canManagePods(user)) {
            return res.status(403).json({ error: 'Podの更新には knowledge-admin または pdp-admin の Change Role が必要です。', code: 'CHANGE_ROLE_REQUIRED' });
        }
        
        const { name, description } = req.body;
        const { id } = req.params;
        
        if (!name) return res.status(400).json({ error: 'Name is required' });
        
        db.run(
            "UPDATE pods SET name = ?, description = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            [name, description || '', id],
            function (err) {
                if (err) {
                    console.error("Update pod error:", err);
                    return res.status(500).json({ error: err.message });
                }
                if (this.changes === 0) {
                    return res.status(404).json({ error: "Pod not found" });
                }
                res.json({ success: true, pod: { id, name, description } });
            }
        );
    } catch (e) {
        console.error(e);
        res.status(500).json({ error: "Server error" });
    }
});

// DELETE: Podの削除 (管理者限定)
router.delete('/:id', async (req, res) => {
    try {
        const authData = await getUserAndPolicy(req);
        if (!authData) return res.status(401).json({ error: 'Not authenticated' });
        
        const { user } = authData;
        if (!canManagePods(user)) {
            return res.status(403).json({ error: 'Podの削除には knowledge-admin または pdp-admin の Change Role が必要です。', code: 'CHANGE_ROLE_REQUIRED' });
        }
        
        const { id } = req.params;
        
        // トランザクション的に、Podに紐づくデータ（ナレッジベース記事等）のpod_idをNULL化するなどの処理も検討
        // ここでは単純にPodのみを削除し、紐づくアイテムのpod_idは自動的に参照切れ（共通パブリック扱い）になるようにする
        db.run("DELETE FROM pods WHERE id = ?", [id], function (err) {
            if (err) {
                console.error("Delete pod error:", err);
                return res.status(500).json({ error: err.message });
            }
            if (this.changes === 0) {
                return res.status(404).json({ error: "Pod not found" });
            }
            
            // 紐づくナレッジやワークフロー定義のpod_idをNULLにクリアする
            db.run("UPDATE knowledge_articles SET pod_id = NULL WHERE pod_id = ?", [id]);
            db.run("UPDATE deep_research_workflow_definitions SET pod_id = NULL WHERE pod_id = ?", [id]);
            db.run("UPDATE deep_research_workflows SET pod_id = NULL WHERE pod_id = ?", [id]);
            db.run("UPDATE deep_research_history SET pod_id = NULL WHERE pod_id = ?", [id]);
            
            res.json({ success: true });
        });
    } catch (e) {
        console.error(e);
        res.status(500).json({ error: "Server error" });
    }
});

module.exports = { router };
