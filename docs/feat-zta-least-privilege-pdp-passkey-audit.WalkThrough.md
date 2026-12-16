# EA-Core ZTA セキュリティ強化 実装・検証 Walkthrough

> **ブランチ**: `feat/zta-least-privilege-pdp-passkey-audit`  
> **作成日**: 2026-12-15  
> **準拠仕様**: `ea-enterprise-security-docs` `main`（第4章 AI-SAST カテゴリ 1〜10、第5章 ZTA 最小権限・PDP/JIT、第6章 改ざん検知監査コンソール、第7章 パスキー端末認証）  
> **実施体制**: Swarm（Coordinator: Gemini 4 Neon / Verifier: Claude Opus 5.5 High / 実装・設計: Gemini 4 Neon・Hydrogen・Carbon）  
> **最終判定**: ✅ **PASS（P0: 0件 / ブロッカー Major: 0件 / PG16 実機テスト 23/23 PASS・0 skip / ビルド＆コントラスト検証 0 errors）**

---

## 1. 実装概要（Phase 2A〜Phase 3 ＋ UAT ハードニング）

### 1.1 Phase 2A：DB 基盤・バックドア封鎖・パスキー＆セッション刷新（第7章）
- **PostgreSQL 16 マルチロール DDL ＆ デュアル DB 基盤**:
  - `server/migrations/postgres/001_zta_foundation.sql`〜`005_uat_hardening.sql`
  - `NOLOGIN` 所有者（`ea_pdp_owner` / `ea_auth_owner` / `ea_audit_owner`）、`NOBYPASSRLS` ランタイムロール群、`FORCE ROW LEVEL SECURITY`、全 `SECURITY DEFINER` 関数の `SET search_path = pg_catalog, public, pg_temp` 固定、列単位最小権限 `GRANT SELECT (id, workspace_id) ON mcp_servers TO ea_app_role`。
  - `server/db_postgres.cjs` / `server/db_sqlite.cjs` / `server/db.cjs` / `docker-compose.test.yml`。
- **パスキー 10 大脆弱性の完全解消 ＆ セッション防御**:
  - `@simplewebauthn/server` 導入による手書き WebAuthn 検証の撤去。
  - `server/services/passkeyService.cjs` / `server/services/sessionService.cjs` / `server/routes/passkeyAuth.cjs`：固定 `RP_ID`/`EXPECTED_ORIGIN`、`crossOrigin === false`、`UV=1` 必須、FIDO MDS3 Attestation 検証、`signCount` クローン凍結＋5 経路特権セッション連動失効、7 要素コンテキスト結合 `reauth_proof`、`__Host-` Cookie・短命 Access JWT・Refresh Token Rotation＋Reuse Detection・RFC 9449 DPoP、休眠 90 日自動失効、退職トリガー、4-eyes Recovery Token、Solo / Enterprise Strict 双方での最後の 1 件保護（409）。
- **バックドア・コアハードニング**:
  - `POST /api/auth/local-dev-login` 本番封鎖、全ファイルから `JWT_SECRET || 'secret'` 撤去、固定シード secret 撤去、内蔵 MCP（Knowledge / Gemma 4 / Datamart）の ZTA OAuth JWT A2A 準拠化、`/api/auth/me` からの OAuth 生トークン除去、`/sandbox-preview-frame` 隔離（`srcDoc` 残存 **0 件**）。

### 1.2 Phase 2B：ZTA 最小権限 IAM・Change Role・PDP/JIT 厳格化（第5章）
- `server/services/iamService.cjs` / `changeRoleService.cjs` / `jitLeaseService.cjs` / `pdpPolicyRepository.cjs`
- `server/routes/iamChangeRole.cjs` / `pdpGovernance.cjs` / `corePlugins.cjs` / `mcpServers.cjs`
  - Zero Standing Privileges（通常ログインは `base_role: 'user'` 固定）、統制系 4 ロール＋`mcp-admin` / `knowledge-admin`＋JIT 編集 2 ロール（`mcp-pdp-editor` / `knowledge-pdp-editor`）。
  - ハードコード SoD 5 不変条件、`approval_requests`（一方向遷移トリガー＋同一トランザクション原子消費）による 4-eyes 承認、Solo / Enterprise Strict 両モード、TTL 定期スイープ（60 秒間隔）＋再昇格・ログアウト時の旧ロールセッション自動失効。
  - 業務ロール付与 `PUT /api/users/:id/role`（`iam-admin` 限定・特権ロール拒否・テナント境界・DB 層 `SECURITY DEFINER` 多層検証・fail-closed 監査）、`GET /api/workspaces`、`mcp_servers` ワークスペース境界分離。
  - 名前空間別 `pdp_policies` CRUD・Dry-Run 差分プレビュー・楽観的ロック・前方適用ロールバック、および `ZtaPolicyMatrixTab` の `/api/pdp/policies` 経由保存＋WS 単位ランタイム PEP マージ同期（ワイルドカード `*`・ドメイン越境・WS 越境を 403 遮断）。

### 1.3 Phase 2C：改ざん検知付き監査ログ基盤（第6章）
- `server/services/auditService.cjs` / `server/routes/audit.cjs` / `server/routes/ztaAudit.cjs` / `server/auditDb.cjs`
  - RFC 8785 JCS + SHA-256 ハッシュチェーン、WORM トリガー、外部アンカー検証、機密情報自動マスキング、ロール別・ワークスペース別隔離（`/api/zta/audit/logs`・`/summary` の WS/ドメイン fail-closed フィルタ含む）。

### 1.4 Phase 3：フロントエンド UI 刷新 ＆ コントラスト・ハーネス
- `src/utils/privilegedFetch.js` / `src/utils/dpopClient.js`
- `src/components/ReauthPasskeyModal.jsx`（`createPortal` 化・7 要素 WYSIWYS 表示）
- `src/components/ChangeRoleSwitcher.jsx`（6 ロール＋承認済み `*-pdp-editor` JIT リース切替、WS 選択、理由テンプレート、残り TTL カウントダウン、即時復帰、期限切れローカルクリア）
- `src/apps/AuditConsole/AuditConsole.jsx`（System Setting から独立したロール別監査コンソール、日本語未昇格ガイダンス、Change Role 自動再読込、W12 異常アラート、ハッシュチェーン検証、CSV/JSON エクスポート）
- `src/apps/SystemSettings.jsx` / `TenantGovernanceTab.jsx` / `WorkspacePdpTab.jsx` / `UsersTab.jsx` / `GeneralTab.jsx` / `ZtaPolicyMatrixTab.jsx` / `McpConnectionsTab.jsx` / `AiHubTab.jsx`（ユーザー設定・テナント管理［WS 非依存］・ワークスペース設定［WS 依存］の 3 責務分離、`assumeable_roles` 付与・剥奪パネル、4-eyes 承認フォーム、AAGUID プロバイダー名表示、2 ステップ複数パスキー登録）
- **UI コントラスト防止ハーネス**: `src/index.css`（`@layer base` でのフォームライト標準化）＋ `scripts/check-ui-contrast.mjs`（`npm run check:contrast` を `npm run build` へ組込）。

---

## 2. 実施したテスト・検証一覧

### 2.1 セキュリティ自動テスト（Phase 4 ＆ UAT 最終実測）
| 検証項目 | コマンド / 手法 | 結果 |
| :--- | :--- | :---: |
| **PostgreSQL 16 実機テスト（TC-01〜TC-20 ＋ 回帰）** | 新規 `postgres:16-alpine` (`docker-compose.test.yml`) 起動 ＋ `REQUIRE_PG_TESTS=1 npm run test:security` | ✅ **23 pass / 0 fail / 0 skip** |
| **PG16 マルチロール実プール検証** | `DB_MULTI_ROLE_ENABLED=true` にて `ea_app_role` の `mcp_servers (id, workspace_id)` 列限定 SELECT 許可・`endpoint_url` `permission denied (42501)` 確認 | ✅ **PASS** |
| **PG16 DB 層レッドチーム攻撃 SQL** | 攻撃シナリオ A1〜A8・B1（TEMP 乗っ取り）・C1・D1・D2・`attack3/4/5`（別テナント/特権昇格試行） | ✅ **全件拒否** |
| **AI-SAST 監査（第4章 カテゴリ 1〜10）** | Claude Opus 5.5 High ＋ 5 専門 SAST ヘルパーによる多段階静的・動的監査 | ✅ **PASS（Critical 0 / Major 0）** |
| **フロントエンド Lint・コントラスト・ビルド** | `npm run build`（`eslint . && npm run check:contrast && vite build`） | ✅ **EXIT 0（0 errors / コントラスト違反 0 件 / 61 ファイル検査）** |
| **`srcDoc` 残存検査** | `grep -rn "srcDoc\|srcdoc" src` | ✅ **0 件** |

### 2.2 ローカル Docker 実機動作確認（`http://localhost:8080`）
- `docker-compose.full.yml` で全 9 コンテナ（`macosui-local`, `zta-mcp-gateway`, MCP サーバー群, ウィジェットプラグイン群）を起動し、全 6 MCP サーバーの ZTA JWT/SSE 接続（エラー 0 件）を確認。
- **パスキー実機テスト（Chrome ＋ Apple iCloud キーチェーン）**:
  - 1 台目（Chrome / Google パスワード マネージャー）および 2 台目（Apple iCloud キーチェーン）の 2 ステップ複数パスキー登録成功を確認。
  - ログアウト・セッション失敗時のレガシー `token` Cookie クリア不具合を修正確認。
- **Change Role ＆ 専用監査コンソール実機テスト**:
  - `audit-admin` / `iam-admin` / `pdp-admin` 切替、WORM 監査ログ一覧・差分表示・`DENY` 記録を確認。
  - `GET /api/auth/active-role` の `assumeable_roles` / `active_session` 形式不一致を修正確認。
- **AI Hub（Gemini API キー登録 ＆ 動的モデル一覧取得）**:
  - `iam-admin` での `POST /api/config` 保存権限漏れ（フロントエンド `handleSaveSettings` およびバックエンド `hasControlAssumed`）を修正し、サービスアカウントにバインドされた GCP `AQ.` 認可キー（`Gemini API` 制限）で最新 Gemini モデル一覧の動的取得成功を確認。
- **UI 視認性改善**:
  - macOS ダークモード時のフォーム黒背景＋黒文字、および明るい壁紙上の MenuBar 白背景＋白文字を修正し、`scripts/check-ui-contrast.mjs` で再発を自動ブロック。

### 2.3 Swarm UAT（受入テスト）検証＆修正ループ（全 8 ラウンド）
- **テストケース設計（Gemini 4 Neon）**: 実運用 7 領域・**34 ケース**（認証・パスキー 6 / Change Role 4 / IAM Admin 7 / PDP・JIT 6 / 監査コンソール 5 / AI Hub・MCP 3 / UI 連動・視認性 3）を策定。
- **検証（Claude Opus 5.5 High ＋ 5 並列ヘルパー）→ 修正（Gemini 4 Hydrogen）→ 再検証**:
  - **Round 1**: P0 9 件（`U-01`〜`U-09`：4-eyes `REAUTH_INTENTS` 欠落、`assumeable_roles` / 承認 UI 欠如、`ChangeRoleSwitcher` の `*-pdp-editor` / `active_jit_leases` 未対応、WS 未選択、PDP 初期シード・作成 UI 欠如、`mcp-admin` 403 / `iam-admin` SoD 違反、`PUT /api/users/:id/role`、運用モード UI 権限制御）＋ セキュリティ・UX P1 18 件を検出・一括修正。
  - **Round 2〜4**: 4-eyes パスキーポリシー緩和の同一 Tx 原子消費（`R-P0-1`）、`005_uat_hardening.sql` 新規 PG16 initdb 修正・`iam_update_user_business_role` 内部多層検証（`R2-P0-1/2/3`）、`knowledge-pdp-editor` 越境読取遮断（`B4-1`）、`ZtaPolicyMatrixTab` の `/api/pdp/policies` 統一＋PEP 同期（`B4-2`）、`ragAiProvider` キー整合（`B4-3`）を修正・回帰テスト追加。
  - **Round 5〜8**: `corePlugins.cjs` の誤挿入除去＋スモークテスト追加（`R5-P0-1`）、`pdpPolicyRepository.cjs` のワイルドカード拒否・WS 所属検証・WS 単位マージ同期・COMMIT 後 fail-closed 同期（`R5-M1..M3`, `R6-M1/M2`）、ロール分離 PG 向け `ea_app_role` 列限定 `GRANT SELECT (id, workspace_id)`（`R7-M1`）を完了し、**Round 8 で最終 UAT PASS**。
  - **追加実機テスト対応（v2.0.0-beta.1 リリース前）**: `UsersTab.jsx` へ Permission Boundary（権限上限）確認・変更 UI および Active Users 行への上限・管理ロールバッジ併記を追加、ライト背景上の赤／緑バナー配色修正、および `scripts/check-ui-contrast.mjs` への半透明カラー背景＋淡色文字検知ルール追加を完了。

---

## 3. 持ち越し軽微 Minor（非ブロッカー・次期改善候補）
- `pdpPolicyRepository.cjs`: COMMIT 後の `RBAC_POLICIES` 同期失敗時の再同期リトライ／更新ロック導入。
- `mcpServers.cjs`: `workspace_id` が NULL の場合のさらなる厳格化（現状はセッション WS 必須化済み）。
- 開発ツール強化: `server/` 配下への ESLint (`no-undef`) 適用、および CI での `DB_MULTI_ROLE_ENABLED=true` 込み `test:security` 常時実行。
- 既存 Phase 4 持ち越し軽微項目（`m-3 / m-4 / m-7 / m-8 / m-10 / m-11 / m-12`）。

---

## 4. テスト再現コマンド

```bash
# 1. Lint + UI コントラストハーネス + フロントエンドビルド
npm run build

# 2. SQLite モードでのセキュリティ自動テスト
npm run test:security

# 3. PostgreSQL 16 実機（FORCE RLS / NOBYPASSRLS / SECURITY DEFINER）全件テスト
docker compose -p ea-pg-test -f docker-compose.test.yml up -d --wait
REQUIRE_PG_TESTS=1 npm run test:security
docker compose -p ea-pg-test -f docker-compose.test.yml down -v

# 4. ローカルフルスタック起動
docker compose -f docker-compose.full.yml up -d --build
```
