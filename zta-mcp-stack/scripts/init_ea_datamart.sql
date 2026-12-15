-- ==============================================================================
-- EmployeeAgent-Core: Auxiliary Data Mart & Organizational RSI Schema (ea_datamart)
-- Runs idempotently on existing MariaDB instance (test_mariadb) without modifying
-- the core read-only database (testdb).
--
-- ZTA Privilege Separation:
--   - testuser       : SELECT only on testdb.* and ea_datamart.* (MariaDB MCP)
--   - datamart_ai    : SELECT + INSERT on ea_datamart.* only (draft ingestion)
--   - datamart_admin : SELECT/INSERT/UPDATE/DELETE on ea_datamart.* + SELECT on testdb.*
-- ==============================================================================

CREATE DATABASE IF NOT EXISTS ea_datamart
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

-- Dedicated ZTA DB Users (idempotent)
CREATE USER IF NOT EXISTS 'datamart_ai'@'%' IDENTIFIED BY 'datamart_ai_pw';
CREATE USER IF NOT EXISTS 'datamart_admin'@'%' IDENTIFIED BY 'datamart_admin_pw';

GRANT SELECT ON ea_datamart.* TO 'testuser'@'%';
GRANT SELECT, INSERT ON ea_datamart.* TO 'datamart_ai'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON ea_datamart.* TO 'datamart_admin'@'%';
GRANT SELECT ON testdb.* TO 'datamart_admin'@'%';
FLUSH PRIVILEGES;

USE ea_datamart;

-- 1. External Dataset Catalog (generic across NPB & Enterprise domains)
CREATE TABLE IF NOT EXISTS external_datasets (
  dataset_key VARCHAR(120) PRIMARY KEY,
  display_name VARCHAR(255) NOT NULL,
  domain VARCHAR(80) NOT NULL DEFAULT 'general',
  description TEXT,
  schema_json LONGTEXT,
  refresh_cron VARCHAR(64) DEFAULT NULL,
  refresh_enabled TINYINT(1) NOT NULL DEFAULT 0,
  last_synced_at DATETIME DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. External Dynamic Records (draft -> approved -> superseded lifecycle)
CREATE TABLE IF NOT EXISTS external_records (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  dataset_key VARCHAR(120) NOT NULL,
  entity_key VARCHAR(180) NOT NULL,
  team_or_org VARCHAR(120) DEFAULT NULL,
  effective_season VARCHAR(32) DEFAULT NULL,
  payload_json LONGTEXT NOT NULL,
  source_url VARCHAR(1024) DEFAULT NULL,
  fetched_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  status ENUM('draft', 'approved', 'rejected', 'superseded') NOT NULL DEFAULT 'draft',
  approved_by VARCHAR(255) DEFAULT NULL,
  approved_at DATETIME DEFAULT NULL,
  notes TEXT,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_ext_records_dataset_status (dataset_key, status),
  INDEX idx_ext_records_team_season (team_or_org, effective_season),
  INDEX idx_ext_records_entity (entity_key),
  CONSTRAINT fk_ext_records_dataset
    FOREIGN KEY (dataset_key) REFERENCES external_datasets(dataset_key)
    ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Organizational RSI Insights (Conversion Factors, Business Assumptions, Supersede Chain)
CREATE TABLE IF NOT EXISTS corporate_insights (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  domain VARCHAR(80) NOT NULL DEFAULT 'npb_2027',
  insight_key VARCHAR(120) NOT NULL,
  title VARCHAR(255) NOT NULL,
  rule_type ENUM('conversion_factor', 'business_assumption', 'risk_alert') NOT NULL DEFAULT 'conversion_factor',
  description TEXT,
  parameters_json LONGTEXT NOT NULL,
  preconditions_json LONGTEXT DEFAULT NULL,
  owner_department VARCHAR(120) DEFAULT 'analytics',
  confidence DECIMAL(4,2) DEFAULT 0.75,
  status ENUM('draft', 'verified', 'superseded', 'rejected') NOT NULL DEFAULT 'draft',
  supersedes_id BIGINT DEFAULT NULL,
  evidence_urls_json LONGTEXT DEFAULT NULL,
  created_by VARCHAR(255) DEFAULT 'system',
  approved_by VARCHAR(255) DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_insights_domain_status (domain, status),
  INDEX idx_insights_key (insight_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ==============================================================================
-- Seed Generic Dataset Catalog Entries (idempotent)
-- ==============================================================================
INSERT IGNORE INTO external_datasets (dataset_key, display_name, domain, description, schema_json, refresh_cron, refresh_enabled)
VALUES
  (
    'fx_usd_jpy',
    'USD/JPY 為替レート推移',
    'macro_fx',
    '公開為替APIから取得したUSD/JPYレート。外国人選手年俸および海外調達コストの円換算感度分析に使用。',
    '{"pair":"USD/JPY","rate":"number","date":"YYYY-MM-DD","provider":"string"}',
    '0 9 * * 1-5',
    1
  ),
  (
    'mlb_player_stats',
    'MLB / MiLB 公式オープンデータ成績',
    'npb_2027',
    'MLB Stats API (statsapi.mlb.com) から取得したMLB/AAA選手のWHIP・ERA・OPS・投球回・打席数データ。',
    '{"mlb_id":"number","player_name":"string","level":"MLB|AAA","role":"pitcher|batter","season":"number","whip":"number","era":"number","ops":"number","innings_pitched":"number","plate_appearances":"number"}',
    NULL,
    0
  ),
  (
    'npb_offseason_moves',
    'NPB 2026→2027 オフシーズン編成・移籍データ',
    'npb_2027',
    'FA移籍・ポスティング（MLB転出）・国内トレード・新外国人獲得と推定年俸（USD/JPY）を管理する編成データ。',
    '{"player_name":"string","team_id":"string","team_name":"string","move_type":"in_foreign|in_domestic|out_mlb|out_domestic|what_if","role":"pitcher|batter","source_league":"MLB|AAA|NPB","whip":"number|null","ops":"number|null","expected_ip":"number|null","expected_pa":"number|null","salary_usd":"number|null","salary_jpy":"number|null"}',
    NULL,
    0
  );

-- ==============================================================================
-- Seed Initial Organizational RSI Conversion Factors (verified baseline v1)
-- ==============================================================================
INSERT INTO corporate_insights (
  domain, insight_key, title, rule_type, description,
  parameters_json, preconditions_json, owner_department, confidence, status, created_by, approved_by
)
SELECT
  'npb_2027',
  'npb_win_delta_model_v1',
  'MLB/AAA→NPB セイバーメトリクス勝利数換算モデル v1',
  'conversion_factor',
  'MLBおよびAAAのWHIP/OPSをNPB基準へ換算し、1勝あたり約10点のピタゴラス係数を基準に来期勝利数増減（±Δ）を算出する初期モデル。来季実測との予実差分で自己改善（RSI）する。',
  '{"mlb_to_npb_whip_factor":0.92,"aaa_to_npb_whip_factor":0.97,"npb_avg_whip":1.24,"whip_runs_per_ip_scale":0.78,"mlb_to_npb_ops_factor":1.08,"aaa_to_npb_ops_factor":0.96,"npb_replacement_ops":0.660,"ops_runs_per_pa_scale":0.32,"runs_per_win":10.0,"default_starter_ip":135,"default_reliever_ip":50,"default_batter_pa":450}',
  '{"league":"NPB","season":"2027"}',
  '編成・アナリティクス',
  0.80,
  'verified',
  'system',
  'system'
WHERE NOT EXISTS (
  SELECT 1 FROM corporate_insights WHERE insight_key = 'npb_win_delta_model_v1' AND status = 'verified'
);

INSERT INTO corporate_insights (
  domain, insight_key, title, rule_type, description,
  parameters_json, preconditions_json, owner_department, confidence, status, created_by, approved_by
)
SELECT
  'npb_2027',
  'fx_cost_sensitivity_alert',
  '円安（1ドル150円超）による海外補強・海外調達コスト増警戒ルール',
  'business_assumption',
  'USD/JPYが150円を超える局面では、ドル建て年俸の外国人選手獲得・海外資材調達の実質円コストが想定以上に膨らみ、国内代替（FA/国内資材）との費用対効果が逆転しやすい。',
  '{"usd_jpy_alert_threshold":150.0,"baseline_fx_rate":140.0,"scenario_rates":[140,150,155,160,165]}',
  '{"macro":"USD/JPY >= 150"}',
  '財務・経理',
  0.85,
  'verified',
  'system',
  'system'
WHERE NOT EXISTS (
  SELECT 1 FROM corporate_insights WHERE insight_key = 'fx_cost_sensitivity_alert' AND status = 'verified'
);
