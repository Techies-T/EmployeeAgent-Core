# 🛡️ EmployeeAgent-Core (EA-Core v2.0.0-beta.10)

**Zero Trust Architecture (ZTA) 準拠・エンタープライズ AI エージェント デスクトップ OS & モジュラー MCP プラットフォーム**

[![Version](https://img.shields.io/badge/version-EA--Core%202.0.0--beta.10-orange.svg)](./CHANGELOG.md)
[![Architecture](https://img.shields.io/badge/Security-Zero%20Trust%20(NIST%20SP%20800--207)-emerald.svg)](#1-ea-core-とは何か--ea-core-でできること)
[![Protocol](https://img.shields.io/badge/MCP-OAuth%202.0%20JWT%20%2B%20SSE-purple.svg)](#3-同梱-mcp-サンプルデータnpb-プロ野球--デジタル庁-行政手続データ)
[![SupplyChain](https://img.shields.io/badge/Plugin%20Security-PQC%20Hybrid%20%2B%20Cosign%20OIDC-indigo.svg)](#macosui-community-から移行される方へモジュラー構成への進化)

**EmployeeAgent-Core (`EA-Core`)** は、企業内のデータベース（MariaDB / **AWS Aurora MySQL / AWS RDS MariaDB・MySQL [IAM 認証]**）・業務システム・社内ナレッジを **Zero Trust Architecture (ZTA)** の厳格なガバナンス下で AI エージェント（Google Gemini / Anthropic Claude / ローカル LLM Gemma 4）と安全に接続する Web デスクトップ OS 基盤です。

---

## 🚀 EA-Core v2.0.0 (Beta) エンタープライズ ZTA セキュリティ刷新

> [!NOTE]
> **`v2.0.0-beta.1`** は、従来の常時管理者（Standing Admin）モデルから **NIST SP 800-207 / Zero Standing Privileges (ZSP)** 準拠のエンタープライズ統制基盤へ全面刷新したメジャーバージョンアップ（ベータ版）です。詳細な検証記録は [WalkThrough ドキュメント](./docs/feat-zta-least-privilege-pdp-passkey-audit.WalkThrough.md) をご参照ください。

### 1. 最小権限の原則・職務分離 (SoD)・Change Role 導入
* **Zero Standing Privileges (ZSP)**: 常時 `admin` を廃止し、全ユーザーは平常時 `user`（＋非特権の業務ロール）でログインします。管理操作が必要なときのみ、メニューバーの **Change Role** から対象ロール（`iam-admin`, `pdp-admin`, `audit-admin`, `mcp-admin`, `knowledge-admin`, `root-breakglass`）へ一時昇格します（作業時間上限：`15 / 30 / 60 / 120 分`、`root-breakglass` は最大 30 分）。
* **Change Role 自動復帰と離席ソフトロック（自動ログアウト）の連動仕様**:
  * **Change Role の有効期限満了**（固定上限）：作業を続けていても指定時間到達で通常権限（`user`）へ自動復帰します。**通常ログインセッションには一切影響せず**（ロックもログアウトもされません）、画面右上に自動復帰トーストが表示されます。
  * **無操作ソフトロック／自動ログアウト**（スライディング方式）：最後の操作（iframe 内操作・別タブ作業・実操作 API 実行を含む）から `sessionIdleMinutes`（既定 **10 分**、1〜60 分で設定可）経過するとソフトロック画面（HTTP `423 Locked`）となり、`sessionLockMaxCount`（既定 **3 回**、1〜24 回で設定可 → 既定 **計 30 分**）到達で完全自動ログアウトします。
  * **ZTA 安全連動（離席時の特権即時復帰）**: 昇格中に離席してソフトロックが発火した場合、**残り作業時間にかかわらず昇格中の Change Role（および紐付き JIT リース）をサーバー・フロント双方で即時通常権限へ自動復帰（`REVOKED`＋監査記録）** し、ロック画面上にその旨を明記します。管理操作を再開したい場合は、パスキーでロック解除後に再度 Change Role を実行してください（操作を継続している間はソフトロックは発火せず、指定時間まで連続作業可能です）。
* **Permission Boundary（権限上限）**: 4段階の権限境界（`standard-user-boundary` / `domain-admin-boundary` / `control-admin-boundary` / `breakglass-boundary`）を API 層・DB 層双方で強制適用し、一般ユーザーからの自己昇格を構造的に遮断します。
* **Solo / Enterprise Strict デュアル運用モード & 4-eyes 二重承認**: 少人数・検証向けの `solo` モードと、本番統制向けの `enterprise_strict` モードを搭載。`enterprise_strict` では統制ロール付与・Boundary 引き上げ・モードダウングレードに第二承認者による **4-eyes 承認** とパスキー再認証を必須化しています。

### 2. PDP 厳格化・JIT 時限権限委任・PostgreSQL 16 `FORCE RLS`
* **名前空間・ドメイン別 PDP ポリシー管理**: `mcp` / `knowledge` / `iam` / `system` ドメインごとにポリシーを分離し、バージョニング・変更前プレビュー・ワンクリックロールバックに対応しました。
* **JIT（Just-In-Time）リース承認フロー**: `pdp-admin` による時限編集リース（`mcp-pdp-editor` / `knowledge-pdp-editor` 等）の申請承認・プッシュ付与・強制失効を実装しました。
* **DB 層多層防御（PostgreSQL 16）**: `FORCE ROW LEVEL SECURITY`、`NOBYPASSRLS` ランタイムロール、最小権限の列レベル GRANT、`NOLOGIN` テーブル所有者分離により、アプリケーション層突破時でもテナント・ワークスペース越境や不正更新を DB 層で拒否します。

### 3. WORM ハッシュチェーン監査ログ ＆ 独立監査コンソール
* **改ざん検知・追記専用（WORM）**: RFC 8785 JCS 正規化 ＋ SHA-256 ハッシュチェーン、DB トリガーによる `UPDATE`/`DELETE` 全面禁止、外部アンカー検証、および監査記録失敗時の fail-closed ロールバックを実装しました。
* **独立・専用監査コンソール**: System Settings から独立した専用アプリ（メニューバー「監査」）として刷新し、ロール別スコープ（`audit-admin`, `iam-admin`, `pdp-admin`, `mcp-admin`, `knowledge-admin`）に応じた監査ログ検索・整合性検証・証跡エクスポートを提供します。

### 4. WebAuthn / FIDO2 パスキー端末認証の全面刷新
* **`@simplewebauthn/server` 移行 ＆ 7要素コンテキスト結合 (`reauth_proof`)**: 機微な管理操作ごとに `tenant_id / workspace_id / actor_id / intent / target / grantee / nonce` を SHA-256 でチャレンジへ結合し、WYSIWYS モーダルでパスキー生体認証（`UV=1`）を強制します。
* **セッション防御強化**: バックドア封鎖、Refresh Token Rotation ＋ Reuse Detection、DPoP 検証、クローン検知（SignCount 凍結）、4-eyes Recovery Token、Chrome パスワードマネージャー／Apple iCloud キーチェーン／ハードウェアキーの複数端末登録に対応しました。
* **UI コントラスト防止ハーネス (`npm run check:contrast`)**: ビルド時に低コントラスト配色を自動検知する静的解析ハーネスを導入しました。

---

## 🔄 `MacOSUI-Community` から移行される方へ（モジュラー構成への進化）

以前の **`MacOSUI-Community`** は、チャット・MCP クライアント・各種業務アプリがすべて 1 つに同梱された **モノリシック構成** でした。
現在の **`EmployeeAgent-Core (EA-Core)`** では、保守性・セキュリティ・独立バージョンアップ性を高めるため、以下の **シンプルコア ＋ プラグイン Store 構成** へ進化しています：

| 区分 | コンポーネント | 役割・インストール方法 |
| :--- | :--- | :--- |
| **ベース構成（最初に EC2 へ導入）** | **`EA-Core` 本体**（ノーマルチャット ＋ ナレッジ＆RAG 機能）<br>**`ZTA-MCP-Gateway`**（OAuth JWT ＋ SQL ファイアウォール）<br>**`ea-plugin-updater`**（Store からのワンクリック導入・VUP サイドカー）<br>**`aurora-rds-mcp`**（AWS Aurora / RDS IAM 認証 MCP サーバー） | 本リポジトリ（`EmployeeAgent-Core`）を EC2 へ 1 度セットアップするだけで稼働します。 |
| **独立ウィジェット（Store から必要に応じて追加）** | 🔌 **[ea-widget-mcp-chat](https://github.com/Techies-T/ea-widget-mcp-chat)**（ZTA MCP データ分析クライアント）<br>🏢 **[ea-widget-virtual-office](https://github.com/Techies-T/ea-widget-virtual-office)**（バーチャルオフィス & DM）<br>その他アドオンウィジェット | **EC2 へのコマンド入力は不要** です。<br>管理画面の **「⚙️ System Settings」 ➔ 「🧩 Widget Store」** からワンクリックで **インストール・アップデート（VUP）・解除** できます（Sigstore Cosign 証明書検証 ＋ PQC Hybrid 署名検証＋失敗時自動ロールバック対応）。 |

> [!TIP]
> 各ウィジェットの詳細仕様や個別開発手順は、上記の各ウィジェットリポジトリの `README.md` をご参照ください。お客様環境への導入は **「まず EC2 に EA-Core ベースを入れる ➔ あとはブラウザの Widget Store から必要なウィジェットを入れる」** という流れで統一できます。

---

## 📑 目次

0. [EA-Core v2.0.0 (Beta) エンタープライズ ZTA セキュリティ刷新](#-ea-core-v200-beta-エンタープライズ-zta-セキュリティ刷新)
1. [EA-Core とは何か / EA-Core でできること](#1-ea-core-とは何か--ea-core-でできること)
2. [ウィジェット単位での段階的な機能拡張アーキテクチャ](#2-ウィジェット単位での段階的な機能拡張アーキテクチャ)
3. [同梱 MCP サンプルデータ（NPB プロ野球 & デジタル庁 行政手続データ）](#3-同梱-mcp-サンプルデータnpb-プロ野球--デジタル庁-行政手続データ)
4. [システム要件と MariaDB について](#4-システム要件と-mariadb-について)
5. [ローカル PC で Fork / Clone してテストする方法（クイックスタート）](#5-ローカル-pc-で-fork--clone-してテストする方法クイックスタート)
6. [さくらインターネット VPS へのデプロイ手順](#6-さくらインターネット-vps-へのデプロイ手順)
7. [AWS (EC2) へのデプロイ手順](#7-aws-ec2-へのデプロイ手順)
8. [初期 Activation（アクティベーション）の仕方とソフトウェアのアップデート（VUP）方法](#8-初期-activationアクティベーションの仕方とソフトウェアのアップデートvup方法)

---

## 1. EA-Core とは何か / EA-Core でできること

企業の AI 導入において最大の障壁となる「**AI が社内 DB にどんな SQL を投げたか分からない**」「**権限のない社員が AI 経由で機密テーブルを参照してしまう**」「**分析結果がその場限りで流れてしまい全社ナレッジにならない**」という課題を、OS レベルの UI と ZTA ゲートウェイの統合によって解決します。

```mermaid
flowchart LR
    subgraph Client["🖥️ EA-Core デスクトップ UI"]
        User["👤 社員 (Google OAuth / Passkey)"]
        Chat["💬 ノーマルチャット"]
        MCP["🔌 MCP クライアント (GenUI 分析)"]
        KB["📚 ナレッジベース & RAG"]
        Brief["🏛️ 経営会議ブリーフィング"]
    end

    subgraph CoreServer["⚙️ EA-Core API Server (PEP / PDP)"]
        RBAC["🛡️ ZTA RBAC / PDP 認可エンジン"]
        AuditCore["📋 本体セキュリティ監査 DB"]
        Share["🔗 共有レポート配信 (/shared/:uuid)"]
    end

    subgraph ZTAStack["🛡️ ZTA-MCP-Gateway (:8085)"]
        OAuth["🔑 A2A OAuth 2.0 JWT 検証"]
        SQLFW["🔥 SQL ディープインスペクション & ファイアウォール"]
        Catalog["📑 YAML カタログ整合性検証 (逸脱検知)"]
        AuditGW["🔍 ゲートウェイ トランザクション監査ログ"]
    end

    subgraph DataSources["🗄️ データソース & MCP サーバー群"]
        MariaMCP["⚾ MariaDB MCP Server (:33060)"]
        MariaDB[("🐬 MariaDB 10.11\n(NPB 2024-2026 / 業務DB)")]
        AdminMCP["🏛️ デジタル庁 行政手続 MCP (:33070)"]
    end

    User --> Chat & MCP & KB & Brief
    MCP --> RBAC
    RBAC -->|"_zta_context (社員メール・ロール伝播)"| OAuth
    OAuth --> SQLFW --> Catalog --> AuditGW
    AuditGW --> MariaMCP --> MariaDB
    AuditGW --> AdminMCP
    MCP -->|"メタデータ + 共有URL保存"| KB --> Brief
    KB --> Share
```

### 主な機能

1. **🔌 ZTA 準拠 MCP クライアント & GenUI インタラクティブダッシュボード自動生成**
   - 自然言語で分析指示を出すだけで、AI が MCP サーバー経由で DB から実データを抽出し、Tailwind CSS + Chart.js による**タブ切り替え・クリック連動型のインタラクティブ HTML ダッシュボード（GenUI）**を自動生成します。
   - **ZTA 厳格データ分離**: システムプロンプトにはスキーマ定義（テーブル名・カラム名）のみを保持し、実データ数値は一切含めません。権限がない場合や DB 未接続時に AI がプロンプト知識から数値を捏造・漏洩することを防ぎます。
2. **🛡️ ZTA-MCP-Gateway による SQL 監査・ファイアウォール・逸脱検知（エンドユーザー完全追跡）**
   - すべての MCP 通信は OAuth 2.0 (`Client Credentials` + JWT) および SSE (`GET /sse`, `POST /message`) で保護されます。
   - **社員メールアドレス単位の監査証跡**: A2A クライアント ID（`macosui-analyst` 等）だけでなく、**実際に画面を操作した社員のメールアドレス（`user_email`）・ユーザー ID・ロール**をゲートウェイ監査ログまで一気通貫で記録します。
   - **SQL ディープインスペクション & カタログ逸脱検知**: AI が発行した SQL 全文、対象テーブル、参照カラム、実行時間（ms）を記録し、YAML カタログのホワイトリストに未定義のテーブルへアクセスした場合は **「⚠️ 逸脱検知 (`UNDEFINED_TABLE_ACCESS`)」** としてリアルタイムに警告表示します。
3. **📚 ナレッジベース（RAG）& 経営会議ブリーフィング連携**
   - MCP クライアントで生成したダッシュボードや分析レポートは、ワンクリックで **プロンプト・使用 AI モデル・消費トークン数（Input/Output/Total）・EA 内共有 URL（`/shared/:uuid`）** のメタデータヘッダー付きでナレッジベースや経営会議アジェンダへ登録できます。
4. **🔐 エンタープライズ認証・セッションハイジャック検知・無操作ソフトロック／自動ログアウト**
   - WebAuthn（Passkey / 生体認証）および Google OAuth 2.0 認証、Refresh Token Rotation ＋ Reuse Detection、IP/User-Agent 変化検知、ならびにテナント共通設定可能な無操作ソフトロック＆自動ログアウト（既定：**10 分 × 3 回 ＝ 計 30 分**、離席ロック時は昇格中 Change Role を即時通常復帰）を搭載しています。

---

## 2. ウィジェット単位での段階的な機能拡張アーキテクチャ

EA-Core は、最初は最小限のシンプルな構成（**基本 4 ウィジェット**）からスタートし、組織の習熟度や用途に合わせて **後からウィジェットごとにプラグイン形式で機能拡張（アドオン追加）** できるモジュラー設計（`Widget Registry & Capability Bus`）を採用しています。

| 区分 | ウィジェット名 | パッケージ ID | 概要・拡張時の連携動作 |
| :--- | :--- | :--- | :--- |
| **基本パック標準搭載 (Core 4)** | **💬 ノーマルチャット** | `com.techies.widget.normal-chat` | 日常の対話・壁打ち用 AI チャット。ナレッジベースと自動連携し社内規定・過去レポートを参照（RAG）可能。 |
| **基本パック標準搭載 (Core 4)** | **🔌 MCP クライアント** | `com.techies.widget.mcp-client` | ZTA ゲートウェイ経由で社内 DB・業務 MCP を分析し、GenUI ダッシュボードを生成。 |
| **基本パック標準搭載 (Core 4)** | **📚 ナレッジ＆RAG** | `com.techies.widget.knowledge-rag` | 分析結果や社内ドキュメントを蓄積。トークン消費量や著者別投稿数のクロス集計 MCP ツールも内蔵。 |
| **基本パック標準搭載 (Core 4)** | **🏛️ 経営会議ブリーフィング** | `com.techies.widget.meeting-briefing` | MCP や Deep Research で作成した HTML ダッシュボードを会議アジェンダとして登録・プレゼン表示。 |
| **拡張ウィジェット (Add-on)** | **🔬 Deep Research** | `com.techies.widget.deep-research` | Web 最新検索と社内 RAG を融合した長文調査レポート＋インフォグラフィック＋HTML 自動生成ワークフロー。 |
| **拡張ウィジェット (Add-on)** | **🏢 バーチャルオフィス** | `com.techies.widget.virtual-office` | 社員のリアルタイム在席状況（Focus / Meeting / Remote / Offline）と不在時 AI 秘書による日程調整。 |
| **拡張ウィジェット (Add-on)** | **📅 カレンダー / 🌐 ブラウザ / 📝 付箋 / 🧮 電卓** | `com.techies.widget.*` | System Settings の「🧩 ウィジェット管理 (Widget Store)」からワンクリックで有効化・無効化が可能。 |

> [!TIP]
> 独自の社内業務ウィジェットを追加したい場合も、[server/services/widgetRegistryService.cjs](./server/services/widgetRegistryService.cjs) のマニフェスト定義と RBAC ポリシー（PDP）に従うだけで、ハードコードなしに Dock・権限管理画面・AI モデルルーティングへ自動統合されます。

---

## 3. 同梱 MCP サンプルデータ（NPB プロ野球 & デジタル庁 行政手続データ）

Fork / Clone した直後から MCP による高度なデータ分析・GenUI ダッシュボード生成・SQL 監査ログを試せるよう、以下の **2つの実用サンプル MCP データセット** が標準同梱されています。

### ① ⚾ NPB プロ野球公式戦データベース（2024〜2026年 マルチ年度データ / MariaDB）
- **収録テーブル**:
  - `players`（選手マスタ: 70名）
  - `teams`（セ・パ12球団マスタ）
  - `team_standings`（2024・2025・2026年 シーズン確定順位表: 36レコード）
  - `batting_stats`（2024〜2026年 主力野手成績・WAR/WAA・OPS・タイトル表彰: 45レコード）
  - `pitching_stats`（2024〜2026年 主力投手成績・防御率・WHIP・K数・タイトル表彰: 33レコード）
  - `games`（日本シリーズ・CSファイナル・交流戦等の直接対決スコア＆責任投手履歴: 16レコード）
- **試せる定型プロンプト例（MCP クライアント画面にプリセット済）**:
  - *「2025年阪神タイガース優勝の立役者（2024 vs 2025 投打総合・戦力進化ダッシュボード）」*
  - *「2026年日本シリーズ（ソフトバンク vs DeNA）戦力徹底比較」*

### ② 🏛️ デジタル庁 行政手続等の棚卸調査データ（令和6・7年度 約7.6万件）
- **概要**: 全国38府省庁・約76,275件の行政手続に関するオンライン化実施状況、年間手続件数、国民のライフイベント（死亡・相続、引越し、出生等）別分類、および紙原本（戸籍・住民票・印鑑証明等）の添付義務状況を高速集計（Polars エンジン）する MCP サーバーです。
- **試せる定型プロンプト例**:
  - *「行政手続・ライフイベント別デジタル化＆行政改革ダッシュボード」*
  - *「紙原本（戸籍・住民票）添付義務の手続き分析」*

---

## 4. システム要件と MariaDB について

### 必須ソフトウェア要件
- **Docker Engine** (v24.0 以上) & **Docker Compose** (v2.20 以上)
- **MariaDB 10.11 以上**
  - **NPB サンプルデータおよび SQL ファイアウォール検証には MariaDB が必要です。**
  - 本リポジトリのフルスタック構成（[`docker-compose.full.yml`](./docker-compose.full.yml) または [`zta-mcp-stack/docker-compose.sample.yml`](./zta-mcp-stack/docker-compose.sample.yml)）を使用すると、**公式 `mariadb:10.11` コンテナが自動起動し、初期データ（[`scripts/setup_npb_data.sql`](./scripts/setup_npb_data.sql)）も自動投入される**ため、ホスト OS 側へ個別に MariaDB をインストールする必要はありません。
  - 既存の社内 MariaDB / MySQL サーバーに接続したい場合は、`zta-mcp-stack/docker-compose.sample.yml` の `mariadb-mcp` 環境変数（`DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`）を変更するだけで接続先を切り替えられます。

### 事前準備する API キー / クレデンシャル
1. **Google Cloud OAuth 2.0 クライアント ID & シークレット**（初回 Activation 画面で登録します）
   - Google Cloud Console の「承認済みの JavaScript 生成元」に `http://localhost:8080`（本番・VPS の場合は `https://あなたのドメイン`）を追加してください。
2. **Gemini API Key**（Google AI Studio）または **Claude API Key**（Anthropic Console）
   - Activation 完了後、画面内の「System Settings」から GUI で安全に暗号化保存できます（コードや Git に API キーを含める必要はありません）。

---

## 5. ローカル PC で Fork / Clone してテストする方法（クイックスタート）

Mac / Windows (WSL2) / Linux のローカル PC 上で、**EA-Core + ZTA-MCP-Gateway + MariaDB (NPB) + デジタル庁 MCP** のフルスタック環境を 1 コマンドで起動できます。

### Step 1: リポジトリの Fork & Clone
GitHub 上で本リポジトリを **Fork** し、ローカル PC に Clone します。

```bash
git clone https://github.com/<あなたのGitHubアカウント>/EmployeeAgent-Core.git
cd EmployeeAgent-Core
```

### Step 2: フルスタック起動スクリプトの実行
以下のスクリプトを実行すると、暗号化キー（`server/development.env`）の自動生成、全 5 コンテナのビルド・起動、および MariaDB への NPB データ投入までが自動で行われます。

```bash
bash scripts/start-local.sh
```

> **補足**: ZTA-MCP-Gateway や MariaDB を含めず、EA-Core 本体のみを単体起動したい場合は `bash scripts/start-local.sh --core-only` を実行してください。

### Step 3: 動作確認URL
起動完了後、以下の URL にアクセスできます。

| サービス | ローカル URL | 説明 |
| :--- | :--- | :--- |
| **EA-Core デスクトップ画面** | http://localhost:8080 | ブラウザで開くと初回 Activation 画面が表示されます |
| **EA-Core ヘルスチェック** | http://localhost:8080/api/health | `{"status":"ok","message":"Server is running"}` |
| **ZTA-MCP-Gateway ヘルスチェック** | http://localhost:8085/healthz | `{"status":"healthy","version":"1.0"}` |
| **MariaDB (NPB DB)** | `localhost:3306` | DB名: `testdb` / User: `testuser` / Pass: `testpassword` |

---

## 6. さくらインターネット VPS へのデプロイ手順

さくらインターネットの VPS（Debian / Ubuntu 推奨、メモリ 2GB 以上）へ、ローカル PC からセキュアにフルスタック一括デプロイするスクリプト（[`scripts/deploy-staging.sh`](./scripts/deploy-staging.sh)）を用意しています。

### Step 1: さくら VPS 側の初期セットアップ（初回のみ）
1. お名前.com 等の DNS で、ドメイン（例: `ea-demo.example.com`）の A レコードをさくら VPS の IP アドレスに向けます。
2. さくら VPS のパケットフィルターで **SSH (22)**、**HTTP (80)**、**HTTPS (443)** を開放します。
3. VPS 上に Docker & Docker Compose をインストールし、Let's Encrypt 証明書を配置します（[`scripts/setup-vps.sh`](./scripts/setup-vps.sh) および [`scripts/get-letsencrypt.sh`](./scripts/get-letsencrypt.sh) が利用可能です）。

### Step 2: ローカル PC から 1 コマンドデプロイ実行
ローカル PC 上で、接続先ホスト名・ユーザー名・SSH 秘密鍵パスを指定して [`scripts/deploy-staging.sh`](./scripts/deploy-staging.sh) を実行します。

```bash
STAGING_VPS_HOST=" your-domain.example.com " \
STAGING_VPS_USER="debian" \
STAGING_SSH_KEY="$HOME/.ssh/id_ed25519_vps" \
bash scripts/deploy-staging.sh
```

#### このスクリプトが自動実行する処理（Built-in Quality パイプライン）
1. **脆弱性診断**: `npm audit --audit-level=critical` および `docker scout cves` で CRITICAL 脆弱性が 0 件であることを検証。
2. **マルチアーキテクチャビルド (`linux/amd64`)**: Apple Silicon (M1/M2/M3/M4) Mac からでも x86_64 のさくら VPS 用イメージ（`EA-Core`, `ZTA-MCP-Gateway`, `MariaDB-MCP`, `Admin-Procedures-MCP`）を高速ビルドして圧縮転送。
3. **MariaDB 自動起動 & NPB データ投入**: VPS 上で `test_mariadb` コンテナを起動し、2024〜2026 NPB 公式戦データを自動投入。
4. **永続 DB の自動バックアップ & コンテナ更新**: 既存の `database.sqlite` がある場合は自動で世代バックアップを取得した上で Web & Nginx コンテナを再起動。

---

## 7. AWS (EC2) へのインストール・デプロイ手順

AWS EC2（Amazon Linux 2023 または Ubuntu 22.04/24.04、EBS 永続ボリューム `/app/data` マウント・前段 CloudFront / ALB 構成・**SSH 不要の SSM Session Manager 接続推奨**）へ、`EA-Core`・`ZTA-MCP-Gateway`・`ea-plugin-updater`・`aurora-rds-mcp` を導入する手順です。

### Step 1: EC2 インスタンスへ接続してリポジトリを配置（初回のみ）
1. AWS コンソール（CloudShell / Systems Manager Session Manager）から EC2 へ接続します（22 番 SSH ポートの開放は不要です）。
2. 永続データ用ディレクトリ `/app/data` と配置先 `/opt/macosui/repo` を準備して Clone します。

```bash
sudo mkdir -p /app/data /opt/macosui
sudo chown -R $(id -un):$(id -gn) /app/data /opt/macosui
git clone https://github.com/Techies-T/EmployeeAgent-Core.git /opt/macosui/repo
```

### Step 2: ベース環境（EA-Core + ZTA-MCP-Gateway + Plugin Updater + Aurora/RDS MCP）を起動
```bash
cd /opt/macosui/repo

# 初回フルセットアップ（暗号化キー生成・DB 初期化・サンプル MCP 含む起動）
bash scripts/deploy-ec2.sh

# 併せて Store ワンクリック導入用サイドカーと Aurora/RDS MCP を起動
sudo docker compose -f docker-compose.full.yml up -d --build --no-deps --force-recreate macosui zta-gateway plugin-updater aurora-rds-mcp
```

起動確認：
```bash
sudo docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
```
`macosui-local`・`zta-mcp-gateway`・`ea-plugin-updater`・`aurora-rds-mcp` が `Up` になっていればベース導入完了です。

### Step 3: Widget Store から MCP チャット等の各種ウィジェットを導入（コマンド不要）
1. ブラウザで EA-Core にアクセスして初期 Activation を完了します（[セクション 8](#8-初期-activationアクティベーションの仕方とソフトウェアのアップデートvup方法) 参照）。
2. **「⚙️ System Settings」 ➔ 「🧩 Widget Store」** を開きます。
3. **「MCP クライアント (`ea-widget-mcp-chat`)」** や **「バーチャルオフィス (`ea-widget-virtual-office`)」** など、利用したいウィジェットの **「インストール」**（または **「🔄 更新確認 ➔ ⬆️ Update」**）をクリックします。
   - `ea-plugin-updater` が **Sigstore Cosign（GitHub OIDC）証明書検証 ➔ GHCR から自動 Pull ➔ コンテナ起動＆ヘルスチェック ➔ PQC Hybrid 署名検証** まで全自動で実行します。
   - 導入後は各ウィジェットカードの **「📜 証明書詳細」** からビルド元ワークフローや Rekor 透明性ログを確認できます。

### Step 4: お客様の AWS Aurora / RDS（IAM 認証）を接続する場合
1. AWS 側の IAM ロール（`rds-db:connect`）と DB ユーザー（`AWSAuthenticationPlugin`）を設定します。詳細な手順・ポリシー JSON・SQL は [`zta-mcp-stack/docs/aurora-rds-iam-setup.md`](./zta-mcp-stack/docs/aurora-rds-iam-setup.md) を参照してください。
2. ブラウザの **「⚙️ System Settings」 ➔ 「🔌 MCP サーバー接続設定」 ➔ 「+ Aurora / RDS (IAM 認証)」** を開き、エンドポイント・DB 名・IAM ユーザー名・ZTA Gateway 認証情報を入力して **Test Connection ➔ Save Connection** をクリックします。
3. テスト環境で AWS 課金なしで試す場合は、接続方式を **`sandbox_sim`** にするとローカルのシミュレーションモードですぐに動作確認できます。

---

## 8. 初期 Activation（アクティベーション）の仕方とソフトウェアのアップデート（VUP）方法

### 🔑 初回 Activation（システム初期セットアップ）の手順
新規インストール直後（データベースが空の状態）にブラウザでアクセスすると、自動的に **「System Activation（初期セットアップ）」画面** が表示されます。

1. **Google OAuth クレデンシャルの入力**
   - 画面の入力欄に Google Cloud Console で発行した **`Google Client ID`** と **`Google Client Secret`** を入力します。
2. **初期管理者（Admin）アカウントでの Google ログイン**
   - Google ログインボタンを押して認証すると、**最初にログインしたユーザーが自動的にシステム全体の最高管理者（`admin` ロール）として登録**されます。
3. **AI API キー（Gemini / Claude）の登録**
   - デスクトップ画面が開いたら、上部メニューバーまたは Dock から **「⚙️ System Settings」** を開きます。
   - **「🔑 API & AI モデル設定」** タブで `Gemini API Key`（および必要に応じて `Claude API Key`）を入力して「保存」をクリックします（API キーは `DB_ENCRYPTION_KEY` により AES-256-GCM で暗号化されて DB に保存されます）。
4. **MCP クライアントでの分析テスト**
   - Dock の **「🔌 MCP クライアント」** を開き、上部の定型プロンプトボタン（例: `2026年日本シリーズ（ソフトバンクvsDeNA）戦力徹底比較` や `行政手続・ライフイベント別デジタル化ダッシュボード`）をクリックして実行してください。
   - 実行後、**「⚙️ System Settings」 ➔ 「🛡️ セキュリティ監査ログ」 ➔ 「🌐 ZTA Gateway 監査」** を開くと、あなたのメールアドレス・発行された SQL・参照テーブル・カタログ整合性判定が記録されていることを確認できます。

---

### 🔄 ソフトウェアのアップデート（VUP）方法（Zero Data Loss 原則）

> [!IMPORTANT]
> **一度 Activation を完了した環境では、バージョンアップ（VUP）時に Activation をやり直す必要はありません。**
> 登録済みのユーザー、暗号化された API キー、ナレッジベース記事、監査ログはすべて SQLite データベース（`data/database.sqlite` または `server/database.sqlite`）に永続化されており、以下の手順でデータを 1 件も失わずに最新コードへアップデートできます。

#### ローカル PC 環境のアップデート手順
```bash
git pull origin main
bash scripts/start-local.sh
```

#### さくらインターネット VPS 環境のアップデート手順
ローカル PC で最新コードを pull（または改修）した後、デプロイスクリプトを再実行するだけです。スクリプト内で自動的にリモート DB の世代バックアップ（`database_backup_YYYYMMDD_HHMMSS.sqlite`）を作成した上でコンテナのみを最新イメージに入れ替えます。
```bash
bash scripts/deploy-staging.sh
```

#### AWS EC2 環境のアップデート手順
EC2 上で [`scripts/deploy-ec2.sh`](./scripts/deploy-ec2.sh) を実行すると、`/app/data/database.sqlite` の自動バックアップ取得 ➔ `git pull origin main` ➔ コンテナ再ビルド＆再起動 ➔ 既存ユーザーデータの生存検証までが自動で行われます。
```bash
cd /opt/macosui/repo
bash scripts/deploy-ec2.sh
```

---

## 📄 ライセンス・ドキュメント

- 変更履歴: [CHANGELOG.md](./CHANGELOG.md)
- ZTA-MCP-Gateway 仕様詳細: [zta-mcp-stack/README.md](./zta-mcp-stack/README.md)
