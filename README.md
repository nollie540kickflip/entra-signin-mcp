# entra-signin-mcp

Microsoft 365 / Entra ID の不正なサインインを調査するための **MCP サーバ** です。  
完全 **Read-Only**・単一テナント・アプリ認証（Client Credentials）・Entra ID P2 前提で設計しています。  
デフォルトは **クライアント自動起動の `stdio` モード**（ポート非公開・手動起動不要）で、必要に応じてローカル常駐の **Streamable HTTP モード** でも起動できます。

## 主な特徴

- **2 つのトランスポートに対応（`stdio` デフォルト / Streamable HTTP）**:
  - `stdio`: MCP クライアントが子プロセスとして自動起動（`uvx` 経由で GitHub から直接実行可能）
  - Streamable HTTP: `--transport http` で `http://127.0.0.1:8765/mcp` 待ち受け（Stateless JSON モード）
- **完全 Read-Only**: 破壊的操作やメール本文閲覧権限（`Mail.Read`）を一切要求しません
- **Entra ID P2 フル活用**: サインインログ（対話的・非対話的）、ベースライン集計、IP 横断相関、Identity Protection リスク検出・リスクユーザー、MFA/ロール構成、ディレクトリ監査、OAuth 同意確認まで一通りカバー
- **セキュリティ配慮**:
  - `127.0.0.1` バインド + DNS Rebinding 対策（`Host` / `Origin` 検証）
  - オプションの Bearer トークン認証（`MCP_API_KEY`）
  - OData `$filter` エスケープ、429/5xx リトライ、ページネーション上限ガード
  - プライベート・予約済み IP は外部照会 API へ送信しない安全設計

---

## ドキュメント一覧

| ドキュメント | 内容 |
| :--- | :--- |
| [Entra ID セットアップガイド](./docs/setup-entra.md) | アプリ登録、必要な 8 つの Graph アプリケーション権限、管理者の同意、証明書認証（本番推奨）/ クライアントシークレット設定、疎通確認 |
| [ツール・プロンプトリファレンス](./docs/tools-and-prompts.md) | 8 種の MCP ツールと 2 種の調査プレイブックプロンプトのパラメータ仕様、使用 Graph API、出力形式、呼び出し例 |
| [アーキテクチャ・環境変数・セキュリティ設計](./docs/architecture-and-config.md) | システム構成図、モジュール責務、全 14 環境変数のリファレンス、セキュリティ対策の詳細 |

---

## クイックスタート

### 前提条件

- Python 3.11 以上 / [`uv`](https://docs.astral.sh/uv/)
- Microsoft Entra ID P2 ライセンス（`entra_get_risk_events` による Identity Protection 調査に必要）
- Entra ID アプリ登録と Graph アプリケーション権限への管理者同意（詳細は [Entra ID セットアップガイド](./docs/setup-entra.md) を参照）

### インストール & 起動

#### 方法 A: クライアントから `stdio` で自動起動（推奨・手動起動不要）

ローカルにリポジトリを常駐起動しておく必要はありません。下記の「MCP クライアントからの接続設定例」を設定するだけで、Codex や Antigravity が自動で起動します。

#### 方法 B: ローカルで Streamable HTTP サーバとして手動起動

```bash
# 1. 依存関係インストール
uv sync --dev

# 2. 環境変数ファイル作成
cp .env.example .env
# .env を編集して AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET（または証明書パス）等を設定

# 3. Streamable HTTP サーバ起動（デフォルト: http://127.0.0.1:8765/mcp）
uv run entra-signin-mcp --transport http
```

---

## 提供ツール & プロンプト（概要）

各ツールのパラメータ詳細・呼び出し例は [ツール・プロンプトリファレンス](./docs/tools-and-prompts.md) を参照してください。

### MCP Tools（8 種 / すべて Read-Only）

| ツール名 | 用途 |
| :--- | :--- |
| `entra_search_sign_ins` | UPN / IP / 国 / アプリ / 成否 / エラーコード / リスクレベル / 期間でサインイン検索（非対話的サインインの `beta` 切替対応） |
| `entra_get_user_sign_in_baseline` | 指定ユーザーの過去 N 日間の普段の傾向（国・IP・アプリ・OS・失敗率・リスク件数）を集計 |
| `entra_correlate_ip_activity` | 指定 IP から全ユーザーへのアクセスを横断集計（パスワードスプレー・侵害成功アカウント検知） |
| `entra_get_risk_events` | Entra ID Protection（P2）の `riskDetections` と `riskyUsers` を取得 |
| `entra_get_user_security_profile` | アカウント状態・最終パスワード変更・登録済み MFA 一覧・管理者ロールをまとめて取得 |
| `entra_search_directory_audits` | MFA 追加/削除、パスワードリセット、ロール変更などのディレクトリ監査ログ検索 |
| `entra_get_user_oauth_grants` | ユーザーが同意した OAuth2 委任権限とアプリ名一覧（同意フィッシング検知） |
| `entra_lookup_ip_info` | IP の種別判定およびパブリック IP の ASN / 組織 / 地域照会（`ipinfo.io`、無効化可能） |

### MCP Prompts（定型調査プレイブック 2 種）

- `investigate_suspicious_user`: ユーザー単位の標準インシデント調査フロー（6 ステップ）
- `investigate_suspicious_ip`: IP 単位のテナント横断調査フロー（4 ステップ）

---

## MCP クライアントからの接続設定例

### `stdio` モード（推奨・手動起動不要）

#### GitHub リポジトリから `uvx` で直接実行する場合（ローカル clone 不要）

**Codex (`~/.codex/config.toml`)**:
```toml
[mcp_servers.entra_signin]
command = "uvx"
args = ["--from", "git+https://github.com/<owner>/entra-signin-mcp", "entra-signin-mcp"]

[mcp_servers.entra_signin.env]
AZURE_TENANT_ID = "<テナントID>"
AZURE_CLIENT_ID = "<クライアントID>"
AZURE_CLIENT_CERTIFICATE_PATH = "/path/to/cert.pem"
# または AZURE_CLIENT_SECRET = "<シークレット>"
```

**Antigravity (`mcp_config.json`)**:
```json
{
  "mcpServers": {
    "entra_signin": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/<owner>/entra-signin-mcp",
        "entra-signin-mcp"
      ],
      "env": {
        "AZURE_TENANT_ID": "<テナントID>",
        "AZURE_CLIENT_ID": "<クライアントID>",
        "AZURE_CLIENT_CERTIFICATE_PATH": "/path/to/cert.pem"
      }
    }
  }
}
```

> ローカルにクローン済みのリポジトリ（`.env` を配置済み）から自動起動したい場合は、`command = "uv"`、`args = ["run", "--directory", "/path/to/entra-signin-mcp", "entra-signin-mcp"]` を指定すると `.env` がそのまま読み込まれます。

### Streamable HTTP モード（`--transport http` で常駐させる場合）

**Codex (`~/.codex/config.toml`)**:
```toml
[mcp_servers.entra_signin]
url = "http://127.0.0.1:8765/mcp"
# MCP_API_KEY を設定している場合:
# bearer_token_env_var = "ENTRA_MCP_API_KEY"
```

**Antigravity (`mcp_config.json`)**:
```json
{
  "mcpServers": {
    "entra_signin": {
      "serverUrl": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer <MCP_API_KEYを設定した場合のみ>"
      }
    }
  }
}
```

---

## 開発・テスト

```bash
# ユニットテスト実行
uv run pytest -v

# Lint チェック
uv run ruff check src tests
```

### 同梱エージェントスキル（`.agents/skills/`）

開発・保守時の参照用として、以下の公式由来スキルを同梱しています。

- `mcp-builder`（Anthropic 公式 `anthropics/skills`）
- `msgraph-sdk`（Microsoft 公式 `github/awesome-copilot`）
