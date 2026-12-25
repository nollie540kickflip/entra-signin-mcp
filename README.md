# entra-signin-mcp

Microsoft 365 / Entra ID の不正なサインインを調査するための **ローカル常駐（`localhost`）Streamable HTTP MCP サーバ** です。  
完全 **Read-Only**・単一テナント・アプリ認証（Client Credentials）・Entra ID P2 前提で設計しています。

## 特徴

- **Streamable HTTP (`mcp` Python SDK v2 / `MCPServer`)**: `http://127.0.0.1:8765/mcp` で待ち受け（Stateless JSON モード）
- **完全 Read-Only**: 破壊的操作やメール本文閲覧権限（`Mail.Read`）を一切要求しません
- **Entra ID P2 フル活用**: サインインログ（対話的・非対話的）、ベースライン集計、IP 横断相関、Identity Protection リスク検出・リスクユーザー、MFA/ロール構成、ディレクトリ監査、OAuth 同意確認まで一通りカバー
- **セキュリティ配慮**:
  - `127.0.0.1` バインド + DNS Rebinding 対策（`Host` / `Origin` 検証）
  - オプションの Bearer トークン認証（`MCP_API_KEY`）
  - OData `$filter` エスケープ、429 `Retry-After` リトライ、ページネーション上限ガード
  - プライベート・予約済み IP は外部照会 API へ送信しない安全設計
- **公式由来エージェントスキル同梱**（`.agents/skills/`）:
  - `mcp-builder`（Anthropic 公式 `anthropics/skills`）
  - `msgraph-sdk`（Microsoft 公式 `github/awesome-copilot`）

---

## 提供ツール & プロンプト

### MCP Tools（8種 / すべて Read-Only）

| ツール名 | 用途 |
| :--- | :--- |
| `entra_search_sign_ins` | UPN / IP / 国 / アプリ / 成否 / エラーコード / リスクレベル / 期間でサインイン検索（非対話的サインインの `beta` 切替対応） |
| `entra_get_user_sign_in_baseline` | 指定ユーザーの過去N日間の普段の傾向（国・IP・アプリ・OS・失敗率・リスク件数）を集計 |
| `entra_correlate_ip_activity` | 指定 IP から全ユーザーへのアクセスを横断集計（パスワードスプレー・侵害成功アカウント検知） |
| `entra_get_risk_events` | Entra ID Protection（P2）の `riskDetections` と `riskyUsers` を取得 |
| `entra_get_user_security_profile` | アカウント状態・最終パスワード変更・登録済み MFA 一覧・管理者ロールをまとめて取得 |
| `entra_search_directory_audits` | MFA 追加/削除、パスワードリセット、ロール変更などのディレクトリ監査ログ検索 |
| `entra_get_user_oauth_grants` | ユーザーが同意した OAuth2 委任権限とアプリ名一覧（同意フィッシング検知） |
| `entra_lookup_ip_info` | IP の種別判定およびパブリック IP の ASN / 組織 / 地域照会（`ipinfo.io`、無効化可能） |

### MCP Prompts（定型調査プレイブック 2種）

- `investigate_suspicious_user`: ユーザー単位の標準インシデント調査フロー
- `investigate_suspicious_ip`: IP 単位のテナント横断調査フロー

---

## 1. Entra ID アプリ登録と必要な権限

Microsoft Entra 管理センター → **アプリの登録** → 新規登録（単一テナント）を作成し、以下の **Microsoft Graph アプリケーション権限（Application Permissions）** を付与して **管理者の同意** を行ってください。

| 権限（Application） | 用途 |
| :--- | :--- |
| `AuditLog.Read.All` | サインインログ・ディレクトリ監査ログの取得 |
| `IdentityRiskEvent.Read.All` | P2 リスク検出（`riskDetections`）の取得 |
| `IdentityRiskyUser.Read.All` | P2 リスクユーザー（`riskyUsers`）の取得 |
| `User.Read.All` | ユーザー基本情報・アカウント状態・パスワード変更日時の取得 |
| `UserAuthenticationMethod.Read.All` | 登録済み MFA / 認証方法一覧の取得 |
| `RoleManagement.Read.Directory` | 割り当て済み管理者ロールの確認 |
| `DelegatedPermissionGrant.Read.All` | OAuth2 委任権限の同意一覧取得 |
| `Application.Read.All` | OAuth 同意アプリの Service Principal 名解決 |

※認証資格情報はクライアントシークレット（`AZURE_CLIENT_SECRET`）または証明書（`AZURE_CLIENT_CERTIFICATE_PATH`、本番推奨）のどちらにも対応しています。

---

## 2. セットアップ & 起動

```bash
# 依存関係インストール
uv sync --dev

# 環境変数ファイル作成
cp .env.example .env
# .env を編集して AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET 等を設定

# サーバ起動（デフォルト: http://127.0.0.1:8765/mcp）
uv run entra-signin-mcp
```

---

## 3. MCP クライアントからの接続設定例

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.entra_signin]
url = "http://127.0.0.1:8765/mcp"
# MCP_API_KEY を設定している場合:
# bearer_token_env_var = "ENTRA_MCP_API_KEY"
```

### Antigravity (`mcp_config.json`)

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

## 4. テスト & Lint

```bash
uv run pytest -v
uv run ruff check src tests
```
