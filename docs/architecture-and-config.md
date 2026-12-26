# アーキテクチャ・環境変数・セキュリティ設計

`entra-signin-mcp` の内部構造、環境変数仕様、およびセキュリティ設計をまとめます。

---

## 1. システムアーキテクチャ

```mermaid
flowchart LR
    Client["MCP クライアント（Codex / Antigravity 等）"]
    subgraph LocalServer["entra-signin-mcp（stdio / localhost:8765）"]
        Transport["stdio または Starlette ASGI App（TransportSecurity + BearerAuth）"]
        MCP["MCPServer（8 Tools / 2 Prompts）"]
        Fmt["formatters / models"]
        GC["GraphClient（azure-identity + httpx）"]
        IP["ip_enrichment（ipaddress + httpx）"]
    end
    Graph["Microsoft Graph API（v1.0 / beta）"]
    IPInfo["ipinfo.io（パブリック IP のみ・任意）"]

    Client -->|"stdio（デフォルト）または Streamable HTTP"| Transport
    Transport --> MCP
    MCP --> Fmt
    MCP --> GC -->|"HTTPS + OAuth2 App-Only"| Graph
    MCP --> IP -->|"HTTPS（設定有効かつ Global IP のみ）"| IPInfo
```

### モジュール構成（`src/entra_signin_mcp/`）

| ファイル | 責務 |
| :--- | :--- |
| `__init__.py` | パッケージバージョン（`__version__`）の公開 |
| `config.py` | `pydantic-settings` による環境変数 / `.env` 読み込みとバリデーション（`Settings`） |
| `server.py` | `MCPServer` 生成、8 ツール登録、Starlette ASGI アプリ構築、`BearerTokenAuthMiddleware`、`uvicorn` 起動エントリポイント |
| `graph_client.py` | `azure-identity` による App-Only トークン取得、Graph API GET 呼び出し、429/5xx リトライ、`@odata.nextLink` ページネーション、OData エスケープ・エラー整形 |
| `models.py` | 全 8 ツールの Pydantic v2 厳格入力スキーマ（`StrictBaseModel`）と出力形式 Enum（`ResponseFormat`） |
| `formatters.py` | Graph レスポンスの正規化、ベースライン集計・IP 横断相関・パスワードスプレー検知ロジック、Markdown / JSON レンダリング |
| `ip_enrichment.py` | ローカル IP 種別分類と `ipinfo.io` による外部エンリッチメント（非パブリック IP 送信抑止） |
| `prompts.py` | 2 種の調査プレイブック（`investigate_suspicious_user`, `investigate_suspicious_ip`）の登録 |

---

## 2. 環境変数リファレンス

設定値は環境変数またはプロジェクトルートの `.env` ファイルから読み込まれます（テンプレートは [`.env.example`](../.env.example) を参照）。

### Microsoft Entra ID 認証（App-Only / 単一テナント）

| 環境変数 | 型 | 必須 | デフォルト | 説明 |
| :--- | :--- | :---: | :--- | :--- |
| `AZURE_TENANT_ID` | `string` | **必須** | `""` | Entra ID テナント ID（GUID） |
| `AZURE_CLIENT_ID` | `string` | **必須** | `""` | Entra ID アプリ登録のクライアント ID（GUID） |
| `AZURE_CLIENT_SECRET` | `string` | 条件付必須* | `""` | クライアントシークレット（証明書を使わない場合に設定） |
| `AZURE_CLIENT_CERTIFICATE_PATH` | `string` | 条件付必須* | `""` | PEM / PFX 証明書ファイルへのパス（本番推奨） |
| `AZURE_CLIENT_CERTIFICATE_PASSWORD` | `string \| null` | 任意 | `null` | 暗号化された証明書 / PFX のパスフレーズ |

\* `AZURE_CLIENT_SECRET` または `AZURE_CLIENT_CERTIFICATE_PATH` のいずれかが必須です。両方設定されている場合は **`AZURE_CLIENT_CERTIFICATE_PATH`（証明書認証）が優先** されます。

### MCP トランスポート & ローカル Streamable HTTP サーバ設定

| 環境変数 | 型 | 必須 | デフォルト | 制約・説明 |
| :--- | :--- | :---: | :--- | :--- |
| `MCP_TRANSPORT` | `"stdio" \| "http"` | 任意 | `stdio` | トランスポート方式。CLI 引数 `--transport` が指定された場合は CLI 引数が優先 |
| `MCP_HOST` | `string` | 任意 | `127.0.0.1` | （HTTP モード時）バインドするネットワークインターフェース。`127.0.0.1` / `localhost` / `::1` 以外を指定すると起動時に警告ログを出力 |
| `MCP_PORT` | `integer` | 任意 | `8765` | （HTTP モード時）待受 TCP ポート（`1`〜`65535`） |
| `MCP_STREAMABLE_HTTP_PATH` | `string` | 任意 | `/mcp` | （HTTP モード時）MCP エンドポイントパス（先頭に `/` がない場合は自動付与） |
| `MCP_API_KEY` | `string` | 任意 | `""` | （HTTP モード時）設定した場合、全リクエストに `Authorization: Bearer <MCP_API_KEY>` を必須化 |

### Microsoft Graph API チューニング

| 環境変数 | 型 | 必須 | デフォルト | 制約・説明 |
| :--- | :--- | :---: | :--- | :--- |
| `GRAPH_TIMEOUT_SECONDS` | `float` | 任意 | `30.0` | Graph API 1 リクエストあたりのタイムアウト秒数（`1.0`〜`120.0`） |
| `GRAPH_MAX_RETRIES` | `integer` | 任意 | `3` | タイムアウトおよび HTTP `429` / `503` / `504` 時の最大リトライ回数（`0`〜`10`） |
| `GRAPH_DEFAULT_MAX_PAGES` | `integer` | 任意 | `5` | `@odata.nextLink` を辿るデフォルト最大ページ数（`1`〜`50`） |

### 外部 IP インテリジェンス照会（オプション）

| 環境変数 | 型 | 必須 | デフォルト | 説明 |
| :--- | :--- | :---: | :--- | :--- |
| `ENABLE_EXTERNAL_IP_LOOKUP` | `boolean` | 任意 | `true` | パブリック IP に対して `ipinfo.io` への外部照会を許可するかどうか。`false` にすると外部通信を完全に無効化 |
| `IPINFO_TOKEN` | `string` | 任意 | `""` | `ipinfo.io` の API トークン（レート制限緩和および ASN / Privacy 情報取得向け） |

---

## 3. セキュリティ設計

### 1. 完全 Read-Only・最小権限
- すべての Graph API 呼び出しは `GET` のみであり、MCP ツールにも `readOnlyHint=True` / `destructiveHint=False` を設定しています。
- メール本文・ファイル内容にアクセスする権限（`Mail.Read`, `Files.Read.All` 等）や更新系権限は要求しません。

### 2. ローカル通信の保護（DNS Rebinding 対策 & Bearer 認証）
- デフォルトでループバック（`127.0.0.1`）にのみバインドし、外部ネットワークからの直接アクセスを防ぎます。
- MCP SDK の `TransportSecuritySettings(enable_dns_rebinding_protection=True)` を有効化し、`allowed_hosts` / `allowed_origins` を `MCP_HOST` / `localhost` / `127.0.0.1` と指定ポートに限定しています。
- `MCP_API_KEY` を設定すると `BearerTokenAuthMiddleware` が有効になり、`hmac.compare_digest()` による定数時間比較で Bearer トークンを検証します（不正時は HTTP `401`）。

### 3. クエリインジェクション対策
- OData `$filter` に埋め込む文字列値（UPN・IP・国コード・アプリ名・カテゴリ等）はすべて `escape_odata_string()` でシングルクォートをエスケープします。
- URL パスに埋め込むユーザー識別子やサービスプリンシパル ID は `encode_path_segment()`（`urllib.parse.quote(..., safe="")`）でエンコードします。

### 4. 可用性・暴走防止（リトライ & ページネーション上限）
- HTTP `429` / `503` / `504` 応答時は `Retry-After` ヘッダ（最大 60 秒にクランプ）または指数バックオフで自動リトライします。
- `@odata.nextLink` の追跡は `max_items` と `max_pages`（デフォルト `GRAPH_DEFAULT_MAX_PAGES`）の双方で上限を設け、大量ログによるタイムアウトやコンテキスト肥大化を防ぎます。

### 5. 外部 IP 照会の情報漏えい防止
- `entra_lookup_ip_info` は Python 標準ライブラリ `ipaddress` の `is_global` で事前判定し、プライベート IP・ループバック・予約済みアドレスは一切 `ipinfo.io` へ送信しません。
- 閉域環境や外部通信を完全に遮断したい環境では `ENABLE_EXTERNAL_IP_LOOKUP=false` を設定してください。
