# Entra ID セットアップガイド

`entra-signin-mcp` が Microsoft Graph API 経由でサインインログやリスク情報を読み取るための、Microsoft Entra ID 側のアプリ登録・権限付与・認証資格情報の設定手順を説明します。

---

## 1. 前提条件

- **単一テナント・App-Only（Client Credentials）認証**: ユーザー対話ログインではなく、サービスプリンシパルとして Microsoft Graph API を呼び出します。
- **管理者権限**: アプリ権限に対する「管理者の同意（Admin Consent）」を行うため、グローバル管理者または特権ロール管理者等の権限が必要です。
- **ライセンス要件**:
  - サインインログ・ディレクトリ監査ログ・ユーザー情報等は Entra ID P1 以降で利用可能です。
  - `entra_get_risk_events`（`identityProtection/riskDetections` および `identityProtection/riskyUsers`）を利用するには **Microsoft Entra ID P2** ライセンスが必要です。

---

## 2. Entra ID アプリの登録

1. [Microsoft Entra 管理センター](https://entra.microsoft.com/) にサインインします。
2. **ID** → **アプリケーション** → **アプリの登録** → **新規登録** を開きます。
3. 以下の内容で登録します。
   - **名前**: 例 `entra-signin-mcp-readonly`
   - **サポートされているアカウントの種類**: **この組織ディレクトリのみに含まれるアカウント（単一テナント）**
   - **リダイレクト URI**: 設定不要（空欄）
4. 登録完了後、**概要** 画面から以下の 2 つの GUID を控えます。
   - **ディレクトリ (テナント) ID** → `.env` の `AZURE_TENANT_ID`
   - **アプリケーション (クライアント) ID** → `.env` の `AZURE_CLIENT_ID`

---

## 3. Microsoft Graph アプリケーション権限の付与と管理者の同意

1. 作成したアプリの **API のアクセス許可** → **アクセス許可の追加** → **Microsoft Graph** → **アプリケーションの許可** を選択します。
2. 以下の **8 つの Read-Only 権限** をすべて追加します。

| アプリケーション権限 | 主な用途 | 対応ツール |
| :--- | :--- | :--- |
| `AuditLog.Read.All` | サインインログ（v1.0 / beta）およびディレクトリ監査ログの取得 | `entra_search_sign_ins`, `entra_get_user_sign_in_baseline`, `entra_correlate_ip_activity`, `entra_search_directory_audits` |
| `IdentityRiskEvent.Read.All` | Entra ID Protection（P2）のリスク検出取得 | `entra_get_risk_events` |
| `IdentityRiskyUser.Read.All` | Entra ID Protection（P2）のリスクユーザー取得 | `entra_get_risk_events` |
| `User.Read.All` | ユーザー基本情報・アカウント有効状態・最終パスワード変更日時の取得 | `entra_get_user_security_profile`, `entra_get_user_oauth_grants` |
| `UserAuthenticationMethod.Read.All` | 登録済み MFA / 認証方法一覧の取得 | `entra_get_user_security_profile` |
| `RoleManagement.Read.Directory` | 割り当て済み管理者ロール（推移的メンバーシップ含む）の取得 | `entra_get_user_security_profile` |
| `DelegatedPermissionGrant.Read.All` | OAuth2 委任権限の同意一覧取得 | `entra_get_user_oauth_grants` |
| `Application.Read.All` | OAuth 同意先アプリの Service Principal 表示名解決 | `entra_get_user_oauth_grants` |

3. 追加後、必ず **「`<テナント名>` に管理者の同意を与えます」** をクリックし、すべての権限の状態が緑色のチェック（付与済み）になったことを確認します。

> **設計方針（除外している権限）**  
> 本サーバは調査専用の完全 Read-Only ツールとして設計しているため、パスワードリセットやセッション失効などの書き込み権限（`*.ReadWrite.*`）や、メール本文を閲覧できる `Mail.Read` 等は一切要求しません。

---

## 4. 認証資格情報の設定

以下のいずれかの方式を選択して設定します。本番・継続運用では **証明書認証** を推奨します。  
※ `AZURE_CLIENT_CERTIFICATE_PATH` と `AZURE_CLIENT_SECRET` の両方が設定されている場合は、**証明書認証が優先** されます。

### 方式 A: 証明書認証（本番推奨）

秘密鍵をローカルに保持し、公開証明書のみを Entra ID に登録する方式です。`azure-identity` の `CertificateCredential` を使用し、PEM 形式（秘密鍵＋証明書）または PFX（PKCS#12）形式に対応しています。

#### 1. 自己署名証明書の作成例（PEM 形式）

```bash
# 秘密鍵と自己署名公開証明書を作成（有効期限 365 日）
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout entra-signin-mcp.key \
  -out entra-signin-mcp.crt \
  -days 365 \
  -subj "/CN=entra-signin-mcp"

# azure-identity 用に秘密鍵と証明書を 1 つの PEM ファイルへ結合
cat entra-signin-mcp.key entra-signin-mcp.crt > entra-signin-mcp.pem

# パーミッションを所有者のみ読み取り可に制限
chmod 600 entra-signin-mcp.key entra-signin-mcp.pem
```

> **秘密鍵ファイルの保管場所**  
> `.gitignore` で `*.pem` / `*.pfx` / `*.key` は除外されていますが、誤コミット防止のためリポジトリ外（例: `~/.config/entra-signin-mcp/cert.pem`）に配置することを推奨します。

#### 2. Entra ID への公開証明書アップロード

1. 登録したアプリの **証明書とシークレット** → **証明書** タブ → **証明書のアップロード** を開きます。
2. 作成した公開証明書（`entra-signin-mcp.crt`）をアップロードします（秘密鍵を含む `.pem` / `.key` はアップロードしないでください）。

#### 3. `.env` の設定

```dotenv
AZURE_TENANT_ID=<テナントID>
AZURE_CLIENT_ID=<クライアントID>
AZURE_CLIENT_SECRET=
AZURE_CLIENT_CERTIFICATE_PATH=/home/<user>/.config/entra-signin-mcp/entra-signin-mcp.pem
# 秘密鍵・PFX にパスフレーズを設定している場合のみ指定
AZURE_CLIENT_CERTIFICATE_PASSWORD=
```

---

### 方式 B: クライアントシークレット（検証・開発向け）

1. 登録したアプリの **証明書とシークレット** → **クライアント シークレット** タブ → **新しいクライアント シークレット** を作成します。
2. 作成直後に表示される **値（Value）** をコピーします（シークレット ID ではありません）。
3. `.env` に設定します。

```dotenv
AZURE_TENANT_ID=<テナントID>
AZURE_CLIENT_ID=<クライアントID>
AZURE_CLIENT_SECRET=<コピーしたシークレットの値>
AZURE_CLIENT_CERTIFICATE_PATH=
```

> シークレットには有効期限があります。期限切れ前にローテーションしてください。

---

## 5. 疎通確認とよくある認証エラー

`.env` を設定したら、`stdio` モード（MCP クライアントからの自動起動）または Streamable HTTP モードで起動し、`entra_search_sign_ins` 等を呼び出して疎通確認します。

```bash
# ローカルで HTTP サーバとして起動確認する場合
uv run entra-signin-mcp --transport http
```

起動ログ例:
```text
INFO entra_signin_mcp: Starting entra-signin-mcp (Streamable HTTP) at http://127.0.0.1:8765/mcp (bearer_auth=False)
```

### よくあるエラーと対処

| 症状 / HTTP ステータス | 主な原因 | 対処方法 |
| :--- | :--- | :--- |
| `Missing Microsoft Entra ID credentials` | `.env` の必須項目が未設定 | `AZURE_TENANT_ID`、`AZURE_CLIENT_ID`、および `AZURE_CLIENT_SECRET`（または `AZURE_CLIENT_CERTIFICATE_PATH`）を確認 |
| `Failed to acquire Microsoft Graph access token` / HTTP `401` | シークレット誤り・期限切れ、証明書不一致、テナント ID 誤り | シークレットの値（ID ではなく Value）や有効期限、証明書の配置パス・パーミッションを確認 |
| HTTP `403` (`Authorization_RequestDenied`) | 必要な Graph アプリケーション権限が不足、または **管理者の同意** が未実施 | Entra 管理センターで対象権限が「付与済み」になっているか確認（権限反映には数分かかる場合があります） |
| `entra_get_risk_events` のみ HTTP `403` | Entra ID P2 ライセンス未契約、または `IdentityRiskEvent.Read.All` / `IdentityRiskyUser.Read.All` 未付与 | テナントの Entra ID P2 ライセンスと 2 つの Identity Protection 権限の同意状態を確認 |
| HTTP `429`（レート制限） | 短時間に大量の Graph API リクエストが発生 | 自動リトライ上限を超えた場合は `hours_back` / `days_back` や `max_results` を絞って再実行 |
