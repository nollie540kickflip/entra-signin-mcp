# ツール・プロンプトリファレンス

`entra-signin-mcp` が提供する **8 種の MCP Tools** と **2 種の MCP Prompts** の仕様と利用例をまとめます。

---

## 共通仕様

### 出力形式（`response_format`）

全ツール共通で `response_format` パラメータを受け付けます。

| 値 | デフォルト | 用途 |
| :--- | :---: | :--- |
| `markdown` | ○ | 人間および LLM がそのまま読みやすい要約・テーブル形式 |
| `json` | - | プログラム連携や厳密なフィールド抽出向け（整形済み JSON） |

### 入力バリデーション

- 全入力モデルは Pydantic v2 の `StrictBaseModel`（`extra="forbid"`, `str_strip_whitespace=True`）で検証され、未定義パラメータはエラーになります。
- IP アドレス入力は `ipaddress.ip_address()` で検証・正規化（IPv4 / IPv6 両対応）されます。
- 国コード（`country_code`）は 2 文字の ISO コードを受け取り、自動で英大文字へ正規化されます。

### MCP Tool Annotations

| ツール | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` |
| :--- | :---: | :---: | :---: | :---: |
| `entra_lookup_ip_info` 以外の 7 ツール | `true` | `false` | `true` | `false` |
| `entra_lookup_ip_info` | `true` | `false` | `true` | `true`（外部 `ipinfo.io` 照会あり） |

---

## MCP Tools（8 種）

### 1. `entra_search_sign_ins`

UPN・IP・国・アプリ・成否・エラーコード・リスクレベル・期間などの条件でサインインログを検索します。

- **使用 Graph API**:
  - 通常時: `GET /v1.0/auditLogs/signIns`
  - `include_non_interactive=true` 時: `GET /beta/auditLogs/signIns`（`interactiveUser` と `nonInteractiveUser` を対象）

| パラメータ | 型 | 必須 | デフォルト | 制約・説明 |
| :--- | :--- | :---: | :--- | :--- |
| `user_principal_name` | `string \| null` | - | `null` | 完全一致 UPN（最大 256 文字、例: `alice@contoso.com`） |
| `ip_address` | `string \| null` | - | `null` | 完全一致 IPv4 / IPv6 アドレス（最大 64 文字） |
| `country_code` | `string \| null` | - | `null` | 2 文字の ISO 国コード（例: `JP`, `US`, `RU`） |
| `app_display_name` | `string \| null` | - | `null` | 完全一致アプリ表示名（最大 256 文字、例: `Microsoft Teams`） |
| `status` | `"all" \| "success" \| "failure"` | - | `"all"` | 成否フィルタ（`success` は `errorCode=0`、`failure` は `errorCode!=0`） |
| `error_code` | `integer \| null` | - | `null` | 特定の AADSTS 数値エラーコード（0 以上、例: `50126`, `53003`） |
| `risk_level` | `"none" \| "low" \| "medium" \| "high" \| null` | - | `null` | `riskLevelDuringSignIn` によるフィルタ |
| `include_non_interactive` | `boolean` | - | `false` | `true` で Graph `beta` に切替え非対話的サインインも含める |
| `hours_back` | `integer` | - | `24` | 検索対象期間（時間、1〜720 = 最大 30 日） |
| `max_results` | `integer` | - | `50` | 最大取得件数（1〜200） |
| `response_format` | `"markdown" \| "json"` | - | `"markdown"` | 出力形式 |

**呼び出し例**:
```json
{
  "user_principal_name": "alice@contoso.com",
  "status": "failure",
  "hours_back": 72,
  "include_non_interactive": true,
  "max_results": 50
}
```

---

### 2. `entra_get_user_sign_in_baseline`

指定ユーザーの過去 N 日間のサインイン履歴を集計し、普段の利用傾向（国・IP・アプリ・OS・成否率・リスク件数）を把握します。生のログを大量に読み込まずに「普段との差分」を素早く確認したい場合に使用します。

- **使用 Graph API**: `GET /v1.0/auditLogs/signIns`

| パラメータ | 型 | 必須 | デフォルト | 制約・説明 |
| :--- | :--- | :---: | :--- | :--- |
| `user_principal_name` | `string` | **必須** | - | 対象ユーザーの UPN（3〜256 文字） |
| `days_back` | `integer` | - | `14` | 集計対象日数（1〜30） |
| `max_events` | `integer` | - | `200` | サンプリング最大件数（10〜500） |
| `response_format` | `"markdown" \| "json"` | - | `"markdown"` | 出力形式 |

**呼び出し例**:
```json
{
  "user_principal_name": "alice@contoso.com",
  "days_back": 14,
  "max_events": 200
}
```

---

### 3. `entra_correlate_ip_activity`

特定の送信元 IP アドレスからの全ユーザーへのサインイン試行をテナント横断で集計します。パスワードスプレー、クレデンシャルスタッフィング、侵害成功アカウント（`usersWithSuccessfulSignIn`）の特定に有効です。

- **使用 Graph API**: `GET /v1.0/auditLogs/signIns`

| パラメータ | 型 | 必須 | デフォルト | 制約・説明 |
| :--- | :--- | :---: | :--- | :--- |
| `ip_address` | `string` | **必須** | - | 調査対象の IPv4 / IPv6 アドレス（最大 64 文字） |
| `hours_back` | `integer` | - | `72` | 検索対象期間（時間、1〜720） |
| `max_results` | `integer` | - | `100` | 検査する最大イベント件数（1〜300） |
| `response_format` | `"markdown" \| "json"` | - | `"markdown"` | 出力形式 |

**呼び出し例**:
```json
{
  "ip_address": "198.51.100.25",
  "hours_back": 72,
  "max_results": 200
}
```

---

### 4. `entra_get_risk_events`

Entra ID Protection（P2）のリスク検出イベント（`riskDetections`）およびリスクユーザー状態（`riskyUsers`）を取得します。

- **使用 Graph API**:
  - `GET /v1.0/identityProtection/riskDetections`
  - `GET /v1.0/identityProtection/riskyUsers`

| パラメータ | 型 | 必須 | デフォルト | 制約・説明 |
| :--- | :--- | :---: | :--- | :--- |
| `user_principal_name` | `string \| null` | - | `null` | 特定ユーザーの UPN で絞り込み（最大 256 文字） |
| `risk_level` | `"low" \| "medium" \| "high" \| null` | - | `null` | リスクレベルで絞り込み |
| `risk_state` | `"atRisk" \| "confirmedCompromised" \| "remediated" \| "dismissed" \| null` | - | `null` | リスク状態で絞り込み |
| `days_back` | `integer` | - | `7` | `riskDetections` の検索日数（1〜90） |
| `max_results` | `integer` | - | `50` | 各カテゴリごとの最大取得件数（1〜100） |
| `response_format` | `"markdown" \| "json"` | - | `"markdown"` | 出力形式 |

**呼び出し例**:
```json
{
  "user_principal_name": "alice@contoso.com",
  "risk_level": "high",
  "days_back": 14
}
```

---

### 5. `entra_get_user_security_profile`

対象ユーザーのアカウント基本情報（有効状態・最終パスワード変更日時・オンプレミス同期有無等）、登録済み認証方法（MFA）、および割り当て済みディレクトリ管理者ロールをまとめて取得します。

- **使用 Graph API**:
  - `GET /v1.0/users/{id_or_upn}`
  - `GET /v1.0/users/{id}/authentication/methods`（最大 50 件）
  - `GET /v1.0/users/{id}/transitiveMemberOf/microsoft.graph.directoryRole`（最大 50 件）
- **補足**: 認証方法やディレクトリロールの取得で権限エラー等が発生した場合でも全体を失敗させず、取得できた情報とあわせて `warnings` に理由を返却します。

| パラメータ | 型 | 必須 | デフォルト | 制約・説明 |
| :--- | :--- | :---: | :--- | :--- |
| `user_identifier` | `string` | **必須** | - | 対象ユーザーの UPN または Entra オブジェクト ID（3〜256 文字） |
| `response_format` | `"markdown" \| "json"` | - | `"markdown"` | 出力形式 |

**呼び出し例**:
```json
{
  "user_identifier": "alice@contoso.com"
}
```

---

### 6. `entra_search_directory_audits`

MFA 方式の追加/削除、パスワードリセット、アプリ同意、ロール変更などのディレクトリ監査ログを検索し、侵害後の永続化（Persistence）や権限昇格の痕跡を確認します。

- **使用 Graph API**: `GET /v1.0/auditLogs/directoryAudits`

| パラメータ | 型 | 必須 | デフォルト | 制約・説明 |
| :--- | :--- | :---: | :--- | :--- |
| `user_principal_name` | `string \| null` | - | `null` | 操作実行者（`initiatedBy`）または対象（`targetResources`）に一致する UPN（最大 256 文字） |
| `category` | `string \| null` | - | `null` | 監査カテゴリ（最大 128 文字、例: `UserManagement`, `RoleManagement`, `ApplicationManagement`, `Policy`） |
| `activity_display_name` | `string \| null` | - | `null` | アクティビティ名の完全一致（最大 256 文字、例: `Reset user password`） |
| `days_back` | `integer` | - | `7` | 検索対象日数（1〜30） |
| `max_results` | `integer` | - | `50` | 最大取得件数（1〜100） |
| `response_format` | `"markdown" \| "json"` | - | `"markdown"` | 出力形式 |

**呼び出し例**:
```json
{
  "user_principal_name": "alice@contoso.com",
  "category": "UserManagement",
  "days_back": 14
}
```

---

### 7. `entra_get_user_oauth_grants`

ユーザーが同意した OAuth2 委任権限（`oauth2PermissionGrants`）を一覧表示し、不正な同意フィッシング（Illicit Consent Grant）の有無を確認します。`clientId` ごとに Service Principal の表示名をベストエフォートで名前解決します。

- **使用 Graph API**:
  - `GET /v1.0/users/{id_or_upn}`
  - `GET /v1.0/users/{id}/oauth2PermissionGrants`（最大 100 件）
  - `include_tenant_wide_grants=true` 時: `GET /v1.0/oauth2PermissionGrants?$filter=consentType eq 'AllPrincipals'`（上限 50 件）
  - アプリ名解決: `GET /v1.0/servicePrincipals/{clientId}`

| パラメータ | 型 | 必須 | デフォルト | 制約・説明 |
| :--- | :--- | :---: | :--- | :--- |
| `user_identifier` | `string` | **必須** | - | 対象ユーザーの UPN または Entra オブジェクト ID（3〜256 文字） |
| `include_tenant_wide_grants` | `boolean` | - | `false` | `true` でテナント全体への管理者同意（`AllPrincipals`、最大 50 件）も併せて取得 |
| `response_format` | `"markdown" \| "json"` | - | `"markdown"` | 出力形式 |

**呼び出し例**:
```json
{
  "user_identifier": "alice@contoso.com",
  "include_tenant_wide_grants": false
}
```

---

### 8. `entra_lookup_ip_info`

IP アドレスの種別（パブリック / プライベート / ループバック / 予約済み）をローカル判定し、パブリック IP のみ外部 API（`https://ipinfo.io/{ip}/json`）で ASN・組織・地域・ホスト名・プライバシー情報等を照会します。

- **外部送信ガード**: プライベート・ループバック・予約済み IP は外部 API へ送信されません。また `ENABLE_EXTERNAL_IP_LOOKUP=false` の場合は全 IP でローカル判定のみ返却します。

| パラメータ | 型 | 必須 | デフォルト | 制約・説明 |
| :--- | :--- | :---: | :--- | :--- |
| `ip_address` | `string` | **必須** | - | IPv4 または IPv6 アドレス（最大 64 文字） |
| `response_format` | `"markdown" \| "json"` | - | `"markdown"` | 出力形式 |

**呼び出し例**:
```json
{
  "ip_address": "198.51.100.25"
}
```

---

## MCP Prompts（調査プレイブック 2 種）

MCP クライアントから定型プロンプトとして呼び出すことで、AI エージェントに標準化されたインシデント調査手順を実行させられます。

### 1. `investigate_suspicious_user`

侵害が疑われる特定ユーザーアカウントに対する 6 ステップの標準調査プレイブックです。

| 引数 | 型 | 必須 | デフォルト | 説明 |
| :--- | :--- | :---: | :--- | :--- |
| `user_principal_name` | `string` | **必須** | - | 調査対象ユーザーの UPN |
| `hours_back` | `integer` | - | `72` | 直近サインイン調査の対象時間（時間） |

**実行フロー**:
1. `entra_get_user_sign_in_baseline`（過去 14 日間）で通常傾向を把握
2. `entra_search_sign_ins`（直近 `hours_back` 時間、必要に応じて非対話的含む）で異常を抽出
3. `entra_get_risk_events` で Entra ID Protection（P2）のリスク検出・リスク状態を確認
4. `entra_get_user_security_profile` でアカウント状態・特権ロール・パスワード変更日時・MFA 構成を確認
5. `entra_search_directory_audits` と `entra_get_user_oauth_grants` で永続化（MFA 追加・パスワードリセット・不正 OAuth 同意・ロール変更）を確認
6. 不審 IP に対して `entra_lookup_ip_info` と `entra_correlate_ip_activity` を実行し、他アカウントへの波及を確認

---

### 2. `investigate_suspicious_ip`

特定の不審 IP アドレスを起点としたテナント横断の 4 ステップ調査プレイブックです。

| 引数 | 型 | 必須 | デフォルト | 説明 |
| :--- | :--- | :---: | :--- | :--- |
| `ip_address` | `string` | **必須** | - | 調査対象の送信元 IP アドレス |
| `hours_back` | `integer` | - | `72` | 調査対象期間（時間） |

**実行フロー**:
1. `entra_lookup_ip_info` で ASN・組織・国・ホスティング/VPN 傾向を確認
2. `entra_correlate_ip_activity` で標的ユーザー一覧、成功/失敗件数、エラーコードを横断集計
3. サインイン成功または高頻度の失敗があったユーザーに対し、`entra_get_risk_events` と `entra_get_user_security_profile` を実行
4. 侵害兆候があるユーザーについて `entra_search_directory_audits` と `entra_get_user_oauth_grants` で永続化を確認
