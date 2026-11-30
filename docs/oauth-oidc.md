# OAuth 2.0 / OpenID Connect

Flaxia Auth は OAuth 2.0 認可サーバーかつ OpenID Connect (OIDC) プロバイダーとして動作します。RP（Relying Party）は Flaxia のアカウントでユーザーを認証し、ID トークンと UserInfo からユーザー識別子とプロフィールを取得できます。

イシュアーは `https://auth.flaxia.app` です。ディスカバリ ドキュメントで確認できます。

```sh
curl https://auth.flaxia.app/.well-known/openid-configuration
```

## エンドポイント

| Method | Path | 用途 |
| --- | --- | --- |
| GET | `/.well-known/openid-configuration` | OIDC ディスカバリ |
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 メタデータ |
| GET | `/oauth/jwks` | 公開鍵セット（RS256） |
| GET | `/oauth/authorize` | 認可エンドポイント |
| POST | `/oauth/token` | トークンエンドポイント |
| GET | `/oauth/userinfo` | UserInfo |
| POST | `/oauth/revoke` | トークン失効（RFC 7009） |

認可はトップレベルリダイレクトで行います。トークン・UserInfo・失効はサーバー間通信でも利用できますが、パブリックなブラウザクライアントのために CORS も提供します。

| エンドポイント | CORS |
| --- | --- |
| `/.well-known/*` | `Access-Control-Allow-Origin: *` |
| `/oauth/jwks` | `Access-Control-Allow-Origin: *` |
| `/oauth/token` | 登録済みクライアントの redirect_uri と同じ origin のみ |
| `/oauth/userinfo` | 同上 |
| `/oauth/revoke` | 同上 |
| `/oauth/authorize` | CORS 不要（トップレベル遷移） |

CORS を許可するエンドポイントでは `Vary: Origin` を返し、認証情報（cookie）は許可しません。`Origin` が登録済み redirect_uri の origin と一致しない場合、ブラウザはレスポンスを読めません。

## クライアント登録

クライアントは Flaxia 本体の Service Binding から登録します。公開の動的クライアント登録（RFC 7591）は未提供です。

```http
POST /api/flaxia/oauth/clients
Content-Type: application/json

{
  "client_id": "optional-custom-id",
  "client_name": "Example App",
  "redirect_uris": ["https://app.example/auth/callback"],
  "is_confidential": true,
  "allowed_scopes": ["openid", "profile", "email", "offline_access"],
  "allowed_claims": ["preferred_username", "email"],
  "grant_types": ["authorization_code", "refresh_token"]
}
```

- `client_id` を省略するとランダムなIDを発行します。
- `is_confidential: true` の場合、`client_secret` を発行して一度だけ返します。機密クライアントは `client_secret_basic` または `client_secret_post` で認証できます。
- `is_confidential: false`（デフォルト）のパブリッククライアントはシークレットを持ちません。PKCE が必須です。
- `redirect_uris` は完全一致のみ許可します。フラグメントを含みません。`http://localhost` と `http://127.0.0.1` のみ開発用途で HTTP を許可します。
- `grant_types` は `authorization_code` と `refresh_token` のみ指定できます。
- `allowed_claims` は UserInfo と同意画面でそのクライアントに開示してよいクレームの allowlist です。指定できるのは `preferred_username` / `name` / `email` / `email_verified` だけです。未知のクレームは 400 で拒否し、重複は除去し、最大16件までです。`sub` は暗黙に常に利用できるため指定しても効果はありません。省略時は `[]`（fail-closed）で、`sub` 以外のクレームは返りません。既存クライアントは移行で従来互換の `["preferred_username", "name", "email", "email_verified"]` に backfill されています。スコープ `profile` / `email` が主ゲートで、allowlist はその範囲を狭める上限です（allowlist だけでは権限は拡張しません）。

登録レスポンスには `allowed_claims` と、そのクライアントに許可された UserInfo クレーム（暗黙の `sub` を除く）を示す `claims_supported` が含まれます。ディスカバリの `claims_supported` は OP 全体が対応可能なクレームの固定リストのままです。クライアント固有の値は登録・更新レスポンスで開示します。

```json
{
  "client_id": "optional-custom-id",
  "client_name": "Example App",
  "redirect_uris": ["https://app.example/auth/callback"],
  "allowed_scopes": ["openid", "profile", "email", "offline_access"],
  "allowed_claims": ["preferred_username", "email"],
  "claims_supported": ["preferred_username", "email"],
  "is_confidential": true,
  "pkce_required": true,
  "grant_types": ["authorization_code", "refresh_token"]
}
```

登録済みクライアントの allowlist は次のエンドポイントで更新できます（Service Binding 経由のみ）。検証規則は登録時と同じです。

```http
POST /api/flaxia/oauth/clients/claims
Content-Type: application/json

{ "client_id": "optional-custom-id", "allowed_claims": ["preferred_username", "name"] }
```

レスポンスは `client_id` / `allowed_claims` / `claims_supported` を含みます。`sub` は allowlist に関係なく常に利用でき、`claims_supported` には含まれません。存在しない・失効済みのクライアントは 404 です。

クライアントの失効は `POST /api/flaxia/oauth/clients/revoke` に `{ "client_id": "..." }` を送ります。失効すると、そのクライアントのコードとトークンがすべて削除されます。

## 認可コードフロー

1. RP はブラウザを認可エンドポイントにリダイレクトします。

   ```text
   GET /oauth/authorize
     ?client_id=<id>
     &redirect_uri=<registered-uri>
     &response_type=code
     &scope=openid%20profile%20email%20offline_access
     &state=<random>
     &nonce=<random>
     &code_challenge=<S256-challenge>
     &code_challenge_method=S256
   ```

   `openid` スコープは必須です。PKCE は全クライアントで必須です（`plain` は非対応）。ユーザーが Auth のセッションを持たない場合は、`error=login_required` を redirect_uri に返します。

2. セッションがある場合、Auth はクライアント名・redirect 先・要求スコープを表示する同意画面を返します。ユーザーが「許可」すると `POST /oauth/authorize` に `request_id` と `decision=approve` が送られ、トランザクションを一度だけ消費して `code` と `state` を redirect_uri に返します。「拒否」の場合は `error=access_denied` を返します。`prompt=none` で同意が必要な場合は `error=interaction_required` を返します。

3. 認可コードは60秒で失効し、一度だけ使用できます。

4. RP はトークンエンドポイントでコードを交換します。

   ```http
   POST /oauth/token
   Content-Type: application/x-www-form-urlencoded

   grant_type=authorization_code
   &code=<code>
   &redirect_uri=<registered-uri>
   &client_id=<id>
   &client_secret=<secret>
   &code_verifier=<verifier>
   ```

   成功時のレスポンス:

   ```json
   {
     "access_token": "...",
     "token_type": "Bearer",
     "expires_in": 3600,
     "refresh_token": "...",
     "id_token": "...",
     "scope": "openid profile email offline_access"
   }
   ```

   `offline_access` を要求しなかった場合、`refresh_token` は返りません。

## トークン

| 種別 | 有効期限 | 保存方法 |
| --- | --- | --- |
| 認可コード | 60秒 | SHA-256 ハッシュ、一度限り |
| アクセストークン | 1時間 | SHA-256 ハッシュ |
| リフレッシュトークン | 30日 | SHA-256 ハッシュ、ローテーション |
| ID トークン | 1時間 | RS256 JWT |

- 認可コードは `consumed_at` を原子的に設定して一度だけ消費します。
- リフレッシュトークンは使用するたびに新しいものを発行し、古いものとそのアクセストークンを失効します。失効済みのリフレッシュトークンの再使用を検知した場合は、同じクライアント・ユーザー・セッションのトークンファミリーをすべて失効します。
- トークンは Auth セッションに紐付きます。ログアウトやアカウント削除でセッションが消えると、トークンも失効します。
- 失効は `POST /oauth/revoke` に `token` を送ります。RFC 7009 に従い、未知のトークンでも 200 を返します。

## ID トークン

ID トークンは RS256 の JWT です。`GET /oauth/jwks` の公開鍵で検証できます。

| クレーム | 内容 |
| --- | --- |
| `iss` | `https://auth.flaxia.app` |
| `sub` | Auth のユーザーID（全クライアントで共通） |
| `aud` | クライアントID |
| `iat` | 発行時刻 |
| `exp` | 失効時刻 |
| `nonce` | 認可リクエストの `nonce`（指定時） |

ID トークンはこの最小構成（認証に必要なクレームのみ）のままです。プロフィールやメールのクレームは入れません。これは既存クライアントとの互換性を保つためです。これらのクレームが必要な場合は、アクセストークンを使って UserInfo を呼び出してください。

## UserInfo

`GET /oauth/userinfo` に `Authorization: Bearer <access_token>` を送ります。`sub` は必ず返ります。それ以外のクレームは **スコープとクライアントの allowlist の両方（scope ∧ allowlist）** で決まります。スコープ `profile` / `email` が主ゲートで、allowlist はその範囲を狭める上限です（allowlist だけではクレームは増えません）。

| スコープ | allowlist の対象クレーム | UserInfo の返却 |
| --- | --- | --- |
| `openid` | — | `sub`（常時） |
| `profile` | `preferred_username`, `name` | allowlist に含まれるクレームのみ |
| `email` | `email`, `email_verified` | allowlist に含まれるクレームのみ（ユーザーに `email` が無い場合はどちらも返しません） |
| `offline_access` | — | リフレッシュトークン発行 |

`email` と `email_verified` は個別に許可します。たとえば allowlist が `["preferred_username", "email"]` でスコープが `openid profile email` なら、UserInfo は `sub` / `preferred_username` / `email` を返し、`name` と `email_verified` は返しません。同意画面にはスコープと allowlist の積にあたる実際の UserInfo クレーム名（`sub` を含む）が表示され、許可されていないクレームは表示されません。

`email` は未検証のため、返す場合の `email_verified` は常に `false` です。メールアドレスを本人確認やアカウント復旧の要素として扱わないでください。

## エラー

認可エンドポイントは、redirect_uri が有効な場合は `error` と `error_description` をリダイレクトで返します。client_id が不明、redirect_uri が未登録の場合はリダイレクトせずに 400 を返します。

| エラー | 意味 |
| --- | --- |
| `invalid_request` | 必須パラメーターの欠落や不正な値 |
| `invalid_client` | クライアント認証の失敗 |
| `unauthorized_client` | クライアントがそのグラントタイプを利用不可 |
| `unsupported_response_type` | `response_type=code` 以外 |
| `invalid_scope` | スコープが未対応またはクライアントに未許可 |
| `login_required` | セッションが必要 |
| `interaction_required` | 同意画面の表示が必要（`prompt=none`） |
| `invalid_grant` | コード・リフレッシュトークンが無効または失効 |
| `invalid_token` | アクセストークンが無効または失効 |
| `insufficient_scope` | 必要なスコープが不足 |

## 署名鍵

署名秘密鍵は `OIDC_SIGNING_KEYS` Worker secret（kid → RSA 秘密 JWK の JSON、`active_kid` で現行键を指定）から読み込みます。D1 には kid と公開 JWK のみを保存し、JWKS は公開鍵だけを返します。secret が未設定の場合は従来の D1 保存経路へフォールバックし、警告ログを出します（後方互換用）。

secret 利用時のローテーションは `keys` に新しい鍵を追加して `active_kid` を差し替え、`wrangler secret put OIDC_SIGNING_KEYS` を再実行します。旧鍵は `POST /api/flaxia/oauth/keys/revoke` で JWKS から取り除くまで残ります。secret 未設定時は `POST /api/flaxia/oauth/keys/rotate` で新しい鍵を発行できます（secret 設定時は 409 を返します）。移行手順は [auth-migration-security-review.md](auth-migration-security-review.md) を参照してください。

## セキュリティ

- PKCE（S256）を全クライアントに必須にしています。
- 認可コードは60秒で失効し、原子的に一度だけ消費します。
- トークン・コード・クライアントシークレットはハッシュのみ保存します。
- redirect_uri は登録値との完全一致のみ許可し、未登録URIにはリダイレクトしません。
- トークンは Auth セッションに紐付き、ログアウト・削除で失効します。
- リフレッシュトークンはローテーションし、再使用を検知した場合はファミリーを失効します。
- 認可・トークン・UserInfo には IP ごとのレート制限を適用します。
- 署名秘密鍵は Worker secret に保存し、D1 には公開鍵のみを置きます。secret 未設定時のフォールバックや移行前は D1 に秘密鍵が残るため、DB 読み取りアクセスを制限し、移行手順に従って `private_jwk` を無効化してください。
- 同意画面は毎回表示し、同意の記憶は行いません。`request_id` は256bitランダムで、Authセッションとクライアントに束縛し、一度だけ消費します。
- 同意画面のPOSTは同一オリジンからのみ受け付けます。
- 新規クライアントの `allowed_claims` は既定で `[]`（fail-closed）です。`sub` 以外のクレームを付与するには、信頼済み Service Binding から明示的に allowlist を設定してください。allowlist はスコープの上限であり、権限を拡張しません。クライアントごとの許可クレームは登録・更新レスポンスの `claims_supported` で開示します。
- `email_verified` は常に `false` です。メールアドレスを本人確認やアカウント復旧の要素として扱わないでください。

## 未実装

- 動的クライアント登録（RFC 7591）と管理 UI
- トークンイントロスペクション（RFC 7662）
- `max_age` / `acr` / `prompt=login`
- 同意の記憶とクライアント管理画面
- OpenID Connect RP-Initiated Logout
