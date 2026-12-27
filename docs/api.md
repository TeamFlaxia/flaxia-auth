# 認証 API

Base URL: `https://auth.flaxia.app`

この文書はリポジトリの実装を記載しています。未デプロイの変更がある場合、本番のAPIとは異なります。

ブラウザからのリクエストは `credentials: 'include'` を指定します。許可するOriginは `https://auth.flaxia.app` と `https://flaxia.app` です。POSTには許可された `Origin` が必要です。レスポンスの認証Cookieは `__Host-flaxia_session`、`Secure`、`HttpOnly`、`SameSite=Lax` で、有効期間は7日です。

リクエストとレスポンスはJSONです。SRPではパスワードを送信せず、クライアントでSRPの値を計算します。旧方式の初回ログインのみ例外です。文字列のバイナリ値は標準Base64です。SRPの計算は `src/srp.ts` を参照してください。新規の検証子には `srp_group: "2048"` と `srp_kdf: "pbkdf2-600k-v2"` を使用します。

| Method | Path | 用途 |
| --- | --- | --- |
| GET | `/health` | 稼働確認 |
| POST | `/api/auth/register` | アカウント登録 |
| POST | `/api/auth/login/start` | SRPログインの開始 |
| POST | `/api/auth/login/verify` | SRP証明の検証とセッション発行 |
| POST | `/api/auth/login/legacy` | 旧方式のログインとSRPへの移行 |
| GET | `/api/auth/me` | 現在のユーザー取得 |
| POST | `/api/auth/logout` | セッション削除 |
| POST | `/api/auth/reauth/start` | 現在のユーザーの再認証を開始 |
| POST | `/api/auth/reauth/verify` | 再認証の証明を検証 |
| POST | `/api/auth/upgrade-srp` | 本人確認後にSRP情報を更新 |
| POST | `/api/auth/recovery/enroll` | ログイン中のセッションで復旧コードを登録・更新 |

## 登録

`POST /api/auth/register`

```json
{
  "username": "example_user",
  "display_name": "Example",
  "srp_salt": "<Base64の16バイトのsalt>",
  "srp_verifier": "<Base64の256バイトのverifier>",
  "srp_group": "2048",
  "srp_kdf": "pbkdf2-600k-v2"
}
```

`username` は半角英数字と `_` の1〜20文字で、大文字と小文字を区別せずに一意です。`display_name` は省略でき、指定する場合は1〜50文字です。`email` は任意で、指定するとログインの識別子としても使えます。成功時はHTTP 201で `{ "user": { "id", "username", "display_name" } }` を返し、セッションCookieを発行します。重複時は409です。

## ログイン

1. `POST /api/auth/login/start` に `{ "username": "example_user" }` を送ります。`username` の代わりに `{ "email": "user@example.com" }` も使えます。成功時は `challenge_id`、`salt`、`B`、`srp_kdf` と `srp: true` を返します。
2. クライアントは指定されたKDFで `A` と `M1` を計算し、`POST /api/auth/login/verify` に `{ "challenge_id", "A", "M1" }` を送ります。
3. 成功時は `{ "user", "M2" }` とセッションCookieを返します。クライアントは `M2` を検証してください。

チャレンジは5分間有効で、検証時に消費されます。認証失敗時は401です。凍結アカウントの正しい証明には403と `{ "error": "account_frozen", "username", "M2" }` を返します。

## セッションと再認証

`GET /api/auth/me` は `{ "user": { "id", "username", "display_name" } }` を返し、セッションがなければ401です。`POST /api/auth/logout` はセッションを削除し、Cookieを消去します。

`POST /api/auth/reauth/start` はログイン済みユーザーに `challenge_id`、`salt`、`B`、`srp_kdf` を返します。`POST /api/auth/reauth/verify` へ `{ "challenge_id", "A", "M1" }` を送り、`{ "valid": true | false }` を受け取ります。チャレンジは一度だけ使えます。

`POST /api/auth/upgrade-srp` は新しい `srp_salt`、`srp_verifier`、`srp_group`、`srp_kdf` と、再認証で得た `{ "challenge_id", "A", "M1" }` を `current_srp` として受け取ります。成功時は `{ "success": true }` を返します。

Vaultが有効なアカウントでは、同じリクエストに `vault_kek` が必要です。`vault_kek` は新しいパスワードから導出したKEKでVKをラップし直した `{ "salt", "kdf_params", "wrapped_vk", "vk_version" }` です。`vk_version` が現在の封筒と一致しない場合は409 `vault_key_version_conflict`、省略した場合は409 `vault_rewrap_required` を返し、検証子も封筒も変更しません。Authは検証子と封筒を同じD1トランザクションで更新します。

## Personal Vault

Vaultの暗号化はすべてブラウザで行います。Authが保存するのはラップ済みのVK、復旧用ブロブ、アイテム鍵、暗号文だけです。パスワード、KEK、REK、VK、アイテム鍵、復旧フレーズは送信しません。

| Method | Path | 用途 |
| --- | --- | --- |
| GET | `/api/vault/keys` | 封筒と端末一覧。未作成時は `{ "enabled": false }` |
| POST | `/api/vault/keys` | Vaultのプロビジョニング（登録・初回パスワードログインUIが自動で実行）。`current_srp` が必要 |
| PUT | `/api/vault/keys` | 封筒の更新。`current_srp` と `vk_version` が必要 |
| GET | `/api/vault/items[?kind=...]` | アイテム一覧。`kind` 指定時のみ `payload` を含む |
| PUT | `/api/vault/items/:id` | アイテムの作成・更新。`vk_version` は楽観ロック |
| DELETE | `/api/vault/items/:id?vk_version=...` | アイテムの削除 |
| DELETE | `/api/vault/items?kind=...&vk_version=...` | 指定kindの一括削除 |
| POST | `/api/vault/keys/revoke-device` | 端末失効とVKローテーション。`current_srp`、`vk_version`、全アイテム鍵が必要 |
| POST | `/api/vault/devices/self` | 初回パスワード解除時にこのブラウザ端末を登録（冪等、鍵素材なし） |
| POST | `/api/vault/devices` | ペアリング開始。`{ "label", "peer_pub", "ttl_seconds"? }` |
| GET | `/api/vault/devices` | 端末一覧 |
| GET | `/api/vault/devices/:id` | ペアリング状態（`pending` / `active` / `expired`） |
| POST | `/api/vault/devices/:id/approve` | `{ "approved_pub", "peer_pub", "wrapped_vk" }` で承認 |
| DELETE | `/api/vault/devices/:id` | 保留中のペアリングのみ取り消し |

アイテムは1アカウント200件、暗号文は1件128KB、合計5MBまでです。`kind` は `post_autosave`、`post_draft`、`private_note`、`personal_setting`、`recommendation_profile`、`mail_identity`、`oauth_connection`、`theia_provider_credential` のいずれかです。`vk_version` が古い書き込みは409で拒否します。

FlaxiaはService Bindingの `POST /api/flaxia/vault` に `{ "grant", "user_id", "method", "path", "query"?, "body"? }` を送ることで、同じVault APIを利用できます。`current_srp` はグラントに紐づく再認証チャレンジで検証されます。

Flaxia D1に残る移行前のVault行は、初回のVaultアクセス時にFlaxiaが `POST /api/flaxia/vault/import` へ一度だけコピーします。本文は `{ "grant", "user_id", "keys", "devices", "items" }` で、`keys` は封筒、`devices` と `items` は行の配列です。すべてクライアントが生成したラップ済みの値で、サーバーは形状と件数だけを検証します。同じ封筒の再送は `{ "success": true, "imported": false }` を返し、異なる封筒で既存Vaultを置き換えようとすると409 `vault_import_conflict` になります。

## 外部サービスへの OAuth 接続

Flaxia が外部サービス（Google、Microsoft、Discord、Slack、LINE、OpenCode など）の API を呼ぶための接続機能です。**トークンはブラウザだけが保持し、Auth は暗号文しか保存しません。** トークンは Vault の `oauth_connection` アイテムとして保存されるため、他のアイテムと同じ鍵管理・端末失効・パスワード変更時の再ラップがそのまま適用されます。

認可はブラウザが主導します。ブラウザが PKCE の verifier と state を生成して保持し、Auth は state の**ハッシュだけ**を記録します。

| Method | Path | 用途 |
| --- | --- | --- |
| POST | `/api/connections/:provider/start` | 認可URLの発行。`{ "state", "code_challenge", "return_uri"? }` |
| GET | `/api/connections/:provider/callback` | プロバイダからの戻りを処理し、`return_uri` へ 302 |
| GET | `/api/connections` | 接続一覧（メタデータのみ） |
| POST | `/api/connections/:provider/exchange` | 方式S専用。`{ "transaction_id", "state", "code", "client_public_key", "code_verifier"? }` を交換し、結果を seal して返す |
| POST | `/api/connections/:provider/complete` | `{ "transaction_id", "state", "vault_item_id", "provider_sub"?, "scopes"?, "expires_at"?, "refresh_expires_at"? }` で接続メタデータを記録 |
| DELETE | `/api/connections/:provider` | 接続を破棄 |

### 2つのモード

プロバイダごとに、トークンエンドポイントがブラウザから呼べるかどうかと client secret が必要かどうかでモードが決まります（2026-11-12 に `Origin: https://flaxia.app` で実測）。

- **方式C（純ブラウザ）**: ブラウザが token endpoint を直接呼び、token をその場で暗号化します。Auth はトークンを見ません。対象は Microsoft、Slack、Discord、Google（Desktop app 型）、OpenAI。
- **方式S（Server exchange + Seal）**: token endpoint が CORS 対応していない、または client secret が必要なため、Auth が交換し、**クライアント公開鍵で seal して**返します。平文は Auth のメモリに一度だけ存在し、保存はされません。対象は LINE、OpenCode、GitHub、X。

### 流れ

1. ブラウザが `POST /api/connections/:provider/start` に `state` と `code_challenge`（S256）を送ります。Auth は `state` のハッシュを10分間のトランザクションとして保存し、認可URLを返します。PKCE verifier はブラウザが保持し、方式Sでは交換時に Auth へ送ります。
2. ブラウザが認可URLを開くと、プロバイダが `https://auth.flaxia.app/api/connections/:provider/callback` へ戻します。
3. callback は state を照合し、Auth のセッションがある場合はトランザクションの `user_id` と一致することを確認してから、トランザクションを**一度だけ消費**します（ネイティブアプリはシステムブラウザを使うため、セッションなしの callback も許可します）。`return_uri` へ `oauth_code` `oauth_state` `oauth_provider` `oauth_transaction` を付けて 302 します。**認可コードは短命な値**であり、PKCE が傍受を防ぎます。
4. 方式C ならブラウザが token endpoint を直接呼び、token を暗号化して `oauth_connection` アイテムとして保存し、`POST /api/connections/:provider/complete` でメタデータを登録します。方式S なら `POST /api/connections/:provider/exchange` に `transaction_id`・`state`・`code`・`client_public_key` を送り、seal された結果を受け取ります。交換と完了はそれぞれ一度だけ成功し、完了時には Vault アイテムが本人の `oauth_connection` であることを Auth が確認します。

### 制限

- `start` / `exchange` / `complete` は Auth のセッション cookie が必要です（callback はシステムブラウザからの戻りを許すため任意）
- `state` は43〜128文字、`code_challenge` は43〜128文字、`code_verifier` は43〜128文字の RFC 7636 文字種です
- `return_uri` は許可リストの完全一致のみです（`https://flaxia.app/settings/connections` ほか開発用）
- 未知のプロバイダ、期限切れのトランザクション、状態の不一致、セッションの不一致、コードや交換・完了の再利用はいずれも400または302（`oauth_error`）で拒否します
- 接続一覧はメタデータだけで、トークンや seal 済みの暗号文は含みません
## OAuth 2.0 / OpenID Connect

OAuth 2.0 / OpenID Connect のエンドポイントは `/oauth/*` と `/.well-known/*` です。認可コード + PKCE フロー、ID トークン、UserInfo、リフレッシュトークン、失効、ディスカバリ、JWKS を提供します。

| Method | Path | 用途 |
| --- | --- | --- |
| GET | `/.well-known/openid-configuration` | OIDCディスカバリ |
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 メタデータ |
| GET | `/oauth/jwks` | 公開鍵セット（RS256） |
| GET | `/oauth/authorize` | 認可エンドポイント |
| POST | `/oauth/token` | トークンエンドポイント |
| GET | `/oauth/userinfo` | UserInfo |
| POST | `/oauth/revoke` | トークン失効 |

クライアント登録・管理は信頼済みの Flaxia Service Binding からのみ利用できます（公開の動的クライアント登録は未提供）。

| Method | Path | 用途 |
| --- | --- | --- |
| POST | `/api/flaxia/oauth/clients` | クライアント登録。`allowed_claims` と `claims_supported` を返す |
| POST | `/api/flaxia/oauth/clients/claims` | `{ "client_id", "allowed_claims" }` で許可クレームを更新 |
| POST | `/api/flaxia/oauth/clients/revoke` | `{ "client_id" }` でクライアントと関連トークンを失効 |

`allowed_claims` は UserInfo と同意画面の開示に使う allowlist で、指定できるのは `preferred_username` / `name` / `email` / `email_verified` のみです。省略時は `[]`（fail-closed、`sub` のみ）、未知のクレームは400、重複は除去、最大16件です。`sub` は暗黙に常に利用でき、指定しても無視されます。既存クライアントは移行で従来互換の `["preferred_username", "name", "email", "email_verified"]` に backfill されています。スコープ `profile` / `email` が主ゲートで、allowlist は上限です（権限は拡張しません）。登録・更新レスポンスには `allowed_claims` と、暗黙の `sub` を除いたクライアント固有の `claims_supported` が並びます。ディスカバリの `claims_supported` は OP 全体の固定リストです。更新先のクライアントが見つからない場合は404です。

```json
{
  "client_id": "optional-custom-id",
  "allowed_claims": ["preferred_username", "email"],
  "claims_supported": ["preferred_username", "email"]
}
```

詳細は [oauth-oidc.md](oauth-oidc.md) を参照してください。

## 制限と旧方式

認証APIはリクエスト元IPごとに各パスで毎分20回、SRPログイン開始と旧方式ログインはそれぞれユーザーごとに毎分5回までです。超過時は429を返します。

`/api/auth/login/start` が `{ "srp": false }` を返した場合に限り、旧方式のアカウントとして `POST /api/auth/login/legacy` に次を送ります。

```json
{
  "username": "example_user",
  "password": "現在のパスワード",
  "srp_salt": "<Base64の16バイトのsalt>",
  "srp_verifier": "<Base64の256バイトのverifier>",
  "srp_group": "2048",
  "srp_kdf": "pbkdf2-600k-v2"
}
```

`srp_salt` と `srp_verifier` はブラウザ側で現在のパスワードから計算します。Cloudflare Workers の WebCrypto は PBKDF2 の反復回数が100,000回以下のため、サーバー側では600,000回のv2検証子を計算できません。サーバーは旧パスワードを検証したうえで、受け取った検証子を保存し、旧ハッシュを削除してセッションを発行します。以後はSRPログインを使ってください。既にSRPへ移行済みのアカウントはこのエンドポイントを使えません。

## ログイン画面

`GET /login` と `GET /register` は Auth が配信するログイン UI を返します。画面は
クエリの `code_challenge`（S256）、`state`、`return_uri` を受け取り、ログイン成功後に
`POST /api/auth/flaxia/authorize` で取得した一度限りの `code` を付けて
`return_uri` へ遷移します。`return_uri` は `src/origin.ts` の許可リストに完全一致
するものだけを受け付けます。詳しい背景は [login-ui.md](login-ui.md) を参照してください。

## 復旧コードの登録

`POST /api/auth/recovery/enroll` はログイン済みセッションと、現在のパスワードを
証明する SRP の `current_srp` を必要とします。Vault はデフォルトで有効で、登録 UI は
24 語の BIP-39 リカバリーフレーズを生成し、アカウント復旧コードと Vault の REK の
両方に使います。Vault 封筒はブラウザで導出し、同じサインアップ/初回パスワードログインの
流れで `POST /api/vault/keys` に送信します。「Vault を有効化する」画面はありません。
権威モードでこのリリースをデプロイする前に、旧 Flaxia D1 に未移行の `vault_keys` 行が
残っていないことを確認してください（残っている場合は先に Flaxia 側の import を完了させる）。

```json
{
  "salt": "<Base64の16バイトのsalt>",
  "verifier": "<Base64の256バイトのverifier>",
  "kdf": "pbkdf2-600k-v2",
  "current_srp": { "challenge_id": "...", "A": "...", "M1": "..." }
}
```

成功時は `{ "success": true }` を返し、現在のセッション以外のセッションを失効させます。
