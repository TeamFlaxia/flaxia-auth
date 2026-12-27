# Flaxia Auth

Flaxia向けの認証サービスです。Cloudflare Workers、Hono、TypeScript、D1で動作し、パスワードをサーバーへ送信しないSRP-6a認証を実装しています。Flaxia本体とはService Bindingで連携し、認証情報、セッション、復旧、アカウント削除の権限を持ちます。

> [!WARNING]
> 開発中です。独立したセキュリティレビューと本番移行の運用確認が完了するまで、実アカウントや本番データには使用しないでください。既知の課題とリリース条件は[Auth migration security review](docs/auth-migration-security-review.md)にまとめています。

## 実装状況

- SRP-6a（2048-bit group、SHA-256）による登録、ログイン、再認証
- PBKDF2-SHA256 600,000回の検証子と、旧方式アカウントの初回ログイン時移行
- `HttpOnly` / `Secure` / `SameSite=Lax` のセッションCookie、ログアウト、Origin検証、レート制限
- ブラウザ生成の復旧コードによるアカウント復旧
- Authが管理するPersonal Vault（暗号化された鍵、アイテム、端末ペアリング）
- 外部サービスへのOAuth接続（トークンはブラウザが保持し、Authは暗号文のみ保存）
- FlaxiaとのService Binding連携（プロビジョニング、セッション交換、グラント失効、パスワード・メール変更、凍結、削除）
- OAuth 2.0 / OpenID Connect プロバイダー（認可コード + PKCE、最小構成のIDトークン、クライアントごとのクレーム allowlist 付きUserInfo、リフレッシュトークン、失効、ディスカバリ、JWKS）
- 期限切れのセッション、認可コード、レガシーフィンガープリント、削除キャンセル、メール変更記録、Vault端末ペアリング、OAuthコード・トークン・接続トランザクションの毎時クリーンアップ

WebAuthn / パスキー、SDKは未実装です。

## 構成

```text
src/index.ts   認証APIとFlaxia連携エンドポイント
src/vault.ts   Personal Vaultの保存、検証、端末ペアリング
src/oauth.ts   OAuth 2.0 / OpenID Connect プロバイダー
src/oauth/     外部サービスへのOAuth接続（レジストリ、トランザクション、seal、ルート）
src/session.ts セッションCookieとユーザー解決
src/util.ts    共有ヘルパー
src/srp.ts     SRP-6aとKDFの実装
src/env.d.ts   Workerの環境型定義（型生成物）
src/origin.ts  許可するOriginの定義
scripts/       OIDCスモークテストなどの補助スクリプト
vendor/        ローカル同梱の依存パッケージ（tgz）
design/        デザイン言語のベースラインと設定
public/        静的アセットとビルド済みブラウザ用スクリプト
migrations/    D1スキーマとマイグレーション
docs/          API、OAuth、移行設計、セキュリティレビュー
tests/         認証・OAuth・接続・移行・競合・Vaultのテスト
```

## 開発

Node.js 26とnpmを使います。

```sh
npm ci
npm run dev
```

`http://localhost:8787/health` がWorkerの動作確認用エンドポイントです。

```sh
npm test           # 認証・移行・競合テスト
npm run typecheck  # 型定義の確認とTypeScriptの型チェック
```

`wrangler.jsonc` を変更した場合は、`npm run cf-typegen` でWorkerの型定義を更新してください。mainブランチへのpushでは、GitHub Actionsが型チェックとテストを実行した後に本番へデプロイします。

## D1

`wrangler.jsonc` は本番用D1 `flaxia-auth-prod` に接続しています。スキーマは `migrations/` で管理します。

```sh
# ローカル開発用
npx wrangler d1 migrations apply flaxia-auth-prod --local

# 本番用（デプロイ時にCIからも実行されます）
npx wrangler d1 migrations apply flaxia-auth-prod --remote
```

## API

ブラウザ向けの認証APIは `/api/auth/*` です。

| Method | Path | 用途 |
| --- | --- | --- |
| GET | `/health` | 稼働確認 |
| POST | `/api/auth/register` | SRP検証子を使ったアカウント登録 |
| POST | `/api/auth/login/start` | SRPログインの開始 |
| POST | `/api/auth/login/verify` | SRP証明の検証とセッション発行 |
| POST | `/api/auth/login/legacy` | 旧方式アカウントの初回ログインとSRPへの移行 |
| POST | `/api/auth/recovery/start` | 復旧コードによる復旧の開始 |
| POST | `/api/auth/recovery/verify` | 復旧コードの検証とセッション発行 |
| POST | `/api/auth/flaxia/authorize` | Flaxia向けの一時認可コード発行 |
| GET | `/api/auth/me` | 現在のユーザー取得 |
| POST | `/api/auth/reauth/start` | ログイン済みユーザーの再認証を開始 |
| POST | `/api/auth/reauth/verify` | 再認証の証明を検証 |
| POST | `/api/auth/upgrade-srp` | 本人確認後にSRP情報とVault封筒を更新 |
| POST | `/api/auth/logout` | セッション削除 |
| GET | `/api/vault/keys` | Vault封筒と端末一覧の取得 |
| POST | `/api/vault/keys` | Vaultの有効化（SRP証明が必要） |
| PUT | `/api/vault/keys` | Vault封筒の更新（SRP証明と`vk_version`が必要） |
| GET | `/api/vault/items` | 暗号化アイテムの一覧 |
| PUT | `/api/vault/items/:id` | 暗号化アイテムの作成・更新 |
| DELETE | `/api/vault/items/:id` | 暗号化アイテムの削除 |
| DELETE | `/api/vault/items` | 指定kindの一括削除 |
| POST | `/api/vault/keys/revoke-device` | 端末失効とVKのローテーション |
| POST | `/api/vault/devices` | QR端末ペアリングの開始 |
| GET | `/api/vault/devices` | 端末一覧 |
| GET | `/api/vault/devices/:id` | ペアリング状態の取得 |
| POST | `/api/vault/devices/:id/approve` | ペアリングの承認 |
| DELETE | `/api/vault/devices/:id` | 保留中のペアリングの取り消し |
| POST | `/api/connections/:provider/start` | 外部サービスへのOAuth接続を開始 |
| GET | `/api/connections/:provider/callback` | プロバイダからの戻りを処理 |
| GET | `/api/connections` | 接続一覧（メタデータのみ） |
| POST | `/api/connections/:provider/exchange` | 方式Sのトークン交換（結果をsealして返す） |
| POST | `/api/connections/:provider/complete` | 接続のメタデータを記録 |
| DELETE | `/api/connections/:provider` | 接続を破棄 |

OAuth 2.0 / OpenID Connect のエンドポイントは `/oauth/*` と `/.well-known/*` です。

| Method | Path | 用途 |
| --- | --- | --- |
| GET | `/.well-known/openid-configuration` | OIDCディスカバリ |
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 メタデータ |
| GET | `/oauth/jwks` | 公開鍵セット（RS256） |
| GET | `/oauth/authorize` | 認可エンドポイント（code + PKCE S256） |
| POST | `/oauth/token` | トークンエンドポイント（`authorization_code` / `refresh_token`） |
| GET | `/oauth/userinfo` | UserInfo |
| POST | `/oauth/revoke` | トークン失効（RFC 7009） |

OAuthクライアントの登録・失効、許可クレーム（`allowed_claims`）の更新と署名鍵のローテーションは、信頼済みの `FlaxiaBridge` Service Binding（`/api/flaxia/oauth/*`）から行います。新規クライアントの allowlist は既定で `[]`（`sub` のみ）で、UserInfo と同意画面の開示内容に適用されます。スコープ `profile` / `email` が主ゲートで、allowlist はその上限です。IDトークンは最小構成のままです。

Flaxiaからの信頼済みリクエストは、公開ルートではなく `FlaxiaBridge` のService Bindingで受けます。プロビジョニング、セッション交換、グラント失効、認証情報・メール変更、復旧コード登録、削除、凍結などのエンドポイントは `/api/flaxia/*` にあります。Vaultも `/api/flaxia/vault` で同じ保存領域へ委譲でき、Flaxia D1にラップ済み鍵を置く必要はありません。移行前にFlaxia D1へ保存されたVault行は `POST /api/flaxia/vault/import` で一度だけコピーでき、同じ封筒の再送は冪等、異なる封筒は409で拒否します。

SRPの計算と主要な認証フローは[docs/api.md](docs/api.md)、OAuth / OIDC のフロー・クレーム・クライアントごとのクレーム制御・セキュリティは[docs/oauth-oidc.md](docs/oauth-oidc.md)を参照してください。

## セキュリティと移行

- パスワードはSRPの検証子としてのみ保存し、サーバーへ平文を送信しません。例外は旧方式アカウントの初回移行だけです。
- 復旧コードとVaultの復旧フレーズはブラウザで生成し、AuthやFlaxiaへ送信しません。Authは復旧コードのSRP検証子だけを保存します。VaultはAuthが封筒、アイテム、端末を保持し、パスワード変更時は検証子と封筒を同じD1トランザクションで更新します。
- VaultのKEK、REK、VK、アイテム鍵、復旧フレーズはサーバーへ送信しません。Authが受け取るのはラップ済みの不透明な値だけです。
- OAuth接続のトークンはVaultの `oauth_connection` アイテムとしてブラウザで暗号化します。Authの接続テーブルはメタデータだけを保持し、トークン列を持ちません。stateはハッシュ化して保存し、PKCE verifierはブラウザが保持します（方式Sでは交換時にAuthへ送信）。トランザクションは10分・一回限りで、交換と完了もそれぞれ一度だけ成功します。
- 旧方式のパスワード由来フィンガープリントは90日で失効し、連携完了、認証情報変更、アカウント削除時に削除されます。
- Flaxia向けの変更はService Binding経由に限定し、ブラウザからの認証APIは許可Origin、リクエストサイズ、レート制限で保護します。
- 本番移行では、全対象アカウントの連携状況、復旧コード登録、バックアップの保持期間、独立したセキュリティレビューを確認してください。移行後のロールバックでFlaxiaローカルの認証情報を再び受け入れないでください。

移行手順とロールバックの注意事項は[docs/flaxia-migration.md](docs/flaxia-migration.md)を参照してください。脆弱性は公開Issueに書かず、[SECURITY.md](SECURITY.md)の手順で報告してください。

## Credits

- [Hono](https://hono.dev/) — HTTP フレームワーク
- [Cloudflare Workers / D1](https://workers.cloudflare.com/) — 実行環境とデータベース
- [SRP-6a (RFC 5054)](https://datatracker.ietf.org/doc/html/rfc5054) の設計と 2048-bit グループ
- [Web Crypto API](https://developer.mozilla.org/docs/Web/API/Web_Crypto_API) — PBKDF2 などの暗号プリミティブ
- [esbuild](https://esbuild.github.io/) / [TypeScript](https://www.typescriptlang.org/) — ビルドと型付け

## ライセンス

[AGPL-3.0](LICENSE)
