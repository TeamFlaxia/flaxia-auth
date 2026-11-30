# セキュリティ

このプロジェクトは開発初期ですが、SRP による認証・セッション管理、パスワードと Vault キーの更新、OAuth 2.0 / OpenID Connect プロバイダ、IP 単位のレート制限を実装しています。第三者クライアントには既定で `sub` のみが開示され、プロフィール・メールのクレームはスコープとクライアントごとの allowlist の両方で制限されます。ID トークンにプロフィール・メールは含めず、`email_verified` は常に `false` です。本番環境ではシークレット管理とデプロイ設定を十分にレビューしてください。

脆弱性の疑いがある場合、再現手順や秘密情報を公開Issueに投稿しないでください。GitHubの[Private vulnerability reporting](https://github.com/TeamFlaxia/flaxia-auth/security/advisories/new)から非公開で報告してください。機能が利用できない場合は、公開前にTeamFlaxiaのメンテナーへ非公開で連絡してください。
