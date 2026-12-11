# コントリビューション

変更は小さくまとめ、目的と影響をPull Requestに記載してください。認証・暗号・既存アカウントの移行に関わる変更では、設計上の判断とリスクも説明してください。

```sh
npm ci
npm run typecheck
```

UI の色は Flaxia デザイン言語（`@flaxia/design-language`）に従ってください。
生の色リテラルを足すと `npm run check:design` が落ちます。

セキュリティ上の問題は公開Issueに書かず、[SECURITY.md](SECURITY.md)の手順で報告してください。
