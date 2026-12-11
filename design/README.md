# Flaxia design assets (local)

デザイン言語の正典と検査の実装は `flaxia-design-language` リポジトリにある
（パッケージ `@flaxia/design-language`、`vendor/` の tgz で固定）。

- `color-baseline.json` — 生カラーリテラルの ratchet 台帳（現在は空）
- 設定はリポジトリ直下の `design.config.json`

```bash
npm run check:design      # 検査
npx flaxia-design update  # baseline の再生成（レビュー済みの変更のみ）
```

UI は `public/login.html` と `src/oauth/consent.ts` の2面。
新しい色は `flaxia-design-language` の `design-language.json` に意味を定義してから使う。
