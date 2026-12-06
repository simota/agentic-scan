# 差分レビュー改善の実験記録

**全体目標は未達、候補2はドラフト。** CLIの機械的な結果条件は通過したが、独立したLLM評価を開始できず、最終採用は保留している。

- [最終報告（日本語）](REPORT.ja.md): 調査、2候補、比較結果、評価器の訂正、コスト、未達条件。
- [再実行・復元](REPRODUCE.md): 全試行の再現入口、archive展開、基準への復元、LLM評価の再開条件。
- [事前登録](PREREGISTRATION.md) / [登録hash](registration.json): 目標・採用条件・予算を実装前に固定。
- [結果集計](METRICS.json) / [露出監査](EXPOSURE_AUDIT.json): 未測定値をnull／未実行として区別。
- [最終payload照合](FINAL_VERIFICATION.json): 管理元・12コピー・376配布ファイルと凍結commitの一致。
- [方法の監査](METHOD_NOTES.md): 評価器の誤り、登録と実行制御の相違、独立性の限界。
- [棚卸し](inventory/inventory.md): 12スキルの名前・適用境界・本文・参照・実行入口・配布・検証。

基準commitは `e2c07bc40d0d4370cc0b0d5aeb785418f2d631f5`、最終候補coreは `7afd6953a59b805efaacadc727e9c6bbadca560d`。このディレクトリの証拠ファイルはスキルの配布単位に含めない。LLM評価の実行者にこのディレクトリ全体を渡さない。

`EVIDENCE.sha256` は保存されたファイルの完全性を検査するための一覧である。原記録の時刻はUTC、報告の日付はAsia/Tokyo。結果の一部はgzip圧縮したtarに保存しており、元の内容を変更していない。
