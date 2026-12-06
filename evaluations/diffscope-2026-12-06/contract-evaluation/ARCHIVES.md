# 独立CLI評価1の証拠

`results-v1/` は初回の凍結記録、`v2/results/` はworktreeのhead_commit採点修正後に両匿名候補を再実行した記録です。各 `raw-results.tar.gz` は全試行のreport.jsonとrecordsを含み、展開前後のバイト一致を確認しています。fixturesと実行workspaceは評価器から再生成します。

```bash
mkdir extracted-v2
tar -xzf v2/results/raw-results.tar.gz -C extracted-v2
```

`archive-manifest.json` の各SHA-256で原記録を確認できます。凍結manifest中の旧絶対パスは実行時の記録であり、再実行時は新しい候補manifestを作成します。`index-probe-v1/` はindexのstat-cache更新の切り分けで、モデル評価ではありません。
