# diffscope 評価器 v2

v1の評価資産とresults-v1は封印したまま保持する。公開契約にworktree時のhead_commitを実HEADのhashへ固定する要求がなかったため、v1の必須化を採点側の誤りとして訂正する。v2はworktreeのhead_commit=nullを許容し、フィールドの存在は引き続き要求する。他のrubric・fixture・固定seed・各3回の条件は変更しない。

この集合はv1の結果開示後であり、以後は開発用データである。未知データへの一般化や独立したholdout成績とは称さない。

自己検証は `python test_evaluator.py`。凍結後の全再実行は `python evaluation.py run --candidate-manifest candidates.json --output-dir /workspace/scratch/17834794a54a/contract-evaluation/v2/results`。対象実装の内容を読まず、提供された中立IDとSHA-256を使用する。

index変化の切り分けは別のindex-probe-v1配下に証拠を保存し、v1やv2の原記録を消さない。評価器v2の通常実行環境はv1と同じであり、外部からGIT_OPTIONAL_LOCKS=0を追加する介入はindex調査の実験として別に記録する。
