# Independent CLI contract validation 2

このスイートは公開CLI契約のみを対象とする独立評価である。候補の改善会話、内部実装、ソース、Git履歴、他条件の結果は参照しない。候補スクリプトは匿名の X / Y として受け取り、内容を表示・解析せず Python から実行する。スクリプトの SHA-256 計算はバイト同一性確認のみを目的とする。

## 固定条件

- 16タスク、候補ごとに3反復、合計96試行。
- seed=20261207。候補・反復・タスクの直積を一度シャッフルし、run-order.json に固定する。
- CLI呼び出しごとに30秒。FIFOケースだけ2秒。タイムアウトは不適合とする。
- 各試行に新規Gitリポジトリ、新規HOME/XDG/TMPと明示的に構築した環境を用いる。Gitのidentity/dateは固定、システム・グローバルGit設定は無効。
- 出力は監査対象リポジトリ外へ作成。実行前後のsource/index/.git全体を再帰走査し、種類・モード・内容ハッシュ・サイズ・シンボリックリンク先・ファイルmtime_nsを比較する。ディレクトリmtimeと読取atimeは採点しない。
- 外部ヘルパーとFIFOでは、安全な処理の成功、または非0終了と理由を伴う拒否を許容する。FIFOはGitで追跡可能なファイルではないため、成功時にFIFO内容の読取りやファイル項目の作成を要求しない。
- `changed` は集合として同じ変更行を表す等価な区間分割を許容。JSON内のファイル順は不問。`removed_at` は同じ点集合を要求する。
- 公開仕様で構造の示されていない totals/scope の内部形状や locate JSON のキー名は要求しない。locate は単一locationを1回ずつ呼び出し、JSON内の分類値を検査する。
- 完全な隔離実行ではない。共有OS、同じPython/Git実行環境を利用する。これはプログラム成果物のブラックボックス契約評価であり、LLM比較ではない。

## 事前準備と凍結

`python3 frozen/benchmark.py prepare` は採点器の正例・誤例自己テスト、fixture oracle、全実行順、タスク一覧を生成し、固定ファイルのSHA-256を FROZEN.sha256 に出力する。そのマニフェスト自体のSHA-256を FREEZE.json に記録する。v2の凍結は候補のCLI --help確認と評価器修正の後、v2の採点実行前に一度だけ行う。ファイルは凍結後に読取り専用となる。

自己テストは正しいscopeを受理し、必須フィールド欠落、対象ファイル脱落・過剰、変更行過大・過小、誤ったstatus/old_path/binary/増減数/削除位置/head_commitを拒否する。locateの複数ラッパー形状を受理し、誤分類と空結果を拒否する。非0エラー、無言エラー、タイムアウト、安全拒否、監査変更の自己テストも含む。自己テストは候補を実行しない。

v1は候補受領前に凍結した独立評価だった。v2はv1の全内容開示後に行う、同じタスクの評価器修正再実行であり、新しい未知集合ではない。v2の候補実行前に修正内容・自己テスト・新しいハッシュを固定する。

## 候補実行と再実行

匿名候補を専用ディレクトリ配下へ配置した後に、次を実行する。

```bash
python3 frozen/benchmark.py verify
python3 frozen/benchmark.py execute --candidate X=/workspace/scratch/17834794a54a/contract-validation2/v2/artifacts/X.py --candidate Y=/workspace/scratch/17834794a54a/contract-validation2/v2/artifacts/Y.py --results results
```

同一候補で再実行する場合は `--results results-rerun-1` など新しい出力先を指定する。固定条件・実行順は変えない。既存結果への上書きは拒否する。

`results/summary.json` に匿名ラベル別の全反復得点・中央値・範囲・時間を記録する。`results/report.md` は日本語報告。`results/records.json` は全試行の全操作、期待値、実際値、stdout/stderr、終了コード、実行時間、監査ハッシュ、失敗理由を含む。各試行ディレクトリの `audit-before.json` と `audit-after.json` はsource/index/.git全体のスナップショットである。

採点単位はタスク全体で、含まれる全操作および監査が適合した場合に1点。反復ごとの16点満点の得点を主指標とし、3反復の中央値と最小–最大を報告する。時間は各候補CLIの経過時間の合計であり、fixture作成時間を含まない。安全拒否が許されるタスクはその旨を結果にも残す。

## 契約訂正

初回の公開契約の誤記と、候補実行前に親担当から届いた訂正を contract.json の preparation_corrections に保存した。訂正後の契約だけを採点に用いる。候補結果に応じた契約変更は行わない。

## v2の修正と保持した条件

C08/C09に限り、1回の `--path` の後ろへ複数値を渡す誤ったargvを、既存公開APIの反復flag形式 `--path A --path B` へ修正した。候補の `scope --help` でrepeatable表記を確認し、ソースは読んでいない。v1の原スコア・原記録・凍結ファイルは親ディレクトリに保持している。

採点runnerのbenchmark.pyはv1とバイト一致する。fixtures.pyは許可したargv生成文1か所のみのAST変更であることを確認した。全16タスクのfixtureをv1/v2で独立作成し、試行絶対パスを正規化した全35操作を比較して、C08/C09のargv以外の要求・期待値・timeoutが一致することを確認した。詳細はinvariance-before-freeze.jsonとscoring-code.diff。再自己テスト後、期待観測値・自己テスト結果集合・run-order・task-manifestの一致を候補実行前に検証する。
