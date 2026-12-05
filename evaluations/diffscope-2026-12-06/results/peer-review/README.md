# 開発レビュー・評価入口自己テスト

この記録は公開済み開発コードを読んだ後の診断であり、未見評価・採否試験ではない。対象repoは変更していない。未知の contract-validation2、contract-evaluation、llm-eval-* 資産にはアクセスしていない。fixtureはscratch内の一時ディレクトリで実行後に削除した。

## 評価入口の修正後確認

- `run_development_comparison.py`: public CLI `--baseline-script ... --candidate-script ... --out ...` で実行。偽runnerが6試行ともcore_criteria5件true/case_count13/case_errors空を保存しexit7を返す条件を、wrapperはexit1で拒否。観測: `comparison-failed-runner.json`、偽runner: `fake_development_repro.py`。
- `run_checks.py`: 空repoを `--repo ... --out ...` で指定するとexit2。`discovery-error.json`はmissing12件・suites_executed0で、make未実行。観測: `checks-empty-repository.json`。
- `verify_installation.py`: 実root Makefileと12個のfake skill payloadをscratchへ用意。各link recipeはSKILLS_DIRの事前存在を要求。wrapperはexit0、linked/standalone計24経路、link/status/unlink全exit0、残リンク0。実candidateの機能検証ではなく、mkdirと隔離された配線の確認。観測: `installation-links-directory.json`。
- 3本のwrapperは修正版のスナップショットを同ディレクトリに保存。旧版コード・旧観測はroot側既存記録と統合する。
- 初回の手動再実行準備では`--out-dir`を誤指定しargparse exit2となり検査未実行。記録した確認は公開CLIの`--out`等で再実行したもの。

## 共有本体のレビュー対象

`shared/diffscope.py` SHA-256:
`bf2c2860ef50fe95bbcf8929c42008724b43cc1661e18a02a83ebe8e63d834e3`

この版は未凍結。source snapshot: `shared-bf2c2860ef50.py`。split-index読み取りがsharedindex mtimeを変更する既知の問題は、別担当の修正中として重複報告していない。

### 新規欠陥1: gitlinkから通常ディレクトリへの変更が消える

基準commitでgitlink `vendor` を保持し、`git rm --cached vendor`後に子.gitを除去、`vendor/library.txt`を編集して通常ディレクトリとして残す。Gitの出力は`D vendor`およびuntracked `vendor/library.txt`。候補のscope --worktreeはexit0・files空。

`_materialized_path`のmode160000+directory判定で通常ディレクトリをgitlinkとしてprivate indexへ復元し、その配下のuntrackedファイルまで隠している。観測: `candidate2-gitlink-to-directory.json`。

### 新規欠陥2: sparse-index exportが原Git objectを書き換える

included/restored.txt、included/real.txt、excluded/other.txtをcommit。`git sparse-checkout init --cone --sparse-index`、`git sparse-checkout set included`後、restored.txtをgit rmして再作成し、real.txtも編集。scopeのpath集合は期待どおりだが、原.git/objectsにtree objectが作成され、既存treeのmtimeも変わる。原index・sparse flagsは不変。

CLI実行の全metadata前後比較: `candidate2-sparse.json`。元のgit関数をそのまま呼ぶwrapperで各呼出し前後を計測したところ、書込み起点は`ls-files --cached --stage -v -z`（private_indexなし）。scratch update-indexではなかった。call別状態とobject内容: `candidate2-sparse-trace.json`。

## 狭い正例確認

`candidate2-flags-stat.json`に以下の開発fixtureを保存。すべて期待path集合と一致し、原index bytes/mtime、.git mtime、index flagsは不変だった。

1. 再生成tracked pathとassume-unchanged/skip-worktreeの混在。Gitの既存flagの意味を保持。
2. 内容不変でinode/statのみ変わったファイルと本物の編集を混在。後者だけ残る。
3. 復元経由のbinary、実行mode、regular→symlink変更。3変更とも残る。

これらは列挙したfixtureの観測であり、全config・全platform・全race条件の保証ではない。公開tests/test_diffscope_contract.py（32定義）を全体読取したが、このレビュー回ではそのsuiteの再実行を重ねていない。実行はroot/実装担当側の記録へ委ねる。
