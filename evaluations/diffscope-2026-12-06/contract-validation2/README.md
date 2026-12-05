# diffscope CLI契約評価2 — Git保存用証拠

確定済みのv1・v2の評価資産と全試行証拠を保存した。凍結コード、採点条件、候補成果物、原記録の内容は変更していない。v1の原成績はX=14/16・Y=11/16、既存APIの反復 `--path` 形式に評価器だけを修正したv2はX=16/16・Y=12/16で、それぞれ3反復とも同じ成績だった。

v2はv1の内容開示後の評価器修正再実行であり、新しい未知タスク集合ではない。保存作業では候補の採点やモデル評価を実行していない。この証拠は共有OS上のCLI成果物評価であり、LLM自体の比較や完全な隔離実行を意味しない。

## 保存した内容

- `frozen/`、`FREEZE.json`、`FROZEN.sha256`、`artifacts/`、`results/` がv1。`v2/` 配下に同じ構成のv2を保持した。
- 固定したタスク・期待値・自己テスト・順序・採点器、公開契約のpreparation_corrections、v2の修正diff・AST/全操作比較・実行前後の固定検証を直接保存した。
- `v2/help-evidence/` に両候補の公開 `scope --help` のstdout/stderrと確認結果を保存した。
- `results/` と `v2/results/` の直下には、全件を集約したrecords、progress記録、summary、report、完了検証、追加分析を原本のまま置いた。
- 各試行のrecord、operation、scopeの実際のJSON、前後の全監査snapshot、外部ヘルパー検出マーカーと検出用helperをアーカイブに保存した。v1・v2は各96試行・210操作である。
- 原本由来の直接保存ファイルは46件。アーカイブはv1が591件、v2が603件、合計1194件である。

## アーカイブと内容ハッシュ

| アーカイブ | メンバー数 | 展開後のファイルbytes合計 | 圧縮bytes | SHA-256 |
|---|---:|---:|---:|---|
| `archives/v1-trials.tar.gz` | 591 | 3174171 | 278086 | `3f69cfabc87d10d4e0ee9066c467791b1c0aedaa9e2ce3db902510c02efd7d44` |
| `archives/v2-trials.tar.gz` | 603 | 3235611 | 283988 | `647b8f3b1a2a340b76f8441961aedeaff789852de6e05893f6a564e98fcbffbb` |

gzipのmtimeは0、filenameヘッダーは空。tarの全メンバーはpath順、uid/gid/mtime=0、uname/gname空、mode=0644に正規化した。アーカイブを2回生成して圧縮ファイルSHA-256が一致することを確認し、全メンバーbytesを原本と直接比較した。アーカイブ内のメタデータ正規化は、証拠JSON内に記録済みの元リポジトリmode・mtime・ハッシュ等を変更しない。

`archives/*.contents.sha256` は各アーカイブ全メンバーの内容SHA-256一覧。`SOURCE_CONTENTS.json` は全保存原本の元相対path、サイズ、内容ハッシュ、直接保存/アーカイブへの対応を記録する。`SHA256SUMS` は保存先の成果物一式のハッシュ一覧。`VERIFICATION.json` は原本bytes比較・候補同一性・新旧freeze・再生成一致の検証結果である。

## 除外した原本

原本ルートは `/workspace/scratch/17834794a54a/contract-validation2`。以下のみを除外し、全原本エントリが保存または明示除外のいずれかであることを確認した。正確な各ディレクトリ名・理由・項目数・bytesは `EXCLUDED_SOURCE_PATHS.json` に記録した。

| 除外した元の相対path | 理由 |
|---|---|
| `preparation-selftest/` | 再生成可能なv1準備fixture。凍結された自己テスト結果と期待値は保存済み |
| `v2/preparation-selftest/` | 再生成可能なv2準備fixture。凍結された自己テスト結果と期待値は保存済み |
| `v2/invariance-fixtures/` | v1/v2比較用の再生成可能fixture。AST・操作比較・期待値一致の証明は保存済み |
| `results/<96試行名>/repo/` | 再生成可能なGit作業領域と.git。実行前後の全監査snapshotはアーカイブに保存 |
| `v2/results/<96試行名>/repo/` | 同上 |
| `results/<試行名>/home/`, `xdg/`, `tmp/` およびv2の同じpath | 空であることを確認した環境ディレクトリ。ファイル内容の省略はない |
| `v2/help-evidence/{X,Y}/{home,xdg,tmp}/` | 空のヘルプ実行環境。stdout/stderr/確認記録は保存 |

fixture本体のGitオブジェクトや作業ファイルは保存していない。凍結されたfixture生成器が再実行時に新規生成する。原実行時のmtime等は監査snapshotに残っている。原本ファイルを削除・更新していない。

## 保存内容の検証

このディレクトリから実行する。候補コードの内容を表示せず、ハッシュと保存証拠を検証する。`frozen/benchmark.py verify` は「保存された435自己試験結果を含む凍結資産のハッシュ検査」であり、自己試験自体の再実行ではない。`evidence_bundle.py verify` も保存内容を検証し、採点・自己試験・モデル評価を実行しない。

```bash
python3 -B evidence_bundle.py verify
python3 -B frozen/benchmark.py verify
python3 -B v2/frozen/benchmark.py verify
```

原本が利用できる環境では、全bytes比較とアーカイブ再生成一致も再確認できる。

```bash
python3 -B evidence_bundle.py verify --source /workspace/scratch/17834794a54a/contract-validation2 --check-determinism
```

## 証拠の展開と再実行時のレイアウト

アーカイブメンバーは保存先ルートからの相対pathであり、展開すると `results/<試行名>/...` と `v2/results/<試行名>/...` に戻る。概要ファイルとは重複しない。展開しなくても集約recordsから全操作を読める。

```bash
tar -xzf archives/v1-trials.tar.gz -C .
tar -xzf archives/v2-trials.tar.gz -C .
```

再採点は専用scratchコピーで行う。凍結runnerは自身の配置からROOTを解決し、candidateと新しいresults名をそのROOT内に要求する。v1とv2のそれぞれに `frozen/`、`FREEZE.json`、`FROZEN.sha256`、`artifacts/X.py`、`artifacts/Y.py` をコピーする。

```bash
saved_evaluation_root="$(pwd)"
reproduction_root="$(mktemp -d /workspace/scratch/17834794a54a/contract-validation2-repro.XXXXXX)"
mkdir -p "$reproduction_root/v1/artifacts" "$reproduction_root/v2/artifacts"
cp -R "$saved_evaluation_root/frozen" "$reproduction_root/v1/frozen"
cp "$saved_evaluation_root/FREEZE.json" "$saved_evaluation_root/FROZEN.sha256" "$reproduction_root/v1/"
cp "$saved_evaluation_root/artifacts/X.py" "$saved_evaluation_root/artifacts/Y.py" "$reproduction_root/v1/artifacts/"
cp -R "$saved_evaluation_root/v2/frozen" "$reproduction_root/v2/frozen"
cp "$saved_evaluation_root/v2/FREEZE.json" "$saved_evaluation_root/v2/FROZEN.sha256" "$reproduction_root/v2/"
cp "$saved_evaluation_root/v2/artifacts/X.py" "$saved_evaluation_root/v2/artifacts/Y.py" "$reproduction_root/v2/artifacts/"
python3 -B "$reproduction_root/v1/frozen/benchmark.py" verify
python3 -B "$reproduction_root/v2/frozen/benchmark.py" verify
python3 -B "$reproduction_root/v1/frozen/benchmark.py" execute --candidate X="$reproduction_root/v1/artifacts/X.py" --candidate Y="$reproduction_root/v1/artifacts/Y.py" --results results-rerun-1
python3 -B "$reproduction_root/v2/frozen/benchmark.py" execute --candidate X="$reproduction_root/v2/artifacts/X.py" --candidate Y="$reproduction_root/v2/artifacts/Y.py" --results results-rerun-1
```

新しい結果はscratchの `v1/results-rerun-1/` と `v2/results-rerun-1/` に作られ、試行Git作業領域も新規生成される。原記録や凍結READMEに含まれる旧絶対pathは証拠の一部として変更していないため、再実行にはこのscratch配置例を使う。

## 自己試験そのものの再実行

自己試験を再実行する場合は、さらに別の新規scratchへ生成入力4ファイルをコピーし、`prepare` を実行する。以下はv2の例である。v1では `selftest_source_root` を保存先ルートにする。

```bash
selftest_source_root="$(pwd)/v2"
selftest_root="$(mktemp -d /workspace/scratch/17834794a54a/contract-validation2-selftest.XXXXXX)"
mkdir -p "$selftest_root/frozen"
cp "$selftest_source_root/frozen/benchmark.py" "$selftest_source_root/frozen/fixtures.py" "$selftest_source_root/frozen/contract.json" "$selftest_source_root/frozen/README.md" "$selftest_root/frozen/"
python3 -B "$selftest_root/frozen/benchmark.py" prepare
```

この `prepare` は435件の正例・誤例自己試験を実際に実行し、新しいscratch内へfixture、自己試験結果、実行順、準備用の凍結情報を生成する。候補の採点は行わない。原frozenと保存済み自己試験結果は変更しない。

Git commit/pushはこの保存処理に含めていない。
