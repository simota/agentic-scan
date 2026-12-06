# 固定baseline棚卸しの再生成

このディレクトリの `inventory.md`、`inventory.json`、`summary.json`、`files.tsv` は、最初の棚卸しの凍結済み結果である。再生成では別の出力ディレクトリを使い、これらを更新しない。

対象commitは次に固定している。現在のcheckout、HEADの変更内容、作業ファイルは集計へ取り込まない。

```text
e2c07bc40d0d4370cc0b0d5aeb785418f2d631f5
```

## 必要なもの

- このcommitと、そのtree・blobをローカルに持つ通常のGit clone。
- PythonとGit。動作確認環境はPython 3.12.16、Git 2.56.1。追加のPython packageは不要。
- cloneおよびGit metadataの外にある、新しい出力先。

スクリプトは対象スキルやtestsを実行しない。Git objectを読み、文字列・AST・ハッシュを集計する。依存packageの取得やGit objectの自動取得は行わない。cloneにbaseline objectが欠けている場合は、先に必要な履歴を用意する。

## cloneから再生成する

以下のパスを手元のcloneと新しい出力先に置き換える。`inventory_out` はまだ存在しないディレクトリにする。

```bash
inventory_repo=/path/to/clone
inventory_tools="$inventory_repo/evaluations/diffscope-2026-12-06/inventory"
inventory_out=/path/to/fresh-inventory

python3 "$inventory_tools/inventory_extract.py" \
  --repo "$inventory_repo" --out "$inventory_out"
python3 "$inventory_tools/finalize_inventory.py" \
  --repo "$inventory_repo" --out "$inventory_out"
```

1. `inventory_extract.py` は固定commitの `git ls-tree` と `git cat-file --batch` から、raw JSON・簡易集計・全ファイル表を作る。
2. `finalize_inventory.py` は同じ出力先のraw JSONを読み、元の棚卸しの固定注記を合わせて、構造化された棚卸しとMarkdownを作る。

スクリプト2本を別の場所へ移動しても、`--repo` と `--out` を指定すれば実行できる。baselineをcheckoutする必要はない。extractorは既存の出力ディレクトリを拒否し、finalizerも既存の `inventory.json` / `inventory.md` を上書きしない。再試行には新しい出力先を指定する。

| 生成ファイル | 内容 |
|---|---|
| `inventory.raw.json` | 固定commitのSKILL節・README・Makefile、AST metadata、ファイル計測、重複集計 |
| `summary.json` | スキル数・サイズ・重複量などの簡易集計 |
| `files.tsv` | 全payloadファイルの相対パス・分類・bytes・chars・lines・SHA-256 |
| `inventory.json` | rawデータと元の棚卸しの固定注記を合わせた構造化結果 |
| `inventory.md` | 同じデータのMarkdown表示 |

## 一致すべき値と再生成の範囲

| 集計 | 固定baselineの値 |
|---|---:|
| スキル | 12 |
| 配布payloadファイル | 376 |
| 配布payload bytes | 6,654,297 |
| SKILL.md合計bytes | 290,242 |
| referenceファイル | 116 |
| reference合計bytes | 1,141,896 |
| Python modules | 164 |
| testファイル | 370 |
| AST上のtest関数定義 | 5,465 |
| 完全一致の重複グループ | 14 |
| 各重複グループの1コピーを除いたbytes | 905,142 |

`files.tsv` のSHA-256は次の値になる。

```text
f2eaed6429b275ab60beb6c6e417e0b5be2942aae796ec780260910184bb880e
```

次の確認では、数値だけでなく全ファイル表とcurated totalsを凍結版へ照合する。

```bash
python3 - "$inventory_out" "$inventory_tools" <<'PY'
import json
import sys
from pathlib import Path

fresh, frozen = map(Path, sys.argv[1:])
summary = json.loads((fresh / "summary.json").read_text(encoding="utf-8"))
assert summary["head"] == "e2c07bc40d0d4370cc0b0d5aeb785418f2d631f5"
assert (summary["skill_count"], summary["payload_files"], summary["payload_bytes"]) == (12, 376, 6654297)
assert (fresh / "files.tsv").read_bytes() == (frozen / "files.tsv").read_bytes()
actual = json.loads((fresh / "inventory.json").read_text(encoding="utf-8"))
expected = json.loads((frozen / "inventory.json").read_text(encoding="utf-8"))
assert actual["totals"] == expected["totals"]
print("fixed-baseline counts, totals and file hashes match")
PY
```

raw JSONと棚卸しJSON/Markdown全体のbyte一致は目的にしていない。cloneの場所、実行したPythonのversion、現在のHEAD記録、再生成の由来は環境によって変わる。再生成版は作業treeの `git status` を走査せず、その値を未観測として記録する。標準ライブラリimportの分類はPythonの `sys.stdlib_module_names` に依存するため、Pythonのversionを変えた場合には分類差があり得る。

スキルの目的・workflow・境界・検証上の注意と、どの資料を手動で読んだかという記録は、元のbaseline棚卸しの注記を継承している。スクリプトの再実行を新たな手動レビュー、test実行、モデル評価とは扱わない。モデルtoken数は再計測せず、文字数や空白区切り語数をtoken数として表示しない。

## 元snapshotの保存と復元

`original-inventory-snapshot.tar.gz` には、変更前の次の3ファイルと `SHA256SUMS` を保存した。archive内の旧スクリプトは当初の実行記録であり、再生成にはこのディレクトリ直下の移植版を使う。

| archive内ファイル | 非圧縮bytes | SHA-256 |
|---|---:|---|
| `inventory.raw.json` | 1,273,974 | `c3c4a697a8fffc06cc38470e14bd5fc16ee5c9b0c9839e034ea05ce2f945eef3` |
| `inventory_extract.py` | 10,500 | `a7fd418ed670431c73fe182bc968d5f66629f21d4d5277e0e013f05a34f3d667` |
| `finalize_inventory.py` | 33,939 | `e66004c120836a19f2c8bb8132706c5c815296c46c231ef849f98c1f803de9c5` |

archive自体は348,762 bytes、SHA-256は次の値である。

```text
24b6f8106497702f15f9d8def09a9efd04b67b2ae21e37691e211b6d4d0ad998
```

新しいディレクトリへ復元する。

```bash
inventory_archive=/path/to/fresh-original-snapshot
mkdir "$inventory_archive"
tar -xzf "$inventory_tools/original-inventory-snapshot.tar.gz" -C "$inventory_archive"
(cd "$inventory_archive" && sha256sum -c SHA256SUMS)
```

元rawだけを使って移植版finalizerを再実行する場合は、別の新しいディレクトリへraw JSONだけを展開する。

```bash
inventory_replay=/path/to/fresh-original-replay
mkdir "$inventory_replay"
tar -xzf "$inventory_tools/original-inventory-snapshot.tar.gz" \
  -C "$inventory_replay" inventory.raw.json
python3 "$inventory_tools/finalize_inventory.py" \
  --repo "$inventory_repo" --out "$inventory_replay"
```

この再表示は `inventory.json` と `inventory.md` を作る。rawの機械集計をやり直す操作ではないため、`summary.json` と `files.tsv` は新規生成しない。

## 再生成版の確認結果

Python 3.12.16 / Git 2.56.1で、固定baselineだけをローカルに取得した独立cloneを用意し、作業treeが空の状態で実行した。スクリプト自体も別のディレクトリへコピーしてから呼び出した。

- 上記全11集計値が凍結版に一致。
- `files.tsv` は凍結版とbyte単位で一致。
- rawの `head`、`skills`、`files`、`exact_duplicate_groups`、`same_relative_path_groups`、`all_tracked_workflows` が元rawと一致。
- curated JSONの `totals` と `skills` が凍結版に一致。
- cloneのGit metadataは実行前後でbytes・mode・mtimeが不変。
- 同じ出力先への再実行とclone内出力を拒否し、既存出力を変更しなかった。
- archiveから取り出したrawは元rawとbyte一致し、そのrawによるfinalizer再実行でもtotalsが一致。

凍結済み4ファイルは変更していない。移植版の追加によって当初の測定結果を差し替えてはいない。
