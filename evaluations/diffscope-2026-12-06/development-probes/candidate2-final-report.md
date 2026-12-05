# diffscope 候補2 実装引渡し

## 固定対象

- Source: `/workspace/scratch/17834794a54a/agentic-scan/shared/diffscope.py`
- SHA-256: `e08f372911e48382294582fd6e50cb9954b8874e7c99cc7154d649447ea98254`
- 編集所有範囲: 上記 canonical source のみ。配布、docs、tests、評価器、commit/push は変更していない。
- 旧独立評価1が開発用へ移行した後、その公開済み診断を修正に利用した。新たな独立評価2のタスク／正解／実行結果にはアクセスしていない。

## 修正した根因

1. **staged deletion 後の同名再作成**: Git の通常 index をそのまま用いた diff では staged deletion が優先され、作業treeに復元された内容が落ちる。base tree に存在し現在の index には存在しない実在パスを scratch index に復元し、その view で net comparison と untracked enumeration を実行する。ignore に一致する元 tracked path、mode-only、binary、symlink/typechange、rename と元パス復元、両方向 D/F collision、明示 pathspec を確認した。復元 path も clean/process preflight に含む。
2. **改行ファイル名の locate**: 全文 regex から、まず既知パスとの完全一致、その後末尾 colon suffix のみを解析する形へ変更した。公開 `path[:line]` と colon 数字を含む既知名を保持する。
3. **通常 index の暗黙更新**: `GIT_OPTIONAL_LOCKS=0` では `git diff` の `diff.autoRefreshIndex` による refresh が止まらなかった。全 Git 子プロセスで `diff.autoRefreshIndex=false` を固定。これに伴って返る patch のない stat-only raw M だけを除外し、mode-only、binary、typechange の実 patch は保持する。
4. **split index を読むだけの mtime 更新**: 元の `sharedindex.*` を読む `ls-files` 自体がその mtime を更新した。index 本体と link extension から参照される shared index を scratch の最小 Git directory にコピーし、そこで metadata を export する。
5. **sparse index を読むだけの object 更新**: 元 index の `ls-files` が cache tree を書き、元 loose object を追加または freshen した。scratch object store から元 object を alternates として見せるだけでも、既存 alternate object の mtime が更新された。最終案は元 object を参照しない metadata export にする。空の scratch worktree と固定 sparse cone により sparse directory を圧縮したまま取得し、別の空 index を指定した `ls-tree` でのみ元 subtree を読む。展開した child は元 sparse directory の skip-worktree flag を継承する。
6. **sparse export の誤成功**: scratch 側の sparse 設定／pattern がないと、`ls-files --sparse` も強制展開し、object 不在を stderr に出して exit 0、directory を欠落させた。sparse/split を区別した隔離設定を与え、export の stderr を見過ごさない。
7. **gitlink を通常 directory に置換**: base mode 160000 という理由だけで任意の directory を scratch index の gitlink に復元していた。初期化済み submodule の marker を確認し、通常 directory の file を隠さない。
8. **submodule の間接 helper/index 副作用**: 親 Git の native dirty check が子の元 index を開く経路を避ける。子にも必要に応じて安全な index view を構築し、filter preflight と status を実行。親の比較は gitlink pointer を読み、dirty 状態の一行変更を明示的に反映する。
9. **promisor lazy fetch**: 欠損 object の読取りが Git remote helper を起動するため、全 Git 子プロセスで `GIT_NO_LAZY_FETCH=1` を設定する。対象 fixture は helper を起動せず exit 2 になる。

CLI、version 1 schema、default base、merge-base、明示 pathspec の意味は維持する。候補1で導入した一括 raw+patch 解析、lossless filename、helper 抑止、symlink/FIFO 対応、atomic output、locate 入力検証も維持する。

## 最終検証

| 試験 | 結果 | 証拠 |
|---|---|---|
| root contract | 35/35 成功、4.491 秒 | `candidate2-contract-final.log` |
| 既存 diffscope tests を canonical source で実行 | 7/7 成功、1.089 秒 | `candidate2-existing-final.log` |
| 固定 development repro | 13 cases 実行、5 core criteria 成功、case errors なし | `candidate2-development-final.log`, `candidate2-development-final/` |
| 追加の worktree/index 状態行列 | 10/10 成功、source 全域 bytes/mode/mtime 不変 | `candidate2-states-05/results.json`, 同下の各 `observation.json` と `commands.log` |
| 子 submodule split/sparse と committed split/sparse | 4/4 成功、source と Git metadata 不変 | `candidate2-modules-01/results.json` |
| peer: linked worktree＋split、SHA-256＋sparse、index v4＋split | 3/3 成功、main/common/linked metadata 不変、同じ source SHA を確認 | `../inventory-notes/candidate2-index-compat/run-1/results.json`, `summary.json` |

状態行列の Git 起動数は split=10、sparse-checkout=11、sparse-index=12、assume-unchanged=11、ignored types/mode=10、rename復元=10、D/F collision は両方10、literal pathspec=11、200復元files=10。正式な時間性能比較は root が独立して実行するため、この並列開発試験の秒数を正式性能値にはしない。

再実行用スクリプト:

- `probe_candidate2_states.py <fresh-output-name>`
- `probe_candidate2_modules.py <fresh-output-name>`
- peer: `../inventory-notes/candidate2-index-compat/probe.py`
- submodule helper の元の sentinel 再現: `probe_submodule_helper.py <fresh-output-name>`。`DIFFSCOPE_UNDER_TEST` で baseline/candidate を切替えられる。

## 限界と引渡し

検証済みなのはこの環境の Git と POSIX filesystem、および上記の明示状態である。他 OS、他 Git version、全ての Git extension の組合せ、同時に他プロセスが書換える競合は検証していない。監査は file bytes、mode、mtime を対象とし、読み取りで変わり得る atime は対象としていない。

200復元filesの10 Git calls は確認済みだが、sparse directory の展開と submodule の確認には追加 Git calls があり、あらゆる repository topology に対して一律15回以下とは主張しない。通常の200files性能fixtureと正式 median は root の計測を待つ。

欠損 promisor object は外部 fetch せず明示失敗する。実行が必要な範囲内 clean/process filter も任意 helper を実行する前に明示失敗する。未使用 filter 定義だけで拒否しない既知回帰は通過している。

root の distribution 16件、全スキル make check、sync、freeze、独立評価2、正式性能比較は引渡し後に parent が実施する。候補 source の編集と追加 CPU 試験は停止した。
