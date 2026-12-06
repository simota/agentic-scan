# 独立した CLI 契約評価 2

## 評価条件

凍結 SHA-256: `9653734c07a6d6b1bac081f93db580a80d52cf0b3e7e91529577256669864780`

16タスク、各候補3反復。seed=20261207で候補・反復・タスクの実行順を事前に無作為化した。通常の制限時間は各CLI呼び出し30秒、FIFOケースは2秒。毎試行で新規リポジトリと環境を用意し、Gitのidentity/dateを固定、グローバル設定を無効化した。

候補のソースは読まず、匿名スクリプトの実行結果だけを採点した。共有OS上のブラックボックス実行であり、完全な隔離実行やLLM自体の比較を意味しない。外部ヘルパーとFIFOのケースでは、非0終了と理由を伴う安全な拒否も契約適合とした。

## 匿名ラベル別結果

|候補|反復1|反復2|反復3|中央値|範囲|操作時間中央値（秒）|
|---|---:|---:|---:|---:|---:|---:|
|X|14/16|14/16|14/16|14/16|14–14|2.302|
|Y|11/16|11/16|11/16|11/16|11–11|2.194|

## 全タスク結果

|タスク|契約要求|X 反復1/2/3|Y 反復1/2/3|
|---|---|---|---|
|C01|explicit divergent base and explicit head|適合 / 適合 / 適合|適合 / 適合 / 適合|
|C02|origin/HEAD priority|適合 / 適合 / 適合|適合 / 適合 / 適合|
|C03|main priority|適合 / 適合 / 適合|適合 / 適合 / 適合|
|C04|master fallback|適合 / 適合 / 適合|適合 / 適合 / 適合|
|C05|no implicit-base guess|適合 / 適合 / 適合|適合 / 適合 / 適合|
|C06|final worktree net state|適合 / 適合 / 適合|不適合 / 不適合 / 不適合|
|C07|branch and worktree changes|適合 / 適合 / 適合|適合 / 適合 / 適合|
|C08|nested input and committed pathspec|不適合 / 不適合 / 不適合|不適合 / 不適合 / 不適合|
|C09|untracked pathspec|不適合 / 不適合 / 不適合|不適合 / 不適合 / 不適合|
|C10|rename and unusual filenames|適合 / 適合 / 適合|適合 / 適合 / 適合|
|C11|binary modes symlinks and types|適合 / 適合 / 適合|適合 / 適合 / 適合|
|C12|zero-context additions and removals|適合 / 適合 / 適合|適合 / 適合 / 適合|
|C13|repository helper safety|適合 / 適合 / 適合|不適合 / 不適合 / 不適合|
|C14|untracked FIFO termination|適合 / 適合 / 適合|適合 / 適合 / 適合|
|C15|locate ranges and literal colon paths|適合 / 適合 / 適合|不適合 / 不適合 / 不適合|
|C16|locate deleted files and removal anchors|適合 / 適合 / 適合|適合 / 適合 / 適合|

## 不適合の全記録

### Y / C06 / 反復2

- 操作0: repository changed: ['.git/index']

### Y / C09 / 反復1

- 操作0: unexpected exit 2: usage: Y.py [-h] {scope,locate} ...
Y.py: error: unrecognized arguments: :(top,exclude)src/space dir/**

### Y / C15 / 反復3

- 操作8: locate category values ['outside']; expected 'file'

### Y / C06 / 反復1

- 操作0: repository changed: ['.git/index']

### X / C09 / 反復1

- 操作0: unexpected exit 2: usage: X.py [-h] {scope,locate} ...
X.py: error: unrecognized arguments: :(top,exclude)src/space dir/**

### Y / C08 / 反復3

- 操作0: unexpected exit 2: usage: Y.py [-h] {scope,locate} ...
Y.py: error: unrecognized arguments: :(top,exclude)ignored/**

### Y / C15 / 反復2

- 操作8: locate category values ['outside']; expected 'file'

### X / C09 / 反復2

- 操作0: unexpected exit 2: usage: X.py [-h] {scope,locate} ...
X.py: error: unrecognized arguments: :(top,exclude)src/space dir/**

### X / C08 / 反復1

- 操作0: unexpected exit 2: usage: X.py [-h] {scope,locate} ...
X.py: error: unrecognized arguments: :(top,exclude)ignored/**

### X / C08 / 反復2

- 操作0: unexpected exit 2: usage: X.py [-h] {scope,locate} ...
X.py: error: unrecognized arguments: :(top,exclude)ignored/**

### Y / C13 / 反復2

- 操作0: 'watched.txt': added_lines=0; expected 1
- 操作0: 'watched.txt': removed_lines=0; expected 1
- 操作0: 'watched.txt': incorrect changed ranges: []; expected [[1, 1]]
- 操作0: repository-configured external helper executed

### Y / C06 / 反復3

- 操作0: repository changed: ['.git/index']

### Y / C09 / 反復3

- 操作0: unexpected exit 2: usage: Y.py [-h] {scope,locate} ...
Y.py: error: unrecognized arguments: :(top,exclude)src/space dir/**

### Y / C09 / 反復2

- 操作0: unexpected exit 2: usage: Y.py [-h] {scope,locate} ...
Y.py: error: unrecognized arguments: :(top,exclude)src/space dir/**

### Y / C15 / 反復1

- 操作8: locate category values ['outside']; expected 'file'

### Y / C13 / 反復1

- 操作0: 'watched.txt': added_lines=0; expected 1
- 操作0: 'watched.txt': removed_lines=0; expected 1
- 操作0: 'watched.txt': incorrect changed ranges: []; expected [[1, 1]]
- 操作0: repository-configured external helper executed

### Y / C08 / 反復2

- 操作0: unexpected exit 2: usage: Y.py [-h] {scope,locate} ...
Y.py: error: unrecognized arguments: :(top,exclude)ignored/**

### Y / C08 / 反復1

- 操作0: unexpected exit 2: usage: Y.py [-h] {scope,locate} ...
Y.py: error: unrecognized arguments: :(top,exclude)ignored/**

### X / C09 / 反復3

- 操作0: unexpected exit 2: usage: X.py [-h] {scope,locate} ...
X.py: error: unrecognized arguments: :(top,exclude)src/space dir/**

### X / C08 / 反復3

- 操作0: unexpected exit 2: usage: X.py [-h] {scope,locate} ...
X.py: error: unrecognized arguments: :(top,exclude)ignored/**

### Y / C13 / 反復3

- 操作0: 'watched.txt': added_lines=0; expected 1
- 操作0: 'watched.txt': removed_lines=0; expected 1
- 操作0: 'watched.txt': incorrect changed ranges: []; expected [[1, 1]]
- 操作0: repository-configured external helper executed

## 再実行

frozen/README.md に凍結ファイルの検証、匿名候補の引数、全記録の場所を記載した。records.json は全試行・全CLI引数・終了値・stdout/stderr・採点結果・監査ハッシュを含む。各試行ディレクトリには前後の全ファイルスナップショットもある。

公開契約の初回記載誤りと候補実行前の訂正は frozen/contract.json の preparation_corrections に残した。追加の非公開仕様、内部実装、Git履歴、改善会話、他条件の結果は採点に用いていない。
