# Promisor lazy-fetch 境界の限定開発probe

このprobeはrootの指定した1境界だけを対象とする開発診断。未見評価ではない。sourceの編集、repoの実ファイル変更、global設定変更、外部ネットワークアクセスは行っていない。fixtureはscratch内のTemporaryDirectoryで作成・破棄した。

## 対象

- Git: 2.56.1
- 共有本体の読取SHA-256: `bf2c2860ef50fe95bbcf8929c42008724b43cc1661e18a02a83ebe8e63d834e3`
- source snapshot: `shared-snapshot.py`
- 詳細観測とfixtureコマンド列: `observations.json`

## 手順

fixture repoのmainにa.txtをcommitし、featureで内容を変更してcommit。`extensions.partialClone=probe`、`remote.probe.promisor=true`、`remote.probe.partialclonefilter=blob:none`、`remote.probe.url=inventoryprobe8f45::fixture`、`protocol.inventoryprobe8f45.allow=always`をfixtureのローカルconfigへ設定した。基準a.txtのloose blobだけを除去した。

fixture専用PATHの先頭へ`git-remote-inventoryprobe8f45`を配置。helperは引数をfixture markerへ追記してexit7するだけで、通信処理を含まない（`remote-helper.sh`）。Gitのglobal/system設定を無効化した子プロセス環境で、公開CLI `python shared-snapshot.py scope <fixture-repo> --base main --out <scratch>/scope.json` を呼び出した。

## 観測

| 条件 | scope exit | helper marker | scope JSON |
|---|---:|---|---|
| 現行source、追加抑止なし | 2 | あり。helper引数probe/fixtureが2回記録 | なし |
| 同source、`GIT_NO_LAZY_FETCH=1` | 2 | なし | なし |

追加抑止なしではstderrにremote helper aborted sessionが2回現れ、その後unable to readで失敗。抑止時はlazy fetching disabledとunable to readで失敗した。

## 根因と限定した修正候補

Git diffが欠損blobを要求するとpromisor remoteからlazy fetchを試み、remote helperを起動する。`--no-ext-diff`と`--no-textconv`はこの経路を止めない。現行git()ではGIT_OPTIONAL_LOCKS等は設定しているがlazy fetchを無効化していない。

全Git子プロセスへ渡す環境で`GIT_NO_LAZY_FETCH=1`を明示的に上書き設定する抑止が、上記手元Gitでは有効だった。欠損objectは引き続きexit2となり、helper実行前に失敗する。他のGitバージョンの互換性はこのprobeでは評価していない。rootとfailure_auditへ結果を送付済み。基準実装との比較は不要と判断し実施していない。
