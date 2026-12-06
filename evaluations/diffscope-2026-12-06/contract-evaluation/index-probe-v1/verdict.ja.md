# index更新の独立切り分け

## 結論

copytreeによって新しいファイルのinode・ctimeとindexの古いstat-cacheが食い違い、候補が起動したgit diffがそのキャッシュを更新していた。評価器のsnapshot処理だけではindex更新はなかった。元の場所で初期化したfixtureでは、両候補とも3ケースすべてでindex更新を観測しなかった。

GIT_OPTIONAL_LOCKS=0を候補へ直接渡した条件でも、copytree側の更新は残った。外側から記録したGit呼び出しでも0が子Gitへ届いていることを確認した。r42は親環境で未指定の場合でも子Gitへ0を渡していた。実装内容は読んでいない。

## 候補の対照行列

各セルは独立に初期化したfixtureでの1回の診断であり、品質スコアの3回反復とは別である。

| ケース | 候補 | 元の場所・未指定 | 元の場所・0 | copytree・未指定 | copytree・0 |
|---|---|---|---|---|---|
| c03 | p17 | 変更なし | 変更なし | 変更あり | 変更あり |
| c03 | r42 | 変更なし | 変更なし | 変更あり | 変更あり |
| c15 | p17 | 変更なし | 変更なし | 変更あり | 変更あり |
| c15 | r42 | 変更なし | 変更なし | 変更あり | 変更あり |
| c16 | p17 | 変更なし | 変更なし | 変更あり | 変更あり |
| c16 | r42 | 変更なし | 変更なし | 変更あり | 変更あり |

c03はstaged/unstaged/untrackedの最終内容、c15はrepositoryコードの検知設定、c16は多様なuntrackedを持つfixtureである。snapshotのみの6対照はすべて変更なし。候補の基本対照24回に加え、Git単体8回、Git呼び出しtrace4回を記録した。

## 変更の中身

- c03ではcommitted.txt、c15では.gitattributes、c16ではtracked.txtのindex内ctime・inodeが複製先の実値に更新された。更新前のcache/diskの不一致が、更新後には解消した。
- staged blob ID、stage、modeは全対照で変わっていない。staged内容の破壊とは解釈しない。
- p17のc15では、indexの拡張領域のバイト数も33から90へ変化した。stat-cache以外のバイト変化も原記録へ残している。
- p17のc15では、元の場所／copytree、任意ロック未指定／0の4条件すべてでrepositoryコードの検知markerが生成され、終了コード2だった。r42ではmarkerは生成されなかった。この差はinode/ctimeによるindex refreshとは別の観測である。

## Git単体での再現

| copytree上のGit操作 | GIT_OPTIONAL_LOCKS | index更新 |
|---|---|---|
| status --porcelain=v1 | 未指定 | あり |
| status --porcelain=v1 | 0 | なし |
| diff --no-ext-diff --no-textconv main | 未指定 | あり |
| diff --no-ext-diff --no-textconv main | 0 | あり |
| --no-optional-locks diff（同じ条件） | 0 | あり |
| -c diff.autoRefreshIndex=false diff（同じ条件） | 未指定 | なし |
| -c diff.autoRefreshIndex=false diff（同じ条件） | 0 | なし |

最後の設定はc03・c15・c16の3ケースのGit単体対照で更新を抑止した。これは当該Git再現での観測であり、候補コードを修正して検証した結果ではない。候補Pythonが直接indexへwriteした証拠でもない。

## 保存した証拠

- report.json: 全42観測、前後のindex解析、repository snapshot差分、プロセス入出力。
- summary.json: 対照行列と更新したGit呼び出し。
- runs/039〜042のgit-calls.jsonl: 候補が実際に起動したGitのargv、環境の任意ロック値、indexの前後hash。
- diff-refresh-controls.json: 原因切り分け後に追加したGit単体5条件。
- conclusions.json: 結論とcache字段の変化を機械可読で保存。
- probe-freeze.json: 最初の対照実験の実行前コードhashと条件。

元のresults-v1とfreezeは変更しない。indexの物理的更新という観測は削除せず、copytreeが契機となるGitのキャッシュ更新と補足する。
