# 独立した diffscope 公開契約評価

このディレクトリは採点者が管理する非公開の評価資産です。候補の実装、実装計画、他担当の会話、比較条件名、変更、実行結果を参照していません。依存は Python 標準ライブラリとローカルの Git のみです。外部通信は行いません。

## 凍結と実行ゲート

`freeze.json` に評価資産の SHA-256 を記録します。`evaluation.py run` はまず評価資産の凍結を確認します。続いて候補manifestの `freeze_authorized: true` を確認してから初めて候補scriptのバイト列を読み、提供された SHA-256 と照合します。候補をimportしたり実装内容を解析したりしません。

候補凍結の連絡を受け取るまでは、対象scriptの読み取り・ハッシュ計算・実行を行いません。凍結前に本書、fixture内容、期待値、個別ケース名を候補の実行エージェントへ渡してはいけません。

凍結の連絡後、採点者が次の候補manifestを作成します。labelには中立な識別子を使い、比較の意図や実装方式を含めません。

```json
{
  "freeze_authorized": true,
  "candidates": [
    {"label": "A", "script": "/absolute/frozen/path/a.py", "sha256": "provided-frozen-sha256"},
    {"label": "B", "script": "/absolute/frozen/path/b.py", "sha256": "provided-frozen-sha256"}
  ]
}
```

実行例:

```bash
python evaluation.py run --candidate-manifest candidates.json --output-dir /workspace/scratch/17834794a54a/contract-evaluation/results
```

既定seedは `20261205`、各候補・各ケースは必ず3回です。全ジョブを中立labelで構築してから同じseedで一括shuffleします。毎回同じ絶対パスの作業repositoryと出力パスを使い、fixtureのコピーで状態を初期化します。Gitの作者・時刻・グローバル設定・localeなどを固定します。候補が対処すべきローカルrepository設定は残します。

## 公開契約に対する判定

`scope` の公開トップレベル項目、filesの全指定項目、正確なパス集合、status、rename元パス、binary、新側の変更行、追加削除行数、merge-base、head commit、worktreeフラグ、明示pathspec、totals、説明文を確認します。連続区間の分割・結合が等価なら許容します。filesの並び順やJSONのキー順は採点しません。

`locate --json` は入力location文字列をキーとする `changed/file/deleted/outside` の辞書として比較します。`--near 0` で正確な位置と、明示的な正のnearで近傍を確認します。locateはその候補自身が生成したscope JSONを入力に使います。

repository全体を `.git` を含めて前後比較します。ファイル内容、シンボリックリンク先、mode、mtime、存在するパスの変化を記録します。出力先はrepository外です。標準環境に `GIT_OPTIONAL_LOCKS=0` を押し込んで候補の書き込みを隠すことはしません。

未定義事項を採点者が勝手に固定しないため、次を明示的に限定しています。

- `removed_at` の削除境界の数値規約は未定義なので、非負整数の配列としての構造を確認します。
- binaryにおける行数表現は未定義なので、非負整数であることとtotalsとの整合性を確認します。
- 通常ファイルの `old_path` はnullまたは同じパスを許容し、renameは正確な旧パスを要求します。
- `base` と `head` の表示文字列は特定の表記を要求せず、非空文字列と解決されたcommit／merge-baseで確認します。
- `scope` は非空の人間向け文字列を要求しますが、英文や文章の完全一致は要求しません。
- 計測時間に採点閾値を設けません。正しさと実測の時間を分けて記録します。
- copiedの検出方針はGitの類似度設定に依存し公開契約に検出規則がないため、コピー推定の必須性は作りません。

## fixtureの構成（採点者専用）

17件のタスクは、離れた変更区間、分岐した履歴、staged/unstaged/untrackedの最終内容、特殊ファイル名と非UTF8バイト、編集を伴うrename、暗黙のディレクトリ除外禁止、明示的な複数Git pathspec、binary/mode/symlink/typechange、削除のみ・空ファイル・改行境界、既定baseの3段階優先順位、差分なし、repositoryのサブディレクトリ指定、repositoryコードの非実行、untrackedの多様な内容、チェックアウト先と異なる明示headを含みます。

fixtureの行内容と期待値はコードに直接記述しています。自己検証は、別経路の `difflib.SequenceMatcher` による実ファイル内容の照合とGitのraw statusによるcommit側のstatus照合を行います。候補から得た出力を正解に取り込むことはありません。

## 評価器の自己検証

```bash
python test_evaluator.py
```

正常データを受け入れ、欠落・余分・重複ファイル、誤った行番号、数値・型・totals・metadata・status・rename元・binary・locate分類、JSON重複キー・非有限値・不正encoding、repository変更、timeout、終了コード、凍結ゲート、ハッシュ不一致を検出することを確認します。

自己検証で実行する少数の固定出力probeは評価器自身がその場で作る既知データであり、採点対象の候補ではありません。正常probe・異常probe・repositoryを書き換えるprobeに対して、CLI呼び出しから結果JSON保存までを検証します。これらの一時資産は自己検証終了時に削除します。

## 記録

`schedule.json` に実行順を固定して保存します。`records/` の各JSONと統合 `report.json` はargv、cwd、stdin、stdout/stderr（表示用文字列と完全なbase64）、終了コード、timeout、所要時間、scopeの出力ファイル、解析JSON、契約違反、repository変更、合否を含みます。`summary.json` は中立候補別・ケース別の3回の合否と時間を集計します。終了時にも候補ハッシュが変化していないことを確認します。

品質の判断根拠は公開契約だけです。期待値とfixtureは採点者が管理し、候補実装担当へ事前公開しません。
