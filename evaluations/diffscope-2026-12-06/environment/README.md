# 独立評価環境の実行可否

調査日: 2026-12-05 UTC

## 結論

**この環境では、独立した Codex CLI によるモデル評価は開始できない。**

読み取り専用・新規・非永続セッションの最小スモークは、モデル応答の生成より前に `thread/start` で失敗した。直接観測した停止理由は、AGENTS.md の読み込みに使用するファイルシステム・サンドボックス補助処理の初期化失敗である。認証も未設定だったため、補助処理の問題だけを解消しても実行可能になるとは確認できていない。

この調査では評価対象スキルの内容を読んでいない。既存設定・認証・権限・ポリシー・モデル選択は変更せず、ログイン、権限昇格、サンドボックス無効化、ルール無視も行っていない。

## 実測結果

| 確認 | 結果 | 判断できる範囲 |
|---|---|---|
| `/opt/codex/bin/codex --version` | バージョン 0.172.0-alpha.2 は親調査から提供された。CLI 本体の存在と読み取り可能性を本調査で確認 | CLI バイナリは使用可能 |
| `/opt/codex/bin/codex login status` | exit 1、`Not logged in` | 現在の CLI にログイン済み認証がない |
| 標準認証ファイル | `/home/agent/.codex/auth.json` は存在しない | 標準ファイル認証は確認できない。認証情報の値は読んでいない |
| API キー環境変数 | `OPENAI_API_KEY`、`CODEX_API_KEY` は未設定 | この二つの経路にも認証はない |
| ユーザー設定ファイル | `/home/agent/.codex/config.toml` は存在しない | このファイルによるモデル・推論設定の固定はない。管理側の全設定が存在しないとは断定しない |
| CLI 最小スモーク | exit 1、約 7.589 秒、stdout は空 | スレッドの作成に失敗し、モデル応答・ツール実行・トークン利用は観測していない |
| `codex debug prompt-input` | exit 1、スモークと同種のサンドボックス初期化エラー | モデルに渡る最終入力を取得・検証できない |
| `bwrap --version` | bubblewrap 0.12.0 | 分離ツールの実行ファイルはある |
| bwrap 最小実行 | exit 1、`bwrap: Failed to mount tmpfs: No such file or directory` | bwrap による隔離環境は起動できなかった |
| `/tmp` と `/run` | 両方とも存在しない | bwrap の ENOENT と整合する所見だが、これだけで直接原因とは確定しない |
| `unshare --user --map-root-user --mount --fork /usr/bin/true` | exit 0 | user/mount namespace を作成して子プロセスを起動する最小操作は可能 |
| `strace` による bwrap 追跡 | `PTRACE_TRACEME: Operation not permitted` などで失敗 | 失敗した mount の対象パスは追跡できていない。追跡制限を解除していない |
| プロセス権限 | uid/gid 1000、CapEff/CapBnd 0、NoNewPrivs 1、Seccomp 2 | 現在の制約下でのみ確認した |

`unshare` の成功は、評価用のファイルツリー隔離や CLI 実行の成功を意味しない。namespace を作るだけでは既存ファイルは引き続き見えるため、別途、許可したファイルだけを公開する仕組みの検証が必要である。

## 実行した最小スモーク

作業ディレクトリは、Git リポジトリをコピーしていない空ディレクトリ `scratch/eval-environment/smoke-empty/`。

```sh
/opt/codex/bin/codex exec \
  --ephemeral \
  --skip-git-repo-check \
  --sandbox read-only \
  --json \
  -C /workspace/scratch/17834794a54a/scratch/eval-environment/smoke-empty \
  'This is an execution availability check. Do not use tools and do not read files. Reply only with SMOKE_OK.'
```

`resume` や `fork` は使っていない。モデル名、推論量、provider、アクセスプログラムは指定・変更していない。40 秒の上限を設けたが、それより前に終了した。

直接の停止エラー:

```text
Failed to create session: failed to load AGENTS.md instructions for environment `local`: fs sandbox helper failed with status exit status: 1: error building bubblewrap command: No such file or directory (os error 2)
Error: thread/start: thread/start failed: error creating thread: failed to load AGENTS.md instructions for environment `local`: fs sandbox helper failed with status exit status: 1: error building bubblewrap command: No such file or directory (os error 2) (code -32603)
```

機械可読のコマンド・終了状態・stdout/stderr は `codex-smoke.json` に保存した。最終入力のデバッグ取得は `prompt-input-summary.json` に保存した。秘密値は出力していない。

## 条件間の分離について確認できたこと

CLI のヘルプには、`exec` による新規起動と `--ephemeral` によるセッションファイルの非永続化がある。ただし、この二つは、他の条件ファイル・親ディレクトリ・ユーザー設定・Git 履歴・他セッションのファイルを読み取れなくする機能ではない。

実際、空の子ディレクトリから起動したスモークでも、ログには親ディレクトリを含む `.agents/skills` の探索と、ユーザーホームにある共有スキルメタデータの読み込みが現れた。したがって、作業ディレクトリを空にするだけでは「実行タスクと割当スキルだけを見せる」条件を満たさない。メタデータ探索の観測であり、モデルにその内容が渡ったと断定はしていない。モデルに渡る入力を取得する前に起動が失敗している。

親会話の内容が子 CLI に渡ったことは観測していない。一方、親環境のセッション識別用環境変数が存在するため、将来の専用ランナーでは不要な親環境変数も渡さない構成を検証する必要がある。識別子の値は表示・保存していない。

## 再開条件

最小限、次の三点が揃うことを再開条件とする。これらは今後必要な条件であり、今回の実測結果ではない。

- **同一モデルを固定できる、認証済みの新規セッション環境。** 正確なモデル ID と設定を全試行で固定し、`resume` / `fork` を使わずに起動できること。
- **他条件を読めないファイルシステム。** 実行タスクと割当スキルだけを公開し、親会話・他条件・Git 履歴等への読み取りが実際に拒否されること。
- **実トークンと露出内容のログ。** 入出力トークンの実測値、実際にモデルに渡った入力、ツールによる読み取り対象を試行ごとに記録できること。推定トークン数や予定した入力だけでは代替しない。

これとは別に、**今回観測した阻害要因は、(A) CLI 認証未設定、(B) ファイルシステム・サンドボックス補助処理の起動失敗、の二点**である。独立 LLM 評価は未実施として扱う。

具体的な準備・検証:

1. **サポートされた実行環境を準備する。** 現行のサンドボックスを維持したまま、ファイルシステム補助処理と bwrap が正しく起動できる環境が必要。現環境でサンドボックスを無効化したり、見えないシステムディレクトリを無断で作成したりして回避しない。
2. **CLI の正規の認証を準備する。** 利用者が許可した CLI ログインまたは API 認証を、サポートされた安全な経路で用意する。ChatGPT セッションや他プロセスの秘密情報を抽出して転用しない。
3. **評価条件を固定する。** 使用を許可された正確なモデル ID、推論設定、利用可能ツール、承認・ネットワーク方針、時間やトークンの上限を明示し、全試行で揃える。今回はどのモデルでも応答生成に至っておらず、「同じモデルで実行できる」とは確認できていない。
4. **専用のファイル環境を用意する。** 各試行に必要な実行タスク・割当スキル・作業用ファイル・最小ランタイムだけを公開する。親会話、他条件、採点基準、共有スキル、元リポジトリ、`.git`、既存セッションを含めない。既存ユーザーの設定やホームを改変するのではなく、事前に用意した独立ユーザー・コンテナ・VM 等を使う。
5. **実行前に分離を実測する。** 対象外ファイルに設けた無害な検査用ファイルを読む操作が失敗し、許可したタスク・スキルだけが読み取れることを確認する。最終的なモデル入力を取得し、グローバル AGENTS.md や未割当スキルが混入していないことも確かめる。各試行は `resume` / `fork` を使わず新規に起動する。

この調査記録を、実際のスキル評価結果やモデルの優劣の証拠として扱うことはできない。
