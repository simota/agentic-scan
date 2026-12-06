# 再実行・原記録の検査・復元

この手順は機械的なCLI評価の再現用である。全体の採否は [PREREGISTRATION.md](PREREGISTRATION.md) に従う。LLMのA/B/C比較は未実行で、下記CLIの成功をその代わりにはしない。

## 1. 取得と固定版の準備

Git、Python 3が必要。今回の実測はLinux/POSIX、Python 3.12.16、Git 2.56.1。FIFO、symlink、ファイル所有権、split/sparse indexの試験を含む。他の環境で結果が変わった場合は環境情報と失敗を保持する。

```bash
git clone --branch improve/diffscope-reliability-20261206 https://github.com/simota/agentic-scan.git
cd agentic-scan
repo_dir=$PWD
eval_dir="$repo_dir/evaluations/diffscope-2026-12-06"
replay_dir="$repo_dir/../diffscope-replay-20261206"
python3 -B "$eval_dir/prepare_replay.py" --out "$replay_dir"
```

`replay_dir` は存在しない、checkoutの外の場所を選ぶ。上書きは拒否する。scriptはGitの不変commitからA/B1/B2を取り出しSHA-256を照合する。候補2は `7afd6953a59b805efaacadc727e9c6bbadca560d`。shallow cloneの場合はこの3候補と基準commitが取得できる深さまで履歴を取得する。

作成されるもの:

- `A.py`、`B1.py`、`B2.py` と `versions.json`。
- `contract1-candidate1.json`、`contract1-candidate2.json`。独立評価1を別のパスで再実行するための絶対パス入りmanifest。

これはCLIの固定版抽出であり、LLMから他条件やGit履歴を見えなくする隔離環境ではない。

## 2. 保存された証拠の完全性と展開

本ディレクトリで以下を実行する。`EVIDENCE.sha256` は自分自身を除く保存資産を列挙している。

```bash
cd "$eval_dir"
sha256sum -c EVIDENCE.sha256
```

大量の生ログは各結果ディレクトリの `raw-results.tar.gz` に収めた。top-levelの結果・統計・freezeは直接読める。例えば最終既存checkのログを別ディレクトリへ復元するには:

```bash
mkdir "$replay_dir/saved-final-checks"
tar -xzf "$eval_dir/results/final-checks/raw-results.tar.gz" -C "$replay_dir/saved-final-checks"
```

`raw-results.manifest.json` または `archive-manifest.json` にメンバごとのサイズとSHA-256がある。全メンバは保存前に原本とbyte単位で照合した。元のfixture `.git` や作業用リポジトリは再生成可能なため除外したが、失敗試行・stdout/stderr・期待値・採点・snapshotは省略しない。各独立評価のARCHIVES/READMEに採録範囲を記載した。

rawログの絶対パスは実行時の記録として保持し、現在のcheckoutのパスへ書き換えていない。コピーした `candidates.json` の古い絶対パスを直接使わず、`prepare_replay.py` のmanifestを使う。

## 3. 固定5条件と35回帰

```bash
python3 -B "$eval_dir/run_development_comparison.py" \
  --baseline-script "$replay_dir/A.py" \
  --candidate-script "$replay_dir/B2.py" \
  --out "$replay_dir/core-candidate2"

python3 -B "$eval_dir/run_development_comparison.py" \
  --baseline-script "$replay_dir/A.py" \
  --candidate-script "$replay_dir/B1.py" \
  --out "$replay_dir/core-candidate1"

python3 -B "$eval_dir/run_regressions.py" \
  --variant "A=$replay_dir/A.py" \
  --variant "B2=$replay_dir/B2.py" \
  --out "$replay_dir/regressions"
```

固定5条件は13診断を各条件3回実行し、Aは0点、B1/B2は100点が今回の観測。使用するdevelopment runnerはv3で、Git日時固定を修正済み。登録時のv2は `evaluator-versions/development_repro_v2.py` と元結果を保持する。

35回帰の比較は基準Aの失敗を含むため、wrapper全体の終了コード1が想定される。`results.json` と6つのログで候補の非0終了／timeoutと基準の既知失敗を区別する。終了コードを無視して合格判定しない。候補2は35メソッド全成功×3、基準は各回failures=25、errors=1だった。subtest数を成功メソッド数へ機械的に引き算しない。

## 4. 独立CLI評価1の再実行

この集合は候補1のv1では未見から開始し、v2は評価器訂正後の再実行である。候補2では既知回帰となる。candidate2の新規未見判定には使わない。

```bash
cd "$eval_dir/contract-evaluation/v2"
python3 -B -m unittest -v test_evaluator.py
python3 -B evaluation.py run \
  --candidate-manifest "$replay_dir/contract1-candidate1.json" \
  --output-dir "$replay_dir/contract1-candidate1" \
  --seed 20261205 --timeout 20
python3 -B evaluation.py run \
  --candidate-manifest "$replay_dir/contract1-candidate2.json" \
  --output-dir "$replay_dir/contract1-candidate2" \
  --seed 20261205 --timeout 20
```

採点器の40自己試験、17タスク×2条件×3回をそれぞれ実行する。runnerの終了コード0は評価完了と候補hash不変を表し、全タスク合格の意味ではない。`report.json` / `summary.json` のpassed/failedを読む。今回の結果はA=36/51、B1=39/51、B2=51/51。v1のhead_commit期待値の誤りとv2の修正を保存しており、異なる採点器の点数を混ぜない。

## 5. 独立CLI評価2の再実行

最終採点はv2。v1の2タスクにあった複数 `--path` の構文誤りだけを修正し、入力状態・期待値・採点・順序を保持した。元の未見試験v1と修正後v2は同じ集合であり、独立した2集合とは数えない。候補本体は同じhashである。

runnerは候補scriptと結果を専用ROOT内に置くことを要求する。元評価記録へ書き込まないよう、次の独立コピーを作る。

```bash
mkdir "$replay_dir/contract2-v2"
cp -R "$eval_dir/contract-validation2/v2/frozen" "$replay_dir/contract2-v2/frozen"
cp "$eval_dir/contract-validation2/v2/FREEZE.json" "$replay_dir/contract2-v2/FREEZE.json"
cp "$eval_dir/contract-validation2/v2/FROZEN.sha256" "$replay_dir/contract2-v2/FROZEN.sha256"
mkdir "$replay_dir/contract2-v2/artifacts"
cp "$replay_dir/B2.py" "$replay_dir/contract2-v2/artifacts/X.py"
cp "$replay_dir/A.py" "$replay_dir/contract2-v2/artifacts/Y.py"
cd "$replay_dir/contract2-v2"
python3 -B frozen/benchmark.py verify
python3 -B frozen/benchmark.py execute \
  --candidate X=artifacts/X.py \
  --candidate Y=artifacts/Y.py \
  --results fresh-results
```

凍結した16タスク×2条件×3反復、全96試行・210 CLI呼出を実行する。凍結順序seedは20261207、通常timeout30秒/FIFO2秒。verifyは435個の正誤自己試験の保存結果を含む凍結資産のhashを確認するもので、自己試験自体を再実行するコマンドではない。自己試験の再実行方法は同梱の独立評価READMEを参照し、別のscratchコピーで行う。結果は `records.json` と `summary.json` を読む。今回の観測はX=48/48、Y=36/48、timeout0。X/Yの対応は採点確定後に開示した。

旧v1をそのまま再現する場合は親の `contract-validation2` にあるfrozen/FREEZE/FROZENを別の新規専用ROOTへ同じ構成でコピーし、同じ2候補を実行する。v1の観測はX=42/48、Y=33/48で、既知の構文誤りを含む。v1の方が不利な値を採用して候補本体を修正したり、v2だけを記録して元試行を消したりしていない。

## 6. 性能比較

機能検証やほかの重い処理を止めた状態で、下記を逐次実行する。サイズ、反復数、seedを変えた試行は今回の登録結果へ混ぜず、別の実験として記録する。

```bash
python3 -B "$eval_dir/benchmark.py" --self-test
python3 -B "$eval_dir/benchmark.py" \
  --variant "A=$replay_dir/A.py" \
  --variant "B=$replay_dir/B2.py" \
  --out "$replay_dir/performance-candidate2" \
  --sizes 1 200 --repeats 3 --seed 20261206
```

自動プローブは正しい範囲／ファイル数／合計を確認し、TRACE2からGit startイベントを数える。各試行の時刻と全結果が保存される。今回の200ファイル中央値はA=0.600940秒/206回、B=0.100312秒/5回。1ファイルはA=0.057066秒、B=0.091966秒。速度はマシン依存なので絶対値の完全一致は要求しない。品質を満たさない速い試行を効率改善として評価しない。

## 7. 参照コマンドの共通資産比較

本文・モデルの効果を測る試験ではない。元と修正後の資料から「Uncommitted work」のコマンドを抽出し、両方を同じA.pyで実行する。

```bash
git -C "$repo_dir" show \
  e2c07bc40d0d4370cc0b0d5aeb785418f2d631f5:bug-scan/skills/bug-scan/reference/diff-mode.md \
  > "$replay_dir/reference-original.md"
git -C "$repo_dir" show \
  7afd6953a59b805efaacadc727e9c6bbadca560d:bug-scan/skills/bug-scan/reference/diff-mode.md \
  > "$replay_dir/reference-revised.md"
```

保存済みseed20261206の順序は「revised#3, original#2, revised#1, original#3, original#1, revised#2」。各コマンドのoutは新規にし、例えば1試行目は次の通り。

```bash
python3 -B "$eval_dir/check_documented_command.py" \
  --reference "$replay_dir/reference-revised.md" \
  --script "$replay_dir/A.py" \
  --out "$replay_dir/reference-revised-3"
```

各試行でclean-feature / uncommitted-revertの2ケースを実行する。元資料は失敗してexit1、新資料は成功してexit0が今回の観測。全6試行のコマンドと採点は `results/documented-command/summary.json`。

## 8. 全suiteと配布経路

基準checkoutを別の場所に作る。既存の利用者checkoutをreset/cleanしない。

```bash
git -C "$repo_dir" worktree add --detach "$replay_dir/baseline-checkout" \
  e2c07bc40d0d4370cc0b0d5aeb785418f2d631f5
python3 -B "$eval_dir/run_checks.py" \
  --repo "$replay_dir/baseline-checkout" \
  --out "$replay_dir/baseline-checks"
python3 -B "$eval_dir/run_checks.py" \
  --repo "$repo_dir" --with-root \
  --out "$replay_dir/final-checks"
python3 -B "$eval_dir/verify_installation.py" \
  --repo "$repo_dir" \
  --out "$replay_dir/installation"
```

今回の同一環境では両check wrapperはexit1。architectureのブラウザ不足とprivacyの所有者前提による2失敗は基準から存在した。最終5,506件中5,441成功・63skip・2失敗で、新規root51件は成功。別環境で失敗がなくなった場合もその条件を記録する。失敗で後続recipeが実行されなかったことを隠さない。

経路checkerは通常 `make link/status/unlink` をcustom skills directoryで実行し、独立コピーも確認する。12スキル×2経路でpayload hashとscope/locateを検証し、試験linkを解除する。グローバルなskillsディレクトリは操作しない。

通常入口を確認するコマンド:

```bash
cd "$repo_dir"
python3 -B scripts/sync_diffscope.py --check
make check ONLY=bug-scan PYTHON=python3
```

同期の実行を検証する場合は作業ブランチがクリーンか先に確認する。今回の最終版では次は0 updated / 12 unchangedだった。

```bash
python3 -B scripts/sync_diffscope.py
git status --short
```

## 9. 棚卸し・サイズ計測

```bash
python3 -B "$eval_dir/inventory/inventory_extract.py" \
  --repo "$repo_dir" --out "$replay_dir/inventory"
python3 -B "$eval_dir/inventory/finalize_inventory.py" \
  --repo "$repo_dir" --out "$replay_dir/inventory"
python3 -B "$eval_dir/measure_payload.py" \
  --repo "$repo_dir" \
  --ref 7afd6953a59b805efaacadc727e9c6bbadca560d \
  --out "$replay_dir/candidate2-payload.json"
```

[inventory/REPRODUCTION.md](inventory/REPRODUCTION.md) に原版・可搬版の違い、再現結果、SHA-256を記載。バイト数はモデル入力tokenや実際の露出ではない。

## 10. LLM評価の再開

`llm-prepared` は11タスク・rubric・自動採点補助の準備資産で、有効なLLM試行は0。別作業ディレクトリにこのディレクトリをコピーし、次を実行する。

```bash
cp -R "$eval_dir/llm-prepared" "$replay_dir/llm-prepared"
cd "$replay_dir/llm-prepared"
tar -xzf bundle.tar.gz
python3 -B prepare.py --verify
python3 -B grade.py --self-test --bundle bundle
python3 -B prepare.py --check-registration bundle/registration.template.json
```

最後は未登録項目があるためexit2・launch_permitted=falseが正しい現状態。モデル・隔離・実token/露出の観測を設定したと捏造して通さない。実際の再開には [PROTOCOL.md](llm-prepared/PROTOCOL.md) と [environment/README.md](environment/README.md) にある条件を満たす必要がある。

新規セッションを用意するだけではfilesystem隔離にならない。実行者には割当タスクと割当スキルだけを公開し、このcheckout全体、Git履歴、他条件、private、grader、改善報告を渡さない。11タスクだけで全12スキルの未測定能力を網羅したとはしない。必要な追加の未知タスク、モデル設定、各3反復、順序、資源を結果を見る前に独立して登録する。

スキル本文の全文・短縮・除去は同じ実行資産で比較し、保持判断は原則100点中2点差の固定基準に従う。通常選択と強制読込実行を分け、最後は強制呼出なしのE2Eを評価する。LLMの意味判断は独立した採点者に要求と匿名成果物だけを渡す。未観測の値や意味採点を自動で100点に埋めない。

## 11. 復元と撤回

mainは基準commitのままで、今回グローバル導入はしていない。評価用linkも解除済みなので、利用者の環境を元へ戻す操作は不要。ドラフトを採用しなければ現行は変わらない。

候補を試すときは専用skills directoryと別checkoutを使用する。基準へ戻す例（`trial_skills` はこの実験だけに用意した既存directoryを指定）:

```bash
trial_skills="$replay_dir/trial-skills"
mkdir -p "$trial_skills"
make -C "$repo_dir" unlink AGENT=codex SKILLS_DIR="$trial_skills"
make -C "$replay_dir/baseline-checkout" link AGENT=codex SKILLS_DIR="$trial_skills"
make -C "$replay_dir/baseline-checkout" status AGENT=codex SKILLS_DIR="$trial_skills"
```

他人や別作業のsymlinkを削除せず、通常unlinkの所有判定に従う。既にディレクトリや通常ファイルがある場合は勝手に置き換えない。

将来このブランチを適用した後に取り消す場合、実装commitは `7afd6953a59b805efaacadc727e9c6bbadca560d` と `050b2322cda5f8bd00ccb08b53deda944b065707`。別ブランチで新しい順に `git revert` し、後から加わった変更との競合を解消してレビューする。squash mergeなら実際のsquash commitをrevertする。元checkoutを `reset --hard` で戻す手順は使わない。監査証拠のcommitは残せる。

復元後は12個のdiffscope SHA-256が基準の `5df1d42edb3234842e955826bcce9e74e3c7963dcb0889f9d30662946f171c3c` であることと、対象SKILL.mdのhash、実際のlink先を確認する。
