# splunk-mcp-front

Splunk MCP の前に置く、薄いサーバーと、HTML 1 枚の画面です。

- **画面（`web/index.html`）は、AI に好きなように作らせてよい場所です。** ブラウザだけで描きます。
- **サーバー（`server.py`）は、許可リストの型だけを実行します。** 画面は SPL を送れません。送るのは「型の名前 + パラメータ」だけで、SPL はサーバーが組み立てます。
- **Splunk MCP の認証値は、サーバーが動くマシンにだけ置きます。** 画面にも、ログにも、応答にも出ません。

記事: [Splunk MCPでVibe Codingしようぜ](https://qiita.com/toshikawa/items/e049ad69b9e96f28f6c6)（Qiita Advent Calendar 2026）

```mermaid
flowchart LR
  B["ブラウザ<br/>web/index.html"] -- "型の名前 + パラメータ" --> S["server.py<br/>許可された型だけ"]
  S -- "SPL（サーバーが組み立てる）" --> M["Splunk MCP"] --> SH["Splunk"]
  R[("routed.json / plan.json<br/>日次トリアージの結果（任意）")] --> S
```

Python 3 の標準ライブラリだけで動きます（インストールするものはありません）。

## ファイル

| ファイル | 役割 |
|---|---|
| `server.py` | 本体。`POST /run`、`GET /types`、`GET /lanes`、`GET /candidate`、`GET /drift`。上流は Splunk MCP（JSON-RPC、streamable HTTP） |
| `dev_stub.py` | 同じ API を `web/snapshot.js` から返すスタブ。Splunk も認証値も要りません（画面作り・デモ用） |
| `web/index.html` | 画面。canvas 2D のみ。外部サイトからは何も読み込みません |
| `web/graph.html` | 依存マップ（台帳 × 実測）。`GET /drift` を canvas 2D で描きます |
| `data/ledger.sample.json` | 台帳のサンプル（提案スライドの架空システム） |
| `data/observed.sample.json` | 観測エッジのサンプル（一致・未観測・台帳外を1つずつ含む） |
| `web/snapshot.js` | 取得済みの結果（OpTC データ由来）。サーバーに繋がらないときの最初の表示と、スタブの答えに使います |
| `tests/test_server.py` | テスト（22 件） |

## まず動かす（スタブ。Splunk なしで試せます）

ターミナルを 2 つ使います。

```bash
python -B dev_stub.py 8789
```

```bash
python -m http.server 8788 --bind 127.0.0.1 --directory web
```

ブラウザで `http://localhost:8788/` を開きます。右上の「型」ボタンが使えます。スタブは、`web/snapshot.js` に入っている検索（時間 × ホスト、kind 別、Run キー、`powershell -enc`）だけに答えます。ほかの型は 0 行を返します。

同じ手順で `http://localhost:8788/graph.html` を開くと、サンプル台帳と観測の依存マップ（`GET /drift`）が見えます。左の「台帳」からも開けます。

## 本物（Splunk MCP につなぐ）

認証値のあるマシン（VPS など）で、サーバーを動かします。サーバーは `127.0.0.1` にだけ待ち受けます。

```bash
python3 -B server.py --port 8789 --log front-runs.jsonl
```

`/drift` も使うときは、台帳と観測のファイルを指定します（例: `--ledger data/ledger.sample.json --observed data/observed.sample.json`）。`dev_stub.py` はこの2つを既定で読みます。

**認証値の置き場所:** サーバーは、`~/.claude.json`（環境変数 `AI_SOC_MCP_CONFIG` で変えられます）から、`mcpServers` の中の **`splunk`** という名前のエントリを探します。`url` と、必要なら `headers`（認証のヘッダー）を読みます。

```jsonc
{ "mcpServers": { "splunk": { "url": "https://<your-splunk-host>/…/mcp", "headers": { "Authorization": "<…>" } } } }
```

自分の PC の画面から使うときは、ポートを PC に転送します（例: `ssh -L 8789:127.0.0.1:8789 <your-host>`）。画面の接続先は、`?api=http://127.0.0.1:8789`（既定）です。

> Cloudflare を前に置いている場合、Python の標準の User-Agent は、エラー 1010 で拒否されます。このサーバーは、固有の User-Agent（`ai-soc-front/<版>`）を付けます。

## API

| | 内容 |
|---|---|
| `POST /run` | `{"type": "<型>", "params": {...}}` → 行、`scan_count`、`run_duration`。型と、パラメータの名前と形が、許可リストに合わないときは、検索の前に拒否します |
| `GET /types` | 許可している型と、パラメータの一覧 |
| `GET /lanes?day=YYYY-MM-DD` | その日の日次トリアージの結果（lane ごとの件数と、候補の一覧）。`routed.json` を読むだけで、検索はしません |
| `GET /candidate?run_id=&id=` | 1 つの候補が、なぜその lane かを返します。決まった語彙の項目だけです |
| `GET /drift` | 台帳（宣言した依存）と観測の依存エッジを突き合わせます。`--ledger` と `--observed` が要ります。固定語彙の `summary` / `nodes` / `edges` だけを返します |

### 型

| 型 | 内容 |
|---|---|
| `host_hour` | 時間 × ホスト別の process_create の件数 |
| `kinds` | kind 別（11 種類）の件数 |
| `runkeys` | Run キーへの書き込み |
| `enc` | `powershell -enc` の行（`object_id` / `actor_id` つき） |
| `timeline` | 1 つのプロセスの前後の時系列 |
| `timeline_kinds` | 1 つのプロセスの動きを kind 別の件数で見る |
| `timeline_kind` | その中の 1 つの kind の時系列 |
| `deps_observed` | ホスト → 宛先の観測ネットワークエッジ（件数・初回・最終）。`/drift` の観測側の根拠に使います |

SPL の中身は、`server.py` の `TYPES` にあります。インデックスとソースタイプは、OpTC のデータ（`optc_slim` / `ecar_slim`）に合わせてあります。自分の環境に合わせるときは、`TYPES` の SPL を書き換えてください。

## 守っていること

- パラメータは、型ごとに決まった名前だけを受け取り、正規表現で形を確かめます（`actor_id` は英数字・`_`・`-` の 6〜80 文字、`day` は `YYYY-MM-DD`、`kind` は 11 種類の名前との完全一致）。
- 検索の時間は、指定した日の 00:00 から翌日の 00:00 までです。サーバーが決めます。
- ブラウザの `Origin` を確かめます（既定: `http://127.0.0.1:8788`、`http://localhost:8788`）。
- `/lanes` と `/candidate` は、固定の項目だけを返します。SPL、ログ由来の文字列、外部モデルの自由な文章は返しません。
- 実行の記録（`--log`）に、認証値は入りません。
- `/drift` は、台帳と観測ファイルから固定語彙の項目だけを返します。観測の根拠（`evidence`）は、許可リストの型と、検証を通ったパラメータのときだけ残します。

## 型を足すとき

`server.py` の `TYPES` に 1 つ足します。`params` に書いた名前だけが受け取られ、`PARAMS` の正規表現を通らない値は、検索の前に拒否されます。SPL は、絞りを検索の前半に置きます。足したら、`tests/test_server.py` に、その型の SPL と窓の期待値を足します。

## 台帳と依存の突合（`/drift`）

台帳（宣言）と観測を突き合わせ、依存のドリフトを見ます。サンプルは `data/ledger.sample.json`（提案スライドの架空3システムに、参照先の `dir-01` / `log-01` を補ったもの）と `data/observed.sample.json` です。

- `ledger.json`: `{"systems": [{"system_id", "role", "version", "config_hash", "dependencies": [], "shared_flag"}]}`
- `observed.json`: `{"edges": [{"source", "target", "count", "first_seen", "last_seen", "evidence": {"type", "params", "rows"}}]}`。`evidence` は許可リストの型（例: `deps_observed`）と検証を通るパラメータのときだけ残ります
- `edges[].status`: `verified`（宣言あり・観測あり）/ `missing`（宣言のみ）/ `extra`（観測のみ）
- 台帳に無いノード（観測だけに出たシステム）も `nodes[]` に `declared: false` で出ます

観測を書くコレクタ（`deps_observed` を回して `observed.json` を作る処理）はまだ入っていません。今はサンプルと `dev_stub.py` で動きます。

## `/lanes` と `/candidate` のために（任意）

日次トリアージの結果を、`--runs-dir`（既定 `~/soc/runs`）に、次の形で置くと、画面の LANES と候補の点が、その結果になります。置かなければ、画面は、見た目用の値のままで、そのことを画面に表示します。

```
<runs-dir>/<UTC 時刻>_SysClient<4 桁>_<YYYY-MM-DD>/routed.json
<runs-dir>/<同じフォルダ>/plan.json        （任意。候補の object_id を引くために使う）
```

- `routed.json`: `summary.lane_counts` と、`items[]`（`id`（`host:pid`）、`seed`（`host`、`pid`、`image_name`、`time`、`edge.parent`）、`lane`、`corroboration`、`independent_classes`、`sources`、`next_pivot`、`jev`、`lane_floor_reason`）。
- `plan.json`: `items[]`（`id`、`object_id`、`signals`）。
- lane は `escalate_now`、`enrich_then_review`、`batch_review`、`suppress_candidate` のどれかです。
- フォルダ名とホスト名の形は、OpTC のデータ（`SysClient0201` など）に合わせた決まりです。

日次トリアージそのもの（候補を作る処理）は、このリポジトリに入っていません。

## テスト

```bash
python -B -m unittest tests/test_server.py
```

## データ

`web/snapshot.js` と、画面に出る例は、DARPA の OpTC（Operationally Transparent Cyber）データ（<https://github.com/FiveDirections/OpTC-data>）から作りました。`data/ledger.sample.json` と `data/observed.sample.json` のシステム名は、提案スライドの架空データです。

- OpTC の README に、「DARPA is releasing these files in the public domain」とあります。末尾に「Distribution A: Approved for public release: distribution unlimited」の表示があります。
- データは「as-is」で、正確さや有用性の保証はありません。
- データの中の IP アドレスとドメイン名は、隔離された評価環境の架空のものです。
- このリポジトリと画面は、DARPA や米政府の公式な見解を示すものではありません。
- 画面の「候補」は、優先度です。攻撃かどうかの判定ではありません。

## ライセンス

MIT（`LICENSE`）。
