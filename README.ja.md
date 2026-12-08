<div align="center">

# Wiretap

**データが出ていった時、あなたがそこにいたかを知るファイアウォール。**

[English](README.md) | [Français](README.fr.mdçais) | [Español](README.es.md) | [Deutsch](README.de.md) | [Русский](README.ru.md) | **日本語** | [Português](README.pt-BR.md) | [中文](README.zh-CN.md)

⭐ **Wiretap が役に立ったら、スターをいただけると嬉しいです！** ⭐

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](LICENSE)
[![Platform: macOS](https://img.shields.io/badge/Platform-macOS-blue.svg)]()
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-blue.svg)]()
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux%20(Docker)-blue.svg)]()
[![GitHub release](https://img.shields.io/github/v/release/aixisstudio/Wiretap?include_prereleases&label=release)](https://github.com/aixisstudio/Wiretap/releases/latest)
[![GitHub stars](https://img.shields.io/github/stars/aixisstudio/Wiretap?style=flat-square&logo=github)](https://github.com/aixisstudio/Wiretap/stargazers)

<!-- JA: デモモード (WIRETAP_DEMO=1) のライブキャプチャ — 合成トラフィックのみ。 -->
![Wiretap live graph — LAN perimeter, geolocated hosts, alerts](docs/assets/demo.gif)

</div>

---

**Wiretap** はリアルタイムのネットワークトラフィック・ビジュアライザです。
コンピュータの全接続が見えます — 誰と通信しているか、相手はどこか、どのアプリが原因か。

UI 全体は **English、Français、Español、Deutsch、Русский、日本語、Português (BR)、简体中文** で利用可能。右上ツールバーの言語セレクタを使ってください。

### なぜ Wiretap？

- **vs Little Snitch / Lulu** — 同じ発想（アプリ別可視化＋外向きブロックルール）ですが、Wiretap はクロスプラットフォーム・無料・オープンソース。ブロックは OS ネイティブファイアウォール（`netsh` / `iptables` / `pf`）でオーケストレート — ユーザースペースでのフィルタリングはしません。
- **vs GlassWire** — Wiretap は無料・オープンソース（AGPL）・アカウント不要で、オプトインなしの**外向き呼び出しはゼロ**。ジオロケーションさえオフライン。
- **vs Wireshark** — 生のパケット解析ではなく、誰でも読めるライブな高レベル概要を提供。
- **vs クラウド監視** — すべて `127.0.0.1` でトークン認証の内側。トラフィックデータはマシンから出ません。

### ディープシグナル — v1.9

従来のネットワークツールが見えるすべてに加えて、見えないすべても。侵入サイクルを端から端まで閉じます:

| シグナル | 内容 |
|---|---|
| **プレゼンス相関エクスフィルトレーション** | タイピング中のAIプロバイダへの5MBはIDEを使うあなた自身。不在中の同じ5MBは、あなたの名で動く何か他のもの。OSの入力アイドル時間を権限ゼロで読み取り — `UNATTENDED_EXFIL`。フローと人間のプレゼンスを相関させるのは他にいません |
| **Flow DNA** | プロセスごとのネットワーク代謝 — バーストサイズ、リズム、送信:受信比、宛先エントロピー — をサイレント学習しスコアリング。侵害されたアプリは名前を保ちますが代謝が変わります。`FLOW_DRIFT`アラートは自己説明的です |
| **系譜による判定** | `ブラウザ -> sh -> curl -> evil.bin` は裸のプロセス名が隠す物語を語ります — 証拠文付きの祖先スコアリング |
| **永続化の監視** | LaunchAgents、Runキー、systemd、cron — すべての自動起動メカニズムをフィンガープリントし5分ごとに差分検出。再起動を生き残ることはマルウェアが最も必要とするものです。`PERSISTENCE_NEW/MOD/DEL` |
| **ブラスト半径** | すべてのクリティカルアラートに計算済みの影響評価が付随 — 到達宛先、AI露出、手の届くシークレット、再起動生存。調査ではなく一文でトリアージ |
| **タイムトラベル差分** | 「火曜日からこのマシンで何が変わった?」— 毎時スナップショット、48時間保持、出現/消失/変異をミリ秒で |
| **改ざん検知フォレンジックログ** | 各アラートは前のアラートにハッシュチェーン — アラートを消す攻撃者はチェーンを壊し、削除そのものが証拠になります。`/forensic/verify`でオフライン検証 |
| **キルチェーン相関** | 15分以内に同一エンティティで3つの異なる検出器ファミリーはノイズではなく、タイムラインとして語られる1つのインシデント — 自動ロックダウンをトリガー可能 |
| **AIトラフィックガバナンス** | 21のAIプロバイダについて(プロバイダ、プロセス)ごとのバイト計量、shadow-AI初回接触アラート、大量エクスポート検出 — メタデータのみ、ペイロードは決して見ません |
| **シークレット監視** | ローカルDLP — env/dotfilesから収穫されたAPIキー(値はRAMを離れません)が平文で回線を横断したりAIプロバイダに流れるとアラート |
| **MCPガバナンス** | Cursor / Claude / Windsurf / Zed / VS Code / Devin で宣言されたすべてのMCPサーバのリスク監査 — download-and-runランチャー、スコープなしのファイルアクセス: AIエージェントの新しい攻撃面 |
| **サプライチェーン監視** | `POSTINSTALL_NET` — インストールから数分以内に通信する初見のプロセスはサプライチェーン侵害のシグネチャ |
| **カナリア + ハニーポート + 自動対応** | ランサムウェア用トリップワイヤファイル、telnet/SMB/RDP/VNCのパッシブLANリスナー、クリティカルアラート時のopt-inロックダウン/プロセス停止 — 行動する検出 |
| **DNSファイアウォール + ネットワークプロファイル** | 暗号化DoHアップストリームとキュレーション済みブロックリストのフィルタリングDNSプロキシ。Wi-Fi SSID/BSSIDごとにファイアウォールプロファイルを自動切替 |
| **自然言語クエリ** | `/ask` — 「今週ロシアと通信したものは?」SQLiteから決定論的に回答、幻覚なし |

### 機能

| 機能 | 説明 |
|---|---|
| フォースグラフ | ライブノードグラフ — 中央にあなたのマシン、各接続がノード |
| ワールドマップ | ジオロケーション済み IP をインタラクティブ地球儀上にアニメーションアークで表示 |
| 15/30/60分タイムライン | SQLite ローカルのスライディング履歴（保持 24 時間） |
| 異常検知 | ポートスキャン、ビーコニング（定期間隔 C2）、潜在的な流出を検出 |
| 高度な検知 | DNS トンネルヒューリスティック、平文ポート、アプリ別国ベースライン逸脱 |
| ファイアウォール連携 | ブロックルール（IP/CIDR/ドメイン/プロセス/ポート）を OS ファイアウォールへ適用 — `netsh`/`iptables`/`pf`、永続化、ルール別ブロックカウンタ |
| ロックダウンモード | パニックスイッチ — 公開向け送信トラフィックをすべて検出＆ブロック、LAN は維持 |
| インシデント対応 | プロセスの kill / サスペンド、IP ブロック — 接続詳細からワンクリック |
| Threat Intelligence | **オプトイン**の評判チェック（AbuseIPDB / AlienVault OTX / VirusTotal）、自分の API キー使用 — デフォルト OFF、結果はキャッシュ |
| セキュリティ監査 | 組み込みハードニングレポート — スコア、検出結果、平易な推奨事項 |
| フォレンジックエクスポート | ワンクリック調査バンドル — プロセスツリー＋バイナリ SHA-256、履歴＆関連アラート（JSON/CSV/STIX） |
| Webhook アラート | warning/critical アラートを Discord・Slack・Telegram・任意 endpoint へ **オプトイン**転送 |
| プロセス帰属 | どのアプリがどのトラフィックを生成するか（接続ごとトップ 5） |
| LAN スキャナ | システム ARP テーブルによる受動的検出（ブロードキャストスキャンなし） |
| プライバシースコア | 送信トラフィック露出度のリアルタイムスコア |
| アプリ別ビュー | プロセス別の宛先・容量・60 分履歴 |
| アラート抑制 | 永続化された「ホスト/種類を無視」ルール、UI で管理 |
| 設定パネル | 言語、保持期間、フィルタ、同意制 GeoIP ダウンロード、診断 |
| トラッカー検出 | サフィックスマッチのドメインリストを編集可能なデータファイルで同梱（`backend/classifier/lists/`） |
| 帯域モニタ | ライブ MB/s スパークライン |
| 8 言語 UI | EN · FR · ES · DE · RU · JA · PT-BR · ZH-CN — ワンクリック切替、ロケールは `frontend/src/locales/` |
| ライト/ダークテーマ | デフォルトで OS 設定に追従、手動切替は永続化 |
| 自動更新 | デスクトップアプリが GitHub Releases を確認（設定で無効化可；`WIRETAP_NO_UPDATE=1`） |
| QUIC / HTTP/3 | UDP/443 フローを正直にラベル付け — QUIC の SNI は暗号化され読みません |
| ウォッチリスト | IP/ドメインをピン留め — 接触した瞬間に専用アラート |
| アップロードスパイク警報 | プロセス別 MB/分上限、閾値調整可 |
| インターフェース選択 | どのアダプタを傍受するか — 環境変数不要 |
| Wi-Fi コンテキスト | 現在の SSID をツールバーに表示 |
| エクスポート | グラフ＋アラートを JSON/CSV にワンクリック |

### ダウンロード

| プラットフォーム | パッケージ |
|---|---|
| **macOS (Apple Silicon)** | `brew install --cask aixisstudio/tap/wiretap` — または [最新リリース](https://github.com/aixisstudio/Wiretap/releases/latest) の **Wiretap.app** zip/dmg |
| **Linux** | [最新リリース](https://github.com/aixisstudio/Wiretap/releases/latest) の **Wiretap AppImage / .deb / .rpm / .snap** — または `sudo docker compose up --build`（[Docker (Linux)](#docker-linux) 参照） |
| **ヘッドレス（全OS）** | `brew install aixisstudio/tap/wiretap` → `wiretapd` デーモン（サーバー/VM、GUI なし） |
| **Windows** | **Wiretap Setup** `.exe` — ワンクリック NSIS インストーラ（ネイティブアプリ、起動時 UAC、Npcap チェック内蔵）。[最新リリース](https://github.com/aixisstudio/Wiretap/releases/latest) から。Lite 代替: `Wiretap-Lite-Setup`（バックエンド＋ブラウザ UI）。[Npcap](https://npcap.com/) が必要 |
| **すべて (1 クリック)** | [Pinokio](https://pinokio.co/apps/github-com-aixisstudio-wiretap) — 依存関係をインストール、バックエンド起動、UI を開く |

最新リリースはこちら: **[github.com/aixisstudio/Wiretap/releases](https://github.com/aixisstudio/Wiretap/releases)**

> **macOS 初回起動** — Wiretap は ad-hoc 署名で、ノータライズされていません（有償 Apple Developer ID なし）。`brew install --cask` は quarantine フラグを自動で除去します。手動 zip の場合：右クリック → **開く**、または `xattr -dr com.apple.quarantine /Applications/Wiretap.app`。初回起動時に管理者パスワードを**一度だけ**聞きます — tcpdump/Wireshark と同様、パケットキャプチャに必要です。UI 自体は非特権のまま。
>
> **Windows コード署名** — Windows ビルドは [SignPath Foundation](https://signpath.org) 提供の無料 OSS 証明書で [SignPath.io](https://signpath.io) 経由の Authenticode 署名予定（申請済み・承認待ち）。署名ビルド公開までは SmartScreen が警告する場合があります — **詳細 → 実行** をクリック。

### 技術スタック

| レイヤ | 技術 |
|---|---|
| パケットキャプチャ | ctypes → libpcap — Npcap (Windows) / libpcap (Linux/macOS) — 独自パーサ（IPv4/IPv6/TCP/UDP/DNS/TLS-SNI） |
| バックエンド API | FastAPI — WebSockets — SQLite |
| フロントエンド | React 19 — Vite — D3.js v7 — TopoJSON |
| デスクトップ | Electron 44 |
| ジオロケーション | **オフラインのみ** — DB-IP Lite (CC BY 4.0) を gzip 同梱 `backend/data/geo/`、初回起動時に展開。MaxMind GeoLite2 `.mmdb` も対応 |

### セキュリティとプライバシー

- **API トークン** — 全 REST エンドポイントと WebSocket がトークン必須。Electron は起動ごとに生成；Docker/ブラウザではバックエンドログに一度だけ表示され `data/api_token.txt` に保存。`http://localhost:8000/?token=<TOKEN>` で UI を開く。
- **デフォルト loopback のみ** — API は全モードで `127.0.0.1` にバインド。LAN アクセスが必要な場合のみ `WIRETAP_BIND=0.0.0.0`（トークンは依然必須）。
- **CORS/WebSocket Origin 許可リスト** — `localhost:5173`、バックエンド自身の origin、Electron の `file://` ページのみ接続可。
- **ジオロケーションは 100% オフライン** — オンライン参照は*一切なし*。DB-IP Lite ([CC BY 4.0](https://db-ip.com/db/lite.php)) は `<data_dir>/geo/` へ自動展開。新しい `.mmdb` を置くか設定から DB-IP Lite をダウンロード可（明示的同意；他のオプトイン外向き呼び出し — threat intel・webhook・更新確認 — は [PRIVACY.md](PRIVACY.md) に記載）。
- **すべてのデータはローカル** — `wiretap.db`（24 時間スライディング、`retention_hours`）と `data/logs/wiretap.log` はマシンから出ません。テレメトリなし。外向き呼び出しはすべてオプトイン。
- **設定の永続化** — ポートフィルタ、除外プロセス、IP ホワイトリスト、ファイアウォールルール、言語、保持期間は SQLite に保存され再起動時に復元。
- **ファイアウォールルールは best-effort** — バックエンドが OS ファイアウォール（`netsh advfirewall`、`iptables`、`pf` アンカー）を駆動。権限不足時はルールを保持し*可視化*のためにマッチング（BLOCKED_ATTEMPT アラート）＋「未適用」と正直に表示。ロックダウン中も loopback＋LAN は維持。
- **Threat intel・webhook はオプトイン** — デフォルト無効。有効化すると外向き呼び出しが追加されます（[PRIVACY.md](PRIVACY.md)）。
- **アラート抑制** — 各アラートに「この種類/ホストを無視」；ルールは永続化（`alert_suppressions`）、`POST|DELETE|GET /alerts/ignore` で管理。
- **履歴** — 分単位のホスト別・プロセス別バイト/パケット集計を SQLite（`host_history`、`process_history`）に保持、アプリ別ビューと `GET /history/*` を駆動。
- **診断** — `GET /diagnostics` は秘密情報を含まないランタイム JSON スナップショット；設定パネルからエクスポート可。
- **LAN デバイス** — システム ARP テーブルから受動的検出、アクティブスキャンなし。名前はデバイス自身が発信するものから学習：mDNS `*.local`、LLMNR/NetBIOS、DHCP hostname、完全オフライン IEEE OUI テーブル。ゲートウェイはルーターとして自動検出。
- 完全な脅威モデルは [docs/threat-model.md](docs/threat-model.md)、セキュリティスイートは [docs/FIREWALL.md](docs/FIREWALL.md) を参照。

### Docker (Linux)

Docker デプロイは Docker 以外何もインストールしたくない Linux ユーザー向けです。
`network_mode: host` によりコンテナはホストの実トラフィックを見ます。

**ビルド済みイメージ** — クローン・ビルド不要:

```bash
sudo docker run --network host --cap-add NET_ADMIN --cap-add NET_RAW \
  -v wiretap-data:/app/data ghcr.io/aixisstudio/wiretap
```

> **注意:** Mac/Windows の Docker Desktop は VM 内で動作しホストトラフィックをキャプチャできません。これらのプラットフォームでは Electron アプリを使用。

API トークン（起動時に一度表示、または `cat data/api_token.txt`）を取得し、ブラウザで **http://localhost:8000/?token=TOKEN** を開く。
バックグラウンド: `sudo docker compose up -d --build`

Docker の制限: プロセス帰属はコンテナ内プロセスのみ；LAN スキャナはネットワーク構成により利用不可の場合あり。

### 開発

要件: Python 3.11+、Node.js 18+、[Npcap](https://npcap.com/)（Windows のみ）、バックエンド用管理者ターミナル。

> **デモモード** — `WIRETAP_DEMO=1` で合成トラフィックを実パイプラインに流す：root 不要、libpcap 不要、実パケット不問。スクリーンショットやテストに最適。

```bash
cd backend && pip install -r requirements.txt && python run_backend.py
cd frontend && npm install && npm run dev   # http://localhost:5173/?token=TOKEN
cd electron && npm install && VITE_DEV=1 npx electron .
```

テスト:

```bash
cd backend && pip install -r requirements-dev.txt && python -m pytest tests/ -v
cd frontend && npm test
```

### プロジェクト構成

```
wiretap/
├── backend/       FastAPI + libpcap キャプチャ（ctypes、独自パーサ）
├── frontend/      React + D3.js UI（8 言語）
├── electron/      Electron ラッパー（main、splash、preload）
├── data/          実行時データ（SQLite、geo/ 内 .mmdb）
└── dist/          ビルド成果物（バックエンド exe、インストーラ）
```

---

### エンタープライズ & フリート

Wiretap は SOC 向けにヘッドレスでも動作します — すべてファイル駆動で無料:

- **Security-as-Code** — `wiretap.toml`（または `$WIRETAP_CONFIG`）が起動時に全設定を上書き。Ansible（`deploy/ansible/`）、Puppet、Salt、GPO でフリートをプロビジョニング。
- **Rust エージェント** — ゼロ依存デーモン（`agent/`）がソケットを `POST /ingest/events` にストリームし、Linux では `/proc`→PID 帰属。`POST /ingest/enroll` が一回限りの `sagt_…` トークンを発行（ハッシュ保存、失効可能）。
- **SIEM ネイティブ** — CEF または RFC 3164 syslog、汎用 webhook、`GET /forensics/export?format=ecs`（ECS NDJSON）で Wazuh、Splunk、Graylog、Loki、Elastic に連携。Sigma インポート（`POST /alerts/rules/sigma`）、YARA-L エクスポート（`GET /alerts/rules/yaral`）。
- **フリートビュー** — `GET /remote/fleet` が全ピアのハードニング監査を統合。Helm チャート（`deploy/helm/wiretap`）でコレクターをクラスタ内に配置。
- **無料 TI フィード** — `POST /firewall/blocklist` でドメイン（StevenBlack）・IP（Blocklist.de、URLhaus/Feodo）リストを取り込み。`ti_feeds` で自動更新をスケジュール。

手順レシピは [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) を参照。

## ライセンス

AGPL v3 — [LICENSE](LICENSE) 参照。自由に使用・学習・改変可；派生物は AGPL v3 のオープンソースを維持する必要があります。

Wiretap は Ibrahima Khalilou Lahi Samb の [PCYBOX Orbis](https://github.com/Mister-iks/pcybox-orbis) から派生しています (AGPL-3.0)。変更部分 © 2026 Wiretap contributors。

## スター履歴

[![Star History Chart](https://api.star-history.com/svg?repos=aixisstudio/Wiretap&type=Date)](https://star-history.com/#aixisstudio/Wiretap&Date)
