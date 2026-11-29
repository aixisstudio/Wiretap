# Wiretap — Français

**Wiretap** est un pare-feu applicatif open-source et un moniteur réseau temps réel qui pose la question qu'aucun autre outil de sécurité ne pose : **étiez-vous là quand les données sont parties ?**
Voyez chaque connexion que votre ordinateur établit — à qui il parle, où se trouvent les serveurs, quelle application est responsable — et si un humain était derrière.

Toute l'interface est disponible en **English, Français, Español, Deutsch, Русский, 日本語, Português (BR) et 简体中文** : utilisez le sélecteur de langue dans la barre d'outils en haut à droite.

### Pourquoi Wiretap ?

- **vs Little Snitch / Lulu** — même idée (visibilité par app + règles de blocage sortantes), mais Wiretap est multiplateforme, gratuit et open-source. Le blocage est orchestré via le pare-feu natif de l'OS (`netsh` / `iptables` / `pf`) — Wiretap ne filtre jamais en user-space.
- **vs GlassWire** — Wiretap est gratuit, open-source (AGPL), sans compte et n'effectue **aucun appel sortant sans opt-in** ; même la géolocalisation est hors ligne.
- **vs Wireshark** — Wiretap offre une vue d'ensemble en direct lisible par tous, plutôt qu'une dissection brute de paquets.
- **vs les moniteurs cloud** — tout tourne sur `127.0.0.1` derrière un jeton ; vos données de trafic ne quittent jamais la machine.

### Les signaux profonds — v1.9

Tout ce qu'un outil réseau classique peut voir, plus tout ce qu'il ne peut pas voir. Le cycle d'intrusion fermé de bout en bout :

| Signal | Ce que ça fait |
|---|---|
| **Exfiltration corrélée à la présence** | 5 Mo vers un provider IA pendant que vous tapez, c'est vous avec votre IDE ; les mêmes 5 Mo pendant votre absence, c'est autre chose qui agit en votre nom. Temps d'inactivité clavier lu sans privilèges, flux sensibles notés — `UNATTENDED_EXFIL`. Personne d'autre ne croise les flux avec la présence humaine |
| **Flow DNA** | Métabolisme réseau par processus — tailles de rafales, rythme, ratio sortant:entrant, entropie des destinations — appris silencieusement puis scoré. Une app compromise garde son nom mais change de métabolisme. Les alertes `FLOW_DRIFT` s'expliquent (« rythme effondré 4,2x, destinations tunnelisées ») |
| **Verdicts par lignée** | `navigateur -> sh -> curl -> evil.bin` raconte l'histoire qu'un nom de processus cache — scoring d'ascendance avec phrases de preuve |
| **Surveillance de persistance** | LaunchAgents, clés Run, systemd, cron — chaque mécanisme d'auto-démarrage empreinté et comparé toutes les 5 min. Survivre au reboot est ce dont le malware a le plus besoin ; `PERSISTENCE_NEW/MOD/DEL` |
| **Rayon de blast** | Chaque alerte critique porte une évaluation d'impact calculée — destinations atteintes, exposition IA, secrets à portée, survie au reboot, fichiers ouverts. Le triage en une phrase au lieu d'une enquête |
| **Diff temporel** | « Qu'est-ce qui a changé sur cette machine depuis mardi ? » — snapshots horaires, rétention 48 h, apparu/disparu/muté en millisecondes |
| **Journal forensique inviolable** | Chaque alerte hash-chainée à la précédente — un attaquant qui efface des alertes casse la chaîne : la suppression elle-même devient la preuve. Vérification offline sur `/forensic/verify` |
| **Corrélation kill-chain** | 3 familles de détecteurs distinctes sur la même entité en 15 min, ce n'est pas du bruit — c'est un incident unique, narré en timeline, qui peut déclencher le lockdown automatique |
| **Gouvernance du trafic IA** | Comptage d'octets par (provider, processus) sur 21 providers IA, alertes shadow-AI au premier contact, détection d'export massif — métadonnées uniquement, jamais le contenu |
| **Veille d'exfiltration de secrets** | DLP local — vos clés API récoltées depuis env/dotfiles (les valeurs ne quittent jamais la RAM), alertées quand elles traversent le réseau en clair ou partent vers un provider IA |
| **Gouvernance MCP** | Audit de risque de chaque serveur MCP déclaré dans Cursor / Claude / Windsurf / Zed / VS Code / Devin — lanceurs download-and-run, accès filesystem non scopé : la nouvelle surface d'attaque des agents IA |
| **Veille supply-chain** | `POSTINSTALL_NET` — un processus jamais vu qui se connecte dans les minutes suivant une installation, c'est la signature de la compromission supply-chain |
| **Canaris + honeyports + réponse auto** | Fichiers pièges anti-ransomware, listeners passifs LAN sur telnet/SMB/RDP/VNC, lockdown ou suspension de processus opt-in sur alerte critique — une détection qui agit |
| **Pare-feu DNS + profils réseau** | Proxy DNS filtrant avec upstream DoH chiffré et blocklists curées ; profils pare-feu commutés automatiquement par SSID/BSSID Wi-Fi |
| **Requêtes en langage naturel** | `/ask` — « est-ce que quelque chose a parlé à la Russie cette semaine ? » répondu de façon déterministe depuis SQLite, jamais halluciné |

### Fonctionnalités

| Fonctionnalité | Description |
|---|---|
| Graphe de force | Graphe de nœuds en direct — votre machine au centre, chaque connexion comme nœud |
| Carte du monde | IPs géolocalisées avec arcs animés sur un globe interactif |
| Timeline 15/30/60 min | Historique glissant stocké localement dans SQLite (rétention 24 h) |
| Détection d'anomalies | Signale scans de ports, beaconing (C2 à intervalle régulier), exfiltration potentielle |
| Détection avancée | Heuristique de tunnel DNS, repérage de trafic en clair, déviation de baseline pays par application |
| Inspection TLS passive | Métadonnées du certificat feuille lues sur le réseau (émetteur, auto-signé, mismatch SAN/SNI) — TLS 1.3 honnêtement inobservable |
| Heuristique tunnel ICMP | Échos ICMP au payload répété et volumineux signalés — signature d'exfiltration ptunnel/icmpsh |
| Score d'anomalie ML | Forêt d'isolation pur Python sur vos propres flux (zéro dépendance) — flux aberrants signalés après ~400 échantillons |
| Veille d'entropie | Payloads d'apparence chiffrée sur canaux en clair (indice de crypto couverte/stégo) |
| Ask-on-Connect | Verdict NFQUEUE **opt-in** (Linux) — les nouveaux flux sont suspendus jusqu'à votre allow/deny, façon Little Snitch |
| Alertes actionnables | Bloquer IP / Tuer / Suspendre en un clic sur chaque alerte ; les règles custom peuvent pare-feu automatiquement (champs `asn`/`country` inclus) |
| Syslog / SIEM | Sortie RFC 3164 **opt-in** vers votre collecteur syslog/Wazuh, UDP ou TCP |
| Sync IOC entre pairs | Échange de packs Merkle salés **opt-in** avec des pairs Wiretap explicitement appairés — engagements de hash uniquement, pas de serveur central |
| Forensique mémoire | Vérification de process hollowing à la demande — pages exécutables en RAM comparées au disque (Linux) |
| Orchestration pare-feu | Règles de blocage (IP/CIDR/domaine/processus/port) appliquées au pare-feu OS — `netsh`/`iptables`/`pf`, persistées, compteurs de blocages |
| Mode lockdown | Bouton panique — signale & bloque tout le trafic sortant public, le LAN reste actif |
| Réponse à incident | Tuer / suspendre un processus, bloquer une IP — en un clic depuis le détail d'une connexion |
| Threat intelligence | Vérifs de réputation **opt-in** (AbuseIPDB / AlienVault OTX / VirusTotal) avec votre propre clé API — désactivé par défaut, résultats cachés |
| Audit de sécurité | Rapport de durcissement intégré — score, constats, recommandations en langage clair |
| Export forensique | Paquet d'investigation en un clic — arbre de processus + SHA-256 du binaire, historique & alertes associées |
| Webhook d'alertes | Relais **opt-in** des alertes warning/critiques vers Discord, Slack, Telegram ou tout endpoint |
| Attribution processus | Sachez quelle app génère quel trafic (top 5 par connexion) |
| Scanner LAN | Découverte passive via la table ARP système (aucun scan broadcast) |
| Score de confidentialité | Score en temps réel de l'exposition de votre trafic sortant |
| Vue par application | Destinations, volumes et historique 60 min par processus |
| Suppression d'alertes | Règles « ignorer hôte/type » persistées, gérables dans l'UI |
| Panneau Réglages | Langue, rétention, filtres, téléchargement GeoIP sous consentement, diagnostic |
| Détection de trackers | Listes de domaines par suffixe, livrées en fichiers de données éditables (`backend/classifier/lists/`) |
| Moniteur de débit | Sparkline MB/s en direct |
| UI 8 langues | EN · FR · ES · DE · RU · JA · PT-BR · ZH-CN — bascule en un clic, locales dans `frontend/src/locales/` |
| Thème clair / sombre | Suit la préférence système par défaut, bascule manuelle persistée |
| Mise à jour auto | L'app bureau vérifie les releases GitHub (désactivable dans Réglages ; `WIRETAP_NO_UPDATE=1`) |
| QUIC / HTTP/3 | Flux UDP/443 étiquetés honnêtement — le SNI QUIC est chiffré, jamais lu |
| Watchlist | Épinglez IP/domaines — alerte dédiée dès qu'un trafic les touche |
| Alerte pic d'envoi | Plafond Mo/min par processus, seuil réglable |
| Sélecteur d'interface | Choisissez la carte écoutée — plus besoin de variable d'env |
| Contexte Wi-Fi | SSID courant affiché dans la barre d'outils |
| Export | Graphe + alertes en JSON/CSV, en un clic |

### Téléchargement

| Plateforme | Paquet |
|---|---|
| **macOS (Apple Silicon)** | `brew install --cask aixisstudio/tap/wiretap` — ou **Wiretap.app** zip/dmg depuis la [dernière release](https://github.com/aixisstudio/Wiretap/releases/latest) |
| **Linux** | **Wiretap AppImage / .deb / .rpm / .snap** depuis la [dernière release](https://github.com/aixisstudio/Wiretap/releases/latest) — ou `sudo docker compose up --build`, voir [Docker (Linux)](#docker-linux-1) |
| **Headless (tout OS)** | `brew install aixisstudio/tap/wiretap` → binaire daemon `wiretapd` (serveurs/VM, sans GUI) |
| **Windows** | **Wiretap Setup** `.exe` — installeur NSIS en un clic (app native, prompt UAC au lancement, détection Npcap intégrée) depuis la [dernière release](https://github.com/aixisstudio/Wiretap/releases/latest). Alternative lite : `Wiretap-Lite-Setup` (backend + UI navigateur). Nécessite [Npcap](https://npcap.com/) |

Ou récupérez la dernière release : **[github.com/aixisstudio/Wiretap/releases](https://github.com/aixisstudio/Wiretap/releases)**

> **Premier lancement macOS** — Wiretap est signé ad-hoc, pas notarisé. Le `brew install --cask` retire la quarantaine pour vous. Pour le zip manuel : clic droit → **Ouvrir**, ou `xattr -dr com.apple.quarantine /Applications/Wiretap.app`. Premier lancement : mot de passe admin demandé **une fois** (la capture de paquets l'exige, comme tcpdump/Wireshark).

### Stack technique

| Couche | Technologie |
|---|---|
| Capture de paquets | ctypes → libpcap — Npcap (Windows) / libpcap (Linux/macOS) — parseur maison (IPv4/IPv6/TCP/UDP/DNS/SNI-TLS) |
| API backend | FastAPI — WebSockets — SQLite |
| Frontend | React 19 — Vite — D3.js v7 — TopoJSON |
| Conteneur bureau | Electron 44 |
| Géolocalisation | **Hors ligne uniquement** — DB-IP Lite (CC BY 4.0) embarquée gzipée dans `backend/data/geo/`, décompressée au premier lancement ; MaxMind GeoLite2 `.mmdb` aussi pris en charge |

### Sécurité & confidentialité

- **Jeton API** — chaque endpoint REST et le WebSocket exigent un jeton. Electron le génère à chaque lancement ; sous Docker/navigateur il est affiché une fois dans les logs du backend et stocké dans `data/api_token.txt`. Ouvrez l'UI via `http://localhost:8000/?token=<JETON>` (ou saisissez-le à l'invite).
- **Loopback uniquement par défaut** — l'API écoute sur `127.0.0.1` dans tous les modes. Ne mettez `WIRETAP_BIND=0.0.0.0` que pour un accès LAN explicite (le jeton reste exigé).
- **Liste blanche CORS/Origin WebSocket** — seuls `localhost:5173`, l'origine propre du backend et les pages `file://` d'Electron peuvent se connecter.
- **Géolocalisation 100 % hors ligne** — *aucune* recherche en ligne. DB-IP Lite ([CC BY 4.0](https://db-ip.com/db/lite.php)) est embarquée gzipée dans `backend/data/geo/` et auto-extraite vers `<data_dir>/geo/` au premier lancement — la géo fonctionne d'emblée, zéro appel réseau. Vous pouvez toujours déposer des `GeoLite2-City.mmdb`/`GeoLite2-ASN.mmdb` (MaxMind) plus récents dans `<data_dir>/geo/`, ou télécharger une DB-IP Lite fraîche depuis Réglages (consentement explicite ; les autres appels sortants opt-in — threat intel, webhooks, mises à jour — sont listés dans PRIVACY.md).
- **Toutes les données restent locales** — `wiretap.db` (fenêtre glissante de 24 h, configurable via le réglage `retention_hours`) et `data/logs/wiretap.log` ne quittent jamais la machine. Pas de télémétrie. Chaque appel sortant est opt-in — téléchargement DB-IP Lite, vérifications threat-intel, webhooks et mises à jour sont chacun conditionnés à une action explicite ou un interrupteur (voir [PRIVACY.md](PRIVACY.md)).
- **Réglages persistés** — filtres de ports, processus exclus, whitelist IP, règles pare-feu, langue et rétention sont stockés dans SQLite et restaurés au redémarrage.
- **Règles pare-feu best-effort** — le backend pilote le pare-feu OS (`netsh advfirewall`, `iptables`, ancres `pf`) ; sans privilèges, la règle est conservée et évaluée pour la *visibilité* (alertes BLOCKED_ATTEMPT) et marquée « non appliquée » au lieu de simuler. Le lockdown conserve loopback + LAN pour garder l'UI joignable.
- **Threat intel & webhooks opt-in** — désactivés par défaut ; activer un fournisseur (AbuseIPDB/OTX/VirusTotal, votre propre clé) ou un webhook ajoute des appels sortants, documentés dans [PRIVACY.md](PRIVACY.md).
- **Suppression d'alertes** — chaque alerte offre « Ignorer ce type/cet hôte » ; les règles sont persistées (`alert_suppressions`), appliquées avant émission, et gérables via `POST /alerts/ignore`, `DELETE /alerts/ignore`, `GET /alerts/ignore`.
- **Historique** — les agrégats octets/paquets par minute, par hôte et par processus sont conservés dans SQLite (`host_history`, `process_history`) sur la fenêtre de rétention, et alimentent la vue par application ainsi que `GET /history/host/{ip}` et `GET /history/process/{nom}`.
- **Diagnostic** — `GET /diagnostics` renvoie un instantané JSON du runtime (état de capture, géo, interface, versions, chemins) sans secrets ; le panneau Réglages peut l'exporter ou ouvrir le dossier des logs (Electron).
- **Appareils LAN** découverts passivement via la table ARP système — aucun scan broadcast actif. Les noms sont appris de ce que les appareils diffusent eux-mêmes : mDNS `*.local` (Apple/Linux), LLMNR et noms NetBIOS (Windows), option hostname DHCP, plus la table de fabricants IEEE OUI complète hors ligne ; votre passerelle est détectée automatiquement comme routeur.
- Voir [docs/threat-model.md](docs/threat-model.md) pour le modèle de menace complet et [docs/FIREWALL.md](docs/FIREWALL.md) pour la suite sécurité (orchestration pare-feu, lockdown, threat intel, webhooks, audit, forensique).
- Vous comparez ? [docs/COMPARISON.md](docs/COMPARISON.md) détaille honnêtement Wiretap vs Little Snitch vs GlassWire vs Portmaster vs LuLu — y compris là où les autres gagnent.

### Docker (Linux)

Le déploiement Docker est destiné aux utilisateurs Linux qui veulent lancer Wiretap sans rien installer d'autre que Docker.
La capture fonctionne via `network_mode: host` — le conteneur voit le vrai trafic de l'hôte.

> **Remarque :** Docker Desktop sur Mac/Windows tourne dans une VM et ne peut pas capturer le trafic de l'hôte. Utilisez l'application Electron sur ces plateformes.

```bash
git clone <url-de-votre-depot> wiretap
cd wiretap
mkdir -p data
sudo docker compose up --build
```

Récupérez le jeton API (affiché une fois au démarrage, ou `cat data/api_token.txt`), puis ouvrez **http://localhost:8000/?token=JETON** dans votre navigateur.
En arrière-plan : `sudo docker compose up -d --build`

Limites Docker :
- L'attribution de processus est limitée aux processus du conteneur
- Le scanner LAN peut être indisponible selon la configuration réseau

### Développement

Prérequis : Python 3.11+, Node.js 18+, Npcap (Windows), terminal administrateur pour le backend.

```bash
# Backend (terminal admin)
cd backend
pip install -r requirements.txt
python run_backend.py

# Frontend (autre terminal)
cd frontend
npm install
npm run dev

# Electron (optionnel) — le jeton est injecté automatiquement
cd electron
npm install
VITE_DEV=1 npx electron .
```

Tests :

```bash
cd backend && pip install -r requirements-dev.txt && python -m pytest tests/ -v
cd frontend && npm test
```

### Structure du projet

```
wiretap/
├── backend/       Moteur de capture Python FastAPI + libpcap (ctypes, parseur maison)
├── frontend/      Interface React + D3.js (FR/EN)
├── electron/      Conteneur Electron (main, splash, preload)
├── data/          Données d'exécution (SQLite, bases .mmdb dans geo/)
└── dist/          Sortie compilée (exe backend, installateur)
```

### Entreprise & flotte

Wiretap fonctionne aussi en agent headless pour déploiements SOC — tout
est piloté par fichiers et gratuit :

- **Security-as-Code** — un `wiretap.toml` (ou `$WIRETAP_CONFIG`) écrase
  chaque réglage au démarrage ; provisionnez toute une flotte via Ansible
  (`deploy/ansible/`), Puppet, Salt ou GPO.
- **Natif SIEM** — syslog CEF ou RFC 3164, webhooks génériques et
  `GET /forensics/export?format=ecs` (NDJSON Elastic Common Schema)
  alimentent Wazuh, Splunk, Graylog, Loki et Elastic.
- **Import Sigma** — `POST /alerts/rules/sigma` compile un sous-ensemble
  Sigma documenté en règles Wiretap (motifs `skipped` pour l'inmappable).
- **Vue de flotte** — `GET /remote/fleet` fusionne l'audit de durcissement
  de chaque pair ; un chart Helm (`deploy/helm/wiretap`) fait tourner le
  collecteur en cluster.
- **Agent Rust** — un daemon zéro-dépendance (`agent/`) envoie les
  sockets à `POST /ingest/events` avec attribution `/proc`→PID sous
  Linux ; `POST /ingest/enroll` émet des jetons `sagt_…` à usage unique
  (hashés, révocables via `/ingest/revoke`) — un agent compromis ne
  peut pas usurper ses pairs.
- **Headless** — unité systemd durcie (`deploy/systemd/`), packaging
  `.deb`/`.rpm` via nfpm (`packaging/`), image Docker — sans GUI.
- **Flux TI gratuits** — `POST /firewall/blocklist` importe les listes
  de domaines (StevenBlack) et d'IP (Blocklist.de, URLhaus/Feodo),
  localement ou via fetch opt-in explicite ; le réglage `ti_feeds`
  planifie les rafraîchissements automatiques avec rechargement pare-feu
  à chaud.

Recettes pas-à-pas dans [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

### Contribuer

Rapports de bugs et PR bienvenus — voir [CONTRIBUTING.md](CONTRIBUTING.md).
Toute la communauté vit sur GitHub : les **issues** pour les bugs, les
[**Discussions**](https://github.com/aixisstudio/Wiretap/discussions)
pour les idées, questions et retours — indexé et recherchable, sans
serveur de chat à modérer.

**Traductions** — l'UI est entièrement localisée en 8 langues et chaque
chaîne vit dans un seul fichier par locale sous `frontend/src/locales/`
(`en.js`, `fr.js`, `de.js`, `es.js`, `ru.js`, `ja.js`, `pt-BR.js`,
`zh-CN.js`). Ajouter le polonais, le coréen, l'italien ou toute autre
langue est une PR d'un seul fichier, sans toucher au code : copier
`en.js`, traduire les valeurs, puis enregistrer l'import, l'entrée
`LANGS` et le nom d'affichage dans `frontend/src/i18n.jsx`. Les docs
(`PRIVACY`, `FIREWALL`, `CHANGELOG`…) suivent le même schéma de
fichier par langue.

---

## License / Licence

AGPL v3 — see / voir [LICENSE](LICENSE).

EN: Free to use, study, and modify. Derivative works must remain open source under AGPL v3.
FR: Libre d'utilisation, d'étude et de modification. Les œuvres dérivées doivent rester open source sous AGPL v3.

EN: Wiretap is derived from [PCYBOX Orbis](https://github.com/Mister-iks/pcybox-orbis) by Ibrahima Khalilou Lahi Samb (AGPL-3.0). Modifications © 2026 Wiretap contributors.
FR: Wiretap est dérivé de [PCYBOX Orbis](https://github.com/Mister-iks/pcybox-orbis) par Ibrahima Khalilou Lahi Samb (AGPL-3.0). Modifications © 2026 Wiretap contributors.

## Star History / Historique des étoiles

[![Star History Chart](https://api.star-history.com/svg?repos=aixisstudio/Wiretap&type=Date)](https://star-history.com/#aixisstudio/Wiretap&Date)

---

Autres langues : [English](README.md) | [Español](README.es.md) | [Deutsch](README.de.md) | [Русский](README.ru.md) | [日本語](README.ja.md) | [Português](README.pt-BR.md) | [中文](README.zh-CN.md)
