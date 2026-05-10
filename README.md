[README.md](https://github.com/user-attachments/files/27572247/README.md)
# 🛡️ Custom Python WAF

> \*\*Projet de Cybersécurité\*\* — Web Application Firewall personnalisé en Python  
> Architecture : `Client → \[ WAF :8080 ] → DVWA :42001`

\---

## 📋 Table des matières

* [Vue d'ensemble](#vue-densemble)
* [Architecture](#architecture)
* [Fonctionnalités](#fonctionnalités)
* [Règles de détection](#règles-de-détection)
* [Système de scoring](#système-de-scoring)
* [Système de ban](#système-de-ban)
* [Installation](#installation)
* [Configuration](#configuration)
* [Utilisation](#utilisation)
* [Journalisation](#journalisation)
* [Exemples d'attaques détectées](#exemples-dattaques-détectées)

\---

## Vue d'ensemble

Ce projet implémente un **Web Application Firewall (WAF) reverse proxy** entièrement écrit en Python, sans dépendances externes. Il se positionne entre le navigateur client et une application web vulnérable (DVWA) pour inspecter, filtrer et bloquer les requêtes malveillantes en temps réel.

Le WAF opère en deux modes :

|Mode|Comportement|
|-|-|
|`BLOCK`|Bloque la requête et retourne une page 403|
|`MONITOR`|Laisse passer mais journalise les menaces|

\---

## Architecture

```
┌─────────────┐        ┌──────────────────────────┐        ┌─────────────┐
│             │        │                          │        │             │
│  Navigateur │──────▶ │   WAF Python (:8080)     │──────▶ │ DVWA        │
│  Client     │        │                          │        │ (:42001)    │
│             │◀────── │  Inspect → Score → Block │◀────── │             │
└─────────────┘        └──────────────────────────┘        └─────────────┘
                              │
                              ▼
                         waf.log
```

### Flux de traitement d'une requête

```
Requête entrante
      │
      ▼
┌─────────────┐    ✅ IP bannie ?  ──▶  Page Ban 403
│ IP Banlist  │    ❌ Non
└─────────────┘
      │
      ▼
┌─────────────────────────────┐
│  Inspection multicouche     │
│  ├── Query Parameters (GET) │
│  ├── Body (POST/PUT)        │
│  └── Headers sensibles      │
└─────────────────────────────┘
      │
      ▼
┌─────────────────┐
│  Normalisation  │  ← URL decode simple + double
└─────────────────┘
      │
      ▼
┌─────────────────┐
│  47 Règles Regex│  ← SQLi / XSS / RCE / LFI / SSRF / XXE / Scanners
└─────────────────┘
      │
      ▼
┌──────────────────────┐
│  Score ≥ 10 ?        │  ──▶ BLOCK (403) + Log
│  Score cumulatif     │
│  IP ≥ 30 ?           │  ──▶ BAN permanent (session)
└──────────────────────┘
      │ Non
      ▼
┌─────────────────┐
│ Forward → DVWA  │
└─────────────────┘
```

\---

## Fonctionnalités

### Reverse Proxy HTTP

* Supporte les méthodes `GET`, `POST`, `PUT`, `DELETE`
* Réécriture transparente des headers `Host`, `Origin`, `Referer`
* Réécriture des cookies `Set-Cookie` (domaine + `SameSite`) pour la compatibilité session
* Réécriture des redirections `Location` pour maintenir le trafic dans le WAF
* Gestion correcte des redirections 302 (pas de suivi automatique)

### Inspection des requêtes

* **ARGS** : paramètres GET (query string), avec URL-décodage simple et double
* **BODY** : corps des requêtes POST/PUT
* **HEADERS** : headers sensibles (`User-Agent`, `Cookie`, `Referer`, `Origin`, `X-Forwarded-For`)

### Normalisation anti-évasion

```
Payload brut     →  URL decode  →  Double URL decode
%27%20OR%201%3D1 →  ' OR 1=1   →  ' OR 1=1
```

### Système de scoring

Chaque règle contribue un score entre 5 et 10. Une requête dont le score dépasse le seuil (`BLOCK\_THRESHOLD = 10`) est bloquée.

### Score cumulatif par IP

Les scores de toutes les requêtes d'une même IP sont additionnés sur une fenêtre de temps (`SCORE\_TTL`). Cela permet de détecter les attaques lentes et distribuées.

### Banlist en mémoire

Une IP dont le score cumulatif dépasse `BAN\_THRESHOLD` est bannie pour toute la durée de la session WAF.

\---

## Règles de détection

### SQL Injection (12 règles)

|Règle|Score|Exemple de payload|
|-|-|-|
|UNION SELECT|8|`' UNION SELECT 1,2,3--`|
|Boolean Based|7|`' OR 1=1#`|
|Stacked Queries|9|`'; DROP TABLE users--`|
|Sleep Function|8|`' AND SLEEP(5)--`|
|Error Based|8|`EXTRACTVALUE(1,...)`|
|System Functions|7|`@@version`, `database()`|
|Information Schema|9|`information\_schema.tables`|
|LOAD\_FILE|9|`LOAD\_FILE('/etc/passwd')`|
|INTO OUTFILE|10|`INTO OUTFILE '/var/www/shell.php'`|
|xp\_cmdshell|10|`xp\_cmdshell('whoami')`|
|Hex Encoding|5|`0x3c736372697074`|
|Obfuscation Functions|6|`CHAR(39)`, `CONCAT(...)`|

### Cross-Site Scripting (10 règles)

|Règle|Score|Exemple de payload|
|-|-|-|
|Script Tag|8|`<script>alert(1)</script>`|
|Event Handler|7|`<img onerror=alert(1)>`|
|Javascript URI|7|`javascript:alert(1)`|
|VBScript URI|6|`vbscript:msgbox(1)`|
|Data URI|6|`data:text/html,<script>`|
|Dangerous HTML Tags|7|`<iframe src=...>`|
|JS Execution Functions|7|`eval(atob(...))`|
|Cookie Theft|7|`document.cookie`|
|SVG Payload|8|`<svg onload=alert(1)>`|
|Template Injection|8|`{{7\*7}}`, `${7\*7}`|

### Local File Inclusion / Path Traversal (6 règles)

|Règle|Score|Exemple de payload|
|-|-|-|
|Directory Traversal|8|`../../etc/passwd`|
|Linux Sensitive Files|9|`/etc/passwd`, `/etc/shadow`|
|Windows Sensitive Files|9|`boot.ini`, `win.ini`|
|PHP Wrappers|9|`php://filter/convert.base64-encode`|
|Dangerous Wrappers|8|`file://`, `phar://`|
|Null Byte|7|`%00`, `\\x00`|

### Remote Code Execution (6 règles)

|Règle|Score|Exemple de payload|
|-|-|-|
|Shell Chaining|9|`; whoami`, `\| id`|
|Dangerous Network Tools|9|`wget`, `curl`, `nc`|
|PHP Functions|10|`system()`, `shell\_exec()`|
|Python Functions|10|`os.system()`, `subprocess.run()`|
|Reverse Shell|10|`/bin/bash -i >\& /dev/tcp/...`|
|Base64 Payload|8|`base64 -d`|

### SSRF (5 règles)

|Règle|Score|Exemple de payload|
|-|-|-|
|Localhost Access|6|`http://127.0.0.1/admin`|
|Internal IP|7|`http://192.168.1.1`|
|Cloud Metadata|10|`http://169.254.169.254/`|
|Dangerous Schemes|8|`gopher://`, `dict://`|
|URL Parameters|5|`redirect=http://evil.com`|

### XXE (4 règles)

|Règle|Score|Exemple de payload|
|-|-|-|
|DOCTYPE ENTITY|10|`<!DOCTYPE foo \[<!ENTITY ...`|
|ENTITY SYSTEM|10|`<!ENTITY xxe SYSTEM "file:///etc/passwd">`|
|ENTITY PUBLIC|9|`<!ENTITY xxe PUBLIC ...>`|
|XInclude|8|`<xi:include href="file:///etc/passwd"/>`|

### Scanners automatiques (4 règles)

|Règle|Score|Cible|
|-|-|-|
|SQLMap|10|User-Agent, Args|
|Nikto|10|User-Agent|
|Pentest Tools|8|User-Agent (nmap, ffuf, wfuzz...)|
|Fuzzing Payload|6|Args|

\---

## Système de scoring

```
Score par requête  →  Comparé à BLOCK\_THRESHOLD (défaut: 10)
                       Si score ≥ 10 → BLOCK

Score cumulatif    →  Somme des scores suspects sur SCORE\_TTL secondes
par IP                 Si cumul ≥ BAN\_THRESHOLD (défaut: 30) → BAN
```

### Exemple concret

```
Requête 1 : ' OR 1=1#          → Score=7  | Cumul=7  → OK (laissé passer)
Requête 2 : ' OR 2=2#          → Score=7  | Cumul=14 → OK (laissé passer)
Requête 3 : ' UNION SELECT 1-- → Score=15 | Cumul=29 → BLOCK (score≥10)
Requête 4 : /etc/passwd        → Score=9  | Cumul=38 → BLOCK + BAN (cumul≥30)
Requête 5+: (toutes bloquées)  → BANNED
```

\---

## Système de ban

* La banlist est **entièrement en mémoire** (disparaît à l'arrêt du script)
* Le score cumulatif est réinitialisé si l'IP est inactive pendant `SCORE\_TTL` secondes
* Toute requête d'une IP bannie reçoit immédiatement une page 403 Ban sans inspection

\---

## Installation

### Prérequis

* Python 3.8+
* DVWA en cours d'exécution (Docker ou installation manuelle)
* Aucune dépendance externe (stdlib uniquement)

### Lancement de DVWA (Docker)

```bash
docker run -d -p 42001:80 --name dvwa vulnerables/web-dvwa
```

### Lancement du WAF

```bash
python3 waf.py
```

\---

## Configuration

Toutes les options se trouvent en tête du fichier `waf.py` :

```python
# Adresse d'écoute du WAF
WAF\_HOST = "0.0.0.0"
WAF\_PORT = 8080

# Adresse du backend (DVWA)
TARGET\_HOST = "127.0.0.1"
TARGET\_PORT = 42001

# Mode de fonctionnement
MODE = "BLOCK"          # "BLOCK" ou "MONITOR"

# Seuil de blocage par requête
BLOCK\_THRESHOLD = 10

# Seuil de ban cumulatif
BAN\_THRESHOLD = 30

# Fenêtre de temps du score cumulatif (secondes)
SCORE\_TTL = 300         # None = jamais réinitialiser

# Fichier de logs
LOG\_FILE = "waf.log"
```

\---

## Utilisation

### Accès à l'application

```
http://localhost:8080
```

### Sortie console

```
OK      | GET  /vulnerabilities/sqli/ | Score=0  | Cumul=0  | IP=192.168.1.10
OK      | GET  /vulnerabilities/sqli/ | Score=7  | Cumul=7  | IP=192.168.1.10
BLOCKED | GET  /vulnerabilities/sqli/ | Score=15 | Cumul=22 | IP=192.168.1.10
BLOCKED | IP=192.168.1.10 | Rule=SQLi - UNION SELECT | Payload='UNION SELECT'
============================================================
⛔ BAN  | IP=192.168.1.10 | Score cumulatif=38
============================================================
BANNED  | IP=192.168.1.10 | GET /index.php
```

\---

## Journalisation

Les événements sont enregistrés dans `waf.log` :

```
2025-05-09 14:32:01 | \[BLOCKED] IP=192.168.1.10 | Rule=SQLi - UNION SELECT | Score=8 | Payload='UNION SELECT'
2025-05-09 14:32:01 | \[CUMULATIVE] IP=192.168.1.10 | TotalScore=22
2025-05-09 14:32:05 | \[BANNED] IP=192.168.1.10 | CumulativeScore=38 | Threshold=30
2025-05-09 14:32:10 | \[BANNED] IP=192.168.1.10 | GET /index.php
```

\---

## Pages de réponse

### Page de blocage (score ≥ BLOCK\_THRESHOLD)

Affiche les règles déclenchées avec fond sombre et message d'erreur 403.

### Page de ban (IP bannie)

Affiche l'IP, le score cumulatif et le seuil de ban.

\---



*Projet réalisé Par Franck Anicet et Ilyas dans le cadre du cursus Cybersécurité — ENSAM Casablanca*

