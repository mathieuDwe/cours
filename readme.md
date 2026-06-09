# Toolbox OSINT — Network Lab Analyzer

Plateforme modulaire d'investigation et d'audit réseau en microservices, conçue pour le laboratoire et les missions d'audit autorisées.

---

## Table des matières

- [Stack technique](#stack-technique)
- [Architecture microservices](#architecture-microservices)
- [Démarrage rapide](#démarrage-rapide)
- [Cibles du laboratoire](#cibles-du-laboratoire)
- [Campagne complète 5 phases](#campagne-complète-5-phases)
- [Pages vulnérables du lab](#pages-vulnérables-du-lab)
- [API & Dashboard](#api--dashboard)
- [Sécurité & garde-fous](#sécurité--garde-fous)
- [Développement](#développement)

---

## Stack technique

| Couche | Technologie |
|--------|-------------|
| **Backend** | FastAPI / Python 3.12 — microservices isolés |
| **Frontend** | React 19 + Vite + Tailwind CSS |
| **Base de données** | MongoDB 7 |
| **Conteneurisation** | Docker Compose (multi-réseaux isolés) |
| **OSINT Engine** | sqlmap, Nmap, Metasploit (fallback intelligent) |

## Architecture microservices

```
┌─────────────┐     ┌──────────────┐     ┌─────────────┐
│  Frontend   │────→│   Gateway    │────→│  Dashboard  │────→ MongoDB
│  React :3000│     │  FastAPI :8000│     │  :8007      │
└─────────────┘     └──────┬───────┘     └─────────────┘
                           │
              ┌────────────┼────────────────┐
              │            │                │
        ┌─────▼────┐ ┌────▼─────┐    ┌──────▼─────┐
        │ Network  │ │Bruteforce│    │   Vuln     │
        │ Scanner  │ │ Scanner  │    │  Scanner   │
        │ :8001    │ │ :8002    │    │  :8006     │
        └──────────┘ └──────────┘    └────────────┘
              │            │                │
        ┌─────▼────┐ ┌────▼─────┐    ┌──────▼─────┐
        │ Sqlmap   │ │   MSF    │    │   Wi-Fi    │
        │ Service  │ │ Service  │    │  Scanner   │
        │ :8004    │ │ :8005    │    │  :8008     │
        └──────────┘ └──────────┘    └────────────┘
```

Chaque microservice est indépendant et isolé dans son propre conteneur Docker. Le crash d'un service ne bloque pas les autres.

### Réseaux Docker

- `backend_net` — communication entre microservices et gateway
- `frontend_net` — frontend → gateway (uniquement)
- `mongo_net` — réseau interne isolé pour MongoDB (pas d'accès host)

---

## Démarrage rapide

### Prérequis

- Docker Engine 24+ avec Docker Compose V2
- Git
- 8 Go de RAM libre minimum

### Installation

```bash
# 1. Cloner le dépôt
git clone <url-du-repo> && cd opencode-perso

# 2. Configurer les variables d'environnement
cp .env.example .env
# Éditer .env si nécessaire (les valeurs par défaut suffisent pour le lab)

# 3. Build & lancer tous les services
docker-compose build
docker-compose up -d

# 4. Vérifier que tout est opérationnel
curl http://localhost:8000/health
# → {"status":"healthy","services":{...}}
```

### Accès

| Interface | URL |
|-----------|-----|
| **Dashboard** | http://localhost:3000 |
| **API (Swagger)** | http://localhost:8000/docs |
| **API (ReDoc)** | http://localhost:8000/redoc |
| **MongoDB** | localhost:27017 (interne uniquement) |

### Premier démarrage

1. Ouvrir http://localhost:3000
2. Créer un compte (ou utiliser les identifiants par défaut configurés dans `.env`)
3. Définir un **scope d'autorisation** (périmètre réseau autorisé, ex: `192.168.1.0/24, 10.0.0.0/8`)
4. Cliquer sur **"Campagne"** → **"Lancer la campagne complète"**

---

## Cibles du laboratoire

La plateforme embarque deux cibles de laboratoire pré-configurées :

### `lab-target` (multi-services)

Cible exposant de nombreux services pour les tests de scan, brute-force et vulnérabilités :

| Service | Port | Credentials |
|---------|------|-------------|
| SSH | 22 | `root/root`, `admin/admin`, `user/123456` |
| FTP | 21 | `anonymous`, `admin/admin`, `user/123456` |
| Telnet | 23 | `root/root` |
| HTTP | 80 | Basic Auth `/admin/` → `admin/admin` |
| Samba | 445 | `admin/admin`, `user/123456` |
| +30 ports | divers | MySQL, PostgreSQL, Redis, MongoDB, etc. |

### `sqli-lab-web` (application vulnérable)

Boutique en ligne volontairement vulnérable développée en PHP/MySQL :

| Page | URL | Type |
|------|-----|------|
| Union SQLi | `/lab/union.php?id=1` | **SQL injection UNION** (détection sqlmap) |
| Search SQLi | `/search.php?q=` | SQL injection boolean blind |
| Login SQLi | `/login.php` | SQL injection POST |
| Form Login SQLi | `/lab/form_login.php` | SQL injection POST |
| XSS Réfléchi | `/lab/xss.php?msg=` | Cross-Site Scripting |
| LFI | `/lab/lfi.php?file=` | Local File Inclusion |
| CMD Injection | `/lab/cmd.php?host=` | Command Injection |
| File Upload | `/lab/upload.php` | Upload sans validation |

---

## Campagne complète 5 phases

La fonctionnalité phare : une campagne d'audit automatisée en 5 phases enchaînées.

### Déroulement

```
Phase 1/5 : Scan réseau
  ↓ Découverte des hôtes et ports ouverts
Phase 2/5 : Brute-force multi-services
  ↓ Test d'accès SSH, FTP, HTTP, HTTPS
Phase 3/5 : Injection SQL (sqlmap)
  ↓ Détection de vulnérabilités SQLi
Phase 4/5 : Scan de vulnérabilités
  ↓ Enrichissement CVE/MITRE ATT&CK
Phase 5/5 : Metasploit
  ↓ Mapping exploits applicables + simulation
```

### Phase 1 — Scan réseau
- **API** : `POST /api/scan/network`
- **Microservice** : `network-scanner`
- **Technologie** : Nmap (via python-nmap)
- **Entrée** : cible (IP/résolution DNS) + ports
- **Sortie** : liste des hôtes avec ports ouverts, banners, services

### Phase 2 — Brute-force
- **API** : `POST /api/bruteforce/start`
- **Microservice** : `bruteforce-scanner`
- **Services testés** : SSH (22), FTP (21), HTTP (80), HTTPS (443)
- **Entrée** : cible + listes d'utilisateurs/mots de passe
- **Sortie** : credentials valides trouvés par service

### Phase 3 — SQL Injection (sqlmap)
- **API** : `POST /api/sqlmap/scan?url=...`
- **Microservice** : `sqlmap-service`
- **Technologie** : sqlmap CLI (réel, pas de simulation)
- **Entrée** : URL cible, technique, risk, level
- **Sortie** : vulnérabilités détectées, type d'injection, DB info
- **Techniques supportées** : boolean blind, time blind, error-based, UNION query, stacked queries, out-of-band

### Phase 4 — Scan de vulnérabilités
- **API** : `POST /api/vulns/lookup`
- **Microservice** : `vuln-scanner`
- **Entrée** : services découverts (produit + version)
- **Sortie** : CVE associées avec sévérité et description

### Phase 5 — Metasploit
- **API** : `POST /api/msf/scan`
- **Microservice** : `msf-service`
- **Fonctionnement** :
  1. Tente une connexion au **Metasploit RPC** (`metasploit:55553`)
  2. Si RPC indisponible → **fallback intelligent** : scan TCP des ports courants + mapping des exploits MITRE applicables
- **Sortie** : ports ouverts, modules exploitables, mapping MITRE ATT&CK

---

## Pages vulnérables du lab

Toutes les pages du laboratoire sont accessibles via `http://sqli-lab-web:80/lab/...` (ou via le hostname Docker `sqli-lab-web`).

### SQL Injection — UNION (`/lab/union.php`)

```bash
# Test manuel
curl "http://sqli-lab-web:80/lab/union.php?id=1 UNION SELECT 1,2,3,4"

# Scan sqlmap
curl -X POST "http://localhost:8000/api/sqlmap/scan?url=http://sqli-lab-web/lab/union.php%3Fid%3D1&technique=union_query&risk=3&level=3"
```

### SQL Injection — POST (`/lab/form_login.php`)

```bash
# Test manuel
curl -X POST "http://sqli-lab-web:80/lab/form_login.php" -d "username=admin' OR '1'='1&password=test"

# Scan sqlmap
curl -X POST "http://localhost:8000/api/sqlmap/scan?url=http://sqli-lab-web/lab/form_login.php&data=username=admin&password=test&risk=3&level=3"
```

### Command Injection (`/lab/cmd.php`)

```bash
curl "http://sqli-lab-web:80/lab/cmd.php?host=127.0.0.1%3B%20id"
```

---

## API & Dashboard

### Endpoints principaux

| Méthode | Endpoint | Description |
|---------|----------|-------------|
| `GET` | `/api/lab/targets` | Liste des cibles du laboratoire |
| `POST` | `/api/scan/network` | Scan réseau (découverte ports/services) |
| `POST` | `/api/bruteforce/start` | Brute-force multi-services |
| `POST` | `/api/sqlmap/scan` | Scan SQL injection (sqlmap) |
| `POST` | `/api/vulns/lookup` | Lookup CVE par service |
| `POST` | `/api/msf/scan` | Scan Metasploit / mapping exploits |
| `GET` | `/api/authorizations` | CRUD autorisations de mission |
| `GET` | `/api/scopes` | Périmètres réseau autorisés |

### Dashboard React

- **Thème** : SOC dark theme (bleu foncé, grilles, datastream)
- **Onglets** : Dashboard, Scan, SQLi, MSF, Bruteforce, Wi-Fi, Automatisation, Campagne, Autorisations
- **Signature manuscrite** : Canvas pour signer les autorisations de mission (souris + tactile)
- **Authentification** : JWT avec signature liée aux autorisations

---

## Sécurité & garde-fous

### Périmètre autorisé (Scope Guard)

Chaque microservice valide que la cible est dans le périmètre autorisé avant d'exécuter une action :

```python
AUTHORIZED_NETWORKS = [
    "127.0.0.0/8", "192.168.0.0/16",
    "10.0.0.0/8", "172.16.0.0/12",
]
```

Les résolutions DNS sont supportées (ex: `lab-target` → `172.19.0.x`).

### Isolation des conteneurs

- Chaque microservice tourne dans son propre conteneur **non-root**
- Réseaux Docker isolés : `mongo_net` est `internal: true`
- Limites de ressources CPU/Mémoire configurées
- Healthchecks sur tous les services

### Gestion des secrets

- Variables d'environnement dans `.env` (hors versionnement)
- Clés API OSINT configurables
- Aucune donnée d'identification hardcodée

### Journalisation

- Toutes les actions sont enregistrées dans MongoDB
- Logs en temps réel dans le dashboard
- Rapport de campagne structuré

---

## Développement

### Structure du projet

```
├── backend/
│   └── microservices/
│       ├── gateway/              # API Gateway (FastAPI)
│       ├── dashboard-service/    # Dashboard + MongoDB + campagnes
│       ├── network-scanner/      # Scan réseau (Nmap)
│       ├── bruteforce-scanner/   # Brute-force SSH/FTP/HTTP
│       ├── sqlmap-service/       # SQL injection (sqlmap CLI)
│       ├── msf-service/          # Metasploit integration
│       ├── vuln-scanner/         # CVE lookup
│       └── wifi-scanner/         # Wi-Fi scan
├── frontend/
│   └── src/
│       ├── components/           # Composants React
│       │   ├── CampaignsView.jsx # Campagne 5 phases
│       │   ├── SqlmapView.jsx    # Interface sqlmap
│       │   ├── AuditView.jsx     # Audit complet
│       │   ├── AuthorizationsView.jsx # Gestion autorisations
│       │   └── Common/           # Composants partagés
│       └── shared.js             # Configuration API
├── sqli-lab/
│   ├── app/                      # PHP vulnérable
│   │   ├── lab/                  # Pages /lab/ (SQLi, XSS, LFI, CMDi, Upload)
│   │   ├── search.php            # SQLi GET
│   │   └── login.php             # SQLi POST
│   └── db/                       # Initialisation MySQL
├── docker-compose.yml            # Orchestration complète
└── .env.example                  # Variables d'environnement
```

### Commandes utiles

```bash
# Rebuild d'un service spécifique
docker-compose build sqlmap-service
docker-compose up -d sqlmap-service

# Voir les logs d'un service
docker-compose logs -f msf-service

# Tester l'API
curl http://localhost:8000/health

# Tester sqlmap sur une cible lab
curl -X POST "http://localhost:8000/api/sqlmap/scan?url=http://sqli-lab-web/lab/union.php%3Fid%3D1&technique=union_query&risk=3&level=3"
```

### Ajouter une page vulnérable

1. Créer le fichier PHP dans `sqli-lab/app/lab/`
2. Si le conteneur est déjà en cours d'exécution, exécuter dans le conteneur :
   ```bash
   docker exec sqli_lab_web bash -c 'cat > /var/www/html/lab/mapage.php << '\''EOF'\''
   <?php ... ?>
   EOF'
   ```
3. Ajouter l'entrée dans le registre `TARGETS_REGISTRY` dans `backend/microservices/dashboard-service/main.py`
4. Rebuild : `docker-compose build dashboard-service && docker-compose up -d dashboard-service`
