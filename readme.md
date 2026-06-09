# **PenTest Lab — Système de Test d'Intrusion Automatisé**

Plateforme modulaire dédiée aux **tests d'intrusion système**, conçue pour les laboratoires de sécurité et les missions d'audit autorisées. Elle permet de simuler des attaques réelles, de l'énumération à l'exploitation, en passant par la post-exploitation et l'élévation de privilèges.

---

## Table des matières

- [Stack technique](#stack-technique)
- [Architecture microservices](#architecture-microservices)
- [Démarrage rapide](#démarrage-rapide)
- [Cibles du laboratoire](#cibles-du-laboratoire)
- [Phases d'une campagne de pentest](#phases-dune-campagne-de-pentest)
- [Modules d'exploitation](#modules-dexploitation)
- [API & Dashboard](#api--dashboard)
- [Sécurité & éthique](#sécurité--éthique)
- [Développement](#développement)

---

## Stack technique

| Couche | Technologie |
|--------|-------------|
| **Backend** | FastAPI / Python 3.12 — microservices isolés |
| **Frontend** | React 19 + Vite + Tailwind CSS (thème sombre) |
| **Base de données** | MongoDB 7 (stockage des rapports et logs) |
| **Conteneurisation** | Docker Compose (réseaux isolés) |
| **Moteur d'exploitation** | Metasploit Framework, sqlmap, Nmap, Impacket, LinPEAS, WinPEAS |

---

## Architecture microservices

```
┌─────────────┐     ┌──────────────┐     ┌─────────────┐
│  Frontend   │────→│   Gateway    │────→│  Dashboard  │────→ MongoDB
│  React :3000│     │  FastAPI :8000│     │  :8007      |
└─────────────┘     └──────┬───────┘     └─────────────┘
                           │
              ┌────────────┼────────────────┐
              │            │                │
        ┌─────▼────┐ ┌────▼─────┐    ┌──────▼─────┐
        │ Network  │ │ Exploit   │    │ Post-Ex   │
        │ Scanner  │ │ Generator │    │ Handler   │
        │ :8001    │ │ :8003     │    │ :8005     │
        └──────────┘ └──────────┘    └────────────┘
              │            │                │
        ┌─────▼────┐ ┌────▼─────┐    ┌──────▼─────┐
        │ PrivEsc   │ │ C2       │    │ Report    │
        │ Service   │ │ Service  │    │ Generator │
        │ :8004     │ │ :8006    │    │ :8008     │
        └──────────┘ └──────────┘    └────────────┘
```

Chaque microservice est **isolé dans son propre conteneur Docker** et communique via des API sécurisées. Le crash d'un module n'affecte pas les autres.

### Réseaux Docker

- `backend_net` : Communication entre microservices et gateway.
- `frontend_net` : Frontend → Gateway (uniquement).
- `mongo_net` : Réseau interne isolé pour MongoDB (pas d'accès depuis l'hôte).

---

## Démarrage rapide

### Prérequis

- Docker Engine 24+ avec Docker Compose V2
- Git
- **16 Go de RAM recommandés** (pour les scans intensifs et Metasploit)

### Installation

```bash
# 1. Cloner le dépôt
git clone <url-du-repo> && cd opencode-perso

# 2. Configurer les variables d'environnement
cp .env.example .env
# Éditer .env pour configurer les autorisations et les clés API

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
| **MongoDB** | `localhost:27017` (interne uniquement) |

### Premier démarrage

1. Ouvrir [http://localhost:3000](http://localhost:3000)
2. Créer un compte ou utiliser les identifiants par défaut (configurés dans `.env`).
3. **Définir un scope d'autorisation** (ex: `192.168.1.0/24, 10.0.0.0/8`).
4. Sélectionner une **cible** dans le laboratoire ou ajouter une nouvelle.
5. Lancer une **campagne complète** ou un module spécifique (ex: scan réseau, exploitation, post-exploitation).

---

## Cibles du laboratoire

La plateforme inclut **deux environnements de laboratoire** préconfigurés pour les tests :

### `lab-target` (Multi-services vulnérables)

Machine Linux avec de nombreux services vulnérables pour les tests d'exploitation :

| Service | Port | Vulnérabilité |
|---------|------|---------------|
| **SSH** | 22 | Credentials faibles (`root/root`, `admin/admin`) |
| **FTP** | 21 | Anonymous login + credentials faibles |
| **Samba** | 445 | Partages non sécurisés (`admin/admin`) |
| **MySQL** | 3306 | Root sans mot de passe |
| **PostgreSQL** | 5432 | Authentification faible (`postgres/postgres`) |
| **Redis** | 6379 | Pas de mot de passe |
| **HTTP (Apache)** | 80 | Fichiers sensibles exposés (`.git`, `.env`) |

### `windows-target` (Machine Windows vulnérable)

Machine Windows avec des vulnérabilités courantes pour les tests de **post-exploitation** et **élévation de privilèges** :

| Service | Port | Vulnérabilité |
|---------|------|---------------|
| **SMB** | 445 | EternalBlue (MS17-010) |
| **RDP** | 3389 | Credentials faibles (`Administrator/P@ssw0rd`) |
| **WinRM** | 5985 | Authentification faible |
| **HTTP (IIS)** | 80 | ASP.NET vulnérable |

---

## Phases d'une campagne de pentest

La plateforme automatise une **campagne complète** en 6 phases :

```
Phase 1/6 : Scan réseau (Nmap)
  ↓ Découverte des hôtes, ports et services
Phase 2/6 : Énumération avancée
  ↓ Identification des versions, banners et vulnérabilités potentielles
Phase 3/6 : Exploitation
  ↓ Utilisation de Metasploit, sqlmap et exploits personnalisés
Phase 4/6 : Post-exploitation
  ↓ Collecte d'informations, dumping de credentials, pivoting
Phase 5/6 : Élévation de privilèges
  ↓ Utilisation de LinPEAS/WinPEAS pour escalade locale
Phase 6/6 : Génération de rapport
  ↓ Rapport structuré avec preuves et recommandations
```

### Détails des phases

#### **Phase 1 — Scan réseau**
- **API** : `POST /api/scan/network`
- **Microservice** : `network-scanner`
- **Technologie** : Nmap (scans TCP/UDP, detection de versions)
- **Sortie** : Liste des hôtes, ports ouverts, services et versions.

#### **Phase 2 — Énumération avancée**
- **API** : `POST /api/enum/advanced`
- **Microservice** : `enum-service`
- **Fonctionnalités** :
  - Détection des CVE associées aux services (via Vulners API).
  - Recherche de fichiers sensibles (`.git`, `.env`, backups).
  - Énumération SMB, LDAP, DNS.

#### **Phase 3 — Exploitation**
- **API** : `POST /api/exploit/launch`
- **Microservice** : `exploit-generator`
- **Technologie** : Metasploit Framework, exploits personnalisés.
- **Sortie** : Sessions ouvertes, shells inverses, preuves d'exploitation.

#### **Phase 4 — Post-exploitation**
- **API** : `POST /api/postex/handle`
- **Microservice** : `postex-handler`
- **Fonctionnalités** :
  - Collecte d'informations système (`uname`, `ifconfig`, `users`).
  - Dumping de credentials (Mimikatz, LSASS).
  - Pivoting vers d'autres réseaux.

#### **Phase 5 — Élévation de privilèges**
- **API** : `POST /api/privesc/attempt`
- **Microservice** : `privesc-service`
- **Outils** : LinPEAS, WinPEAS, exploits kernel.
- **Sortie** : Preuves d'élévation (ex: `root` ou `NT AUTHORITY\SYSTEM`).

#### **Phase 6 — Génération de rapport**
- **API** : `GET /api/report/generate`
- **Microservice** : `report-generator`
- **Format** : PDF structuré avec :
  - Preuves d'exploitation (screenshots, logs).
  - Vulnérabilités identifiées (CVE, CVSS).
  - Recommandations de correction.

---

## Modules d'exploitation

### **1. Exploits Metasploit intégrés**
- **EternalBlue** (MS17-010) pour SMB.
- **Heartbleed** (CVE-2014-0160) pour OpenSSL.
- **Shellshock** (CVE-2014-6271) pour Bash.
- **DirtyCow** (CVE-2016-5195) pour élévation locale.

### **2. Payloads personnalisés**
- Génération de **reverse shells** (Bash, PowerShell, Python).
- **Web shells** PHP/ASPX pour maintien d'accès.
- **RATs légers** pour post-exploitation.

### **3. Outils de post-exploitation**
- **Mimikatz** pour extraction de credentials.
- **BloodHound** pour analyse Active Directory.
- **CrackMapExec** pour mouvements latéraux.

---

## API & Dashboard

### **Endpoints principaux**

| Méthode | Endpoint | Description |
|---------|----------|-------------|
| `GET` | `/api/lab/targets` | Liste des cibles disponibles |
| `POST` | `/api/scan/network` | Scan réseau (Nmap) |
| `POST` | `/api/enum/advanced` | Énumération avancée |
| `POST` | `/api/exploit/launch` | Lancement d'un exploit |
| `POST` | `/api/postex/handle` | Post-exploitation |
| `POST` | `/api/privesc/attempt` | Élévation de privilèges |
| `GET` | `/api/report/generate` | Génération de rapport PDF |
| `GET` | `/api/authorizations` | Gestion des autorisations |

### **Dashboard React**

- **Thème** : Interface sombre inspirée des SOC (bleu/vert foncé).
- **Onglets** :
  - **Dashboard** : Vue d'ensemble des campagnes.
  - **Exploitation** : Lancement d'exploits et gestion des sessions.
  - **Post-Exploitation** : Collecte de données et mouvements latéraux.
  - **Rapports** : Génération et téléchargement de rapports.
  - **Autorisations** : Gestion des scopes et signatures.
- **Authentification** : JWT avec validation des autorisations.

---

## Sécurité & éthique

### **Périmètre autorisé (Scope Guard)**

Chaque microservice vérifie que la cible est dans le **périmètre autorisé** avant toute action :

```python
AUTHORIZED_NETWORKS = [
    "127.0.0.0/8", "192.168.0.0/16",
    "10.0.0.0/8", "172.16.0.0/12",
]
```

### **Isolation des conteneurs**

- Chaque microservice tourne en **non-root**.
- Réseaux Docker isolés (`mongo_net` est interne).
- Limites strictes de CPU/mémoire.

### **Journalisation et traçabilité**

- **Tous les logs** sont stockés dans MongoDB.
- **Preuves d'exploitation** horodatées et signées.
- **Rapports** générés avec métadonnées (qui, quand, quoi).

### **Éthique et légalité**

- **Utilisation uniquement sur des cibles autorisées**.
- **Interdit** pour des attaques non éthiques ou illégales.
- **Respect des RGPD** et lois locales sur la cybersécurité.

---

## Développement

### **Structure du projet**

```
├── backend/
│   └── microservices/
│       ├── gateway/              # API Gateway (FastAPI)
│       ├── dashboard-service/    # Dashboard + MongoDB
│       ├── network-scanner/      # Scan réseau (Nmap)
│       ├── enum-service/         # Énumération avancée
│       ├── exploit-generator/    # Génération d'exploits
│       ├── postex-handler/       # Post-exploitation
│       ├── privesc-service/      # Élévation de privilèges
│       ├── report-generator/     # Génération de rapports
│       └── c2-service/           # Command & Control (simulé)
├── frontend/
│   └── src/
│       ├── components/
│       │   ├── CampaignView.jsx    # Vue campagne complète
│       │   ├── ExploitView.jsx    # Lancement d'exploits
│       │   ├── PostExView.jsx     # Post-exploitation
│       │   └── ReportView.jsx     # Génération de rapports
│       └── shared.js             # Configuration API
├── lab-environments/
│   ├── linux-target/             # Machine Linux vulnérable
│   └── windows-target/           # Machine Windows vulnérable
├── docker-compose.yml            # Orchestration
└── .env.example                  # Variables d'environnement
```

### **Commandes utiles**

```bash
# Rebuild un service spécifique
docker-compose build exploit-generator
docker-compose up -d exploit-generator

# Voir les logs d'un service
docker-compose logs -f postex-handler

# Lancer un scan réseau
curl -X POST "http://localhost:8000/api/scan/network" -H "Content-Type: application/json" -d '{"target":"192.168.1.100","ports":"1-1000"}'

# Lancer un exploit Metasploit
curl -X POST "http://localhost:8000/api/exploit/launch" -H "Content-Type: application/json" -d '{"target":"192.168.1.100","exploit":"eternalblue","payload":"windows/x64/meterpreter/reverse_tcp"}'
```

### **Ajouter un exploit personnalisé**

1. Créer un nouveau module dans `backend/microservices/exploit-generator/exploits/`.
2. Définir la classe Python pour l'exploit (héritant de `BaseExploit`).
3. Ajouter l'entrée dans le registre `EXPLOITS_REGISTRY`.
4. Rebuild :
   ```bash
   docker-compose build exploit-generator
   docker-compose up -d exploit-generator
   ```
