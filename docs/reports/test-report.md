# Rapport de tests — Network Lab Analyzer

Généré le : `2026-06-03T13:57:57+02:00`

## Synthèse

- Vérifications exécutées : **4**
- Vérifications réussies : **4**
- Vérifications échouées : **0**
- Bugs / risques recensés : **5**
- Bugs corrigés : **4**
- Bugs bloqués par l'environnement : **1**

## Résultat des vérifications

| Test | Statut | Résumé | Commande |
| --- | --- | --- | --- |
| pytest | OK | 14 tests passés | `.venv/bin/pytest backend/tests` |
| ruff | OK | Aucune erreur Ruff | `.venv/bin/ruff check backend/app backend/tests` |
| frontend build | OK | Build frontend réussi | `npm run build` |
| docker-compose config | OK | Configuration Docker Compose valide | `docker-compose config` |

## Bugs recensés et actions de résolution

| # | Bug / risque | Sévérité | Statut | Preuve | Résolution effectuée |
| --- | --- | --- | --- | --- | --- |
| 1 | Commande Docker incohérente avec l'environnement local | Moyenne | Corrigé | La machine expose `docker-compose` mais pas `docker compose`. | README uniformisé avec `docker-compose` et validation `docker-compose config` ajoutée. |
| 2 | Tests négatifs API insuffisants | Moyenne | Corrigé | Les cas scope inconnu, campagne inconnue et payload invalide n'étaient pas couverts. | Ajout de tests `404` et `422` dans `backend/tests/test_api_campaigns.py`. |
| 3 | Absence de smoke test applicatif post-déploiement | Moyenne | Corrigé | Aucun script ne vérifiait rapidement API + frontend après démarrage. | Ajout de `scripts/smoke-test.sh` pour `/health`, `/api/config/safety` et frontend. |
| 4 | Build Docker non exécutable dans l'environnement actuel | Haute | Bloqué environnement | Erreur connue : permission denied sur `/var/run/docker.sock`. | Blocage documenté. Correction machine recommandée : ajouter l'utilisateur au groupe Docker puis relancer la session. |
| 5 | Générateur de rapport lançait pytest sans PYTHONPATH | Moyenne | Corrigé | Premier rapport indiquait `ModuleNotFoundError: No module named 'app'` pendant la collecte pytest. | Le générateur injecte maintenant `PYTHONPATH=backend` pour pytest et ruff. |

## Détail des sorties de commandes

### pytest

Commande : `.venv/bin/pytest backend/tests`

```text
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-8.3.4, pluggy-1.6.0
rootdir: /home/mathieu/Documents/cours/red_Team/Lab
plugins: anyio-4.13.0
collected 14 items

backend/tests/test_api.py ..                                             [ 14%]
backend/tests/test_api_campaigns.py .......                              [ 64%]
backend/tests/test_models.py ..                                          [ 78%]
backend/tests/test_scope_guard.py ...                                    [100%]

============================== 14 passed in 0.32s ==============================
```

### ruff

Commande : `.venv/bin/ruff check backend/app backend/tests`

```text
All checks passed!
```

### frontend build

Commande : `npm run build`

```text
> build
> vite build

vite v8.0.16 building client environment for production...
[2K
transforming...✓ 1739 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                   0.16 kB │ gzip:  0.14 kB
dist/assets/index-BGqKW518.css    0.65 kB │ gzip:  0.43 kB
dist/assets/index-BwagBvSO.js   194.89 kB │ gzip: 62.10 kB

✓ built in 330ms
```

### docker-compose config

Commande : `docker-compose config`

```text
name: lab
services:
  backend:
    build:
      context: /home/mathieu/Documents/cours/red_Team/Lab/backend
      dockerfile: Dockerfile
    container_name: network_lab_backend
    depends_on:
      mongo:
        condition: service_healthy
        required: true
    environment:
      APP_ENV: development
      AUTH_TEST_DELAY_MS: "1000"
      AUTH_TEST_MAX_ATTEMPTS: "3"
      AUTHORIZED_TARGET_RANGES: 127.0.0.0/8,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12
      ENABLE_PHASE2_AUTH_TESTS: "false"
      MAX_CONCURRENT_SCANS: "5"
      MAX_PORTS_PER_HOST: "100"
      MONGO_URI: mongodb://admin:change_me@mongo:27017/network_lab?authSource=admin
      SCAN_TIMEOUT_SECONDS: "5"
    healthcheck:
      test:
        - CMD
        - curl
        - -f
        - http://localhost:8000/health
      timeout: 5s
      interval: 10s
      retries: 5
      start_period: 20s
    networks:
      default: null
    ports:
      - mode: ingress
        target: 8000
        published: "8000"
        protocol: tcp
  frontend:
    build:
      context: /home/mathieu/Documents/cours/red_Team/Lab/frontend
      dockerfile: Dockerfile
    container_name: network_lab_frontend
    depends_on:
      backend:
        condition: service_healthy
        required: true
    environment:
      VITE_API_URL: http://localhost:8000
    healthcheck:
      test:
        - CMD
        - wget
        - --spider
        - -q
        - http://localhost:3000
      timeout: 5s
      interval: 10s
      retries: 5
      start_period: 20s
    networks:
      default: null
    ports:
      - mode: ingress
        target: 3000
        published: "3000"
        protocol: tcp
  mongo:
    container_name: network_lab_mongo
    environment:
      MONGO_INITDB_DATABASE: network_lab
      MONGO_INITDB_ROOT_PASSWORD: change_me
      MONGO_INITDB_ROOT_USERNAME: admin
    healthcheck:
      test:
        - CMD
        - mongosh
        - --quiet
        - -u
        - admin
        - -p
        - change_me
        - --authenticationDatabase
        - admin
        - --eval
        - db.adminCommand('ping').ok
      timeout: 5s
      interval: 10s
      retries: 5
      start_period: 20s
    image: mongo:7
    networks:
      default: null
    ports:
      - mode: ingress
        target: 27017
        published: "27017"
        protocol: tcp
    restart: unless-stopped
    volumes:
      - type: volume
        source: mongo_data
        target: /data/db
        volume: {}
      - type: bind
        source: /home/mathieu/Documents/cours/red_Team/Lab/mongo/init
        target: /docker-entrypoint-initdb.d
        read_only: true
        bind: {}
networks:
  default:
    name: lab_default
volumes:
  mongo_data:
    name: lab_mongo_data
```
