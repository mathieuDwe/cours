# Network Lab Analyzer

Application de découverte et d'analyse réseau pour un cadre de laboratoire ou d'audit explicitement autorisé.

## Stack

- Backend : FastAPI / Python
- Base de données : MongoDB
- Frontend : Vite React + Tailwind CSS
- Déploiement local : Docker Compose

## Démarrage Docker

```bash
cp .env.example .env
docker-compose up --build
```

Services :

- API : http://localhost:8000
- Swagger : http://localhost:8000/docs
- Frontend : http://localhost:3000
- MongoDB : localhost:27017

## Garde-fous de sécurité

- Périmètre autorisé obligatoire via `/api/scopes`.
- Phase 2 désactivée par défaut (`ENABLE_PHASE2_AUTH_TESTS=false`).
- Limites de ports, concurrence et timeout configurables.
- Journalisation des actions dans MongoDB.
- Mode `dry_run` prévu pour valider les campagnes sans scan réel.

## Validation

```bash
docker-compose build
docker-compose up -d
curl http://localhost:8000/health
docker-compose exec backend pytest
docker-compose exec backend ruff check app tests
./scripts/smoke-test.sh
```

## Rapport de tests

Générer un rapport Markdown qui compte les bugs, les énumère et décrit les corrections appliquées :

```bash
python3 scripts/generate-test-report.py
```

Le rapport est créé dans :

```text
docs/reports/test-report.md
```
