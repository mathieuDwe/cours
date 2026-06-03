# Sprint 1 — Initialisation Docker et socle sécurisé

## Objectif du sprint

Mettre en place un socle exécutable via Docker Compose pour l'application de découverte et d'analyse réseau : backend FastAPI, MongoDB, frontend Tailwind CSS et premiers garde-fous de sécurité.

## Périmètre fonctionnel

- Initialisation de l'architecture projet.
- Conteneurisation backend, frontend et MongoDB.
- API de santé et configuration de sécurité.
- Gestion initiale des périmètres autorisés.
- Création et démarrage simulé de campagnes en `dry_run`.
- Journalisation initiale des actions d'audit.

## Backlog Sprint 1

| ID | User story | Priorité | Statut |
| --- | --- | --- | --- |
| S1-US1 | En tant qu'analyste, je veux démarrer l'application avec Docker Compose afin d'avoir un environnement local reproductible. | Haute | Fait |
| S1-US2 | En tant qu'analyste, je veux consulter `/health` et `/api/config/safety` afin de vérifier que le backend est opérationnel et sécurisé. | Haute | Fait |
| S1-US3 | En tant qu'administrateur, je veux déclarer des périmètres autorisés afin d'empêcher les campagnes hors scope. | Haute | Fait |
| S1-US4 | En tant qu'analyste, je veux créer une campagne en mode `dry_run` afin de valider le workflow sans scan actif. | Haute | Fait |
| S1-US5 | En tant que responsable sécurité, je veux que la Phase 2 soit désactivée par défaut afin d'éviter tout test d'authentification non validé. | Haute | Fait |
| S1-US6 | En tant que QA, je veux exécuter `pytest`, `ruff` et les validations Docker afin de vérifier le socle. | Haute | Partiel — Docker daemon non accessible |

## Definition of Done

- `docker-compose config` valide la configuration.
- Le backend expose `/health` et Swagger `/docs`.
- Le frontend démarre et consomme `/api/config/safety`.
- MongoDB dispose des collections initiales.
- Les campagnes refusent les cibles hors périmètre.
- La Phase 2 reste désactivée par défaut.
- Les tests backend passent.
- Ruff ne signale pas d'erreur bloquante.

## Commandes de validation

```bash
docker-compose config
docker-compose build
docker-compose up -d
curl http://localhost:8000/health
curl http://localhost:8000/api/config/safety
docker-compose exec backend pytest
docker-compose exec backend ruff check app tests
docker-compose down
```

## Validation réalisée

- `docker-compose config` : OK.
- Backend local : `pytest backend/tests` : OK, 11 tests passés.
- Backend local : `ruff check backend/app backend/tests` : OK.
- Frontend local : `npm run build` : OK.
- `docker-compose build` : bloqué par l'environnement local, erreur d'accès au socket Docker `permission denied while trying to connect to the docker API at unix:///var/run/docker.sock`.

## Couverture de tests ajoutée

- Santé API : `/health`.
- Configuration de sécurité : `/api/config/safety` et Phase 2 désactivée.
- Création et liste des périmètres autorisés.
- Création d'une campagne autorisée dans le scope.
- Blocage d'une campagne hors périmètre.
- Démarrage d'une campagne `dry_run`.
- Validation des ports côté modèle Pydantic.
- Validation unitaire du `scope_guard` CIDR.

## Prochain sprint proposé

Sprint 2 — Phase 1 Découverte contrôlée : ajout des modèles `Host`, `Service`, résultats de campagne, scanner TCP borné et enrichissement simulé CVE/MITRE.
