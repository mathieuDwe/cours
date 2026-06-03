# Sprint QA 1 — Tests applicatifs et correction des bugs

## Objectif du sprint

Valider le socle applicatif complet : backend FastAPI, frontend Vite/Tailwind, configuration Docker Compose, garde-fous de sécurité et tests automatisés.

## Backlog QA

| ID | Tâche | Statut |
| --- | --- | --- |
| QA1-T1 | Exécuter la suite `pytest` backend | Fait |
| QA1-T2 | Exécuter `ruff` sur le backend et les tests | Fait |
| QA1-T3 | Compiler le frontend avec `npm run build` | Fait |
| QA1-T4 | Valider `docker-compose config` | Fait |
| QA1-T5 | Lancer `docker-compose up --build` si le daemon Docker est accessible | Bloqué — permission Docker daemon |
| QA1-T6 | Corriger les bugs détectés | Fait |

## Critères d'acceptation

- Tous les tests backend passent.
- Aucun problème Ruff bloquant.
- Le frontend compile sans erreur.
- La configuration Docker Compose est valide.
- Les bugs détectés sont corrigés et documentés.

## Bugs détectés et corrections

| Bug / risque | Correction |
| --- | --- |
| Documentation utilisait parfois `docker compose`, indisponible sur la machine où seul `docker-compose` fonctionne. | README uniformisé avec `docker-compose`. |
| Tests négatifs API insuffisants sur campagnes. | Ajout de tests `404` scope inconnu, `404` campagne inconnue et `422` payload invalide. |
| Pas de smoke test applicatif simple après démarrage Docker. | Ajout de `scripts/smoke-test.sh`. |
| Build Docker non exécutable dans l'environnement actuel. | Documenté comme blocage environnement : `permission denied` sur `/var/run/docker.sock`. |

## Résultats QA

- `pytest backend/tests` : OK, 14 tests passés.
- `ruff check backend/app backend/tests` : OK.
- `npm run build` : OK.
- `docker-compose config` : OK.
- `docker-compose build` : bloqué par permissions Docker locales.
