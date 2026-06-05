# Équipe d'ingénierie - Plateforme d'Analyse Réseau

L'équipe est organisée selon un flux de traitement strict pour concevoir l'application de reconnaissance :

1. **scrum-master (Principal) :** Gère le cycle de vie du projet, découpe le cahier des charges (`message.txt`) et attribue les objectifs via l'action `task`.
2. **cybersecurity-engineer (Subagent) :** Modélise la logique d'audit (Scans, CVE, MITRE ATT&CK) et fournit ses spécifications à l'ingénieur logiciel.
3. **software-engineer (Subagent) :** Code l'API FastAPI, assure le stockage MongoDB et assemble l'interface Tailwind CSS.
4. **qa-tester (Subagent) :** QA Engineer Senior. Conçoit et exécute la stratégie de test complète : tests unitaires, intégration, fonctionnels (E2E) et non-régression avec pytest, pytest-cov, pytest-mock.
5. **devops-engineer (Subagent) :** Orchestre et déploie l'infrastructure locale sous Docker Compose.
6. **graphic-designer (Subagent) :** Expert UI/UX, refonte graphique complète, design system, data visualisation, animations.

## Nouveaux Agents Spécialisés

7. **security-hardening-agent (Subagent) :** Expert en sécurisation applicative. Audite le code OWASP, sécurise les endpoints API, implémente les headers de sécurité, vérifie les dépendances et gère les secrets. Utilise `bandit`, `safety`, `npm audit`.
8. **code-quality-agent (Subagent) :** Expert en qualité logicielle. Améliore le typage, le linting (`ruff`), la couverture de tests (`pytest --cov`), refactorise le code complexe et applique les principes SOLID/clean code.
9. **docker-security-agent (Subagent) :** Expert en sécurisation des conteneurs. Hardène les Dockerfiles (non-root, multi-stage), configure les réseaux isolés, ajoute les resource limits, scanne les images avec Trivy, et gère les secrets Docker.