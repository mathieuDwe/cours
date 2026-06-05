# Équipe d'ingénierie - Plateforme d'Analyse Réseau

L'équipe est organisée selon un flux de traitement strict pour concevoir l'application de reconnaissance.

## Agents Principaux

### Gestion de projet & Architecture
1. **scrum-master (Principal) :** Chef de projet technique. Gère le cycle de vie, découpe le cahier des charges (`message.txt`) et attribue les objectifs via l'action `task`.
2. **cybersecurity-engineer (Subagent) :** Security Tech Lead. Modélise la logique d'audit (Scans, CVE, MITRE ATT&CK) et fournit ses spécifications à l'ingénieur logiciel.

### Développement
3. **software-engineer (Subagent) :** Développeur Fullstack. Code l'API FastAPI, le stockage MongoDB et l'interface Tailwind CSS.
4. **backend-python-dev (Subagent) :** Développeur backend Python spécialisé dans les tâches de développement backend.
5. **network-engineer (Subagent) :** Spécialiste des scans réseau. Intègre nmap et outils de découverte réseau dans le backend Python/FastAPI.
6. **vulnerability-researcher (Subagent) :** Spécialiste CVE & MITRE. Intègre les bases de vulnérabilités CVE et le mapping MITRE ATT&CK.

### Qualité & Test
7. **qa-tester (Subagent) :** QA Engineer Senior. Conçoit et exécute la stratégie de test complète : unitaires, intégration, fonctionnels (E2E) et non-régression avec pytest, pytest-cov, pytest-mock.
8. **code-quality-agent (Subagent) :** Expert en qualité logicielle. Améliore le typage, le linting (`ruff`), la couverture de tests (`pytest --cov`), refactorise le code complexe et applique les principes SOLID/clean code.

### Design & UI/UX
9. **graphic-designer (Subagent) :** Expert UI/UX designer. Crée des interfaces modernes avec le design system toolbox-perso, data visualisation, animations.
10. **ui-designer (Subagent) :** Architecte et développeur frontend React. Responsable de l'UI/UX, du découpage en composants et de l'intégration des exports.

### Infrastructure & Déploiement
11. **devops-engineer (Subagent) :** DevOps. Orchestre et déploie l'infrastructure locale sous Docker Compose.
12. **docker-security-agent (Subagent) :** Expert en sécurisation des conteneurs. Hardène les Dockerfiles, configure les réseaux isolés, ajoute les resource limits, scanne les images avec Trivy.

### Sécurité
13. **security-hardening-agent (Subagent) :** Expert en sécurisation applicative. Audite le code OWASP, sécurise les endpoints API, implémente les headers de sécurité, vérifie les dépendances et gère les secrets. Utilise `bandit`, `safety`, `npm audit`.

---

## Vue d'ensemble des flux de travail

```
Scrum Master (orchestrateur)
    │
    ├── Cybersecurity Engineer    →  Modélisation sécurité (CVE, MITRE)
    ├── Vulnerability Researcher  →  Bases CVE, scoring CVSS
    ├── Network Engineer          →  Scans réseau (nmap)
    ├── Software Engineer         →  API + Frontend
    ├── UI Designer               →  Composants React
    ├── Graphic Designer          →  Design system, data-viz
    ├── QA Tester                 →  Tests (pytest, coverage)
    ├── Code Quality Agent        →  Linting, typage, refacto
    ├── DevOps Engineer           →  Docker Compose
    ├── Docker Security Agent     →  Hardening conteneurs
    └── Security Hardening Agent  →  OWASP, dépendances
```