# Équipe d'ingénierie - Plateforme d'Analyse Réseau

L'équipe est organisée selon un flux de traitement strict pour concevoir l'application de reconnaissance :

1. **scrum-master (Principal) :** Gère le cycle de vie du projet, découpe le cahier des charges (`message.txt`) et attribue les objectifs via l'action `task`.
2. **cybersecurity-engineer (Subagent) :** Modélise la logique d'audit (Scans, CVE, MITRE ATT&CK) et fournit ses spécifications à l'ingénieur logiciel.
3. **software-engineer (Subagent) :** Code l'API FastAPI, assure le stockage MongoDB et assemble l'interface Tailwind CSS.
4. **qa-tester (Subagent) :** Valide le comportement global de la chaîne de traitement automatisée avec pytest.
5. **devops-engineer (Subagent) :** Orchestre et déploie l'infrastructure locale sous Docker Compose.