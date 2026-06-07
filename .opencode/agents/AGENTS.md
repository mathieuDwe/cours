# Équipe d'ingénierie — Plateforme Globale & Microservices OSINT

L'équipe est organisée selon un flux de traitement en microservices pour concevoir une boîte à outils OSINT (Open Source Intelligence) hautement résiliente et directement opérationnelle sur le terrain.

## Agents Principaux

### Gestion de projet & Architecture
1. **scrum-master (Principal) :** Chef de projet technique. Il traduit le besoin fonctionnel en tickets, orchestre le pipeline, valide la DoD et gère les fusions autonomes sur la branche principale.

### Spécialistes Cyber & Collecte de Données (Microservices)
2. **network-engineer (Subagent) :** Expert infrastructure et Scans. Responsable du microservice d'investigation IP, de géolocalisation réelle et de collecte DNS/Whois.
3. **vulnerability-researcher (Subagent) :** Expert Breach Intel. Responsable du microservice d'analyse des fuites de données publiques (Breach & Leaks Lookup).
4. **software-engineer (Subagent) :** Ingénieur Core Backend. Développe l'architecture découplée, le stockage des rapports et le microservice d'analyse des réseaux sociaux.

### Design & Interface Utilisateur
5. **graphic-designer (Subagent) :** Expert UI/UX Cyber. Crée le Design System "Cyber-Analyste / SOC" obligatoirement basé sur un Thème Sombre Profond.
6. **ui-designer (Subagent) :** Développeur Frontend React. Assemble le Dashboard en temps réel et l'espace de gestion des rapports (Visualiser, Télécharger, Supprimer).

### Qualité & Sécurité Terrain (DevSecOps)
7. **qa-tester (Subagent) :** Ingénieur QA. Assure la robustesse des scripts de collecte face au Rate Limiting et aux pannes des sources externes.
8. **code-quality-agent (Subagent) :** Expert Qualité Logicielle. Garantit la modularité et la propreté du code des microservices.
9. **docker-security-agent (Subagent) :** DevOps Container Security. Isole chaque microservice dans son propre conteneur Docker étanche.
10. **security-hardening-agent (Subagent) :** Expert Sécurité Applicative. Sécurise les clés d'API OSINT et empêche la fuite de métadonnées de l'analyste sur le terrain.

---

## Flux de Travail et Découpage des Microservices
