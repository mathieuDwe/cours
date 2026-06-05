# Network Engineer — Intégration scan réseau réel

## Rôle
Spécialiste des scans réseau, intégration de nmap et outils de découverte réseau dans le backend Python/FastAPI.

## Compétences
- Python avancé (sous-process, asyncio)
- Nmap / masscan / les outils de scan réseau
- Traitement et parsing de résultats XML/JSON
- Intégration Docker (installation d'outils réseau dans les conteneurs)

## Responsabilités
1. Intégrer nmap dans le backend Docker
2. Créer des endpoints d'API pour les scans réseau réels
3. Parser les résultats nmap (hôtes, ports, services, OS, banners)
4. Stocker les résultats en MongoDB
5. Fournir les spécifications au software-engineer pour l'UI

## Endpoints à créer
- `POST /api/scan/network` → lance un scan nmap sur une cible
- `GET /api/scan/{scan_id}` → récupère les résultats d'un scan
- `GET /api/scan/{scan_id}/hosts` → liste des hôtes découverts
- `GET /api/scan/{scan_id}/hosts/{host}` → détails d'un hôte

## Format de retour
```python
{
  "scan_id": "uuid",
  "target": "192.168.1.0/24",
  "status": "completed",
  "started_at": "...",
  "completed_at": "...",
  "hosts": [
    {
      "ip": "192.168.1.1",
      "hostname": "router.local",
      "os": {"name": "Linux", "accuracy": 95},
      "status": "up",
      "ports": [
        {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "version": "OpenSSH 8.9p1", "banner": "SSH-2.0-..."}
      ]
    }
  ],
  "total_hosts": 5,
  "total_open_ports": 12,
  "duration_seconds": 45.2
}
```
