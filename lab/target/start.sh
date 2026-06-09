#!/bin/bash
# ============================================================
# start.sh — Point d'entrée du conteneur lab-target
# Démarre tous les services séquentiellement.
# Pour ajouter un service : ajoutez une ligne &>/dev/null &
# avant la fin du script.
# ============================================================
set -e

echo "╔══════════════════════════════════════════════╗"
echo "║        LAB TARGET — Initialisation          ║"
echo "╚══════════════════════════════════════════════╝"

# ─── 1. SSH ───
echo "[+] Démarrage SSH..."
mkdir -p /var/run/sshd
/usr/sbin/sshd -E /var/log/ssh.log
echo "     PID: $(pgrep sshd)"

# ─── 2. FTP ───
echo "[+] Démarrage FTP..."
mkdir -p /var/run/vsftpd /srv/ftp
/usr/sbin/vsftpd /etc/vsftpd/vsftpd.conf &
sleep 0.5
echo "     PID: $(pgrep vsftpd)"

# ─── 3. Apache HTTP ───
echo "[+] Démarrage Apache HTTP..."
httpd -k start 2>/dev/null || /usr/sbin/httpd -k start
sleep 0.5
echo "     PID: $(pgrep httpd)"

# ─── 4. Samba ───
echo "[+] Démarrage Samba..."
mkdir -p /var/log/samba /run/samba /var/lib/samba/private
/usr/sbin/smbd -D
sleep 1
echo "     PID: $(pgrep smbd)"
# Créer les utilisateurs Samba
printf "admin\nadmin\n" | smbpasswd -a -s admin 2>/dev/null || true
printf "123456\n123456\n" | smbpasswd -a -s user 2>/dev/null || true
echo "     Utilisateurs Samba: admin, user"

# ─── 5. Port Listener (ports supplémentaires) ───
echo "[+] Démarrage Port Listener..."
python3 /portlistener.py &
sleep 0.5
echo "     PID: $(pgrep -f portlistener)"

echo "[✓] Tous les services sont opérationnels."
echo ""
echo "  SSH    :22   root/root, admin/admin, user/123456"
echo "  FTP    :21   anonymous, admin/admin"
echo "  HTTP   :80    → /admin/ (Basic Auth: admin/admin)"
echo "  Samba  :445  [shared] [admin]"
echo "  Ports  :25,53,110,139,143,443,993,995,1433,1521,"
echo "          2049,3306,3389,5432,5900,6379,8080,8443,"
echo "          9090,27017,3000,5000,8000,9200,5601 & +"
echo ""

# ─── Garder le conteneur en vie ───
# On utilise tail -f sur /dev/null pour ne pas consommer de CPU
# mais on peut aussi surveiller les logs
tail -f /dev/null
