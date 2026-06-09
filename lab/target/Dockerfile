# ============================================================
# Lab Target — Multi-service vulnerable target container
# Exposes SSH, FTP, Telnet, HTTP (Basic Auth), Samba,
# and many open TCP ports for scanning.
# Chaque service est indépendant : en ajouter un nouveau
# ne casse pas les autres.
# ============================================================
FROM alpine:3.19

RUN apk add --no-cache \
    bash \
    openssh-server \
    vsftpd \
    busybox-extras \
    apache2 \
    apache2-utils \
    samba \
    samba-common \
    netcat-openbsd \
    python3 \
    shadow \
    curl

# ═══════════════════════════════════════════════════════════
# 1. USERS — comptes à mots de passe faibles pour brute-force
# ═══════════════════════════════════════════════════════════
RUN echo "root:root" | chpasswd \
    && echo "guest:guest" | chpasswd \
    && adduser -D admin && echo "admin:admin" | chpasswd \
    && adduser -D user && echo "user:123456" | chpasswd \
    && adduser -D test && echo "test:password" | chpasswd \
    && adduser -D devops && echo "devops:devops" | chpasswd

# Créer le home des users
RUN mkdir -p /home/admin /home/user /home/test /home/guest /home/devops \
    && chown admin:admin /home/admin \
    && chown user:user /home/user \
    && chown test:test /home/test \
    && chown devops:devops /home/devops \
    && chown guest /home/guest 2>/dev/null; true

# ═══════════════════════════════════════════════════════════
# 2. SSH — accès root et password auth activés
# ═══════════════════════════════════════════════════════════
RUN mkdir -p /var/run/sshd /etc/ssh \
    && ssh-keygen -A 2>/dev/null \
    && echo "PermitRootLogin yes" >> /etc/ssh/sshd_config \
    && echo "PasswordAuthentication yes" >> /etc/ssh/sshd_config \
    && echo "ChallengeResponseAuthentication yes" >> /etc/ssh/sshd_config \
    && echo "UsePAM yes" >> /etc/ssh/sshd_config \
    && echo "Subsystem sftp /usr/lib/ssh/sftp-server" >> /etc/ssh/sshd_config \
    && echo "Banner /etc/ssh/banner.txt" >> /etc/ssh/sshd_config

# Bannière SSH indiquant une version vulnérable (pour CVE matching)
RUN echo "OpenSSH_7.9p1 Ubuntu-10" > /etc/ssh/banner.txt

# ═══════════════════════════════════════════════════════════
# 3. FTP — vsftpd avec accès anonyme + utilisateurs locaux
# ═══════════════════════════════════════════════════════════
RUN mkdir -p /var/run/vsftpd /srv/ftp /var/log/vsftpd \
    && chmod 777 /srv/ftp

COPY vsftpd.conf /etc/vsftpd/vsftpd.conf

# ═══════════════════════════════════════════════════════════
# 4. HTTP — Apache avec zone Basic Auth
# ═══════════════════════════════════════════════════════════
RUN mkdir -p /run/apache2 /var/www/localhost/htdocs/login

# Fichier .htpasswd avec utilisateurs faibles
RUN htpasswd -bc /etc/apache2/.htpasswd admin admin \
    && htpasswd -b /etc/apache2/.htpasswd user password \
    && htpasswd -b /etc/apache2/.htpasswd test 123456

# Page d'accueil
COPY http/index.html /var/www/localhost/htdocs/index.html

# Zone protégée par Basic Auth
RUN mkdir -p /var/www/localhost/htdocs/admin
COPY http/admin/.htaccess /var/www/localhost/htdocs/admin/.htaccess
COPY http/admin/index.html /var/www/localhost/htdocs/admin/index.html

# ═══════════════════════════════════════════════════════════
# 5. SAMBA — pour les modules Metasploit (CVE-2007-2447)
# ═══════════════════════════════════════════════════════════
RUN mkdir -p /var/lib/samba /run/samba /etc/samba
COPY smb.conf /etc/samba/smb.conf

# ═══════════════════════════════════════════════════════════
# 7. PORT LISTENER — ouvre des ports supplémentaires pour
#    le scan réseau (nmap les détecte comme ouverts)
# ═══════════════════════════════════════════════════════════
COPY portlistener.py /portlistener.py

# ═══════════════════════════════════════════════════════════
# 8. STARTUP
# ═══════════════════════════════════════════════════════════
COPY start.sh /start.sh
RUN chmod +x /start.sh

# Ports exposés pour les scanners
# SSH, FTP, HTTP, Samba, SMTP, DNS, POP3, IMAP,
# HTTPS, MSSQL, Oracle, NFS, MySQL, RDP, PostgreSQL, VNC,
# Redis, HTTP-Alt, Webadmin, MongoDB, etc.
EXPOSE 22 21 25 53 80 110 139 143 443 445 993 995 \
       1433 1521 2049 3306 3389 5432 5900 6379 8080 \
       8443 9090 27017 5000 3000 8000 9200 5601 389 \
       636 88 464 161 162

CMD ["/start.sh"]
