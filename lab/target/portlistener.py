#!/usr/bin/env python3
"""
Port Listener — Ouvre des sockets TCP sur un grand nombre de ports
pour que nmap les détecte comme « ouverts » lors des scans réseau.
Chaque port retourne une bannière indiquant un service et une version
(correspondant aux entrées de la base CVE embarquée).

Ajoutez ou retirez des ports dans PORTS pour étendre le lab.
"""
import socket
import threading
import signal
import sys

# ─── Liste des ports à ouvrir ───
# Chaque entrée : (port, bannière)
# Les bannières sont choisies pour correspondre aux versions
# vulnérables de la base CVE (cve_engine.py).
PORTS = [
    # Ports standard — services réels
    (25,    "220 lab-target ESMTP Postfix (Ubuntu)"),
    (53,    "DNS server ready"),
    (110,   "+OK POP3 server ready"),
    (139,   "NetBIOS Session Service"),
    (443,   "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)"),
    (993,   "+OK IMAP4rev1 server ready"),
    (995,   "+OK POP3S server ready"),
    (1433,  "MSSQL Server 2019"),
    (1521,  "Oracle Database 11g Express Edition"),
    (2049,  "NFS server ready"),
    (3306,  "MySQL 8.0.35"),
    (3389,  "RDP Server"),
    (5432,  "PostgreSQL 15.4"),
    (5900,  "RFB 003.008"),
    (6379,  "Redis 7.0"),
    (8080,  "HTTP/1.1 200 OK\r\nServer: Apache Tomcat/8.5.100"),
    (8443,  "HTTP/1.1 200 OK\r\nServer: nginx/1.20.0"),
    (9090,  "HTTP/1.1 200 OK\r\nServer: Jetty/9.4"),
    (27017, "MongoDB 7.0"),
    (5000,  "HTTP/1.1 200 OK\r\nServer: Flask"),
    (3000,  "HTTP/1.1 200 OK\r\nServer: Node.js"),
    (8000,  "HTTP/1.1 200 OK\r\nServer: SimpleHTTP"),
    (9200,  "Elasticsearch 8.11"),
    (5601,  "HTTP/1.1 200 OK\r\nServer: Kibana"),
    (389,   "LDAP server ready"),
    (636,   "LDAPS server ready"),
    (88,    "Kerberos server"),
    (464,   "Kerberos kpasswd"),
    (161,   "SNMP listener"),
    (162,   "SNMP trap listener"),
]

def handle_client(conn, addr, banner):
    """Gère une connexion : envoie une bannière puis ferme (ou laisse ouvert)."""
    try:
        conn.sendall(banner.encode() if isinstance(banner, str) else banner)
        # Lire jusqu'à 1Ko puis fermer
        conn.settimeout(5)
        try:
            conn.recv(1024)
        except socket.timeout:
            pass
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def listen_port(port, banner):
    """Ouvre un socket en écoute sur le port donné."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", port))
        sock.listen(128)
        sock.settimeout(1.0)  # Timeout pour permettre l'arrêt
        print(f"  ✓ Port {port} ouvert")
        while not shutdown_flag:
            try:
                conn, addr = sock.accept()
                t = threading.Thread(target=handle_client, args=(conn, addr, banner), daemon=True)
                t.start()
            except socket.timeout:
                continue
            except OSError:
                break
    except Exception as e:
        print(f"  ✗ Port {port}: {e}")


shutdown_flag = False

def signal_handler(sig, frame):
    global shutdown_flag
    print("\nArrêt du port listener...")
    shutdown_flag = True
    sys.exit(0)

signal.signal(signal.SIGINT, signal_handler)
signal.signal(signal.SIGTERM, signal_handler)

if __name__ == "__main__":
    print(f"Démarrage de {len(PORTS)} ports d'écoute...")
    threads = []
    for port, banner in PORTS:
        t = threading.Thread(target=listen_port, args=(port, banner), daemon=True)
        t.start()
        threads.append(t)

    print(f"{len(PORTS)} threads d'écoute lancés. Attente des connexions...")
    for t in threads:
        t.join()
