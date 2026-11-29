#!/usr/bin/env python3
# Bot de la VICTIME (10.9.0.5). Attend que le provisioning injecte le secret de la
# sandbox dans /run/icmp-flag, le lit, SUPPRIME le fichier (le secret ne reste donc
# qu'en memoire), puis l'envoie en boucle a 192.168.60.5 sur le port 7070.
#
# Ce trafic part par defaut via le routeur legitime (10.9.0.11). Il ne passe par le
# routeur malveillant (10.9.0.111) qu'apres une attaque ICMP redirect reussie :
# c'est la seule facon pratique de capturer le secret.
import os
import socket
import time

FLAGFILE = "/run/icmp-flag"
DEST_IP = "192.168.60.5"
DEST_PORT = 7070
SRC_PORT = 44444  # port source fixe : le paquet declencheur est ainsi previsible

flag = None
for _ in range(180):
    try:
        if os.path.getsize(FLAGFILE) > 0:
            with open(FLAGFILE, "r", encoding="utf-8") as fh:
                flag = fh.read().strip()
            try:
                os.remove(FLAGFILE)
            except OSError:
                pass
            break
    except OSError:
        pass
    time.sleep(1)

if not flag:
    flag = "LOCALICMPFLAG"

message = ("icmp-mitm-secret:%s\n" % flag).encode("utf-8")

while True:
    conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        conn.bind(("", SRC_PORT))
        conn.settimeout(3)
        conn.connect((DEST_IP, DEST_PORT))
        conn.sendall(message)
        time.sleep(0.3)
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass
    time.sleep(3)
