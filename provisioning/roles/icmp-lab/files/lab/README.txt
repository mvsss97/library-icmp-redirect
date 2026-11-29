SEED ICMP Redirect Attack Lab - CyberRangeCZ
============================================

Vous etes sur la VM. Les six machines du TP sont des conteneurs Docker :

  victim-10.9.0.5              victime (accepte les redirections ICMP)
  attacker-10.9.0.105          attaquant (scapy)
  malicious-router-10.9.0.111  routeur malveillant (scapy, ip_forward=1)
  router                       routeur legitime (10.9.0.11 / 192.168.60.11)
  host-192.168.60.5            destination (serveur)
  host-192.168.60.6            autre hote du reseau 192.168.60.0/24

Ouvrir un shell sur une machine
-------------------------------
  docker ps
  docker exec -it malicious-router-10.9.0.111 bash
  docker exec -it attacker-10.9.0.105 bash
  docker exec -it victim-10.9.0.5 bash

Etat initial (sur la victime)
-----------------------------
  ip route                      # 192.168.60.0/24 via 10.9.0.11 (routeur legitime)
  ip route show cache           # vide au depart

Tache 1 : attaque ICMP redirect (depuis l'attaquant OU le routeur malveillant)
------------------------------------------------------------------------------
  Forgez avec scapy un paquet ICMP redirect usurpant le routeur legitime 10.9.0.11,
  disant a la victime d'utiliser 10.9.0.111 pour joindre 192.168.60.5.
  Astuce : la victime n'accepte la redirection que si elle a recemment envoye un
  paquet vers 192.168.60.5 (un bot le fait en continu, voir plus bas).
  Verifiez sur la victime :  ip route show cache   (192.168.60.5 via 10.9.0.111)
  Ecrivez vos scripts dans /volumes (partage VM <-> attaquant / routeur malveillant).

Tache 2 : MITM (sniff-and-spoof sur le routeur malveillant)
-----------------------------------------------------------
  Apres la redirection, le trafic victime -> 192.168.60.5 passe par 10.9.0.111.
  Capturez-le (tcpdump/scapy) sur le routeur malveillant.

Flag (capture du secret victime -> 192.168.60.5)
------------------------------------------------
  Un bot sur la victime envoie en continu un secret a 192.168.60.5 sur TCP 7070.
  Reussissez la redirection, puis capturez ce trafic SUR LE ROUTEUR MALVEILLANT :
     docker exec -it malicious-router-10.9.0.111 bash
     tcpdump -i eth0 -nA 'tcp port 7070 and src host 10.9.0.5'
  Le secret a la forme  icmp-mitm-secret:XXXXXXXX  -- soumettez la partie XXXX.
  Chaque etudiant a son propre secret.
