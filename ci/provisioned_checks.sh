#!/usr/bin/env bash
# Verifications apres le playbook complet : conteneurs up, acces etudiant correct,
# et l'attaque ICMP redirect capture bien le secret de la sandbox provisionnee.
set -euo pipefail
FLAG="${FLAG_CAPTURE:-CiIcmpFlagProv}"
FAIL=0
ok(){ echo "  [OK]   $*"; }
ko(){ echo "  [KO]   $*"; FAIL=1; }

echo "Conteneurs"
for name in victim-10.9.0.5 malicious-router-10.9.0.111 host-192.168.60.5 router; do
  [ "$(sudo docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = "true" ] && ok "$name demarre" || ko "$name absent"
done

echo "Compte etudiant : acces Docker present, pas de sudo general"
groups seed | grep -qw docker && ok "seed est dans le groupe docker" || ko "seed n'a pas l'acces docker"
if sudo -l -U seed 2>/dev/null | grep -qE '\(ALL( : ALL)?\) ALL'; then ko "seed a un sudo general"; else ok "seed n'a pas de sudo general"; fi

echo "Attaque ICMP redirect sur l'instance provisionnee (vraie attaque; repli de preuve)"
if DOCKER_CMD="sudo docker" bash provisioning/roles/icmp-lab/files/verify/icmp_verify.sh "$FLAG"; then
  ok "attaque ICMP prouvee sur l'instance provisionnee"
else
  ko "verification de l'attaque ICMP echouee"
fi

echo
[ "$FAIL" -eq 0 ] && echo "Instance provisionnee : tous les controles sont au vert." || echo "Des controles ont echoue."
exit $FAIL
