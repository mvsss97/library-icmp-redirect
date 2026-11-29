#!/usr/bin/env bash
# Contrôles statiques : Python, docker-compose, YAML/JSON, syntaxe Ansible.
set -euo pipefail

LAB=provisioning/roles/icmp-lab/files/Labsetup

echo "Syntaxe Python (bot victime, puits, script de capture)"
python3 -m py_compile "$LAB/scripts/victim_client.py" "$LAB/scripts/sink.py" \
        provisioning/roles/icmp-lab/files/verify/icmp_capture.py
echo "  [OK]   scripts Python valides"

echo "docker-compose"
docker compose -f "$LAB/docker-compose.yml" config --quiet
echo "  [OK]   docker-compose.yml : valide"

echo "YAML / JSON"
python3 - <<'PY'
import glob, json, sys
import yaml
bad = 0
for f in glob.glob("**/*.yml", recursive=True) + glob.glob("**/*.yaml", recursive=True):
    try:
        list(yaml.safe_load_all(open(f, encoding="utf-8")))
    except Exception as e:
        bad += 1; print("  YAML KO:", f, e)
json.load(open("training.json", encoding="utf-8"))
print("  [OK]   YAML valides, training.json valide" if not bad else "  des YAML sont invalides")
sys.exit(1 if bad else 0)
PY

echo "Ansible"
( cd provisioning && ansible-galaxy install -r requirements.yml -p roles > /dev/null \
  && ansible-playbook playbook.yml -i ../ci/inventory.yml --syntax-check > /dev/null )
echo "  [OK]   playbook.yml : syntaxe Ansible valide"
