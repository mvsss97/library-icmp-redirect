# SEED Lab — ICMP Redirect Attack (CyberRangeCZ)

Adaptation auto-évaluable du [SEED Lab « ICMP Redirect Attack »](https://seedsecuritylabs.org/Labs_20.04/Networking/ICMP_Redirect/)
pour la plateforme CyberRangeCZ.

## Scénario

Une seule VM (`seed`) héberge six conteneurs sur deux réseaux Docker reliés par
un routeur légitime :

| Réseau | Machines |
|-|-|
| `10.9.0.0/24` | victim `…5`, attacker `…105`, **malicious-router** `…111`, Router `…11` |
| `192.168.60.0/24` | HostB1 `…5`, HostB2 `…6`, Router `…11` |

La victime joint `192.168.60.0/24` via le routeur légitime `10.9.0.11`. L'attaque
**ICMP redirect** (usurpant ce routeur) fait croire à la victime qu'elle doit
passer par le **routeur malveillant** `10.9.0.111`, qui intercepte alors le
trafic (MITM).

## Notation

- **QCM** auto-évaluables pour les questions du PDF (Task 1, Q1–Q5) — réponse = lettre.
- **Flag unique par sandbox** : un bot sur la victime envoie en continu un secret
  à `192.168.60.5` (TCP 7070). Ce trafic ne transite par le routeur malveillant
  **qu'après une redirection réussie** ; le secret ne vit qu'en mémoire du bot et
  sur le fil. On le capture sur le routeur malveillant une fois l'attaque menée.

## Déploiement

1. **Sandboxes → Definition** : URL de ce dépôt, branche `main`.
2. **Pool** de taille 1 pour tester, puis *Allocate*.
3. **Trainings → Definition** : importer `training.json`.

> La VM est en flavor `m1.large` (six conteneurs SEED). Les tests d'intégration
> (branche `verification`) montent la pile, injectent un flag, **réalisent la
> redirection ICMP complète et vérifient la capture** sur le routeur malveillant.

## Licence

Contenu pédagogique : CC BY-NC-SA 4.0 (voir `ATTRIBUTION.txt`). Structure
technique : MIT (voir `LICENSES/`).
