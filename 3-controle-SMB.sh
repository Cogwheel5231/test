#!/bin/bash
# Controle du depot de preuves, a lancer sur la VM SMB

PROD=/srv/preuves/prod
TEST=CONTROLE-WORM/temoin.txt
ERREURS=0
ok() { echo "OK     $1"; }
ko() { echo "ECHEC  $1"; ERREURS=$((ERREURS + 1)); }
verif() { if [ "$2" = "$3" ]; then ok "$1"; else ko "$1 (trouve : ${2:-rien}, attendu : $3)"; fi; }

echo "Controle du $(date -u +%Y-%m-%dT%H:%M:%SZ) sur $(hostname)"

# Heure et services
verif "heure synchronisee (NTP)" "$(timedatectl show -p NTPSynchronized --value)" yes
verif "service Samba" "$(systemctl is-active smbd)" active
verif "service rsyslog" "$(systemctl is-active rsyslog)" active
verif "pare-feu" "$(sudo ufw status | head -1 | grep -c ' active\|: active')" 1

# Configuration
verif "chiffrement SMB" "$(sudo testparm -sv 2>/dev/null | sed -n 's/.*server smb encrypt = //p' | head -1)" required
verif "module WORM" "$(sudo testparm -s 2>/dev/null | grep -c 'vfs objects = full_audit worm')" 1
if sudo test -s /var/log/samba/audit.log; then ok "journal d'audit present"; else ko "journal d'audit vide ou absent"; fi

# Empreintes de toutes les preuves
TOTAL=0
MAUVAIS=0
while IFS= read -r -d '' f; do
    TOTAL=$((TOTAL + 1))
    # Nouveau rangement : le .sha256 est dans integrite/sha256, le chemin part du dossier de l'execution
    case "$f" in
        */integrite/sha256/*) BASE=${f%/integrite/sha256/*} ;;
        */integrite/*) BASE=${f%/integrite/*} ;;
        *) BASE=$(dirname "$f") ;;
    esac
    if ! sudo sh -c 'cd "$1" && sha256sum --status -c "$2"' _ "$BASE" "$f"; then
        MAUVAIS=$((MAUVAIS + 1))
        echo "       empreinte differente : $f"
    fi
done < <(sudo find "$PROD" -name '*.sha256' -print0)
verif "empreintes SHA-256 ($TOTAL preuves)" "$MAUVAIS" 0

# WORM : un fichier temoin, jamais une vraie preuve
read -rsp "Mot de passe Samba de svc-backup-elastic : " MDP
echo
CRED=$(mktemp)
trap 'rm -f "$CRED" "$CRED.txt"' EXIT
printf 'username = svc-backup-elastic\npassword = %s\n' "$MDP" > "$CRED"
unset MDP
smb() { smbclient //127.0.0.1/preuves -A "$CRED" -c "$1" 2>&1; }

if ! sudo test -f "$PROD/$TEST"; then
    echo temoin > "$CRED.txt"
    smb "mkdir prod/CONTROLE-WORM; put $CRED.txt prod/$TEST" > /dev/null
    if sudo test -f "$PROD/$TEST"; then
        echo "ATTENTE fichier temoin depose, relancer ce script dans 6 minutes pour tester le WORM"
    else
        ko "depot du fichier temoin"
    fi
elif [ -z "$(sudo find "$PROD/$TEST" -cmin +5)" ]; then
    echo "ATTENTE fichier temoin trop recent, relancer ce script dans quelques minutes"
else
    if smb "del prod/$TEST" | grep -q ACCESS_DENIED && sudo test -f "$PROD/$TEST"; then
        ok "WORM : suppression refusee"
    else
        ko "WORM : suppression acceptee"
    fi
fi

echo
if [ "$ERREURS" -eq 0 ]; then echo "Aucun echec"; else echo "$ERREURS echec(s)"; fi
exit "$ERREURS"
