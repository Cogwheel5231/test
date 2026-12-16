#!/bin/bash
# Copie la config reelle de cette VM, sans mot de passe ni cle privee
F=~/config-$(hostname).txt
voir() { sudo test -f "$1" && { echo; echo "##### $1"; sudo cat "$1"; }; }
{
    echo "Config de $(hostname), le $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    grep PRETTY_NAME /etc/os-release
    ip -br a
    echo; echo "##### pare-feu"; sudo ufw status verbose
    voir /etc/samba/smb.conf
    voir /etc/rsyslog.d/30-samba-audit.conf
    voir /etc/systemd/system/connecteur-preuves.service
    voir /opt/connecteur-preuves.py
    echo; echo "##### droits"
    sudo ls -ld /srv/preuves /srv/preuves/prod 2>/dev/null
    sudo ls -l /etc/connecteur-preuves 2>/dev/null
    echo; echo "##### services"
    for s in smbd rsyslog connecteur-preuves; do echo "$s : $(systemctl is-active $s)"; done
} > "$F"
echo "OK : $F"
