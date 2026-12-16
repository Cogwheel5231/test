#!/bin/bash
set -e

sudo apt update
sudo apt install -y samba smbclient rsyslog ufw

if [ "$(timedatectl show -p NTP --value)" != yes ]; then
    sudo apt install -y systemd-timesyncd
    sudo timedatectl set-ntp true
fi

sudo groupadd -f preuves-readers
for u in svc-backup-elastic bruno alexi; do
    id "$u" || sudo useradd --no-create-home --shell /usr/sbin/nologin "$u"
    sudo pdbedit -u "$u" || { echo "Mot de passe pour $u"; sudo smbpasswd -a "$u"; }
done
sudo usermod -aG preuves-readers bruno
sudo usermod -aG preuves-readers alexi

sudo mkdir -p /srv/preuves/prod
sudo chown svc-backup-elastic:preuves-readers /srv/preuves /srv/preuves/prod
sudo chmod 2750 /srv/preuves /srv/preuves/prod

[ -f /etc/samba/smb.conf.orig ] || sudo cp /etc/samba/smb.conf /etc/samba/smb.conf.orig
sudo tee /etc/samba/smb.conf > /dev/null <<'EOF'
[global]
   server role = standalone server
   server min protocol = SMB3
   server smb encrypt = required
   map to guest = never
   restrict anonymous = 2
   disable netbios = yes
   smb ports = 445
   hosts allow = 127.0.0.1 10.204.2.21
   load printers = no
   disable spoolss = yes
   log file = /var/log/samba/log.%m
   max log size = 1000

[preuves]
   path = /srv/preuves
   browseable = no
   valid users = svc-backup-elastic bruno alexi
   read only = yes
   write list = svc-backup-elastic
   create mask = 0640
   directory mask = 2750

   vfs objects = full_audit worm
   worm:grace_period = 300

   full_audit:prefix = %u|%I|%m|%S
   full_audit:success = connect disconnect create_file renameat unlinkat mkdirat
   full_audit:failure = connect create_file renameat unlinkat mkdirat
   full_audit:facility = local5
   full_audit:priority = notice
EOF

sudo tee /etc/rsyslog.d/30-samba-audit.conf > /dev/null <<'EOF'
local5.*    /var/log/samba/audit.log
& stop
EOF

sudo testparm -s
sudo rsyslogd -N1
sudo systemctl restart rsyslog smbd

sudo ufw default deny incoming
sudo ufw allow 22/tcp
sudo ufw allow from 10.204.2.21 to any port 445 proto tcp
sudo ufw --force enable
sudo ufw status verbose

echo "OK : partage preuves pret"
