# install
```
sudo apt update
sudo apt install samba rsyslog acl
 
sudo adduser --no-create-home --disabled-password --disabled-login svc-backup-elastic
sudo adduser --no-create-home --disabled-password --disabled-login bruno
sudo adduser --no-create-home --disabled-password --disabled-login alexi
set password
sudo smbpasswd -a svc-backup-elastic
sudo smbpasswd -a bruno
sudo smbpasswd -a alexi
 
sudo smbpasswd -e svc-backup-elastic
sudo smbpasswd -e bruno
sudo smbpasswd -e alexi
```
# repertoire
```
sudo groupadd preuves-readers
 
sudo usermod -aG preuves-readers bruno
sudo usermod -aG preuves-readers alexi
 
sudo mkdir -p /srv/preuves
 
sudo chown svc-backup-elastic:preuves-readers /srv/preuves
sudo chmod 2750 /srv/preuves
config /etc/samba/smb.conf
[global]
   workgroup = WORKGROUP
   server role = standalone server
   security = user
 
   # Sécurité SMB
   server min protocol = SMB3
   smb encrypt = required
   map to guest = never
   restrict anonymous = 2
 
   # Réseau
   disable netbios = yes
   smb ports = 445
   hosts allow = 127.0.0.1 10.204.2.20
 
   # Désactivation des imprimantes
   load printers = no
   disable spoolss = yes
 
   # Journalisation Samba
   log file = /var/log/samba/log.%m
   max log size = 1000
   logging = file
 
 
[preuves]
   comment = Depot de preuves forensiques
   path = /srv/preuves
 
   # Visibilité
   browseable = no
   guest ok = no
 
   # Authentification
   valid users = svc-backup-elastic bruno alexi
 
   # Permissions
   read only = yes
   write list = svc-backup-elastic
 
   # Permissions des fichiers
   create mask = 0640
   directory mask = 2750
   force directory mode = 2000
 
   # Modules de protection et audit
   vfs objects = full_audit worm
 
   # WORM : délai de grâce de 5 minutes
   worm:grace_period = 300
 
   # Audit des opérations
   full_audit:prefix = %u|%I|%m|%S
   full_audit:success = connect disconnect create_file openat close pwrite pwrite_send pwrite_recv renameat unlinkat mkdirat
   full_audit:failure = all
   full_audit:facility = local5
   full_audit:priority = notice
```
# log
```
sudo nano /etc/rsyslog.d/30-samba-audit.conf
Ajouter :
local5.*    /var/log/samba/audit.log
Puis :
sudo mkdir -p /var/log/samba
sudo systemctl restart rsyslog
verification
sudo testparm -s
 
sudo systemctl restart smbd
sudo systemctl status smbd
 
sudo tail -f /var/log/samba/audit.log
test WORM
# Vérifier la version de Samba
smbd --version
```
 
# Vérifier les permissions du répertoire
```
ls -ld /srv/preuves
```
# Vérifier les utilisateurs Samba
```
sudo pdbedit -L
```
