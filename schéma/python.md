# installation 
```
apt install python3 , ufw 
```
# 1. UFW
```
sudo ufw enable
sudo ufw allow 22/tcp
sudo ufw default deny incoming
sudo ufw allow out to 10.204.2.21 port 445 proto tcp 445
sudo ufw allow to 10.204.2.21 8080/tcp
sudo ufw status verbose
```
# 2. Python
```
nano test.python
```
Code : 
```

```

## Service:
```
sudo nano /etc/systemd/system/test.service
```
Exemple : 
```
[Unit]
Description=Service Python de test
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/test.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```
Activation du service:
```
sudo systemctl enable test.service
sudo systemctl start test.service
sudo systemctl status test.service
```
