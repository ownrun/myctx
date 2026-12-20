#!/bin/sh
# Packer only. Never generate instance secrets or start the stack in the image.
set -eu
cloud-init status --wait
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y ca-certificates curl python3 docker.io docker-compose-v2
systemctl enable docker
install -d -m 0755 /usr/local/share/myctx
cd /usr/local/share/myctx
for file in install.py compose.yaml https.yaml rauthy.yaml; do
    curl -fsSL --retry 3 -o "$file" \
        "https://raw.githubusercontent.com/ownrun/myctx/${MYCTX_REF:?}/examples/integrations/one-click/$file"
done
chmod 755 install.py
ln -s /usr/local/share/myctx/install.py /usr/local/bin/myctx-install
apt-get clean
cloud-init clean --logs --machine-id --seed
rm -f /root/.ssh/authorized_keys /home/ubuntu/.ssh/authorized_keys /etc/ssh/ssh_host_*
