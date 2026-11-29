#!/usr/bin/env bash
# Contentor DESCARTÁVEL com sshd, utilizador «omx» (palavra-passe «omxpass», sudo sem palavra-passe) para validar o acesso sem agente num Linux real.
# Uso: packaging/ci/ssh_container.sh <imagem> [porta]   (escreve SSH_PORT=<porta> em $GITHUB_ENV, se existir)
set -euo pipefail
IMG="${1:?imagem}"; PORT="${2:-2222}"; NAME="omxtest"
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" -p "$PORT:22" "$IMG" sleep infinity >/dev/null
case "$IMG" in
  fedora*|rockylinux*|almalinux*|centos*)
    docker exec "$NAME" bash -c 'dnf install -y -q openssh-server sudo passwd python3 procps-ng iproute hostname which >/dev/null' ;;
  *)
    docker exec "$NAME" bash -c 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq openssh-server sudo python3 procps iproute2 >/dev/null' ;;
esac
docker exec "$NAME" bash -c '
  set -e
  useradd -m -s /bin/bash omx
  echo "omx:omxpass" | chpasswd
  echo "omx ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/omx && chmod 440 /etc/sudoers.d/omx
  ssh-keygen -A
  mkdir -p /run/sshd
  printf "PasswordAuthentication yes\nPermitRootLogin no\nUsePAM yes\n" >> /etc/ssh/sshd_config
'
docker exec -d "$NAME" /usr/sbin/sshd -D -e
for i in $(seq 1 30); do (echo > "/dev/tcp/127.0.0.1/$PORT") >/dev/null 2>&1 && break; sleep 1; done
echo "sshd pronto em 127.0.0.1:$PORT ($IMG)"
[ -n "${GITHUB_ENV:-}" ] && echo "SSH_PORT=$PORT" >> "$GITHUB_ENV" || true
