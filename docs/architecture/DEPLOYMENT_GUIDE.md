# Руководство по развёртыванию SentinelOps в продакшене и на Proxmox

## 1. Подготовка ВМ (OpenTofu + Proxmox VE)
```bash
cd deploy/tofu
tofu init
tofu apply -var="proxmox_api_token=$TF_VAR_pve5_api_token" -var='ssh_public_keys=["ssh-ed25519 ..."]'
```
По умолчанию создаётся ВМ `sentinel-01` (VMID `9108`, 2 vCPU, 4 GB RAM, 24 GB диск, IP `192.168.77.248/24`, VLAN `777`) из шаблона `6993`.

## 2. Провижининг целевых серверов (`sentinel-ro`)
```bash
ansible-playbook deploy/ansible/provision_sentinel_ro.yml -i inventory.ini \
  -e "sentinel_ro_ssh_public_key='$(cat ~/.ssh/sentinel_ro_ed25519.pub)'"
```

## 3. Провижининг Read-Only RBAC в Kubernetes
```bash
kubectl apply -f deploy/k8s/sentinel-ro-rbac.yaml
kubectl -n sentinelops create token sentinel-ro --duration=720h > secrets/sentinel-ro.token
```

## 4. Запуск лёгкого контейнера Docker Compose
```bash
cp .env.example .env
docker compose up -d --build
```
Веб-консоль доступна на `:8088`, экспортер Prometheus — на `/metrics`.
