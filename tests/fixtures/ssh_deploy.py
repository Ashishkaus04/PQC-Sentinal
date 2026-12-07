"""Deploy tool on paramiko: the SSH handshake and key handling all happen inside
the library, so the call into paramiko is the usage (fix = upgrade paramiko)."""

import paramiko


def make_host_key(path: str) -> None:
    key = paramiko.RSAKey.generate(3072)
    key.write_private_key_file(path)


def run_remote(host: str, user: str, key_path: str, command: str) -> str:
    pkey = paramiko.PKey.from_path(key_path)
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(host, username=user, pkey=pkey)
    _, stdout, _ = client.exec_command(command)
    return stdout.read().decode()
