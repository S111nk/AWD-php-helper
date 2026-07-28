import paramiko
import os


class SSHClient:
    def __init__(self, host, port, username, password=None, key_path=None):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.key_path = key_path
        self.client = None
        self.sftp = None

    def connect(self):
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        kwargs = dict(hostname=self.host, port=self.port, username=self.username, timeout=10)
        if self.key_path:
            kwargs['key_filename'] = self.key_path
        else:
            kwargs['password'] = self.password
        self.client.connect(**kwargs)
        self.sftp = self.client.open_sftp()

    def exec(self, cmd):
        stdin, stdout, stderr = self.client.exec_command(cmd, timeout=15)
        out = stdout.read().decode(errors='replace')
        err = stderr.read().decode(errors='replace')
        return out, err

    def exec_status(self, cmd, timeout=15):
        """Execute command and return (stdout, stderr, exit_code)."""
        stdin, stdout, stderr = self.client.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode(errors='replace')
        err = stderr.read().decode(errors='replace')
        code = stdout.channel.recv_exit_status()
        return out, err, code

    def upload(self, local_path, remote_path):
        self.sftp.put(local_path, remote_path)

    def write_remote(self, remote_path, content: bytes):
        with self.sftp.open(remote_path, 'wb') as f:
            f.write(content)

    def read_remote(self, remote_path) -> str:
        with self.sftp.open(remote_path, 'r') as f:
            return f.read().decode(errors='replace')

    def list_dir(self, remote_path):
        return self.sftp.listdir(remote_path)

    def close(self):
        try:
            if self.sftp:
                self.sftp.close()
        except Exception:
            pass
        try:
            if self.client:
                self.client.close()
        except Exception:
            pass
