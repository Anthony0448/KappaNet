"""Disposable protocol services with virtual accounts and redacted outcome logs."""

import json
import threading
import time

import asyncssh
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer

from lab.mixed_http import HTTPService


class Services:
    def __init__(self, ip, folder, user, password, ports=(8000, 2222, 2121)):
        self.ip, self.folder, self.user, self.password, self.ports = (
            ip,
            folder,
            user,
            password,
            ports,
        )
        self.log_lock = threading.Lock()

    def record(self, protocol, peer, success):
        with self.log_lock, (self.folder / "auth.jsonl").open("a") as out:
            out.write(
                json.dumps(
                    {
                        "epoch": time.time(),
                        "protocol": protocol,
                        "peer": peer,
                        "authenticated": success,
                    }
                )
                + "\n"
            )

    async def __aenter__(self):
        owner = self

        class SSH(asyncssh.SSHServer):
            def connection_made(self, conn):
                self.peer = conn.get_extra_info("peername")

            def password_auth_supported(self):
                return True

            def validate_password(self, username, password):
                valid = username == owner.user and password == owner.password
                owner.record("ssh", self.peer, valid)
                return valid

        async def command(process):
            process.stdout.write("KappaNet disposable lab service\n")
            process.exit(0)

        self.http = await HTTPService(
            self.ip, self.ports[0], self.folder, self.user, self.password
        ).start()
        self.ftp = self.ssh = None
        try:
            self.ssh = await asyncssh.create_server(
                SSH,
                self.ip,
                self.ports[1],
                server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
                process_factory=command,
                login_timeout=3,
            )
            authorizer = DummyAuthorizer()
            authorizer.add_user(self.user, self.password, str(self.folder), perm="elr")

            class FTP(FTPHandler):
                def on_login(self, username):
                    owner.record("ftp", [self.remote_ip, self.remote_port], True)

                def on_login_failed(self, username, password):
                    owner.record("ftp", [self.remote_ip, self.remote_port], False)

                def ftp_PORT(self, line):
                    self.respond("502 Data transfers disabled")

                ftp_EPRT = ftp_PASV = ftp_EPSV = ftp_PORT

            FTP.authorizer = authorizer
            FTP.auth_failed_timeout = 0
            FTP.timeout = 3
            self.ftp = FTPServer((self.ip, self.ports[2]), FTP)
            self.ftp.max_cons = 16
            threading.Thread(target=self.ftp.serve_forever, daemon=True).start()
            return self
        except BaseException:
            await self.__aexit__(None, None, None)
            raise

    async def __aexit__(self, *args):
        if self.ftp:
            self.ftp.close_all()
        if self.ssh:
            self.ssh.close()
            await self.ssh.wait_closed()
        await self.http.close()
