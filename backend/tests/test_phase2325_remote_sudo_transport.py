"""Phase 2.3.2.5 security regression suite: Remote Sudo Secret Transport Hardening."""

import asyncio
import json
import os
import shutil
import sys
import time
from unittest.mock import patch

import pytest

from app.core.exec_gate import (
    ExecRequest,
    GateDenied,
    exec_gate,
    validate_exec_request,
)
from app.core.secret_redaction import (
    REDACTED,
    deep_redact,
    redact_all_credentials,
    redact_sudo_commands,
)
from app.core.tenant_context import TenantContext, current_tenant_ctx
from app.db import models
from app.db.session import SessionLocal
from app.nexus import executor as executor_mod
from app.nexus.enterprise.gate import (
    PendingSSHRequest,
    PendingSudoRequest,
    ssh_store,
    sudo_store,
)
from app.services import audit, remote_exec, subprocess_runner


@pytest.fixture(autouse=True)
def _clean_stores():
    for store in (sudo_store, ssh_store):
        store.requests.clear()
        store.pending.clear()
        store.request_user.clear()
    sudo_store.clear_all()
    ssh_store.clear()
    yield
    for store in (sudo_store, ssh_store):
        store.requests.clear()
        store.pending.clear()
        store.request_user.clear()
    sudo_store.clear_all()
    ssh_store.clear()


def _ctx() -> TenantContext:
    return TenantContext(
        user_id=25,
        username="op_2325",
        organization_id="org-2325",
        workspace_id="ws-2325",
        organization_role="analyst",
        workspace_role="operator",
    )


class _FakeStream:
    def __init__(self, data: bytes = b""):
        self._data = data
        self._read = False

    async def read(self, _n: int = 4096) -> bytes:
        if self._read:
            return b""
        self._read = True
        return self._data


class _FakeStdin:
    def __init__(self):
        self.chunks = bytearray()
        self.closed = False

    def write(self, data: bytes) -> None:
        self.chunks.extend(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


class _FakeProc:
    def __init__(self, pid: int = 88888, stdout: bytes = b"ok\n", stderr: bytes = b"", returncode: int = 0):
        self.pid = pid
        self.stdout = _FakeStream(stdout)
        self.stderr = _FakeStream(stderr)
        self.stdin = _FakeStdin()
        self.returncode = returncode

    async def wait(self):
        return self.returncode

    def kill(self):
        self.returncode = -9


class TestRemoteSudoTransportHardening:
    def test_dual_channel_ssh_and_remote_sudo_with_special_chars_and_audit_redaction(self):
        """SSH auth flows via sshpass -d <fd> while remote sudo flows strictly via SSH stdin (sudo -S)."""
        ssh_secret = "SshPass 'Quotes' $ENV ; & < > \\ #%"
        sudo_secret = "SudoPass! 'Spaces' $ROOT ; | < > \\ #%"
        spawned_calls = []

        async def _fake_create_subproc(*args, **kwargs):
            pass_fds = tuple(kwargs.get("pass_fds") or ())
            fd_bytes = os.read(pass_fds[0], 8192) if pass_fds else b""
            proc = _FakeProc(stdout=b"uid=0(root)\n", returncode=0)
            spawned_calls.append({
                "argv": list(args),
                "pass_fds": pass_fds,
                "env": dict(kwargs.get("env") or {}),
                "stdin_param": kwargs.get("stdin"),
                "fd_bytes": fd_bytes,
                "proc": proc,
            })
            return proc

        async def _run():
            ctx = _ctx()
            tok = current_tenant_ctx.set(ctx)
            executor_mod.set_mission_target("10.0.0.5")
            executor_mod.set_mission_id("m-2325-dual")
            try:
                real_exec_gate = exec_gate
                stage = {"n": 0}

                async def _hybrid_gate(req, callback=None, **kwargs):
                    stage["n"] += 1
                    if stage["n"] == 1:
                        # Attempt 1: key SSH hits password prompt
                        return {"output": "alice@10.0.0.5's password:", "stderr": "", "returncode": 255}
                    if stage["n"] == 2:
                        # Attempt 2: sshpass succeeds auth, remote sudo demands password
                        assert req.ssh_password == ssh_secret
                        assert req.sudo_password is None
                        assert ssh_secret not in " ".join(req.argv)
                        return {"output": "sudo: a password is required", "stderr": "", "returncode": 1}
                    # Attempt 3: dual out-of-band retry (sshpass -d + sudo -S stdin)
                    assert req.ssh_password == ssh_secret
                    assert req.sudo_password == sudo_secret
                    assert ssh_secret not in " ".join(req.argv)
                    assert sudo_secret not in " ".join(req.argv)
                    assert "echo " not in req.argv[-1]
                    return await real_exec_gate(req, callback=callback, audit=True, **kwargs)

                async def _fake_req_ssh(host, port, username, reason="", **kwargs):
                    assert kwargs.get("one_time") is True
                    fut = asyncio.get_running_loop().create_future()
                    ssh_store.requests["req_ssh_25"] = PendingSSHRequest(
                        id="req_ssh_25", host=host, port=port, target_username=username,
                        reason=reason, requester_user_id=25, requester_username="op_2325",
                        organization_id="org-2325", workspace_id="ws-2325", mission_id="m-2325-dual",
                        created_at=time.time(), future=fut,
                    )
                    ssh_store.pending["req_ssh_25"] = fut
                    await ssh_store.try_consume_ssh("req_ssh_25", ssh_secret, ctx, mission_id="m-2325-dual")
                    return ssh_store.consume_cached_credentials(
                        host, port, username, "op_2325", "org-2325", "ws-2325", "m-2325-dual"
                    )

                async def _fake_req_sudo(reason, **kwargs):
                    assert kwargs.get("one_time") is True
                    fut = asyncio.get_running_loop().create_future()
                    sudo_store.requests["req_sudo_25"] = PendingSudoRequest(
                        id="req_sudo_25", reason=reason,
                        requester_user_id=25, requester_username="op_2325",
                        organization_id="org-2325", workspace_id="ws-2325", mission_id="m-2325-dual",
                        created_at=time.time(), future=fut,
                    )
                    sudo_store.pending["req_sudo_25"] = fut
                    await sudo_store.try_consume_sudo("req_sudo_25", sudo_secret, ctx, mission_id="m-2325-dual")
                    return sudo_store.consume_cached_password(
                        "op_2325", "org-2325", "ws-2325", "m-2325-dual"
                    )

                closed_fds = []
                real_close = os.close

                def _spy_close(fd):
                    closed_fds.append(fd)
                    return real_close(fd)

                with patch.object(executor_mod, "exec_gate", side_effect=_hybrid_gate), \
                     patch.object(ssh_store, "request_credentials", side_effect=_fake_req_ssh), \
                     patch.object(sudo_store, "request_password", side_effect=_fake_req_sudo), \
                     patch("app.services.subprocess_runner.os.close", side_effect=_spy_close), \
                     patch("app.services.subprocess_runner.asyncio.create_subprocess_exec", side_effect=_fake_create_subproc):
                    res = await executor_mod.shell_exec(
                        "ssh -tt -o StrictHostKeyChecking=no alice@10.0.0.5 'sudo id'",
                        user="op_2325",
                    )

                assert res.return_code == 0
                assert "uid=0(root)" in res.stdout
                assert ssh_secret not in res.command
                assert sudo_secret not in res.command
                assert sudo_secret not in res.stdout
                assert sudo_secret not in res.stderr
                assert ssh_store.host_credentials == {}
                assert sudo_store.cached == {}
                return closed_fds
            finally:
                executor_mod.set_mission_id(None)
                current_tenant_ctx.reset(tok)

        closed_fds = asyncio.run(_run())

        assert len(spawned_calls) == 1
        call = spawned_calls[0]
        # SSH secret strictly via -d <fd>; sudo secret strictly via stdin PIPE
        assert call["argv"][:2] == ["sshpass", "-d"]
        assert len(call["pass_fds"]) == 1
        assert int(call["argv"][2]) == call["pass_fds"][0]
        assert "-tt" not in call["argv"]
        assert call["argv"][-1] == "sudo -S id"
        assert ssh_secret not in " ".join(call["argv"])
        assert sudo_secret not in " ".join(call["argv"])
        assert ssh_secret not in json.dumps(call["env"])
        assert sudo_secret not in json.dumps(call["env"])
        assert call["fd_bytes"] == ssh_secret.encode("utf-8") + b"\n"
        assert bytes(call["proc"].stdin.chunks) == sudo_secret.encode("utf-8") + b"\n"
        assert call["proc"].stdin.closed is True
        assert call["pass_fds"][0] in closed_fds

        db = SessionLocal()
        try:
            for row in db.query(models.AuditLog).all():
                blob = f"{row.action} {row.target} {row.command}"
                assert ssh_secret not in blob
                assert sudo_secret not in blob
        finally:
            db.close()

    def test_remote_sudo_key_auth_ssh_uses_stdin_without_sshpass(self):
        """When SSH uses key authentication, remote sudo uses stdin without sshpass."""
        sudo_secret = "KeyAuthSudoPass!77"
        spawned = []

        async def _fake_subproc(*args, **kwargs):
            proc = _FakeProc(stdout=b"User root may run all commands\n", returncode=0)
            spawned.append({"argv": list(args), "pass_fds": kwargs.get("pass_fds"), "proc": proc})
            return proc

        async def _run():
            ctx = _ctx()
            tok = current_tenant_ctx.set(ctx)
            executor_mod.set_mission_target("10.0.0.5")
            executor_mod.set_mission_id("m-2325-key")
            try:
                real_exec_gate = exec_gate
                first = {"done": False}

                async def _hybrid(req, callback=None, **kwargs):
                    if not first["done"]:
                        first["done"] = True
                        return {"output": "sudo: no tty present and no askpass program specified", "stderr": "", "returncode": 1}
                    return await real_exec_gate(req, callback=callback, audit=True, **kwargs)

                async def _fake_req_sudo(reason, **kwargs):
                    return sudo_secret

                with patch.object(executor_mod, "exec_gate", side_effect=_hybrid), \
                     patch.object(sudo_store, "request_password", side_effect=_fake_req_sudo), \
                     patch("app.services.subprocess_runner.asyncio.create_subprocess_exec", side_effect=_fake_subproc):
                    res = await executor_mod.shell_exec(
                        "ssh -o StrictHostKeyChecking=no ops@10.0.0.5 'sudo -l | head -20'",
                        user="op_2325",
                    )

                assert res.return_code == 0
                assert "User root" in res.stdout
                assert sudo_store.cached == {}
            finally:
                executor_mod.set_mission_id(None)
                current_tenant_ctx.reset(tok)

        asyncio.run(_run())
        assert len(spawned) == 1
        assert spawned[0]["argv"][0] == "ssh"
        assert spawned[0]["pass_fds"] is None
        assert spawned[0]["argv"][-1] == "sudo -S -l | head -20"
        assert sudo_secret not in " ".join(spawned[0]["argv"])
        assert bytes(spawned[0]["proc"].stdin.chunks) == sudo_secret.encode("utf-8") + b"\n"

    def test_legacy_unsafe_embedded_and_inline_sshpass_sudo_forms_rejected(self):
        """Legacy echo/printf/herestring sudo strings and inline `sshpass -p` + sudo fail closed."""
        unsafe_cmds = [
            "ssh -o StrictHostKeyChecking=no root@10.0.0.5 \"echo 'LeakPass1!' | sudo -S id\"",
            "ssh -o StrictHostKeyChecking=no root@10.0.0.5 'printf \"LeakPass2!\\n\" | /usr/bin/sudo -S -l'",
            "ssh -o StrictHostKeyChecking=no root@10.0.0.5 \"sudo -S id <<< 'LeakPass3!'\"",
            "ssh -o StrictHostKeyChecking=no root@10.0.0.5 \"SUDO_ASKPASS=/tmp/p.sh sudo -A id\"",
            "sshpass -p 'LegacySsh1!' ssh -o StrictHostKeyChecking=no root@10.0.0.5 'sudo id'",
            "sshpass --password=LegacySsh2! ssh -o StrictHostKeyChecking=no root@10.0.0.5 'sudo -l'",
        ]

        async def _run():
            executor_mod.set_mission_target("10.0.0.5")
            for cmd in unsafe_cmds:
                with pytest.raises(GateDenied):
                    import shlex
                    validate_exec_request(
                        ExecRequest(argv=shlex.split(cmd), source="planner", user="op_2325", target="10.0.0.5")
                    )
                res = await executor_mod.shell_exec(cmd, user="op_2325")
                assert res.return_code == -2
                assert "LeakPass" not in res.command
                assert "LegacySsh" not in res.command

        asyncio.run(_run())

        # Audit records generated from rejected inputs must never persist plaintext secrets
        with patch.object(audit._db_session, "SessionLocal") as mock_sl:
            from unittest.mock import MagicMock
            fake_db = MagicMock()
            mock_sl.return_value = fake_db
            audit.audit_event("op_2325", "exec:denied", {
                "argv": ["ssh", "root@10.0.0.5", "echo 'AuditLeak99!' | sudo -S id"],
                "target": "10.0.0.5",
                "decision": "deny",
                "error": "Denied echo 'AuditLeak99!' | sudo -S id",
            })
            entry = fake_db.add.call_args[0][0]
            assert "AuditLeak99!" not in entry.command
            assert REDACTED in entry.command

    def test_sudo_password_rejected_for_unrelated_tools_or_unsafe_ssh_shapes(self):
        """`sudo_password` must never reach non-SSH processes, non-sudo SSH commands, or conflicting stdin."""
        bad_requests = [
            ExecRequest(argv=["ls", "/tmp"], source="t", target="10.0.0.5", sudo_password="pw"),
            ExecRequest(argv=["nmap", "10.0.0.5"], source="t", target="10.0.0.5", sudo_password="pw"),
            ExecRequest(argv=["ssh", "-o", "StrictHostKeyChecking=no", "root@10.0.0.5", "cat /etc/passwd"], source="t", target="10.0.0.5", sudo_password="pw"),
            ExecRequest(argv=["ssh", "-o", "StrictHostKeyChecking=no", "root@10.0.0.5", "cat /tmp/foo && sudo id"], source="t", target="10.0.0.5", sudo_password="pw"),
            ExecRequest(argv=["ssh", "-o", "StrictHostKeyChecking=no", "root@10.0.0.5", "sudo id"], source="t", target="10.0.0.5", stdin_input="other\n", sudo_password="pw"),
            ExecRequest(argv=["ssh", "-n", "-o", "StrictHostKeyChecking=no", "root@10.0.0.5", "sudo id"], source="t", target="10.0.0.5", sudo_password="pw"),
            ExecRequest(argv=["ssh", "-tt", "-o", "StrictHostKeyChecking=no", "root@10.0.0.5", "sudo id"], source="t", target="10.0.0.5", sudo_password="pw"),
            ExecRequest(argv=["ssh", "-o", "StrictHostKeyChecking=no", "root@10.0.0.5", "sudo -n id"], source="t", target="10.0.0.5", sudo_password="pw"),
            ExecRequest(argv=["ssh", "-o", "StrictHostKeyChecking=no", "root@10.0.0.5", "sudo id"], source="t", target="10.0.0.5", sudo_password="bad\nline"),
            ExecRequest(argv=["ssh", "-o", "StrictHostKeyChecking=no", "root@10.0.0.5", "sudo id"], source="t", target="10.0.0.5", sudo_password=""),
        ]
        for bad in bad_requests:
            with pytest.raises(GateDenied):
                validate_exec_request(bad)

        # remote_exec defense-in-depth checks
        with pytest.raises(ValueError, match="embedded sudo password"):
            asyncio.run(remote_exec.ssh_exec("10.0.0.5", 22, "root", "SshPw1", "echo pw | sudo -S id", user="t"))
        with pytest.raises(ValueError, match="force_tty=True"):
            asyncio.run(remote_exec.ssh_exec("10.0.0.5", 22, "root", "SshPw1", "sudo id", force_tty=True, user="t", sudo_password="SudoPw1"))

        # Valid remote_exec with separate ssh_password + sudo_password passes cleanly
        seen_gate = []

        async def _mock_gate(req, *, callback=None, **kw):
            seen_gate.append(req)
            return {"output": "ok", "returncode": 0}

        with patch("app.services.remote_exec.exec_gate", side_effect=_mock_gate):
            asyncio.run(remote_exec.ssh_exec("10.0.0.5", 22, "root", "SshPw1", "sudo id", user="t", sudo_password="SudoPw! $1"))
        assert len(seen_gate) == 1
        assert seen_gate[0].ssh_password == "SshPw1"
        assert seen_gate[0].sudo_password == "SudoPw! $1"
        assert "SudoPw" not in " ".join(seen_gate[0].argv)

    def test_failed_sudo_auth_timeout_cancellation_and_replay_cleanup(self):
        """Failed sudo auth, timeout, cancellation, and replayed request IDs all fail cleanly & clear secrets."""
        wrong_sudo = "WrongRemoteSudo!42"

        # 1. Failed remote sudo auth leaves zero cached sudo credentials
        async def _run_failed_auth():
            ctx = _ctx()
            tok = current_tenant_ctx.set(ctx)
            executor_mod.set_mission_target("10.0.0.5")
            executor_mod.set_mission_id("m-sudo-fail")
            try:
                fut = asyncio.get_running_loop().create_future()
                sudo_store.requests["req_fail"] = PendingSudoRequest(
                    id="req_fail", reason="remote sudo",
                    requester_user_id=25, requester_username="op_2325",
                    organization_id="org-2325", workspace_id="ws-2325", mission_id="m-sudo-fail",
                    created_at=time.time(), future=fut,
                )
                sudo_store.pending["req_fail"] = fut
                ok, code, status = await sudo_store.try_consume_sudo("req_fail", wrong_sudo, ctx, mission_id="m-sudo-fail")
                assert (ok, code, status) == (True, None, 200)

                # Replay of same request ID must fail with 404
                ok2, code2, status2 = await sudo_store.try_consume_sudo("req_fail", "Other", ctx, mission_id="m-sudo-fail")
                assert (ok2, code2, status2) == (False, "REQUEST_NOT_FOUND", 404)

                async def _fake_bad_sudo(*args, **kwargs):
                    return _FakeProc(stdout=b"", stderr=b"Sorry, try again.\nsudo: 1 incorrect password attempt\n", returncode=1)

                with patch("app.services.subprocess_runner.asyncio.create_subprocess_exec", side_effect=_fake_bad_sudo), \
                     patch("app.core.exec_gate._request_hitl", return_value=True):
                    res = await executor_mod.shell_exec(
                        "ssh -o StrictHostKeyChecking=no root@10.0.0.5 'sudo id'",
                        user="op_2325",
                    )
                assert res.return_code == 1
                assert wrong_sudo not in res.command
                assert sudo_store.cached == {}
                assert sudo_store.get_cached_password("op_2325", "org-2325", "ws-2325", "m-sudo-fail") is None
            finally:
                executor_mod.set_mission_id(None)
                current_tenant_ctx.reset(tok)

        asyncio.run(_run_failed_auth())

        # 2. Timeout & cancellation during reactive sudo retry clear stores and close pipe FDs
        class _HangStream:
            async def read(self, _n: int = 4096) -> bytes:
                await asyncio.sleep(5)
                return b""

        class _HangProc(_FakeProc):
            def __init__(self):
                super().__init__(pid=77777)
                self.stdout = _HangStream()
                self.stderr = _FakeStream(b"")
                self.returncode = None

            async def wait(self):
                self.returncode = -9
                return -9

        for mode in ("timeout", "cancel"):
            seen_fds = []

            async def _fake_hang(*args, **kwargs):
                seen_fds.extend(kwargs.get("pass_fds") or ())
                return _HangProc()

            async def _run_abort():
                ctx = _ctx()
                tok = current_tenant_ctx.set(ctx)
                executor_mod.set_mission_target("10.0.0.5")
                executor_mod.set_mission_id(f"m-{mode}")
                sudo_store.cached[sudo_store._cache_key("op_2325", "org-2325", "ws-2325", f"m-{mode}")] = (
                    "AbortSudoSecret!", time.monotonic()
                )
                try:
                    with patch("app.services.subprocess_runner.asyncio.create_subprocess_exec", side_effect=_fake_hang), \
                         patch("app.core.exec_gate._request_hitl", return_value=True):
                        coro = executor_mod.shell_exec(
                            "ssh -o StrictHostKeyChecking=no root@10.0.0.5 'sudo id'",
                            timeout=0.05 if mode == "timeout" else 5,
                            user="op_2325",
                        )
                        if mode == "timeout":
                            res = await coro
                            assert res.return_code == -1
                        else:
                            task = asyncio.create_task(coro)
                            await asyncio.sleep(0.02)
                            task.cancel()
                            with pytest.raises(asyncio.CancelledError):
                                await task
                    assert sudo_store.cached == {}
                    assert ssh_store.host_credentials == {}
                finally:
                    executor_mod.set_mission_id(None)
                    current_tenant_ctx.reset(tok)

            asyncio.run(_run_abort())
            for fd in seen_fds:
                with pytest.raises(OSError):
                    os.fstat(fd)

    def test_secret_redaction_covers_sudo_pipe_and_herestring_forms(self):
        samples = [
            ("echo 'SudoSec1!' | sudo -S id", "SudoSec1!"),
            ('printf "SudoSec2!\\n" | sudo -S -l', "SudoSec2!"),
            ("sudo -S id <<< 'SudoSec3!'", "SudoSec3!"),
            ("sudo -S id <<< SudoSec4!", "SudoSec4!"),
        ]
        for text, secret in samples:
            scrubbed = redact_sudo_commands(text)
            assert secret not in scrubbed
            assert REDACTED in scrubbed
            assert secret not in redact_all_credentials(text)
            assert secret not in json.dumps(deep_redact({"cmd": text, "list": [text]}))

    @pytest.mark.skipif(sys.platform != "linux" or shutil.which("sshpass") is None, reason="Linux + sshpass binary required")
    def test_linux_process_channel_separation_sshpass_fd_and_sudo_stdin(self):
        """Real `/usr/bin/sshpass -d <fd>` separates SSH pipe FD from stdin FIFO carrying sudo password."""
        ssh_secret = "RealSshSecret 'A' $1"
        sudo_secret = "RealSudoSecret 'B' $2"

        child_code = (
            "import json, os, pathlib, sys; "
            "cmd=[x.decode('utf-8','replace') for x in pathlib.Path('/proc/self/cmdline').read_bytes().split(b'\\x00') if x]; "
            "stdin_val=sys.stdin.read(); "
            "env_leak=any('RealSshSecret' in k+v or 'RealSudoSecret' in k+v for k,v in os.environ.items()); "
            "print(json.dumps({'cmd': cmd, 'stdin': stdin_val, 'env_leak': env_leak}))"
        )

        fds_before = set(os.listdir("/proc/self/fd"))
        res = asyncio.run(
            subprocess_runner.run_subprocess(
                ["sshpass", sys.executable, "-c", child_code],
                timeout=10,
                stdin_input=f"{sudo_secret}\n",
                fd_secret=ssh_secret,
            )
        )
        fds_after = set(os.listdir("/proc/self/fd"))

        assert res["returncode"] == 0, res
        payload = json.loads(res["output"])
        assert payload["stdin"] == f"{sudo_secret}\n"
        assert payload["env_leak"] is False
        assert ssh_secret not in " ".join(payload["cmd"])
        assert sudo_secret not in " ".join(payload["cmd"])
        assert ssh_secret not in res.get("command", "")
        assert sudo_secret not in res.get("command", "")
        assert fds_before == fds_after
