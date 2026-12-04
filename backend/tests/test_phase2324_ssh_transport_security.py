"""Phase 2.3.2.4 security regression suite: SSH Secret Transport Hardening."""

import asyncio
import json
import os
from pathlib import Path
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
    _sshpass_inner_ssh,
)
from app.core.tenant_context import TenantContext, current_tenant_ctx
from app.db import models
from app.db.session import SessionLocal
from app.nexus import executor as executor_mod
from app.nexus.enterprise.gate import PendingSSHRequest, ssh_store
from app.services import remote_exec, subprocess_runner


@pytest.fixture(autouse=True)
def _clean_ssh_store():
    ssh_store.requests.clear()
    ssh_store.pending.clear()
    ssh_store.request_user.clear()
    ssh_store.clear()
    yield
    ssh_store.requests.clear()
    ssh_store.pending.clear()
    ssh_store.request_user.clear()
    ssh_store.clear()


def _ctx() -> TenantContext:
    return TenantContext(
        user_id=24,
        username="op_2324",
        organization_id="org-2324",
        workspace_id="ws-2324",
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


class _FakeProc:
    def __init__(self, pid: int = 99999, stdout: bytes = b"ok\n", stderr: bytes = b"", returncode: int = 0):
        self.pid = pid
        self.stdout = _FakeStream(stdout)
        self.stderr = _FakeStream(stderr)
        self.stdin = None
        self.returncode = returncode

    async def wait(self):
        return self.returncode

    def kill(self):
        self.returncode = -9


class TestSSHPipeDescriptorTransport:
    def test_sshpass_rejects_caller_supplied_fd_file_or_env_flags(self):
        for bad in (
            ["sshpass", "-d", "5", "ssh", "10.0.0.5", "id"],
            ["sshpass", "-d5", "ssh", "10.0.0.5", "id"],
            ["sshpass", "-f", "/etc/shadow", "ssh", "10.0.0.5", "id"],
            ["sshpass", "--file", "/etc/shadow", "ssh", "10.0.0.5", "id"],
            ["sshpass", "-e", "ssh", "10.0.0.5", "id"],
            ["sshpass", "-P", "prompt", "ssh", "10.0.0.5", "id"],
        ):
            with pytest.raises(GateDenied):
                _sshpass_inner_ssh(bad)
            with pytest.raises(GateDenied):
                validate_exec_request(ExecRequest(argv=bad, source="t", target="10.0.0.5"))

        # Mixed inline -p + out-of-band ssh_password rejected
        with pytest.raises(GateDenied):
            validate_exec_request(
                ExecRequest(
                    argv=["sshpass", "-p", "inline", "ssh", "-o", "StrictHostKeyChecking=no", "root@10.0.0.5", "id"],
                    source="t",
                    target="10.0.0.5",
                    ssh_password="oob",
                )
            )

        # Control/newline/NUL bytes in pipe secret rejected
        for bad_pw in ("abc\ndef", "abc\rdef", "abc\x00def", "x" * 4097):
            with pytest.raises(GateDenied):
                validate_exec_request(
                    ExecRequest(
                        argv=["sshpass", "ssh", "-o", "StrictHostKeyChecking=no", "root@10.0.0.5", "id"],
                        source="t",
                        target="10.0.0.5",
                        ssh_password=bad_pw,
                    )
                )

    def test_executor_retry_and_exec_gate_strip_secret_from_argv_audit_and_result(self):
        secret = "Tricky Pass! 'quotes' $ENV ; & < > \\ #%"
        spawned_calls = []

        async def _fake_create_subproc(*args, **kwargs):
            r_fd = kwargs["pass_fds"][0]
            pipe_bytes = os.read(r_fd, 8192)
            spawned_calls.append({
                "argv": list(args),
                "pass_fds": tuple(kwargs.get("pass_fds", ())),
                "env": dict(kwargs.get("env") or {}),
                "pipe_bytes": pipe_bytes,
            })
            return _FakeProc(stdout=b"uid=0(root)\n", returncode=0)

        async def _run():
            ctx = _ctx()
            tok = current_tenant_ctx.set(ctx)
            executor_mod.set_mission_target("10.0.0.5")
            executor_mod.set_mission_id("m-2324-1")
            try:
                # 1st exec_gate call simulates SSH password prompt; 2nd goes through real exec_gate -> run_subprocess
                real_exec_gate = exec_gate
                first_call = {"done": False}

                async def _hybrid_exec_gate(req, callback=None, **kwargs):
                    if not first_call["done"]:
                        first_call["done"] = True
                        return {"output": "root@10.0.0.5's password:", "stderr": "", "returncode": 255}
                    # Verify executor never puts secret into req.argv
                    assert secret not in " ".join(req.argv)
                    assert req.ssh_password == secret
                    return await real_exec_gate(req, callback=callback, audit=True, **kwargs)

                async def _fake_req_creds(host, port, username, reason="", **kwargs):
                    fut = asyncio.get_running_loop().create_future()
                    ssh_store.requests["req_2324"] = PendingSSHRequest(
                        id="req_2324",
                        host=host,
                        port=port,
                        target_username=username,
                        reason=reason,
                        requester_user_id=24,
                        requester_username="op_2324",
                        organization_id="org-2324",
                        workspace_id="ws-2324",
                        mission_id="m-2324-1",
                        created_at=time.time(),
                        future=fut,
                    )
                    ssh_store.pending["req_2324"] = fut
                    await ssh_store.try_consume_ssh("req_2324", secret, ctx, mission_id="m-2324-1")
                    return ssh_store.consume_cached_credentials(
                        host, port, username, "op_2324", "org-2324", "ws-2324", "m-2324-1"
                    )

                closed_fds = []
                real_close = os.close

                def _spy_close(fd):
                    closed_fds.append(fd)
                    return real_close(fd)

                with patch.object(executor_mod, "exec_gate", side_effect=_hybrid_exec_gate), \
                     patch.object(ssh_store, "request_credentials", side_effect=_fake_req_creds), \
                     patch("app.services.subprocess_runner.os.close", side_effect=_spy_close), \
                     patch("app.services.subprocess_runner.asyncio.create_subprocess_exec", side_effect=_fake_create_subproc):
                    res = await executor_mod.shell_exec(
                        "ssh -o StrictHostKeyChecking=no root@10.0.0.5 'id'",
                        user="op_2324",
                    )

                assert res.return_code == 0
                assert "uid=0(root)" in res.stdout
                assert secret not in res.command
                assert secret not in res.stdout
                assert secret not in res.stderr
                assert ssh_store.host_credentials == {}
                return closed_fds
            finally:
                executor_mod.set_mission_id(None)
                current_tenant_ctx.reset(tok)

        closed_fds = asyncio.run(_run())

        assert len(spawned_calls) == 1
        call = spawned_calls[0]
        assert call["argv"][:2] == ["sshpass", "-d"]
        assert call["argv"][2].isdigit()
        assert int(call["argv"][2]) == call["pass_fds"][0]
        assert len(call["pass_fds"]) == 1
        assert "-p" not in call["argv"]
        assert secret not in " ".join(call["argv"])
        assert secret not in json.dumps(call["env"])
        assert call["pipe_bytes"] == secret.encode("utf-8") + b"\n"
        # Parent FD must already be closed immediately after spawn
        assert call["pass_fds"][0] in closed_fds

        # Verify zero secret exposure in AuditLog
        db = SessionLocal()
        try:
            for row in db.query(models.AuditLog).all():
                blob = f"{row.action} {row.target} {row.command}"
                assert secret not in blob
        finally:
            db.close()

    def test_legacy_inline_sshpass_p_stripped_before_child_spawn_and_audit(self):
        legacy_secret = "LegacyInlinePass!99"
        spawned_calls = []

        async def _fake_create_subproc(*args, **kwargs):
            r_fd = kwargs["pass_fds"][0]
            pipe_bytes = os.read(r_fd, 4096)
            spawned_calls.append({"argv": list(args), "pass_fds": kwargs["pass_fds"], "pipe_bytes": pipe_bytes})
            return _FakeProc(stdout=b"ok\n", returncode=0)

        async def _run():
            with patch("app.services.subprocess_runner.asyncio.create_subprocess_exec", side_effect=_fake_create_subproc):
                res = await exec_gate(
                    ExecRequest(
                        argv=["sshpass", "-p", legacy_secret, "ssh", "-o", "StrictHostKeyChecking=no", "root@10.0.0.5", "id"],
                        source="planner",
                        user="op_2324",
                        target="10.0.0.5",
                    ),
                    skip_hitl=True,
                )
            assert res["returncode"] == 0
            assert legacy_secret not in res.get("command", "")

        asyncio.run(_run())
        assert len(spawned_calls) == 1
        assert spawned_calls[0]["argv"][:2] == ["sshpass", "-d"]
        assert "-p" not in spawned_calls[0]["argv"]
        assert legacy_secret not in " ".join(spawned_calls[0]["argv"])
        assert spawned_calls[0]["pipe_bytes"] == legacy_secret.encode("utf-8") + b"\n"
        with pytest.raises(OSError):
            os.fstat(spawned_calls[0]["pass_fds"][0])

        db = SessionLocal()
        try:
            for row in db.query(models.AuditLog).all():
                assert legacy_secret not in f"{row.action} {row.target} {row.command}"
        finally:
            db.close()

    def test_remote_exec_uses_out_of_band_ssh_password(self):
        gate_calls = []

        async def _mock_gate(req, *, callback=None, **kw):
            gate_calls.append({"argv": list(req.argv), "ssh_password": req.ssh_password})
            return {"output": "ok", "returncode": 0, "gated": True}

        with patch("app.services.remote_exec.exec_gate", side_effect=_mock_gate):
            asyncio.run(remote_exec.ssh_exec("10.0.0.5", 22, "root", "PassWith Space!", "id", user="tester"))
            asyncio.run(remote_exec.ssh_exec_script("10.0.0.5", 22, "root", "ScriptPass!", "print(1)", user="tester"))
            asyncio.run(remote_exec.ssh_interactive("10.0.0.5", 22, "root", "InterPass!", ["in1"], user="tester"))

        assert len(gate_calls) == 3
        for item, expected_pw in zip(gate_calls, ("PassWith Space!", "ScriptPass!", "InterPass!")):
            assert item["argv"][:2] == ["sshpass", "ssh"]
            ssh_idx = item["argv"].index("ssh")
            assert "-p" not in item["argv"][:ssh_idx]
            assert expected_pw not in item["argv"]
            assert item["ssh_password"] == expected_pw

    def test_timeout_cancellation_and_failed_auth_close_fds_and_clear_cache(self):
        secret = "FailureTimeoutCancelSecret!"

        # 1. Timeout in run_subprocess closes pipe FD cleanly
        class _HangStream:
            async def read(self, _n: int = 4096) -> bytes:
                await asyncio.sleep(5)
                return b""

        class _HangProc(_FakeProc):
            def __init__(self):
                super().__init__(pid=99998)
                self.stdout = _HangStream()
                self.stderr = _FakeStream(b"")
                self.returncode = None

            async def wait(self):
                self.returncode = -9
                return -9

        seen_fds = []

        async def _fake_hang_subproc(*args, **kwargs):
            seen_fds.extend(kwargs["pass_fds"])
            return _HangProc()

        async def _run_timeout():
            with patch("app.services.subprocess_runner.asyncio.create_subprocess_exec", side_effect=_fake_hang_subproc):
                out = await subprocess_runner.run_subprocess(
                    ["sshpass", "ssh", "-o", "StrictHostKeyChecking=no", "root@10.0.0.5", "id"],
                    timeout=0.05,
                    fd_secret=secret,
                )
            assert out["status"] == "timeout"

        asyncio.run(_run_timeout())
        assert len(seen_fds) == 1
        with pytest.raises(OSError):
            os.fstat(seen_fds[0])

        # 2. Cancellation closes pipe FD cleanly
        seen_fds.clear()

        async def _run_cancel():
            with patch("app.services.subprocess_runner.asyncio.create_subprocess_exec", side_effect=_fake_hang_subproc):
                task = asyncio.create_task(
                    subprocess_runner.run_subprocess(
                        ["sshpass", "ssh", "-o", "StrictHostKeyChecking=no", "root@10.0.0.5", "id"],
                        timeout=5,
                        fd_secret=secret,
                    )
                )
                await asyncio.sleep(0.02)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task

        asyncio.run(_run_cancel())
        assert len(seen_fds) == 1
        with pytest.raises(OSError):
            os.fstat(seen_fds[0])

        # 3. Failed SSH authentication (returncode=5) leaves no cached credential for reuse
        async def _fake_bad_auth(*args, **kwargs):
            return _FakeProc(stderr=b"Permission denied, please try again.\n", returncode=5)

        async def _run_failed_auth():
            ctx = _ctx()
            tok = current_tenant_ctx.set(ctx)
            executor_mod.set_mission_target("10.0.0.5")
            executor_mod.set_mission_id("m-fail-auth")
            try:
                call_idx = {"n": 0}
                real_exec_gate = exec_gate

                async def _hybrid(req, callback=None, **kwargs):
                    call_idx["n"] += 1
                    if call_idx["n"] == 1:
                        return {"output": "root@10.0.0.5's password:", "stderr": "", "returncode": 255}
                    return await real_exec_gate(req, callback=callback, audit=True, **kwargs)

                async def _fake_req(host, port, username, reason="", **kwargs):
                    fut = asyncio.get_running_loop().create_future()
                    ssh_store.requests["req_bad"] = PendingSSHRequest(
                        id="req_bad",
                        host=host,
                        port=port,
                        target_username=username,
                        reason=reason,
                        requester_user_id=24,
                        requester_username="op_2324",
                        organization_id="org-2324",
                        workspace_id="ws-2324",
                        mission_id="m-fail-auth",
                        created_at=time.time(),
                        future=fut,
                    )
                    ssh_store.pending["req_bad"] = fut
                    await ssh_store.try_consume_ssh("req_bad", secret, ctx, mission_id="m-fail-auth")
                    return ssh_store.consume_cached_credentials(
                        host, port, username, "op_2324", "org-2324", "ws-2324", "m-fail-auth"
                    )

                with patch.object(executor_mod, "exec_gate", side_effect=_hybrid), \
                     patch.object(ssh_store, "request_credentials", side_effect=_fake_req), \
                     patch("app.services.subprocess_runner.asyncio.create_subprocess_exec", side_effect=_fake_bad_auth):
                    res = await executor_mod.shell_exec(
                        "ssh -o StrictHostKeyChecking=no root@10.0.0.5 'id'",
                        user="op_2324",
                    )

                assert res.return_code == 5
                assert ssh_store.host_credentials == {}
                assert ssh_store.get_cached_credentials(
                    "10.0.0.5", 22, "root", "op_2324", "org-2324", "ws-2324", "m-fail-auth"
                ) is None
            finally:
                executor_mod.set_mission_id(None)
                current_tenant_ctx.reset(tok)

        asyncio.run(_run_failed_auth())

    def test_ssh_key_authentication_path_unchanged(self):
        async def _run():
            ctx = _ctx()
            tok = current_tenant_ctx.set(ctx)
            executor_mod.set_mission_target("10.0.0.5")
            try:
                spawned = []

                async def _fake_key_proc(*args, **kwargs):
                    spawned.append({"argv": list(args), "pass_fds": kwargs.get("pass_fds"), "stdin": kwargs.get("stdin")})
                    return _FakeProc(stdout=b"uid=1000(keyuser)\n", returncode=0)

                with patch("app.services.subprocess_runner.asyncio.create_subprocess_exec", side_effect=_fake_key_proc), \
                     patch.object(ssh_store, "request_credentials") as mock_req, \
                     patch("app.core.exec_gate._request_hitl", return_value=True):
                    res = await executor_mod.shell_exec(
                        "ssh -o StrictHostKeyChecking=no root@10.0.0.5 'id'",
                        user="op_2324",
                    )

                assert res.return_code == 0
                assert "uid=1000(keyuser)" in res.stdout
                mock_req.assert_not_called()
                assert len(spawned) == 1
                assert spawned[0]["argv"][0] == "ssh"
                assert "BatchMode=yes" in spawned[0]["argv"]
                assert spawned[0]["pass_fds"] is None
            finally:
                current_tenant_ctx.reset(tok)

        asyncio.run(_run())

    @pytest.mark.skipif(sys.platform != "linux" or shutil.which("sshpass") is None, reason="Linux + sshpass binary required")
    def test_linux_real_sshpass_child_cmdline_and_fd_isolation(self):
        """Spawn real `/usr/bin/sshpass -d <fd>` on Linux and inspect observable child cmdline & inherited FDs."""
        secret = "RealLinuxPipeSecret 'Spaces' $42!"
        unrelated_r, unrelated_w = os.pipe()
        observed_cmdline = None

        real_create = asyncio.create_subprocess_exec

        async def _spy_create(*args, **kwargs):
            proc = await real_create(*args, **kwargs)
            # Capture /proc/<pid>/cmdline immediately if still present, and always verify args
            nonlocal observed_cmdline
            observed_cmdline = list(args)
            return proc

        def _count_open_fds() -> set[str]:
            return set(os.listdir("/proc/self/fd"))

        try:
            fds_before = _count_open_fds()
            # Child prints its own /proc/self/cmdline and /proc/self/fd after sshpass execvp
            child_code = (
                "import json, os, pathlib; "
                "cmd=[x.decode('utf-8','replace') for x in pathlib.Path('/proc/self/cmdline').read_bytes().split(b'\\x00') if x]; "
                "fds=sorted(os.listdir('/proc/self/fd')); "
                "print(json.dumps({'cmd': cmd, 'fds': fds, 'env_has_secret': any('RealLinuxPipeSecret' in k+v for k,v in os.environ.items())}))"
            )

            async def _run_real():
                with patch("app.services.subprocess_runner.asyncio.create_subprocess_exec", side_effect=_spy_create):
                    return await subprocess_runner.run_subprocess(
                        ["sshpass", sys.executable, "-c", child_code],
                        timeout=10,
                        fd_secret=secret,
                    )

            result = asyncio.run(_run_real())
            fds_after = _count_open_fds()

            assert result["returncode"] == 0, result
            payload = json.loads(result["output"])

            # Observable argv passed to sshpass had `-d <fd>` and zero secret
            assert observed_cmdline[:2] == ["sshpass", "-d"]
            assert "-p" not in observed_cmdline
            assert secret not in " ".join(observed_cmdline)
            assert secret not in " ".join(payload["cmd"])
            assert payload["env_has_secret"] is False

            # Unrelated parent FDs were NOT inherited by child process
            assert str(unrelated_r) not in payload["fds"]
            assert str(unrelated_w) not in payload["fds"]
            # Parent process did not leak pipe FDs
            assert fds_before == fds_after
        finally:
            os.close(unrelated_r)
            os.close(unrelated_w)
