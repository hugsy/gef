"""
`gef_remote` command test module
"""

import pytest

from tests.base import RemoteGefUnitTestGeneric
from tests.utils import (
    ARCH,
    GDBSERVER_DEFAULT_HOST,
    IN_GITHUB_ACTIONS,
    debug_target,
    gdbserver_multi_session,
    gdbserver_session,
    get_random_port,
    qemuuser_session,
)


class GefRemoteCommand(RemoteGefUnitTestGeneric):
    """`gef_remote` command test module"""

    def setUp(self) -> None:
        self._target = debug_target("default")
        return super().setUp()

    def test_cmd_gef_remote_gdbserver(self):
        gdb = self._gdb
        gef = self._gef
        port = get_random_port()
        gdbserver_mode = "GDBSERVER"

        with gdbserver_session(port=port):
            gdb.execute(f"target remote {GDBSERVER_DEFAULT_HOST}:{port}")
            res: str = str(gef.session.remote)
            assert res.startswith(
                f"RemoteSession(target='{GDBSERVER_DEFAULT_HOST}:{port}', local='/"
            )
            assert res.endswith(f"mode={gdbserver_mode}, pid={gef.session.pid})")

    @pytest.mark.slow
    @pytest.mark.skipif(ARCH not in ("x86_64",), reason=f"Skipped for {ARCH}")
    def test_cmd_gef_remote_qemu_user(self):
        gdb = self._gdb
        gef = self._gef
        qemu_mode = "QEMU_USER"
        port = get_random_port()

        with qemuuser_session(port=port):
            cmd = f"target remote {GDBSERVER_DEFAULT_HOST}:{port}"
            gdb.execute(cmd)
            res = str(gef.session.remote)
            assert res.startswith(
                f"RemoteSession(target='{GDBSERVER_DEFAULT_HOST}:{port}', local='/"
            )
            assert res.endswith(f"mode={qemu_mode})")

    def test_cmd_target_remote(self):
        gdb = self._gdb
        gef = self._gef
        gdbserver_mode = "GDBSERVER"
        port = get_random_port()

        with gdbserver_session(port=port) as _:
            gdb.execute(f"target remote {GDBSERVER_DEFAULT_HOST}:{port}")
            res: str = str(gef.session.remote)
            assert res.startswith(
                f"RemoteSession(target='{GDBSERVER_DEFAULT_HOST}:{port}', local='/"
            )
            assert res.endswith(f"mode={gdbserver_mode}, pid={gef.session.pid})")

    def test_cmd_gef_remote_routes_to_target_remote(self):
        gdb = self._gdb
        root = self._conn.root
        port = get_random_port()

        with gdbserver_session(port=port):
            res = gdb.execute(
                f"gef-remote {GDBSERVER_DEFAULT_HOST} {port}", to_string=True
            )
            assert "deprecated" in res
            assert root.eval("is_target_remote()")
            assert "mode=GDBSERVER" in root.eval("str(gef.session.remote)")

    def test_cmd_gef_remote_pid_uses_extended_remote(self):
        gdb = self._gdb
        root = self._conn.root
        port = get_random_port()
        nonexistent_pid = (1 << 22) - 1

        with gdbserver_multi_session(port=port):
            with pytest.raises(Exception):
                gdb.execute(
                    f"gef-remote --pid {nonexistent_pid} {GDBSERVER_DEFAULT_HOST} {port}"
                )
            assert root.eval("is_target_extended_remote()")
            assert "GDBSERVER_MULTI" in root.eval("str(gef.session.remote)")

    def assert_local_session_restored(self):
        """Check that GEF is back to a clean LOCAL state: no remote session, not initializing,
        and the context enabled again (it is disabled while `target remote` runs)."""
        root = self._conn.root

        # evaluate first: pytest cannot introspect rpyc proxies in a failing assert
        remote = root.eval("repr(gef.session.remote)")
        initializing = bool(root.eval("gef.session.remote_initializing"))
        remote_debug = bool(root.eval("is_remote_debug()"))
        context_enabled = bool(root.eval("gef.config['context.enable']"))
        assert remote == "None"
        assert initializing is False
        assert remote_debug is False
        assert context_enabled is True

    def test_cmd_gef_remote_connection_failure(self):
        """A failed `gef-remote` must not leave GEF with a remote session, nor with the
        context disabled."""
        gdb = self._gdb
        port = get_random_port()  # nothing listening

        with pytest.raises(Exception, match="could not connect"):
            gdb.execute(f"gef-remote {GDBSERVER_DEFAULT_HOST} {port}")

        # the post-hook did not run, the context is re-enabled on the next prompt
        self._conn.root.eval("__gef_prompt__(None)")
        self.assert_local_session_restored()

    def test_cmd_target_remote_setup_exception(self):
        """An exception raised while setting up the remote session (after connecting) must
        still bring GEF back to a clean LOCAL state."""
        gdb = self._gdb
        port = get_random_port()

        gdb.execute("pi GefRemoteSessionManager.setup = lambda self: 1 / 0")
        with gdbserver_session(port=port):
            with pytest.raises(Exception, match="division by zero"):
                gdb.execute(f"target remote {GDBSERVER_DEFAULT_HOST}:{port}")

            self.assert_local_session_restored()

    @pytest.mark.skipif(
        ARCH == "aarch64" and IN_GITHUB_ACTIONS, reason=f"Skipped for {ARCH} on CI"
    )
    def test_cmd_target_remote_session_ends_on_exit(self):
        """Once the remote process exits, the remote session is torn down and its temporary
        directory removed."""
        gdb = self._gdb
        root = self._conn.root
        port = get_random_port()

        with gdbserver_session(port=port):
            gdb.execute(f"target remote {GDBSERVER_DEFAULT_HOST}:{port}")
            tmpdir = root.eval(
                "gef.session.remote._GefRemoteSessionManager__local_root_fd.name"
            )
            assert root.eval(f"pathlib.Path({tmpdir!r}).is_dir()")

            gdb.execute("continue")

            assert root.eval(f"not pathlib.Path({tmpdir!r}).exists()")
            self.assert_local_session_restored()
