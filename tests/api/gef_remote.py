"""
`target remote/extended-remote` test module.
"""

import pytest

from tests.base import RemoteGefUnitTestGeneric
from tests.utils import (
    ARCH,
    OS,
    debug_target,
    gdbserver_multi_session,
    gdbserver_session,
    get_random_port,
    qemuuser_session,
)


@pytest.mark.skipif(
    OS != "ubuntu" or ARCH != "x86_64",
    reason=f"Skipped for {OS} on CI",
)
class GefRemoteApi(RemoteGefUnitTestGeneric):
    def setUp(self) -> None:
        self._target = debug_target("default")
        return super().setUp()

    def test_gef_remote_test_gdbserver(self):
        """Test `gdbserver file`"""
        _gdb = self._gdb
        _gef = self._gef
        _root = self._conn.root
        port = get_random_port()

        with gdbserver_session(port=port):
            assert not _root.eval("is_target_remote()")
            assert not _root.eval("is_target_remote_or_extended()")
            assert not _root.eval("is_running_in_gdbserver()")
            assert not _root.eval("is_running_in_rr()")
            assert not _root.eval("is_running_in_qemu()")

            _gdb.execute(f"target remote :{port}")

            assert _root.eval("is_target_remote()")
            assert _root.eval("is_target_remote_or_extended()")
            assert _root.eval("is_running_in_gdbserver()")

            assert not _root.eval("is_target_extended_remote()")
            assert not _root.eval("is_running_in_qemu()")
            assert not _root.eval("is_running_in_qemu_system()")
            assert not _root.eval("is_running_in_qemu_user()")
            assert not _root.eval("is_running_in_rr()")

            assert hasattr(_gef.session, "remote")
            assert "GDBSERVER" in str(_gef.session.remote)
            assert "GDBSERVER_MULTI" not in str(_gef.session.remote)

    def test_gef_remote_test_gdbserver_multi(self):
        """Test `gdbserver --multi file`"""
        _gdb = self._gdb
        _gef = self._gef
        _root = self._conn.root
        port = get_random_port()

        with gdbserver_multi_session(port=port):
            assert not _root.eval("is_target_remote()")
            assert not _root.eval("is_target_remote_or_extended()")
            assert not _root.eval("is_running_in_gdbserver()")
            assert not _root.eval("is_running_in_rr()")
            assert not _root.eval("is_running_in_qemu()")

            _gdb.execute(f"target extended-remote :{port}")
            _gdb.execute(f"set remote exec-file {self._target}")
            _gdb.execute(f"file {self._target}")
            _gdb.execute(f"start {self._target}")

            assert _root.eval("is_target_remote_or_extended()")
            assert _root.eval("is_target_extended_remote()")
            assert _root.eval("is_running_in_gdbserver()")
            assert not _root.eval("is_target_remote()")

            assert not _root.eval("is_running_in_qemu()")
            assert not _root.eval("is_running_in_qemu_system()")
            assert not _root.eval("is_running_in_qemu_user()")
            assert not _root.eval("is_running_in_rr()")

            assert hasattr(_gef.session, "remote")
            assert "GDBSERVER_MULTI" in str(_gef.session.remote)

    def test_gef_remote_test_qemuuser(self):
        """Test `qemu-user -g`"""
        _gdb = self._gdb
        _gef = self._gef
        _root = self._conn.root
        port = get_random_port()

        with qemuuser_session(port=port):
            assert not _root.eval("is_target_remote()")
            assert not _root.eval("is_target_remote_or_extended()")
            assert not _root.eval("is_running_in_gdbserver()")

            _gdb.execute(f"target remote :{port}")

            assert _root.eval("is_target_remote()")
            assert _root.eval("is_target_remote_or_extended()")
            assert _root.eval("is_running_in_qemu()")
            assert _root.eval("is_running_in_qemu_user()")

            assert not _root.eval("is_target_extended_remote()")
            assert not _root.eval("is_running_in_qemu_system()")
            assert not _root.eval("is_running_in_gdbserver()")
            assert not _root.eval("is_running_in_rr()")

            assert hasattr(_gef.session, "remote")
            assert "QEMU_USER" in str(_gef.session.remote)

    def test_gef_remote_test_rr(self):
        """Test a gdbserver reported as an `rr` replay (`GDB_UNDER_RR=1`)"""
        _gdb = self._gdb
        _gef = self._gef
        _root = self._conn.root
        port = get_random_port()

        _root.eval("os.environ.__setitem__('GDB_UNDER_RR', '1')")
        with gdbserver_session(port=port):
            _gdb.execute(f"target remote :{port}")

            assert _root.eval("is_running_in_rr()")
            assert "mode=RR" in str(_gef.session.remote)

    # TODO add tests for
    #  - [ ] qemu-system
