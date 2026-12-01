"""
`hijack_fd` command test module
"""

import pathlib
import socket
import tempfile

from tests.base import RemoteGefUnitTestGeneric


class HijackFdCommand(RemoteGefUnitTestGeneric):
    """`hijack-fd` command test module"""

    cmd = "hijack-fd"

    def test_cmd_hijack_fd(self):
        gdb = self._gdb
        gdb.execute(f"{self.cmd}", to_string=True)

    def test_cmd_hijack_fd_file(self):
        """A valid path is opened, duplicated onto the requested fd, and used."""
        gdb = self._gdb
        gdb.execute("start")
        target = pathlib.Path(tempfile.mkdtemp()) / "hijack-fd.txt"

        res = gdb.execute(f"{self.cmd} 1 {target}", to_string=True)
        assert f"Opened '{target}' as fd #" in res
        assert "Success" in res

        gdb.execute('call (int)write(1, "GEF", 3)')
        gdb.execute("call (int)close(1)")
        assert target.read_text() == "GEF"

    def test_cmd_hijack_fd_open_error(self):
        """A failed `open` must be reported, and must not claim success."""
        gdb = self._gdb
        gdb.execute("start")
        not_a_file = tempfile.mkdtemp()

        res = gdb.execute(f"{self.cmd} 1 {not_a_file}", to_string=True)
        assert f"Failed to open '{not_a_file}'" in res
        assert "Success" not in res

    def test_cmd_hijack_fd_connect_error(self):
        """A failed `connect` must be reported, and must not claim success."""
        gdb = self._gdb
        gdb.execute("start")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]

            res = gdb.execute(f"{self.cmd} 2 127.0.0.1:{port}", to_string=True)

        assert f"Failed to connect to 127.0.0.1:{port}" in res
        assert f"Connected to 127.0.0.1:{port}" not in res
