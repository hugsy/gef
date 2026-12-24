"""
winedbg (`winedbg --gdb`) support test module.
"""

import pytest

from tests.base import RemoteGefUnitTestGeneric
from tests.utils import (
    ARCH,
    WINEDBG_SUPPORTED,
    debug_target,
    gdbserver_session,
    get_random_port,
    winedbg_session,
)

# Verbatim `monitor mem` output of a `winedbg --gdb` session, trimmed down to one region of
# each kind. The trailing spaces are meaningful: the `RWX` column is positional, and a
# PAGE_NOACCESS region renders it as three spaces.
WINEDBG_MONITOR_MEM = (
    "Address  Size     State   Type    RWX\n"
    "0000000000000000 000000007fde0000 free     \n"
    "000000007fde0000 00000000001e0000 reserve private RW \n"
    "000000007ffc0000 0000000000020000 commit  private RW \n"
    "000000007ffe0000 0000000000001000 commit  private R  \n"
    "0000000140000000 0000000000001000 commit  image   RCX\n"
    "0000000140001000 0000000000006000 commit  image   R X\n"
    "0000000140007000 0000000000002000 commit  image       \n"
    "000000014000d000 0000000000051000 commit  image   RWX\n"
)

# `free` and `reserve` regions are not mapped, so they are dropped
EXPECTED_SECTIONS = [
    (0x7FFC0000, 0x7FFE0000, "rw-"),
    (0x7FFE0000, 0x7FFE1000, "r--"),
    (0x140000000, 0x140001000, "r-x"),  # RCX, copy-on-write is not reported writable
    (0x140001000, 0x140007000, "r-x"),
    (0x140007000, 0x140009000, "---"),  # PAGE_NOACCESS
    (0x14000D000, 0x14005E000, "rwx"),
]

THROWS = "lambda: (_ for _ in ()).throw(RuntimeError('unavailable'))"


class WinedbgApi(RemoteGefUnitTestGeneric):
    """winedbg support test module. These cover the parsing and the session plumbing without
    wine, so they debug the ordinary native ELF: several of them need a target GDB can actually
    `start`, which a PE is not."""

    def setUp(self) -> None:
        self._target = debug_target("default")
        return super().setUp()

    def _fake_monitor_mem(self, output: str) -> None:
        """Make `monitor mem` return `output` for the rest of the test, by swapping
        `gdb.execute` out inside the GDB session. Every other command is passed through, which
        includes the `pi` that restores it."""
        gdb = self._gdb
        gdb.execute(f"pi _gef_test_mem_output = {output!r}")
        gdb.execute("pi _gef_test_real_execute = gdb.execute")
        gdb.execute(
            "pi gdb.execute = lambda cmd, *a, **kw: _gef_test_mem_output "
            "if cmd == 'monitor mem' else _gef_test_real_execute(cmd, *a, **kw)"
        )

    def _restore_monitor_mem(self) -> None:
        self._gdb.execute("pi gdb.execute = _gef_test_real_execute")

    #
    # Permission parsing
    #

    def test_api_permission_from_monitor_mem(self):
        root = self._conn.root
        Permission = root.eval("Permission")

        assert str(Permission.from_monitor_mem("RWX")) == "rwx"
        assert str(Permission.from_monitor_mem("RW ")) == "rw-"
        assert str(Permission.from_monitor_mem("R X")) == "r-x"
        assert str(Permission.from_monitor_mem("R  ")) == "r--"
        assert str(Permission.from_monitor_mem("  X")) == "--x"
        assert str(Permission.from_monitor_mem("   ")) == "---"

        assert str(Permission.from_monitor_mem("R")) == "r--"
        assert str(Permission.from_monitor_mem("")) == "---"
        assert str(Permission.from_monitor_mem("RC ")) == "r--"
        assert str(Permission.from_monitor_mem("RCX")) == "r-x"

    #
    # `monitor mem` parsing
    #

    def test_api_gef_memory_parse_monitor_mem(self):
        root = self._conn.root
        self._fake_monitor_mem(WINEDBG_MONITOR_MEM)
        try:
            sections = root.eval(
                "[(s.page_start, s.page_end, str(s.permission)) "
                "for s in gef.memory.parse_monitor_mem()]"
            )
        finally:
            self._restore_monitor_mem()

        assert [tuple(section) for section in sections] == EXPECTED_SECTIONS

    def test_api_gef_memory_parse_monitor_mem_ignores_foreign_output(self):
        """A stub that is not winedbg answers `monitor mem` with an error or with nothing at
        all. Yielding no section (rather than raising) is what `__parse_maps` relies on to keep
        looking, so pin the behaviour down."""
        root = self._conn.root

        for output in (
            "",
            "Unknown monitor command\n",
            'Reply contains invalid hex digit 63\n"monitor" command not supported\n',
        ):
            self._fake_monitor_mem(output)
            try:
                assert root.eval("len(list(gef.memory.parse_monitor_mem())) == 0")
            finally:
                self._restore_monitor_mem()

    def test_api_gef_memory_maps_falls_back_to_monitor_mem(self):
        """`monitor mem` is the last parser `__parse_maps` tries before giving up and mocking a
        layout, so make every parser before it fail and check it is reached."""
        gdb, root = self._gdb, self._conn.root
        gdb.execute("start")

        self._fake_monitor_mem(WINEDBG_MONITOR_MEM)
        try:
            for parser in (
                "parse_gdb_info_proc_maps",
                "parse_procfs_maps",
                "parse_monitor_info_mem",
            ):
                gdb.execute(f"pi gef.memory.{parser} = {THROWS}")
            root.eval("gef.memory.reset_caches()")

            sections = root.eval(
                "[(s.page_start, s.page_end, str(s.permission)) for s in gef.memory.maps]"
            )
        finally:
            self._restore_monitor_mem()

        assert [tuple(section) for section in sections] == EXPECTED_SECTIONS

    #
    # Session detection
    #

    def test_api_is_running_in_winedbg_local(self):
        root = self._conn.root
        assert not root.eval("is_running_in_winedbg()")

        self._gdb.execute("start")
        assert not root.eval("is_running_in_winedbg()")

    def test_api_is_running_in_winedbg_gdbserver(self):
        """A plain gdbserver does not implement `monitor wnd`, so it must not be taken for a
        winedbg session."""
        gdb, root = self._gdb, self._conn.root
        port = get_random_port()

        with gdbserver_session(port=port):
            gdb.execute(f"target remote :{port}")

            assert root.eval("is_running_in_gdbserver()")
            assert not root.eval("is_running_in_winedbg()")
            assert "WINEDBG" not in str(self._gef.session.remote)
            assert "GDBSERVER" in str(self._gef.session.remote)

    def test_api_remote_mode_winedbg(self):
        """winedbg cannot be started on CI, so stub the detection out and check the session is
        set up as a winedbg one. The detection itself is covered by the end-to-end test."""
        gdb, root = self._gdb, self._conn.root
        port = get_random_port()

        gdb.execute("pi is_running_in_winedbg = lambda: True")
        try:
            with gdbserver_session(port=port):
                gdb.execute(f"target remote :{port}")

                assert "WINEDBG" in str(self._gef.session.remote)
                assert "winedbg" in root.eval("gef.session.remote.mode.prompt_string()")
                # a Windows process has no ELF auxiliary vector
                assert root.eval("gef.session.auxiliary_vector") is None
        finally:
            gdb.execute("pi del is_running_in_winedbg")

    #
    # Architecture detection
    #

    def test_api_arch_i386_alias(self):
        """GDB names the 32-bit x86 architecture `i386`, which is what a 32-bit wine process
        reports."""
        root = self._conn.root
        assert root.eval("__registered_architectures__['i386'] is X86")
        assert root.eval("'i386' in gef.arch.aliases") == (
            root.eval("gef.arch.arch") == "X86"
        )

    @pytest.mark.skipif(
        ARCH not in ("x86_64", "aarch64"),
        reason=f"The GDB architecture name is not a known alias on {ARCH}",
    )
    def test_api_reset_architecture_without_elf(self):
        """A PE debugged through winedbg leaves `gef.binary` unset, so the architecture can
        only come from the name GDB reports for the current frame."""
        gdb, root = self._gdb, self._conn.root
        gdb.execute("start")
        expected = root.eval("gef.arch.arch")

        gdb.execute("pi _gef_test_binary = gef.binary; gef.binary = None")
        try:
            gdb.execute("pi reset_architecture()")
            assert root.eval("gef.arch.arch") == expected
            assert (
                root.eval("gef.arch_reason")
                == "The architecture has been detected by GDB"
            )
        finally:
            gdb.execute("pi gef.binary = _gef_test_binary; reset_architecture()")

    def test_cmd_context_without_architecture(self):
        """GDB can stop before the architecture could be worked out (the first stop of a
        winedbg session does). `context` needs registers, a stack and an instruction pointer,
        none of which `GenericArchitecture` provides, so it must bail out instead of raising."""
        gdb = self._gdb
        gdb.execute("start")
        res = gdb.execute("context", to_string=True)
        assert "registers" in res and "stack" in res

        gdb.execute("pi _gef_test_arch = gef.arch; gef.arch = GenericArchitecture()")
        try:
            res = gdb.execute("context", to_string=True)
            assert "registers" not in res and "stack" not in res
        finally:
            gdb.execute("pi gef.arch = _gef_test_arch")


@pytest.mark.winedbg
@pytest.mark.skipif(
    not WINEDBG_SUPPORTED,
    reason=f"needs wine, a mingw cross-compiler and an x86_64 host (this one is {ARCH})",
)
@pytest.mark.slow
class WinedbgEndToEnd(RemoteGefUnitTestGeneric):
    """End-to-end coverage against a real `winedbg --gdb` session. Skipped on CI, where wine is
    not installed."""

    def setUp(self) -> None:
        # the PE cross-compiled from the same source as `default.out`. GDB must be given the
        # very binary winedbg runs: it takes the register layout of the remote from the file
        # it has loaded, and answers a mismatch with `Remote register badly formatted`.
        self._target = debug_target("default", ".exe")
        assert self._target.read_bytes().startswith(b"MZ"), (
            f"{self._target} is not a PE, check WINCC in tests/binaries/Makefile"
        )
        return super().setUp()

    def test_winedbg_session(self):
        gdb, root = self._gdb, self._conn.root

        with winedbg_session(self._target) as port:
            gdb.execute(f"target remote localhost:{port}")

            assert root.eval("is_running_in_winedbg()")
            assert root.eval("is_running_in_gdbserver()")
            assert not root.eval("is_running_in_qemu()")
            assert not root.eval("is_running_in_rr()")

            assert "WINEDBG" in str(self._gef.session.remote)
            assert "winedbg" in root.eval("gef.session.remote.mode.prompt_string()")

            # `Elf()` cannot parse the PE, so the architecture cannot come from a file header
            assert root.eval("isinstance(gef.arch, GenericArchitecture) is False")

            # `monitor mem` is the only way to get a memory layout here
            sections = root.eval(
                "[(s.page_start, s.page_end, str(s.permission)) for s in gef.memory.maps]"
            )
            assert len(sections) > 0
            for page_start, page_end, permission in sections:
                assert page_end > page_start
                assert len(permission) == 3
            # the image of the debuggee itself must be in there, executable
            assert any(permission[2] == "x" for _, _, permission in sections)
