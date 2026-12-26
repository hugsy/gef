"""
`gef.arch` test module.
"""

import pytest

from tests.base import RemoteGefUnitTestGeneric
from tests.utils import ARCH, is_64b, debug_target


class GefArchApi(RemoteGefUnitTestGeneric):
    """`gef.arch` test module."""

    def setUp(self) -> None:
        self._target = debug_target("default")
        return super().setUp()

    def test_api_gef_arch_ptrsize(self):
        if is_64b():
            self.assertEqual(self._gef.arch.ptrsize, 8)
        else:
            self.assertEqual(self._gef.arch.ptrsize, 4)

    def test_api_gef_arch_mipsn32_widths(self):
        result = self._conn.root.eval(
            "(lambda old: ("
            "setattr(gef, 'arch', MIPSN32()), "
            "(align_address(0xffffffff80001234), "
            "align_register(0xffffffff80001234), "
            "format_address(0xffffffff80001234), "
            "format_register_spaces(0xffffffff80001234).strip(), "
            "gef.arch.all_registers, "
            "MIPSN32.function_parameters, "
            "(is_valid_pointer(0x80001234), "
            "is_valid_pointer(0xffffffff80001234), "
            "is_valid_pointer(0x1122334480001234), "
            "is_valid_pointer(0xffffffff00401000))), "
            "setattr(gef, 'arch', old))[1])(gef.arch)"
        )
        assert result[:4] == (
            0x80001234,
            0xFFFFFFFF80001234,
            "0x80001234",
            "0xffffffff80001234",
        )
        assert {"$a4", "$a5", "$a6", "$a7"} <= set(result[4])
        assert not {"$t4", "$t5", "$t6", "$t7"} & set(result[4])
        assert result[5] == ("$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$a6", "$a7")
        assert result[6] == (True, True, False, False)

    @pytest.mark.skipif(ARCH != "x86_64", reason=f"Skipped for {ARCH}")
    def test_api_gef_arch_x86_64(self):
        arch = self._gef.arch
        assert arch.arch == "X86"
        assert arch.mode == "64"

        self._gdb.execute("start")
        assert arch.flag_register_to_human(0).startswith("[zero carry parity adjust")
        assert (
            arch.flag_register_to_human(None)
            .lower()
            .startswith("[zero carry parity adjust")
        )

    @pytest.mark.skipif(ARCH != "i686", reason=f"Skipped for {ARCH}")
    def test_api_gef_arch_x86(self):
        arch = self._gef.arch
        assert arch.arch == "X86"
        assert arch.mode == "32"

    @pytest.mark.skipif(ARCH != "x86_64", reason=f"Skipped for {ARCH}")
    def test_api_gef_arch_x86_64_is_branch_taken_sf_of(self):
        """`jl`/`jnge` must be taken iff SF != OF, i.e. the exact negation of `jge`/`jnl`."""
        root, gdb, gef = self._conn.root, self._gdb, self._gef
        gdb.execute("start")

        for sign in (0, 1):
            for overflow in (0, 1):
                # in $eflags, bit 7 is SF and bit 11 is OF
                gdb.execute(f"set $eflags = {(sign << 7) | (overflow << 11):#x}")
                gef.arch.reset_caches()

                less = bool(sign) != bool(overflow)
                for mnemo, expected in (
                    ("jl", less),
                    ("jnge", less),
                    ("jge", not less),
                    ("jnl", not less),
                ):
                    taken, _ = root.eval(
                        f'gef.arch.is_branch_taken(Instruction(0x0, "main", "{mnemo}", ["0x0"], b""))'
                    )
                    assert taken == expected, (
                        f"`{mnemo}` with SF={sign} OF={overflow}:"
                        f" expected taken={expected}, got {taken}"
                    )
