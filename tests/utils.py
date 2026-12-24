"""
Utility functions for testing
"""

import contextlib
import enum
import logging
import os
import pathlib
import platform
import re
import selectors
import shutil
import struct
import subprocess
import tempfile
import time
import random

from typing import Iterable, List, Optional, Union
from urllib.request import urlopen


def which(program: str) -> pathlib.Path:
    fpath = shutil.which(program)
    if not fpath:
        raise FileNotFoundError(f"Missing file `{program}`")
    return pathlib.Path(fpath)


def os_release() -> str:
    return (
        [
            x
            for x in pathlib.Path("/etc/os-release").read_text().splitlines()
            if x.startswith("ID=")
        ][0]
        .strip()
        .replace("ID=", "")
        .replace('"', "")
    )


TMPDIR = pathlib.Path(tempfile.gettempdir())
ARCH = (os.getenv("GEF_CI_ARCH") or platform.machine()).lower()
OS = (os.getenv("GEF_CI_OS") or os_release()).lower()
BIN_SH = pathlib.Path("/bin/sh")
CI_VALID_ARCHITECTURES_32B = ("i686", "armv7l")
CI_VALID_ARCHITECTURES_64B = ("x86_64", "aarch64", "mips64el", "ppc64le", "riscv64")
CI_VALID_ARCHITECTURES = CI_VALID_ARCHITECTURES_64B + CI_VALID_ARCHITECTURES_32B
COVERAGE_DIR = os.getenv("COVERAGE_DIR", "")
DEFAULT_CONTEXT = "-code -stack"
DEFAULT_TARGET = TMPDIR / "default.out"
GEF_DEFAULT_PROMPT = "gef➤  "
GEF_DEFAULT_TEMPDIR = "/tmp/gef"
GEF_PATH = pathlib.Path(os.getenv("GEF_PATH", "gef.py")).absolute()
STRIP_ANSI_DEFAULT = True
GDBSERVER_DEFAULT_HOST = "localhost"
GDBSERVER_DEFAULT_PORT = 1234
GDBSERVER_BINARY: pathlib.Path = which("gdbserver")
GDBSERVER_STARTUP_DELAY_SEC: float = 0.5
assert GDBSERVER_BINARY.exists()

QEMU_USER_X64_BINARY = which("qemu-x86_64")
assert QEMU_USER_X64_BINARY.exists()

# Neither wine nor the cross-compiler that builds the `.exe` targets is present on CI, so both
# are looked up leniently: the tests that need them skip when they are missing. They are also
# only usable on x86: wine can run an x86 PE on an x86_64 host, but on an arm64 one it refuses
# the PEs mingw can build (there is no aarch64 mingw to build a native one with either).
WINEDBG_BINARY: Optional[pathlib.Path] = (
    pathlib.Path(shutil.which("winedbg")) if shutil.which("winedbg") else None
)
WINEDBG_CROSS_CC: Optional[pathlib.Path] = (
    pathlib.Path(shutil.which(os.getenv("WINCC", "x86_64-w64-mingw32-gcc")))
    if shutil.which(os.getenv("WINCC", "x86_64-w64-mingw32-gcc"))
    else None
)
WINEDBG_SUPPORTED = (
    WINEDBG_BINARY is not None and WINEDBG_CROSS_CC is not None and ARCH == "x86_64"
)
# creating the wine prefix on the very first run takes a while
WINEDBG_STARTUP_TIMEOUT_SEC: float = 90.0

GEF_RIGHT_ARROW = " → "

CommandType = Union[str, Iterable[str]]


ERROR_INACTIVE_SESSION_MESSAGE = "[*] No debugging session active\n"
WARNING_DEPRECATION_MESSAGE = "is deprecated and will be removed in a feature release."

IN_GITHUB_ACTIONS = os.getenv("GITHUB_ACTIONS") == "true"


class Color(enum.Enum):
    """Used to colorify terminal output."""

    NORMAL = "\001\033[0m\002"
    GRAY = "\001\033[1;38;5;240m\002"
    LIGHT_GRAY = "\001\033[0;37m\002"
    RED = "\001\033[31m\002"
    GREEN = "\001\033[32m\002"
    YELLOW = "\001\033[33m\002"
    BLUE = "\001\033[34m\002"
    PINK = "\001\033[35m\002"
    CYAN = "\001\033[36m\002"
    BOLD = "\001\033[1m\002"
    UNDERLINE = "\001\033[4m\002"
    UNDERLINE_OFF = "\001\033[24m\002"
    HIGHLIGHT = "\001\033[3m\002"
    HIGHLIGHT_OFF = "\001\033[23m\002"
    BLINK = "\001\033[5m\002"
    BLINK_OFF = "\001\033[25m\002"


def is_glibc_ge(major, minor):
    ver = platform.libc_ver()
    if ver[0] == "glibc":
        (glibc_major, glibc_minor, *_) = list(map(int, ver[1].split(".")))
        return (glibc_major, glibc_minor) >= (major, minor)
    return False


def is_64b() -> bool:
    return ARCH in CI_VALID_ARCHITECTURES_64B


def is_32b() -> bool:
    return ARCH in CI_VALID_ARCHITECTURES_32B


def debug_target(name: str, extension: str = ".out") -> pathlib.Path:
    target = TMPDIR / f"{name}{extension}"
    if not target.exists():
        subprocess.run(["make", "-C", "tests/binaries", target.name])
        if not target.exists():
            raise FileNotFoundError(f"Could not find file '{target}'")
    return target


def start_gdbserver(
    exe: Union[str, pathlib.Path] = debug_target("default"),
    host: str = GDBSERVER_DEFAULT_HOST,
    port: int = GDBSERVER_DEFAULT_PORT,
) -> subprocess.Popen:
    """Start a gdbserver on the target binary.

    Args:
        exe (str, optional): the binary to execute. Defaults to debug_target("default").
        port (int, optional): the port to make gdbserver listen on. Defaults to 1234.

    Returns:
        subprocess.Popen: a Popen object for the gdbserver process.
    """
    cmd = [GDBSERVER_BINARY, f"{host}:{port}", exe]
    logging.debug(f"Starting {cmd}")
    return subprocess.Popen(cmd)


def start_gdbserver_multi(
    host: str = GDBSERVER_DEFAULT_HOST,
    port: int = GDBSERVER_DEFAULT_PORT,
) -> subprocess.Popen:
    cmd = [GDBSERVER_BINARY, "--multi", f"{host}:{port}"]
    logging.debug(f"Starting {cmd}")
    return subprocess.Popen(cmd)


def stop_gdbserver(gdbserver: subprocess.Popen) -> None:
    """Stop the gdbserver and wait until it is terminated if it was
    still running. Needed to make the used port available again.

    Args:
        gdbserver (subprocess.Popen): the gdbserver process to stop.
    """
    if gdbserver.poll() is None:
        gdbserver.kill()
        gdbserver.wait()


@contextlib.contextmanager
def gdbserver_session(
    port: int = GDBSERVER_DEFAULT_PORT,
    host: str = GDBSERVER_DEFAULT_HOST,
    exe: Union[str, pathlib.Path] = debug_target("default"),
):
    sess = start_gdbserver(exe, host, port)
    try:
        time.sleep(GDBSERVER_STARTUP_DELAY_SEC)
        yield sess
    finally:
        stop_gdbserver(sess)


@contextlib.contextmanager
def gdbserver_multi_session(
    port: int = GDBSERVER_DEFAULT_PORT,
    host: str = GDBSERVER_DEFAULT_HOST,
):
    sess = start_gdbserver_multi(host, port)
    try:
        time.sleep(GDBSERVER_STARTUP_DELAY_SEC)
        yield sess
    finally:
        stop_gdbserver(sess)


@contextlib.contextmanager
def winedbg_session(
    exe: Union[str, pathlib.Path],
    timeout: float = WINEDBG_STARTUP_TIMEOUT_SEC,
):
    """Start a `winedbg --gdb` proxy on `exe`, which must be a PE that the local wine can run.
    `--no-start` creates the process suspended and makes winedbg wait for a GDB to connect
    instead of spawning one itself; the port it picked is only known from the `target remote
    localhost:<port>` line it writes to stderr, so scrape it out of the (otherwise very noisy)
    wine output.

    Yields: the port winedbg listens on.
    """
    if not WINEDBG_BINARY:
        raise FileNotFoundError("Missing file `winedbg`")

    cmd = [str(WINEDBG_BINARY), "--gdb", "--no-start", str(exe)]
    logging.debug(f"Starting {cmd}")
    sess = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        assert sess.stdout
        port = None
        output = []
        selector = selectors.DefaultSelector()
        selector.register(sess.stdout, selectors.EVENT_READ)
        deadline = time.time() + timeout
        while port is None and time.time() < deadline:
            if not selector.select(timeout=1.0):
                # nothing to read: keep waiting, unless winedbg gave up already
                if sess.poll() is not None:
                    break
                continue
            line = sess.stdout.readline()
            if not line:
                break
            output.append(line.rstrip())
            match = re.search(r"target remote localhost:(\d+)", line)
            if match:
                port = int(match.group(1))
        selector.close()

        if port is None:
            # wine refuses a PE it cannot run (e.g. an x86 one on an arm64 host), so report
            # what it said rather than just the timeout
            raise RuntimeError(
                f"winedbg did not report a port for '{exe}'. Its output was:\n"
                + "\n".join(output[-15:])
            )

        yield port
    finally:
        if sess.poll() is None:
            sess.kill()
            sess.wait()


def start_qemuuser(
    exe: Union[str, pathlib.Path] = debug_target("default"),
    port: int = GDBSERVER_DEFAULT_PORT,
    qemu_exe: pathlib.Path = QEMU_USER_X64_BINARY,
    args: list[str] | None = None,
) -> subprocess.Popen:
    cmd = [qemu_exe, "-g", str(port)]
    if args:
        cmd.extend(args)
    cmd.append(exe)
    logging.info(f"Starting '{cmd}'")
    return subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def stop_qemuuser(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.kill()
        process.wait()


@contextlib.contextmanager
def qemuuser_session(*args, **kwargs):
    exe = kwargs.get("exe", "") or debug_target("default")
    port = kwargs.get("port", GDBSERVER_DEFAULT_PORT)
    qemu_exe = kwargs.get("qemu_exe", None) or QEMU_USER_X64_BINARY
    args = kwargs.get("args", None)
    if args:
        # if specified, expect a list of strings
        assert isinstance(args, list)
        assert len(args)
        for arg in args:
            assert isinstance(arg, str)

    sess = start_qemuuser(exe, port=port, qemu_exe=qemu_exe, args=args)
    try:
        time.sleep(GDBSERVER_STARTUP_DELAY_SEC)
        yield sess
    finally:
        stop_qemuuser(sess)


def find_symbol(binary: pathlib.Path, symbol: str) -> int:
    """Find a symbol by name in a ELF binary using `objdump`.
    The expect output syntax for `objdump` is:
    SYMBOL TABLE:
    0000000000000318 l    d  .interp        0000000000000000              .interp
    0000000000000338 l    d  .note.gnu.property     0000000000000000              .note.gnu.property
    0000000000000358 l    d  .note.gnu.build-id     0000000000000000              .note.gnu.build-id
    000000000000037c l    d  .note.ABI-tag  0000000000000000              .note.ABI-tag

    Args:
        binary (pathlib.Path): the ELF file to inspect
        symbol (str): the name of the symbol to find

    Returns:
        int the address/offset of the symbol

    Raises:
        KeyError if the symbol is not found
    """
    name = symbol.encode("utf8")
    for line in [
        x.strip().split()
        for x in subprocess.check_output(["objdump", "-t", binary]).splitlines()
        if len(x.strip())
    ]:
        if line[-1] == name:
            return int(line[0], 0x10)
    raise KeyError(f"`{symbol}` not found in {binary}")


def findlines(substring: str, buffer: str) -> List[str]:
    """Extract the lines from the buffer which contains the pattern
    `substring`

    Args:
        substring (str): the pattern to look for
        buffer (str): the buffer to look into

    Returns:
        List[str]
    """
    return [line.strip() for line in buffer.splitlines() if substring in line.strip()]


def removeafter(substring: str, buffer: str, included: bool = False) -> str:
    """Returns a copy of `buffer` truncated after `substring` is found. If
    `included` is True, the result also includes the substring.

    Args:
        substring (str)
        buffer (str)
        buffer (bool)

    Returns:
        str
    """
    idx = buffer.find(substring)
    if idx < 0:
        return buffer

    if not included:
        idx += len(substring)

    return buffer[:idx]


def removeuntil(substring: str, buffer: str, included: bool = False) -> str:
    """Returns a copy of `buffer` truncated until `substring` is found. If
    `included` is True, the result also includes the substring.

    Args:
        substring (str)
        buffer (str)
        buffer (bool)

    Returns:
        str
    """
    idx = buffer.find(substring)
    if idx < 0:
        return buffer

    if not included:
        idx += len(substring)

    return buffer[idx:]


def download_file(url: str) -> Optional[bytes]:
    """Download a file from the internet.

    Args:
        url (str)

    Returns:
        Optional[bytes]
    """
    try:
        http = urlopen(url)
        return http.read() if http.getcode() == 200 else None
    except Exception:
        return None


def u8(x: bytes) -> int:
    return struct.unpack("<B", x[:1])[0]


def u16(x: bytes) -> int:
    return struct.unpack("<H", x[:2])[0]


def u32(x: bytes) -> int:
    return struct.unpack("<I", x[:4])[0]


def u64(x: bytes) -> int:
    return struct.unpack("<Q", x[:8])[0]


def p8(x: int) -> bytes:
    return struct.pack("<B", x)


def p16(x: int) -> bytes:
    return struct.pack("<H", x)


def p32(x: int) -> bytes:
    return struct.pack("<I", x)


def p64(x: int) -> bytes:
    return struct.pack("<Q", x)


__available_ports = list()


def get_random_port() -> int:
    global __available_ports
    if len(__available_ports) < 2:
        __available_ports = list(range(1024, 65535))
    idx = random.choice(range(len(__available_ports)))
    port = __available_ports[idx]
    __available_ports.pop(idx)
    return port
