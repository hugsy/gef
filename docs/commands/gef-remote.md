## Command `gef-remote`

> [!IMPORTANT]
> `gef-remote` is deprecated since 2027.01 in favor of `target remote`.
> The command will be removed in a future release. Do not rely on it.

GEF enhances GDB's [`target
remote`](https://sourceware.org/gdb/onlinedocs/gdb/Remote-Debugging.html#Remote-Debugging) and
`target extended-remote` commands through pre/post hooks: there is nothing specific to run, simply
connect as you would with plain GDB, and GEF sets up the remote session once connected. The kind of
remote target is detected automatically:

| Mode | Target |
| :-- | :-- |
| `GDBSERVER` | `gdbserver` started on a binary (`target remote`) |
| `GDBSERVER_MULTI` | `gdbserver --multi` (`target extended-remote`) |
| `QEMU_USER` | `qemu-<arch> -g PORT binary` |
| `QEMU_SYSTEM` | `qemu-system-<arch> -s` (GDB stub) |
| `RR` | [`rr`](https://rr-project.org/) replay (`GDB_UNDER_RR=1`) |
| `WINEDBG` | [`winedbg --gdb`](https://linux.die.net/man/1/winedbg) proxy (Wine) |

`gef-remote` is only a thin wrapper kept for compatibility: `gef-remote HOST PORT` runs `target
remote HOST:PORT`, and `gef-remote --pid PID HOST PORT` runs `target extended-remote HOST:PORT`
followed by `attach PID`. The `--qemu-user` and `--qemu-binary` options are ignored.

### Remote mode

#### `remote`

On the server, start `gdbserver` on the binary to debug:

```text
$ gdbserver  :1234 /tmp/default.out
Process /tmp/default.out created; pid = 258932
Listening on port 1234
```

On the client, connect with `target remote`:

```text
$ gdb /tmp/default.out
gef➤ target remote localhost:1234
Reading /lib64/ld-linux-x86-64.so.2 from remote target...
0x00007ffff7fd0100 in _start () from target:/lib64/ld-linux-x86-64.so.2
[...]
(remote) gef➤  pi gef.session.remote
RemoteSession(target='localhost:1234', local='/', mode=GDBSERVER, pid=258932)
```

The prompt changes to indicate the debugging mode is now "remote", and the context is displayed once
the session is set up. Besides that, all of GEF features are available:

![gef-remote-command](https://raw.githubusercontent.com/hugsy/gef/refs/heads/main/docs/assets/images/gef-remote-command.png)

The binary being debugged must be accessible locally at the same path as on the target (or use
`set sysroot`) for GEF to read it.

#### `remote-extended`

In extended mode (`gdbserver --multi`), gdbserver has not spawned or attached to any process yet.
Connect with `target extended-remote HOST:PORT`, then start or attach to a process as usual (for
instance `set remote exec-file`, `file`, `start`, or `attach PID`).

### Qemu mode

GEF can connect to the [Qemu GDB stub](https://qemu-project.gitlab.io/qemu/system/gdb.html) to live
debug a binary (`qemu-user`) or even the kernel (`qemu-system`). As Qemu provides a lot less
information than gdbserver, GEF may not be able to retrieve the memory layout of the target. In that
case it falls back to a mock layout (a single `rwx` mapping of the whole address space) and warns
about it.

#### `qemu-user`

 1.  Run `qemu-x86_64 -g 1234 /bin/ls`
 2.  Run `target remote :1234` from GDB (with `gdb-multiarch` for non-native architectures)

![qemu-user](https://user-images.githubusercontent.com/590234/175072835-e276ab6c-4f75-4313-9e66-9fe5a3fd220e.png)

#### `qemu-system`

To test locally, you can [download the mini image linux x64
vm](https://mega.nz/file/ldQCDQiR#yJWJ8RXAHTxREKVmR7Hnfr70tIAQDFeWSYj96SvPO1k).

 1.  Run `./run.sh`
 2.  Load the kernel image with `file vmlinux` if you have it, and run `target remote :1234`

![qemu-system](https://user-images.githubusercontent.com/590234/175071351-8e06aa27-dc61-4fd7-9215-c345dcebcd67.png)

### `rr` support

GEF can be used with the time-travel tool [`rr`](https://rr-project.org/) as it will act as a
remote session. Most of the commands will work as long as the debugged binary is present on the
target.

GEF can be loaded from `rr` as such in a very similar way it is loaded gdb. The `-x` command line
toggle can be passed load it as it would be for any gdbinit script

```text
$ cat ~/load-with-gef-extras
source ~/code/gef/gef.py
gef config gef.extra_plugins_dir ~/code/gef-extras/scripts
gef config pcustom.struct_path ~/code/gef-extras/structs

$ rr record /usr/bin/date
[...]

$ rr replay -x ~/load-with-gef-extras
[...]
(remote) gef➤  pi gef.binary
ELF('/usr/bin/date', ELF_64_BITS, X86_64)
(remote) gef➤  pi gef.session
Session(Remote, pid=3068, os='linux')
(remote) gef➤  pi gef.session.remote
RemoteSession(target=':0', local='/', mode=RR)
(remote) gef➤  vmmap
[ Legend:  Code | Heap | Stack ]
Start              End                Offset             Perm Path
0x0000000068000000 0x0000000068200000 0x0000000000200000 rwx
0x000000006fffd000 0x0000000070001000 0x0000000000004000 r-x /usr/lib/rr/librrpage.so
0x0000000070001000 0x0000000070002000 0x0000000000001000 rw- /tmp/rr-shared-preload_thread_locals-801763-0
0x00005580b30a3000 0x00005580b30a6000 0x0000000000003000 r-- /usr/bin/date
0x00005580b30a6000 0x00005580b30b6000 0x0000000000010000 r-x /usr/bin/date
0x00005580b30b6000 0x00005580b30bb000 0x0000000000005000 r-- /usr/bin/date
0x00005580b30bc000 0x00005580b30be000 0x0000000000002000 rw- /usr/bin/date
0x00007f21107c7000 0x00007f21107c9000 0x0000000000002000 r-- /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
0x00007f21107c9000 0x00007f21107f3000 0x000000000002a000 r-x /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
0x00007f21107f3000 0x00007f21107fe000 0x000000000000b000 r-- /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
0x00007f21107ff000 0x00007f2110803000 0x0000000000004000 rw- /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
0x00007ffcc951a000 0x00007ffcc953c000 0x0000000000022000 rw- [stack]
0x00007ffcc95ab000 0x00007ffcc95ad000 0x0000000000002000 r-x [vdso]
0xffffffffff600000 0xffffffffff601000 0x0000000000001000 --x [vsyscall]
(remote) gef➤  pi len(gef.memory.maps)
14
```

### `winedbg` support

GEF can debug a Windows program running under [Wine](https://www.winehq.org/), through
[`winedbg`](https://linux.die.net/man/1/winedbg)'s GDB proxy. Start the proxy with `--no-start` so
that it waits for a GDB to connect instead of spawning one itself, and connect to the port it
prints:

```text
$ winedbg --gdb --no-start program.exe
WineDbg starting on pid 0204
target remote localhost:36633
```

```text
$ gdb -q -ex 'source ~/code/gef/gef.py' -ex 'target remote localhost:36633'
(winedbg) gef➤  pi gef.session
Session(type=Remote/WINEDBG, pid=42000, os='linux')
(winedbg) gef➤  pi gef.session.remote
RemoteSession(target='localhost:36633', local='/', mode=WINEDBG)
(winedbg) gef➤  vmmap
Start              End                Offset             Perm Path
0x000000007ffc0000 0x000000007ffe0000 0x0000000000000000 rw-
0x000000007ffe0000 0x000000007ffe1000 0x0000000000000000 r--
0x0000000140000000 0x0000000140001000 0x0000000000000000 r-x
0x0000000140001000 0x0000000140007000 0x0000000000000000 r-x
[...]
```

A few things work differently in this mode, because the debuggee is a Windows process:

-  The debuggee is a PE, so none of the ELF-derived information is available: `gef.binary` stays
   unset and there is no auxiliary vector. The architecture is taken from the architecture GDB
   itself reports for the current frame.
-  The memory layout comes from winedbg's `monitor mem` command, since neither procfs nor `info
   proc mappings` applies. Only committed regions are listed, `free` and `reserve`d ones are not.
-  Permissions are the Windows `PAGE_*` protections. The copy-on-write protections
   (`PAGE_WRITECOPY`, `PAGE_EXECUTE_WRITECOPY`), which every page of a mapped PE image uses, are
   reported *without* the `w` bit: writing to them does succeed, but into a private copy.
-  Heap commands target the glibc allocator and are therefore meaningless against a Windows heap.
