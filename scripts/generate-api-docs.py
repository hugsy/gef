#!/usr/bin/env python3.10

import re
import subprocess
from pathlib import Path


GEF_ROOT = Path(__file__).resolve().parent.parent
OUTPUT_PATH = GEF_ROOT / "docs" / "api"
DOC_PATH = OUTPUT_PATH / "gef.md"
GEF_PATH = GEF_ROOT / "gef.py"


def get_gdb_python_version() -> str:
    py_cmd = "pi print('.'.join(map(str, sys.version_info[:2])))"
    res = subprocess.check_output(["gdb", "-q", "-nx", "-ex", py_cmd, "-ex", "quit"])
    return res.decode().strip()


def generate_docs_from_gdb() -> Path:
    print("Generating API docs from GDB...")
    res = subprocess.run(
        [
            "gdb",
            "-q",
            "-nx",
            "-batch",
            "-ex",
            f"source {GEF_PATH}",
            "-ex",
            "pi from lazydocs.generation import generate_docs",
            "-ex",
            f"pi generate_docs(paths=['__main__'], output_path={str(OUTPUT_PATH)!r})",
            "-ex",
            "quit",
        ],
        cwd=GEF_ROOT,
        check=True,
    )
    res.check_returncode()
    return OUTPUT_PATH / "__main__.md"


def fixup_docs(generated_path: Path) -> str:
    print(f"Fixing up generated docs at {generated_path}")
    text = generated_path.read_text()
    generated_path.unlink()
    text = text.replace(
        "# <kbd>module</kbd> `__main__`", "# <kbd>module</kbd> `GEF`", 1
    )
    text = re.sub(
        r'<a href="([^"]*)[^`]*`([^`]*)`',
        lambda match: (
            '<a href="https://cs.github.com/hugsy/gef?q='
            f'{match.group(2)}"><img align="right" style="float:right;" '
            'src="https://img.shields.io/badge/-source-cccccc?style=flat-square"></a>'
            f"\n\n## <kbd>function</kbd> `{match.group(2)}`"
        ),
        text,
    )
    return text


def main() -> None:
    print(f"Using GDB Python version: {get_gdb_python_version()}")

    OUTPUT_PATH.mkdir(parents=True, exist_ok=True)
    for path in OUTPUT_PATH.glob("*.md"):
        path.unlink()

    generated_path = generate_docs_from_gdb()
    text = fixup_docs(generated_path)
    DOC_PATH.write_text(text)
    print(f"API docs written to {DOC_PATH}")


if __name__ == "__main__":
    main()
