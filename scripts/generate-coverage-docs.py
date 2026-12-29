#!/usr/bin/env python3.10

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

GEF_ROOT = Path(__file__).resolve().parent.parent
TESTS_PATH = GEF_ROOT / "tests"
OUTPUT_PATH = GEF_ROOT / "docs" / "coverage"


def get_gdb_python_version() -> str:
    py_cmd = "pi print('.'.join(map(str, sys.version_info[:2])))"
    res = subprocess.check_output(["gdb", "-q", "-nx", "-ex", py_cmd, "-ex", "quit"])
    return res.decode().strip()


def main() -> None:
    version = get_gdb_python_version()
    assert version
    python_executable = shutil.which(f"python{version}")
    if python_executable is None:
        raise FileNotFoundError(
            f"Python {version} (the version embedded in GDB) is required"
        )

    output = Path(tempfile.mkdtemp(prefix="gef-coverage-"))
    try:
        combined_data = output / ".coverage"
        run_data = output / "runs"
        run_data.mkdir()
        env = os.environ.copy()
        env["COVERAGE_DIR"] = str(run_data)

        print(f"[+] Generating coverage report in '{run_data}'")
        subprocess.run(
            [
                python_executable,
                "-m",
                "pytest",
                "--forked",
                "-n",
                str(os.cpu_count() or 1),
                "-v",
                str(TESTS_PATH),
                "-m",
                "not benchmark",
            ],
            cwd=GEF_ROOT,
            env=env,
            check=True,
        )

        print(f"[+] Combining data to '{combined_data}'")
        subprocess.run(
            [
                python_executable,
                "-m",
                "coverage",
                "combine",
                f"--data-file={combined_data}",
                *(str(path) for path in run_data.iterdir()),
            ],
            cwd=GEF_ROOT,
            check=True,
        )

        print(f"[+] Generating reports to '{OUTPUT_PATH}'")
        OUTPUT_PATH.mkdir(parents=True, exist_ok=True)
        for path in OUTPUT_PATH.iterdir():
            if path.is_file() or path.is_symlink():
                path.unlink()

        subprocess.run(
            [
                python_executable,
                "-m",
                "coverage",
                "html",
                f"--data-file={combined_data}",
                "--include=*/gef.py",
                f"--directory={OUTPUT_PATH}",
                "--precision=4",
            ],
            cwd=GEF_ROOT,
            check=True,
        )
        subprocess.run(
            [
                python_executable,
                "-m",
                "coverage",
                "xml",
                f"--data-file={combined_data}",
                "--include=*/gef.py",
                "-o",
                f"{OUTPUT_PATH / 'coverage.xml'}",
            ],
            cwd=GEF_ROOT,
            check=True,
        )
        subprocess.run(
            [
                python_executable,
                "-m",
                "coverage",
                "json",
                f"--data-file={combined_data}",
                "--include=*/gef.py",
                "-o",
                f"{OUTPUT_PATH / 'coverage.json'}",
            ],
            cwd=GEF_ROOT,
            check=True,
        )
    finally:
        shutil.rmtree(output)


if __name__ == "__main__":
    main()
