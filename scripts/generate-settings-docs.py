#!/usr/bin/env python3.10

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any


GEF_ROOT = Path(__file__).resolve().parent.parent
GEF_PATH = GEF_ROOT / "gef.py"
MKDOCS_PATH = GEF_ROOT / "mkdocs.yml"
OUTPUT_PATH = GEF_ROOT / "docs" / "settings"
SETTINGS_MARKER = "__GEF_SETTINGS_JSON__"


def read_settings() -> list[dict[str, str]]:
    gdb_commands = f'''source {GEF_PATH}
gef config gef.disable_color 1
python
import json
print("{SETTINGS_MARKER}" + json.dumps([
    {{
        "name": name,
        "type": value.type.__name__,
        "value": str(value.value),
        "description": value.description,
    }}
    for name, value in gef.config.items()
]))
end
'''
    with tempfile.TemporaryDirectory(prefix="gef-settings-") as temp_dir:
        script_path = Path(temp_dir) / "settings.gdb"
        script_path.write_text(gdb_commands)
        env = os.environ.copy()
        env["GEF_RC"] = str(Path(temp_dir) / "gef.rc")
        result = subprocess.run(
            ["gdb", "-q", "-nx", "-batch", "-x", str(script_path)],
            cwd=GEF_ROOT,
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )

    for line in result.stdout.splitlines():
        if line.startswith(SETTINGS_MARKER):
            settings: Any = json.loads(line[len(SETTINGS_MARKER) :])
            if not isinstance(settings, list):
                raise TypeError("GDB returned an invalid settings document")
            return settings
    raise RuntimeError(f"GDB did not return settings data:\n{result.stdout}")


def main() -> None:
    settings = read_settings()
    if OUTPUT_PATH.exists():
        shutil.rmtree(OUTPUT_PATH)
    OUTPUT_PATH.mkdir(parents=True)

    commands: list[str] = []
    for setting in settings:
        name = setting["name"]
        command, _, setting_name = name.partition(".")
        if command not in commands:
            commands.append(command)
            (OUTPUT_PATH / f"{command}.md").write_text(
                f"# Settings for command [`{command}`](/gef/commands/{command})\n\n"
            )

        with (OUTPUT_PATH / f"{command}.md").open("a") as doc:
            doc.write(
                f"##  `{setting_name}`\n\n"
                f"**Name** `{name}`\n\n"
                f"**Type** `{setting['type']}`\n\n"
                f"**Default**Value: `{setting['value']}`\n\n"
                f"**Description** {setting['description']}\n\n"
            )

    mkdocs = MKDOCS_PATH.read_text()
    mkdocs = re.sub(
        r"(?m)^- Settings:\n(?:  - [^\n]*\n)*",
        "",
        mkdocs,
    ).rstrip()
    mkdocs += "\n- Settings:\n"
    mkdocs += "".join(f"  - {command}: settings/{command}.md\n" for command in commands)
    MKDOCS_PATH.write_text(mkdocs)
    print(f"Settings docs written to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
