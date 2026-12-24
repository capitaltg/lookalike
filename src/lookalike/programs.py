"""Finding the programs that are run: gpg, the aws and conjur commands, and those of ``cmd:``."""

from __future__ import annotations

import os
import shutil

WINDOWS = os.name == "nt"


def which(name: str, path: str | None = None) -> str | None:
    """``shutil.which``, but on Windows only in the folders the PATH (or ``path``) names.

    There ``shutil.which`` looks in the current directory before anything else, and so does
    Windows itself when it is told to start a program by its bare name. The current directory
    is often the folder the data came in, and a ``gpg.exe`` lying there must not be run."""
    if not WINDOWS:
        return shutil.which(name, path=path)
    endings = [e for e in (os.environ.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD").split(";") if e]
    whole = name.lower().endswith(tuple(e.lower() for e in endings))
    files = [name] if whole else [name + e for e in endings]
    for folder in (os.environ.get("PATH", "") if path is None else path).split(os.pathsep):
        folder = folder.strip('"')
        if os.path.isabs(folder):  # any other is relative to the current directory, or is that directory
            for file in files:
                if os.path.isfile(found := os.path.join(folder, file)):
                    return found
    return None
