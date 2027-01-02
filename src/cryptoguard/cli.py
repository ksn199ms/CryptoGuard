"""Installed CLI wrapper resolving bundled or repository assets cleanly outside repo root."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path


def _resolve_scripts_dir() -> Path:
    pkg_dir = Path(__file__).resolve().parent
    bundled_scripts = pkg_dir / "_bundled_scripts"
    repo_scripts = pkg_dir.parent.parent / "scripts"
    if (pkg_dir / "_bundled_schemas" / "scope.schema.json").is_file() and bundled_scripts.is_dir():
        os.environ.setdefault("CRYPTOGUARD_ASSET_ROOT", str(pkg_dir))
        return bundled_scripts
    if repo_scripts.is_dir():
        return repo_scripts
    raise RuntimeError("Unable to locate CryptoGuard scripts directory.")


def main(argv: list[str] | None = None) -> int:
    scripts_dir = _resolve_scripts_dir()
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    script_path = scripts_dir / "cryptoguard.py"
    spec = importlib.util.spec_from_file_location("_cryptoguard_cli_impl", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load CryptoGuard CLI module from {script_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["_cryptoguard_cli_impl"] = module
    spec.loader.exec_module(module)
    return int(module.main(argv))


if __name__ == "__main__":
    sys.exit(main())
