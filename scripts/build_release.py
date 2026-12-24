#!/usr/bin/env python3
"""
Builds a downloadable release bundle for Objective 3 Security Package:
  1. dist/objective3-security-1.0.0.tar.gz   (clean source + models + configs + playbooks)
  2. dist/objective3-security-installer.sh   (single-file self-extracting installer that runs ./install.sh)
"""

import os
import tarfile

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DIST_DIR = os.path.join(PROJECT_ROOT, "dist")
TAR_PATH = os.path.join(DIST_DIR, "objective3-security-1.0.0.tar.gz")
SH_PATH = os.path.join(DIST_DIR, "objective3-security-installer.sh")

INCLUDE_DIRS = ["src", "scripts", "configs", "playbooks", "policies", "tests"]
INCLUDE_FILES = [
    "install.sh",
    "pyproject.toml",
    "requirements.txt",
    ".env.example",
    "Dockerfile",
    "docker-compose.yml",
]
EXCLUDE_PARTS = {"__pycache__", ".pytest_cache", ".git", ".venv", "dist"}


def _should_skip(rel_path: str) -> bool:
    parts = set(rel_path.replace("\\", "/").split("/"))
    if parts & EXCLUDE_PARTS:
        return True
    if rel_path.endswith((".pyc", ".pyo", ".log")):
        return True
    return False


def build_tarball() -> None:
    os.makedirs(DIST_DIR, exist_ok=True)
    with tarfile.open(TAR_PATH, "w:gz") as tf:
        for fname in INCLUDE_FILES:
            fpath = os.path.join(PROJECT_ROOT, fname)
            if os.path.exists(fpath):
                tf.add(fpath, arcname=f"objective3-security/{fname}")

        for dname in INCLUDE_DIRS:
            dpath = os.path.join(PROJECT_ROOT, dname)
            if not os.path.isdir(dpath):
                continue
            for root, _, files in os.walk(dpath):
                for f in files:
                    full = os.path.join(root, f)
                    rel = os.path.relpath(full, PROJECT_ROOT)
                    if not _should_skip(rel):
                        tf.add(full, arcname=f"objective3-security/{rel.replace(os.sep, '/')}")

        # Include pre-trained models if present (skip huge raw datasets)
        models_dir = os.path.join(PROJECT_ROOT, "data", "models")
        if os.path.isdir(models_dir):
            for f in os.listdir(models_dir):
                if f.endswith((".joblib", ".pt", ".json")):
                    tf.add(
                        os.path.join(models_dir, f),
                        arcname=f"objective3-security/data/models/{f}",
                    )


def build_self_extractor() -> None:
    stub = """#!/usr/bin/env bash
set -euo pipefail

TARGET_DIR="${1:-$PWD/objective3-security}"
echo "=== Objective 3 Security Package — Self-Extracting Installer ==="
echo "Extracting to: $TARGET_DIR"
mkdir -p "$(dirname "$TARGET_DIR")"

ARCHIVE_LINE=$(awk '/^__ARCHIVE_BELOW__/ {print NR + 1; exit 0; }' "$0")
tail -n+"$ARCHIVE_LINE" "$0" | tar -xz -C "$(dirname "$TARGET_DIR")"

if [ "$(dirname "$TARGET_DIR")/objective3-security" != "$TARGET_DIR" ]; then
  rm -rf "$TARGET_DIR"
  mv "$(dirname "$TARGET_DIR")/objective3-security" "$TARGET_DIR"
fi

cd "$TARGET_DIR"
chmod +x install.sh
./install.sh
exit 0
__ARCHIVE_BELOW__
"""
    with open(SH_PATH, "wb") as out:
        out.write(stub.encode("utf-8"))
        with open(TAR_PATH, "rb") as tf:
            out.write(tf.read())
    try:
        os.chmod(SH_PATH, 0o755)
    except Exception:
        pass


def main():
    build_tarball()
    build_self_extractor()
    tar_mb = os.path.getsize(TAR_PATH) / (1024 * 1024)
    sh_mb = os.path.getsize(SH_PATH) / (1024 * 1024)
    print(f"[OK] Built {TAR_PATH} ({tar_mb:.2f} MB)")
    print(f"[OK] Built {SH_PATH} ({sh_mb:.2f} MB)")


if __name__ == "__main__":
    main()
