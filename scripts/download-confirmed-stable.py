#!/usr/bin/env python3
"""Download archived stable bytes; authenticate before exposing output."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

spec = importlib.util.spec_from_file_location("gates", Path(__file__).with_name("release-candidate-gates.py"))
gates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gates)

# This successful candidate retains the original stable set under confirmed-stable/.
# Its source is provenance for the carrier only; stable identity/signature/hash pins
# remain unchanged in release-candidate-gates.py.
STABLE_ARCHIVE_RUN_ID = "43317076057"
STABLE_ARCHIVE_SOURCE = "44cad72fc9579012d7fbb26c174ffbc50f12660c"


def download(output, public_key):
    if output.exists() or output.is_symlink():
        raise ValueError("immutable confirmed stable output exists")
    if not gates.requires_confirmed_stable(gates.VERSION):
        raise ValueError(f"{gates.VERSION} does not embed a confirmed stable release-set")
    gates.require_confirmed_stable_pins()
    output.parent.mkdir(parents=True, exist_ok=True)
    if gates.STABLE_VERSION in ("0.3.11", "0.5.0"):
        with tempfile.TemporaryDirectory(prefix=".confirmed-stable-", dir=output.parent) as temporary:
            staged = Path(temporary) / "release"
            subprocess.run(["gh", "release", "download", "v" + gates.STABLE_VERSION,
                "--repo", "NelomaiTTT/nelomai-app", "--pattern", "nelomai-runtime-*", "--dir", str(staged)], check=True)
            gates.verify_runtime_release(staged, gates.STABLE_VERSION, gates.STABLE_SOURCE,
                                         gates.STABLE_ROOT_SHA256, public_key)
            staged.rename(output)
        return
    repository = "NelomaiTTT/nelomai-app"
    run = json.loads(subprocess.run(
        ["gh", "api", f"repos/{repository}/actions/runs/{STABLE_ARCHIVE_RUN_ID}"],
        check=True, capture_output=True, text=True,
    ).stdout)
    if (str(run.get("id")) != STABLE_ARCHIVE_RUN_ID
            or run.get("head_sha") != STABLE_ARCHIVE_SOURCE
            or run.get("path") != ".github/workflows/release.yml"
            or run.get("status") != "completed" or run.get("conclusion") != "success"):
        raise ValueError("pinned stable archive is not a successful build of the expected source")
    with tempfile.TemporaryDirectory(prefix=".confirmed-stable-", dir=output.parent) as temporary:
        staged = Path(temporary) / "confirmed-stable"
        subprocess.run(["gh", "run", "download", STABLE_ARCHIVE_RUN_ID,
            "--repo", repository, "--name", "signed-runtime", "--dir", temporary], check=True)
        gates.verify_runtime_release(staged, gates.STABLE_VERSION, gates.STABLE_SOURCE,
                                     gates.STABLE_ROOT_SHA256, public_key)
        staged.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    args = parser.parse_args()
    download(args.output, args.public_key)
