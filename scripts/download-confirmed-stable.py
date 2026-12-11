#!/usr/bin/env python3
"""Download archived stable bytes; authenticate before exposing output."""
import argparse
import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

spec = importlib.util.spec_from_file_location("gates", Path(__file__).with_name("release-candidate-gates.py"))
gates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gates)

# This successful candidate retains the original stable set under confirmed-stable/.
# Its source is provenance for the carrier only; stable identity/signature/hash pins
# remain unchanged in release-candidate-gates.py.
STABLE_ARCHIVE_RUN_ID = "43317076057"
STABLE_ARCHIVE_SOURCE = "44cad72fc9579012d7fbb26c174ffbc50f12660c"

# 0.5.2 was signed without a public release. The original signing job ran
# on attempt 1, before the successful packaging retry of the same run.
STABLE_052_RUN_ID = "48656207656"
STABLE_052_ARTIFACT_ID = 16462916554
STABLE_052_ZIP_SHA256 = "f9c07eb6b29697489e2a8299f0b036c64342a35af51a090f799820c05fc6004a"


def download_signed_release(repository, directory):
    endpoint = f"repos/{repository}/actions/artifacts/{STABLE_052_ARTIFACT_ID}"
    artifact = gates.github_get(endpoint)
    run = artifact["workflow_run"]
    if (artifact.get("id") != STABLE_052_ARTIFACT_ID or artifact.get("name") != "signed-runtime"
            or artifact.get("expired") is not False or str(run.get("id")) != STABLE_052_RUN_ID
            or run.get("head_sha") != gates.STABLE_SOURCE
            or artifact.get("digest") != "sha256:" + STABLE_052_ZIP_SHA256):
        raise ValueError("unexpected signed Stable artifact")
    archive = directory / "signed-runtime.zip"
    with archive.open("xb") as stream:
        subprocess.run(["gh", "api", endpoint + "/zip"], stdout=stream, check=True)
    if gates.file_hash(archive) != STABLE_052_ZIP_SHA256:
        raise ValueError("signed Stable ZIP digest mismatch")

    # confirmed-stable/ contains the older fallback packaged inside 0.5.2.
    staged = directory / "release"
    staged.mkdir()
    with zipfile.ZipFile(archive) as bundle:
        for name in gates.publication_assets(gates.STABLE_VERSION):
            if name.startswith("nelomai-runtime-"):
                with bundle.open("release/" + name) as payload, (staged / name).open("xb") as destination:
                    shutil.copyfileobj(payload, destination)
    return staged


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
    signed_release = gates.STABLE_VERSION == "0.5.2"
    run_id = STABLE_052_RUN_ID if signed_release else STABLE_ARCHIVE_RUN_ID
    source = gates.STABLE_SOURCE if signed_release else STABLE_ARCHIVE_SOURCE
    run = gates.github_get(f"repos/{repository}/actions/runs/{run_id}")
    if (str(run.get("id")) != run_id or run.get("head_sha") != source
            or run.get("path") != ".github/workflows/release.yml"
            or run.get("status") != "completed" or run.get("conclusion") != "success"):
        raise ValueError("pinned stable archive is not a successful build of the expected source")
    with tempfile.TemporaryDirectory(prefix=".confirmed-stable-", dir=output.parent) as temporary:
        if signed_release:
            staged = download_signed_release(repository, Path(temporary))
        else:
            staged = Path(temporary) / "confirmed-stable"
            subprocess.run(["gh", "run", "download", run_id,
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
