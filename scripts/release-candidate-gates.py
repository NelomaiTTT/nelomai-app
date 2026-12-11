#!/usr/bin/env python3
"""Release authorization checks; no private key discovery and no write API.

All GitHub calls are GET. Only the separate publication job may create a
release, after this module has rechecked pinned source and retained bytes.
Only first attempts with unique reviews for current environment IDs qualify.
Failed/rejected attempts or ambiguous review history require a new workflow
run and fresh approvals; GitHub's rerun action cannot reuse these approvals.
"""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import stat
import tempfile
import zipfile

BASE = "632cc4b40872c559a75e5d7104b72bae17ac91c3"
VERSION = json.loads((Path(__file__).resolve().parents[1] / "package.json").read_text())["version"]
if VERSION.startswith("0.5.") and VERSION not in ("0.5.0", "0.5.1", "0.5.2"):
    STABLE_VERSION = "0.5.2"
    STABLE_SOURCE = "d0715ed0398a077db43365d4e3aa581d3e92f804"
    STABLE_ROOT_SHA256 = "1ff1767462f158aa45593cc4f3210726cbcc89e86fefe57a5f6c5e5ff624a74e"
elif VERSION.startswith("0.5."):
    STABLE_VERSION = "0.5.0"
    STABLE_SOURCE = "45969664a3985f82747324e36d04edc38e82363b"
    STABLE_ROOT_SHA256 = "7e5b080638710fc0fbfeba05a2d0e58b5487f58257f0e7a2a8af74371da2a8cd"
elif VERSION.startswith("0.4."):
    STABLE_VERSION = "0.3.11"
    STABLE_SOURCE = "c6bb7a719846c11edfb7d058f19e2da99837aad7"
    STABLE_ROOT_SHA256 = "deb059042cfb1ac7357c5855711e7b2616f7332ed0a19522470f20f6634cde2f"
else:
    STABLE_VERSION = "0.2.21"
    STABLE_SOURCE = "1e0ec39711111333d0c5cdcd5298f453f9b5cfa9"
    STABLE_ROOT_SHA256 = "007a1d823e7f113502ebfa9f74d712c9c13b1716a5b906f60dca157db1730bb6"
    STABLE_RUN_ID = "39945653209"
SIGNING_ENVIRONMENT = "release-candidate-signing"
FINALIZATION_ENVIRONMENT = "release-candidate-finalization"
ACCEPTANCE_ENVIRONMENT = "release-candidate-acceptance"
PUBLICATION_ENVIRONMENT = "release-publication"
CANDIDATE_ENVIRONMENTS = (SIGNING_ENVIRONMENT, FINALIZATION_ENVIRONMENT, ACCEPTANCE_ENVIRONMENT)
ENVIRONMENTS = (*CANDIDATE_ENVIRONMENTS, PUBLICATION_ENVIRONMENT)
PACKAGE_NAMES = {
    "linux": f"nelomai-{VERSION}-linux-x86_64.AppImage", "windows": f"nelomai-{VERSION}-windows-x86_64.exe",
    "macos": f"nelomai-{VERSION}-macos-aarch64.app.tar.gz",
    "android": f"nelomai-{VERSION}-android-aarch64.apk",
}
MACOS_DMG_NAME = f"nelomai-{VERSION}-macos-aarch64.dmg"


def requires_confirmed_stable(version):
    return version not in ("0.2.20", "0.5.0")


def require_confirmed_stable_pins():
    if not STABLE_SOURCE or not STABLE_ROOT_SHA256:
        raise ValueError(f"pin the verified public {STABLE_VERSION} source SHA and release-set SHA-256")
    full_source(STABLE_SOURCE)
    if not re.fullmatch(r"[0-9a-f]{64}", STABLE_ROOT_SHA256):
        raise ValueError("invalid confirmed stable release-set SHA-256")


def release_targets(scope="all", version=None):
    version = VERSION if version is None else version
    desktops = (("linux", "x86_64"), ("macos", "aarch64"), ("windows", "x86_64"))
    if version.startswith("0.5."):
        if scope == "all":
            return (("android", "aarch64"), *desktops)
        raise ValueError("0.5.x requires a combined four-platform release")
    desktop_version = tuple(map(int, version.split("."))) >= (0, 4)
    if desktop_version:
        if scope in ("all", "desktop"):
            return desktops
    elif scope == "all":
        return (("android", "aarch64"), *desktops)
    elif scope == "android":
        return (("android", "aarch64"),)
    raise ValueError("release scope differs from the version family")


def updater_packages(version, scope="all"):
    """0.4.1 ships both macOS formats for the archive-only updater."""
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version):
        raise ValueError("unsupported shipping release version")
    formats = {
        "linux": ("appimage", "AppImage"),
        "windows": ("nsis", "exe"),
        "macos": ("app", "app.tar.gz"),
        "android": ("apk", "apk"),
    }
    packages = {}
    for platform, architecture in release_targets(scope, version):
        kind, suffix = formats[platform]
        stem = f"nelomai-{version}-{platform}-{architecture}"
        if platform == "macos" and tuple(map(int, version.split("."))) >= (0, 4):
            packages[platform, architecture, "dmg"] = stem + ".dmg"
            if tuple(map(int, version.split("."))) >= (0, 4, 2):
                continue
        packages[platform, architecture, kind] = f"{stem}.{suffix}"
    return packages


def publication_assets(version, scope="all"):
    targets = release_targets(scope, version)
    packages = updater_packages(version, scope)
    assets = set(packages.values()) | {
        "nelomai-release-manifest.json", "nelomai-release-manifest.sig",
        f"nelomai-runtime-{version}-release-set.manifest.json",
        f"nelomai-runtime-{version}-release-set.manifest.sig",
        *(f"nelomai-runtime-{version}-{platform}-{arch}{suffix}"
          for platform, arch in targets
          for suffix in (".zip", ".manifest.json", ".manifest.sig")),
    }
    if ("android", "aarch64") in targets:
        assets.update(f"nelomai-{version}-amneziawg-android-source{suffix}"
                      for suffix in (".tar.gz", ".tar.gz.sha256"))
    if ("macos", "aarch64", "dmg") in packages:
        assets.add(f"nelomai-{version}-macos-aarch64.dmg.sig")
    return frozenset(assets)


def publish_assets(scope="all"):
    return publication_assets(VERSION, scope)


PUBLISH_ASSETS = publish_assets()


def mode_policy(mode="build_only"):
    """Necessary mode restriction, never sufficient proof of environment approval."""
    if mode == "build_only":
        return {"contents": "read", "trust": "test", "environments": [],
                "operations": ["build", "test_sign", "verify", "upload_candidate"]}
    if mode == "sign_candidate":
        return {"contents": "read", "trust": "release",
                "environments": list(CANDIDATE_ENVIRONMENTS),
                "operations": ["build", "release_sign", "verify", "upload_candidate", "accept"]}
    if mode == "publish_approved_candidate":
        return {"contents": "write", "trust": "release", "environments": [PUBLICATION_ENVIRONMENT],
                "operations": ["verify", "create_tag", "create_release", "notify"]}
    raise ValueError("unknown release mode")


def require_operation(mode, operation):
    if operation not in mode_policy(mode)["operations"]:
        raise ValueError("release operation is forbidden in this mode")


def git(root, *args, allow_missing=False):
    result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    if result.returncode:
        if allow_missing and result.returncode == 1:
            return None
        raise ValueError("source check failed: " + result.stderr.strip())
    return result.stdout.strip()


def full_source(source):
    if not isinstance(source, str) or not re.fullmatch("[0-9a-f]{40}", source):
        raise ValueError("source_sha must be full lowercase 40-hex")


def verify_source(root, source, version, *, base=BASE, mode="sign_candidate"):
    mode_policy(mode)
    full_source(source)
    if version not in ("0.2.20", VERSION):
        raise ValueError("unsupported release version")
    if git(root, "rev-parse", "HEAD") != source:
        raise ValueError("checkout HEAD differs from source_sha")
    # Run before generated build inputs/parent-managed vendor patches. Never
    # repair a dirty caller checkout: only a clean pinned checkout can pass.
    git(root, "diff", "--exit-code", "--ignore-submodules=none", "HEAD", "--")
    git(root, "merge-base", "--is-ancestor", base, source)
    # This maintenance line is linear. Rejecting every merge after the base
    # closes main/hot-standby merges even after their branch refs disappear.
    if version == "0.2.20" and git(root, "rev-list", "--merges", base + ".." + source):
        raise ValueError("maintenance source must not contain merges")
    tag = "refs/tags/v" + version
    # Test-key builds cannot be published and may test fixes after this tag.
    # Release callers (including callers without an explicit mode) stay strict.
    if mode != "build_only" and git(root, "show-ref", "--verify", "--quiet", tag, allow_missing=True) is not None:
        if git(root, "rev-parse", tag + "^{}") != source:
            raise ValueError("existing peeled tag differs from source_sha")


def require_protected_environment(environment):
    rules = environment.get("protection_rules", [])
    approval = [rule for rule in rules if rule.get("type") == "required_reviewers"]
    if (len(approval) != 1
            or type(approval[0].get("prevent_self_review")) is not bool
            or not approval[0].get("reviewers")
            or not all(reviewer.get("reviewer", {}).get("id") for reviewer in approval[0]["reviewers"])):
        raise ValueError("environment requires configured reviewers and an explicit self-review policy")


def require_first_attempt(run, run_id, run_attempt=1):
    # Review history has no documented deployment-attempt association. Never
    # reuse that history for a rerun or infer freshness from record ordering.
    if (type(run_attempt) is not int or run_attempt != 1
            or type(run.get("run_attempt")) is not int or run["run_attempt"] != run_attempt
            or not re.fullmatch(r"[1-9][0-9]*", str(run_id)) or str(run.get("id")) != str(run_id)):
        raise ValueError("approval requires the first attempt of a new workflow run")


def require_candidate_run(run, run_id, source, repository, run_attempt=1):
    require_first_attempt(run, run_id, run_attempt)
    full_source(source)
    if (run.get("status") != "completed" or run.get("conclusion") != "success"
            or run.get("event") != "workflow_dispatch" or run.get("head_sha") != source
            or run.get("path") != ".github/workflows/release.yml"
            or run.get("repository", {}).get("full_name") != repository):
        raise ValueError("approved candidate run provenance mismatch")


def require_publishable_inventory(inventory, run_id, source, environment_ids, run_attempt=1, *, scope="all"):
    require_first_attempt({"id": inventory.get("run_id"), "run_attempt": inventory.get("run_attempt")}, run_id, run_attempt)
    if (inventory.get("trust") != "release" or inventory.get("mode") != "sign_candidate"
            or inventory.get("source_sha") != source or str(inventory.get("run_id")) != str(run_id)
            or not environment_ids or inventory.get("environment_ids") != environment_ids):
        raise ValueError("test-key, build-only or foreign candidate is permanently nonpublishable")
    packages = set(updater_packages(VERSION, scope).values())
    if ("macos", "aarch64", "dmg") in updater_packages(VERSION, scope):
        packages.add(MACOS_DMG_NAME + ".sig")
    if inventory.get("release_scope", "all") != scope:
        raise ValueError("candidate release scope mismatch")
    assets = inventory.get("assets", {})
    if isinstance(assets, dict) and not set(assets) <= publish_assets(scope):
        raise ValueError("nonpublishable or acceptance-only asset in candidate inventory")
    if not isinstance(assets, dict) or any(not re.fullmatch(r"[0-9a-f]{64}", str(assets.get(name, ""))) for name in packages):
        raise ValueError("approved digests for all selected exact installer/package names required")


def github_get(endpoint):
    result = subprocess.run(["gh", "api", "--method", "GET", endpoint], check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


def check_environment(repository, name):
    if name not in ENVIRONMENTS:
        raise ValueError("unknown release environment")
    environment = github_get(f"repos/{repository}/environments/{name}")
    require_protected_environment(environment)
    if environment.get("name") != name or type(environment.get("id")) is not int or environment["id"] <= 0:
        raise ValueError("current environment identity is unavailable")
    return environment["id"]


def check_approvals(repository, run_id, required=CANDIDATE_ENVIRONMENTS, *, run_attempt=1):
    run_endpoint = f"repos/{repository}/actions/runs/{run_id}"
    require_first_attempt(github_get(run_endpoint), run_id, run_attempt)
    identities = {name: check_environment(repository, name) for name in required}
    approvals = github_get(f"repos/{repository}/actions/runs/{run_id}/approvals")
    if not identities or not isinstance(approvals, list):
        raise ValueError("approval association is unavailable")
    approved = set()
    for review in approvals:
        for environment in review.get("environments", []):
            name, identity = environment.get("name"), environment.get("id")
            if name not in identities and identity not in identities.values():
                continue
            if (review.get("state") != "approved" or name not in identities
                    or type(identity) is not int or identity != identities[name] or name in approved):
                raise ValueError("conflicting, stale or ambiguous approval history; start a new run")
            approved.add(name)
    if set(identities) != approved:
        raise ValueError("candidate lacks actual required environment approvals")
    # Do not accept a rerun or environment replacement that happened while the
    # read-only checks were in progress.
    require_first_attempt(github_get(run_endpoint), run_id, run_attempt)
    if identities != {name: check_environment(repository, name) for name in required}:
        raise ValueError("environment identity changed during approval verification")
    return identities


def check_remote_tag(repository, version, source):
    full_source(source)
    # Query matching refs rather than interpreting all API failures as 404.
    refs = github_get(f"repos/{repository}/git/matching-refs/tags/v{version}")
    exact = [ref for ref in refs if ref.get("ref") == f"refs/tags/v{version}"]
    if not exact:
        return False
    if len(exact) != 1:
        raise ValueError("ambiguous release tag")
    value = exact[0]["object"]
    seen = set()
    while value["type"] == "tag":
        if value["sha"] in seen or len(seen) >= 8:
            raise ValueError("invalid annotated tag chain")
        seen.add(value["sha"])
        value = github_get(f"repos/{repository}/git/tags/{value['sha']}")["object"]
    if value.get("type") != "commit" or value.get("sha") != source:
        raise ValueError("remote peeled tag differs from source_sha; never retag")
    return True


def file_hash(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("candidate asset missing or nonregular")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_inventory(directory, inventory, expected_digest):
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest) or file_hash(inventory) != expected_digest:
        raise ValueError("approved installer/package inventory digest mismatch")
    document = json.loads(inventory.read_bytes())
    assets = document.get("assets")
    if not isinstance(assets, dict) or not assets:
        raise ValueError("candidate inventory is empty")
    for name, digest in assets.items():
        if (Path(name).name != name or name.startswith(".") or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or file_hash(directory / name) != digest):
            raise ValueError("approved candidate asset digest mismatch")
    actual = {path.name for path in directory.iterdir() if path != inventory}
    if actual != set(assets):
        raise ValueError("candidate contains missing or additional assets")
    return document


def verify_retained_artifact(metadata, archive, directory, artifact_id, run_id, source, repository_id):
    """Bind local bytes to GET /actions/artifacts/{id}, not an uploaded receipt.

    GitHub's documented artifact digest hashes the uploaded ZIP. Require that
    digest and its original-run/repository identity before reading its contents.
    Missing/expired retention is never recoverable by rebuilding under old approval.
    """
    full_source(source)
    run = metadata.get("workflow_run", {})
    if (str(metadata.get("id")) != str(artifact_id) or not re.fullmatch(r"[1-9][0-9]*", str(artifact_id))
            or metadata.get("name") != f"candidate-{VERSION}" or metadata.get("expired") is not False
            or str(run.get("id")) != str(run_id) or run.get("head_sha") != source
            or type(repository_id) is not int or repository_id <= 0
            or run.get("repository_id") != repository_id or run.get("head_repository_id") != repository_id):
        raise ValueError("retained artifact provenance mismatch")
    try:
        expires = datetime.fromisoformat(metadata["expires_at"].replace("Z", "+00:00"))
        if expires.tzinfo is None or expires <= datetime.now(timezone.utc):
            raise ValueError("expired retained artifact; new candidate and acceptance required")
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("retained artifact expiry is unavailable") from error
    if (metadata.get("digest") != "sha256:" + file_hash(archive)
            or type(metadata.get("size_in_bytes")) is not int
            or metadata["size_in_bytes"] != archive.stat().st_size):
        raise ValueError("retained ZIP digest or size mismatch")
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("retained extraction directory is invalid")
    with zipfile.ZipFile(archive) as bundle:
        entries = bundle.infolist()
        names = [entry.filename for entry in entries]
        if (not 0 < len(entries) <= 128 or len(set(names)) != len(names)
                or {path.name for path in directory.iterdir()} != set(names)
                or sum(entry.file_size for entry in entries) > 20 * 1024**3):
            raise ValueError("retained file inventory differs")
        for entry in entries:
            name = entry.filename
            mode = entry.external_attr >> 16
            if (Path(name).name != name or "\\" in name or name.startswith(".") or entry.is_dir()
                    or entry.flag_bits & 1 or stat.S_IFMT(mode) not in (0, stat.S_IFREG)
                    or not 0 < entry.file_size <= 4 * 1024**3):
                raise ValueError("retained ZIP contains an invalid asset")
            with bundle.open(entry) as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if file_hash(directory / name) != digest:
                raise ValueError("local asset differs from retained ZIP")


def verify_runtime_release(directory, version, source, root_sha256, public_key, *, scope="all"):
    spec = importlib.util.spec_from_file_location("runtime_release_set", Path(__file__).with_name("build-runtime-release-set.py"))
    aggregate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(aggregate)
    name = f"nelomai-runtime-{version}-release-set.manifest"
    root = aggregate.verifier.authenticated("release-set", directory / (name + ".json"),
        directory / (name + ".sig"), public_key, root_sha256)
    if root["runtime_version"] != version or root["source_commit"] != source:
        raise ValueError("approved release-set identity mismatch")
    actual = aggregate.collect(directory, version, source, public_key, scope=scope)
    if sorted(root["artifacts"], key=lambda item: item["platform"]) != sorted(actual, key=lambda item: item["platform"]):
        raise ValueError("retained artifacts differ from approved release-set digests")


def verify_updater_release(directory, runtime_public_key, updater_public_key, android_signer_sha256, *, scope="all"):
    """Existing release JSON/Ed25519 envelope plus Tauri's own minisign verifier.

    The two public keys are intentionally different formats and authorities.
    This reads the existing producer wire format; it cannot authorize a run.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    manifest = directory / "nelomai-release-manifest.json"
    signature = directory / "nelomai-release-manifest.sig"
    for path in (manifest, signature, runtime_public_key, updater_public_key):
        file_hash(path)
    if manifest.stat().st_size > 1024 * 1024 or signature.stat().st_size > 1024:
        raise ValueError("release envelope size limit")
    body = manifest.read_bytes()
    Ed25519PublicKey.from_public_bytes(runtime_public_key.read_bytes()).verify(
        base64.b64decode(signature.read_bytes().strip(), validate=True), body)
    document = json.loads(body)
    artifacts = document.get("artifacts", [])
    expected = updater_packages(VERSION, scope)
    identities = [(item.get("platform"), item.get("architecture"), item.get("package_kind")) for item in artifacts]
    if (document.get("schema_version") != 1 or document.get("version") != VERSION
            or len(identities) != len(expected) or set(identities) != set(expected)):
        raise ValueError("signed release index must identify all exact ordinary packages")
    executable = os.environ.get("NELOMAI_UPDATER_SIGNATURE_VERIFIER", str(Path(__file__).resolve().parents[1]
        / "target/debug/examples" / ("verify-updater-signature.exe" if os.name == "nt" else "verify-updater-signature")))
    with tempfile.TemporaryDirectory(prefix="updater-final-verification-") as temporary:
        for artifact in artifacts:
            platform = artifact["platform"]
            if artifact.get("asset_name") != expected[(platform, artifact["architecture"], artifact["package_kind"])]:
                raise ValueError("signed release contains a nonpublishable package")
            package = directory / artifact["asset_name"]
            if file_hash(package) != artifact.get("sha256") or package.stat().st_size != artifact.get("size_bytes"):
                raise ValueError("final installer digest or size differs from signed release index")
            if platform == "android":
                if not re.fullmatch(r"[0-9a-f]{64}", android_signer_sha256) or artifact.get("signature") != android_signer_sha256:
                    raise ValueError("signed APK certificate differs from explicit release certificate pin")
            else:
                signature_file = Path(temporary) / (artifact["asset_name"] + ".sig")
                signature_file.write_text(artifact["signature"])
                subprocess.run([executable, str(package), str(signature_file), str(updater_public_key)],
                               check=True, capture_output=True)
    # Keep the separately distributed DMG signature verifiable for manual
    # installation too; the signed manifest now authenticates DMG selection.
    image_name = expected.get(("macos", "aarch64", "dmg"))
    if image_name:
        image, image_signature = directory / image_name, directory / (image_name + ".sig")
        file_hash(image)
        file_hash(image_signature)
        if not 0 < image_signature.stat().st_size <= 4096:
            raise ValueError("DMG signature size limit")
        subprocess.run([executable, str(image), str(image_signature), str(updater_public_key)],
                       check=True, capture_output=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    mode_parser = commands.add_parser("mode")
    mode_parser.add_argument("--mode", default="build_only")
    mode_parser.add_argument("--operation", required=True)
    source_parser = commands.add_parser("source")
    source_parser.add_argument("--root", type=Path, default=Path.cwd())
    source_parser.add_argument("--source-sha", required=True)
    source_parser.add_argument("--version", required=True)
    source_parser.add_argument("--mode", default="sign_candidate")
    environment_parser = commands.add_parser("environment")
    environment_parser.add_argument("--repository", required=True)
    environment_parser.add_argument("--name", required=True)
    approval_parser = commands.add_parser("approval")
    approval_parser.add_argument("--repository", required=True)
    approval_parser.add_argument("--run-id", required=True)
    approval_parser.add_argument("--run-attempt", type=int, required=True)
    approval_parser.add_argument("--name", choices=ENVIRONMENTS, required=True)
    tag_parser = commands.add_parser("tag")
    tag_parser.add_argument("--repository", required=True)
    tag_parser.add_argument("--version", required=True)
    tag_parser.add_argument("--source-sha", required=True)
    candidate = commands.add_parser("candidate")
    for name in ("repository", "run-id", "source-sha", "inventory-sha256", "release-set-sha256"):
        candidate.add_argument("--" + name, required=True)
    candidate.add_argument("--directory", type=Path, required=True)
    candidate.add_argument("--public-key", type=Path, required=True)
    candidate.add_argument("--updater-public-key", type=Path, required=True)
    candidate.add_argument("--android-signer-sha256", required=True)
    candidate.add_argument("--artifact-id", required=True)
    candidate.add_argument("--artifact-archive", type=Path, required=True)
    candidate.add_argument("--run-attempt", type=int, required=True)
    candidate.add_argument("--scope", choices=("all", "android", "desktop"), default="all")
    args = parser.parse_args()
    if args.command == "mode":
        require_operation(args.mode, args.operation)
        print(json.dumps(mode_policy(args.mode)))
        return
    if args.command == "source":
        verify_source(args.root, args.source_sha, args.version, mode=args.mode)
        config = json.loads((args.root / "src-tauri/tauri.conf.json").read_bytes())
        if config["version"] != args.version:
            raise ValueError("checked-in version differs; pinned source must not be rewritten")
    elif args.command == "environment":
        check_environment(args.repository, args.name)
    elif args.command == "approval":
        check_approvals(args.repository, args.run_id, (args.name,), run_attempt=args.run_attempt)
    elif args.command == "tag":
        check_remote_tag(args.repository, args.version, args.source_sha)
    else:
        for name in ENVIRONMENTS:
            check_environment(args.repository, name)
        run = github_get(f"repos/{args.repository}/actions/runs/{args.run_id}")
        require_candidate_run(run, args.run_id, args.source_sha, args.repository, args.run_attempt)
        artifact_endpoint = f"repos/{args.repository}/actions/artifacts/{args.artifact_id}"
        verify_retained_artifact(github_get(artifact_endpoint), args.artifact_archive, args.directory,
                                 args.artifact_id, args.run_id, args.source_sha, run["repository"]["id"])
        environment_ids = check_approvals(args.repository, args.run_id, run_attempt=args.run_attempt)
        inventory = verify_inventory(args.directory, args.directory / "candidate-inventory.json", args.inventory_sha256)
        require_publishable_inventory(inventory, args.run_id, args.source_sha, environment_ids, args.run_attempt, scope=args.scope)
        verify_runtime_release(args.directory, VERSION, args.source_sha, args.release_set_sha256, args.public_key, scope=args.scope)
        verify_updater_release(args.directory, args.public_key, args.updater_public_key, args.android_signer_sha256, scope=args.scope)
        verify_retained_artifact(github_get(artifact_endpoint), args.artifact_archive, args.directory,
                                 args.artifact_id, args.run_id, args.source_sha, run["repository"]["id"])
        require_candidate_run(github_get(f"repos/{args.repository}/actions/runs/{args.run_id}"),
                              args.run_id, args.source_sha, args.repository, args.run_attempt)
    print("OK: release authorization checks passed")


if __name__ == "__main__":
    main()
