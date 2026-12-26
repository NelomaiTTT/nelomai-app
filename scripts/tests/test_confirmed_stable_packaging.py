"""Real signing/verification with independent latest and archived stable sources."""
import hashlib
import json
import shutil
from pathlib import Path
import subprocess
import tomllib
from unittest.mock import patch
import zipfile

from scripts.tests.test_runtime_artifact import ArtifactFixture, ROOT, SOURCE, module
from scripts.tests.test_runtime_release_set import RuntimeReleaseSetTest


VERSION = "0.3.16"
STABLE_VERSION = "0.2.21"


class ConfirmedStablePackagingTest(ArtifactFixture):
    def test_unified_shipping_is_latest_only_and_archives_all_four_stable_payloads(self):
        drafts, _, _ = self.inputs(native_linux=True, current_version="0.5.0")
        signer = module("sign-runtime-candidate")
        staging = module("build-runtime-acceptance-container")
        signed = self.root / "unified"
        with patch.object(signer.gates, "VERSION", "0.5.0"):
            digest = signer.sign(drafts, signed, "b" * 40, self.keyfile, self.public, version="0.5.0")
        verifier = module("verify-runtime-artifact")
        for platform, architecture in (("android", "aarch64"), ("linux", "x86_64"),
                                       ("macos", "aarch64"), ("windows", "x86_64")):
            target = signed / "containers" / platform
            self.assertEqual({path.name for path in target.iterdir()}, {"shipping"})
            document = verifier.authenticated("container", target / "shipping/container-manifest-v1.json",
                target / "shipping/container-manifest-v1.sig", self.public, platform, architecture)
            self.assertEqual([(slot["slot"], slot["manifest"]["runtime_version"]) for slot in document["slots"]],
                             [("latest", "0.5.0")])
            self.assertNotIn("stable_release_set_sha256", document)
            prefix = f"nelomai-runtime-0.5.0-{platform}-{architecture}"
            archive_name = prefix + ".zip"
            stable = (drafts / platform / "stable" / archive_name).read_bytes()
            latest = (drafts / platform / "latest" / archive_name).read_bytes()
            if platform == "android":
                self.assertNotEqual(stable, latest, "Android drafts must exercise distinct runtime payloads")
            self.assertEqual((signed / "release" / archive_name).read_bytes(), stable,
                             f"{platform} public runtime must come from the stable draft")
            self.assertEqual((signed / "latest" / platform / archive_name).read_bytes(), latest,
                             f"{platform} installer runtime must come from the latest draft")
            latest_manifest = drafts / platform / "latest" / (prefix + ".manifest.json")
            self.assertEqual(document["slots"][0]["manifest"], json.loads(latest_manifest.read_bytes()))
        self.assertFalse((signed / "confirmed-stable").exists())
        with patch.object(staging.gates, "VERSION", "0.5.0"):
            output = self.root / "staged"
            staging.stage_signed(signed, digest, output, self.public, "linux", "x86_64", "b" * 40, "shipping")
            self.assertEqual({path.name for path in (output / "runtime/engines").iterdir()}, {"latest"})

    def test_follow_up_release_uses_only_the_pinned_public_050_archive(self):
        drafts, _, _ = self.inputs(current_version="0.5.0")
        signer = module("sign-runtime-candidate")
        release = self.root / "unified"
        source = "b" * 40
        with patch.object(signer.gates, "VERSION", "0.5.0"):
            digest = signer.sign(drafts, release, source, self.keyfile, self.public, version="0.5.0")
        archive = release / "release"
        android_name = "nelomai-runtime-0.5.0-android-aarch64.zip"
        output = self.root / "downloaded"
        downloader = module("download-confirmed-stable")
        run = subprocess.run

        def network(command, **kwargs):
            if command[0] != "gh":
                return run(command, **kwargs)
            self.assertEqual(command[:8], ["gh", "release", "download", "v0.5.0",
                "--repo", "NelomaiTTT/nelomai-app", "--pattern", "nelomai-runtime-*"])
            shutil.copytree(archive, Path(command[command.index("--dir") + 1]))
            return subprocess.CompletedProcess(command, 0)

        stable_policy = dict(VERSION="0.5.1", STABLE_VERSION="0.5.0",
                             STABLE_SOURCE=source, STABLE_ROOT_SHA256=digest)
        with patch.multiple(downloader.gates, **stable_policy):
            with patch.object(downloader.gates, "STABLE_SOURCE", None), \
                 patch.object(downloader.subprocess, "run") as unexpected:
                with self.assertRaisesRegex(ValueError, "pin the verified public 0.5.0"):
                    downloader.download(output, self.public)
                unexpected.assert_not_called()
            with patch.object(downloader.subprocess, "run", side_effect=network):
                downloader.download(output, self.public)
                bad_zip = archive / android_name
                bad_zip.write_bytes(bad_zip.read_bytes() + b"tampered")
                rejected = self.root / "rejected-archive"
                with self.assertRaisesRegex(ValueError, "digest"):
                    downloader.download(rejected, self.public)
                self.assertFalse(rejected.exists())
        self.assertEqual(len(list(output.iterdir())), 14)
        downloaded_android = (output / android_name).read_bytes()
        self.assertEqual(downloaded_android, (drafts / "android/stable" / android_name).read_bytes(),
                         "the 0.5.1 input must contain the Android stable draft published in 0.5.0")
        self.assertNotEqual(downloaded_android, (drafts / "android/latest" / android_name).read_bytes())

        follow_up = self.root / "follow-up-drafts"
        self.create_drafts(output, follow_up, "0.5.0", "0.5.1", "c" * 40)
        signed = self.root / "follow-up"
        with patch.multiple(signer.gates, **stable_policy):
            signer.sign(follow_up, signed, "c" * 40, self.keyfile, self.public,
                        version="0.5.1", confirmed_stable=output, stable_public_key=self.public)
        self.assertEqual({p.name: p.read_bytes() for p in (signed / "confirmed-stable").iterdir()},
                         {p.name: p.read_bytes() for p in output.iterdir()})
        verifier = module("verify-runtime-artifact")
        for platform, architecture in verifier.release_targets("0.5.1"):
            container = signed / "containers" / platform / "shipping"
            doc = verifier.authenticated("container", container / "container-manifest-v1.json",
                container / "container-manifest-v1.sig", self.public, platform, architecture)
            self.assertEqual(doc["stable_release_set_sha256"], digest)
            self.assertEqual([(slot["slot"], slot["manifest"]["runtime_version"],
                               slot["manifest"]["source_commit"]) for slot in doc["slots"]],
                             [("latest", "0.5.1", "c" * 40), ("stable", "0.5.0", source)])

            latest_prefix = f"nelomai-runtime-0.5.1-{platform}-{architecture}"
            latest_draft = follow_up / platform / "latest"
            signed_latest = signed / "latest" / platform
            latest_archive_name = latest_prefix + ".zip"
            self.assertEqual((signed_latest / latest_archive_name).read_bytes(),
                             (latest_draft / latest_archive_name).read_bytes(),
                             f"{platform} 0.5.1 installer runtime must come from the latest draft")
            latest_manifest_name = latest_prefix + ".manifest.json"
            latest_manifest = (latest_draft / latest_manifest_name).read_bytes()
            self.assertEqual((signed_latest / latest_manifest_name).read_bytes(), latest_manifest)
            self.assertEqual(doc["slots"][0]["manifest"], json.loads(latest_manifest))

            stable_manifest = (output / f"nelomai-runtime-0.5.0-{platform}-{architecture}.manifest.json").read_bytes()
            self.assertEqual(doc["stable_platform_manifest_sha256"], hashlib.sha256(stable_manifest).hexdigest(),
                             f"{platform} stable digest must bind the downloaded 0.5.0 manifest")
            self.assertEqual(doc["slots"][1]["manifest"], json.loads(stable_manifest))

    def test_053_uses_the_signed_052_release_instead_of_its_own_fallback(self):
        downloader = module("download-confirmed-stable")
        runtime = RuntimeReleaseSetTest.four_candidates(self, version="0.5.2")
        root = self.root / "signed-root"
        digest = module("build-runtime-release-set").build(
            runtime, root, "0.5.2", SOURCE, self.keyfile, self.public)
        files = [*runtime.iterdir(), *root.iterdir()]
        archive = self.root / "signed-runtime.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            for path in files:
                bundle.write(path, "release/" + path.name)
            bundle.writestr("confirmed-stable/older-runtime", b"0.5.0")
        checksum = downloader.gates.file_hash(archive)
        run = dict(id=48656207656, head_sha=SOURCE, path=".github/workflows/release.yml",
                   status="completed", conclusion="success", run_attempt=2)
        artifact = dict(id=16462916554, name="signed-runtime", digest="sha256:" + checksum,
                        expired=False, workflow_run=dict(id=run["id"], head_sha=SOURCE))
        api = "repos/NelomaiTTT/nelomai-app/actions/"
        responses = {api + "runs/48656207656": run, api + "artifacts/16462916554": artifact}
        real_run = subprocess.run

        def download_zip(command, **kwargs):
            if command[0] != "gh":
                return real_run(command, **kwargs)
            self.assertEqual(command, ["gh", "api", api + "artifacts/16462916554/zip"])
            kwargs["stdout"].write(archive.read_bytes())
            return subprocess.CompletedProcess(command, 0)

        output = self.root / "downloaded"
        with patch.multiple(downloader.gates, VERSION="0.5.3", STABLE_VERSION="0.5.2",
                            STABLE_SOURCE=SOURCE, STABLE_ROOT_SHA256=digest, github_get=responses.__getitem__), \
             patch.multiple(downloader, STABLE_052_RUN_ID=str(run["id"]), STABLE_052_ARTIFACT_ID=artifact["id"],
                            STABLE_052_ZIP_SHA256=checksum), \
             patch.object(downloader.subprocess, "run", side_effect=download_zip):
            with patch.dict(artifact, id=1), self.assertRaisesRegex(ValueError, "artifact"):
                downloader.download(output, self.public)
            self.assertFalse(output.exists())
            original = archive.read_bytes()
            archive.write_bytes(original + b"changed")
            with self.assertRaisesRegex(ValueError, "ZIP digest"):
                downloader.download(output, self.public)
            self.assertFalse(output.exists())
            archive.write_bytes(original)
            downloader.download(output, self.public)
            self.assertEqual({p.name: p.read_bytes() for p in output.iterdir()},
                             {p.name: p.read_bytes() for p in files})

    def test_download_authenticates_archived_stable_before_exposing_output(self):
        _, stable, digest = self.inputs()
        downloader = module("download-confirmed-stable")
        real_run = subprocess.run
        archive_run_id = downloader.STABLE_ARCHIVE_RUN_ID
        archive_source = "b" * 40
        fail_download = False
        run = dict(id=int(archive_run_id), head_sha=archive_source,
                   path=".github/workflows/release.yml", status="completed", conclusion="success")

        def network(command, **kwargs):
            if command[:2] == ["gh", "api"]:
                return subprocess.CompletedProcess(command, 0, stdout=json.dumps(run))
            if command[:3] == ["gh", "run", "download"]:
                self.assertEqual(command[3], archive_run_id)
                destination = Path(command[command.index("--dir") + 1])
                if fail_download:
                    (destination / "confirmed-stable").mkdir()
                    (destination / "confirmed-stable" / "partial").write_bytes(b"incomplete")
                    raise subprocess.CalledProcessError(1, command)
                shutil.copytree(stable, destination / "confirmed-stable")
                # The carrier's current runtime must never become the stable input.
                (destination / "release").mkdir()
                (destination / "release" / "unexpected-latest").write_bytes(b"not stable")
                return subprocess.CompletedProcess(command, 0)
            if command[0] == "gh":
                raise AssertionError("must use the pinned archive without publishing a release")
            return real_run(command, **kwargs)

        with patch.object(downloader, "STABLE_ARCHIVE_SOURCE", archive_source, create=True), \
             patch.multiple(downloader.gates, VERSION=VERSION, STABLE_VERSION=STABLE_VERSION,
                            STABLE_SOURCE=SOURCE, STABLE_ROOT_SHA256=digest), \
             patch.object(downloader.subprocess, "run", side_effect=network):
            output = self.root / "downloaded"
            downloader.download(output, self.public)
            self.assertEqual({p.name: p.read_bytes() for p in output.iterdir()},
                             {p.name: p.read_bytes() for p in stable.iterdir()})
            with self.assertRaisesRegex(ValueError, "immutable"):
                downloader.download(output, self.public)
            for field, invalid in (("id", 1), ("head_sha", SOURCE),
                                   ("path", ".github/workflows/other.yml"),
                                   ("status", "in_progress"), ("conclusion", "failure")):
                with self.subTest(field=field):
                    original = run[field]
                    run[field] = invalid
                    rejected = self.root / ("invalid-" + field)
                    with self.assertRaises(ValueError):
                        downloader.download(rejected, self.public)
                    self.assertFalse(rejected.exists())
                    run[field] = original
            archive = next(stable.glob("*.zip"))
            signature = stable / f"nelomai-runtime-{STABLE_VERSION}-release-set.manifest.sig"
            for label, path in (("tampered-payload", archive), ("tampered-signature", signature)):
                original = path.read_bytes()
                path.write_bytes(original + b"tampered")
                with self.assertRaises(Exception):
                    downloader.download(self.root / label, self.public)
                self.assertFalse((self.root / label).exists())
                path.write_bytes(original)
            with patch.object(downloader.gates, "STABLE_ROOT_SHA256", "0" * 64):
                with self.assertRaises(Exception):
                    downloader.download(self.root / "wrong-root", self.public)
                self.assertFalse((self.root / "wrong-root").exists())
            fail_download = True
            interrupted = self.root / "interrupted"
            with self.assertRaises(subprocess.CalledProcessError):
                downloader.download(interrupted, self.public)
            self.assertFalse(interrupted.exists())
            self.assertEqual(list(self.root.glob(".confirmed-stable-*")), [])
            fail_download = False
            downloader.download(interrupted, self.public)
            self.assertEqual({p.name: p.read_bytes() for p in interrupted.iterdir()},
                             {p.name: p.read_bytes() for p in stable.iterdir()})

    def test_android_common_host_version_matches_container_and_latest(self):
        expected = json.loads((ROOT / "src-tauri/tauri.conf.json").read_bytes())["version"]
        for name in ("crates/android-container/Cargo.toml", "src-tauri/Cargo.toml"):
            self.assertEqual(tomllib.loads((ROOT / name).read_text())["package"]["version"], expected, name)

    def test_android_shipping_requires_current_latest_and_pinned_stable(self):
        checker = module("android/check-container-apk")
        digest = "d" * 64
        manifest = dict(container_version=VERSION, stable_release_set_sha256=digest,
            stable_platform_manifest_sha256="d" * 64,
            slots=[dict(slot="latest", manifest=dict(runtime_version=VERSION)),
                   dict(slot="stable", manifest=dict(runtime_version=STABLE_VERSION, source_commit=SOURCE))])
        with patch.multiple(checker.gates, VERSION=VERSION, STABLE_VERSION=STABLE_VERSION,
                            STABLE_SOURCE=SOURCE, STABLE_ROOT_SHA256=digest):
            checker.verify_slots(manifest, root_digest=digest, stable_digest="d" * 64)
            for change in ({"slots": manifest["slots"][:1]}, {"stable_release_set_sha256": "0" * 64}):
                with self.assertRaises(ValueError):
                    checker.verify_slots({**manifest, **change}, root_digest=digest, stable_digest="d" * 64)

    def inputs(self, native_linux=False, current_version=VERSION):
        stable = RuntimeReleaseSetTest.four_candidates(self, version=STABLE_VERSION)
        if native_linux:
            module("build-runtime-manifest").package(self.payload, self.root / "linux-native", STABLE_VERSION, SOURCE,
                "linux", "x86_64", self.keyfile)
            for path in (self.root / "linux-native").iterdir():
                shutil.copyfile(path, stable / path.name)
        aggregate = module("build-runtime-release-set")
        digest = aggregate.build(stable, self.root / "root-index", STABLE_VERSION, SOURCE,
                                 self.keyfile, self.public)
        for path in (self.root / "root-index").iterdir():
            shutil.copyfile(path, stable / path.name)
        drafts = self.root / "drafts"
        self.create_drafts(stable, drafts, STABLE_VERSION, current_version, "b" * 40)
        return drafts, stable, digest

    def create_drafts(self, stable, drafts, stable_version, current_version, source):
        aggregate = module("build-runtime-release-set")
        for platform, architecture in module("verify-runtime-artifact").release_targets(current_version):
            folder = drafts / platform
            folder.mkdir(parents=True)
            for keyname in ("draft-public-key.raw", "runtime-public-key.raw"):
                shutil.copyfile(self.public, folder / keyname)
            old = f"nelomai-runtime-{stable_version}-{platform}-{architecture}"
            new = f"nelomai-runtime-{current_version}-{platform}-{architecture}"
            for slot in ("stable", "latest"):
                target = folder / slot
                target.mkdir()
                doc = json.loads((stable / (old + ".manifest.json")).read_bytes())
                doc.update(runtime_version=current_version, source_commit=source)
                archive_path = target / (new + ".zip")
                if platform == "android" and slot == "latest":
                    payload = f"synthetic Android latest runtime {current_version}".encode()
                    entry = zipfile.ZipInfo("latest-runtime-fixture")
                    entry.external_attr = 0o100644 << 16
                    with zipfile.ZipFile(archive_path, "w") as archive:
                        archive.writestr(entry, payload)
                    doc["files"] = [dict(path=entry.filename, size_bytes=len(payload), role="resource",
                                         sha256=hashlib.sha256(payload).hexdigest())]
                else:
                    shutil.copyfile(stable / (old + ".zip"), archive_path)
                raw = aggregate.canonical(doc)
                (target / (new + ".manifest.json")).write_bytes(raw)
                (target / (new + ".manifest.sig")).write_bytes(
                    self.key.sign(b"nelomai-runtime-manifest-v1\0" + raw))

    def test_native_staging_keeps_archived_stable_and_rejects_substituted_bytes(self):
        drafts, stable, digest = self.inputs(native_linux=True)
        signer = module("sign-runtime-candidate")
        stage = module("build-runtime-acceptance-container")
        signed = self.root / "signed"
        with patch.multiple(signer.gates, VERSION=VERSION, STABLE_VERSION=STABLE_VERSION,
                            STABLE_SOURCE=SOURCE, STABLE_ROOT_SHA256=digest):
            current_digest = signer.sign(drafts, signed, "b" * 40, self.keyfile, self.public,
                version=VERSION, confirmed_stable=stable, stable_public_key=self.public)
        with patch.multiple(stage.gates, VERSION=VERSION, STABLE_VERSION=STABLE_VERSION,
                            STABLE_SOURCE=SOURCE, STABLE_ROOT_SHA256=digest):
            output = self.root / "staged"
            stage.stage_signed(signed, current_digest, output, self.public, "linux", "x86_64", "b" * 40, "shipping")
            for slot, version in (("latest", VERSION), ("stable", STABLE_VERSION)):
                for path in self.payload.rglob("*"):
                    if path.is_file():
                        self.assertEqual(path.read_bytes(),
                            (output / "runtime/engines" / slot / version / path.relative_to(self.payload)).read_bytes())
            archive = signed / f"confirmed-stable/nelomai-runtime-{STABLE_VERSION}-linux-x86_64.zip"
            archive.write_bytes(archive.read_bytes() + b"substitution")
            with self.assertRaises(Exception):
                stage.stage_signed(signed, current_digest, self.root / "rejected", self.public,
                    "linux", "x86_64", "b" * 40, "shipping")
            self.assertFalse((self.root / "rejected").exists())

    def test_shipping_binds_independent_stable_source_and_preserves_all_archived_bytes(self):
        self.check_archived_stable("all")

    def test_android_only_shipping_keeps_four_platform_stable_root_unchanged(self):
        self.check_archived_stable("android")

    def check_archived_stable(self, scope):
        drafts, stable, digest = self.inputs()
        if scope == "android":
            for path in drafts.iterdir():
                if path.name != "android":
                    shutil.rmtree(path)
        before = {p.name: p.read_bytes() for p in stable.iterdir()}
        signer = module("sign-runtime-candidate")
        with patch.multiple(signer.gates, VERSION=VERSION, STABLE_VERSION=STABLE_VERSION,
                            STABLE_SOURCE=SOURCE, STABLE_ROOT_SHA256=digest):
            signer.sign(drafts, self.root / "signed", "b" * 40, self.keyfile, self.public,
                        version=VERSION, confirmed_stable=stable, stable_public_key=self.public, scope=scope)
        archived = self.root / "signed/confirmed-stable"
        self.assertEqual(before, {p.name: p.read_bytes() for p in archived.iterdir()})
        verifier = module("verify-runtime-artifact")
        for platform, arch in signer.gates.release_targets(scope, VERSION):
            folder = self.root / "signed/containers" / platform / "shipping"
            container = verifier.authenticated("container", folder / "container-manifest-v1.json",
                folder / "container-manifest-v1.sig", self.public, platform, arch)
            self.assertEqual(container["container_version"], VERSION)
            self.assertEqual([(s["slot"], s["manifest"]["runtime_version"], s["manifest"]["source_commit"])
                              for s in container["slots"]],
                             [("latest", VERSION, "b" * 40), ("stable", STABLE_VERSION, SOURCE)])
            self.assertEqual(container["stable_release_set_sha256"], digest)
            name = f"nelomai-runtime-{STABLE_VERSION}-{platform}-{arch}.manifest.json"
            self.assertEqual(container["stable_platform_manifest_sha256"], hashlib.sha256(before[name]).hexdigest())
        self.assertEqual(before, {p.name: p.read_bytes() for p in stable.iterdir()})

    def test_current_cannot_fall_back_to_latest_only_or_rebuilt_stable(self):
        drafts, stable, digest = self.inputs()
        signer = module("sign-runtime-candidate")
        self.enterContext(patch.multiple(signer.gates, VERSION=VERSION, STABLE_VERSION=STABLE_VERSION))
        with self.assertRaisesRegex(ValueError, "confirmed stable"):
            signer.sign(drafts, self.root / "missing", "b" * 40, self.keyfile, self.public,
                        version=VERSION)
        with patch.object(signer.gates, "STABLE_SOURCE", SOURCE), \
             patch.object(signer.gates, "STABLE_ROOT_SHA256", "0" * 64):
            with self.assertRaises(Exception):
                signer.sign(drafts, self.root / "wrong-root", "b" * 40, self.keyfile, self.public,
                            version=VERSION, confirmed_stable=stable, stable_public_key=self.public)
        with patch.object(signer.gates, "STABLE_SOURCE", "c" * 40), \
             patch.object(signer.gates, "STABLE_ROOT_SHA256", digest):
            with self.assertRaisesRegex(ValueError, "identity"):
                signer.sign(drafts, self.root / "wrong-source", "b" * 40, self.keyfile, self.public,
                            version=VERSION, confirmed_stable=stable, stable_public_key=self.public)
        for name in ("missing", "wrong-root", "wrong-source"):
            self.assertFalse((self.root / name).exists())
