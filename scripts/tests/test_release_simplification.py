"""Exercise shipping-only consumers and selection of a retained build, offline."""
import json
import os
import shutil
import sys
import contextlib
import io
import subprocess
import zipfile
from pathlib import Path
from unittest.mock import patch

from scripts.tests.test_runtime_artifact import ArtifactFixture, SOURCE, ROOT, module
import scripts.tests.test_runtime_candidate_signing as candidate_fixtures
import scripts.tests.test_runtime_release_set as release_fixtures


class ReleaseSimplificationTest(ArtifactFixture):
    def test_shipping_only_finalizer_produces_complete_publishable_file_set(self):
        self.check_finalizer("all", "0.3.16")

    def test_android_only_finalizer_preserves_exact_signatures_and_inventory(self):
        self.check_finalizer("android", "0.3.16")

    def test_unified_finalizer_keeps_android_and_signed_dmg_in_same_release(self):
        self.check_finalizer("all", "0.5.0")
        candidate = self.root / "finalized/candidate"
        self.assertEqual(len(json.loads((candidate / "candidate-inventory.json").read_bytes())["assets"]), 23)
        self.assertTrue((candidate / "nelomai-0.5.0-android-aarch64.apk").is_file())
        self.assertTrue((candidate / "nelomai-0.5.0-macos-aarch64.dmg.sig").is_file())
        self.assertFalse((candidate / "nelomai-0.5.0-macos-aarch64.app.tar.gz").exists())

    def test_bridge_finalizer_preserves_archive_and_adds_dmg_to_signed_manifest(self):
        self.check_finalizer("desktop", "0.4.1")

    def test_post_bridge_finalizer_ships_dmg_without_legacy_archive(self):
        self.check_finalizer("desktop", "0.4.6")

    def check_finalizer(self, scope, version=None):
        signed = self.root / "signed"
        consumer = module("finalize-release-candidate")
        version = version or consumer.gates.VERSION
        self.enterContext(patch.multiple(consumer.gates, VERSION=version,
            PACKAGE_NAMES={platform: name.replace(consumer.gates.VERSION, version)
                           for platform, name in consumer.gates.PACKAGE_NAMES.items()},
            MACOS_DMG_NAME=f"nelomai-{version}-macos-aarch64.dmg",
            PUBLISH_ASSETS=consumer.gates.publication_assets(version)))
        release = release_fixtures.RuntimeReleaseSetTest.four_candidates(self, version=consumer.gates.VERSION)
        if scope == "android":
            for path in release.iterdir():
                if "-android-aarch64." not in path.name:
                    path.unlink()
        elif scope == "desktop":
            for path in release.glob("*android*"):
                path.unlink()
        shutil.copytree(release, signed / "release")
        digest = module("build-runtime-release-set").build(signed / "release", self.root / "root-index",
            consumer.gates.VERSION, SOURCE, self.keyfile, self.public, scope=scope)
        for path in (self.root / "root-index").iterdir():
            shutil.copyfile(path, signed / "release" / path.name)
        packages = self.root / "packages"
        for platform, architecture in consumer.gates.release_targets(scope):
            folder = packages / platform
            (folder / "shipping").mkdir(parents=True)
            package = folder / "shipping" / consumer.gates.PACKAGE_NAMES[platform]
            if platform == "android":
                with zipfile.ZipFile(package, "w") as archive:
                    archive.writestr("classes.dex", b"fixture" * 300000)
            else:
                package.write_bytes(b"fixture" * 300000)
            entries = {"shipping": dict(name=package.name,
                sha256=consumer.verifier.digest(package), size_bytes=package.stat().st_size)}
            if platform == "macos":
                image = package.with_name(f"nelomai-{version}-macos-aarch64.dmg")
                image.write_bytes(b"verified manual-install image fixture")
                entries["dmg"] = dict(name=image.name, sha256=consumer.verifier.digest(image), size_bytes=image.stat().st_size)
            (folder / "package-digests.json").write_text(json.dumps(dict(
                source_sha=SOURCE, release_set_sha256=digest, mode="build_only", release_scope=scope, platform=platform,
                architecture=architecture, packages=entries)))
        if scope != "desktop":
            for suffix in (".tar.gz", ".tar.gz.sha256"):
                (packages / "android/shipping" / (f"nelomai-{consumer.gates.VERSION}-amneziawg-android-source" + suffix)).write_bytes(b"source fixture")
        output, work = self.root / "finalized", self.root / "finalization"
        arguments = ["finalize-release-candidate", "--packages", str(packages), "--signed", str(signed),
                     "--output", str(output), "--private-key", str(self.keyfile), "--public-key", str(self.public),
                     "--work", str(work), "--sdk", str(self.root / "sdk"), "--source-sha", SOURCE,
                     "--release-set-sha256", digest, "--scope", scope]
        run = consumer.builder.run

        def native_signer(*command, **kwargs):
            if str(command[0]).endswith("/apksigner"):
                self.assertEqual(command[1:4], ("verify", "--verbose", "--print-certs"))
                return subprocess.CompletedProcess(command, 0, "Signer #1 certificate SHA-256 digest: " + "d" * 64 + "\n", "")
            return run(*command, **kwargs)

        with patch.object(sys, "argv", arguments), patch.object(consumer.builder, "run", side_effect=native_signer), \
             patch.dict(os.environ, {"GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "3"}), \
             contextlib.redirect_stdout(io.StringIO()) as result:
            consumer.main()
        inventory = json.loads((output / "candidate/candidate-inventory.json").read_bytes())
        self.assertEqual(set(inventory["assets"]), consumer.gates.publish_assets(scope))
        self.assertEqual(inventory["release_scope"], scope)
        if scope == "desktop":
            self.assertIn(f"nelomai-{version}-macos-aarch64.dmg", inventory["assets"])
            self.assertIn(f"nelomai-{version}-macos-aarch64.dmg.sig", inventory["assets"])
            artifacts = json.loads((output / "candidate/nelomai-release-manifest.json").read_bytes())["artifacts"]
            mac_formats = {"dmg"} if version == "0.4.6" else {"app", "dmg"}
            self.assertEqual(len(artifacts), 2 + len(mac_formats))
            self.assertEqual({item["package_kind"] for item in artifacts if item["platform"] == "macos"}, mac_formats)
            self.assertEqual(len(inventory["assets"]), 17 if version == "0.4.6" else 18)
            if version == "0.4.6":
                self.assertFalse((output / "candidate" / consumer.gates.PACKAGE_NAMES["macos"]).exists())
                self.assertFalse((work / ("shipping-" + consumer.gates.PACKAGE_NAMES["macos"])).exists())
        self.assertEqual(inventory["purpose"], "shipping")
        self.assertEqual(inventory["run_attempt"], 3)
        self.assertEqual(set(json.loads(result.getvalue())), {"inventory_sha256"})
        self.assertEqual({folder.name for folder in output.iterdir()}, {"candidate"})

    def test_regular_packaging_emits_only_shipping_without_rebuilding_ui(self):
        self.check_packaging(False)

    def test_explicit_diagnostic_packaging_retains_linux_acceptance_inputs(self):
        self.check_packaging(True)

    def check_packaging(self, diagnostic):
        drafts = candidate_fixtures.RuntimeCandidateSigningTest.drafts(self)
        result = self.build("linux-native")
        self.assertEqual(result.returncode, 0, result.stderr)
        for slot in ("latest", "stable"):
            for artifact in (self.root / "linux-native").iterdir():
                shutil.copyfile(artifact, drafts / "linux" / slot / artifact.name)
        signed = self.root / "signed"
        digest = module("sign-runtime-candidate").sign(drafts, signed, SOURCE, self.keyfile, self.public)
        consumer = module("package-release-platform")
        output = self.root / "packages"
        commands = []

        def native_package(staged, work, *_args, **_kwargs):
            work.mkdir(parents=True)
            package = work / "nelomai-acceptance-0.2.20-linux-x86_64.AppImage"
            package.write_bytes(b"native package substitute")
            return package

        arguments = ["package-release-platform", "--signed", str(signed), "--draft", str(drafts / "linux"),
                     "--output", str(output), "--public-key", str(self.public), "--source-sha", SOURCE,
                     "--release-set-sha256", digest, "--platform", "linux", "--architecture", "x86_64"]
        if diagnostic:
            arguments.append("--include-acceptance")
        verifier_env = {name: os.environ[name] for name in ("NELOMAI_RUNTIME_CONTRACT_VERIFIER",)
                        if name in os.environ}
        with patch.object(sys, "argv", arguments), patch.dict(os.environ, verifier_env, clear=True), \
             patch.object(consumer.builder, "run", side_effect=lambda *a, **kw: commands.append(a)), \
             patch.object(consumer.container, "package_desktop", side_effect=native_package):
            try:
                consumer.main()
            except SystemExit as error:
                self.fail(f"diagnostic packaging rejected required CLI inputs: {error}")
        index = json.loads((output / "package-digests.json").read_bytes())
        self.assertEqual(set(index["packages"]), {"shipping", "acceptance"} if diagnostic else {"shipping"})
        self.assertEqual((output / "acceptance").exists(), diagnostic)
        if diagnostic:
            self.assertTrue((output / "staged/acceptance/runtime/container-manifest-v1.json").is_file())
        self.assertFalse(any(command[:3] in (("npm", "run", "build"), ("npm.cmd", "run", "build"))
                             for command in commands))

    def test_desktop_wrapper_uses_staged_ui_without_tauri_before_build_hook(self):
        consumer = module("build-runtime-acceptance-container")
        root = self.root / "source with spaces"
        (root / "src-tauri").mkdir(parents=True)
        staged = self.root / "staged payload"
        ui = staged / "runtime/engines/latest/0.2.20/webview"
        ui.mkdir(parents=True)
        (ui / "index.html").write_text("signed UI")
        (staged / "runtime/container-manifest-v1.json").write_text(json.dumps({
            "slots": [{"slot": "latest", "manifest": {"runtime_version": "0.2.20"}}]}))
        # Windows packaging also requires the authenticated dispatcher metadata.
        helper = staged / "dispatcher/1/nelomai-windows-service.exe"
        helper.parent.mkdir(parents=True)
        helper.write_bytes(b"staged dispatcher")
        (staged / "runtime/container-manifest-v1.sig").write_bytes(b"staged signature")

        class NativeBuildReached(Exception):
            pass

        for platform, architecture in (("macos", "aarch64"), ("windows", "x86_64"), ("linux", "x86_64")):
            with self.subTest(platform=platform):
                shutil.copyfile(ROOT / "src-tauri" / f"bundle.{platform}.conf.json",
                                root / "src-tauri" / f"bundle.{platform}.conf.json")
                output = self.root / (platform + " package")
                with patch.object(consumer.subprocess, "run", side_effect=NativeBuildReached):
                    with self.assertRaises(NativeBuildReached):
                        consumer.package_desktop(staged, output, self.public, platform, architecture, root=root)
                config = json.loads((output / "bundle-config.json").read_bytes())
                self.assertEqual(config.get("build", {}).get("beforeBuildCommand"), "")
                frontend = config["build"]["frontendDist"]
                # A Windows drive path is parsed as FrontendDist::Url (scheme "d"),
                # so joining startup-failure.html panics instead of opening the error UI.
                self.assertTrue(frontend.startswith("./"), frontend)
                self.assertEqual(frontend, "./../../staged payload/runtime/engines/latest/0.2.20/webview")
                self.assertEqual((root / "src-tauri" / frontend).resolve(), ui.resolve())
                self.assertEqual((root / "src-tauri" / frontend / "index.html").read_bytes(), b"signed UI")

    def test_publication_selects_exact_retained_artifact_after_rerun(self):
        consumer = module("check-publication-inputs")
        self.assertTrue(callable(getattr(consumer, "select_candidate", None)), "automatic build selection missing")
        run = dict(id=42, head_sha=SOURCE, path=".github/workflows/release.yml", event="workflow_dispatch",
                   status="completed", conclusion="success", run_attempt=3,
                   repository={"full_name": "owner/repo"}, head_repository={"full_name": "owner/repo"})
        artifact = dict(id=123, name=f"candidate-{consumer.gates.STABLE_VERSION}", expired=False,
                        workflow_run={"id": 42, "head_sha": SOURCE})

        def fetch(endpoint):
            if "/artifacts?" in endpoint:
                return {"total_count": 1, "artifacts": [artifact]}
            return run

        self.assertEqual(consumer.select_candidate("owner/repo", "42", SOURCE, consumer.gates.STABLE_VERSION, fetch), 123)
        for changes in ({"head_sha": "b" * 40}, {"conclusion": "failure"}, {"status": "in_progress"},
                        {"path": ".github/workflows/windows-build.yml"}):
            with patch.dict(run, changes), self.assertRaises(ValueError):
                consumer.select_candidate("owner/repo", "42", SOURCE, consumer.gates.STABLE_VERSION, fetch)
        with patch.dict(artifact, {"expired": True}), self.assertRaises(ValueError):
            consumer.select_candidate("owner/repo", "42", SOURCE, consumer.gates.STABLE_VERSION, fetch)
        with self.assertRaises(ValueError):
            consumer.select_candidate("owner/repo", "42", SOURCE, consumer.gates.STABLE_VERSION, lambda endpoint:
                {"total_count": 2, "artifacts": [artifact, {**artifact, "id": 124}]} if "/artifacts?" in endpoint else run)
