"""Exercise the native macOS package tools with a synthetic ad-hoc app."""
import json
import plistlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.tests.test_macos_common_signing import load_signer
from scripts.tests.test_runtime_artifact import module


@unittest.skipUnless(sys.platform == "darwin", "native macOS disk image tools")
class NativeMacosDmgTest(unittest.TestCase):
    def setUp(self):
        self.signer = load_signer()
        temporary = tempfile.TemporaryDirectory(prefix="nelomai-native-dmg-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.app = self.root / "input/Nelomai.app"
        (self.app / "Contents/MacOS").mkdir(parents=True)
        shutil.copyfile("/usr/bin/true", self.app / "Contents/MacOS/nelomai")
        (self.app / "Contents/MacOS/nelomai").chmod(0o755)
        (self.app / "Contents/Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": "ru.nelomai.client", "CFBundleExecutable": "nelomai",
            "CFBundlePackageType": "APPL", "CFBundleName": "Nelomai"}))
        resource = self.app / "Contents/Resources/runtime/payload"
        resource.parent.mkdir(parents=True)
        resource.write_bytes(b"exact signed embedded resource")
        subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", str(self.app)],
                       check=True, capture_output=True)
        self.work = self.root / "work"
        self.work.mkdir()
        self.image = self.root / "nelomai-0.4.0-macos-aarch64.dmg"
        self.addCleanup(self.detach_owned_image)

    def detach_owned_image(self):
        for item in self.signer.image_attachments(self.image):
            device = item["system-entities"][0]["dev-entry"]
            subprocess.run(["/usr/bin/hdiutil", "detach", device], check=True, capture_output=True)

    def test_native_package_is_accessible_after_install_with_private_build_umask(self):
        builder = module("build-runtime-acceptance-container")
        root, output, staged = (self.root / name for name in ("repo", "package", "staged"))
        config = root / "src-tauri/bundle.macos.conf.json"
        config.parent.mkdir(parents=True)
        config.write_text(json.dumps({"bundle": {"resources": {}}}))
        webview = staged / "runtime/engines/latest/0.5.0/webview"
        webview.mkdir(parents=True)
        index = webview / "index.html"
        index.write_text("fixture UI")
        index.chmod(0o644)
        manifest = staged / "runtime/container-manifest-v1.json"
        manifest.write_text(json.dumps({
            "container_version": "0.5.0",
            "slots": [{"slot": "latest", "manifest": {"runtime_version": "0.5.0"}}]}))
        signature = manifest.with_suffix(".sig")
        signature.write_bytes(b"fixture runtime signature")
        for path in (manifest, signature):
            path.chmod(0o600)
        payload = staged / "runtime/payload"
        shutil.copyfile(self.app / "Contents/Resources/runtime/payload", payload)
        payload.chmod(0o644)
        dispatcher = staged / "dispatcher/1/nelomai-unix-service"
        dispatcher.parent.mkdir(parents=True)
        dispatcher.write_bytes(b"fixture dispatcher")
        dispatcher.chmod(0o755)
        signed = self.app
        expected = self.signer.snapshot(signed)
        for path in (signed, *signed.rglob("*")):
            path.chmod(0o700 if path.is_dir() or path.name == "nelomai" else 0o600)
        real_run = subprocess.run

        def place_native_bundle(command, **kwargs):
            if command[1] == "build":
                bundle = output / "target/aarch64-apple-darwin/release/bundle/macos/Nelomai.app"
                shutil.copytree(signed, bundle)
                shutil.copytree(staged, bundle / "Contents/Resources", dirs_exist_ok=True)
                return subprocess.CompletedProcess(command, 0)
            return real_run(command, **kwargs)

        previous = os.umask(0o077)
        try:
            # The synthetic runtime has no signed slots. Keep the actual packaged
            # file, mode and digest validation, plus the native tools.
            with patch.object(builder.subprocess, "run", side_effect=place_native_bundle), \
                    patch.object(builder.verifier, "authenticated", return_value={"slots": []}):
                package = builder.package_desktop(staged, output, self.root / "key", "macos", "aarch64", root=root)
            app, _ = self.signer.extract(package, self.root / "signing-input")
            modes = self.signer.snapshot(app)
            self.assertEqual(modes["."][0], 0o755)
            self.assertEqual(modes["Contents/MacOS/nelomai"][0], 0o755)
            self.assertEqual(modes["Contents/Info.plist"], (0o644, expected["Contents/Info.plist"][1]))
            self.assertEqual(modes["Contents/Resources/runtime/payload"],
                             (0o644, expected["Contents/Resources/runtime/payload"][1]))
            for path in (manifest, signature):
                self.assertEqual(modes[f"Contents/Resources/runtime/{path.name}"][0], 0o644)
            self.signer.build_dmg(app, self.image, self.work, "0.5.0")
        finally:
            os.umask(previous)

    def test_native_dmg_preserves_signed_app_and_applications_link(self):
        before = self.signer.snapshot(self.app)
        self.signer.build_dmg(self.app, self.image, self.work, "0.4.0")
        self.assertTrue(self.image.is_file(), "native DMG was not created")
        self.assertEqual(self.signer.snapshot(self.app), before)
        info = plistlib.loads(subprocess.check_output(["/usr/bin/hdiutil", "imageinfo", "-plist", str(self.image)]))
        self.assertEqual(info["Format"], "UDZO")
        mount = None
        try:
            attached = plistlib.loads(subprocess.check_output(
                ["/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-plist", str(self.image)]))
            mount, = [Path(entry["mount-point"]) for entry in attached["system-entities"] if "mount-point" in entry]
            self.assertEqual(os.readlink(mount / "Applications"), "/Applications")
            self.assertEqual((mount / "Nelomai.app/Contents/Resources/runtime/payload").read_bytes(),
                             b"exact signed embedded resource")
            subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(mount / "Nelomai.app")],
                           check=True, capture_output=True)
        finally:
            if mount is not None and mount.is_mount():
                subprocess.run(["/usr/bin/hdiutil", "detach", str(mount)], check=True, capture_output=True)
        mounted = plistlib.loads(subprocess.check_output(["/usr/bin/hdiutil", "info", "-plist"]))
        self.assertNotIn(str(self.image), [entry.get("image-path") for entry in mounted["images"]])

    def test_changed_app_is_rejected_and_owned_image_is_detached(self):
        self.signer.build_dmg(self.app, self.image, self.work, "0.4.0")
        expected = self.signer.snapshot(self.app)
        expected["Contents/Resources/runtime/payload"] = (0o644, "0" * 64)
        with self.assertRaisesRegex(ValueError, "content differs"):
            self.signer.verify_dmg(self.image, expected)
        self.assertEqual(self.signer.image_attachments(self.image), [])

    def test_partial_attach_failure_detaches_only_this_image(self):
        self.signer.build_dmg(self.app, self.image, self.work, "0.4.0")
        run = self.signer.run
        def interrupted(*command, **kwargs):
            result = run(*command, **kwargs)
            if command[:2] == ("/usr/bin/hdiutil", "attach"):
                raise RuntimeError("interrupted after real readonly attach")
            return result
        with patch.object(self.signer, "run", side_effect=interrupted):
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                self.signer.verify_dmg(self.image, self.signer.snapshot(self.app))
        self.assertEqual(self.signer.image_attachments(self.image), [])
