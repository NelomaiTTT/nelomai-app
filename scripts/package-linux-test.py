#!/usr/bin/env python3
"""Package a single desktop runtime with test trust, without a release set."""
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import shutil
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

spec = importlib.util.spec_from_file_location('builder', Path(__file__).with_name('build-release-platform.py'))
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
verifier = builder.verifier
container = verifier.load_script('build-runtime-acceptance-container.py')

DESKTOP_TARGETS = {
    'linux': ('x86_64', '.AppImage'),
    'macos': ('aarch64', '.app.tar.gz'),
    'windows': ('x86_64', '.exe'),
}


def desktop_target(platform, architecture):
    target = DESKTOP_TARGETS.get(platform)
    if target is None or (architecture is not None and architecture != target[0]):
        raise ValueError('unsupported desktop test target')
    return target


def stage(draft, output, source, private_key, public_key, *, version='0.2.20',
          platform='linux', architecture=None):
    architecture, _ = desktop_target(platform, architecture)
    builder.gates.full_source(source)
    if output.exists() or output.is_symlink():
        raise ValueError('immutable desktop test stage exists')
    key = Ed25519PrivateKey.from_private_bytes(private_key.read_bytes())
    pin = public_key.read_bytes()
    if (key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) != pin
            or (draft / 'runtime-public-key.raw').read_bytes() != pin):
        raise ValueError('test signer differs from compile pin')
    prefix = f'nelomai-runtime-{version}-{platform}-{architecture}'
    archive, manifest, signature = [draft / 'latest' / (prefix + suffix)
        for suffix in ('.zip', '.manifest.json', '.manifest.sig')]
    runtime = verifier.verify(archive, manifest, signature, draft / 'draft-public-key.raw',
        version, source, platform, architecture)
    document = dict(format_version=1, container_version=version,
        release_set_id=f'{platform}-test-{source}', minimum_runtime_contract=1, maximum_runtime_contract=1,
        slots=[dict(slot='latest', manifest=runtime)])
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f'.{platform}-test-', dir=output.parent) as temporary:
        staged = Path(temporary) / 'resources'
        payload = staged / 'runtime/engines/latest' / version
        verifier.extract(archive, runtime, payload)
        service = 'nelomai-windows-service.exe' if platform == 'windows' else 'nelomai-unix-service'
        dispatcher = staged / 'dispatcher/1' / service
        dispatcher.parent.mkdir(parents=True)
        shutil.copy2(payload / service, dispatcher)
        manifest = staged / 'runtime/container-manifest-v1.json'
        signature = manifest.with_name('container-manifest-v1.sig')
        body = container.release_set.canonical(document)
        manifest.write_bytes(body)
        signature.write_bytes(key.sign(b'nelomai-container-manifest-v1\0' + body))
        verifier.authenticated('container', manifest, signature, public_key, platform, architecture)
        staged.rename(output)
    return document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('draft', 'output', 'work', 'private-key', 'public-key'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--source-sha', required=True)
    parser.add_argument('--platform', choices=DESKTOP_TARGETS, default='linux')
    parser.add_argument('--architecture', choices=('x86_64', 'aarch64'))
    args = parser.parse_args()
    try:
        architecture, suffix = desktop_target(args.platform, args.architecture)
    except ValueError as error:
        parser.error(str(error))
    for name in ('draft', 'output', 'work', 'private_key', 'public_key'):
        setattr(args, name, getattr(args, name).resolve())
    builder.gates.require_operation('build_only', 'test_sign')
    if args.output.exists() or args.work.exists():
        raise ValueError('immutable desktop test output exists')
    args.work.mkdir(parents=True)
    staged = args.work / 'staged'
    stage(args.draft, staged, args.source_sha, args.private_key, args.public_key,
          version=builder.gates.VERSION, platform=args.platform, architecture=architecture)
    env = {**os.environ, 'NELOMAI_RELEASE_MANIFEST_PUBLIC_KEY_B64':
        base64.b64encode(args.public_key.read_bytes()).decode()}
    env = builder.updater_environment('build_only', args.work, env)
    env.pop('TAURI_SIGNING_PRIVATE_KEY', None)
    env.pop('TAURI_SIGNING_PRIVATE_KEY_PASSWORD', None)
    package = container.package_desktop(staged, args.work / 'packaged', args.public_key,
        args.platform, architecture, environment=env)
    args.output.mkdir(parents=True)
    destination = args.output / f'nelomai-test-{builder.gates.VERSION}-{args.platform}-{architecture}{suffix}'
    shutil.copy2(package, destination)
    shutil.copyfile(args.public_key, args.output / 'runtime-public-key.raw')
    (args.output / 'package-digests.json').write_text(json.dumps(dict(
        source_sha=args.source_sha, platform=args.platform, architecture=architecture, mode='build_only',
        publishable=False, native_payloads='verified', full_acceptance='UNRUN',
        packages={'shipping': dict(name=destination.name, sha256=verifier.digest(destination),
            size_bytes=destination.stat().st_size)}), sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
