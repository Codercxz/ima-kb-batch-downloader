"""Assemble a portable release only after candidate checks pass.

The release is built from an explicit allowlist. Runtime-generated certificates,
account state, traffic captures and regression downloads cannot enter the ZIP.
"""
import hashlib
import json
import shutil
import zipfile
from importlib import metadata
from packaging.requirements import Requirement
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = '3.8.0'


def main():
    checks = json.loads((ROOT / 'verification/smoke_tests_v380.json').read_text('utf8'))
    regression = json.loads((ROOT / 'verification/full_flow_index0_v380.json').read_text('utf8'))
    candidate = ROOT / 'build-output/v380/candidate-tls'
    candidate_hash = hashlib.sha256((candidate / f'IMA后台批量下载器-v{VERSION}.exe').read_bytes()).hexdigest()
    required = ('ui', 'product', 'dedupe', 'permission', 'secure-media', 'advanced-download', 'helper_tls')
    if not all(checks.get(name) is True for name in required) or regression.get('ok') is not True or regression.get('process_success') is not True:
        raise SystemExit('真实下载回归未通过，不能生成发布 ZIP。')
    if checks.get('candidate_sha256') != candidate_hash or regression.get('candidate_sha256') != candidate_hash:
        raise SystemExit('候选程序已改变，需要重新执行发布验证。')
    helper_build = ROOT / 'build-output/v380/dist/ima_auth_proxy_v351'
    helper_hash = hashlib.sha256()
    for path in sorted((p for p in helper_build.rglob('*') if p.is_file()), key=lambda p: p.relative_to(helper_build).as_posix()):
        helper_hash.update(path.relative_to(helper_build).as_posix().encode())
        helper_hash.update(path.read_bytes())
    if helper_hash.hexdigest() != checks.get('helper_tree_sha256'):
        raise SystemExit('连接组件已改变，需要重新执行组件验证。')
    folder = ROOT / 'release' / 'extracted' / f'IMA后台批量下载器-v{VERSION}'
    folder.mkdir(parents=True, exist_ok=True)
    inputs = {
        f'IMA后台批量下载器-v{VERSION}.exe': candidate / f'IMA后台批量下载器-v{VERSION}.exe',
        'runtime/ima_auth_proxy/ima_auth_proxy_v351.exe': candidate / 'runtime/ima_auth_proxy/ima_auth_proxy_v351.exe',
        'auth_capture.py': ROOT / 'src/auth_capture.py',
        'app_support.py': ROOT / 'src/app_support.py',
        '使用说明.txt': ROOT / 'docs/使用说明.txt',
        '更新日志.md': ROOT / 'docs/更新日志.md',
        '技术更新记录.md': ROOT / 'docs/技术更新记录.md',
        'LICENSE': ROOT / 'LICENSE',
    }
    helper_build = ROOT / 'build-output/v380/dist/ima_auth_proxy_v351'
    for path in helper_build.rglob('*'):
        if path.is_file():
            inputs['runtime/ima_auth_proxy/' + path.relative_to(helper_build).as_posix()] = path
    pending = ['PySide6', 'requests', 'cryptography', 'mitmproxy']
    distributions = {}
    while pending:
        name = pending.pop()
        try:
            distribution = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            continue
        normalized = distribution.metadata['Name'].lower().replace('_', '-')
        if normalized in distributions:
            continue
        distributions[normalized] = distribution
        for dependency in distribution.requires or []:
            requirement = Requirement(dependency)
            if requirement.marker is None or requirement.marker.evaluate():
                pending.append(requirement.name)
        for item in distribution.files or []:
            path = Path(item)
            if path.name.casefold().startswith(('license', 'licence', 'copying', 'notice')) and path.suffix.lower() in ('', '.txt', '.md', '.rst', '.html'):
                source = Path(distribution.locate_file(item))
                if source.is_file():
                    inputs[f'THIRD_PARTY_LICENSES/{normalized}/{path.as_posix()}'] = source
    manifest = ROOT / 'build-output/v380/runtime-versions.txt'
    manifest.write_text('\n'.join(f'{name} {distribution.version}' for name, distribution in sorted(distributions.items())) + '\n', encoding='utf8')
    inputs['THIRD_PARTY_LICENSES/runtime-versions.txt'] = manifest
    for relative, source in inputs.items():
        target = folder / relative
        if not target.resolve().is_relative_to(folder.resolve()):
            raise ValueError('Invalid release path')
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    archive = ROOT / 'release' / f'IMA后台批量下载器-v{VERSION}.zip'
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as packed:
        for relative in inputs:
            packed.write(folder / relative, f'{folder.name}/{relative}')
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix('.zip.sha256').write_text(digest + '  ' + archive.name + '\n', encoding='utf8')
    print(str(archive))
    print('SHA256:', digest)


if __name__ == '__main__':
    main()
