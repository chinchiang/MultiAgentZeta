"""Build a deterministic update layer using the pinned distribution package manager offline."""
import hashlib
import io
from pathlib import Path
import re
import subprocess
import tarfile
import urllib.request

from toolkit import transport


def pins():
    return transport.read_json(Path(__file__).with_name('security-updates.json'))


# Include complete package payloads and the package manager's actual installed records.
# Do not carry build logs, package downloads, environment variables or temporary files.
DEBIAN = """
dpkg -i /tmp/*.deb >&2
dpkg --audit >&2
cd /
{ dpkg-query -L login passwd | sed 's,^/,,'
  echo var/lib/dpkg/status
  ls var/lib/dpkg/info/login.* var/lib/dpkg/info/passwd.*
} | sort -u | while read -r file; do
    if [ -f "$file" ] || [ -L "$file" ]; then echo "$file"; fi
done >/tmp/list
tar --hard-dereference --no-recursion -cf - -T /tmp/list
"""
ALPINE = """
apk --no-network add --no-cache --upgrade /tmp/*.apk >&2
cd /
{ for pkg in /tmp/*.apk; do
    name=$(basename "$pkg" | sed 's/-[0-9].*$//')
    apk --no-network info -L "$name" > /tmp/files
    sed '1d;s,^/,,' /tmp/files
  done
  echo etc/apk/world
  find lib/apk/db/ -type f
} | sort -u | while read -r file; do
    if [ -f "$file" ] || [ -L "$file" ]; then echo "$file"; fi
done >/tmp/list
tar -cf - -T /tmp/list
"""


def inputs(pin):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w') as archive:
        for name, expected in sorted(pin['packages'].items()):
            if not re.fullmatch(r'[a-z0-9][a-z0-9_+.-]*\.(deb|apk)', name):
                raise ValueError('invalid package name')
            with urllib.request.urlopen(pin['repository'] + name, timeout=60) as response:
                data = response.read(8 * 1024 * 1024)
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError('distribution package checksum mismatch')
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return stream.getvalue()


def normalize(raw):
    stream = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as src, tarfile.open(
            fileobj=stream, mode='w', format=tarfile.GNU_FORMAT) as out:
        seen = set()
        for item in sorted(src.getmembers(), key=lambda m: m.name):
            path = Path(item.name)
            if (path.is_absolute() or '..' in path.parts or path in seen or not path.parts
                    or path.parts[0] not in ('usr', 'var', 'lib', 'bin', 'sbin', 'etc')
                    or not (item.isfile() or item.issym() or item.islnk())):
                raise ValueError('unexpected package path')
            seen.add(path)
            entry = tarfile.TarInfo(item.name)
            entry.uid, entry.gid, entry.mode = item.uid, item.gid, item.mode
            if item.issym():
                entry.type, entry.linkname = item.type, item.linkname
                out.addfile(entry)
            else:
                data = src.extractfile(item).read()
                entry.size = len(data)
                out.addfile(entry, io.BytesIO(data))
        if not seen:
            raise ValueError('empty package layer')
    return stream.getvalue()


def binary_pin(name):
    return transport.read_json(Path(__file__).with_name('rebuild') / 'binaries.json')[name]


def binary_layer(name):
    """Only a locked executable can replace the vendor binary. Keep its original container user."""
    pin = binary_pin(name)
    expected_path = {'auth': 'usr/local/bin/auth', 'rest': 'bin/postgrest'}[name]
    path = Path(__file__).resolve().parents[1] / 'scratch/service-updates' / name
    with path.open('rb') as stream:
        data = stream.read(128 * 1024 * 1024)
    if pin['path'] != expected_path or hashlib.sha256(data).hexdigest() != pin['sha256']:
        raise ValueError('rebuilt executable differs from lock')
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        entry = tarfile.TarInfo(expected_path)
        entry.size, entry.mode = len(data), 0o555
        archive.addfile(entry, io.BytesIO(data))
    return output.getvalue()


def build(name, base):
    if name == 'rest':
        if base != binary_pin(name)['base_id']:
            raise ValueError('unexpected PostgREST base')
        return binary_layer(name)
    pin = pins()[name]
    if base != pin['base_id']:
        raise ValueError('unexpected security update base')
    script = 'set -eu\ntar -xf - -C /tmp\n' + (DEBIAN if name == 'kong' else ALPINE)
    cmd = ['docker', 'run', '--rm', '--pull=never', '--network=none', '--security-opt=no-new-privileges',
           '--user=0', '--entrypoint=/bin/sh', '-i', base, '-c', script]
    result = subprocess.run(cmd, env=transport.docker_env(), input=inputs(pin), timeout=300, capture_output=True, check=True)
    return normalize(result.stdout)
