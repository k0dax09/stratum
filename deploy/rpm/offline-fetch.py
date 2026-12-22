#!/usr/bin/env python3
"""Fetch the official p11 dependency list from a successful disposable APT VM."""
import argparse
import hashlib
import os
import pathlib
import re
import shlex
import tempfile
import urllib.parse
import urllib.request

HOST = 'ftp.altlinux.org'
PATH = re.compile(r'/pub/distributions/ALTLinux/p11/branch/(?:x86_64|noarch|x86_64-i586)/RPMS\.classic/([A-Za-z0-9_.+~-]+\.rpm)\Z')
HASHES = {'BLAKE2b': (hashlib.blake2b, 128), 'SHA256': (hashlib.sha256, 64), 'SHA512': (hashlib.sha512, 128)}


def parse_plan(log):
    if not re.search(r'STRATUM_OFFLINE_PLAN_EXIT=0\s*$', log, re.M):
        raise ValueError('no successful VM exit marker')
    rows = {}
    for line in log.splitlines():
        line = re.sub(r'^.*?offline-plan\[\d+\]:\s*', '', line, count=1).strip()
        if not line.startswith("'"):
            continue
        fields = shlex.split(line)
        if len(fields) != 4:
            raise ValueError(f'invalid APT URI record: {line}')
        url, _, amount, checksum = fields
        parts = urllib.parse.urlsplit(url)
        match = PATH.fullmatch(parts.path)
        if parts.scheme not in ('http', 'https') or parts.netloc != HOST or parts.query or parts.fragment or not match:
            raise ValueError('not an official p11 package URI')
        algo, sep, digest = checksum.partition(':')
        if not sep or algo not in HASHES or not re.fullmatch(r'[0-9a-fA-F]{%d}' % HASHES[algo][1], digest):
            raise ValueError('unsupported or missing strong checksum')
        if not re.fullmatch(r'[1-9][0-9]*', amount):
            raise ValueError('invalid package size')
        name = match.group(1)
        row = ('https://' + HOST + parts.path, name, int(amount), algo, digest.lower())
        if name in rows and rows[name] != row:
            raise ValueError('conflicting package filename')
        rows[name] = row
    if not rows:
        raise ValueError('successful plan contains no package URIs')
    return list(rows.values())


def verify(path, size, algo, digest):
    if not path.is_file() or path.is_symlink() or path.stat().st_size != size:
        return False
    h = HASHES[algo][0]()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest() == digest.lower()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('unexpected repository redirect: ' + newurl)


def fetch(rows, output):
    opener = urllib.request.build_opener(NoRedirect())
    output.mkdir(parents=True, exist_ok=True)
    for url, name, size, algo, digest in rows:
        dest = output / name
        if dest.exists() or dest.is_symlink():
            if not verify(dest, size, algo, digest):
                raise ValueError(f'existing file failed verification: {name}')
            print('verified existing:', name, flush=True)
            continue
        with tempfile.NamedTemporaryFile(dir=output, prefix='.partial-', delete=False) as stream:
            tmp = pathlib.Path(stream.name)
            try:
                with opener.open(url, timeout=60) as response:
                    remaining = size
                    while remaining:
                        chunk = response.read(min(remaining, 1024 * 1024))
                        if not chunk:
                            break
                        stream.write(chunk)
                        remaining -= len(chunk)
                    if remaining or response.read(1):
                        raise ValueError(f'download size mismatch: {name}')
                stream.flush()
                if not verify(tmp, size, algo, digest):
                    raise ValueError(f'download checksum mismatch: {name}')
                os.link(tmp, dest)  # Atomic publication without replacing existing files.
                print('verified download:', name, flush=True)
            finally:
                tmp.unlink(missing_ok=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('plan', type=pathlib.Path)
    ap.add_argument('output', type=pathlib.Path)
    a = ap.parse_args()
    target = (pathlib.Path(__file__).resolve().parents[2] / 'core' / 'target').resolve()
    path = a.output.resolve()
    if target not in path.parents:
        ap.error('output must be a subdirectory of core/target')
    rows = parse_plan(a.plan.read_text(errors='replace'))
    print(f'{len(rows)} packages, {sum(r[2] for r in rows)} bytes', flush=True)
    fetch(rows, path)


if __name__ == '__main__':
    main()
