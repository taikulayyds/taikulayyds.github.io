#!/usr/bin/env python3
"""Byte-safe APT flat-repository builder. Never rewrites DEBs or executes scripts."""
import argparse, bz2, datetime, gzip, hashlib, io, json, lzma, os, pathlib, re, shutil, subprocess, tarfile
LIMIT = 32 * 1024 * 1024
GENERATED = {'filename', 'size', 'md5sum', 'sha1', 'sha256', 'sha512'}

def control_from_deb(path):
    with open(path, 'rb') as f:
        if f.read(8) != b'!<arch>\n':
            raise ValueError(f'Invalid DEB archive: {path}')
        for _ in range(32):
            h = f.read(60)
            if len(h) != 60 or h[58:] != b'`\n':
                raise ValueError(f'Invalid ar header: {path}')
            name = h[:16].decode('ascii').strip().rstrip('/')
            n = int(h[48:58])
            if n < 0 or f.tell() + n > os.fstat(f.fileno()).st_size:
                raise ValueError(f'Invalid ar size: {path}')
            if name.startswith('control.tar'):
                if n > LIMIT:
                    raise ValueError('Control archive exceeds bound')
                compressed = f.read(n)
                if name.endswith('.zst'):
                    # A tempfile prevents unbounded stdout retention for zstd.
                    import tempfile
                    with tempfile.TemporaryFile() as out:
                        subprocess.run(['zstd', '-q', '-d', '-c'], input=compressed, stdout=out, check=True, timeout=60)
                        if out.tell() > LIMIT:
                            raise ValueError('Decompressed control exceeds bound')
                        out.seek(0); data = out.read()
                elif name == 'control.tar':
                    data = compressed
                else:
                    decoder = gzip.GzipFile(fileobj=io.BytesIO(compressed)) if name.endswith('.gz') else lzma.LZMAFile(io.BytesIO(compressed)) if name.endswith(('.xz', '.lzma')) else bz2.BZ2File(io.BytesIO(compressed)) if name.endswith('.bz2') else None
                    if decoder is None:
                        raise ValueError(f'Unsupported control compression: {name}')
                    with decoder:
                        data = decoder.read(LIMIT + 1)
                if len(data) > LIMIT:
                    raise ValueError('Decompressed control exceeds bound')
                with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as tar:
                    matches = [m for m in tar.getmembers() if m.name in ('control', './control')]
                    if len(matches) != 1 or not matches[0].isfile() or matches[0].size > LIMIT:
                        raise ValueError('Missing, duplicate, or nonregular control')
                    return tar.extractfile(matches[0]).read()
            f.seek(n + n % 2, 1)
    raise ValueError(f'No control member: {path}')

def parse_control(raw):
    """Strip only ASCII syntax whitespace, never Unicode-byte whitespace."""
    raw.decode('utf-8', 'strict')
    if b'\x00' in raw or b'\xef\xbf\xbd' in raw:
        raise ValueError('NUL or replacement character in original metadata')
    fields = []; names = set(); current = None; ended = False
    if any((byte < 32 and byte not in (9, 10, 13)) or byte == 127 for byte in raw):
        raise ValueError('Forbidden control byte in metadata')
    for number, line in enumerate(raw.split(b'\n'), 1):
        line = line.removesuffix(b'\r')
        if b'\r' in line:
            raise ValueError('Bare CR in metadata')
        if not line:
            if current is not None: ended = True
            continue
        if ended:
            raise ValueError(f'Multiple control stanzas at line {number}')
        if line[:1] in (b' ', b'\t'):
            if current is None:
                raise ValueError(f'Orphan continuation at line {number}')
            # Keep continuation payload bytes, including trailing spaces.
            current[1].append(line)
            continue
        key, sep, value = line.partition(b':')
        if not sep or not re.fullmatch(rb'[A-Za-z0-9][A-Za-z0-9-]*', key):
            raise ValueError(f'Invalid field name at line {number}')
        name = key.decode('ascii').lower()
        if name in names or name in GENERATED:
            raise ValueError(f'Duplicate or reserved field: {name}')
        names.add(name)
        current = [key, [value.lstrip(b' \t')]]
        fields.append(current)
    mapping = {key.decode('ascii').lower(): lines for key, lines in fields}
    for key in ['package', 'version', 'architecture', 'description']:
        if key not in mapping or not mapping[key][0]:
            raise ValueError(f'Missing mandatory field: {key}')
    for key in ['package', 'version', 'architecture']:
        if len(mapping[key]) != 1:
            raise ValueError(f'Multiline identity field: {key}')
        mapping[key][0].decode('ascii', 'strict')
        if any(c in mapping[key][0] for c in (b' ', b'\t', b'\r')):
            raise ValueError(f'Whitespace in identity field: {key}')
    if not re.fullmatch(rb'[A-Za-z0-9][A-Za-z0-9+.-]*', mapping['package'][0]):
        raise ValueError('Invalid Package identity')
    if not re.fullmatch(rb'[a-z0-9][a-z0-9-]*', mapping['architecture'][0]):
        raise ValueError('Invalid Architecture identity')
    return fields

def field_value(fields, key):
    return next(lines[0].decode('ascii') for k, lines in fields if k.decode('ascii').lower() == key)

def hash_file(path):
    hashes = {a: hashlib.new(a) for a in ['md5', 'sha1', 'sha256', 'sha512']}
    size = 0
    with open(path, 'rb') as f:
        while chunk := f.read(1024 * 1024):
            size += len(chunk)
            for h in hashes.values(): h.update(chunk)
    return {'size': size, **{a: h.hexdigest() for a, h in hashes.items()}}

def serialize(fields, filename, hashes):
    if not filename.startswith('debs/') or '..' in pathlib.PurePosixPath(filename).parts or any(c.isspace() for c in filename):
        raise ValueError('Unsafe DEB path')
    chunks = []
    for key, lines in fields:
        chunks.append(key + b': ' + lines[0] + b'\n')
        chunks.extend(line + b'\n' for line in lines[1:])
    chunks.append((f'Filename: ./{filename}\nSize: {hashes["size"]}\nMD5sum: {hashes["md5"]}\nSHA1: {hashes["sha1"]}\nSHA256: {hashes["sha256"]}\nSHA512: {hashes["sha512"]}\n\n').encode('ascii'))
    result = b''.join(chunks)
    result.decode('utf-8', 'strict')
    return result

def select_latest(records):
    # These two pre-existing CCBorder variants have the same latest identity;
    # explicitly preserve both, rather than silently picking a different build.
    known_ties = {
        ('com.dao.ccborder', 'iphoneos-arm64', '1.2'): {
            'debs/iphoneos-arm64/CCBorder16-1.2-iphoneos-arm64.deb',
            'debs/iphoneos-arm64/com.dao.ccborder_1.2_iphoneos-arm64.deb'},
        ('com.dao.ccborder', 'iphoneos-arm64e', '1.2'): {
            'debs/iphoneos-arm64e/CCBorder16-1.2-iphoneos-arm64e.deb',
            'debs/iphoneos-arm64e/com.dao.ccborder_1.2_iphoneos-arm64e.deb'}}
    best = {}; seen = {}
    for record in sorted(records, key=lambda r: r['path']):
        key = (field_value(record['fields'], 'package'), field_value(record['fields'], 'architecture'))
        version = field_value(record['fields'], 'version')
        if subprocess.run(['dpkg', '--validate-version', version], capture_output=True).returncode:
            raise ValueError(f'Invalid Debian version: {version}')
        for prior_version, prior in seen.get(key, []):
            equal = prior_version == version or subprocess.run(['dpkg', '--compare-versions', version, 'eq', prior_version]).returncode == 0
            if equal and prior['hashes']['sha256'] != record['hashes']['sha256']:
                allowed = known_ties.get((*key, version), set())
                if prior_version != version or {prior['path'], record['path']} != allowed:
                    raise ValueError(f'Ambiguous duplicate package/version/architecture: {key} {version}')
        seen.setdefault(key, []).append((version, record))
        if key not in best:
            best[key] = [record]; continue
        old_version = field_value(best[key][0]['fields'], 'version')
        compare = subprocess.run(['dpkg', '--compare-versions', version, 'gt', old_version])
        if compare.returncode == 0:
            best[key] = [record]
        elif compare.returncode != 1:
            raise ValueError('Debian version comparison failed')
        elif subprocess.run(['dpkg', '--compare-versions', version, 'eq', old_version]).returncode == 0:
            if record['hashes']['sha256'] != best[key][0]['hashes']['sha256']:
                best[key].append(record)
    return [record for key in sorted(best) for record in best[key]]

def metadata(records, out, release_template):
    out = pathlib.Path(out); out.mkdir(parents=True, exist_ok=True)
    packages = b''.join(serialize(r['fields'], r['path'], r['hashes']) for r in records)
    (out / 'Packages').write_bytes(packages)
    (out / 'Packages.gz').write_bytes(gzip.compress(packages, compresslevel=9, mtime=0))
    (out / 'Packages.bz2').write_bytes(bz2.compress(packages, compresslevel=9))
    (out / 'Packages.xz').write_bytes(lzma.compress(packages, preset=9))
    subprocess.run(['zstd', '-q', '-19', '-f', '-c'], input=packages, stdout=(out / 'Packages.zst').open('wb'), check=True)
    restored = [gzip.decompress((out/'Packages.gz').read_bytes()), bz2.decompress((out/'Packages.bz2').read_bytes()), lzma.decompress((out/'Packages.xz').read_bytes()), subprocess.check_output(['zstd', '-q', '-d', '-c', str(out/'Packages.zst')])]
    if any(x != packages for x in restored): raise ValueError('Compressed index mismatch')
    base = release_template.decode('utf-8', 'strict')
    if any(line.split(':', 1)[0] in ['MD5Sum', 'SHA1', 'SHA256', 'SHA512'] for line in base.splitlines()):
        raise ValueError('Release template must not contain generated checksum blocks')
    release = base.rstrip() + '\n'
    for label, algo in [('MD5Sum', 'md5'), ('SHA1', 'sha1'), ('SHA256', 'sha256'), ('SHA512', 'sha512')]:
        release += label + ':\n'
        for p in sorted(out.glob('Packages*')):
            raw = p.read_bytes(); release += f' {hashlib.new(algo,raw).hexdigest()} {len(raw):16d} {p.name}\n'
    (out/'Release').write_text(release, encoding='utf-8')
    return {'records': len(records), 'packages_bytes': len(packages), 'sha256': hashlib.sha256(packages).hexdigest()}

def build(source, output):
    def refuse_symlink_components(path):
        path = pathlib.Path(path).absolute()
        if any(p.is_symlink() for p in [path, *path.parents]):
            raise ValueError('Symlink in input/output path')
    refuse_symlink_components(source); refuse_symlink_components(output)
    source = pathlib.Path(source).resolve(); output = pathlib.Path(output).resolve()
    if output.exists(): raise ValueError('Output must not exist (atomic publication staging)')
    if not (source/'debs').is_dir(): raise ValueError('Missing DEB directory')
    for directory, directories, files in os.walk(source/'debs', followlinks=False):
        for name in directories + files:
            if (pathlib.Path(directory)/name).is_symlink():
                raise ValueError('Symlink in original DEB tree')
    for name in ['debs', 'Release', 'index.html', 'CydiaIcon.png']:
        refuse_symlink_components(source/name)
    records = []
    for p in sorted((source/'debs').rglob('*.deb')):
        if p.is_symlink() or not p.is_file(): raise ValueError('Symlink or nonregular DEB')
        rel = p.relative_to(source).as_posix()
        if not p.resolve().is_relative_to(source): raise ValueError('DEB escapes source')
        fields = parse_control(control_from_deb(p))
        records.append({'path': rel, 'fields': fields, 'hashes': hash_file(p)})
    if not records: raise ValueError('No DEBs')
    selected = select_latest(records)
    output.mkdir(parents=True)
    report = metadata(selected, output, (source/'Release').read_bytes().split(b'MD5Sum:\n')[0])
    for r in selected:
        src = source/r['path']; dest = output/r['path']; dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        if hash_file(dest) != r['hashes']: raise ValueError('Staged DEB hash mismatch')
    for name in ['index.html', 'CydiaIcon.png']:
        if (source/name).is_file(): shutil.copyfile(source/name, output/name)
    (output/'.nojekyll').touch()
    size = sum(p.stat().st_size for p in output.rglob('*') if p.is_file())
    if size > 900_000_000: raise ValueError(f'Pages size safety cap exceeded: {size}')
    report.update({'all_debs_validated': len(records), 'selected_latest_records': len(selected), 'site_bytes': size, 'debs_changed': 0, 'archived_versions_remain_in_repository': True})
    (output/'build-report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps(report, ensure_ascii=False))

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--source', default='.'); ap.add_argument('--output', default='_site'); a=ap.parse_args()
    build(a.source, a.output)
