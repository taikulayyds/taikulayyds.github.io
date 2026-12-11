#!/usr/bin/env python3
"""Offline UTF-8/structure gate for Debian Packages indexes (Python 3.9+).

`generate` runs the trusted local dpkg-scanpackages executable over a DEB tree,
validates its bytes before publication, and never extracts or runs DEB contents.
`validate` checks an existing index without writing anything.
"""
import argparse
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

REQUIRED = ('package', 'version', 'architecture', 'filename', 'size',
            'md5sum', 'sha1', 'sha256')
CHECKSUMS = {'md5sum': (32, 'MD5sum'), 'sha1': (40, 'SHA1'), 'sha256': (64, 'SHA256'),
             'sha512': (128, 'SHA512')}
MAX_INDEX = 512 * 1024 * 1024
MAX_STANZAS = 1_000_000
MAX_FIELDS = 512


class ValidationError(Exception):
    def __init__(self, code, stanza=None, field=None, line=None, offset=None):
        super().__init__(code)
        self.code, self.stanza, self.field = code, stanza, field
        self.line, self.offset = line, offset

    def as_dict(self):
        return {k: v for k, v in {'error': self.code, 'stanza': self.stanza,
                                  'field': self.field, 'line': self.line,
                                  'byte_offset': self.offset}.items() if v is not None}


def parse_packages(data):
    if not data or len(data) > MAX_INDEX:
        raise ValidationError('empty or oversized Packages input')
    # Use literal LF boundaries so diagnostics are stable byte offsets; accept CRLF.
    stanzas, fields, seen = [], [], set()
    pieces = data.split(b'\n')
    lines = [p + b'\n' for p in pieces[:-1]]
    if pieces[-1]:
        lines.append(pieces[-1])
    offset = 0
    for line_no, raw in enumerate(lines, 1):
        if raw.endswith(b'\n'):
            body = raw[:-1]
            if body.endswith(b'\r'):
                body = body[:-1]
            elif b'\r' in body:
                raise ValidationError('bare CR in index', len(stanzas) + 1, line=line_no, offset=offset + body.index(b'\r'))
        else:
            body = raw
            if b'\r' in body:
                raise ValidationError('bare CR in index', len(stanzas) + 1, line=line_no, offset=offset + body.index(b'\r'))
        if any((b < 32 and b != 9) or b == 127 for b in body):
            raise ValidationError('forbidden control byte', len(stanzas) + 1, line=line_no, offset=offset)
        if body == b'':
            if not fields:
                raise ValidationError('empty stanza separator', len(stanzas) + 1, line=line_no, offset=offset)
            stanzas.append(fields)
            if len(stanzas) > MAX_STANZAS:
                raise ValidationError('stanza count limit exceeded')
            fields, seen = [], set()
            offset += len(raw)
            continue
        if body[:1] in (b' ', b'\t'):
            if not fields:
                raise ValidationError('orphan continuation', len(stanzas) + 1, line=line_no, offset=offset)
            key, _value, _firstline, _firstoff = fields[-1]
            piece = body[1:]
            fields[-1][1].append(piece)
            try:
                piece.decode('utf-8', 'strict')
            except UnicodeDecodeError as exc:
                raise ValidationError('invalid UTF-8', len(stanzas) + 1, key, line_no,
                                      offset + 1 + exc.start) from None
        else:
            match = re.match(rb'([A-Za-z][A-Za-z0-9-]*):', body)
            if not match:
                raise ValidationError('invalid field syntax', len(stanzas) + 1, line=line_no, offset=offset)
            key = match.group(1).decode('ascii').lower()
            if key in seen:
                raise ValidationError('duplicate field', len(stanzas) + 1, key, line_no, offset)
            seen.add(key)
            value = body[match.end():]
            if value.startswith((b' ', b'\t')):
                value = value[1:]
            try:
                value.decode('utf-8', 'strict')
            except UnicodeDecodeError as exc:
                raise ValidationError('invalid UTF-8', len(stanzas) + 1, key, line_no,
                                      offset + match.end() + (1 if body[match.end():].startswith((b' ', b'\t')) else 0) + exc.start) from None
            fields.append([key, [value], line_no, offset])
            if len(fields) > MAX_FIELDS:
                raise ValidationError('field count limit exceeded', len(stanzas) + 1)
        offset += len(raw)
    if fields:
        stanzas.append(fields)
    if not stanzas:
        raise ValidationError('no package stanzas')
    return stanzas


def validate(data):
    stanzas = parse_packages(data)
    for number, field_list in enumerate(stanzas, 1):
        values = {f[0]: b'\n'.join(f[1]) for f in field_list}
        for key in REQUIRED:
            if key not in values:
                raise ValidationError('required field missing', number, key)
            if not values[key].strip(b' \t'):
                raise ValidationError('required field empty', number, key)
        package = values['package'].strip().decode('utf-8')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9+.-]*', package):
            raise ValidationError('invalid Package identity', number, 'package')
        version = values['version'].strip().decode('utf-8')
        if not re.fullmatch(r'(?:[0-9]+:)?[0-9][A-Za-z0-9.+:~\-]*', version):
            raise ValidationError('invalid Version identity', number, 'version')
        arch = values['architecture'].strip().decode('utf-8')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]*', arch):
            raise ValidationError('invalid Architecture identity', number, 'architecture')
        filename = values['filename'].strip().decode('utf-8')
        parts = filename.split('/')
        if filename.startswith('/') or '\\' in filename or any(p == '..' for p in parts) or not filename.lower().endswith('.deb'):
            raise ValidationError('unsafe or non-DEB Filename', number, 'filename')
        size_text = values['size'].strip()
        if not re.fullmatch(rb'[0-9]+', size_text):
            raise ValidationError('invalid Size', number, 'size')
        for key, (digits, _label) in CHECKSUMS.items():
            if key not in values:
                if key in REQUIRED:
                    raise ValidationError('required checksum missing', number, key)
                continue
            checksum = values[key].strip()
            if not re.fullmatch(rb'[0-9a-fA-F]{' + str(digits).encode() + rb'}', checksum):
                raise ValidationError('invalid checksum syntax', number, key)
    return {'valid': True, 'stanzas': len(stanzas), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}


def atomic_publish(output, data):
    output = Path(output)
    parent = output.parent.resolve(strict=True)
    output = parent / output.name
    if output.is_symlink():
        raise OSError('output must not be a symlink')
    mode = 0o644
    if output.exists():
        st = output.stat()
        if not stat.S_ISREG(st.st_mode):
            raise OSError('existing output must be a regular file')
        mode = stat.S_IMODE(st.st_mode)
    fd, temp = tempfile.mkstemp(prefix='.' + output.name + '.tmp-', dir=str(parent))
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.replace(temp, output)
        dfd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def run_generate(root, output, scanner='dpkg-scanpackages'):
    requested_root = Path(root).absolute()
    if requested_root.is_symlink():
        raise OSError('DEB root must not be a symlink')
    root = requested_root.resolve(strict=True)
    if not root.is_dir():
        raise OSError('DEB root is not a directory')
    output = Path(output).absolute()
    if output.name.lower().endswith('.deb'):
        raise OSError('output must not be a DEB')
    if output.resolve().is_relative_to(root):
        raise OSError('Packages output must be outside DEB root')
    # dpkg-scanpackages itself may follow links; reject them BEFORE invoking it.
    # Candidate trees must be immutable for the duration of this command.
    deb_count = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            path = Path(directory) / name
            if path.is_symlink():
                raise OSError('symlink in candidate tree')
        for name in files:
            if name.endswith('.deb'):
                if not (Path(directory) / name).is_file():
                    raise OSError('non-regular DEB in candidate tree')
                deb_count += 1
    if not deb_count:
        raise OSError('no candidate DEBs')
    parent, scan_path = root.parent, './' + root.name
    command = [scanner, '-m', scan_path, '/dev/null']
    result = subprocess.run(command, cwd=parent, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, check=False, timeout=900)
    if result.returncode:
        # Keep arbitrary scanner diagnostics from leaking malformed package text.
        raise RuntimeError('dpkg-scanpackages failed (exit %d)' % result.returncode)
    report = validate(result.stdout)  # Validate fully before any output write.
    if report['stanzas'] != deb_count:
        raise ValidationError('generated stanza count differs from candidate DEB count')
    report['candidate_debs'] = deb_count
    report['scanner_stderr_sha256'] = hashlib.sha256(result.stderr).hexdigest()
    report['scanner_stderr_bytes'] = len(result.stderr)
    atomic_publish(output, result.stdout)
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest='action', required=True)
    vp = sub.add_parser('validate', help='validate an existing Packages file; read-only')
    vp.add_argument('index', type=Path)
    gp = sub.add_parser('generate', help='run dpkg-scanpackages, validate, then atomically publish')
    gp.add_argument('deb_root', type=Path, help='directory tree of candidate DEBs')
    gp.add_argument('--output', required=True, type=Path, help='Packages output path; written only after successful validation')
    gp.add_argument('--scanner', default='dpkg-scanpackages', help='trusted local dpkg-scanpackages executable')
    args = ap.parse_args(argv)
    try:
        if args.action == 'validate':
            data = args.index.read_bytes()
            report = validate(data)
            report.update({'action': 'validate', 'path': str(args.index), 'status': 'ok'})
        else:
            report = run_generate(args.deb_root, args.output, args.scanner)
            report.update({'action': 'generate', 'output': str(args.output), 'status': 'published'})
        print(json.dumps(report, ensure_ascii=True, sort_keys=True))
        return 0
    except ValidationError as exc:
        print(json.dumps({'status': 'rejected', **exc.as_dict()}, ensure_ascii=True, sort_keys=True))
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(json.dumps({'status': 'failed', 'error': str(exc)}, ensure_ascii=True, sort_keys=True))
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
