#!/usr/bin/env python3
"""Independently authored, offline archive/Git regression suite.
Copy to candidate/tests/test_organize.py, or set ARCHIVE_TEST_SCRIPTS.
Run: python3 tests/test_organize.py --results results.json
All synthetic DEBs are data, never installed or executed. Git is file-only.
"""
import argparse
import contextlib
import copy
import gzip
import hashlib
import importlib
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
SCRIPTS = pathlib.Path(os.environ.get('ARCHIVE_TEST_SCRIPTS', HERE.parent / 'scripts'))
if not SCRIPTS.is_dir():
    SCRIPTS = HERE.parent.parent / 'candidate' / 'scripts'
sys.dont_write_bytecode = True  # Candidate scripts stay read-only.
sys.path.insert(0, str(SCRIPTS))
import organize_debs as O
import commit_archive as C
import build_repo as B
import verify_site as V
WORK = pathlib.Path(os.environ.get('ARCHIVE_TEST_WORK', HERE.parent))
MODULES = ['organize_debs.py', 'commit_archive.py', 'build_repo.py',
           'verify_site.py', 'packages_index_gate.py', 'test_builder_suite.py']

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def module_hashes():
    return {n: sha((SCRIPTS / n).read_bytes()) for n in MODULES}

def control(package='org.offline.archive', version='1.0', arch='iphoneos-arm64', extra=b''):
    return (f'Package: {package}\nVersion: {version}\nArchitecture: {arch}\n'.encode()
            + 'Description: 本地合成包余\nName: 测试内\n'.encode() + extra)

def tar_bytes(members):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w', format=tarfile.USTAR_FORMAT) as tf:
        for name, raw, kind, target in members:
            ti = tarfile.TarInfo(name)
            ti.mtime = 0
            ti.type = kind
            ti.linkname = target
            ti.mode = 0o755 if name.endswith('postinst') else 0o644
            ti.size = len(raw) if kind == tarfile.REGTYPE else 0
            tf.addfile(ti, io.BytesIO(raw) if kind == tarfile.REGTYPE else None)
    return out.getvalue()

def ar_bytes(members):
    out = bytearray(b'!<arch>\n')
    for name, raw in members:
        name = name + '/' if len(name) < 16 else name
        out.extend(f'{name:<16}{0:<12}{0:<6}{0:<6}{"100644":<8}{len(raw):<10}`\n'.encode('ascii'))
        out.extend(raw)
        if len(raw) % 2:
            out.extend(b'\n')
    return bytes(out)

def deb(raw=None, members=None):
    if members is None:
        members = [('control', control() if raw is None else raw, tarfile.REGTYPE, '')]
    return ar_bytes([('debian-binary', b'2.0\n'),
                     ('control.tar.gz', gzip.compress(tar_bytes(members), mtime=0)),
                     ('data.tar', tar_bytes([]))])

class SafeTemp:
    """Do not use fd/inode-sensitive shutil.rmtree on the shared iSH mount."""
    def __init__(self):
        self.path = pathlib.Path(tempfile.mkdtemp(prefix='archive-case-', dir=WORK))
    def cleanup(self):
        def remove(p):
            if p.is_symlink() or not p.is_dir():
                p.unlink()
            else:
                for child in p.iterdir():
                    remove(child)
                p.rmdir()
        if self.path.exists():
            remove(self.path)

def tree(root):
    result = {}
    def visit(p):
        for child in sorted(p.iterdir()):
            name = child.relative_to(root).as_posix()
            mode = stat.S_IMODE(child.lstat().st_mode)
            if child.is_symlink():
                result[name] = ('link', os.readlink(child))
            elif child.is_dir():
                result[name] = ('dir', mode)
                visit(child)
            elif child.is_file():
                result[name] = ('file', mode, child.read_bytes())
            else:
                result[name] = ('special', stat.S_IFMT(child.lstat().st_mode), mode)
    visit(root)
    return result

class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = SafeTemp()
        self.addCleanup(self.tmp.cleanup)
        self.base = self.tmp.path
        self.src = self.base / 'source'
        (self.src / 'debs').mkdir(parents=True)
        self.out = self.base / 'site'
    def put(self, name='upload.deb', raw=None, payload=None, mode=0o644):
        p = self.src / 'debs' / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(deb(raw) if payload is None else payload)
        p.chmod(mode)
        return p
    def apply(self):
        report = O.plan_archive(self.src)
        self.assertEqual(O.apply_archive(self.src, report), report)
        return report
    def rejects_unchanged(self):
        before = tree(self.src)
        with self.assertRaises(Exception):
            O.plan_archive(self.src)
        self.assertEqual(tree(self.src), before)

class OrganizerTests(Fixture):
    def test_both_arches_control_authority_safe_basename_bytes_mode(self):
        a = self.put('claims-arm64e.deb', control(arch='iphoneos-arm64'), mode=0o755)
        b = self.put('claims-arm64.deb', control(arch='iphoneos-arm64e'))
        expected = {a.name: (a.read_bytes(), 0o755, 'iphoneos-arm64'),
                    b.name: (b.read_bytes(), 0o644, 'iphoneos-arm64e')}
        report = self.apply()
        self.assertEqual(len(report['entries']), 2)
        for name, (raw, mode, arch) in expected.items():
            p = self.src / 'debs' / arch / name
            self.assertEqual(p.read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), mode)
            self.assertFalse((self.src / 'debs' / name).exists())
    def test_plan_readonly_reports_real_sha256_git_blob_and_mode(self):
        p = self.put(mode=0o755)
        before = tree(self.src)
        item = O.plan_archive(self.src)['entries'][0]
        self.assertEqual(tree(self.src), before)
        raw = p.read_bytes()
        self.assertEqual(item['sha256'], sha(raw))
        self.assertEqual(item['size'], len(raw))
        self.assertEqual(item['blob_sha1'], hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
        self.assertEqual(item['mode'], 0o755)
    def test_direct_only_and_existing_history_never_reorganized(self):
        old = self.put('legacy/path/old.deb', payload=b'historical opaque bytes')
        note = self.put('README.txt', payload=b'untouched')
        self.put()
        before = (old.read_bytes(), note.read_bytes())
        report = self.apply()
        self.assertEqual(len(report['entries']), 1)
        self.assertEqual((old.read_bytes(), note.read_bytes()), before)
    def test_empty_and_second_apply_are_idempotent(self):
        empty = O.plan_archive(self.src)
        self.assertEqual(empty['entries'], [])
        self.assertEqual(O.apply_archive(self.src, empty), empty)
        self.put()
        self.apply()
        before = tree(self.src)
        self.assertEqual(self.apply()['entries'], [])
        self.assertEqual(tree(self.src), before)
    def test_utf8_unsafe_names_canonicalized_from_control(self):
        for i, name in enumerate(['中文 余.deb', 'space name.deb', '-leading.deb', 'line\nbreak.deb']):
            with self.subTest(name=name):
                package = f'org.offline.p{i}'
                p = self.put(name, control(package=package, version='2:1.0~rc1-2'))
                raw = p.read_bytes()
                report = self.apply()
                self.assertEqual(report['entries'][0]['destination'], f'debs/iphoneos-arm64/{package}_2:1.0~rc1-2_iphoneos-arm64.deb')
                self.assertEqual((self.src / report['entries'][0]['destination']).read_bytes(), raw)
    def test_safe_noncanonical_name_is_not_renamed(self):
        self.put('A-z_1.+~:-name.deb')
        report = self.apply()
        self.assertEqual(report['entries'][0]['destination'], 'debs/iphoneos-arm64/A-z_1.+~:-name.deb')
    def test_unsupported_architecture_refuses(self):
        self.put(raw=control(arch='all'))
        self.rejects_unchanged()
    def test_bad_ar_magic_refuses(self):
        self.put(payload=b'not a deb')
        self.rejects_unchanged()
    def test_truncated_ar_refuses(self):
        self.put(payload=deb()[:93])
        self.rejects_unchanged()
    def test_missing_control_archive_refuses(self):
        self.put(payload=ar_bytes([('debian-binary', b'2.0\n'), ('data.tar', tar_bytes([]))]))
        self.rejects_unchanged()
    def test_duplicate_control_member_refuses(self):
        self.put(payload=deb(members=[('control', control(), tarfile.REGTYPE, ''), ('./control', control(), tarfile.REGTYPE, '')]))
        self.rejects_unchanged()
    def test_control_symlink_refuses(self):
        self.put(payload=deb(members=[('control', b'', tarfile.SYMTYPE, '/etc/passwd')]))
        self.rejects_unchanged()
    def test_missing_required_control_field_refuses(self):
        self.put(raw=control().replace(b'Architecture: iphoneos-arm64\n', b''))
        self.rejects_unchanged()
    def test_invalid_utf8_refuses_without_repair(self):
        self.put(raw=control(extra=b'X-Bad: \xff\n'))
        self.rejects_unchanged()
    def test_invalid_debian_version_refuses(self):
        self.put(raw=control(version='a/b'))
        self.rejects_unchanged()
    def test_package_identity_parent_escape_refuses(self):
        self.put('unsafe name.deb', control(package='../outside'))
        self.rejects_unchanged()
    def test_mixed_batch_plans_all_before_any_writes(self):
        self.put('a-valid.deb')
        self.put('z-invalid.deb', control(arch='amd64'))
        self.rejects_unchanged()
    def test_nonregular_directory_refuses(self):
        (self.src / 'debs' / 'folder.deb').mkdir()
        self.rejects_unchanged()
    def test_fifo_refuses_without_opening(self):
        os.mkfifo(self.src / 'debs' / 'fifo.deb')
        self.rejects_unchanged()
    def test_upload_symlink_refuses(self):
        real = self.put('real.bin')
        (self.src / 'debs' / 'link.deb').symlink_to(real)
        self.rejects_unchanged()
    def test_source_symlink_parent_refuses(self):
        self.put()
        alias = self.base / 'alias'
        alias.symlink_to(self.src, target_is_directory=True)
        before = tree(self.src)
        with self.assertRaises(ValueError):
            O.plan_archive(alias)
        self.assertEqual(tree(self.src), before)
    def test_debs_symlink_refuses(self):
        real = self.base / 'real-debs'
        (self.src / 'debs').rename(real)
        (self.src / 'debs').symlink_to(real, target_is_directory=True)
        self.rejects_unchanged()
    def test_architecture_directory_symlink_refuses(self):
        self.put()
        outside = self.base / 'outside'
        outside.mkdir()
        (self.src / 'debs' / 'iphoneos-arm64').symlink_to(outside, target_is_directory=True)
        self.rejects_unchanged()
        self.assertEqual(list(outside.iterdir()), [])
    def test_destination_symlink_refuses(self):
        p = self.put()
        dest = self.src / 'debs' / 'iphoneos-arm64' / p.name
        dest.parent.mkdir()
        dest.symlink_to(p)
        self.rejects_unchanged()
    def test_destination_parent_regular_file_refuses(self):
        self.put()
        (self.src / 'debs' / 'iphoneos-arm64').write_bytes(b'not a dir')
        self.rejects_unchanged()
    def test_same_name_different_bytes_replaces_existing_destination(self):
        old = self.put('iphoneos-arm64/a-old.deb', control(version='1'))
        old_raw = old.read_bytes()
        new = self.put('a-old.deb', control(version='2', extra=b'X-New: yes\n'))
        new_raw = new.read_bytes()
        report = self.apply()
        self.assertEqual(report['entries'][0]['action'], 'replace')
        self.assertEqual(report['entries'][0]['previous']['sha256'], sha(old_raw))
        dest = self.src / 'debs/iphoneos-arm64/a-old.deb'
        self.assertEqual(dest.read_bytes(), new_raw)
        self.assertNotEqual(dest.read_bytes(), old_raw)
        self.assertFalse(new.exists())

    def test_same_name_different_mode_replaces_and_preserves_new_mode(self):
        self.put('iphoneos-arm64/upload.deb', mode=0o644)
        new = self.put('upload.deb', control(version='2'), mode=0o755)
        new_raw = new.read_bytes()
        report = self.apply()
        self.assertEqual(report['entries'][0]['action'], 'replace')
        dest = self.src / report['entries'][0]['destination']
        self.assertEqual(dest.read_bytes(), new_raw)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o755)
        self.assertFalse(new.exists())

    def test_same_canonical_target_different_incoming_bytes_refuses(self):
        self.put('甲.deb', control(package='org.same', version='1', extra=b'X-Variant: first\n'))
        self.put('乙.deb', control(package='org.same', version='1', extra=b'X-Variant: second\n'))
        self.rejects_unchanged()
    def test_only_same_architecture_basename_is_replaced(self):
        old_arm64 = self.put('iphoneos-arm64/update.deb', control(arch='iphoneos-arm64', version='1'))
        old_arm64e = self.put('iphoneos-arm64e/update.deb', control(arch='iphoneos-arm64e', version='1'))
        new = self.put('update.deb', control(arch='iphoneos-arm64', version='2'))
        report = self.apply()
        self.assertEqual(report['entries'][0]['action'], 'replace')
        self.assertEqual(old_arm64.read_bytes(), new.read_bytes() if new.exists() else deb(control(arch='iphoneos-arm64', version='2')))
        self.assertEqual(old_arm64e.read_bytes(), deb(control(arch='iphoneos-arm64e', version='1')))

    def test_identical_collision_with_same_mode_still_deduplicates(self):
        p = self.put()
        dest = self.put('iphoneos-arm64/upload.deb', payload=p.read_bytes())
        expected = (dest.read_bytes(), stat.S_IMODE(dest.stat().st_mode))
        report = self.apply()
        self.assertEqual(report['entries'][0]['action'], 'deduplicate')
        self.assertFalse(p.exists())
        self.assertEqual((dest.read_bytes(), stat.S_IMODE(dest.stat().st_mode)), expected)
    def test_identical_canonical_batch_deduplicates(self):
        a = self.put('不安全甲.deb')
        self.put('不安全乙.deb', payload=a.read_bytes())
        report = self.apply()
        self.assertEqual([i['action'] for i in report['entries']], ['move', 'deduplicate'])
        self.assertEqual(len({i['destination'] for i in report['entries']}), 1)
    def test_canonical_batch_different_bytes_collision_refuses(self):
        self.put('不安全甲.deb')
        self.put('不安全乙.deb', control(extra=b'X-Variant: different\n'))
        self.rejects_unchanged()
    def test_apply_rejects_tampered_plan_parent_escape(self):
        self.put()
        report = O.plan_archive(self.src)
        report['entries'][0]['destination'] = '../outside.deb'
        before = tree(self.src)
        with self.assertRaises(ValueError):
            O.apply_archive(self.src, report)
        self.assertEqual(tree(self.src), before)
        self.assertFalse((self.base / 'outside.deb').exists())
    def test_apply_rejects_tampered_hash(self):
        self.put()
        report = O.plan_archive(self.src)
        report['entries'][0]['sha256'] = '0' * 64
        before = tree(self.src)
        with self.assertRaises(ValueError):
            O.apply_archive(self.src, report)
        self.assertEqual(tree(self.src), before)
    def test_apply_rejects_input_changed_after_plan(self):
        p = self.put()
        report = O.plan_archive(self.src)
        p.write_bytes(deb(control(version='2')))
        before = tree(self.src)
        with self.assertRaises(ValueError):
            O.apply_archive(self.src, report)
        self.assertEqual(tree(self.src), before)
    def test_apply_rejects_destination_changed_after_plan(self):
        p = self.put()
        dest = self.put('iphoneos-arm64/upload.deb', payload=p.read_bytes())
        report = O.plan_archive(self.src)
        dest.write_bytes(b'changed')
        before = tree(self.src)
        with self.assertRaises(ValueError):
            O.apply_archive(self.src, report)
        self.assertEqual(tree(self.src), before)
    def test_replace_rejects_destination_tamper_after_plan(self):
        self.put('iphoneos-arm64/upload.deb', control(version='1'))
        self.put('upload.deb', control(version='2'))
        report = O.plan_archive(self.src)
        self.assertEqual(report['entries'][0]['action'], 'replace')
        (self.src/'debs/iphoneos-arm64/upload.deb').write_bytes(b'raced')
        before = tree(self.src)
        with self.assertRaises(ValueError): O.apply_archive(self.src, report)
        self.assertEqual(tree(self.src), before)
    def test_replace_plan_previous_tamper_refuses(self):
        self.put('iphoneos-arm64/upload.deb', control(version='1'))
        self.put('upload.deb', control(version='2'))
        report = O.plan_archive(self.src);report['entries'][0]['previous']['blob_sha1']='0'*40
        before = tree(self.src)
        with self.assertRaises(ValueError): O.apply_archive(self.src, report)
        self.assertEqual(tree(self.src), before)
    def test_replace_new_input_changed_after_plan_refuses(self):
        p = self.put('iphoneos-arm64/upload.deb', control(version='1'))
        new = self.put('upload.deb', control(version='2'))
        report = O.plan_archive(self.src);new.write_bytes(deb(control(version='3')))
        before = tree(self.src)
        with self.assertRaises(ValueError): O.apply_archive(self.src, report)
        self.assertEqual(tree(self.src), before)
    def test_replace_failed_after_rename_restores_old_target_and_input(self):
        old = self.put('iphoneos-arm64/upload.deb', control(version='1'));old_raw=old.read_bytes()
        new = self.put('upload.deb', control(version='2'));new_raw=new.read_bytes()
        report=O.plan_archive(self.src);real_fingerprint=O.fingerprint;calls={'n':0}
        def fail_after_replace(path):
            calls['n']+=1
            if calls['n']==8:raise ValueError('injected post-replace failure')
            return real_fingerprint(path)
        with mock.patch.object(O,'fingerprint',side_effect=fail_after_replace):
            with self.assertRaises(ValueError):O.apply_archive(self.src,report)
        self.assertEqual(old.read_bytes(),old_raw);self.assertEqual(new.read_bytes(),new_raw)
    def test_local_link_failure_rolls_back_previous_move(self):
        self.put('a.deb')
        self.put('b.deb', control(arch='iphoneos-arm64e'))
        report = O.plan_archive(self.src)
        real_link = O.os.link
        def failing_link(src, dest, *a, **kw):
            if pathlib.Path(dest).name == 'b.deb' and 'iphoneos-arm64e' in pathlib.Path(dest).parts:
                raise OSError('injected second link failure')
            return real_link(src, dest, *a, **kw)
        originals = {p: p.read_bytes() for p in (self.src/'debs').glob('*.deb')}
        with mock.patch.object(O.os, 'link', side_effect=failing_link):
            with self.assertRaises(OSError):
                O.apply_archive(self.src, report)
        for p, raw in originals.items():
            self.assertEqual(p.read_bytes(), raw)
        self.assertEqual(list((self.src/'debs').glob('*/*.deb')), [])
    def test_local_unlink_failure_leaves_input_and_removes_new_link(self):
        p = self.put()
        raw = p.read_bytes()
        report = O.plan_archive(self.src)
        real_unlink = pathlib.Path.unlink
        def failing_unlink(path, *a, **kw):
            if path == p:
                raise OSError('injected unlink failure')
            return real_unlink(path, *a, **kw)
        with mock.patch.object(pathlib.Path, 'unlink', failing_unlink):
            with self.assertRaises(OSError):
                O.apply_archive(self.src, report)
        self.assertEqual(p.read_bytes(), raw)
        self.assertFalse((self.src / report['entries'][0]['destination']).exists())
    def test_concurrent_destination_creation_never_overwritten(self):
        p = self.put()
        raw = p.read_bytes()
        report = O.plan_archive(self.src)
        dest = self.src / report['entries'][0]['destination']
        real_link = O.os.link
        def racing_link(src, dst, *a, **kw):
            if pathlib.Path(dst) == dest:
                dest.write_bytes(b'concurrent writer')
            return real_link(src, dst, *a, **kw)
        with mock.patch.object(O.os, 'link', side_effect=racing_link):
            with self.assertRaises(FileExistsError):
                O.apply_archive(self.src, report)
        self.assertEqual(p.read_bytes(), raw)
        self.assertEqual(dest.read_bytes(), b'concurrent writer')
    def test_package_scripts_and_tar_traversal_are_never_executed_or_extracted(self):
        marker = self.base / 'EXECUTED'
        script = f'#!/bin/sh\ntouch {marker}\n'.encode()
        raw = deb(members=[('control', control(), tarfile.REGTYPE, ''),
                           ('postinst', script, tarfile.REGTYPE, ''),
                           ('../escaped', b'escape', tarfile.REGTYPE, '')])
        self.put(payload=raw)
        report = self.apply()
        self.assertFalse(marker.exists())
        self.assertFalse((self.base / 'escaped').exists())
        self.assertEqual((self.src/report['entries'][0]['destination']).read_bytes(), raw)

    def test_cli_report_inside_debs_refuses_before_any_moves(self):
        self.put()
        before = tree(self.src)
        result = subprocess.run([sys.executable, '-B', str(SCRIPTS/'organize_debs.py'),
                                 '--source', str(self.src), '--report', str(self.src/'debs/report.json'), '--apply'],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(tree(self.src), before)
    def test_cli_report_symlink_refuses_without_overwriting_target(self):
        self.put()
        marker = self.base/'report-target'
        marker.write_bytes(b'protected target')
        link = self.base/'report-link.json'
        link.symlink_to(marker)
        before = tree(self.src)
        result = subprocess.run([sys.executable, '-B', str(SCRIPTS/'organize_debs.py'),
                                 '--source', str(self.src), '--report', str(link), '--apply'],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(tree(self.src), before)
        self.assertEqual(marker.read_bytes(), b'protected target')
    def test_cli_external_report_dry_run_and_apply(self):
        self.put()
        report_path = self.base/'archive-report.json'
        command = [sys.executable, '-B', str(SCRIPTS/'organize_debs.py'), '--source', str(self.src), '--report', str(report_path)]
        before = tree(self.src)
        subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        report = json.loads(report_path.read_text())
        self.assertEqual(report, O.plan_archive(self.src))
        self.assertEqual(tree(self.src), before)
        subprocess.run(command+['--apply'], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(json.loads(report_path.read_text()), report)
        self.assertTrue((self.src/report['entries'][0]['destination']).is_file())

class GitTests(Fixture):
    def setUp(self):
        super().setUp()
        env = {'GIT_ALLOW_PROTOCOL': 'file', 'GIT_TERMINAL_PROMPT': '0',
               'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
               'GIT_AUTHOR_NAME': 'Offline Test', 'GIT_AUTHOR_EMAIL': 'test@invalid',
               'GIT_COMMITTER_NAME': 'Offline Test', 'GIT_COMMITTER_EMAIL': 'test@invalid'}
        self.env_patch = mock.patch.dict(os.environ, env)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        self.origin = self.base / 'origin.git'
        self.run_git(self.base, 'init', '--bare', str(self.origin))
        self.run_git(self.src, 'init', '-b', 'mina')
        self.run_git(self.src, 'config', 'core.filemode', 'true')
        self.run_git(self.src, 'config', 'core.quotePath', 'false')
        (self.src/'README.md').write_bytes('原有内容内\n'.encode())
        (self.src/'executable').write_bytes(b'#!/bin/false\n')
        (self.src/'executable').chmod(0o755)
        (self.src/'readme-link').symlink_to('README.md')
        self.put('iphoneos-arm64/history.deb', control(version='0.5'))
        self.seed_inputs()
        self.run_git(self.src, 'add', '--all')
        self.run_git(self.src, 'commit', '-m', 'initial offline fixture')
        self.head = self.gtext(self.src, 'rev-parse', 'HEAD')
        self.before = C.tracked(self.src)
        self.run_git(self.src, 'remote', 'add', 'origin', str(self.origin))
        self.run_git(self.src, 'push', '-u', 'origin', 'mina')
    def seed_inputs(self):
        self.put()
    def run_git(self, root, *args, check=True):
        return subprocess.run(['git', '-C', str(root), *args], check=check,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    def gtext(self, root, *args):
        return self.run_git(root, *args).stdout.decode().strip()
    def remote_head(self):
        return self.gtext(self.origin, 'rev-parse', 'refs/heads/mina')
    def prepared(self):
        return self.apply()
    def assert_refused(self, report, expected=None):
        head = self.gtext(self.src, 'rev-parse', 'HEAD')
        remote = self.remote_head()
        index = C.tracked(self.src)
        with self.assertRaises(Exception):
            C.commit_archive(self.src, report, self.head if expected is None else expected)
        self.assertEqual(self.gtext(self.src, 'rev-parse', 'HEAD'), head)
        self.assertEqual(self.remote_head(), remote)
        self.assertEqual(C.tracked(self.src), index)
    def other_clone(self):
        other = self.base / 'other'
        self.run_git(self.base, 'clone', '-b', 'mina', str(self.origin), str(other))
        (other/'new-upload.txt').write_bytes(b'concurrent upload')
        self.run_git(other, 'add', '--all')
        self.run_git(other, 'commit', '-m', 'concurrent upload')
        return other
    def test_tracked_different_destination_is_replaced_exactly_and_pushes_fast_forward(self):
        old_path=self.src/'debs/iphoneos-arm64/upload.deb';old_path.write_bytes(deb(control(version='1')))
        incoming=self.src/'debs/upload.deb';incoming.write_bytes(deb(control(version='2')))
        self.run_git(self.src,'add','--all');self.run_git(self.src,'commit','-m','seed same-name replacement')
        self.run_git(self.src,'push','origin','mina');self.head=self.gtext(self.src,'rev-parse','HEAD');before=dict(C.tracked(self.src))
        old_bytes=old_path.read_bytes();new_bytes=incoming.read_bytes();report=O.plan_archive(self.src)
        self.assertEqual(report['entries'][0]['action'],'replace')
        O.apply_archive(self.src,report)
        result=C.commit_archive(self.src,report,self.head);after=C.tracked(self.src)
        expected=dict(before);expected.pop('debs/upload.deb');expected['debs/iphoneos-arm64/upload.deb']=(before['debs/upload.deb'][0],self.gtext(self.src,'hash-object',str(self.src/'debs/iphoneos-arm64/upload.deb')))
        self.assertEqual(after,expected);self.assertEqual((self.src/'debs/iphoneos-arm64/upload.deb').read_bytes(),new_bytes)
        self.assertNotEqual(new_bytes,old_bytes);self.assertEqual(self.remote_head(),result['commit'])
        self.assertEqual(self.gtext(self.src,'status','--porcelain'),'')

    def test_replace_forged_previous_identity_cannot_rewrite_tracked_target(self):
        old=self.src/'debs/iphoneos-arm64/upload.deb';old.write_bytes(deb(control(version='1')))
        incoming=self.src/'debs/upload.deb';incoming.write_bytes(deb(control(version='2')))
        self.run_git(self.src,'add','--all');self.run_git(self.src,'commit','-m','seed forged replacement test')
        self.run_git(self.src,'push','origin','mina');self.head=self.gtext(self.src,'rev-parse','HEAD')
        report=O.plan_archive(self.src);tampered=copy.deepcopy(report);tampered['entries'][0]['previous']['blob_sha1']='0'*40
        O.apply_archive(self.src,report)
        self.assert_refused(tampered)

    def test_replace_cannot_change_unrelated_tracked_file(self):
        old=self.src/'debs/iphoneos-arm64/upload.deb';old.write_bytes(deb(control(version='1')))
        incoming=self.src/'debs/upload.deb';incoming.write_bytes(deb(control(version='2')))
        self.run_git(self.src,'add','--all');self.run_git(self.src,'commit','-m','seed unrelated replacement test')
        self.run_git(self.src,'push','origin','mina');self.head=self.gtext(self.src,'rev-parse','HEAD')
        report=O.plan_archive(self.src);O.apply_archive(self.src,report);(self.src/'README.md').write_bytes(b'changed unrelated')
        self.assert_refused(report)

    def test_safe_commit_only_exact_moves_preserves_other_tree_entries(self):
        report = self.prepared()
        result = C.commit_archive(self.src, report, self.head)
        after = C.tracked(self.src)
        moved = {i['source'] for i in report['entries']}
        for name, identity in self.before.items():
            if name not in moved:
                self.assertEqual(after[name], identity, name)
        for item in report['entries']:
            self.assertNotIn(item['source'], after)
            self.assertEqual(after[item['destination']], self.before[item['source']])
        self.assertTrue(result['changed'])
        self.assertEqual(result['parent'], self.head)
        self.assertEqual(self.remote_head(), result['commit'])
        self.assertEqual(self.gtext(self.src, 'rev-parse', 'HEAD^'), self.head)
        self.assertEqual(self.gtext(self.src, 'status', '--porcelain'), '')
        self.assertEqual((self.src/'README.md').read_bytes(), '原有内容内\n'.encode())
        self.assertEqual(os.readlink(self.src/'readme-link'), 'README.md')
    def test_empty_report_validates_head_without_push(self):
        self.run_git(self.src, 'rm', 'debs/upload.deb')
        self.run_git(self.src, 'commit', '-m', 'remove root input for no-op')
        self.run_git(self.src, 'push', 'origin', 'mina')
        head = self.gtext(self.src, 'rev-parse', 'HEAD')
        report = O.plan_archive(self.src)
        real_git = C.git
        calls = []
        def checking_git(root, *args, **kw):
            calls.append(args)
            self.assertNotEqual(args[0], 'push', 'no-op must never push')
            return real_git(root, *args, **kw)
        with mock.patch.object(C, 'git', side_effect=checking_git):
            result = C.commit_archive(self.src, report, head)
        self.assertEqual(result, {'changed': False, 'commit': head, 'archived_inputs': 0})
        self.assertTrue(any(a[0] == 'ls-remote' for a in calls))
        self.assertEqual(self.remote_head(), head)
    def test_stale_local_expected_head_refuses(self):
        self.assert_refused(self.prepared(), '0'*40)
    def test_stale_origin_refuses_before_staging(self):
        report = self.prepared()
        other = self.other_clone()
        self.run_git(other, 'push', 'origin', 'mina')
        self.assert_refused(report)
    def test_unrelated_unstaged_content_refuses(self):
        report = self.prepared()
        (self.src/'README.md').write_bytes(b'local edit')
        self.assert_refused(report)
        self.assertEqual((self.src/'README.md').read_bytes(), b'local edit')
    def test_unrelated_unstaged_mode_refuses(self):
        report = self.prepared()
        (self.src/'executable').chmod(0o644)
        self.assert_refused(report)
    def test_unrelated_prestaged_content_refuses_and_preserves_index(self):
        report = self.prepared()
        (self.src/'README.md').write_bytes(b'staged edit')
        self.run_git(self.src, 'add', 'README.md')
        self.assert_refused(report)
    def test_unrelated_prestaged_new_file_refuses(self):
        report = self.prepared()
        (self.src/'added.txt').write_bytes(b'new staged bytes')
        self.run_git(self.src, 'add', 'added.txt')
        self.assert_refused(report)
    def test_unrelated_untracked_file_not_staged_or_changed(self):
        report = self.prepared()
        p = self.src/'untracked note.txt'
        p.write_bytes(b'untracked must survive')
        C.commit_archive(self.src, report, self.head)
        self.assertEqual(p.read_bytes(), b'untracked must survive')
        self.assertNotIn(p.name, C.tracked(self.src))
    def test_untracked_input_cannot_be_committed(self):
        self.put('new-untracked.deb', control(package='org.offline.new'))
        self.assert_refused(self.prepared())
    def test_modified_tracked_input_cannot_be_smuggled_into_report(self):
        self.put(raw=control(version='9.0'))
        self.assert_refused(self.prepared())
    def test_tampered_destination_bytes_refuse(self):
        report = self.prepared()
        (self.src/report['entries'][0]['destination']).write_bytes(b'tamper')
        self.assert_refused(report)
    def test_tampered_destination_mode_refuses(self):
        report = self.prepared()
        (self.src/report['entries'][0]['destination']).chmod(0o755)
        self.assert_refused(report)
    def test_tampered_report_hash_refuses(self):
        report = self.prepared()
        report['entries'][0]['sha256'] = '0'*64
        self.assert_refused(report)
    def test_report_parent_escape_refuses(self):
        report = self.prepared()
        report['entries'][0]['destination'] = '../outside.deb'
        self.assert_refused(report)
    def test_report_source_parent_escape_refuses(self):
        report = self.prepared()
        report['entries'][0]['source'] = 'debs/../README.md'
        self.assert_refused(report)
    def test_report_duplicate_source_refuses(self):
        report = self.prepared()
        report['entries'].append(copy.deepcopy(report['entries'][0]))
        self.assert_refused(report)
    def test_report_wrong_schema_refuses(self):
        report = self.prepared()
        report['schema'] = 2
        self.assert_refused(report)
    def test_report_invalid_action_refuses(self):
        report = self.prepared()
        report['entries'][0]['action'] = 'overwrite'
        self.assert_refused(report)
    def test_unarchived_source_refuses(self):
        self.assert_refused(O.plan_archive(self.src))
    def test_special_utf8_bracket_star_root_filename_git_staged_literally(self):
        special = '新包 [1]*.deb'
        self.run_git(self.src, 'mv', '--', 'debs/upload.deb', 'debs/'+special)
        self.run_git(self.src, 'commit', '-m', 'special original input basename')
        self.run_git(self.src, 'push', 'origin', 'mina')
        self.head = self.gtext(self.src, 'rev-parse', 'HEAD')
        before = C.tracked(self.src)
        raw = (self.src/'debs'/special).read_bytes()
        report = self.prepared()
        item = report['entries'][0]
        self.assertEqual(item['source'], 'debs/'+special)
        self.assertEqual(item['destination'], 'debs/iphoneos-arm64/org.offline.archive_1.0_iphoneos-arm64.deb')
        result = C.commit_archive(self.src, report, self.head)
        expected = dict(before)
        expected.pop('debs/'+special)
        expected[item['destination']] = before['debs/'+special]
        self.assertEqual(C.tracked(self.src), expected)
        self.assertEqual((self.src/item['destination']).read_bytes(), raw)
        self.assertEqual(self.remote_head(), result['commit'])
        self.assertEqual(self.gtext(self.src, 'status', '--porcelain'), '')
    def test_wrong_remote_or_branch_refuses(self):
        report = self.prepared()
        for remote, branch in [('other', 'mina'), ('origin', 'main')]:
            with self.subTest(remote=remote, branch=branch):
                with self.assertRaises(ValueError):
                    C.commit_archive(self.src, report, self.head, remote=remote, branch=branch)
        self.assertEqual(self.remote_head(), self.head)
    def test_push_race_nonfastforward_rejects_without_overwriting_winner(self):
        report = self.prepared()
        other = self.other_clone()
        winner = self.gtext(other, 'rev-parse', 'HEAD')
        real_git = C.git
        calls = []
        def racing_git(root, *args, **kw):
            calls.append(args)
            if args[0] == 'push':
                self.run_git(other, 'push', 'origin', 'mina')
            return real_git(root, *args, **kw)
        with mock.patch.object(C, 'git', side_effect=racing_git):
            with self.assertRaises(subprocess.CalledProcessError):
                C.commit_archive(self.src, report, self.head)
        self.assertEqual(self.remote_head(), winner)
        self.assertNotEqual(self.gtext(self.src, 'rev-parse', 'HEAD'), self.head)
        push = [a for a in calls if a[0] == 'push']
        self.assertEqual(push, [('push', 'origin', 'HEAD:refs/heads/mina')])
        self.assertFalse(any('force' in arg or arg.startswith('+') for arg in push[0]))
    def test_branch_advanced_after_push_blocks_stale_deployment(self):
        report = self.prepared()
        real_git = C.git
        winner = []
        def racing_git(root, *args, **kw):
            result = real_git(root, *args, **kw)
            if args[0] == 'push':
                other = self.other_clone()
                self.run_git(other, 'push', 'origin', 'mina')
                winner.append(self.gtext(other, 'rev-parse', 'HEAD'))
            return result
        with mock.patch.object(C, 'git', side_effect=racing_git):
            with self.assertRaisesRegex(ValueError, 'advanced after'):
                C.commit_archive(self.src, report, self.head)
        self.assertEqual(self.remote_head(), winner[0])
        self.assertNotEqual(self.gtext(self.src, 'rev-parse', 'HEAD'), winner[0])
    def test_tracked_identical_destination_deduplicates_without_other_changes(self):
        p = self.src/'debs/upload.deb'
        dest = self.put('iphoneos-arm64/upload.deb', payload=p.read_bytes())
        self.run_git(self.src, 'add', '--all')
        self.run_git(self.src, 'commit', '-m', 'existing identical destination')
        self.run_git(self.src, 'push', 'origin', 'mina')
        self.head = self.gtext(self.src, 'rev-parse', 'HEAD')
        before = C.tracked(self.src)
        report = self.prepared()
        self.assertEqual(report['entries'][0]['action'], 'deduplicate')
        C.commit_archive(self.src, report, self.head)
        after = C.tracked(self.src)
        expected = dict(before)
        expected.pop('debs/upload.deb')
        self.assertEqual(after, expected)
        self.assertEqual(dest.read_bytes(), deb())
    def test_executable_input_git_mode_preserved(self):
        (self.src/'debs/upload.deb').chmod(0o755)
        self.run_git(self.src, 'add', '--all')
        self.run_git(self.src, 'commit', '-m', 'executable source mode')
        self.run_git(self.src, 'push', 'origin', 'mina')
        self.head = self.gtext(self.src, 'rev-parse', 'HEAD')
        report = self.prepared()
        C.commit_archive(self.src, report, self.head)
        self.assertEqual(C.tracked(self.src)['debs/iphoneos-arm64/upload.deb'][0], '100755')

class IntegrationTests(Fixture):
    def test_same_name_replacement_builds_and_verifies_new_bytes_at_same_path(self):
        (self.src/'Release').write_bytes(b'Origin: Offline\nLabel: Local\nArchitectures: iphoneos-arm64 iphoneos-arm64e\n')
        old=self.put('iphoneos-arm64/current.deb',control(package='org.replace',version='1.0'))
        old_raw=old.read_bytes();new=self.put('current.deb',control(package='org.replace',version='2.0',extra=b'X-Updated: yes\n'));new_raw=new.read_bytes()
        report=self.apply();self.assertEqual(report['entries'][0]['action'],'replace')
        with contextlib.redirect_stdout(io.StringIO()):B.build(self.src,self.out)
        checked=V.verify(self.out);self.assertEqual(checked['debs_verified'],1)
        published=self.out/'debs/iphoneos-arm64/current.deb'
        self.assertEqual(published.read_bytes(),new_raw);self.assertNotEqual(published.read_bytes(),old_raw)
        self.assertIn(b'Version: 2.0\n', (self.out/'Packages').read_bytes())
        self.assertNotIn(b'Version: 1.0\n', (self.out/'Packages').read_bytes())
        self.assertEqual(len(list((self.src/'debs/iphoneos-arm64').glob('*.deb'))),1)

    def test_original_build_verify_latest_only_archived_paths_bytes_utf8(self):
        (self.src/'Release').write_bytes(b'Origin: Offline\nLabel: Local\nArchitectures: iphoneos-arm64 iphoneos-arm64e\n')
        (self.src/'index.html').write_bytes(b'<meta charset="utf-8">offline')
        (self.src/'CydiaIcon.png').write_bytes(b'opaque local fixture')
        old = self.put('iphoneos-arm64/history.deb', control(version='1.0'))
        old_bytes = old.read_bytes()
        a = self.put('latest.deb', control(version='2:1.0~rc1-2'))
        b = self.put('误导 arm64.deb', control(version='3.0', arch='iphoneos-arm64e'))
        expected_raw = {a.read_bytes(), b.read_bytes()}
        report = self.apply()
        source_before_build = tree(self.src)
        with contextlib.redirect_stdout(io.StringIO()):
            B.build(self.src, self.out)
        checked = V.verify(self.out)
        self.assertEqual(checked['debs_verified'], 2)
        self.assertEqual(checked['compressed_variants'], 4)
        self.assertEqual(checked['release_checksums'], 20)
        build_report = json.loads((self.out/'build-report.json').read_text())
        self.assertEqual(build_report['all_debs_validated'], 3)
        self.assertEqual(build_report['selected_latest_records'], 2)
        published = {p.relative_to(self.out).as_posix(): p.read_bytes() for p in (self.out/'debs').rglob('*.deb')}
        self.assertEqual(set(published), {i['destination'] for i in report['entries']})
        self.assertEqual(set(published.values()), expected_raw)
        self.assertNotIn('debs/iphoneos-arm64/history.deb', published)
        self.assertEqual(old.read_bytes(), old_bytes)
        self.assertEqual(tree(self.src), source_before_build)
        packages = (self.out/'Packages').read_bytes()
        self.assertIn('Description: 本地合成包余\nName: 测试内\n'.encode(), packages)
        self.assertNotIn(b'\xef\xbf\xbd', packages)
        packages.decode('utf-8', 'strict')
        for path, raw in published.items():
            self.assertIn(('Filename: ./'+path+'\n').encode(), packages)
            self.assertIn(('SHA256: '+sha(raw)+'\n').encode(), packages)
        (self.out/next(iter(published))).write_bytes(b'publish corruption')
        with self.assertRaises(ValueError):
            V.verify(self.out)

class JSONResult(unittest.TextTestResult):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.records = []
    def startTest(self, test):
        self.started = time.monotonic()
        super().startTest(test)
    def record(self, test, status, detail=None):
        entry = {'test': test.id(), 'status': status, 'seconds': round(time.monotonic()-self.started, 4)}
        if detail:
            entry['detail'] = detail
        self.records.append(entry)
    def addSuccess(self, test):
        super().addSuccess(test)
        self.record(test, 'passed')
    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.record(test, 'failed', self._exc_info_to_string(err, test))
    def addError(self, test, err):
        super().addError(test, err)
        self.record(test, 'error', self._exc_info_to_string(err, test))
    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.record(test, 'skipped', reason)

if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--results', default=str(HERE.parent/'results.json'))
    ap.add_argument('--test', help='Optional Class.test_method or Class')
    args = ap.parse_args()
    before = module_hashes()
    suite = (unittest.defaultTestLoader.loadTestsFromName(args.test, sys.modules[__name__])
             if args.test else unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    started = time.monotonic()
    result = unittest.TextTestRunner(verbosity=2, resultclass=JSONResult).run(suite)
    after = module_hashes()
    data = {'tests_run': result.testsRun, 'passed': sum(x['status']=='passed' for x in result.records),
            'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped),
            'successful': result.wasSuccessful(), 'seconds': round(time.monotonic()-started, 3),
            'scripts_dir': str(SCRIPTS), 'scripts_sha256_before': before, 'scripts_sha256_after': after,
            'candidate_unchanged_during_run': before == after,
            'test_suite_sha256': sha(pathlib.Path(__file__).read_bytes()),
            'scope': 'Local synthetic DEBs; temporary file-only bare Git origins. No GitHub, package install, or deployment.',
            'tests': result.records}
    pathlib.Path(args.results).write_text(json.dumps(data, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    sys.exit(0 if result.wasSuccessful() and before == after else 1)
