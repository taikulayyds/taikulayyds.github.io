#!/usr/bin/env python3
"""Independent offline APT builder regression tests. Writes only in this directory.
Run: python3 test_builder.py --builder build_repo.pinned.py --results results.json
Exit 1 means unmet contract, not a harness error. All DEBs are read as data.
"""
import argparse, bz2, contextlib, gzip, hashlib, importlib.util, io, json, lzma
import os, pathlib, shutil, subprocess, sys, tarfile, tempfile, time, unittest, warnings
from unittest import mock
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
EVIDENCE = ROOT / 'deb-control-audit/evidence'
B = None
MEASUREMENTS = {}
PROBE_ARGS = None
warnings.simplefilter('ignore', ResourceWarning)

class SafeTemp:
    """iSH shared mount has unstable fstat/lstat inode equality; avoid fd rmtree."""
    def __init__(self, prefix, dir): self.name = tempfile.mkdtemp(prefix=prefix, dir=dir)
    def __enter__(self): return self.name
    def __exit__(self, *args): self.cleanup()
    def cleanup(self):
        def remove(p):
            if p.is_symlink() or not p.is_dir(): p.unlink()
            else:
                for child in p.iterdir(): remove(child)
                p.rmdir()
        p=pathlib.Path(self.name)
        if p.exists(): remove(p)

def sha(raw): return hashlib.sha256(raw).hexdigest()
def hashes(raw):
    return dict(size=len(raw), **{a: hashlib.new(a, raw).hexdigest() for a in ('md5','sha1','sha256','sha512')})
def control(package='org.test', version='1.0', arch='iphoneos-arm64', extra=b''):
    return (f'Package: {package}\nVersion: {version}\nArchitecture: {arch}\nDescription: '.encode() + '中文末字余\n'.encode() + extra)
def tar_bytes(members):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w', format=tarfile.USTAR_FORMAT) as tf:
        for name, raw, typ, link in members:
            m = tarfile.TarInfo(name); m.type = typ; m.linkname = link; m.mtime = 0
            m.size = len(raw) if typ == tarfile.REGTYPE else 0
            tf.addfile(m, io.BytesIO(raw) if typ == tarfile.REGTYPE else None)
    return out.getvalue()
def compressed(raw, codec):
    if codec == 'plain': return 'control.tar', raw
    if codec == 'gz': return 'control.tar.gz', gzip.compress(raw, mtime=0)
    if codec == 'bz2': return 'control.tar.bz2', bz2.compress(raw)
    if codec == 'xz': return 'control.tar.xz', lzma.compress(raw)
    if codec == 'lzma': return 'control.tar.lzma', lzma.compress(raw, format=lzma.FORMAT_ALONE)
    if codec == 'zst': return 'control.tar.zst', subprocess.check_output(['zstd','-q','-c'], input=raw)
    raise ValueError(codec)
def ar_bytes(members):
    out = bytearray(b'!<arch>\n')
    for name, raw in members:
        short_name = name + '/' if len(name) < 16 else name
        out.extend(f'{short_name:<16}{0:<12}{0:<6}{0:<6}{"100644":<8}{len(raw):<10}`\n'.encode('ascii'))
        out.extend(raw)
        if len(raw) % 2: out.extend(b'\n')
    return bytes(out)
def deb(raw=None, codec='gz', members=None, ar_extra=()):
    if members is None: members = [('./control', raw if raw is not None else control(), tarfile.REGTYPE, '')]
    name, packed = compressed(tar_bytes(members), codec)
    return ar_bytes([('debian-binary',b'2.0\n'), (name,packed), ('data.tar',tar_bytes([])), *ar_extra])
def independent_fields(raw):
    """Reference only ASCII syntax normalization; continuation marker preserved."""
    ans = {}; current = None
    for line in raw.split(b'\n'):
        if line.endswith(b'\r'): line = line[:-1]
        if not line: continue
        if line.startswith((b' ',b'\t')):
            ans[current].append(line); continue
        key, sep, value = line.partition(b':')
        if not sep: raise ValueError('bad reference input')
        current = key.lower(); ans[current] = [value.lstrip(b' \t')]
    return ans

def record(path, version='1.0', arch='iphoneos-arm64', payload=b'one', package='org.test'):
    return {'path':path, 'fields':B.parse_control(control(package,version,arch)), 'hashes':hashes(payload)}

def quiet_build(src, out):
    with contextlib.redirect_stdout(io.StringIO()): return B.build(src,out)

class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = SafeTemp(prefix='case-', dir=HERE)
        self.root = pathlib.Path(self.tmp.name)
        self.src = self.root/'source'; self.src.mkdir()
        (self.src/'debs').mkdir(); self.out = self.root/'site'
        (self.src/'Release').write_bytes(b'Origin: Offline Audit\nLabel: Test\nArchitectures: iphoneos-arm64 iphoneos-arm64e\n')
        (self.src/'index.html').write_bytes(b'<meta charset="UTF-8">offline')
        (self.src/'CydiaIcon.png').write_bytes(b'not executed')
    def tearDown(self): self.tmp.cleanup()
    def add(self, name='a.deb', raw=None, codec='gz', payload=None):
        p = self.src/'debs'/name; p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(payload if payload is not None else deb(raw,codec)); return p
    def rejects_before_stage(self):
        with self.assertRaises(Exception): quiet_build(self.src,self.out)
        self.assertFalse(self.out.exists(), 'failure left a publishable staging path')

class ControlTests(Fixture):
    def test_all_utf8_tail_bytes_preserved(self):
        # These codepoints end in bytes 85, A0 and A9, historically damaged by broad whitespace regex.
        raw = control(extra='Name: 中文余\nX-Tail-85: 内\nX-Tail-A0: 你\nX-Tail-A9: 温泉\nDescription-X: 首行\n 第二行余  \n\t第三行内\n'.encode())
        parsed=B.parse_control(raw); got=B.serialize(parsed,'debs/a.deb',hashes(b'x'))
        self.assertEqual({k:v for k,v in independent_fields(got).items() if k not in {b'filename',b'size',b'md5sum',b'sha1',b'sha256',b'sha512'}}, independent_fields(raw))
        self.assertNotIn(b'\xef\xbf\xbd',got); got.decode('utf8','strict')
    def test_crlf_and_ascii_syntax_only(self):
        raw=control(extra=b'Name:\t  '+ '余\u00a0'.encode()+b' \t\r\nX-Test: hi\r\n continuation \t\r\n').replace(b'\n',b'\r\n').replace(b'\r\r\n',b'\r\n')
        got=B.serialize(B.parse_control(raw),'debs/a.deb',hashes(b'x'))
        self.assertEqual(independent_fields(raw), {k:v for k,v in independent_fields(got).items() if k not in {b'filename',b'size',b'md5sum',b'sha1',b'sha256',b'sha512'}})
    def test_invalid_utf8(self):
        self.add(raw=control(extra=b'Name: broken\xff\n')); self.rejects_before_stage()
    def test_replacement_forbidden(self):
        self.add(raw=control(extra='Name: \ufffd\n'.encode())); self.rejects_before_stage()
    def test_nul_forbidden(self):
        self.add(raw=control(extra=b'Name: a\x00b\n')); self.rejects_before_stage()
    def test_missing_required(self):
        self.add(raw=control().replace(b'Version: 1.0\n',b'')); self.rejects_before_stage()
    def test_duplicate_field_case_insensitive(self):
        self.add(raw=control(extra=b'pAcKaGe: org.other\n')); self.rejects_before_stage()
    def test_reserved_field(self):
        self.add(raw=control(extra=b'SHA256: forged\n')); self.rejects_before_stage()
    def test_multiple_stanzas(self):
        self.add(raw=control()+b'\n'+control()); self.rejects_before_stage()
    def test_orphan_continuation(self):
        self.add(raw=b' orphan\n'+control()); self.rejects_before_stage()
    def test_multiline_identity(self):
        self.add(raw=control().replace(b'Version: 1.0\n', b'Version: 1.0\n x\n')); self.rejects_before_stage()
    def test_invalid_version(self):
        self.add(raw=control(version='a/b')); self.rejects_before_stage()
    def test_invalid_package_name(self):
        self.add(raw=control(package='BAD/pkg')); self.rejects_before_stage()
    def test_invalid_architecture_name(self):
        self.add(raw=control(arch='bad/arch')); self.rejects_before_stage()
    def test_identity_control_character(self):
        self.add(raw=control(package='org.test\x01')); self.rejects_before_stage()

class ArchiveTests(Fixture):
    pass
for codec in ('plain','gz','bz2','xz','lzma','zst'):
    def test(self, codec=codec):
        raw=control(extra='Name: 中文余\n'.encode()); p=self.add(codec=codec,raw=raw)
        self.assertEqual(B.control_from_deb(p),raw)
    setattr(ArchiveTests,'test_control_compression_'+codec,test)

class ArchiveRejectionTests(Fixture):
    def test_missing_control_tar(self):
        self.add(payload=ar_bytes([('debian-binary',b'2.0\n'),('data.tar',tar_bytes([]))])); self.rejects_before_stage()
    def test_missing_control_file(self):
        self.add(payload=deb(members=[('postinst',b'exit 0\n',tarfile.REGTYPE,'')])); self.rejects_before_stage()
    def test_duplicate_control_file(self):
        self.add(payload=deb(members=[('control',control(),tarfile.REGTYPE,''),('./control',control(),tarfile.REGTYPE,'')])); self.rejects_before_stage()
    def test_symlink_control_file(self):
        self.add(payload=deb(members=[('control',b'',tarfile.SYMTYPE,'/etc/passwd')])); self.rejects_before_stage()
    def test_hardlink_control_file(self):
        self.add(payload=deb(members=[('control',b'',tarfile.LNKTYPE,'other')])); self.rejects_before_stage()
    def test_tar_traversal_control_missing(self):
        self.add(payload=deb(members=[('../control',control(),tarfile.REGTYPE,'')])); self.rejects_before_stage()
    def test_bad_magic(self):
        self.add(payload=b'not an archive'); self.rejects_before_stage()
    def test_truncated_ar(self):
        self.add(payload=deb()[:100]); self.rejects_before_stage()
    def test_unsupported_compression(self):
        self.add(payload=ar_bytes([('debian-binary',b'2.0\n'),('control.tar.foo',b'xx')])); self.rejects_before_stage()
    def test_control_decompression_bound(self):
        self.add(raw=control(extra=b'Name: '+b'x'*100000+b'\n'))
        with mock.patch.object(B,'LIMIT',16384): self.rejects_before_stage()
    def test_never_extracts_or_executes_tar(self):
        marker=self.root/'EXECUTED'
        script=f'#!/bin/sh\ntouch {marker}\n'.encode()
        self.add(payload=deb(members=[('./control',control(),tarfile.REGTYPE,''),('postinst',script,tarfile.REGTYPE,''),('../escape',b'oops',tarfile.REGTYPE,''),('/abs-escape',b'oops',tarfile.REGTYPE,'')]))
        real_run=B.subprocess.run; real_check=B.subprocess.check_output; calls=[]
        def checked_run(args,*a,**kw):
            calls.append(list(args)); self.assertIn(args[0],('dpkg','zstd')); self.assertNotIn('--install',args); self.assertFalse(kw.get('shell',False)); return real_run(args,*a,**kw)
        def checked_output(args,*a,**kw):
            calls.append(list(args)); self.assertEqual(args[0],'zstd'); return real_check(args,*a,**kw)
        with mock.patch.object(B.subprocess,'run',side_effect=checked_run),mock.patch.object(B.subprocess,'check_output',side_effect=checked_output): quiet_build(self.src,self.out)
        self.assertFalse(marker.exists()); self.assertFalse((self.root/'escape').exists()); self.assertGreater(len(calls),0)

class OrderingTests(Fixture):
    def test_epoch_revision_tilde(self):
        versions=['1.0~rc1','1.0','1.0-1','1.0-2','1.0-10','2:0.1~beta-1','2:0.1-1','2:0.1-2','1:999.9-99']
        got=B.select_latest([record(f'debs/{i}.deb',v) for i,v in enumerate(versions)])
        self.assertEqual([B.field_value(r['fields'],'version') for r in got],['2:0.1-2'])
    def test_architecture_separate(self):
        rs=[record('debs/a.deb','9','iphoneos-arm64'),record('debs/b.deb','2','iphoneos-arm64e'),record('debs/c.deb','1','iphoneos-arm64e')]
        got=B.select_latest(rs); self.assertEqual([(B.field_value(r['fields'],'architecture'),B.field_value(r['fields'],'version')) for r in got],[('iphoneos-arm64','9'),('iphoneos-arm64e','2')])
    def test_duplicate_latest_different_hash_refused(self):
        rs=[record('debs/a.deb',payload=b'a'),record('debs/b.deb',payload=b'b')]
        with self.assertRaises(ValueError): B.select_latest(rs)
    def test_duplicate_identical_hash_allowed(self):
        rs=[record('debs/b.deb',payload=b'a'),record('debs/a.deb',payload=b'a')]
        self.assertEqual(B.select_latest(rs)[0]['path'],'debs/a.deb')
    def test_duplicate_nonlatest_different_hash_refused(self):
        rs=[record('debs/a.deb','2',payload=b'a'),record('debs/b.deb','1',payload=b'b'),record('debs/c.deb','1',payload=b'c')]
        with self.assertRaises(ValueError,msg='ambiguous historical duplicate must not be hidden by newer record'): B.select_latest(rs)
    def test_debian_equivalent_duplicate_refused(self):
        rs=[record('debs/a.deb','1.0',payload=b'a'),record('debs/b.deb','1.0-0',payload=b'b')]
        self.assertEqual(subprocess.run(['dpkg','--compare-versions','1.0','eq','1.0-0']).returncode,0)
        with self.assertRaises(ValueError,msg='Debian-equivalent version identities with distinct bytes are ambiguous'): B.select_latest(rs)
    def test_case_invariant_field_names(self):
        a=record('debs/a.deb','1'); b=record('debs/b.deb','2')
        b['fields']=B.parse_control(control(version='2').replace(b'Package:',b'pAcKaGe:').replace(b'Architecture:',b'ARCHITECTURE:'))
        self.assertEqual(B.select_latest([b,a])[0]['path'],'debs/b.deb')

class PublicationTests(Fixture):
    def test_latest_only_source_unchanged_paths_hashes(self):
        self.add('old.deb',control(version='1')); self.add('latest.deb',control(version='2')); self.add('arm64e/other.deb',control(version='1',arch='iphoneos-arm64e'))
        before={p.relative_to(self.src).as_posix():sha(p.read_bytes()) for p in self.src.rglob('*.deb')}
        quiet_build(self.src,self.out)
        self.assertEqual(before,{p.relative_to(self.src).as_posix():sha(p.read_bytes()) for p in self.src.rglob('*.deb')})
        stanzas=[independent_fields(p) for p in (self.out/'Packages').read_bytes().split(b'\n\n') if p]
        actual={p.relative_to(self.out).as_posix() for p in self.out.rglob('*.deb')}
        self.assertEqual(actual,{'debs/latest.deb','debs/arm64e/other.deb'})
        self.assertEqual(len(stanzas),len(actual))
        for f in stanzas:
            name=f[b'filename'][0].decode().removeprefix('./'); self.assertIn(name,actual)
            raw=(self.out/name).read_bytes(); self.assertEqual(sha(raw),f[b'sha256'][0].decode()); self.assertEqual(len(raw),int(f[b'size'][0]))
            self.assertEqual(before[name],sha(raw))
        self.assertNotIn(b'\xef\xbf\xbd',(self.out/'Packages').read_bytes())
        self.assertTrue((self.out/'.nojekyll').exists())
    def test_all_compressed_indices_roundtrip_and_release(self):
        self.add(); quiet_build(self.src,self.out); raw=(self.out/'Packages').read_bytes()
        restorers={'.gz':gzip.decompress,'.bz2':bz2.decompress,'.xz':lzma.decompress,'.zst':lambda b:subprocess.check_output(['zstd','-q','-d','-c'],input=b)}
        for suffix,decode in restorers.items(): self.assertEqual(decode((self.out/('Packages'+suffix)).read_bytes()),raw)
        algo=None; checks=[]
        for line in (self.out/'Release').read_text().splitlines():
            if line in ('MD5Sum:','SHA1:','SHA256:','SHA512:'): algo={'MD5Sum:':'md5','SHA1:':'sha1','SHA256:':'sha256','SHA512:':'sha512'}[line]
            elif line.startswith(' '):
                digest,size,name=line.split(); contents=(self.out/name).read_bytes(); self.assertEqual(digest,hashlib.new(algo,contents).hexdigest()); self.assertEqual(int(size),len(contents)); checks.append((algo,name))
        self.assertEqual(len(checks),20); self.assertEqual(len(set(checks)),20)
    def test_deterministic_fresh_output_and_existing_output_refused(self):
        self.add(); second=self.root/'site2'; quiet_build(self.src,self.out); quiet_build(self.src,second)
        a={p.relative_to(self.out).as_posix():p.read_bytes() for p in self.out.rglob('*') if p.is_file()}
        b={p.relative_to(second).as_posix():p.read_bytes() for p in second.rglob('*') if p.is_file()}
        self.assertEqual(a,b)
        with self.assertRaises(ValueError): quiet_build(self.src,self.out)
        self.assertEqual(a,{p.relative_to(self.out).as_posix():p.read_bytes() for p in self.out.rglob('*') if p.is_file()})
    def test_old_broken_packages_is_irrelevant(self):
        self.add(); (self.src/'Packages').write_bytes(b'Name: broken\xff\xef\xbf\xbd\n'); (self.src/'Packages.gz').write_bytes(b'not gzip')
        quiet_build(self.src,self.out); self.assertNotIn(b'\xef\xbf\xbd',(self.out/'Packages').read_bytes()); (self.out/'Packages').read_bytes().decode('utf8','strict')
    def test_old_invalid_control_even_if_not_latest_fails_early(self):
        self.add('a.deb',control(version='1')+b'Name: \xff\n'); self.add('b.deb',control(version='2')); self.rejects_before_stage()
    def test_invalid_control_even_if_old_file_sorts_last_fails_early(self):
        self.add('z.deb',control(version='1')+b'Name: \xff\n'); self.add('a.deb',control(version='2')); self.rejects_before_stage()
    def test_size_cap_refuses(self):
        self.add(); real_stat=pathlib.Path.stat
        def large(p,*a,**kw):
            s=real_stat(p,*a,**kw)
            if p.name=='a.deb' and p.is_relative_to(self.out):
                vals=list(s); vals[6]=900000001; return os.stat_result(vals)
            return s
        with mock.patch.object(pathlib.Path,'stat',large):
            with self.assertRaisesRegex(ValueError,'size.*cap|cap.*exceeded|size safety',msg='oversize must abort build'): quiet_build(self.src,self.out)
        self.assertFalse((self.out/'build-report.json').exists())
    def test_invalid_filename_refused(self):
        self.add('bad name.deb')
        with self.assertRaises(ValueError): quiet_build(self.src,self.out)
    def test_empty_source_refused(self): self.rejects_before_stage()

class PathSafetyTests(Fixture):
    def test_symlink_deb_leaf_refused(self):
        outside=self.root/'outside.deb'; outside.write_bytes(deb()); (self.src/'debs/link.deb').symlink_to(outside); self.rejects_before_stage()
    def test_debs_root_symlink_escape_refused(self):
        (self.src/'debs').rmdir(); external=self.root/'external'; external.mkdir(); (external/'a.deb').write_bytes(deb()); (self.src/'debs').symlink_to(external,target_is_directory=True); self.rejects_before_stage()
    def test_symlink_parent_directory_not_silently_ignored(self):
        self.add(); external=self.root/'external'; external.mkdir(); (external/'unvalidated.deb').write_bytes(b'BROKEN')
        (self.src/'debs/hidden').symlink_to(external,target_is_directory=True)
        self.rejects_before_stage()
    def test_symlinked_release_refused(self):
        self.add(); (self.src/'Release').unlink(); outside=self.root/'outside-release'; outside.write_bytes(b'Origin: escaped\n'); (self.src/'Release').symlink_to(outside)
        self.rejects_before_stage()
    def test_symlinked_site_asset_refused(self):
        self.add(); (self.src/'index.html').unlink(); outside=self.root/'private.html'; outside.write_bytes(b'private data from outside source'); (self.src/'index.html').symlink_to(outside)
        self.rejects_before_stage()
    def test_dangling_output_symlink_refused(self):
        self.add(); target=self.root/'redirected-publish'; self.out.symlink_to(target,target_is_directory=True)
        with self.assertRaises(Exception): quiet_build(self.src,self.out)
        self.assertFalse(target.exists(),'publication escaped through dangling output symlink')
    def test_output_parent_symlink_refused(self):
        self.add(); outside=self.root/'external-out'; outside.mkdir(); alias=self.root/'alias'; alias.symlink_to(outside,target_is_directory=True)
        with self.assertRaises(Exception): quiet_build(self.src,alias/'site')
        self.assertFalse((outside/'site').exists())

class RealEvidenceTests(unittest.TestCase):
    def test_all_real_control_fields_byte_equal(self):
        paths=sorted(EVIDENCE.glob('*/control.raw')); self.assertEqual(len(paths),1336)
        count=affected=values=0
        for p in paths:
            raw=p.read_bytes(); info=json.loads((p.parent/'result.json').read_text())
            self.assertEqual(sha(raw),info['control']['sha256'],str(p))
            fields=B.parse_control(raw); generated=B.serialize(fields,info['path'],hashes(b'audit-fixture'))
            original=independent_fields(raw); restored=independent_fields(generated)
            self.assertEqual(original,{k:restored[k] for k in original},str(p))
            generated.decode('utf8','strict'); self.assertNotIn(b'\xef\xbf\xbd',generated)
            count+=1; affected+=int(info.get('affected_65',False)); values+=len(original)
        self.assertEqual(affected,65)
        MEASUREMENTS['real_controls']={'controls':count,'affected65':affected,'field_values_compared':values,'strict_utf8':True,'replacement_sequences':0}
    def test_all_real_control_archive_extractors(self):
        count=0; codecs={}
        with SafeTemp(prefix='real-archive-',dir=HERE) as tmp:
            target=pathlib.Path(tmp)/'audit.deb'
            for p in sorted(EVIDENCE.glob('*/control.raw')):
                archives=list(p.parent.glob('control.tar*')); self.assertEqual(len(archives),1)
                arc=archives[0]; packed=arc.read_bytes()
                target.write_bytes(ar_bytes([('debian-binary',b'2.0\n'),(arc.name,packed)]))
                self.assertEqual(B.control_from_deb(target),p.read_bytes(),str(p))
                codecs[arc.name]=codecs.get(arc.name,0)+1; count+=1
        self.assertEqual(count,1336); MEASUREMENTS['real_control_archives']={'controls':count,'codecs':codecs,'note':'synthetic ar envelope around original captured compressed control member'}
    def test_local_original_debs_read_only(self):
        paths=sorted(EVIDENCE.glob('*/original.deb')); self.assertGreaterEqual(len(paths),158)
        manifest={}; total=0
        for p in paths:
            raw=p.read_bytes(); before=hashes(raw); info=json.loads((p.parent/'result.json').read_text())
            self.assertEqual(len(raw),info['tree_size']); self.assertEqual(hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),info['tree_blob_sha1'])
            self.assertEqual(B.control_from_deb(p),(p.parent/'control.raw').read_bytes()); self.assertEqual(B.hash_file(p),before)
            self.assertEqual(sha(p.read_bytes()),before['sha256']); manifest[info['path']]=before['sha256']; total+=len(raw)
        MEASUREMENTS['local_original_debs']={'count':len(paths),'bytes':total,'all_git_blob_sha1_verified':True,'all_sha256_unchanged':True,'manifest':manifest}
    def test_real_latest_selection_independent_debian_oracle(self):
        records=[]; sizes={}; groups={}
        for p in sorted(EVIDENCE.glob('*/control.raw')):
            info=json.loads((p.parent/'result.json').read_text()); fields=B.parse_control(p.read_bytes()); f=independent_fields(p.read_bytes())
            r={'path':info['path'],'fields':fields,'hashes':hashes(p.read_bytes())}; r['hashes']['sha256']=info['tree_blob_sha1']; records.append(r); sizes[r['path']]=info['tree_size']
            key=(f[b'package'][0],f[b'architecture'][0]); groups.setdefault(key,[]).append((f[b'version'][0].decode(),r['path']))
        oracle={}
        for key,entries in groups.items():
            best=entries[0]; tied=[best[1]]
            for v,path in entries[1:]:
                rc=subprocess.run(['dpkg','--compare-versions',v,'gt',best[0]],capture_output=True).returncode
                self.assertIn(rc,(0,1))
                if rc==0: best=(v,path); tied=[path]
                elif subprocess.run(['dpkg','--compare-versions',v,'eq',best[0]],capture_output=True).returncode==0: tied.append(path)
            oracle[key]=sorted(tied)
        known_real_ties={
          (b'com.dao.ccborder',b'iphoneos-arm64'):[
            'debs/iphoneos-arm64/CCBorder16-1.2-iphoneos-arm64.deb',
            'debs/iphoneos-arm64/com.dao.ccborder_1.2_iphoneos-arm64.deb'],
          (b'com.dao.ccborder',b'iphoneos-arm64e'):[
            'debs/iphoneos-arm64e/CCBorder16-1.2-iphoneos-arm64e.deb',
            'debs/iphoneos-arm64e/com.dao.ccborder_1.2_iphoneos-arm64e.deb']}
        actual={}
        for r in chosen:
            key=(B.field_value(r['fields'],'package').encode(),B.field_value(r['fields'],'architecture').encode())
            actual.setdefault(key,[]).append((B.field_value(r['fields'],'version'),r['path']))
        paths_by_key={k:sorted(p for v,p in values) for k,values in actual.items()}
        total=sum(sizes[r['path']] for r in chosen)
        MEASUREMENTS['real_selection_actual']={'selected_records':len(chosen),'package_arch_groups':len(actual),'bytes':total,'known_duplicate_latest_groups':{f'{k[0].decode()}@{k[1].decode()}':v for k,v in paths_by_key.items() if len(v)>1}}
        self.assertEqual({k:sorted(v) for k,v in oracle.items()}, {k:sorted(v) for k,v in paths_by_key.items()})
        self.assertEqual({k:v for k,v in paths_by_key.items() if len(v)>1},known_real_ties,'only the two explicitly documented source tie pairs may survive')
        self.assertEqual(len(chosen),487)
        self.assertLess(total,900000000)
        MEASUREMENTS['real_selection']={'all_records':len(records),'selected':len(chosen),'bytes':total,'architectures':{a.decode():sum(1 for k in actual if k[1]==a) for a in sorted({k[1] for k in actual})},'oracle':'independent dpkg comparison, allows only exactly the two real captured tie pairs'}

class JSONResult(unittest.TextTestResult):
    def __init__(self,*a,**kw): super().__init__(*a,**kw); self.items=[]; self.started={}
    def startTest(self,test): self.started[test.id()]=time.monotonic(); super().startTest(test)
    def addSuccess(self,test): super().addSuccess(test); self._save(test,'pass','')
    def addFailure(self,test,err): super().addFailure(test,err); self._save(test,'fail',self._exc_info_to_string(err,test))
    def addError(self,test,err): super().addError(test,err); self._save(test,'error',self._exc_info_to_string(err,test))
    def addSkip(self,test,reason): super().addSkip(test,reason); self._save(test,'skip',reason)
    def _save(self,test,status,detail): self.items.append({'test':test.id(),'status':status,'seconds':round(time.monotonic()-self.started[test.id()],4),'detail':detail})

if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('--builder',default=str(HERE/'build_repo.pinned.py')); parser.add_argument('--results',default=str(HERE/'results.json')); parser.add_argument('--synthetic-only',action='store_true'); args=parser.parse_args()
    builder=pathlib.Path(args.builder).resolve(); tested=builder.read_bytes(); spec=importlib.util.spec_from_file_location('builder_under_test',builder); B=importlib.util.module_from_spec(spec); spec.loader.exec_module(B)
    suite=unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    if args.synthetic_only:
        suite=unittest.TestSuite(t for group in suite for t in group if not isinstance(t,RealEvidenceTests))
    started=time.time(); result=unittest.TextTestRunner(verbosity=2,resultclass=JSONResult).run(suite)
    current=ROOT/'candidate/scripts/build_repo.py'
    data={'builder':str(builder),'tested_sha256':sha(tested),'current_candidate_sha256':sha(current.read_bytes()),'candidate_changed':sha(current.read_bytes())!=sha(tested),'tests_run':result.testsRun,'passes':sum(t['status']=='pass' for t in result.items),'failures':len(result.failures),'errors':len(result.errors),'skips':len(result.skipped),'elapsed_seconds':round(time.time()-started,3),'tests':result.items,'measurements':MEASUREMENTS}
    pathlib.Path(args.results).write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n'); print(json.dumps({k:v for k,v in data.items() if k not in ('tests','measurements')},indent=2))
    sys.exit(not result.wasSuccessful())

class DecompressionBoundsWitnessTests(Fixture):
    def test_zstd_rejects_only_after_overlimit_tempfile_write(self):
        """Pin current behavior: compressed output is rejected, but after disk write."""
        self.add(codec='zst'); observed=[]
        def fake_zstd(args,**kw):
            stream=kw['stdout']; stream.write(b'x'*(B.LIMIT+1)); observed.append(stream.tell())
            return mock.Mock(returncode=0)
        with mock.patch.object(B,'LIMIT',1024),mock.patch.object(B.subprocess,'run',side_effect=fake_zstd):
            with self.assertRaisesRegex(ValueError,'Decompressed control exceeds bound'):
                B.control_from_deb(self.src/'debs/a.deb')
        self.assertEqual(observed,[1025])
        MEASUREMENTS['zstd_decompression_bound_witness']={'configured_limit':1024,'bytes_written_to_tempfile_before_rejection':observed[0],'issue':'limit is enforced only after zstd finishes writing; use bounded streaming or an OS file-size cap'}
