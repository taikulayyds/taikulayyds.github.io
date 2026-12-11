#!/usr/bin/env python3
"""Verify actual staged DEB bytes and compressed index/Release checksums."""
import bz2,gzip,hashlib,importlib.util,json,lzma,pathlib,subprocess,sys
HERE=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('gate',HERE/'packages_index_gate.py')
g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)

def verify(root):
    root=pathlib.Path(root).resolve();raw=(root/'Packages').read_bytes();report=g.validate(raw)
    indexed=set()
    for fields in g.parse_packages(raw):
        v={f[0]:b'\n'.join(f[1]) for f in fields};name=v['filename'].decode('utf8').removeprefix('./');p=root/name
        if not p.resolve().is_relative_to(root) or p.is_symlink() or not p.is_file():raise ValueError('Unsafe or missing file')
        if name in indexed:raise ValueError('Duplicate Filename')
        indexed.add(name);data=p.read_bytes()
        if len(data)!=int(v['size']):raise ValueError('DEB Size mismatch')
        for field,algo in [('md5sum','md5'),('sha1','sha1'),('sha256','sha256'),('sha512','sha512')]:
            if field in v and hashlib.new(algo,data).hexdigest()!=v[field].decode('ascii'):raise ValueError('DEB checksum mismatch')
    actual={p.relative_to(root).as_posix() for p in (root/'debs').rglob('*.deb')}
    if actual!=indexed:raise ValueError('Published DEB/index file set differs')
    for suffix,decode in [('gz',gzip.decompress),('bz2',bz2.decompress),('xz',lzma.decompress),('zst',lambda x:subprocess.check_output(['zstd','-q','-d','-c'],input=x))]:
        if decode((root/('Packages.'+suffix)).read_bytes())!=raw:raise ValueError('Compressed index differs')
    algo=None;checks=set()
    for line in (root/'Release').read_text().splitlines():
        if line in ['MD5Sum:','SHA1:','SHA256:','SHA512:']:algo={'MD5Sum:':'md5','SHA1:':'sha1','SHA256:':'sha256','SHA512:':'sha512'}[line]
        elif line.startswith(' ') and algo:
            digest,size,name=line.split();p=root/name
            if name not in ['Packages','Packages.gz','Packages.bz2','Packages.xz','Packages.zst']:raise ValueError('Unexpected Release path')
            data=p.read_bytes()
            if len(data)!=int(size) or hashlib.new(algo,data).hexdigest()!=digest:raise ValueError('Release checksum mismatch')
            checks.add((algo,name))
    if len(checks)!=20:raise ValueError('Missing Release checksums')
    if b'\xef\xbf\xbd' in raw:raise ValueError('Replacement characters introduced')
    report.update({'debs_verified':len(indexed),'compressed_variants':4,'release_checksums':20})
    return report
if __name__=='__main__':print(json.dumps(verify(sys.argv[1]),ensure_ascii=False))
