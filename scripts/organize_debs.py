#!/usr/bin/env python3
"""Archive direct debs/ uploads by control Architecture; never rewrite package bytes."""
import argparse,hashlib,json,os,pathlib,re,shutil,stat,subprocess,tempfile
import build_repo as B
ARCHES={'iphoneos-arm64','iphoneos-arm64e'}

def no_links(path):
    path=pathlib.Path(path).absolute()
    if any(p.is_symlink() for p in [path,*path.parents]):raise ValueError('Symlink in archive path')

def fingerprint(path):
    if path.is_symlink() or not path.is_file():raise ValueError('Expected regular DEB')
    size=path.stat().st_size;h=hashlib.sha256();git=hashlib.sha1(b'blob '+str(size).encode()+b'\0');count=0
    with path.open('rb') as f:
        while chunk:=f.read(1024*1024):h.update(chunk);git.update(chunk);count+=len(chunk)
    if count!=size:raise ValueError('Input changed while hashing')
    return {'size':size,'sha256':h.hexdigest(),'blob_sha1':git.hexdigest(),'mode':stat.S_IMODE(path.stat().st_mode)}

def plan_archive(source):
    source=pathlib.Path(source).absolute();no_links(source);root=source/'debs';no_links(root)
    if not root.is_dir():raise ValueError('Missing debs directory')
    entries=[];planned={}
    for src in sorted(root.iterdir()):
        if src.suffix.lower()!='.deb':continue
        no_links(src)
        if not src.is_file():raise ValueError('Nonregular incoming DEB')
        fields=B.parse_control(B.control_from_deb(src));arch=B.field_value(fields,'architecture');version=B.field_value(fields,'version')
        if arch not in ARCHES:raise ValueError('Unsupported incoming Architecture: '+arch)
        if subprocess.run(['dpkg','--validate-version',version],capture_output=True).returncode:raise ValueError('Invalid Debian version')
        name=src.name
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+~:-]*\.deb',name,re.ASCII):
            name=f"{B.field_value(fields,'package')}_{version}_{arch}.deb"
        dest=root/arch/name;no_links(dest)
        if dest.parent.exists() and not dest.parent.is_dir():raise ValueError('Destination directory is not a directory')
        sig=fingerprint(src);target=dest.relative_to(source).as_posix()
        if target in planned:
            existing=planned[target]
            if existing!=sig:raise ValueError('Ambiguous incoming batch maps different packages to one destination: '+target)
        elif dest.exists():existing=fingerprint(dest)
        else:existing=None
        action='move' if existing is None else 'deduplicate' if existing==sig else 'replace'
        item={'source':src.relative_to(source).as_posix(),'destination':target,'action':action,**sig}
        if action=='replace':item['previous']=existing
        entries.append(item);planned[target]=sig
    return {'schema':1,'scope':'direct debs/ uploads only','entries':entries}

def apply_archive(source,plan):
    source=pathlib.Path(source).absolute()
    if plan!=plan_archive(source):raise ValueError('Archive plan or input changed')
    applied=[];created_dirs=[]
    # Backups are outside the source/DEB tree: never staged or published.
    with tempfile.TemporaryDirectory(prefix='deb-replace-') as temporary:
        try:
            for index,item in enumerate(plan['entries']):
                src=source/item['source'];dest=source/item['destination']
                if not dest.parent.exists():dest.parent.mkdir();created_dirs.append(dest.parent)
                no_links(src);no_links(dest)
                sig={k:item[k] for k in ['size','sha256','blob_sha1','mode']}
                if fingerprint(src)!=sig:raise ValueError('Incoming DEB changed before archive')
                if item['action']=='move':
                    # Still refuse a newly appeared destination rather than overwrite it.
                    os.link(src,dest,follow_symlinks=False)
                    applied.append((src,dest,'move',None,None,sig,None))
                    if fingerprint(dest)!=sig:raise ValueError('Moved DEB bytes or mode changed')
                    src.unlink()
                elif item['action']=='replace':
                    previous=item['previous'];backup=pathlib.Path(temporary)/(str(index)+'.old');newbackup=pathlib.Path(temporary)/(str(index)+'.new')
                    if fingerprint(dest)!=previous:raise ValueError('Replacement destination changed')
                    if fingerprint(src)!=sig:raise ValueError('Replacement input changed')
                    shutil.copyfile(dest,backup,follow_symlinks=False);backup.chmod(previous['mode'])
                    shutil.copyfile(src,newbackup,follow_symlinks=False);newbackup.chmod(sig['mode'])
                    if fingerprint(backup)!=previous or fingerprint(newbackup)!=sig:raise ValueError('Replacement backup differs')
                    # Same-filesystem rename replaces only the declared existing target.
                    # The final Git push remains non-force, so a remote concurrent upload wins.
                    applied.append((src,dest,'replace',backup,newbackup,sig,previous))
                    os.replace(src,dest)
                    if fingerprint(dest)!=sig:raise ValueError('Replaced DEB bytes or mode changed')
                elif item['action']=='deduplicate':
                    if fingerprint(dest)!=sig:raise ValueError('Existing identical package changed')
                    applied.append((src,dest,'deduplicate',None,None,sig,None));src.unlink()
                else:raise ValueError('Unknown archive action')
            for item in plan['entries']:
                if (source/item['source']).exists():raise ValueError('Incoming copy remains')
                if fingerprint(source/item['destination'])!={k:item[k] for k in ['size','sha256','blob_sha1','mode']}:raise ValueError('Final package differs')
        except Exception:
            # Best-effort rollback on local failure; failed jobs never push/publish.
            for src,dest,action,backup,newbackup,sig,previous in reversed(applied):
                if action=='replace':
                    if not src.exists() and newbackup is not None and newbackup.exists():
                        shutil.copyfile(newbackup,src,follow_symlinks=False);src.chmod(sig['mode'])
                    if backup is not None and backup.exists():
                        shutil.copyfile(backup,dest,follow_symlinks=False);dest.chmod(previous['mode'])
                elif not src.exists() and dest.exists():os.link(dest,src,follow_symlinks=False)
                if action=='move' and dest.exists():dest.unlink()
            for directory in reversed(created_dirs):
                if directory.exists() and not any(directory.iterdir()):directory.rmdir()
            raise
    return plan

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--source',default='.');ap.add_argument('--report',required=True);ap.add_argument('--apply',action='store_true');a=ap.parse_args()
    report=pathlib.Path(a.report).absolute();no_links(report)
    if report.is_relative_to(pathlib.Path(a.source).absolute()/'debs'):raise ValueError('Report must be outside the DEB tree')
    plan=plan_archive(a.source)
    if a.apply:apply_archive(a.source,plan)
    report.write_text(json.dumps(plan,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
    print(json.dumps({'incoming':len(plan['entries']),'moves':sum(i['action']=='move' for i in plan['entries']),'identical_upload_copies':sum(i['action']=='deduplicate' for i in plan['entries']),'applied':a.apply}))
