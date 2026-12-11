#!/usr/bin/env python3
"""Commit only already-validated incoming archive moves; refuse stale HEAD/push races."""
import argparse,json,os,pathlib,subprocess
import organize_debs as O

def git(root,*args,check=True):
    return subprocess.run(['git','--literal-pathspecs','-C',str(root),*args],check=check,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
def text(root,*args):return git(root,*args).stdout.decode().strip()
def tracked(root):
    result={}
    for entry in git(root,'ls-files','--stage','-z').stdout.split(b'\0'):
        if not entry:continue
        info,name=entry.split(b'\t',1);mode,sha,stage=info.split()
        if stage!=b'0':raise ValueError('Unmerged index')
        result[os.fsdecode(name)]=(mode.decode(),sha.decode())
    return result

def commit_archive(root,report,expected_head,remote='origin',branch='mina'):
    root=pathlib.Path(root).absolute();O.no_links(root)
    if branch!='mina' or remote!='origin':raise ValueError('Only the existing mina/origin publish target is allowed')
    if not expected_head or text(root,'rev-parse','HEAD')!=expected_head:raise ValueError('Checkout HEAD differs from triggering commit')
    latest=text(root,'ls-remote','--exit-code',remote,'refs/heads/'+branch).split()
    if not latest or latest[0]!=expected_head:raise ValueError('Branch advanced; wait for the new upload run, never overwrite it')
    if git(root,'diff','--cached','--quiet',check=False).returncode:raise ValueError('Unexpected prestaged changes')
    entries=report.get('entries')
    if report.get('schema')!=1 or not isinstance(entries,list):raise ValueError('Invalid archive report')
    before=tracked(root);expected=dict(before);sources=set();destinations=set();changed_targets=set()
    for item in entries:
        src=pathlib.PurePosixPath(item['source']);dest=pathlib.PurePosixPath(item['destination'])
        if len(src.parts)!=2 or src.parts[0]!='debs' or src.suffix.lower()!='.deb' or src.name in ('.','..'):raise ValueError('Report source outside incoming directory')
        if len(dest.parts)!=3 or dest.parts[0]!='debs' or dest.parts[1] not in O.ARCHES or dest.suffix!='.deb' or dest.name in ('.','..'):raise ValueError('Report destination outside architecture directory')
        if item['action'] not in ['move','deduplicate','replace'] or str(src) in sources:raise ValueError('Invalid duplicate source or action')
        O.no_links(root/src);O.no_links(root/dest)
        if (root/src).exists():raise ValueError('Source not archived')
        signature=O.fingerprint(root/dest)
        if signature!={k:item[k] for k in ['size','sha256','blob_sha1','mode']}:raise ValueError('Archived bytes differ from input report')
        mode='100755' if item['mode']&0o111 else '100644';identity=(mode,item['blob_sha1'])
        if before.get(str(src))!=identity:raise ValueError('Original tracked input differs from archive report')
        target=str(dest);prior=expected.get(target)
        if item['action']=='replace':
            previous=item.get('previous')
            if not isinstance(previous,dict) or target in destinations:raise ValueError('Invalid or repeated replacement target')
            if not isinstance(previous.get('mode'),int) or not isinstance(previous.get('blob_sha1'),str):raise ValueError('Malformed previous identity')
            old_mode='100755' if previous['mode']&0o111 else '100644'
            if before.get(target)!=(old_mode,previous['blob_sha1']):raise ValueError('Tracked previous package differs from replacement receipt')
            if previous['blob_sha1']==identity[1] and old_mode==mode:raise ValueError('Identical target must use deduplicate action')
            expected[target]=identity;changed_targets.add(target)
        elif item['action']=='move':
            if prior is not None:raise ValueError('Move target already tracked; use deduplicate or replace')
            expected[target]=identity
        else:
            if prior!=identity:raise ValueError('Deduplication target is not identical in the tracked tree')
        expected.pop(str(src));sources.add(str(src));destinations.add(target)
    changed={os.fsdecode(p) for p in git(root,'diff','--name-only','-z').stdout.split(b'\0') if p}
    if changed!=sources|changed_targets:raise ValueError('Unexpected tracked working-tree changes')
    if not entries:return {'changed':False,'commit':expected_head,'archived_inputs':0}
    git(root,'add','--',*sorted(sources|destinations))
    if tracked(root)!=expected:raise ValueError('Index contains changes outside exact validated archive actions')
    git(root,'-c','user.name=github-actions[bot]','-c','user.email=41898282+github-actions[bot]@users.noreply.github.com','commit','-m','chore: archive incoming DEBs by control Architecture')
    sha=text(root,'rev-parse','HEAD')
    # Non-force push is the final concurrency check; a concurrent upload wins safely.
    git(root,'push',remote,'HEAD:refs/heads/'+branch)
    after=text(root,'ls-remote','--exit-code',remote,'refs/heads/'+branch).split()
    if not after or after[0]!=sha:raise ValueError('Branch advanced after archive push; do not deploy a stale site')
    return {'changed':True,'commit':sha,'parent':expected_head,'archived_inputs':len(entries),'replacements':sum(i['action']=='replace' for i in entries),'all_other_index_entries_unchanged':True}

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--source',default='.');ap.add_argument('--report',required=True);ap.add_argument('--expected-head',required=True);a=ap.parse_args()
    result=commit_archive(a.source,json.loads(pathlib.Path(a.report).read_text()),a.expected_head)
    print(json.dumps(result))
