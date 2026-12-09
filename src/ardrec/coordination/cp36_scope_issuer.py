"""CP36 documentary scope producer using existing encrypted logical-role keys.

No grants, network activation, A5 reservation, or authority mutation. Issue just
in time, from a trusted committed product context; no signing during install.
C7/C12 remain the native verifiers. A signed scope is not a runtime capability.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import fcntl
from getpass import getpass
import os
from pathlib import Path
import re
import stat
import subprocess

from ardrec.coordination import cp36_session as cp
from ardrec.coordination import d05c_scope_contract as c
from ardrec.coordination import d05c_revocation_chain as chain
from ardrec.coordination import r146_independent_install as crypto
from ardrec.coordination import native_dev_event_journal as journal
from ardrec.coordination.native_dev_query import private_dir, read_private, identity

SCHEMA='ardrec-cp36-issued-documentary-scope-v1'
TRUST_PIN='adbe4933c74d1578e9a57e65a6cbf8df2e6a3368d4b90d563f4918a84b36a331'
RECEIPT_PIN='a516f6a2548f6f36bd13b1bbba3e06c3dd121c9af41fc4c3e45bb7726eae6531'
CUSTODY='CII-DEV-0081-CUSTODY-vvjj627l'
ROLE_IDS={'approval':'cp36-approval-c4787c71014273420a897d4b',
          'revocation':'cp36-revocation-07d2843e4159da9568095453'}
ROLES=('approval','revocation')


def need(ok, code):
    if not ok: raise ValueError('CP36_ISSUER_'+code)


def utc(dt):
    return crypto.current(dt).replace(microsecond=0)


def stamp(dt): return utc(dt).strftime('%Y-%m-%dT%H:%M:%SZ')


def now_utc(): return datetime.now(timezone.utc)


def envelope(statement, domain, signer, signature):
    result={'statement':statement,'signer_key_id':signer['key_id'],
            'signature_b64':base64.b64encode(signature).decode('ascii')}
    need(crypto.signed(result,signer,(c.SCHEMA+'-'+domain+'\0').encode('ascii'))==statement,'SIGNATURE_READBACK')
    return crypto.canonical(result)


class EncryptedSigner:
    """Only explicit signing reads the encrypted PEM. No plaintext key output.

    The passphrase is passed over an anonymous descriptor, never command line,
    environment, disk, logs or JSON. Python cannot guarantee memory zeroization.
    """
    def __init__(self,key_root,trust,secret):
        self.root=private_dir(Path(key_root)); self.trust=trust
        need(type(secret) is bytes and 0<len(secret)<=512 and b'\n' not in secret and b'\r' not in secret and b'\0' not in secret,'PASSPHRASE_FORMAT')
        self.secret=secret

    def close(self): self.secret=None

    def __call__(self,role,domain,statement):
        need((role,domain) in {('approval','approval'),('approval','scope'),('revocation','revocation')} and self.secret is not None,'SIGN_ROLE')
        key=self.root/(role+'.pem'); fd=None; msg=None; r=None; w=None
        try:
            fd=os.open(key,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
            s=os.fstat(fd)
            need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=8192 and identity(s)==identity(key.lstat()),'KEY_METADATA')
            need(os.pread(fd,len(b'-----BEGIN ENCRYPTED PRIVATE KEY-----\n'),0)==b'-----BEGIN ENCRYPTED PRIVATE KEY-----\n','KEY_NOT_ENCRYPTED')
            msg=os.memfd_create('ardrec-c7-message',os.MFD_CLOEXEC)
            raw=(c.SCHEMA+'-'+domain+'\0').encode('ascii')+crypto.canonical(statement)
            with os.fdopen(os.dup(msg),'wb') as f: f.write(raw); f.flush()
            os.lseek(msg,0,os.SEEK_SET)
            r,w=os.pipe2(os.O_CLOEXEC)
            with os.fdopen(w,'wb') as f:
                w=None; f.write(self.secret+b'\n'); f.flush()
            result=subprocess.run(['/usr/bin/openssl','pkeyutl','-sign','-rawin','-inkey',f'/proc/self/fd/{fd}',
                '-passin',f'fd:{r}','-in',f'/proc/self/fd/{msg}'],pass_fds=(fd,msg,r),stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20,check=False)
            need(result.returncode==0 and len(result.stdout)==64 and identity(s)==identity(os.fstat(fd))==identity(key.lstat()),'SIGNING_FAILED_OR_KEY_CHANGED')
            return envelope(statement,domain,self.trust[role+'_signer'],result.stdout)
        finally:
            for x in (fd,msg,r,w):
                if x is not None: os.close(x)


def production_custody(base):
    """Reuse 0081 public identity pins; no key bytes read for context loading."""
    root=private_dir(Path(base)/'increments'/CUSTODY); keys=private_dir(root/'keys')
    receipt_raw=read_private(root/'custody-receipt.json',65536)
    trust_raw=read_private(keys/'trust.json',8192)
    need(crypto.sha(receipt_raw)==RECEIPT_PIN and crypto.sha(trust_raw)==TRUST_PIN,'CUSTODY_PIN')
    receipt=crypto.parse(receipt_raw); trust=crypto.parse(trust_raw,8192)
    need(receipt['status']=='ENCRYPTED_CUSTODY_POSSESSION_VERIFIED_NOT_AUTHORITY' and receipt['run_rc']==0 and
         receipt['trust_raw_sha256']==TRUST_PIN and receipt['private_keys_encrypted'] is True and receipt['distinct_logical_keys_verified'] is True and
         receipt['operational_authority'] is False and receipt['dispatch_allowed'] is False and receipt['binding']['operator_uid']==os.geteuid() and
         receipt['binding']['contract_sha256']==cp.SCOPE,'CUSTODY_BINDING')
    need(set(trust)=={'schema','approval_signer','revocation_signer'} and trust['schema']==c.SCHEMA+'-trust','TRUST_SCHEMA')
    for role in ROLES:
        need(trust[role+'_signer']['key_id']==ROLE_IDS[role],'ROLE_ID')
        raw=read_private(keys/(role+'-possession.json'),16384)
        need(crypto.sha(raw)==receipt['possession_raw_sha256'][role],'POSSESSION_PIN')
        claim=crypto.signed(crypto.parse(raw,16384),trust[role+'_signer'],b'ardrec-cp36-custody-possession-v1\0')
        need(claim['role']==role and claim['binding']==receipt['binding'] and claim['trust_raw_sha256']==TRUST_PIN and
             claim['decision']=='KEY_POSSESSION_ONLY' and claim['operational_authority'] is False and claim['dispatch_allowed'] is False,'POSSESSION_BINDING')
    need(c._public_key(trust['approval_signer'])!=c._public_key(trust['revocation_signer']),'ROLE_SEPARATION')
    return keys,trust_raw


def committed_context(repo, operator_id):
    """Bind actual clean signed commit, not a dirty worktree or supplied SHA."""
    def git(*args):
        return subprocess.check_output(['git','-C',str(repo),*args],stderr=subprocess.DEVNULL,timeout=15,text=True).strip()
    import pwd
    need(os.geteuid()!=0 and operator_id==pwd.getpwuid(os.geteuid()).pw_name and
         Path(__file__).resolve()==Path(repo).resolve()/'src/ardrec/coordination/cp36_scope_issuer.py' and
         not git('status','--porcelain'),'CLEAN_SIGNED_CONTEXT_REQUIRED')
    head=git('rev-parse','HEAD'); tree=git('rev-parse','HEAD^{tree}')
    subprocess.run(['git','-C',str(repo),'verify-commit',head],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
    need(git('show','-s','--format=%G?%n%GF',head).splitlines()==['G','SHA256:YCFUL5g9K7Rl4NXqZRd7H0L5mqt1N6U0Roi+il2FdiI'],'COMMIT_SIGNER')
    return {'head':head,'tree':tree,'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'operator_id':operator_id}


def live_issuer(*,repo,base,genesis_root,genesis_pin,head_pin,operator_id):
    """Explicit operator interaction for C7/C12 documents, not A3 approval.

    Must be called by the future runtime owner holding the CP36 session lock.
    No credential is prompted before all existing local identities match.
    """
    from ardrec.coordination.cp36_genesis_readback import readback
    need(Path(base)==cp.BASE and Path(repo)==cp.BASE.parent.parent/'ardrec','PRODUCT_PATH')
    _,gate,result=readback(genesis_root,genesis_pin,head_pin)
    root=Path(base)/'increments'/'CII-DEV-0071-D05-C7-SCOPE-CONTRACT-20261209T130531916725Z-yfy9xh04'
    contract,raw_pin=cp.sealed_entry(root,'scope-contract.json',cp.SCOPE)
    need(raw_pin==result['source_pins']['scope_raw'] and gate['dispatch_allowed'] is False,'CONTRACT_GENESIS')
    keys,trust_raw=production_custody(base)
    host=committed_context(repo,operator_id)
    # Refuse noninteractive fallback rather than reading a phrase from a pipe.
    with open('/dev/tty','r+') as tty:
        need(tty.isatty(),'OPERATOR_TTY_REQUIRED')
        secret=getpass('Frase de custodia 0081 (solo terminal local): ',stream=tty).encode('utf-8')
    signer=EncryptedSigner(keys,crypto.parse(trust_raw),secret)
    del secret
    return ScopeIssuer(contract,cp.SCOPE,trust_raw,TRUST_PIN,host,signer)


class ScopeIssuer:
    """Native C7 issue + C12 append-only revocation snapshots.

    The external caller retains returned chain heads. The local journal cannot
    independently prove freshness, trusted time or authority. No grant method.
    A scope directory is single use; partial issuance is retained, not retried.
    """
    def __init__(self,contract,contract_pin,trust_raw,trust_pin,host,sign,*,clock=now_utc):
        need(c.sealed(contract)['sha256']==c.pin(contract_pin) and contract['schema']==c.SCHEMA and
             contract['scope']==c.SCOPE and contract['operational_authority'] is False and contract['dispatch_allowed'] is False and
             type(contract['granted_observations']) is int and contract['granted_observations']==0,'CONTRACT')
        need(type(contract['max_window_seconds']) is int and 5<=contract['max_window_seconds']<=600 and type(contract['max_revocation_age_seconds']) is int and 1<=contract['max_revocation_age_seconds']<=30,'WINDOW')
        need(crypto.sha(trust_raw)==c.pin(trust_pin),'TRUST_PIN')
        trust=crypto.parse(trust_raw,8192)
        need(set(trust)=={'schema','approval_signer','revocation_signer'} and trust['schema']==c.SCHEMA+'-trust' and
             trust['approval_signer']['key_id']!=trust['revocation_signer']['key_id'] and c._public_key(trust['approval_signer'])!=c._public_key(trust['revocation_signer']),'TRUST_ROLES')
        need(set(host)=={'head','tree','boot_id','operator_id'} and all(type(host[k]) is str and crypto.HEX40.fullmatch(host[k]) for k in ('head','tree')) and
             re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',host['boot_id']) and re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',host['operator_id']),'HOST')
        self.contract=contract;self.contract_pin=contract_pin;self.trust_raw=trust_raw;self.trust_pin=trust_pin;self.host=dict(host);self.sign=sign;self.clock=clock
        self.context={'contract_sha256':contract_pin,**host,'trust_raw_sha256':trust_pin,'custody_mode':'SINGLE_HUMAN_OPERATOR','human_independence_claimed':False}

    def close(self):
        if isinstance(self.sign,EncryptedSigner): self.sign.close()

    def __enter__(self): return self
    def __exit__(self,*_): self.close()

    def _case(self,protocol):
        need(protocol in c.PROTOCOLS,'PROTOCOL')
        rows=[r for r in self.contract['services'] if r['protocol']==protocol]
        need(len(rows)==1,'CASE');return rows[0]

    def _sign(self,role,domain,claim):
        raw=self.sign(role,domain,claim)
        trust=crypto.parse(self.trust_raw,8192)
        need(crypto.signed(crypto.parse(raw,16384),trust[role+'_signer'],(c.SCHEMA+'-'+domain+'\0').encode('ascii'))==claim,'SIGNED_CLAIM')
        return raw

    def approval(self):
        return self._sign('approval','approval',{'schema':c.SCHEMA+'-approval',**self.context,'decision':'REVIEWED_SCOPE_ONLY'})

    def _arguments(self,protocol,approval,scope,rev,now):
        out={'contract':self.contract,'expected_contract_pin':self.contract_pin,'protocol':protocol,'now':now,**self.host}
        for k,raw in [('trust',self.trust_raw),('approval',approval),('scope',scope),('revocation',rev)]:
            out[k+'_raw']=raw;out[k+'_pin']=crypto.sha(raw)
        return out

    def _rev(self,scope_raw,*,revoked=False):
        scope=crypto.parse(scope_raw,16384)['statement']; now=utc(self.clock()); end=crypto.instant(scope['valid_until'])
        expires=min(end,now+timedelta(seconds=self.contract['max_revocation_age_seconds']))
        need(crypto.instant(scope['valid_from'])<=now<expires and (end-now).total_seconds()>=5,'SCOPE_EXPIRED')
        return self._sign('revocation','revocation',{'schema':c.SCHEMA+'-revocation',**self.context,
                'scope_raw_sha256':crypto.sha(scope_raw),'revoked':revoked,'issued_at':stamp(now),'valid_until':stamp(expires)})

    def issue(self,root,protocol,approval):
        """Create a fresh signed scope and initial C12 entry atomically per file."""
        case=self._case(protocol);root=Path(root);private_dir(root.parent)
        trust=crypto.parse(self.trust_raw,8192)
        need(c._signed_doc(approval,crypto.sha(approval),trust['approval_signer'],'approval')=={'schema':c.SCHEMA+'-approval',**self.context,'decision':'REVIEWED_SCOPE_ONLY'},'APPROVAL_CONTEXT')
        root.mkdir(mode=0o700)  # never adopt/retry a partial directory
        pfd=journal._directory(root.parent)
        try: os.fsync(pfd)
        finally: os.close(pfd)
        fd=journal._directory(root)
        try:
            journal._atomic(fd,'approval.json',approval,replace=False)
            start=utc(self.clock());end=start+timedelta(seconds=self.contract['max_window_seconds'])
            scope=self._sign('approval','scope',{'schema':c.SCHEMA+'-scope',**self.context,'approval_raw_sha256':crypto.sha(approval),
                'case':case,'scope':dict(c.SCOPE),'valid_from':stamp(start),'valid_until':stamp(end)})
            journal._atomic(fd,'scope.json',scope,replace=False)
            rev=self._rev(scope);g=chain.genesis(self.contract_pin,self.trust_pin,crypto.sha(scope));head=chain.link(g,1,rev)
            when=self.clock()
            report={**chain.verify(entries=[rev],previous_count=0,previous_head=g,expected_head=head,
                signed_args=self._arguments(protocol,approval,scope,rev,when)), 'evaluated_utc':when.isoformat()}
            journal._atomic(fd,'revocations-0001.json',journal.canonical({'schema':SCHEMA,'protocol':protocol,'head':head,'entries':[rev.decode('ascii')],'receipt':report}),replace=False)
            return report
        finally: os.close(fd)

    def _load(self,root,protocol,expected_head):
        root=private_dir(Path(root));c.pin(expected_head);self._case(protocol)
        approval=read_private(root/'approval.json',16384);scope=read_private(root/'scope.json',16384)
        names=sorted(x.name for x in root.iterdir() if x.name.startswith('revocations-'))
        need(1<=len(names)<=chain.MAX_ENTRIES and names==[f'revocations-{i:04d}.json' for i in range(1,len(names)+1)],'CHAIN_INVENTORY')
        g=chain.genesis(self.contract_pin,self.trust_pin,crypto.sha(scope));previous=g;entries=[]
        for i,name in enumerate(names,1):
            row=journal.parse(read_private(root/name,journal.LIMIT))
            need(set(row)=={'schema','protocol','head','entries','receipt'} and row['schema']==SCHEMA and row['protocol']==protocol and len(row['entries'])==i and row['entries'][:-1]==[x.decode('ascii') for x in entries],'CHAIN_PREFIX')
            rev=row['entries'][-1].encode('ascii');entries.append(rev);head=chain.link(previous,i,rev)
            need(row['head']==head,'CHAIN_LINK')
            # Verify historical documents at their recorded evaluation time, not as current authority.
            receipt=row['receipt'];when=datetime.fromisoformat(receipt['evaluated_utc'])
            args=self._arguments(protocol,approval,scope,rev,when)
            if receipt.get('revoked') is True:
                need(i==len(names),'TERMINAL_REVOCATION')
                claim=c._signed_doc(rev,crypto.sha(rev),crypto.parse(self.trust_raw)['revocation_signer'],'revocation')
                expected={'schema':c.SCHEMA+'-revocation',**self.context,'scope_raw_sha256':crypto.sha(scope),'revoked':True}
                signed_scope=crypto.parse(scope,16384)['statement']
                issued,expires=map(crypto.instant,(claim['issued_at'],claim['valid_until']))
                need(i>1 and set(claim)==set(expected)|{'issued_at','valid_until'} and
                     crypto.canonical({k:claim[k] for k in expected})==crypto.canonical(expected) and
                     crypto.instant(signed_scope['valid_from'])<=issued<=when<expires<=crypto.instant(signed_scope['valid_until']) and
                     0<(expires-issued).total_seconds()<=self.contract['max_revocation_age_seconds'] and
                     issued>crypto.instant(crypto.parse(entries[-2],16384)['statement']['issued_at']) and
                     receipt==self._terminal(head,when),'TERMINAL_RECEIPT')
            else:
                expected=chain.verify(entries=entries,previous_count=i-1,previous_head=previous,expected_head=head,signed_args=args)
                # C12 receipt has no evaluated_utc; wrapper explicitly records it.
                need(receipt=={**expected,'evaluated_utc':when.isoformat()},'CHAIN_RECEIPT')
            previous=head
        need(previous==expected_head,'EXTERNAL_HEAD_PIN')
        return root,approval,scope,entries,previous,row['receipt']

    def _terminal(self,head,when):
        return {'schema':SCHEMA+'-terminal','head_sha256':head,'evaluated_utc':when.isoformat(),'revoked':True,
                'operational_authority':False,'dispatch_allowed':False,'granted_observations':0,'p8':'NO-GO'}

    def advance(self,root,protocol,expected_head,*,revoke=False):
        """Append fresh revocation status or terminal revocation; never overwrite."""
        root=private_dir(Path(root));fd=journal._directory(root);lock=None
        try:
            lock=os.open('issuer.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600,dir_fd=fd)
            s=os.fstat(lock);need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and not s.st_mode&0o077,'LOCK')
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            root,approval,scope,entries,prior,last=self._load(root,protocol,expected_head)
            need(last.get('revoked') is not True and len(entries)<chain.MAX_ENTRIES,'TERMINAL_OR_FULL')
            rev=self._rev(scope,revoked=revoke);when=self.clock();claim=crypto.parse(rev,16384)['statement'];old=crypto.parse(entries[-1],16384)['statement']
            need(crypto.instant(claim['issued_at'])>crypto.instant(old['issued_at']),'REVOCATION_TIME_ORDER')
            head=chain.link(prior,len(entries)+1,rev);entries.append(rev)
            if revoke:
                need(claim['revoked'] is True and crypto.instant(claim['issued_at'])<=when<crypto.instant(claim['valid_until']),'REVOCATION_WINDOW')
                report=self._terminal(head,when)
            else:
                result=chain.verify(entries=entries,previous_count=len(entries)-1,previous_head=prior,expected_head=head,
                    signed_args=self._arguments(protocol,approval,scope,rev,when))
                report={**result,'evaluated_utc':when.isoformat()}
            journal._atomic(fd,f'revocations-{len(entries):04d}.json',journal.canonical({'schema':SCHEMA,'protocol':protocol,'head':head,'entries':[x.decode('ascii') for x in entries],'receipt':report}),replace=False)
            return report
        finally:
            if lock is not None: os.close(lock)
            os.close(fd)

    def current(self,root,protocol,expected_head):
        """Revalidate the latest C7 at actual clock; no signed scope grants A3."""
        _,approval,scope,entries,head,last=self._load(root,protocol,expected_head)
        need(last.get('revoked') is not True,'TERMINAL_REVOCATION')
        return c.review_signed(**self._arguments(protocol,approval,scope,entries[-1],self.clock()))
