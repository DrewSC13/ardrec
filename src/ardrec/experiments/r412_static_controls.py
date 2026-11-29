"""A1 defensive main-file control checks on retained R410 material.
No defaults, external includes, service execution or evidence promotion.
"""
from __future__ import annotations
from collections import defaultdict
import hashlib, re

# Predicates concern explicit declarations in the retained MAIN FILE only.
# Values not in the recognized vocabulary are indeterminate, not noncompliant.
RULES = {
    'SSH': {
        'NO_ROOT_LOGIN_DECLARED': ('permitrootlogin', ('no',), ('yes','prohibit-password','without-password','forced-commands-only')),
        'NO_EMPTY_PASSWORDS_DECLARED': ('permitemptypasswords', ('no',), ('yes',)),
        'PAM_DECLARED': ('usepam', ('yes',), ('no',)),
    },
    'FTP': {
        'TLS_ENABLED_DECLARED': ('ssl_enable', ('yes',), ('no',)),
        'NO_ANONYMOUS_LOGIN_DECLARED': ('anonymous_enable', ('no',), ('yes',)),
        'LOCAL_LOGIN_TLS_REQUIRED_DECLARED': ('force_local_logins_ssl', ('yes',), ('no',)),
        'LOCAL_DATA_TLS_REQUIRED_DECLARED': ('force_local_data_ssl', ('yes',), ('no',)),
    },
    'SMB': {
        'MODERN_MINIMUM_DIALECT_DECLARED': ('server min protocol', ('smb2','smb2_02','smb2_10','smb3','smb3_00','smb3_02','smb3_11'), ('nt1','lanman1','lanman2','core','coreplus')),
        'SIGNING_REQUIRED_DECLARED': ('server signing', ('mandatory','required'), ('auto','default','disabled','off','no','if_required','desired','yes','on')),
        'NO_GUEST_MAPPING_DECLARED': ('map to guest', ('never',), ('bad user','bad password','bad uid')),
    },
}


def need(ok, code):
    if not ok:
        raise ValueError(code)


def inspect_main(protocol, raw):
    """Conservative lexical checks: no interpretation of defaults or effective settings."""
    need(protocol in RULES, 'PROTOCOL')
    need(type(raw) is bytes and 0 < len(raw) <= 65536, 'MATERIAL_SIZE')
    text=raw.decode('utf-8','strict')
    need(not any(ord(c)<32 and c not in '\r\n\t' for c in text) and '\x7f' not in text,'CONTROL_CHARACTER')
    keys=defaultdict(list); limitations=set(); global_section=protocol!='SMB'
    for lineno, line in enumerate(text.splitlines(),1):
        s=line.strip()
        if not s or s.startswith('#') or (protocol=='SMB' and s.startswith(';')):continue
        if s.endswith('\\'):
            limitations.add('CONTINUATION_UNRESOLVED');continue
        if protocol=='SSH':
            parts=re.split(r'\s+|\s*=\s*',s,maxsplit=1)
            if len(parts)!=2:
                limitations.add('UNPARSED_LINE');continue
            key,val=parts[0].lower(),parts[1].strip()
            if key=='match':
                global_section=False;limitations.add('CONDITIONAL_SECTION_NOT_EVALUATED');continue
            if key=='include':
                limitations.add('EXTERNAL_INCLUDE_NOT_EVALUATED');continue
            if not global_section:continue
        else:
            if protocol=='SMB' and s.startswith('['):
                if not s.endswith(']'):
                    limitations.add('UNPARSED_LINE');global_section=False;continue
                global_section=s[1:-1].strip().lower()=='global';continue
            if '=' not in s:
                limitations.add('UNPARSED_LINE');continue
            left,val=s.split('=',1)
            key=' '.join(left.lower().split());val=val.strip()
            if protocol=='SMB' and key in ('include','config file','config backend','copy'):
                limitations.add('EXTERNAL_OR_INHERITED_CONFIGURATION_NOT_EVALUATED');continue
            if not global_section:continue
            if protocol=='FTP' and (left!=left.strip() or s.split('=',1)[1]!=val):
                limitations.add('AMBIGUOUS_FTP_WHITESPACE')
                keys[key].append((lineno,None));continue
        keys[key].append((lineno,val.lower()))
    results=[]
    for name,(key,good,bad) in RULES[protocol].items():
        found=keys.get(key,[]);v=None;reason='EXPLICIT_DECLARATION_ABSENT'
        if len(found)>1:reason='DUPLICATE_DECLARATION'
        elif len(found)==1:
            value=found[0][1]
            if value in good:v=True;reason='EXPLICIT_DECLARATION_MATCHES_POLICY'
            elif value in bad:v=False;reason='EXPLICIT_DECLARATION_DIFFERS_FROM_POLICY'
            else:reason='VALUE_NOT_IN_RECOGNIZED_VOCABULARY'
        if 'CONTINUATION_UNRESOLVED' in limitations or 'UNPARSED_LINE' in limitations:
            v=None;reason='MAIN_FILE_SYNTAX_UNRESOLVED'
        results.append({'control':name,'declared':v,'reason':reason,'lines':[n for n,_ in found]})
    return {'protocol':protocol,'main_file_sha256':hashlib.sha256(raw).hexdigest(),
            'scope':'EXPLICIT_MAIN_FILE_DECLARATIONS_ONLY','limitations':sorted(limitations),
            'checks':results,'effective_configuration_attested':False}


def evaluate_main(protocol, raw):
    from ardrec.state import Truth
    from ardrec.rules.kernel import evaluate
    report=inspect_main(protocol,raw)
    schema={r['control']:'LOGICO' for r in report['checks']}
    env={r['control']:{True:Truth.VERDADERO,False:Truth.FALSO,None:Truth.ND}[r['declared']] for r in report['checks']}
    fields=[{'op':'CAMPO','nombre':r['control']} for r in report['checks']]
    for r,expr in zip(report['checks'],fields,strict=True):
        r['a1_declaration']=evaluate(expr,schema,env).name
    report['a1_all_declarations']=evaluate({'op':'Y','args':fields},schema,env).name
    # Scope is never promoted from file declaration to effective security.
    report['a1_effective_controls']='ND'
    report['probability_ordinal']=None;report['impact_ordinal']=None
    return report
