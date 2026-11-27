"""Read-only audit of a port-bound v2rayN sing-box generated configuration.
Official semantics: https://sing-box.sagernet.org/configuration/route/rule/
Unsupported matchers are possible matches, never silently ignored.
"""
import hashlib
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlparse

class AuditFailure(Exception):
    pass

def values(value):
    return value if isinstance(value, list) else [value]

def both(items):
    if False in items: return False
    return None if None in items else True

def either(items):
    if True in items: return True
    return None if None in items else False

def rule_match(rule, host, program, inbound, mode):
    meta={'action','outbound','invert','type','mode','rules'}
    if rule.get('type') == 'logical':
        parts=[rule_match(r,host,program,inbound,mode) for r in rule.get('rules',[])]
        result=(either(parts) if rule.get('mode')=='or' else both(parts)) if parts else None
    else:
        parts=[];groups={"destination":[],"port":[],"source_ip":[],"source_port":[]}
        for key, value in rule.items():
            if key in meta: continue
            options=values(value)
            if key=='domain': hit=host in [str(v).lower().rstrip('.') for v in options]
            elif key=='domain_suffix': hit=any(host==str(v).lower().lstrip('.') or host.endswith('.'+str(v).lower().lstrip('.')) for v in options)
            elif key=='domain_keyword': hit=any(str(v).lower() in host for v in options)
            elif key=='domain_regex': hit=None  # Go regexp behavior is not assumed from Python re.
            elif key=='clash_mode': hit=any(str(v).lower()==mode.lower() for v in options)
            elif key=='inbound': hit=inbound in options
            elif key=='network': hit='tcp' in options
            elif key=='port': hit=443 in options
            elif key=='port_range':
                try: hit=any(int(str(v).split(':')[0])<=443<=int(str(v).split(':')[1]) for v in options)
                except (ValueError,IndexError): hit=None
            elif key=='process_name': hit=program.replace('\\','/').split('/')[-1].lower() in [str(v).lower() for v in options]
            elif key=='process_path': hit=program.lower() in [str(v).lower() for v in options]
            elif key=='protocol' and options==['dns']: hit=False
            else: hit=None
            if value is None or value==[]: hit=None
            group=('destination' if key in ('domain','domain_suffix','domain_keyword','domain_regex','geosite','geoip','ip_cidr','ip_is_private','rule_set') else 'port' if key in ('port','port_range') else 'source_ip' if key in ('source_geoip','source_ip_cidr','source_ip_is_private') else 'source_port' if key in ('source_port','source_port_range') else None)
            if group: groups[group].append(hit)
            else: parts.append(hit)
        parts.extend(either(group) for group in groups.values() if group)
        result=both(parts)
    if rule.get('invert') and result is not None: result=not result
    return result

def fixed_chain(outbounds, tag):
    chain=[];seen=set()
    allowed={'shadowsocks','trojan','vmess','vless','hysteria','hysteria2','tuic','socks','http','anytls','ssh'}
    while tag:
        if tag in seen: raise AuditFailure('sing-box detour chain contains a cycle.')
        seen.add(tag);node=outbounds.get(tag)
        if not node or node.get('type') not in allowed:
            raise AuditFailure('sing-box route is direct, dynamic, missing or unsupported; a fixed proxy chain is required.')
        server=node.get('server')
        if not isinstance(server,str) or not server: raise AuditFailure('Proxy server endpoint is missing.')
        try:
            address=ipaddress.ip_address(server)
            if address.is_loopback or address.is_unspecified: raise AuditFailure('A chained local proxy needs its own route audit; it cannot be approved as a fixed remote node.')
        except ValueError:
            if server.lower().rstrip('.')=='localhost': raise AuditFailure('A chained local proxy is not a verified remote node.')
        if node.get('tls',{}).get('insecure'): raise AuditFailure('Insecure TLS is not accepted for an approved proxy chain.')
        chain.append(node);tag=node.get('detour')
    return chain

def audit_model(config, guard, mode):
    if mode.lower() not in ('rule','global'): raise AuditFailure('v2rayN live Clash mode must be Rule or Global, not Direct or unknown.')
    proxy=urlparse(guard['Proxy'])
    if proxy.scheme!='http' or proxy.hostname!='127.0.0.1' or proxy.username or proxy.password: raise AuditFailure('Expected an unauthenticated loopback HTTP proxy.')
    incoming=[i for i in config.get('inbounds',[]) if i.get('type') in ('mixed','http') and i.get('listen')=='127.0.0.1' and i.get('listen_port')==proxy.port and not i.get('users')]
    if len(incoming)!=1 or not incoming[0].get('tag'): raise AuditFailure('Configured HTTP port is not a unique loopback sing-box mixed/http inbound.')
    nodes=config.get('outbounds',[])
    outbounds={i.get('tag'):i for i in nodes}
    if not nodes or len(outbounds)!=len(nodes): raise AuditFailure('Missing or duplicate outbound tags.')
    final=config.get('route',{}).get('final') or nodes[0].get('tag')
    rules=config.get('route',{}).get('rules',[])
    routes=[];target=None
    programs=list(guard.get('ProtectedPrograms') or [])+['network-probe.exe']
    domains=guard.get('ProtectedDomains') or []
    if not domains: raise AuditFailure('No protected domains were selected.')
    for host in domains:
        host=host.lower().rstrip('.')
        for program in programs:
            possible=set();terminated=False
            for index,rule in enumerate(rules):
                match=rule_match(rule,host,program,incoming[0]['tag'],mode)
                if match is False: continue
                action=rule.get('action','route')
                if action=='sniff': continue
                if action=='resolve': continue
                if action!='route':
                    raise AuditFailure('Protected HTTPS path may hit an unsupported or blocking action for '+host+'.')
                destination=rule.get('outbound')
                if not destination: raise AuditFailure('Route action has no explicit outbound for '+host+'.')
                possible.add(destination)
                if match is True: terminated=True;break
            if not terminated: possible.add(final)
            if len(possible)!=1: raise AuditFailure('Cannot confirm one route for '+host+'; an earlier unresolved rule may change its outbound. Add an explicit protected-domain proxy rule before it.')
            destination=next(iter(possible))
            try: chain=fixed_chain(outbounds,destination)
            except AuditFailure as exc: raise AuditFailure('Protected domain '+host+': '+str(exc)) from None
            if target is not None and target!=destination: raise AuditFailure('Selected programs or domains use different outbound routes; review them separately.')
            target=destination
        routes.append({'domain':host,'route':target})
    chain=fixed_chain(outbounds,target)
    fingerprint=hashlib.sha256(json.dumps(chain,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
    expected=guard.get('RoutingPin')
    if expected and (expected.get('ProfileId')!='sing-box' or expected.get('Group')!=target or expected.get('SelectedNodeSHA256')!=fingerprint):
        raise AuditFailure('v2rayN fixed proxy chain differs from the approved node pin. Recheck and confirm the exit.')
    return {'ok':True,'provider':'v2rayN','profileId':'sing-box','group':target,'selectedNode':'v2rayN fixed proxy chain','selectedNodeSHA256':fingerprint,'routes':routes,'graphMembers':len(chain),'providerHashes':{},'mode':mode,'evidenceScope':'Port-owner-bound generated sing-box JSON and live loopback mode; fixed HTTPS routes only, no account safety claim.'}

def audit_file(guard):
    proof=guard.get('V2rayNRuntimeProof') or {}
    path=Path(guard['V2rayNConfigPath'])
    # Compare actual file identity: Windows preserves spelling but ignores path case.
    try:
        bound=bool(proof.get('OwnerVerified') and proof.get('ConfigPath') and path.samefile(proof['ConfigPath']))
    except (OSError, ValueError):
        bound=False
    if not bound: raise AuditFailure('Live v2rayN port/config binding is missing. Recheck the running core.')
    data=path.read_bytes();model=json.loads(data.decode('utf-8-sig'))
    result=audit_model(model,guard,proof.get('Mode',''))
    if path.read_bytes()!=data: raise AuditFailure('sing-box configuration changed during the audit.')
    result['configSHA256']=hashlib.sha256(data).hexdigest();result['runtimePid']=proof['Pid']
    return result