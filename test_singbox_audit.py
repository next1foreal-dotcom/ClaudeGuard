import copy
import unittest
import json
import os
import tempfile
from pathlib import Path
from GuardSingBoxAudit import audit_model, audit_file, AuditFailure

class SingBoxTests(unittest.TestCase):
    def setUp(self):
        self.config={'inbounds':[{'type':'mixed','tag':'socks','listen':'127.0.0.1','listen_port':10808}],
          'outbounds':[{'type':'shadowsocks','tag':'proxy','server':'8.8.8.8','password':'fixture','detour':'transit'}, {'type':'shadowsocks','tag':'transit','server':'1.1.1.1','password':'fixture'}, {'type':'direct','tag':'direct'}],
          'route':{'rules':[{'action':'sniff'},{'clash_mode':'Direct','outbound':'direct'},{'clash_mode':'Global','outbound':'proxy'},{'domain_suffix':['claude.ai','anthropic.com'],'outbound':'proxy'}],'final':'direct'}}
        self.guard={'Proxy':'http://127.0.0.1:10808','ProtectedPrograms':['C:\\fixture\\claude.exe'],'ProtectedDomains':['claude.ai','api.anthropic.com'],'RoutingPin':None}
    def audit(self,mode='Rule'): return audit_model(self.config,self.guard,mode)
    def reject(self):
        with self.assertRaises(AuditFailure): self.audit()
    def test_fixed_detour_chain(self):
        value=self.audit();self.assertTrue(value['ok']);self.assertEqual(len(value['routes']),2);self.assertEqual(value['graphMembers'],2)
        self.assertNotIn('fixture',str(value));self.assertNotIn('8.8.8.8',str(value))
    def test_direct_mode_rejected(self):
        with self.assertRaises(AuditFailure):self.audit('Direct')
    def test_global_mode_same_fixed_chain(self):self.assertTrue(self.audit('Global')['ok'])
    def test_earlier_direct_rule(self):self.config['route']['rules'].insert(0,{'domain_suffix':['anthropic.com'],'outbound':'direct'});self.reject()
    def test_other_process_rule_does_not_affect_claude(self):self.config['route']['rules'].insert(0,{'process_name':['codex.exe'],'outbound':'direct'});self.assertTrue(self.audit()['ok'])
    def test_claude_process_direct_rule_rejected(self):self.config['route']['rules'].insert(0,{'process_name':['claude.exe'],'outbound':'direct'});self.reject()
    def test_changed_detour_requires_confirmation(self):
        result=self.audit();self.guard['RoutingPin']={'Group':result['group'],'ProfileId':'sing-box','SelectedNodeSHA256':result['selectedNodeSHA256']}
        self.config['outbounds'][1]['password']='changed';self.reject()
    def test_cycle_rejected(self):self.config['outbounds'][1]['detour']='proxy';self.reject()
    def test_local_proxy_cannot_be_assumed_approved(self):self.config['outbounds'][1]['type']='socks';self.config['outbounds'][1]['server']='127.0.0.1';self.reject()
    def test_selector_is_not_a_fixed_node(self):self.config['outbounds'][0]={'type':'selector','tag':'proxy','outbounds':['transit'],'default':'transit'};self.reject()
    def test_opaque_direct_ruleset_rejected(self):self.config['route']['rules'].insert(0,{'rule_set':['unknown'],'outbound':'direct'});self.reject()
    def test_unresolved_ip_rule_rejected(self):self.config['route']['rules'].insert(0,{'ip_cidr':['10.0.0.0/8'],'outbound':'direct'});self.reject()
    def test_port_must_match_actual_http_inbound(self):self.guard['Proxy']='http://127.0.0.1:7890';self.reject()
    def test_wildcard_listener_rejected(self):self.config['inbounds'][0]['listen']='0.0.0.0';self.reject()
    def test_domain_boundary(self):self.guard['ProtectedDomains']=['evilclaude.ai'];self.reject()
    def test_unmatched_protected_domain_rejected(self):self.guard['ProtectedDomains'].append('claudemcpclient.com');self.reject()
    def test_udp_reject_does_not_reject_https(self):self.config['route']['rules'].insert(0,{'network':['udp'],'port':[443],'action':'reject'});self.assertTrue(self.audit()['ok'])
    def test_unknown_rule_field_is_not_ignored(self):self.config['route']['rules'].insert(0,{'new_matcher':['x'],'outbound':'direct'});self.reject()
    def test_empty_outbounds_rejected(self):self.config['outbounds']=[];self.reject()
    def test_bad_provider_pin_rejected(self):self.guard['RoutingPin']={'Group':'proxy','ProfileId':'old','SelectedNodeSHA256':'a'*64};self.reject()

    def test_domain_fields_are_an_or_group(self):self.config['route']['rules'].insert(0,{'domain':['unrelated.test'],'domain_suffix':['anthropic.com'],'outbound':'direct'});self.reject()
    def test_unknown_destination_ip_is_not_cancelled_by_nonmatching_domain(self):self.config['route']['rules'].insert(0,{'domain':['unrelated.test'],'ip_cidr':['10.0.0.0/8'],'outbound':'direct'});self.reject()
    def test_port_and_port_range_are_an_or_group(self):self.config['route']['rules'].insert(0,{'port':[80],'port_range':['440:445'],'outbound':'direct'});self.reject()
    def file_guard(self, folder):
        path=Path(folder)/'CaseBoundConfig.json'
        path.write_text(json.dumps(self.config), encoding='utf-8')
        guard=copy.deepcopy(self.guard)
        guard.update(V2rayNConfigPath=str(path),V2rayNRuntimeProof={'ConfigPath':str(path),'OwnerVerified':True,'Mode':'Rule','Pid':42})
        return guard
    def test_file_binding_exact_path(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertTrue(audit_file(self.file_guard(folder))['ok'])
    @unittest.skipUnless(os.name=='nt', 'Windows case-insensitive file identity')
    def test_file_binding_windows_case_variation(self):
        with tempfile.TemporaryDirectory() as folder:
            guard=self.file_guard(folder)
            guard['V2rayNConfigPath']=guard['V2rayNConfigPath'].lower()
            self.assertTrue(audit_file(guard)['ok'])
    def test_file_binding_different_file_same_contents_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            guard=self.file_guard(folder)
            other=Path(folder)/'OtherConfig.json'
            other.write_text(json.dumps(self.config),encoding='utf-8')
            guard['V2rayNRuntimeProof']['ConfigPath']=str(other)
            with self.assertRaises(AuditFailure): audit_file(guard)
    def test_file_binding_missing_proof_path_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            guard=self.file_guard(folder)
            guard['V2rayNRuntimeProof']['ConfigPath']=str(Path(folder)/'missing.json')
            with self.assertRaises(AuditFailure): audit_file(guard)
    def test_file_binding_unverified_owner_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            guard=self.file_guard(folder)
            guard['V2rayNRuntimeProof']['OwnerVerified']=False
            with self.assertRaises(AuditFailure): audit_file(guard)
if __name__=='__main__':unittest.main(verbosity=2)