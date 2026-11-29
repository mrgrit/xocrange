#!/usr/bin/env python3
"""Run C1 events through the real Wazuh engine with this tree's C1 decoder and rules.

An event Wazuh matches with no 110xxx rule is never confirmed, so the store's backlog grows and
installation acceptance fails. This check builds events with the collector's own adapters and asks
a disposable Wazuh (no network) which rule and level each one gets.
Usage (root, on a host that has the Manager image): c1_rules.py [--image IMAGE]
"""
import argparse, json, shutil, subprocess, sys, time
from pathlib import Path

IMAGE='wazuh/wazuh-manager@sha256:dcda4869e2f792e92f03bce93f85b4bdf103756ea61cfca8ba9f3eabeb05365b'
FACILITY={'schema_version':'xoc.facility-event/0.1.0','at':'2026-11-20T12:26:46Z','message':'경보: 항온항습기 정지 (항온항습기 A)'}


def cases(root):
    sys.path.insert(0,str(root/'src'))
    from xocrange.events import Context, normalize
    context=Context('community','range-01','fixture','ref-1','2026-11-20T12:27:00.000000Z')
    def one(source,record):
        event,=normalize(source,json.dumps(record).encode(),context)
        return json.dumps(event,ensure_ascii=False,separators=(',',':'))
    rows=[('facility-critical',one('xoc-facility',FACILITY|{'kind':'alarm','level':'critical','alarm':'crac_stopped.crac-01','asset_id':'crac-01'}),'110013',12),
          ('facility-warning',one('xoc-facility',FACILITY|{'kind':'alarm','level':'warning','alarm':'aisle_temp_high.A'}),'110012',7),
          ('facility-inject',one('xoc-facility',FACILITY|{'kind':'inject','fault':'crac_fail','target':'crac-01','requested_by':'student01','message':'장애 주입: 항온항습기 정지 (항온항습기 A), 3분'}),'110011',5),
          ('facility-recover',one('xoc-facility',FACILITY|{'kind':'recover','fault':'crac_fail','target':'crac-01','message':'장애 자동 복구: 항온항습기 정지 (항온항습기 A)'}),'110010',3),
          ('facility-cleared-alarm',one('xoc-facility',FACILITY|{'kind':'info','alarm':'aisle_temp_high.A','message':'경보 해제: 구역 온도 상승 (2F A열)'}),'110010',3),
          ('agent',one('xoc-agent',{'schema_version':'xoc.agent-activity/0.1.0','at':'2026-11-20T12:26:46Z','role':'operator','tool':'siem_search','decision':'allow'}),'110009',3)]
    # C1 v0.5: practice-cloud audit records (ADR 0015 §4), as Range Control hands them to the collector.
    account='665579346985'
    record={'eventVersion':'1.09','userIdentity':{'type':'IAMUser','arn':f'arn:aws:iam::{account}:user/admin','accountId':account,'accessKeyId':'AKIAIOSFODNN7EXAMPLE','userName':'admin'},
            'eventTime':'2026-11-20T12:26:46Z','eventSource':'ec2.amazonaws.com','eventName':'DescribeInstances','awsRegion':'ap-northeast-2',
            'sourceIPAddress':'203.0.113.9','userAgent':'aws-cli/2.17.0','requestParameters':None,'responseElements':None,
            'requestID':'3f1c2d4e-0000-4000-8000-000000000001','eventID':'7d9a1f66-0000-4000-8000-000000000002','readOnly':True,
            'eventType':'AwsApiCall','managementEvent':True,'recipientAccountId':account,'eventCategory':'Management'}
    cloud=lambda **changes: one('xoc-cloud',{'account_id':account,'record':record|changes})
    write=dict(readOnly=False)
    rows+=[('cloud-read',cloud(),'110030',3),
           ('cloud-write',cloud(eventName='RunInstances',**write),'110030',3),
           ('cloud-failed',cloud(eventName='RunInstances',errorCode='InstanceLimitExceeded',**write),'110031',5),
           ('cloud-denied',cloud(eventName='RunInstances',errorCode='UnauthorizedOperation',**write),'110032',8),
           ('cloud-signin-failed',cloud(eventSource='signin.amazonaws.com',eventName='ConsoleLogin',eventType='AwsConsoleSignIn',responseElements={'ConsoleLogin':'Failure'},**write),'110033',8),
           ('cloud-logging',cloud(eventSource='cloudtrail.amazonaws.com',eventName='StopLogging',**write),'110035',10),
           ('cloud-identity',cloud(eventSource='iam.amazonaws.com',eventName='CreateAccessKey',**write),'110036',9),
           ('cloud-exposure',cloud(eventName='AuthorizeSecurityGroupIngress',requestParameters={'groupId':'sg-0123456789abcdef0'},**write),'110037',9),
           ('cloud-protection',cloud(eventSource='kms.amazonaws.com',eventName='DisableKey',**write),'110038',9),
           ('cloud-denied-logging',cloud(eventSource='cloudtrail.amazonaws.com',eventName='StopLogging',errorCode='AccessDenied',**write),'110032',8)]
    # Security logs of the practice cloud: VPC flow log records and Network Firewall alerts.
    flow={'version':2,'account-id':account,'interface-id':'eni-0a1b2c3d4e5f60718','srcaddr':'203.0.113.9','dstaddr':'10.0.1.4','srcport':40000,'dstport':22,
          'protocol':6,'packets':4,'bytes':240,'start':1795953600,'end':1795953660,'action':'ACCEPT','log-status':'OK','vpc-id':'vpc-0123456789abcdef0',
          'subnet-id':'subnet-0123456789abcdef0','instance-id':'-','flow-direction':'ingress'}
    alert={'firewall_name':'edge','availability_zone':'ap-northeast-2a','event_timestamp':'1795953700','event':{'timestamp':'2026-11-20T12:26:46.000000+0000',
           'event_type':'alert','src_ip':'10.0.1.4','src_port':51000,'dest_ip':'93.184.216.34','dest_port':80,'proto':'TCP','app_proto':'http',
           'alert':{'action':'allowed','signature_id':1000001,'signature':'admin page','severity':3},'http':{'hostname':'shop.example'}}}
    log=lambda kind,record: one('xoc-cloud',{'account_id':account,'kind':kind,'region':'ap-northeast-2','record':record})
    blocked=json.loads(json.dumps(alert));blocked['event']['alert'].update(action='blocked',severity=1,signature='not matching any HTTP allowlisted FQDNs')
    rows+=[('cloud-flow-accepted',log('vpc-flow',flow),'110040',3),
           ('cloud-flow-rejected',log('vpc-flow',flow|{'action':'REJECT'}),'110041',5),
           # A call of the Network Firewall API is an audit record of the same service name, not an alert.
           ('cloud-firewall-api-call',cloud(eventSource='network-firewall.amazonaws.com',eventName='CreateRuleGroup',**write),'110030',3),
           ('cloud-firewall-alert',log('network-firewall-alert',alert),'110043',6),
           ('cloud-firewall-blocked',log('network-firewall-alert',blocked),'110044',8)]
    return [dict(name=n,event='xoc-c1: '+e,rule=r,level=l) for n,e,r,l in rows]


def inside():
    root=Path('/var/ossec')
    for kind in ('permanent','exclusion'):
        source=root/'data_tmp'/kind/'var/ossec'
        if source.exists():shutil.copytree(source,root,dirs_exist_ok=True)
    for kind,name in (('decoders','c1-decoder.xml'),('rules','c1-rules.xml')):
        (root/'etc'/('test-'+kind)).mkdir(exist_ok=True)
        shutil.copyfile('/src/components/siem/'+name,root/'etc'/('test-'+kind)/name)
    (root/'etc/ossec.conf').write_text('''<ossec_config><global><jsonout_output>yes</jsonout_output></global>
      <ruleset><decoder_dir>etc/test-decoders</decoder_dir><decoder_dir>ruleset/decoders</decoder_dir>
      <rule_dir>ruleset/rules</rule_dir><rule_exclude>0215-policy_rules.xml</rule_exclude>
      <list>etc/lists/audit-keys</list><list>etc/lists/amazon/aws-eventnames</list><list>etc/lists/security-eventchannel</list>
      <list>etc/lists/malicious-ioc/malicious-ip</list><list>etc/lists/malicious-ioc/malicious-domains</list>
      <list>etc/lists/malicious-ioc/malware-hashes</list><rule_dir>etc/test-rules</rule_dir></ruleset></ossec_config>''')
    for relative in ('etc','queue','logs','var'):
        parent=root/relative;parent.mkdir(exist_ok=True)
        for path in (parent,*parent.rglob('*')):shutil.chown(path,user='wazuh',group='wazuh')
    for relative in ('queue/fts','queue/diff','logs'):
        path=root/relative;path.mkdir(exist_ok=True);path.chmod(0o770)
    log=open('/tmp/engine.log','w');processes=[]
    try:
        for name in ('wazuh-db','wazuh-analysisd'):
            processes.append(subprocess.Popen([str(root/'bin'/name),'-f'],stdout=log,stderr=log))
        for _ in range(200):
            if (root/'queue/sockets/logtest').exists():break
            time.sleep(.1)
        else:raise RuntimeError(Path('/tmp/engine.log').read_text()[-5000:])
        sys.path.insert(0,str(root/'framework/scripts'))
        from wazuh_logtest import WazuhLogtest
        results=[]
        for case in json.load(sys.stdin):
            client=WazuhLogtest(location='xoc-c1')
            try:result=client.process_log(case['event'])['output']
            finally:client.remove_last_session()
            rule=result.get('rule',{})
            results.append(dict(name=case['name'],passed=str(rule.get('id'))==case['rule'] and rule.get('level')==case['level']
                and result.get('decoder',{}).get('name')=='xoc-c1',rule=rule.get('id'),level=rule.get('level'),
                description=rule.get('description'),decoder=result.get('decoder',{}).get('name')))
        print(json.dumps(results,ensure_ascii=False))
    finally:
        for proc in processes:proc.terminate()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inside',action='store_true');parser.add_argument('--image',default=IMAGE)
    args=parser.parse_args()
    if args.inside:return inside()
    root=Path(__file__).resolve().parents[2]
    result=subprocess.run(['docker','run','--rm','-i','--network','none','--memory','2g','--pids-limit','128',
        '--mount',f'type=bind,src={root},dst=/src,readonly','--entrypoint','/var/ossec/framework/python/bin/python3',args.image,
        '/src/tests/integration/c1_rules.py','--inside'],input=json.dumps(cases(root)),text=True,capture_output=True)
    if result.returncode:raise RuntimeError(result.stderr[-6000:]+result.stdout[-1000:])
    rows=json.loads(result.stdout);failed=[row for row in rows if not row['passed']]
    print(json.dumps({'passed':not failed,'cases':len(rows),'failed':failed,'rows':rows},ensure_ascii=False,indent=1))
    return bool(failed)


if __name__=='__main__':raise SystemExit(main())
