"""Internal Manager API client; verifies both CA and the siem server name."""
import base64
import http.client
import json
import ssl

from .errors import XocError
from .indexer import Client, Connection
from .manager_setup import STATE
from .ui_setup import private_json


class ManagerClient(Client):
    def __init__(self,engine,project,state=STATE):
        self.engine,self.project=engine,project
        self.addresses={}
        self.credentials=private_json(state/'credentials.json')
        self.context=ssl.create_default_context(cafile=str(state/'ca.pem'))

    def request(self,method,path,body=None,*,token=None,basic=None):
        headers={'Content-Type':'application/json'}
        if token:headers['Authorization']='Bearer '+token
        if basic:headers['Authorization']='Basic '+base64.b64encode((':'.join(basic)).encode()).decode()
        connection=Connection(self.address('siem'),'siem',55000,self.context)
        try:
            connection.request(method,path,None if body is None else json.dumps(body),headers)
            response=connection.getresponse();data=response.read(8*1024**2+1)
            if len(data)>8*1024**2:raise XocError('manager_response_limit','Manager response exceeded its bounded read size.')
            return response.status,json.loads(data)
        except (OSError,http.client.HTTPException,ValueError) as error:
            self.addresses.clear()
            raise XocError('manager_api_unavailable','Verified Manager API request failed.') from error
        finally:connection.close()

    def authenticate(self):
        code,data=self.request('POST','/security/user/authenticate',basic=('wazuh',self.credentials['wazuh']))
        token=data.get('data',{}).get('token')
        if code!=200 or not isinstance(token,str):raise XocError('manager_authentication','Manager authentication failed.')
        return token


def read_only_screens(client, username, timeout=180):
    """Let a Dashboard user read the Wazuh screens (agents, rules, configuration) and change
    nothing: a Manager API rule ties that user name to the Manager's own `readonly` role. The
    Dashboard signs in to the Manager on behalf of each user (run_as); a user no rule names
    gets nothing there. Waits for the Manager API, which starts after the Indexer."""
    import time
    deadline=time.monotonic()+timeout
    while True:
        try:
            token=client.authenticate();break
        except XocError:
            if time.monotonic()>=deadline:raise
            time.sleep(5)
    name='xoc_'+username+'_readonly'
    def items(path):
        code,data=client.request('GET',path,token=token)
        if code!=200:raise XocError('manager_student_rule','Cannot read the Manager access rules.')
        return data['data']['affected_items']
    role=next((r['id'] for r in items('/security/roles?limit=500') if r['name']=='readonly'),None)
    if role is None:raise XocError('manager_student_rule','The Manager has no readonly role.')
    rule=next((r for r in items('/security/rules?limit=500') if r['name']==name),None)
    if rule is None:
        code,data=client.request('POST','/security/rules',{'name':name,'rule':{'FIND':{'user_name':username}}},token=token)
        made=data.get('data',{}).get('affected_items') or []
        if code!=200 or not made:raise XocError('manager_student_rule','Cannot add the Manager access rule for the student account.')
        rule=made[0]
    if role not in (rule.get('roles') or []):
        code,_=client.request('POST',f"/security/roles/{role}/rules?rule_ids={rule['id']}",token=token)
        if code!=200:raise XocError('manager_student_rule','Cannot attach the readonly role to the student account rule.')
    return rule['id']
