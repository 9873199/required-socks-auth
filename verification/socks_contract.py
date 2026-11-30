import asyncio,json,sys
from unittest.mock import patch
from python_socks._connectors.socks5_sync import Socks5SyncConnector
from python_socks._connectors.socks5_async import Socks5AsyncConnector
from python_socks._errors import IncompleteReadError,ProxyConfigError
from python_socks.sync import Proxy
from python_socks import ProxyType
checks=[]
def check(n,a,e):checks.append({'name':n,'actual':a,'expected':e,'passed':a==e})
class Stream:
 def __init__(self,data):self.data=bytearray(data);self.writes=[];self.closed=False
 def write(self,data):self.writes.append(bytes(data))
 def read_exactly(self,n):
  if len(self.data)<n:raise IncompleteReadError('offline EOF')
  out=bytes(self.data[:n]);del self.data[:n];return out
 def close(self):self.closed=True
class AsyncStream(Stream):
 async def write(self,data):super().write(data)
 async def read_exactly(self,n):return super().read_exactly(n)
 async def close(self):super().close()
CONNECT=bytes([5,0,0,1,127,0,0,1,0,80])
def sync_run(reply,required=True,user='demo',password='test-only-password'):
 s=Stream(reply);c=Socks5SyncConnector(user,password,True,None,required);error=None
 try:c.connect(s,'example.invalid',443)
 except Exception as e:error=e
 return s,error
async def async_run(reply):
 s=AsyncStream(reply);c=Socks5AsyncConnector('demo','test-only-password',True,None,True);error=None
 try:await c.connect(s,'example.invalid',443)
 except Exception as e:error=e
 return s,error
def exercise():
 for tag,run in [('sync',sync_run),('async',lambda data:asyncio.run(async_run(data)))]:
  s,e=run(bytes([5,2,1,0])+CONNECT)
  check(tag+' accepted authenticated flow',e is None,True);check(tag+' only auth offered',s.writes[0]==bytes([5,1,2]),True);check(tag+' auth precedes CONNECT',len(s.writes)==3 and s.writes[1][0]==1 and s.writes[2][:3]==bytes([5,1,0]),True);check(tag+' caller stream retained',s.closed,False)
  for data in [bytes([5,0]),bytes([5,1]),bytes([5,255]),bytes([4,2]),bytes([5,99]),bytes([5,2,1,1]),bytes([5,2,2,0]),bytes([5,2,1]),bytes([5])]:
   s,e=run(data);check(tag+' rejects '+data.hex(),e is not None,True);check(tag+' no CONNECT '+data.hex(),any(x[:3]==bytes([5,1,0]) for x in s.writes),False);check(tag+' failure preserves caller stream '+data.hex(),s.closed,False)
 s,e=sync_run(bytes([5,0])+CONNECT,False);check('optional fallback remains usable',e is None,True)
 s,e=sync_run(bytes([5,2,1,0])+CONNECT,True,'é'*127+'a','key');check('255 UTF8 bytes allowed',e is None,True);check('UTF8 wire length is bytes',s.writes[1][1],255)
 for user,pw in [(None,'x'),('x',None),('','x'),('x',''),('é'*128,'x'),('x','é'*128)]:
  calls=[]
  with patch('python_socks.sync._proxy.connect_tcp',side_effect=lambda **kw:calls.append(kw)):
   p=Proxy(ProxyType.SOCKS5,'127.0.0.1',1080,username=user,password=pw,require_auth=True)
   try:p.connect('example.invalid',443);error=None
   except Exception as ex:error=ex
  check('bad credentials fail before TCP',len(calls),0);check('configuration error typed',isinstance(error,ProxyConfigError),True)
 from python_socks._protocols.socks5 import AuthRequest,AuthMethodsRequest
 secret='test-only-password';check('auth repr hides password',secret in repr(AuthRequest('demo',secret)),False);check('offer repr hides password',secret in repr(AuthMethodsRequest('demo',secret,True)),False)
if __name__=='__main__':
 exercise();r={'passed':sum(x['passed'] for x in checks),'failed':sum(not x['passed'] for x in checks),'checks':checks,'network_accessed':False};print(json.dumps(r,indent=2));open(sys.argv[1],'x',encoding='utf8').write(json.dumps(r,indent=2));sys.exit(bool(r['failed']))

