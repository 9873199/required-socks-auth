import asyncio,importlib,inspect,json,sys
from unittest.mock import patch
rows=[]
class StopBeforeNetwork(Exception):pass
async def probe(module):
 public=importlib.import_module(module);obj=public.Proxy.from_url('socks5://user:test-only@127.0.0.1:1080',require_auth=True);owner=importlib.import_module(type(obj).__module__);seen=[]
 def capture(**kw):seen.append(kw['require_auth']);raise StopBeforeNetwork()
 method=getattr(obj,'_connect',obj.connect)
 try:
  with patch.object(owner,'create_connector',capture):
   result=method(dest_host='example.invalid',dest_port=443)
   if inspect.isawaitable(result):await result
 except StopBeforeNetwork:pass
 rows.append({'backend':module,'handshake_factory_received_require_auth':seen==[True]})
for module in ['python_socks.sync','python_socks.sync.v2','python_socks.async_.asyncio','python_socks.async_.asyncio.v2','python_socks.async_.trio','python_socks.async_.trio.v2','python_socks.async_.anyio','python_socks.async_.anyio.v2']:asyncio.run(probe(module))
assert all(r['handshake_factory_received_require_auth'] for r in rows)
open(sys.argv[1],'x').write(json.dumps({'checks':rows,'passed':8,'network_opened':False},indent=2));print('8 backend options reach handshake factory; no network opened')
