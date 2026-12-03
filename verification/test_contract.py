import contextlib,importlib,socket,threading,time,asyncio
import pytest
import anyio
import trio
from python_socks import ProxyType,ProxyError,ProxyConfigurationError

MODES=['sync','sync.v2','asyncio','asyncio.v2','trio','trio.v2','anyio-asyncio','anyio-asyncio.v2','anyio-trio','anyio-trio.v2']
class ProxyWire:
 def __init__(self,case='success'):
  self.case=case;self.frames=[];self.error=None;self.done=threading.Event();self.auth_started=threading.Event();self.listener=socket.socket();self.listener.bind(('127.0.0.1',0));self.listener.listen(1);self.listener.settimeout(4);self.port=self.listener.getsockname()[1];self.thread=threading.Thread(target=self.serve,daemon=True);self.thread.start()
 def read(self,c,n):
  out=b''
  while len(out)<n:
   x=c.recv(n-len(out))
   if not x:raise EOFError()
   out+=x
  return out
 def serve(self):
  try:
   c,_=self.listener.accept()
   with c:
    c.settimeout(4);head=self.read(c,2);methods=self.read(c,head[1]);self.frames.append(('greeting',head+methods))
    if self.case=='noauth':c.sendall(b'\x05\x00')
    elif self.case=='badver':c.sendall(b'\x04\x02')
    else:c.sendall(b'\x05\x02')
    if self.case in ('noauth','badver','unoffered'):
     extra=c.recv(1024)
     if extra:self.frames.append(('unexpected',extra))
     return
    auth=self.read(c,2);username=self.read(c,auth[1]);n=self.read(c,1)[0];password=self.read(c,n);self.frames.append(('auth-lengths',(auth[0],len(username),len(password))));self.auth_started.set()
    if self.case=='authbad':c.sendall(b'\x02\x00')
    elif self.case=='authfail':c.sendall(b'\x01\x01')
    elif self.case=='cancel':
     extra=c.recv(1024)
     if extra:self.frames.append(('unexpected',extra))
     return
    else:c.sendall(b'\x01\x00')
    if self.case in ('authbad','authfail'):
     extra=c.recv(1024)
     if extra:self.frames.append(('unexpected',extra))
     return
    header=self.read(c,4);assert header[:3]==b'\x05\x01\x00'
    if header[3]==1:addr=self.read(c,4)
    elif header[3]==3:addr=self.read(c,self.read(c,1)[0])
    elif header[3]==4:addr=self.read(c,16)
    else:raise AssertionError('bad address')
    port=self.read(c,2);self.frames.append(('connect',(header,addr,port)));c.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x01');extra=c.recv(1024)
    if extra:self.frames.append(('unexpected',extra))
  except EOFError:pass
  except BaseException as ex:self.error=ex
  finally:self.listener.close();self.done.set()
 def close(self):
  self.thread.join(5)
  if self.thread.is_alive():raise AssertionError('fixture thread leaked')
  if self.error:raise self.error

def module_for(mode):
 if mode.startswith('sync'):return importlib.import_module('python_socks.'+mode)
 if mode.startswith('anyio-'):return importlib.import_module('python_socks.async_.anyio'+('.v2' if mode.endswith('.v2') else ''))
 return importlib.import_module('python_socks.async_.'+mode)

def run(mode,server,*,strict=True,credentials=True,cancel=False):
 make_proxy=lambda: module_for(mode).Proxy(ProxyType.SOCKS5,'127.0.0.1',server.port,username='用戶' if credentials else None,password='合成密码' if credentials else None,require_auth=strict)
 if mode.startswith('sync'):
  proxy=make_proxy()
  stream=proxy.connect('example.invalid',443,timeout=2);stream.close();return
 async def main():
  proxy=make_proxy()
  if cancel:
   if mode.startswith('asyncio'):
    task=asyncio.create_task(proxy.connect('example.invalid',443,timeout=3))
    while not server.auth_started.is_set():await asyncio.sleep(.005)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):await task
   else:
    with anyio.move_on_after(.3) as scope:await proxy.connect('example.invalid',443,timeout=3)
    assert scope.cancel_called
   return
  stream=await proxy.connect('example.invalid',443,timeout=2)
  if mode.startswith('trio') and not mode.endswith('.v2'):stream.close()
  else:
   result=stream.close() if hasattr(stream,'close') else stream.aclose()
   if hasattr(result,'__await__'):await result
 if mode.startswith('asyncio'):asyncio.run(main())
 elif mode.startswith('trio'):trio.run(main)
 else:anyio.run(main,backend='trio' if mode.startswith('anyio-trio') else 'asyncio')

@pytest.mark.parametrize('mode',MODES)
def test_real_wire_strict_success_utf8(mode):
 s=ProxyWire()
 try:run(mode,s)
 finally:s.close()
 assert s.frames[0]==('greeting',b'\x05\x01\x02');assert [x[0] for x in s.frames]==['greeting','auth-lengths','connect'];assert s.frames[1][1]==(1,len('用戶'.encode()),len('合成密码'.encode()))

@pytest.mark.parametrize('mode',MODES)
@pytest.mark.parametrize('case',['noauth','badver','authbad','authfail'])
def test_reject_before_connect_and_close(mode,case):
 s=ProxyWire(case)
 try:
  with pytest.raises(ProxyError) as ex:run(mode,s)
  assert '合成密码' not in str(ex.value) and '合成密码' not in repr(ex.value)
 finally:s.close()
 assert 'connect' not in [x[0] for x in s.frames] and 'unexpected' not in [x[0] for x in s.frames]

@pytest.mark.parametrize('mode',MODES)
def test_legacy_without_credentials_rejects_unoffered_auth(mode):
 s=ProxyWire('unoffered')
 try:
  with pytest.raises(ProxyError):run(mode,s,strict=False,credentials=False)
 finally:s.close()
 assert s.frames==[('greeting',b'\x05\x01\x00')]

@pytest.mark.parametrize('mode',[m for m in MODES if not m.startswith('sync')])
def test_cancel_during_auth_closes_created_connection(mode):
 s=ProxyWire('cancel')
 try:run(mode,s,cancel=True)
 finally:s.close()
 assert [x[0] for x in s.frames]==['greeting','auth-lengths']

@pytest.mark.parametrize('mode',MODES)
@pytest.mark.parametrize('username,password',[(None,'x'),('x',None),('x','用'*86)])
def test_invalid_configuration_has_no_tcp_attempt(mode,username,password):
 listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(.03)
 make_proxy=lambda: module_for(mode).Proxy(ProxyType.SOCKS5,'127.0.0.1',listener.getsockname()[1],username=username,password=password,require_auth=True)
 async def main():
  with pytest.raises(ProxyConfigurationError):await make_proxy().connect('example.invalid',443,timeout=1)
 try:
  if mode.startswith('sync'):
   with pytest.raises(ProxyConfigurationError):make_proxy().connect('example.invalid',443,timeout=1)
  elif mode.startswith('asyncio'):asyncio.run(main())
  elif mode.startswith('trio'):trio.run(main)
  else:anyio.run(main,backend='trio' if mode.startswith('anyio-trio') else 'asyncio')
  with pytest.raises(socket.timeout):listener.accept()
 finally:listener.close()
