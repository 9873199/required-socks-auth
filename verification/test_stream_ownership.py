import asyncio
import anyio
import trio
import pytest
from python_socks._connectors.socks5_sync import Socks5SyncConnector
from python_socks._connectors.socks5_async import Socks5AsyncConnector
from python_socks._protocols.errors import ReplyError
class Stream:
 def __init__(self,success):self.buf=bytearray(b'\x05\x02\x01\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x01' if success else b'\x05\x00');self.writes=[];self.closed=False
 def write(self,data):self.writes.append(bytes(data))
 def read_exactly(self,n):out=bytes(self.buf[:n]);del self.buf[:n];assert len(out)==n;return out
 def close(self):self.closed=True
class AStream(Stream):
 async def write(self,data):return super().write(data)
 async def read_exactly(self,n):return super().read_exactly(n)
 async def close(self):return super().close()
@pytest.mark.parametrize('ok',[True,False])
def test_sync_caller_owned_stream_remains_open(ok):
 s=Stream(ok);c=Socks5SyncConnector('u','p',True,None,require_auth=True)
 if ok:c.connect(s,'127.0.0.1',443)
 else:
  with pytest.raises(ReplyError):c.connect(s,'127.0.0.1',443)
 assert not s.closed;assert s.writes[0]==b'\x05\x01\x02';assert len(s.writes)==(3 if ok else 1)
@pytest.mark.parametrize('backend',['asyncio','trio','anyio'])
@pytest.mark.parametrize('ok',[True,False])
def test_async_caller_owned_stream_remains_open(backend,ok):
 async def run():
  s=AStream(ok);c=Socks5AsyncConnector('u','p',True,None,require_auth=True)
  if ok:await c.connect(s,'127.0.0.1',443)
  else:
   with pytest.raises(ReplyError):await c.connect(s,'127.0.0.1',443)
  assert not s.closed;assert s.writes[0]==b'\x05\x01\x02';assert len(s.writes)==(3 if ok else 1)
 if backend=='asyncio':asyncio.run(run())
 elif backend=='trio':trio.run(run)
 else:anyio.run(run)
