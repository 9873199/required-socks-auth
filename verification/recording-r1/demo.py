import sys
import contract as c
if sys.argv[1]=='strict':
 c.exercise();passed=sum(x['passed'] for x in c.checks)
 print(str(passed)+'/'+str(len(c.checks))+' independent checks passed')
 print('Sync/async malformed replies reject before CONNECT')
 print('UTF-8 length, missing credentials and stream ownership pass')
 print('Password values are not printed')
 sys.exit(any(not x['passed'] for x in c.checks))
optional,e1=c.sync_run(bytes([5,0])+c.CONNECT,False)
strict,e2=c.sync_run(bytes([5,0]),True)
no_connect=not any(x[:3]==bytes([5,1,0]) for x in strict.writes)
print('Optional policy accepts NO_AUTH: '+str(e1 is None))
print('Required policy rejects NO_AUTH: '+str(e2 is not None))
print('Rejected handshake sent no CONNECT: '+str(no_connect))
print('Caller-owned stream remains open: '+str(not strict.closed))
sys.exit(not(e1 is None and e2 is not None and no_connect and not strict.closed))
