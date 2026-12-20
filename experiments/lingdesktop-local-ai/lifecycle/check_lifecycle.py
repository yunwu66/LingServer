import tempfile,json,hashlib,sys
from pathlib import Path
from lifecycle import Manager,FILES,SPEC,HERE,digest,decode,atomic,SERVICE
class Fixture:
 def __init__(self):
  self.files={k:(HERE/'base'/k).read_text() for k in FILES}
  first=digest(self.files)
  v2=dict(self.files);v2["check_service.py"]+='\n# fixture version 2\n'
  self.versions={first:self.files,digest(v2):v2}
  self.live="";self.running=False;self.fail=False;self.allow=True;self.memory=True;self.tickets=set();self.events=[]
 def current(self):return self.live,self.running
 def fenced(self):return True
 def authorize_once(self,t,intent):
  if t not in self.tickets:return False
  self.tickets.remove(t);return True
 def audit(self,k,v):self.events.append(k);return True
 def read_release(self,s):return self.versions[s]
 def admitted(self,s):return self.allow
 def start(self):self.running=True
 def resources_ok(self):return self.memory
 def stop(self):self.running=False
 def switch_verified(self,s):
  if s:assert digest(self.versions[s])==s
  self.live=s
 def healthy(self,s):
  if self.fail:self.fail=False;return False
  return self.running and self.live==s

def test():
 with tempfile.TemporaryDirectory() as td:
  base=Path(td);registry=base/'registry.json'
  check=lambda name,spec: (name==SERVICE and spec==SPEC) or sys.exit(2)
  initial=dict(services=dict(existing=dict(untouched=True)))
  if '--ai1' in sys.argv:
   sys.path.insert(0,'/opt/lingserver-v2/app')
   from managed_services import _validate_spec as check
   initial=decode(Path('/opt/lingserver-v2/app/managed-services.json'))
  atomic(registry,initial)
  f=Fixture()
  m=Manager(registry,base,f,check)
  a,b=f.versions
  tickets=[]
  def call(op,r="",ticket=None,gen=None):
   if ticket is None:
    ticket='T'+str(len(tickets))
    tickets.append(ticket);f.tickets.add(ticket)
   return m.execute('owner',op,m.status()['generation'] if gen is None else gen,r,ticket)
  errors=[]
  def deny(*args,**kw):
   try:call(*args,**kw)
   except RuntimeError as e:errors.append(str(e));return
   raise AssertionError(args)
  deny("install",a,ticket='none')
  f.allow=False;deny('install',a);f.allow=True
  call('install',a)
  assert decode(registry)['services'][SERVICE]==SPEC and f.current()==(a,False)
  deny('start',ticket=tickets[-1])
  deny('start',gen=0)
  f.memory=False;deny('start');f.memory=True
  call('start')
  f.fail=True;deny('update',b)
  assert f.current()==(a,True)
  call('update',b)
  assert f.current()==(b,True)
  call('rollback')
  assert f.current()==(a,True)
  call('stop')
  f.versions[b]['pins.json']+=' '
  deny('update',b)
  call('uninstall')
  assert decode(registry)==initial and f.current()==('',False)
  print(json.dumps(dict(operations=6,auto_revert=True,negative=errors,existing_unchanged=True,using_lingserver_validator='--ai1' in sys.argv,supervisor='simulated')))
if __name__=='__main__':test()
