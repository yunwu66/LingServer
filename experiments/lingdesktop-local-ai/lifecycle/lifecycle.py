"""LingServer integration, mounted only by an authorized platform initializer.
No user-supplied commands, paths, service names, quota settings or approval flags.
The signer/approval ledger and supervisor are owned by the deployment platform.
"""
import hashlib, json, os, tempfile, fcntl, re
from pathlib import Path

SERVICE="linginference"
PROGRAM="ling-inference"
HERE=Path(__file__).resolve().parent
SPEC=json.loads((HERE/'base'/'linginference.registry.json').read_text())['services'][SERVICE]
ALLOWED={"install","start","stop","update","rollback","uninstall"}
FILES=frozenset("check_service.py ground_prompt.py infer_client.py ld2_vision.py ling_inference.py pins.json worker_guard.py LICENSE-conductor.txt".split())
def require(condition,why):
    if not condition:raise RuntimeError(why)
def digest(files):
    require(set(files)==FILES,"unexpected release contents")
    h=hashlib.sha256()
    for k,v in sorted(files.items()):
        require(type(v) is str and len(v.encode())<=SPEC["max_file_bytes"],"invalid file")
        h.update(k.encode()+b'\0'+v.encode()+b'\0')
    return h.hexdigest()
def atomic(p,obj):
    raw=json.dumps(obj,sort_keys=True,ensure_ascii=False,indent=2).encode()
    fd,tmp=tempfile.mkstemp(dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            if p.exists():
                old=p.stat()
                require(not p.is_symlink() and old.st_nlink==1,"unsafe file")
                os.fchmod(f.fileno(),old.st_mode&0o777)
                if (os.geteuid(),os.getegid())!=(old.st_uid,old.st_gid):
                    os.fchown(f.fileno(),old.st_uid,old.st_gid)
            f.write(raw); f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
        d=os.open(p.parent,os.O_DIRECTORY|os.O_RDONLY)
        try:os.fsync(d)
        finally:os.close(d)
    finally:Path(tmp).unlink(missing_ok=True)
def decode(p):
    def strict(pairs):
        require(len(dict(pairs))==len(pairs),"duplicate key")
        return dict(pairs)
    require(p.is_file() and not p.is_symlink(),"unknown file")
    return json.loads(p.read_bytes(),object_pairs_hook=strict)

class Manager:
    """Host must serialize registry edits and block legacy writes for the new service."""
    def __init__(self,registry,protected_state,broker,validate_spec):
        self.registry=Path(registry)
        self.state=Path(protected_state)/'inference-manager.json'
        self.b=broker
        self.validate=validate_spec
    def status(self):
        return decode(self.state) if self.state.exists() else dict(generation=0,release="",previous="",running=False)
    def execute(self,actor,action,generation,release="",ticket=""):
        require(action in ALLOWED and type(generation)==int and generation>=0 and actor,"invalid call")
        require(re.fullmatch('[a-f0-9]{64}',release) if action in ('install','update') else release=="","invalid release")
        require(self.b is not None,"missing platform authority")
        lock=self.state.with_suffix('.lock')
        with lock.open("a+") as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            return self._apply(actor,action,generation,release,ticket)
    def _apply(self,actor,op,g,release,ticket):
        old=self.status()
        require(g==old['generation'] and not old.get('pending'),"stale or incomplete transaction")
        raw=decode(self.registry)
        entries=raw['services']
        require(isinstance(entries,dict),"invalid registry")
        active=old['release']
        require((SERVICE in entries)==bool(active),"registry drift")
        if active:require(entries[SERVICE]==SPEC,"unexpected registration")
        require((op=='install')==bool(not active),"lifecycle order")
        require(self.b.current()==(active,old['running']),"supervisor drift")
        require(self.b.fenced() is True,"unprotected service")
        if op=='rollback':release=old['previous']
        elif op=='uninstall':release=""
        elif op in ('start','stop'):release=active
        require(bool(release) or op=='uninstall',"no rollback target")
        if op in ('update','rollback'):require(release!=active,"same release")
        if op in ('start','stop'):require(old['running']==(op=='stop'),"invalid service state")
        running=op=='start' or (old['running'] and op in ('rollback','update'))
        self.validate(SERVICE,SPEC.copy())
        # Approval binds the actor, operation, registry, generation and both release hashes.
        intent=dict(actor=actor,action=op,service=SERVICE,generation=g,old=active,new=release,
                    registry=hashlib.sha256(self.registry.read_bytes()).hexdigest())
        require(self.b.authorize_once(ticket,intent) is True,"approval denied")
        if op not in ('stop','uninstall'):
            require(digest(self.b.read_release(release))==release,"artifact mismatch")
            require(self.b.admitted(release) is True,"kernel checks or acceptance incomplete")
            if running:require(self.b.resources_ok() is True,"missing headroom")
        previous=active if op in ('update','rollback') else (old['previous'] if release else "")
        new=dict(release=release,previous=previous,running=running,generation=g+1)
        # An interrupted change remains fenced until privileged reconciliation.
        require(self.b.audit('begin',intent) is True,"audit unavailable")
        atomic(self.state,dict(old,pending=intent))
        written=None
        try:
            if old['running']:self.b.stop()
            if release!=active:self.b.switch_verified(release)
            if op in ('install','uninstall'):
                require(decode(self.registry)==raw,"concurrent edit")
                clone=json.loads(json.dumps(raw))
                if release:clone['services'][SERVICE]=SPEC
                else:del clone['services'][SERVICE]
                atomic(self.registry,clone)
                written=clone
            if running:
                self.b.start()
                require(self.b.healthy(release) is True,"health check")
            require(self.b.current()==(release,running),"supervisor mismatch")
            require(self.b.audit('commit',intent) is True,"audit failed")
            atomic(self.state,new)
            return new
        except Exception:
            # Never run an unverified fallback. Keep pending journal on failed recovery.
            self.b.stop()
            if written is not None:
                require(decode(self.registry)==written,"concurrent edit, recovery required")
                atomic(self.registry,raw)
            if self.b.current()[0]!=active:self.b.switch_verified(active)
            if old['running']:
                require(self.b.admitted(active) is True and self.b.resources_ok() is True,"manual recovery")
                self.b.start()
                require(self.b.healthy(active) is True,"fallback unhealthy")
            require(self.b.current()==(active,old['running']),"recovery incomplete")
            require(self.b.audit('reverted',intent) is True,"audit unavailable")
            atomic(self.state,dict(old,generation=g+1))
            raise

def register(mcp,manager):
    from mcp_contract import require as oauth
    from mcp.types import ToolAnnotations
    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False,destructiveHint=True,idempotentHint=False,openWorldHint=False))
    def svc_inference(action:str,generation:int,release:str="",ticket:str="")->dict:
        """Execute one pre-approved LingInference operation. No credentials or commands accepted."""
        return manager.execute(oauth(),action,generation,release,ticket)
