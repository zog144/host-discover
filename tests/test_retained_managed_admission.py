"""#41 producer/consumer integration: actual service UID and retained key.

Real AF_UNIX/SCM_RIGHTS admission and supervisor, actual UID/GID 970,
loopback TLS and a synthetic station. Only disposable STATE inspection/path
selection and systemd fencing/configuration are fixture boundaries; the actual
migration executor produces the committed receipt.
"""
import copy
import datetime
import errno
import fcntl
import json
import socket
import ssl
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
import os
import tempfile
import uuid
from contextlib import contextmanager, ExitStack, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from zog.host_install import retained_managed_identity as r, state_admission
from zog.host_install.state_contract import canonical, digest, StateError
from zog.host_discover import admission, approved_binding, retained_admission, beacon, supervisor, recovery
from zog.host_discover.managed import ManagedState
from zog.host_identify import managed, recovery as recovery_proof
from zog.host_install import retained_admission_transport as wire
from zog.host_install.state_provision import prepare_tree
from zog.host_install import retained_migration_executor as executor, beacon_profile
from zog.host_install import nonresident_retained_install as allocation
from test_managed_admission import Station
from zog.host_identify import signatures
from test_retained_managed_identity import (
    BASE, Context, directory_bundle, directory, make_identity, record, service_call,
)

pytestmark = pytest.mark.skipif(os.geteuid() != 0, reason='real service-account proof fixture')


@pytest.mark.parametrize('cross,rollback', [(False,False),(True,False),(False,True)],
                         ids=['allocated-directory','volume','allocated-rollback'])
def test_actual_retained_receipt_and_service_key_consumer(tmp_path, cross, rollback):
    if cross and tmp_path.stat().st_dev == Path('/dev/shm').stat().st_dev:
        pytest.fail('cross-device fixture requires distinct filesystem')
    key = Ed25519PrivateKey.generate()
    station = Station()
    station.approved = True
    ident = dict(host_id=str(uuid.uuid4()), fingerprint=signatures.fingerprint(key.public_key()))
    station.host = ident['host_id']
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    # Bind the station origin before signing the migration plan.
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='zog-retained-test-', dir='/run')))
        root.chmod(0o755)
        tls, traffic = stack.enter_context(station_server(root, station, key.public_key()))
        run_case(tmp_path, cross, key, ident, pem, station, root, tls, traffic, rollback)


def run_case(tmp_path, cross, key, ident, pem, station, root, tls, traffic, rollback):
    bundle = copy.deepcopy(BASE) if cross else directory_bundle()
    b = bundle['bootstrap']
    b['mode'] = 'existing'
    b['registries'][0]['origin'] = tls
    b['initialization'].update(expected_host_uuid=ident['host_id'], expected_fingerprint=ident['fingerprint'])
    bundle['installation']['operation'] = 'migration'
    b['installation_record']['sha256'] = digest(bundle['installation'])
    parent=tmp_path if cross else root
    legacy=parent/'legacy';legacy.mkdir(mode=0o700)
    custody=parent/'custody';custody.mkdir(mode=0o700)
    config=root/'config';config.mkdir(mode=0o755)
    original=legacy/'identity'
    make_identity(original,991,991,pem,ident)
    source_fd=directory(original)
    source=r.observe_identity(source_fd,991,991,**ident)
    class Interrupted(BaseException):pass
    with ExitStack() as local:
        local.callback(os.close,source_fd)
        if not cross:
            selection_dir=root/'selection';selection_dir.mkdir(mode=0o700)
            local_fds=[directory(p) for p in (root,config,selection_dir)]
            for fd in local_fds:local.callback(os.close,fd)
            selected=dict(schema=1,kind=allocation.KIND,**ident,source_uid=991,source_gid=991,
                          root_partuuid=str(uuid.uuid4()),root_filesystem_uuid=str(uuid.uuid4()),
                          root_filesystem_type='xfs',root_retention_verified=True,
                          registries=copy.deepcopy(b['registries']),
                          control_authority=copy.deepcopy(b['control_authority']))
            def backing(bundle):
                assert bundle['marker']['filesystem_uuid']==selected['root_filesystem_uuid']
                assert bundle['marker']['partition_partuuid']==selected['root_partuuid']
            def fence():assert os.geteuid()==0
            def prove(s):
                witness=r.observe_identity(source_fd,991,991,s['host_id'],s['fingerprint'])
                assert executor._worker(991,991,(source_fd,),lambda:r._load_service_key(
                    source_fd,s['host_id'],s['fingerprint'])[1])==witness
                return witness
            def local_apply(**kw):
                return allocation.execute(*local_fds,selected,verify_backing=backing,
                    verify_fenced=fence,verify_identity=prove,**kw)
            def stop_allocation(point):
                if point=='intent-durable':raise Interrupted()
            with pytest.raises(Interrupted):local_apply(checkpoint=stop_allocation)
            intent=selection_dir/allocation.INTENT
            intent_raw=intent.read_bytes();intent_inode=intent.stat().st_ino
            allocated=json.loads(intent_raw)
            assert canonical(allocated)==intent_raw and allocated['selection_sha256']==digest(selected)
            assert allocated['source_witness']==source
            assert not (root/'state').exists() and not list(config.iterdir())
            local_result=local_apply()
            assert local_apply()==local_result
            assert intent.read_bytes()==intent_raw and intent.stat().st_ino==intent_inode
            assert not local_result['identity_created'] and not local_result['identity_migrated']
            assert not local_result['service_started'] and not local_result['control_authorized']
            bundle=allocated['bundle'];b=bundle['bootstrap']
            ids=(b['installation_id'],b['state']['state_volume_id'],
                 bundle['installation']['record_id'],b['initialization']['authorization_id'])
            assert len(set(ids))==4 and all(str(uuid.UUID(x))==x for x in ids)
            assert local_result['bundle_sha256']==digest(bundle)
            assert (local_result['installation_id'],local_result['state_volume_id'])==ids[:2]
            assert local_result['host_id']==ident['host_id'] and local_result['fingerprint']==ident['fingerprint']
            assert (original/'identity.pem').read_bytes()==pem
            config_before={n:(config/n).read_bytes() for n in allocation.NAMES}
            assert all(raw==canonical(bundle[n.removesuffix('.json')]) for n,raw in config_before.items())
            assert not (root/'state/host-discover/identity').exists()
            source=allocated['source_witness']
        pin = dict(schema=1, kind='zog-managed-station-binding', **ident,
                   installation_id=b['installation_id'], state_volume_id=b['state']['state_volume_id'],
                   authority_id=b['control_authority']['authority_id'], registry_id=b['registries'][0]['registry_id'],
                   origin=b['registries'][0]['origin'], station_key_id=signatures.fingerprint(station.key.public_key()))
        plan = dict(schema=1,kind=r.PLAN,migration_id=str(uuid.uuid4()), binding=r._binding(bundle,pin),
                    source=source,move='cross-device-copy' if cross else 'rename',
                    public_key=signatures.public_text(key.public_key()))
        approved = digest(plan)
        pf = record(tmp_path,'plan.json',plan)
        sf = record(tmp_path,'station.json',pin,0o444)
        fds = [pf,sf,directory(legacy),directory(custody)]
        with (tempfile.TemporaryDirectory(dir='/dev/shm') if cross else nullcontext(str(root/'state'))) as stage:
            try:
                Path(stage).chmod(0o755)
                context=Context(Path(stage),bundle)
                fds.append(context.fd)
                if cross:prepare_tree(context,b['state']['state_volume_id'],_verified_migration_stage=True)
                else:allocation.prepared_layout(context)
                home=Path(stage)/'host-discover'
                identity=home/'identity'
                ops=Path(stage)/'host-install'/'operations'
                os.close(record(config,wire.SELECTION,dict(schema=1,kind='zog-managed-retained-selection',
                                                           migration_id=plan['migration_id'],plan_sha256=approved),0o444))
                os.close(record(config,wire.STATION,pin,0o444))
                # Real executor, no hand-created journal, proof or completion.
                # Native systemd fencing and configuration publication are supplied
                # as fixture postconditions; no host /etc or real unit is changed.
                def guard():
                    assert os.geteuid()==0
                def configured():
                    assert (config/wire.STATION).read_bytes()==canonical(pin)
                    if not cross:
                        assert intent.read_bytes()==intent_raw and intent.stat().st_ino==intent_inode
                        assert all((config/n).read_bytes()==raw for n,raw in config_before.items())
                        allocation.prepared_layout(context)
                def apply(**kw):
                    return executor.execute(context,fds[2],fds[3],pf,sf,
                           approved_plan_sha256=approved,verify_fenced=guard,
                           verify_installation=configured,**kw)
                def stop(point):
                    if point==('original-renamed' if rollback else 'receipt-staged'):raise Interrupted()
                with pytest.raises(Interrupted):apply(checkpoint=stop)
                with patch.object(wire,'directory',lambda _:directory(config)):
                    with pytest.raises((OSError,StateError)):
                        state_admission.observe(context)
                if rollback:
                    assert apply(rollback=True)['status']=='rolled-back'
                    assert r.inode(original.stat())==source['identity_inode']
                    assert (original.stat().st_uid,original.stat().st_gid)==(991,991)
                    assert (original/'identity.pem').read_bytes()==pem
                    assert prove(selected)==source and local_apply()==local_result
                    assert intent.read_bytes()==intent_raw and intent.stat().st_ino==intent_inode
                    assert not (ops/executor.COMMITTED).exists()
                    with patch.object(wire,'directory',lambda _:directory(config)):
                        with pytest.raises((OSError,StateError)):state_admission.observe(context)
                    assert not traffic['nonces'] and traffic['heartbeats']==0
                    return
                result=apply()
                assert result['status']=='committed'
                assert result['fingerprint']==ident['fingerprint']
                assert result['service_started'] is False
                receipt_path=ops/executor.COMMITTED/r.FILE
                receipt=r.decode(receipt_path.read_bytes())
                assert receipt['binding']==r._binding(bundle,pin)
                assert receipt['plan_sha256']==approved and receipt['source']==source
                assert receipt['binding']['bundle_sha256']==digest(bundle)
                if not cross:
                    assert (receipt['binding']['installation_id'],receipt['binding']['state_volume_id'],
                            bundle['installation']['record_id'],receipt['binding']['authorization_id'])==ids
                idfd=directory(identity);fds.append(idfd)
                assert [identity.stat().st_dev,identity.stat().st_ino]==receipt['final']['identity_inode']
                assert (identity.stat().st_dev!=source['identity_inode'][0])==cross
                assert not original.exists()
                custody_original=custody/('retained-'+plan['migration_id'])/'original'
                if cross:
                    assert [custody_original.stat().st_dev,custody_original.stat().st_ino]==source['identity_inode']
                else:
                    assert [identity.stat().st_dev,identity.stat().st_ino]==source['identity_inode']
                state_inode=r.inode(os.fstat(context.fd))
                def recheck():
                    assert r.inode(os.fstat(context.fd))==state_inode
                    if os.geteuid()==0:assert r.inode(Path(stage).stat())==state_inode
                context.recheck=recheck
                @contextmanager
                def inspect_fixture():yield context
                @contextmanager
                def fixture_path(_):yield idfd
                # Root observation and both socket servers use the actual implementations.
                tamper=[False]; rejected=[]
                original_send=wire.send
                def send(connection,response,descriptors):
                    if tamper[0]:
                        response=dict(response,nonce='0'*64)
                    return original_send(connection,response,descriptors)
                with ExitStack() as stack:
                    for obj,name,val in (
                        (wire,'directory',lambda _:directory(config)),
                        (state_admission,'directory',lambda _:directory(root)),
                        (state_admission,'inspect_live',inspect_fixture),
                        (supervisor,'directory',lambda _:directory(root)),
                        (supervisor,'inspect_live',inspect_fixture),
                        (approved_binding,'PATH',str(config/wire.STATION)),
                        (r.initialization,'directory_fd',fixture_path),
                        (wire,'send',send),
                    ):stack.enter_context(patch.object(obj,name,val))
                    stack.enter_context(patch.dict(os.environ,{'SSL_CERT_FILE':str(root/'ca.pem')}))
                    projection=state_admission.observe(context)['receipt']
                    assert projection['receipt_sha256']==digest(receipt)
                    assert all(projection[k]==receipt['binding'][k] for k in ('host_id','fingerprint','installation_id','state_volume_id','authorization_id','station_key_id'))
                    prepared=beacon_profile.prepare(context,b['state']['state_volume_id'],supervisor)
                    assert prepared['status']=='beacon-profile-prepared'
                    assert beacon_profile.prepare(context,b['state']['state_volume_id'],supervisor)==prepared
                    stack.enter_context(local_listener(root/'admission.sock',state_admission.serve_connection,rejected))
                    stack.enter_context(local_listener(root/'beacon.sock',supervisor.serve_connection,rejected))

                    def state():
                        s=ManagedState();s.context=context;s.started=True
                        return s

                    def client(case):
                        # This wrapper observes the real client context manager;
                        # it neither creates nor replaces any descriptor/response.
                        actual=state_admission.request_retained_live
                        received=[]
                        @contextmanager
                        def tracked(ctx):
                            pair=None
                            try:
                                with actual(ctx) as (obs,a,b):
                                    pair=(a,b);received.append(pair)
                                    assert obs['receipt']==projection
                                    for fd in pair:
                                        assert fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC
                                    yield obs,a,b
                            finally:
                                if pair:
                                    for fd in pair:
                                        with pytest.raises(OSError) as exc:os.fstat(fd)
                                        assert exc.value.errno==errno.EBADF
                        before=set(os.listdir('/proc/self/fd'))
                        with patch.object(state_admission,'request_retained_live',tracked):
                            s=state()
                            if case=='valid':
                                s._approved_retained=True
                                result=admission.verify_existing(s)
                                assert result['receipt']==projection and len(received)==2
                                assert signatures.fingerprint(s._key.public_key())==ident['fingerprint']
                                result=ident
                            elif case=='exception':
                                with pytest.raises(RuntimeError,match='consumer aborted'):
                                    with state_admission.request_retained_live(context) as (_,a,b):
                                        assert a!=b
                                        raise RuntimeError('consumer aborted')
                                assert len(received)==1
                                result='closed'
                            elif case=='heartbeat':
                                runtime=beacon.ApprovedBeacon(s)
                                original_fail=runtime.fail
                                errors=[]
                                def explain(error):
                                    errors.append(repr(error))
                                    return original_fail(error)
                                runtime.fail=explain
                                try:
                                    runtime.open()
                                    runtime.tick()
                                    result=runtime.current_binding()
                                    assert result['exp']>time.time()
                                    assert result['host_id']==ident['host_id']
                                    assert result['fingerprint']==ident['fingerprint']
                                    assert result['station_key_id']==pin['station_key_id']
                                    assert result['installation_id']==pin['installation_id']
                                    assert result['state_volume_id']==pin['state_volume_id']
                                    runtime.finish()
                                except Exception as exc:
                                    raise AssertionError(f'heartbeat failed: {errors!r}; {exc!r}') from exc
                                finally:runtime.close()
                            elif case=='lost':
                                runtime=beacon.ApprovedBeacon(s).open()
                                try:
                                    with pytest.raises(StateError,match='managed-http-refused'):runtime.tick()
                                    assert runtime.verified_binding is None
                                    result='lost'
                                finally:runtime.close()
                            elif case=='recovery':
                                result=recovery.evidence(s,traffic['operation'])
                            else:
                                s._approved_retained=case!='generic'
                                with pytest.raises(StateError) as exc:admission.verify_existing(s)
                                assert s._key is None
                                result=exc.value.code
                            s._key=None
                        assert set(os.listdir('/proc/self/fd'))==before
                        return result

                    def run(case):
                        result=service_call(970,970,lambda:client(case))
                        assert 'result' in result,(case,result,traffic['errors'],rejected)
                        return result['result']
                    assert run('valid')==ident
                    assert run('exception')=='closed'
                    assert run('generic')=='retained-admission-selection'
                    # A real wrong kernel peer can reach the socket via its group,
                    # but must not get a positive response or SCM_RIGHTS.
                    def wrong_peer():
                        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
                            c.settimeout(5);c.connect(str(root/'admission.sock'))
                            c.sendall(canonical(dict(schema=1,kind=wire.REQUEST,nonce='a'*64)))
                            c.shutdown(socket.SHUT_WR)
                            try: data,anc,*_=c.recvmsg(4096,socket.CMSG_SPACE(8))
                            except ConnectionResetError:return True
                            assert not data and not anc
                        return True
                    assert service_call(971,970,wrong_peer)=={'result':True}
                    assert any(code=='admission-peer' for code in rejected)
                    tamper[0]=True
                    try:assert run('nonce')=='retained-admission-refused'
                    finally:tamper[0]=False
                    # Real hold / record substitution, not a substituted observation.
                    hold=ops/'recovery-hold.json';hold.write_bytes(b'{}');hold.chmod(0o600)
                    try:assert run('hold')=='retained-admission-refused'
                    finally:hold.unlink()
                    other=Ed25519PrivateKey.generate().private_bytes(
                        serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
                    assert len(other)==len(pem)
                    (identity/'identity.pem').write_bytes(other)
                    try:assert run('substituted')!='retained-admission-selection'
                    finally:(identity/'identity.pem').write_bytes(pem)
                    # Root-owned but foreign receipt cannot be used by either listener.
                    original_receipt=receipt_path.read_bytes()
                    foreign=copy.deepcopy(receipt)
                    foreign['binding']['authorization_id']=str(uuid.uuid4())
                    receipt_path.write_bytes(canonical(foreign))
                    try:
                        assert run('foreign-receipt')=='retained-admission-refused'
                        with pytest.raises(StateError):supervisor.prepare(context,b['state']['state_volume_id'])
                    finally:receipt_path.write_bytes(original_receipt)
                    assert not traffic['nonces']
                    # Lose the first accepted session before local signer/checkpoint
                    # publication, then reconcile with the protected signer.
                    traffic['lose']=True
                    assert run('lost')=='lost'
                    saved=json.loads((home/'control/managed.json').read_text())
                    row=saved['registries']['primary']
                    assert row['public_key'] is None and row['previous'] is None and row['pending']
                    with supervisor.ledger(context) as (_,value):old=copy.deepcopy(value)
                    operation=str(uuid.uuid4());traffic['operation']=operation
                    evidence=run('recovery')
                    args=(context,old['revision'],old['run']['id'],operation,evidence,'Fixture expired first session')
                    with pytest.raises(StateError,match='recovery-trust'):
                        recovery.apply(*args,station_fingerprint='0'*64)
                    wrong=Ed25519PrivateKey.generate()
                    bad=dict(evidence,public_key=signatures.public_text(wrong.public_key()),
                             evidence=managed.sign(traffic['recovery_claims'],wrong,recovery_proof.TYPE))
                    with pytest.raises(StateError,match='recovery-trust'):
                        recovery.apply(*args[:4],bad,args[5])
                    assert json.loads((home/'control/managed.json').read_text())==saved
                    assert recovery.apply(*args)['status']=='session-reconciled'
                    with supervisor.ledger(context) as (_,value):reconciled=copy.deepcopy(value)
                    supervisor.reset(context,reconciled['revision'],reconciled['run']['id'],'Fixture verified recovery')
                    first=run('heartbeat')
                    assert first['epoch']==2 and first['checkpoint']==station.previous['checkpoint']
                    second=run('heartbeat')
                    assert second['epoch']==3 and second['checkpoint']==station.previous['checkpoint']
                    assert traffic['heartbeats']==2 and not traffic['errors']
                    assert len(set(traffic['nonces']))==len(traffic['nonces'])
                    with supervisor.ledger(context) as (_,value):assert value['run'] is None and value['fault'] is None
                    assert not any((identity/name).exists() for name in
                                   ('initialization.json','prepared-key.pem','receipt.json'))
                    assert not original.exists()
                    assert custody_original.exists()==cross
                    assert receipt_path.read_bytes()==canonical(receipt)
                    configured()
                    assert state_admission.observe(context)['receipt']==projection
            finally:
                for fd in reversed(fds):os.close(fd)


def test_missing_protected_transport_fails_before_consumer(monkeypatch):
    bundle=directory_bundle()
    bundle['bootstrap']['mode']='existing'
    bundle['installation']['operation']='migration'
    context=SimpleNamespace(bundle=bundle)
    monkeypatch.delattr(state_admission,'request_retained_live',raising=False)
    with pytest.raises(StateError,match='retained-admission-unavailable'):
        retained_admission.require_transport(context)


@contextmanager
def local_listener(path,handler,rejected):
    """Real root-owned socket; no SO_PEERCRED or protocol substitution."""
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
        listener.bind(str(path));os.chown(path,0,970);path.chmod(0o660)
        listener.listen(8);listener.settimeout(0.1)
        stop=threading.Event();errors=[]
        def serve():
            while not stop.is_set():
                try:c,_=listener.accept()
                except socket.timeout:continue
                with c:
                    try:handler(c)
                    except StateError as exc:rejected.append(exc.code)
                    except Exception as exc:errors.append(repr(exc))
        thread=threading.Thread(target=serve,daemon=True);thread.start()
        try:yield
        finally:
            stop.set();thread.join(10)
            assert not thread.is_alive() and not errors,errors


@contextmanager
def station_server(root,station,host_public):
    """Actual HTTPS and Host HTTP-signature verification; synthetic station DB."""
    private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')])
    now=datetime.datetime.now(datetime.timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(private.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-datetime.timedelta(minutes=1))
          .not_valid_after(now+datetime.timedelta(hours=1))
          .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),False)
          .add_extension(x509.BasicConstraints(ca=True,path_length=None),True)
          .sign(private,hashes.SHA256()))
    cp=root/'ca.pem';cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM));cp.chmod(0o444)
    kp=root/'tls.pem';kp.write_bytes(private.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,serialization.NoEncryption()));kp.chmod(0o600)
    traffic=dict(lose=False,heartbeats=0,errors=[],nonces=[],operation=None)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            try:
                raw=self.rfile.read(int(self.headers['Content-Length']))
                nonce,_=signatures.verify(origin+self.path,'POST',self.headers,raw,host_public,station.host)
                traffic['nonces'].append(nonce)
                body=json.loads(raw)
                if self.path.endswith('/managed-session/'):
                    assert self.path==f'/api/hosts/{station.host}/managed-session/'
                    # Station fixture only needs the public key to calculate fingerprint.
                    result=station.post(origin+self.path,body,SimpleNamespace(public_key=lambda:host_public),station.host,None)
                    if traffic['lose']:
                        traffic['lose']=False
                        # Model an accepted but expired first session, whose
                        # signed reply is never delivered to the consumer.
                        station.last['iat']=int(time.time())-301
                        station.last['exp']=int(time.time())-1
                        traffic['expired_session']=managed.sign(station.last,station.key,managed.SESSION_TYPE)
                        self.send_response(409);self.end_headers();return
                elif self.path.endswith('/managed-recovery/'):
                    assert self.path==f'/api/hosts/{station.host}/managed-recovery/'
                    pending=body['pending'];now=int(time.time())
                    claims=dict(iss=origin,aud=pending['authority_id'],sub=station.host,
                        operation_id=body['operation_id'],journal_sha256=body['journal_sha256'],
                        request_sha256=recovery_proof.digest(pending),
                        fingerprint=signatures.fingerprint(host_public),
                        installation_id=pending['installation_id'],state_volume_id=pending['state_volume_id'],
                        registry_id=pending['registry_id'],iat=now,exp=now+300,jti=body['operation_id'],
                        epoch=station.previous['epoch'],checkpoint=station.previous['checkpoint'],
                        session_expired_at=station.last['exp'])
                    assert station.last['exp']<now
                    traffic['recovery_claims']=claims
                    result=dict(version=1,public_key=signatures.public_text(station.key.public_key()),
                                evidence=managed.sign(claims,station.key,recovery_proof.TYPE))
                else:
                    assert self.path==f'/api/hosts/{station.host}/heartbeat/'
                    report=body['host_generation']
                    assert report['installation']['installation_mode']=='non-resident'
                    assert report['installation']['operation']=='migration' and report['selected_slot'] is None
                    result=station.post(origin+self.path,body,SimpleNamespace(public_key=lambda:host_public),station.host,None)
                    traffic['heartbeats']+=1
                self.send_response(200);self.end_headers();self.wfile.write(json.dumps(result).encode())
            except Exception as exc:
                traffic['errors'].append(repr(exc))
                self.send_response(500);self.end_headers()
    server=HTTPServer(('127.0.0.1',0),Handler)
    origin=f'https://localhost:{server.server_port}'
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cp,kp)
    server.socket=context.wrap_socket(server.socket,server_side=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:yield origin,traffic
    finally:server.shutdown();server.server_close();thread.join(5)
