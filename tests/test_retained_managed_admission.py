"""#41 producer/consumer integration: actual service UID and retained key.

The root-authenticated SCM_RIGHTS transport is not implemented by #41 yet.
Only that wire boundary and the fixture canonical path are substituted.
"""
import copy
import os
import shutil
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from zog.host_install import retained_managed_identity as r, state_admission
from zog.host_install.state_contract import canonical, digest, StateError
from zog.host_discover import admission, approved_binding, retained_admission
from zog.host_identify import signatures
from test_retained_managed_identity import (
    BASE, Context, directory_bundle, directory, make_identity, record, service_call,
)

pytestmark = pytest.mark.skipif(os.geteuid() != 0, reason='real service-account proof fixture')


@pytest.mark.parametrize('cross', [False, True])
def test_actual_retained_receipt_and_service_key_consumer(tmp_path, cross):
    if cross and tmp_path.stat().st_dev == Path('/dev/shm').stat().st_dev:
        pytest.fail('cross-device fixture requires distinct filesystem')
    key = Ed25519PrivateKey.generate()
    station = Ed25519PrivateKey.generate()
    ident = dict(host_id=str(uuid.uuid4()), fingerprint=signatures.fingerprint(key.public_key()))
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    bundle = copy.deepcopy(BASE) if cross else directory_bundle()
    b = bundle['bootstrap']
    b['mode'] = 'existing'
    b['initialization'].update(expected_host_uuid=ident['host_id'], expected_fingerprint=ident['fingerprint'])
    bundle['installation']['operation'] = 'migration'
    b['installation_record']['sha256'] = digest(bundle['installation'])
    pin = dict(schema=1, kind='zog-managed-station-binding', **ident,
               installation_id=b['installation_id'], state_volume_id=b['state']['state_volume_id'],
               authority_id=b['control_authority']['authority_id'], registry_id=b['registries'][0]['registry_id'],
               origin=b['registries'][0]['origin'], station_key_id=signatures.fingerprint(station.public_key()))
    original = tmp_path/'original'
    make_identity(original, 991, 991, pem, ident)
    source_fd = directory(original)
    source = r.observe_identity(source_fd,991,991,**ident)
    plan = dict(schema=1,kind=r.PLAN,migration_id=str(uuid.uuid4()), binding=r._binding(bundle,pin),
                source=source,move='cross-device-copy' if cross else 'rename',
                public_key=signatures.public_text(key.public_key()))
    approved = digest(plan)
    pf = record(tmp_path,'plan.json',plan)
    sf = record(tmp_path,'station.json',pin,0o444)
    proof = service_call(991,991,lambda:r.proof(source_fd,pf,approved,phase='source'))
    assert 'result' in proof, proof
    sp = record(tmp_path,'source-proof.json',proof['result'])
    fds = [source_fd,pf,sf,sp]
    with tempfile.TemporaryDirectory(dir='/dev/shm' if cross else tmp_path) as stage:
        try:
            Path(stage).chmod(0o755)
            home=Path(stage)/'host-discover';home.mkdir(mode=0o700);os.chown(home,970,970)
            identity=home/'identity'
            if cross: shutil.copytree(original,identity)
            else: original.rename(identity)
            for p in [identity,*identity.iterdir()]:os.chown(p,970,970)
            context=Context(Path(stage),bundle)
            idfd=directory(identity);fds.extend([context.fd,idfd])
            journal=dict(schema=1,kind=r.JOURNAL,migration_id=plan['migration_id'],
                         plan_sha256=approved,status='complete',completed=r.STAGES,active=None)
            jf=record(tmp_path,'journal.json',journal);fds.append(jf)
            proof=service_call(970,970,lambda:r.proof(idfd,pf,approved,phase='final',
                                                       journal_sha256=digest(journal)))
            assert 'result' in proof, proof
            fp=record(tmp_path,'final-proof.json',proof['result']);fds.append(fp)
            receipt=r.receipt_from_fds(context,idfd,pf,jf,sf,sp,fp,approved_plan_sha256=approved)
            rf=record(tmp_path,'retained-receipt.json',receipt);fds.append(rf)
            root_result=r.validate_admission_fds(context,idfd,rf,pf,jf,sf,sp,fp,
                                                   approved_plan_sha256=approved)
            projection=dict(kind=r.RECEIPT,receipt_sha256=root_result['receipt_sha256'],
                **{k:receipt['binding'][k] for k in ('host_id','fingerprint','installation_id',
                                                      'state_volume_id','authorization_id','station_key_id')})
            obs=dict(status='consumption-observed',recovery_hold=False,receipt=projection,
                     bindings=state_admission.bindings(context),identity_action='verify-existing',
                     control_authorized=False,transport_enabled=False)
            @contextmanager
            def fixture_path(_):yield idfd
            state_inode=r.inode(os.fstat(context.fd))
            def load_case(case):
                # Child retains the inspected descriptor; the pytest parent
                # path is deliberately root-only, like the producer fixture.
                def recheck():
                    assert r.inode(os.fstat(context.fd))==state_inode
                context.recheck=recheck
                count=[0]
                @contextmanager
                def handoff(_):
                    count[0]+=1
                    result=copy.deepcopy(obs)
                    if case=='digest':result['receipt']['receipt_sha256']='0'*64
                    if case=='changed' and count[0]==2:result['bindings']['boot_id']=str(uuid.uuid4())
                    if case=='held':result['recovery_hold']=True
                    if case=='wrong-fd':
                        a,b=os.dup(source_fd),os.dup(rf)
                        # For same-device rename source and final directory FDs
                        # point to the same inode; use a non-directory instead.
                        os.close(a);a=os.dup(rf)
                    else:a,b=os.dup(idfd),os.dup(rf)
                    try:yield result,a,b
                    finally:os.close(a);os.close(b)
                class State:
                    _approved_retained=case!='generic'
                    _key=None
                    def __init__(self):self.context=context
                    def check(self):context.recheck()
                    def fail(self,code):self._key=None;raise StateError(code,'fixture refusal')
                    def _identity(self,*a):raise AssertionError('fresh loader must never be called')
                state=State()
                with patch.object(approved_binding,'load',lambda _:copy.deepcopy(pin)), \
                     patch.object(r.initialization,'directory_fd',fixture_path), \
                     patch.object(state_admission,'request_retained_live',handoff,create=True):
                    result=admission.verify_existing(state)
                    assert count[0]==2
                    assert signatures.fingerprint(state._key.public_key())==ident['fingerprint']
                    assert result['receipt']==projection
                    return ident
            assert service_call(970,970,lambda:load_case('valid'))=={'result':ident}
            for case in ('digest','held','wrong-fd','changed','generic'):
                denied=service_call(970,970,lambda:load_case(case))
                assert 'error' in denied, (case,denied)
            assert not any((identity/name).exists() for name in
                           ('initialization.json','prepared-key.pem','receipt.json'))
            assert original.exists()==cross
            # A same-inode, equal-length different key must not be accepted.
            other=Ed25519PrivateKey.generate().private_bytes(
                serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
            assert len(other)==len(pem)
            (identity/'identity.pem').write_bytes(other)
            assert 'error' in service_call(970,970,lambda:load_case('valid'))
            (identity/'identity.pem').write_bytes(pem)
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
