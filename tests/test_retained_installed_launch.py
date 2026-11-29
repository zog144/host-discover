"""Full launch gate on actual separate installed wheels, no live systemd.

Only systemctl effective property readback is substituted. The policy is
test-only, not independent authorization of the installed runtime.
"""
import base64
import copy
import csv
import hashlib
import importlib
import importlib.metadata as md
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import pytest
from zog.host_install import beacon_profile as profile, retained_launch_attestation as launch
from zog.host_install.state_contract import StateError

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def record_path(name):
    d=md.distribution(name)
    return Path(d.locate_file(next(e for e in d.files if str(e).endswith('.dist-info/RECORD'))))

@pytest.mark.parametrize('backend',['root-directory','volume'])
def test_real_wheel_launch_binding(backend, monkeypatch):
    assert os.geteuid()==0 and sys.flags.isolated and sys.dont_write_bytecode
    python=Path(sys.executable)
    executable_directory=python.parent
    assert python.name=='python3'
    with tempfile.TemporaryDirectory(prefix='zog-launch-policy-',dir='/root') as work:
        root=Path(work)
        out=root/'overlay'
        profile.stage(Path(os.environ['RETAINED_DISCOVER_SOURCE']),
                      Path(os.environ['RETAINED_INSTALL_SOURCE']),out,
                      executable_directory=str(executable_directory),retained_backend=backend)
        units=out/'etc/systemd/system'
        records={name:record_path(name) for name in launch.COMPANIONS}
        scripts={v[0]:executable_directory/v[0] for v in launch.SERVICES.values()}
        policy=dict(python=str(python),python_sha256=sha(python.resolve()),
                    python_prefix=sys.prefix,sys_path=list(sys.path),
                    executable_directory=str(executable_directory),
                    records={n:sha(p) for n,p in records.items()},
                    launchers={n:sha(p) for n,p in scripts.items()},
                    units={n:sha(units/n) for n in (*launch.SERVICES,*launch.SOCKETS)})
        props={}
        for name in policy['units']:
            fragment=units/name
            p=dict(LoadState='loaded',NeedDaemonReload='no',DropInPaths='',
                   FragmentPath=str(fragment))
            if name in launch.SERVICES:
                launcher,_,_,args,user=launch.SERVICES[name]
                argv=[str(python),'-I','-B',str(scripts[launcher]),*args]
                # Derive expected execution from actual staged fragment, not a
                # separate synthetic command. Launch --help without activation.
                assert [line for line in fragment.read_text().splitlines()
                        if line.startswith('ExecStart=')]==['ExecStart='+' '.join(argv)]
                assert 'User='+user in fragment.read_text().splitlines()
                assert 'Group='+user in fragment.read_text().splitlines()
                assert subprocess.run([*argv[:4],'--help'],check=True,
                                      capture_output=True,text=True).stdout
                p.update(User=user,Group=user,Environment='',EnvironmentFiles='',
                         PassEnvironment='',WorkingDirectory='/',
                         ExecStart='{ path='+argv[0]+' ; argv[]='+' '.join(argv)+' ; ignore_errors=no ; }')
            props[name]=p
        original_run=subprocess.run
        manager_environment=['LANG=C\n']
        reads=[]
        def manager_run(argv,**kw):
            if argv==['/usr/bin/systemctl','show-environment']:
                return subprocess.CompletedProcess(argv,0,manager_environment[0],'')
            return original_run(argv,**kw)
        def show(name):
            reads.append(name)
            return copy.deepcopy(props[name])
        monkeypatch.setattr(launch.subprocess,'run',manager_run)
        def verify(selected=policy):
            return launch.verify(selected,show_unit=show)
        result=verify()
        assert set(result['services'])==set(launch.SERVICES)
        assert not result['station_approval_authorized'] and not result['native_activation_authorized']
        assert all(reads.count(n)==2 for n in policy['units'])
        print('Verified real launchers and complete companion RECORDs:',backend)
        def denied(message, selected=policy):
            with pytest.raises(StateError,match=message):
                verify(selected)
        name='host-discover-beacon.service'
        for delta,message in (
            ({'DropInPaths':'/etc/systemd/system/override.conf'},'unreviewed effective drop-ins'),
            ({'NeedDaemonReload':'yes'},'manager configuration stale'),
            ({'Environment':'PYTHONPATH=/foreign'},'unreviewed service environment'),
            ({'ExecStart':props[name]['ExecStart'].replace(' --managed-approved-beacon',' --managed-beacon')},'effective ExecStart differs'),
            ({'User':'root'},'effective service account differs'),
            ({'RootDirectory':'/foreign'},'unexpected execution or mount override')):
            old=props[name]
            props[name]={**old,**delta}
            try:denied(message)
            finally:props[name]=old
        manager_environment[0]='LD_PRELOAD=/foreign.so\n'
        try:denied('unreviewed loader environment')
        finally:manager_environment[0]='LANG=C\n'
        changed=copy.deepcopy(policy);changed['python']=str(python.parent/'python')
        denied('running interpreter differs',changed)
        changed=copy.deepcopy(policy);changed['records']['host-identify']='0'*64
        denied('companion RECORD differs',changed)
        # Tamper with a real wheel member, without changing its RECORD.
        member=Path(md.distribution('host-identify').locate_file('zog/host_identify/__init__.py'))
        original=member.read_bytes()
        try:
            member.write_bytes(original+b'\n# substituted\n')
            denied('companion RECORD member differs')
        finally:member.write_bytes(original)
        # Self-consistent wrong wrapper and RECORD still must not pass.
        script=scripts['host-discover'];rec=records['host-discover']
        original=script.read_bytes();original_record=rec.read_bytes()
        for bad in (original.replace(str(python).encode(),b'/usr/bin/python3',1),
                    original.replace(b'zog.host_discover.daemon',b'zog.host_discover.supervisor',1)):
            assert bad!=original
            try:
                script.write_bytes(bad)
                d=md.distribution('host-discover')
                rows=list(csv.reader(io.StringIO(original_record.decode())))
                matching=[row for row in rows if Path(os.path.abspath(d.locate_file(row[0])))==script]
                assert len(matching)==1
                matching[0][1]='sha256='+base64.urlsafe_b64encode(hashlib.sha256(bad).digest()).decode().rstrip('=')
                matching[0][2]=str(len(bad))
                stream=io.StringIO();csv.writer(stream,lineterminator='\n').writerows(rows)
                rec.write_text(stream.getvalue())
                changed=copy.deepcopy(policy)
                changed['records']['host-discover']=sha(rec)
                changed['launchers']['host-discover']=sha(script)
                denied('launcher interpreter or entry point differs',changed)
            finally:
                script.write_bytes(original);rec.write_bytes(original_record)
        # Actual Python import discovery, with a redirected package path.
        # Do not mock find_spec or the distribution's RECORD.
        package=importlib.import_module('zog.host_discover')
        foreign=root/'foreign';foreign.mkdir()
        (foreign/'destinations.py').write_bytes(
            Path(md.distribution('host-discover').locate_file('zog/host_discover/destinations.py')).read_bytes())
        with monkeypatch.context() as m:
            m.setattr(package,'__path__',[str(foreign),*package.__path__])
            m.delitem(sys.modules,'zog.host_discover.destinations',raising=False)
            assert importlib.util.find_spec('zog.host_discover.destinations').origin==str(foreign/'destinations.py')
            denied('host-discover import shadows approved wheel')
        assert verify()==result
