"""Consumer of host-install #41 retained-managed receipt.

The protected transport is owned by host-install. No path, caller receipt,
descriptor supplied on argv, or saved projection can substitute for it.
"""
from contextlib import contextmanager
import fcntl
import os
import stat

from zog.host_install import state_admission, retained_managed_identity
from zog.host_install.state_contract import (
    StateError, canonical, decode, digest, fields, header, require, sha,
)
from zog.host_install.state_inspect import metadata
from zog.host_identify import signatures
from . import approved_binding


def selected(context):
    # #41's committed installation contract: existing bootstrap, migration
    # operation, schema-2 nonresident. Never relabel a migration in progress.
    return context.bundle['installation']['operation'] == 'migration'


def require_transport(context):
    if selected(context):
        b, i = context.bundle['bootstrap'], context.bundle['installation']
        require(b['mode'] == 'existing' and i.get('schema') == 2
                and i.get('installation_mode') == 'non-resident',
                'retained-admission-incomplete', 'Committed retained installation required')
        require(callable(getattr(state_admission, 'request_retained_live', None)),
                'retained-admission-unavailable', 'Protected retained descriptor transport required')


def _receipt(fd):
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (0, 0, 0o600)
            and 0 < info.st_size <= 65536
            and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY,
            'retained-admission-receipt', 'Protected read-only receipt required')
    raw = os.pread(fd, info.st_size + 1, 0)
    after = os.fstat(fd)
    require(len(raw) == info.st_size and
            (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            'retained-admission-receipt', 'Receipt changed')
    value = decode(raw)
    require(canonical(value) == raw, 'retained-admission-receipt', 'Noncanonical receipt')
    header(value, retained_managed_identity.RECEIPT,
           'status binding migration_id plan_sha256 journal_sha256 source_proof_sha256 final_proof_sha256 move source final')
    return value


def _identity(context, fd, record):
    meta = os.fstat(fd)
    metadata(fd, 970, 970, 0o700)
    require(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
            and meta.st_dev == os.fstat(context.fd).st_dev
            and [meta.st_dev, meta.st_ino] == record['final']['identity_inode'],
            'retained-admission-identity', 'Wrong STATE identity descriptor')
    home = os.open('host-discover', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                   dir_fd=context.fd)
    try:
        metadata(home, 970, 970, 0o700)
        child = os.open('identity', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=home)
        try:
            metadata(child, 970, 970, 0o700)
            actual = os.fstat(child)
            require((actual.st_dev, actual.st_ino) == (meta.st_dev, meta.st_ino),
                    'retained-admission-identity', 'Selected directory changed')
        finally:
            os.close(child)
    finally:
        os.close(home)


@contextmanager
def verified(context):
    """Proposed #41 transport API: context manager yields (observation,idfd,receiptfd).

    The producer owns closing both descriptors, authenticating kernel peers,
    nonce and current STATE, and independently verifying completed records under
    the installer operations lock. This consumer additionally checks all bindings.
    """
    require_transport(context)
    require(selected(context), 'retained-admission-selection', 'Retained installation required')
    context.recheck()
    pin = approved_binding.load(context.bundle['bootstrap'])
    b = context.bundle['bootstrap']
    with state_admission.request_retained_live(context) as handoff:
        require(type(handoff) is tuple and len(handoff) == 3,
                'retained-admission-response', 'Exact two descriptors required')
        obs, identity_fd, receipt_fd = handoff
        require(type(identity_fd) is int and type(receipt_fd) is int
                and min(identity_fd, receipt_fd) >= 3 and identity_fd != receipt_fd,
                'retained-admission-response', 'Distinct retained descriptors required')
        fields(obs, 'status recovery_hold receipt bindings identity_action control_authorized transport_enabled')
        require(obs['status'] == 'consumption-observed' and obs['recovery_hold'] is False
                and obs['identity_action'] == 'verify-existing'
                and obs['control_authorized'] is False and obs['transport_enabled'] is False
                and obs['bindings'] == state_admission.bindings(context),
                'retained-admission-response', 'Current protected observation required')
        record = _receipt(receipt_fd)
        binding = {**pin, 'authorization_id':b['initialization']['authorization_id'],
                   'bundle_sha256':digest(context.bundle),
                   'filesystem_uuid':b['state']['filesystem_uuid'],
                   'partition_partuuid':b['state']['partition_partuuid'],
                   'storage_backend':b['state'].get('storage_backend', 'volume')}
        require(record['status'] == 'consumed-retained' and record['binding'] == binding,
                'retained-admission-receipt', 'Receipt does not bind selected installation and signer')
        projection = {'kind':retained_managed_identity.RECEIPT, 'receipt_sha256':digest(record),
                      **{k:binding[k] for k in ('host_id','fingerprint','installation_id','state_volume_id',
                                                'authorization_id','station_key_id')}}
        require(obs['receipt'] == projection,
                'retained-admission-receipt', 'Receipt does not match authenticated observation')
        _identity(context, identity_fd, record)
        context.recheck()
        yield obs, identity_fd, receipt_fd, pin
        context.recheck()
        require(approved_binding.load(b) == pin and _receipt(receipt_fd) == record
                and obs['bindings'] == state_admission.bindings(context),
                'retained-admission-changed', 'Retained observation changed during use')
        _identity(context, identity_fd, record)


def observe(context):
    with verified(context) as (obs, _, __, ___):
        return obs


def load(state):
    with verified(state.context) as (obs, identity_fd, receipt_fd, pin):
        key, binding = retained_managed_identity.load_retained_managed_fd(
            identity_fd, receipt_fd, bundle=state.context.bundle, station_binding=pin)
        require(binding == {k:obs['receipt'][k] for k in ('host_id','fingerprint')}
                and signatures.fingerprint(key.public_key()) == binding['fingerprint'],
                'retained-admission-identity', 'Loaded key differs from protected binding')
    state._key = key
    return obs
