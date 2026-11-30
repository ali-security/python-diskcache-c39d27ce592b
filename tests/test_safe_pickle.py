"Test diskcache safe pickle deserialization (CVE-2025-69872)."

from __future__ import print_function

import collections as co
import datetime
import decimal
import fractions
import functools as ft
import os
import os.path as op
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import warnings

warnings.simplefilter('error')
warnings.simplefilter('ignore', category=DeprecationWarning)

try:
    import cPickle as pickle
except ImportError:
    import pickle

if sys.hexversion < 0x03000000:
    from cStringIO import StringIO as BytesIO
    import __builtin__ as builtins
else:
    from io import BytesIO
    import builtins

import diskcache
import diskcache as dc
from diskcache.core import (
    DBNAME,
    MODE_PICKLE,
    UNSAFE_PICKLE_ALLOW_ALL,
    Constant,
    SafeUnpickler,
    _SAFE_CLASSES,
)



def setup_cache(func):
    @ft.wraps(func)
    def wrapper():
        shutil.rmtree('tmp_safe_pickle', ignore_errors=True)
        with dc.Cache('tmp_safe_pickle') as cache:
            func(cache)
        shutil.rmtree('tmp_safe_pickle', ignore_errors=True)
    return wrapper


class MaliciousClass(object):
    """A custom class that simulates a dangerous object for testing."""
    def __init__(self):
        self.payload = 'malicious'

    def __reduce__(self):
        return (self.__class__, ())


class SafeCustomClass(object):
    """A custom class that users might intentionally want to cache."""
    def __init__(self, value=42):
        self.value = value

    def __reduce__(self):
        return (self.__class__, (self.value,))

    def __eq__(self, other):
        return isinstance(other, SafeCustomClass) and self.value == other.value


@setup_cache
def test_safe_types_int(cache):
    """Test that integers can be stored and retrieved with safe defaults."""
    cache.set('key_int', 12345)
    value = cache.get('key_int')
    assert value == 12345


@setup_cache
def test_safe_types_str(cache):
    """Test that strings can be stored and retrieved with safe defaults."""
    cache.set('key_str', 'hello world')
    value = cache.get('key_str')
    assert value == 'hello world'


@setup_cache
def test_safe_types_float(cache):
    """Test that floats can be stored and retrieved with safe defaults."""
    cache.set('key_float', 3.14)
    value = cache.get('key_float')
    assert abs(value - 3.14) < 1e-9


@setup_cache
def test_safe_types_list(cache):
    """Test that lists can be stored and retrieved with safe defaults."""
    cache.set('key_list', [1, 2, 3, 'four'])
    value = cache.get('key_list')
    assert value == [1, 2, 3, 'four']


@setup_cache
def test_safe_types_dict(cache):
    """Test that dicts can be stored and retrieved with safe defaults."""
    cache.set('key_dict', {'a': 1, 'b': [2, 3]})
    value = cache.get('key_dict')
    assert value == {'a': 1, 'b': [2, 3]}


@setup_cache
def test_safe_types_tuple(cache):
    """Test that tuples can be stored and retrieved with safe defaults."""
    cache.set('key_tuple', (1, 'two', 3.0))
    value = cache.get('key_tuple')
    assert value == (1, 'two', 3.0)


@setup_cache
def test_safe_types_set(cache):
    """Test that sets can be stored and retrieved with safe defaults."""
    cache.set('key_set', {1, 2, 3})
    value = cache.get('key_set')
    assert value == {1, 2, 3}


@setup_cache
def test_safe_types_bytes(cache):
    """Test that bytes can be stored and retrieved with safe defaults."""
    cache.set('key_bytes', b'binary data')
    value = cache.get('key_bytes')
    assert value == b'binary data'


@setup_cache
def test_safe_types_none(cache):
    """Test that None can be stored and retrieved with safe defaults."""
    cache.set('key_none', None)
    # Use a sentinel to distinguish from cache miss
    value = cache.get('key_none', default='MISSING')
    assert value is None


def test_disallowed_class_blocked():
    """Test that a custom class is blocked during deserialization."""
    shutil.rmtree('tmp_safe_pickle', ignore_errors=True)
    try:
        # Use unrestricted mode to store a malicious object
        cache_unsafe = dc.Cache(
            'tmp_safe_pickle',
            allowed_classes=UNSAFE_PICKLE_ALLOW_ALL,
        )
        cache_unsafe.set('evil', MaliciousClass())
        cache_unsafe.close()

        # Now open with safe defaults - should block deserialization
        cache_safe = dc.Cache('tmp_safe_pickle')
        try:
            cache_safe.get('evil')
            assert False, 'Expected pickle.UnpicklingError'
        except pickle.UnpicklingError as exc:
            assert 'Disallowed class' in str(exc)
            assert 'MaliciousClass' in str(exc)
        finally:
            cache_safe.close()
    finally:
        shutil.rmtree('tmp_safe_pickle', ignore_errors=True)


def test_allowed_classes_permits_custom_class():
    """Test that explicitly allowed classes can be deserialized."""
    shutil.rmtree('tmp_safe_pickle', ignore_errors=True)
    try:
        allowed = {
            ('tests.test_safe_pickle', 'SafeCustomClass'),
            (__name__, 'SafeCustomClass'),
        }
        cache = dc.Cache(
            'tmp_safe_pickle',
            allowed_classes=allowed,
        )
        obj = SafeCustomClass(value=99)
        cache.set('custom', obj)
        result = cache.get('custom')
        assert result == obj
        assert result.value == 99
        cache.close()
    finally:
        shutil.rmtree('tmp_safe_pickle', ignore_errors=True)


def test_unsafe_mode_allows_all():
    """Test that UNSAFE_PICKLE_ALLOW_ALL allows any class (backward compat)."""
    shutil.rmtree('tmp_safe_pickle', ignore_errors=True)
    try:
        cache = dc.Cache(
            'tmp_safe_pickle',
            allowed_classes=UNSAFE_PICKLE_ALLOW_ALL,
        )
        obj = MaliciousClass()
        cache.set('evil', obj)
        result = cache.get('evil')
        assert isinstance(result, MaliciousClass)
        assert result.payload == 'malicious'
        cache.close()
    finally:
        shutil.rmtree('tmp_safe_pickle', ignore_errors=True)


def test_disk_get_blocks_disallowed_key():
    """Test that Disk.get blocks unsafe pickled keys."""
    shutil.rmtree('tmp_safe_pickle', ignore_errors=True)
    try:
        # Store a complex key using unrestricted mode
        disk_unsafe = dc.Disk(
            'tmp_safe_pickle',
            allowed_classes=UNSAFE_PICKLE_ALLOW_ALL,
        )
        key_obj = MaliciousClass()
        db_key, raw = disk_unsafe.put(key_obj)
        assert raw is False  # Should be pickled

        # Try to deserialize with safe disk
        disk_safe = dc.Disk('tmp_safe_pickle')
        try:
            disk_safe.get(db_key, raw)
            assert False, 'Expected pickle.UnpicklingError'
        except pickle.UnpicklingError as exc:
            assert 'Disallowed class' in str(exc)
    finally:
        shutil.rmtree('tmp_safe_pickle', ignore_errors=True)


def test_exploit_os_system_blocked():
    """Test that pickle exploit using os.system is blocked.

    This is a direct exploit test: an attacker who can write to the cache
    database could inject a payload that calls os.system() when unpickled.
    The SafeUnpickler must prevent this.
    """
    # Build exploit payload: pickle opcode for os.system('echo pwned')
    malicious_pickle = pickle.dumps(
        type('Exploit', (), {'__reduce__': lambda self: (__import__('os').system, ('echo pwned',))})()
    )

    # SafeUnpickler should block this
    disk = dc.Disk('tmp_safe_pickle_exploit')
    shutil.rmtree('tmp_safe_pickle_exploit', ignore_errors=True)
    try:
        os.makedirs('tmp_safe_pickle_exploit')
        try:
            disk._safe_load(BytesIO(malicious_pickle))
            assert False, 'Expected pickle.UnpicklingError for os.system exploit'
        except pickle.UnpicklingError as exc:
            assert 'Disallowed class' in str(exc)
    finally:
        shutil.rmtree('tmp_safe_pickle_exploit', ignore_errors=True)


def test_exploit_subprocess_blocked():
    """Test that pickle exploit using subprocess is blocked.

    An attacker could craft a pickle payload that spawns a subprocess.
    The SafeUnpickler must prevent this.
    """
    # Build exploit: subprocess.call(['id'])
    malicious_pickle = pickle.dumps(
        type('Exploit', (), {
            '__reduce__': lambda self: (subprocess.call, (['id'],))
        })()
    )

    disk = dc.Disk('tmp_safe_pickle_exploit2')
    shutil.rmtree('tmp_safe_pickle_exploit2', ignore_errors=True)
    try:
        os.makedirs('tmp_safe_pickle_exploit2')
        try:
            disk._safe_load(BytesIO(malicious_pickle))
            assert False, 'Expected pickle.UnpicklingError for subprocess exploit'
        except pickle.UnpicklingError as exc:
            assert 'Disallowed class' in str(exc)
    finally:
        shutil.rmtree('tmp_safe_pickle_exploit2', ignore_errors=True)


def test_exploit_eval_blocked():
    """Test that pickle exploit using builtins.eval is blocked.

    An attacker could try to use eval/exec to run arbitrary code.
    """
    # Build exploit: eval('__import__("os").system("id")')
    malicious_pickle = pickle.dumps(
        type('Exploit', (), {
            '__reduce__': lambda self: (eval, ('__import__("os").system("id")',))
        })()
    )

    disk = dc.Disk('tmp_safe_pickle_exploit3')
    shutil.rmtree('tmp_safe_pickle_exploit3', ignore_errors=True)
    try:
        os.makedirs('tmp_safe_pickle_exploit3')
        try:
            disk._safe_load(BytesIO(malicious_pickle))
            assert False, 'Expected pickle.UnpicklingError for eval exploit'
        except pickle.UnpicklingError as exc:
            assert 'Disallowed class' in str(exc)
    finally:
        shutil.rmtree('tmp_safe_pickle_exploit3', ignore_errors=True)


def test_safe_unpickler_error_message():
    """Test that SafeUnpickler error message includes remediation info."""
    malicious_pickle = pickle.dumps(MaliciousClass())

    disk = dc.Disk('tmp_safe_pickle_msg')
    shutil.rmtree('tmp_safe_pickle_msg', ignore_errors=True)
    try:
        os.makedirs('tmp_safe_pickle_msg')
        try:
            disk._safe_load(BytesIO(malicious_pickle))
            assert False, 'Expected pickle.UnpicklingError'
        except pickle.UnpicklingError as exc:
            msg = str(exc)
            assert 'Disallowed class' in msg
            assert 'allowed_classes' in msg
            assert 'MaliciousClass' in msg
    finally:
        shutil.rmtree('tmp_safe_pickle_msg', ignore_errors=True)


def test_datetime_allowed_by_default():
    """Test that datetime types are in the safe defaults."""
    shutil.rmtree('tmp_safe_pickle', ignore_errors=True)
    try:
        cache = dc.Cache('tmp_safe_pickle')
        now = datetime.datetime(2023, 1, 15, 10, 30, 0)
        cache.set('time', now)
        result = cache.get('time')
        assert result == now
        cache.close()
    finally:
        shutil.rmtree('tmp_safe_pickle', ignore_errors=True)


def test_collections_allowed_by_default():
    """Test that collections types are in the safe defaults."""
    shutil.rmtree('tmp_safe_pickle', ignore_errors=True)
    try:
        cache = dc.Cache('tmp_safe_pickle')
        od = co.OrderedDict([('a', 1), ('b', 2)])
        cache.set('ordered', od)
        result = cache.get('ordered')
        assert result == od
        assert list(result.keys()) == ['a', 'b']
        cache.close()
    finally:
        shutil.rmtree('tmp_safe_pickle', ignore_errors=True)


def test_decimal_allowed_by_default():
    """Test that Decimal is in the safe defaults."""
    shutil.rmtree('tmp_safe_pickle', ignore_errors=True)
    try:
        cache = dc.Cache('tmp_safe_pickle')
        val = decimal.Decimal('3.14159')
        cache.set('pi', val)
        result = cache.get('pi')
        assert result == val
        cache.close()
    finally:
        shutil.rmtree('tmp_safe_pickle', ignore_errors=True)


################################################################################
# Exploit tests: an attacker with write access to the cache directory tampers
# with the SQLite database or the value files.
################################################################################


class Exploit(object):
    """Malicious object: unpickling it calls `func` with `args`."""
    def __init__(self, func, *args):
        self.func = func
        self.args = args

    def __reduce__(self):
        return self.func, self.args


class FixedSignatureDisk(dc.Disk):
    """Disk subclass without `allowed_classes` that skips Disk.__init__."""
    # pylint: disable=super-init-not-called
    def __init__(self, directory, min_file_size=0, pickle_protocol=0):
        self._directory = directory
        self.min_file_size = min_file_size
        self.pickle_protocol = pickle_protocol


class LenientDisk(dc.Disk):
    """Disk subclass that ignores unknown keyword arguments."""
    def __init__(self, directory, min_file_size=0, pickle_protocol=0, **_):
        super(LenientDisk, self).__init__(
            directory, min_file_size, pickle_protocol
        )


ALLOWED = {(SafeCustomClass.__module__, 'SafeCustomClass')}
UNSAFE = UNSAFE_PICKLE_ALLOW_ALL
PROTOCOLS = list(range(pickle.HIGHEST_PROTOCOL + 1))

# Protocol 4 pickle of the global "builtins.object.__subclasses__". The
# dotted name walks attributes of the allowed `object` class.
DOTTED_NAME = (
    b'\x80\x04'  # PROTO 4
    b'\x8c\x08builtins'  # SHORT_BINUNICODE
    b'\x8c\x15object.__subclasses__'  # SHORT_BINUNICODE
    b'\x93'  # STACK_GLOBAL
    b'.'  # STOP
)


def safe_values():
    "Return plain data values that load with the default allow-list."
    types = [
        bool, bytearray, bytes, complex, dict, float, frozenset, int, list,
        object, set, slice, str, tuple,
    ]
    values = [
        None,
        True,
        2 ** 100,
        1 + 2j,
        ('text', b'bytes', bytearray(b'bytearray')),
        [1, 'two', 3.0],
        {'a': [1, 2]},
        {1, 2, 3},
        frozenset([1, 2, 3]),
        slice(1, 10, 2),
        co.OrderedDict([('a', 1), ('b', 2)]),
        co.defaultdict(list, a=[1]),
        co.deque([1, 2], maxlen=5),
        datetime.date(2023, 1, 15),
        datetime.datetime(2023, 1, 15, 10, 30),
        datetime.time(10, 30),
        datetime.timedelta(days=1, seconds=2),
        decimal.Decimal('3.14159'),
        fractions.Fraction(1, 3),
    ]
    if sys.hexversion < 0x03000000:
        types.extend([long, unicode, xrange])  # pylint: disable=undefined-variable
        values.append(u'unicode')
    else:
        types.append(range)
        values.extend([
            range(1, 10, 2),
            datetime.datetime(
                2023, 1, 15, 10, 30, tzinfo=datetime.timezone.utc
            ),
            datetime.timezone(datetime.timedelta(hours=2), 'UTC+2'),
        ])
    values.append(tuple(types))
    return values


def make_dirs():
    "Return (directory, marker) pair of temporary paths."
    directory = tempfile.mkdtemp(prefix='diskcache-')
    marker = op.join(tempfile.mkdtemp(prefix='diskcache-marker-'), 'pwned')
    return directory, marker


def remove_dirs(directory, marker):
    shutil.rmtree(directory, ignore_errors=True)
    shutil.rmtree(op.dirname(marker), ignore_errors=True)


def payload(marker):
    "Return pickle that creates the `marker` directory when loaded."
    return sqlite3.Binary(pickle.dumps(Exploit(os.makedirs, marker)))


def sql(directory, statement, params=()):
    "Run `statement` on the cache database directly, like an attacker."
    con = sqlite3.connect(op.join(directory, DBNAME))
    try:
        with con:
            return con.execute(statement, params).fetchall()
    finally:
        con.close()


def assert_blocked(func, *args):
    "Assert calling `func` raises UnpicklingError for a disallowed class."
    try:
        func(*args)
    except pickle.UnpicklingError as exc:
        assert 'Disallowed class' in str(exc), str(exc)
    else:
        assert False, 'Expected pickle.UnpicklingError'


def getitem(cache, key):
    return cache[key]


def test_payload_runs_when_unrestricted():
    # Control: unrestricted (legacy) unpickling runs the payload, so the
    # tests below exercise a real code execution vector.
    directory, marker = make_dirs()
    try:
        with dc.Cache(directory) as cache:
            cache['key'] = ('value',)

        sql(directory, 'UPDATE Cache SET value = ?', (payload(marker),))

        with dc.Cache(directory, allowed_classes=UNSAFE) as cache:
            assert cache['key'] is None

        assert op.isdir(marker)
    finally:
        remove_dirs(directory, marker)


def test_value_in_database():
    reads = [
        lambda cache: cache['key'],
        lambda cache: cache.get('key'),
        lambda cache: cache.get('key', expire_time=True, tag=True),
        lambda cache: cache.pop('key'),
    ]

    for read in reads:
        directory, marker = make_dirs()
        try:
            with dc.Cache(directory) as cache:
                cache['key'] = ('value',)

            sql(directory, 'UPDATE Cache SET value = ?', (payload(marker),))

            with dc.Cache(directory) as cache:
                assert_blocked(read, cache)

            assert not op.exists(marker)
        finally:
            remove_dirs(directory, marker)


def test_value_in_queue():
    directory, marker = make_dirs()
    try:
        with dc.Cache(directory) as cache:
            cache.push(('value',))

        sql(directory, 'UPDATE Cache SET value = ?', (payload(marker),))

        with dc.Cache(directory) as cache:
            assert_blocked(cache.pull)

        assert not op.exists(marker)
    finally:
        remove_dirs(directory, marker)


def test_value_in_file():
    directory, marker = make_dirs()
    try:
        with dc.Cache(directory) as cache:
            cache['key'] = ['x' * 2 ** 16]

        (mode, filename), = sql(directory, 'SELECT mode, filename FROM Cache')
        assert mode == MODE_PICKLE
        assert filename is not None

        with open(op.join(directory, filename), 'wb') as writer:
            writer.write(bytes(payload(marker)))

        with dc.Cache(directory) as cache:
            assert_blocked(getitem, cache, 'key')

        assert not op.exists(marker)
    finally:
        remove_dirs(directory, marker)


def test_key_in_database():
    directory, marker = make_dirs()
    try:
        with dc.Cache(directory) as cache:
            cache[('key',)] = 'value'

        sql(directory, 'UPDATE Cache SET key = ?', (payload(marker),))

        with dc.Cache(directory) as cache:
            assert_blocked(list, cache)
            assert_blocked(list, reversed(cache))

        assert not op.exists(marker)
    finally:
        remove_dirs(directory, marker)


def check_settings_table_cannot_allow_all(disk):
    directory, marker = make_dirs()
    try:
        with dc.Cache(directory, disk=disk) as cache:
            cache['key'] = ('value',)

        sql(directory, 'UPDATE Cache SET value = ?', (payload(marker),))

        # Settings with the "disk_" prefix are passed to the Disk and set as
        # Disk attributes. A tampered database must not disable the
        # unpickling restrictions through them.
        for key, value in [
                ('disk_allowed_classes', UNSAFE),
                ('disk__allowed_classes', None),
                ('_allowed_classes', UNSAFE),
        ]:
            sql(directory, 'INSERT INTO Settings VALUES (?, ?)', (key, value))

        with dc.Cache(directory, disk=disk) as cache:
            assert_blocked(getitem, cache, 'key')

            clone = pickle.loads(pickle.dumps(cache))
            try:
                assert_blocked(getitem, clone, 'key')
            finally:
                clone.close()

        assert not op.exists(marker)

        with dc.FanoutCache(directory, shards=1, disk=disk) as cache:
            cache['key'] = ('value',)

        shard = op.join(directory, '000')
        sql(shard, 'UPDATE Cache SET value = ?', (payload(marker),))
        sql(shard, 'INSERT INTO Settings VALUES (?, ?)',
            ('disk__allowed_classes', None))

        with dc.FanoutCache(directory, shards=1, disk=disk) as cache:
            assert_blocked(getitem, cache, 'key')

        assert not op.exists(marker)
    finally:
        remove_dirs(directory, marker)


def test_settings_table_cannot_allow_all():
    check_settings_table_cannot_allow_all(dc.Disk)


def test_settings_table_cannot_allow_all_lenient_disk():
    check_settings_table_cannot_allow_all(LenientDisk)


def test_reset_cannot_allow_all():
    directory, marker = make_dirs()
    try:
        with dc.Cache(directory) as cache:
            cache['key'] = ('value',)

        sql(directory, 'UPDATE Cache SET value = ?', (payload(marker),))

        with dc.Cache(directory) as cache:
            cache.reset('disk__allowed_classes', None)
            cache.reset('disk_allowed_classes', UNSAFE)
            assert cache.disk._allowed_classes == _SAFE_CLASSES
            assert_blocked(getitem, cache, 'key')

        assert not op.exists(marker)
    finally:
        remove_dirs(directory, marker)


def test_payloads_blocked():
    payloads = [
        (os.system, ('echo pwned',)),
        (subprocess.call, ([sys.executable, '-c', 'pass'],)),
        (eval, ('1 + 1',)),
        (getattr, ('', 'join')),
        (__import__, ('os',)),
        (type, ('Pwned', (), {})),
    ]
    if getattr(builtins, 'exec', None) is not None:
        payloads.append((getattr(builtins, 'exec'), ('pass',)))

    directory = tempfile.mkdtemp(prefix='diskcache-')
    try:
        disk = dc.Disk(directory)

        for protocol in PROTOCOLS:
            for func, args in payloads:
                data = pickle.dumps(Exploit(func, *args), protocol)
                data = sqlite3.Binary(data)
                assert_blocked(disk.get, data, False)
                assert_blocked(disk.fetch, MODE_PICKLE, None, data, False)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_dotted_name_blocked():
    if pickle.HIGHEST_PROTOCOL < 4:
        return  # Dotted names require pickle protocol 4.

    assert pickle.loads(DOTTED_NAME) == object.__subclasses__

    directory = tempfile.mkdtemp(prefix='diskcache-')
    try:
        disk = dc.Disk(directory)
        assert_blocked(disk.fetch, MODE_PICKLE, None, DOTTED_NAME, False)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_deque_value_in_database():
    directory, marker = make_dirs()
    try:
        deque = dc.Deque([('value',)], directory)
        deque._cache.close()

        sql(directory, 'UPDATE Cache SET value = ?', (payload(marker),))

        deque = dc.Deque(directory=directory)
        try:
            assert_blocked(deque.popleft)
        finally:
            deque._cache.close()

        assert not op.exists(marker)
    finally:
        remove_dirs(directory, marker)


def test_index_value_in_database():
    directory, marker = make_dirs()
    try:
        index = dc.Index(directory, {'key': ('value',)})
        index._cache.close()

        sql(directory, 'UPDATE Cache SET value = ?', (payload(marker),))

        index = dc.Index(directory)
        try:
            assert_blocked(getitem, index, 'key')
        finally:
            index._cache.close()

        assert not op.exists(marker)
    finally:
        remove_dirs(directory, marker)


def test_fanout_value_in_database():
    directory, marker = make_dirs()
    try:
        with dc.FanoutCache(directory, shards=1) as cache:
            cache['key'] = ('value',)

        shard = op.join(directory, '000')
        sql(shard, 'UPDATE Cache SET value = ?', (payload(marker),))

        with dc.FanoutCache(directory, shards=1) as cache:
            assert_blocked(getitem, cache, 'key')

        assert not op.exists(marker)
    finally:
        remove_dirs(directory, marker)


def test_safe_values():
    values = safe_values()

    for protocol in PROTOCOLS:
        directory = tempfile.mkdtemp(prefix='diskcache-')
        try:
            with dc.Cache(directory, disk_pickle_protocol=protocol) as cache:
                for num, value in enumerate(values):
                    cache[num] = value
                    cache[value] = num

                for num, value in enumerate(values):
                    result = cache[num]
                    assert result == value, (protocol, value)
                    assert type(result) is type(value), (protocol, value)

                assert list(cache) == [
                    item for pair in enumerate(values) for item in pair
                ]
        finally:
            shutil.rmtree(directory, ignore_errors=True)


def test_constant_in_key():
    # FanoutCache.memoize stores keys that contain ENOVAL.
    directory = tempfile.mkdtemp(prefix='diskcache-')
    try:
        with dc.FanoutCache(directory, shards=1) as cache:
            @cache.memoize()
            def func(num, other=None):
                return num

            assert func(1, other=2) == 1
            (name, num, constant, other, two), = list(cache)

        assert name.endswith('func')
        assert num == 1
        assert isinstance(constant, Constant)
        assert (other, two) == ('other', 2)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_allowed_classes():
    value = SafeCustomClass(99)

    for protocol in PROTOCOLS:
        directory = tempfile.mkdtemp(prefix='diskcache-')
        try:
            with dc.Cache(
                    directory,
                    allowed_classes=ALLOWED,
                    disk_pickle_protocol=protocol,
            ) as cache:
                cache['key'] = value
                cache[('key', value)] = 'value'

                assert cache['key'] == value
                assert list(cache) == ['key', ('key', value)]
        finally:
            shutil.rmtree(directory, ignore_errors=True)


def test_allowed_classes_pairs():
    allowed = [list(pair) for pair in ALLOWED]
    directory = tempfile.mkdtemp(prefix='diskcache-')
    try:
        with dc.Cache(directory, allowed_classes=allowed) as cache:
            cache['key'] = SafeCustomClass(7)
            assert cache['key'] == SafeCustomClass(7)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_allowed_classes_not_in_settings():
    directory = tempfile.mkdtemp(prefix='diskcache-')
    try:
        with dc.Cache(directory, allowed_classes=UNSAFE):
            pass

        keys = [key for (key,) in sql(directory, 'SELECT key FROM Settings')]
        assert not any('allowed_classes' in key for key in keys)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_allowed_classes_invalid_string():
    directory = tempfile.mkdtemp(prefix='diskcache-')
    try:
        for func in (dc.Disk, dc.Cache):
            try:
                func(directory, allowed_classes='builtins.eval')
            except ValueError as exc:
                assert 'allowed_classes' in str(exc)
            else:
                assert False, 'Expected ValueError'
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_pickle_cache():
    directory = tempfile.mkdtemp(prefix='diskcache-')
    try:
        with dc.Cache(directory, allowed_classes=ALLOWED) as cache:
            cache['key'] = SafeCustomClass(1)

            clone = pickle.loads(pickle.dumps(cache))
            try:
                assert clone['key'] == SafeCustomClass(1)
            finally:
                clone.close()

            # State pickled before allowed_classes existed uses the defaults.
            clone = dc.Cache.__new__(dc.Cache)
            clone.__setstate__((cache.directory, cache.timeout, dc.Disk))
            try:
                assert_blocked(getitem, clone, 'key')
            finally:
                clone.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_custom_disk():
    directory, marker = make_dirs()
    try:
        with dc.Cache(directory, disk=FixedSignatureDisk) as cache:
            cache['key'] = ('value',)
            assert cache['key'] == ('value',)

        sql(directory, 'UPDATE Cache SET value = ?', (payload(marker),))

        with dc.Cache(directory, disk=FixedSignatureDisk) as cache:
            assert_blocked(getitem, cache, 'key')

        assert not op.exists(marker)
    finally:
        remove_dirs(directory, marker)


def test_custom_disk_allowed_classes():
    for allowed in (ALLOWED, UNSAFE):
        directory = tempfile.mkdtemp(prefix='diskcache-')
        try:
            disk = FixedSignatureDisk

            with dc.Cache(directory, disk=disk, allowed_classes=allowed) as c:
                c['key'] = SafeCustomClass(8)
                assert c['key'] == SafeCustomClass(8)

            with dc.Cache(directory, disk=disk) as cache:
                assert_blocked(getitem, cache, 'key')
        finally:
            shutil.rmtree(directory, ignore_errors=True)


def test_fanout_allowed_classes():
    value = SafeCustomClass(3)
    directory = tempfile.mkdtemp(prefix='diskcache-')
    try:
        with dc.FanoutCache(directory, allowed_classes=ALLOWED) as cache:
            cache['key'] = value
            deque = cache.deque('deque')
            deque.append(value)
            index = cache.index('index')
            index['key'] = value

            assert cache['key'] == value
            assert deque[0] == value
            assert index['key'] == value

            clone = pickle.loads(pickle.dumps(cache))
            try:
                assert clone['key'] == value
            finally:
                clone.close()

            deque._cache.close()
            index._cache.close()

        with dc.FanoutCache(directory) as cache:
            assert_blocked(getitem, cache, 'key')
            deque = cache.deque('deque')
            index = cache.index('index')
            try:
                assert_blocked(getitem, deque, 0)
                assert_blocked(getitem, index, 'key')
            finally:
                deque._cache.close()
                index._cache.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_safe_unpickler():
    assert 'SafeUnpickler' in dc.__all__
    assert 'UNSAFE_PICKLE_ALLOW_ALL' in dc.__all__
    assert diskcache.SafeUnpickler is SafeUnpickler

    data = pickle.dumps(SafeCustomClass(1))

    try:
        SafeUnpickler(BytesIO(data), set()).load()
    except pickle.UnpicklingError as exc:
        assert 'SafeCustomClass' in str(exc)
    else:
        assert False, 'Expected pickle.UnpicklingError'

    unpickler = SafeUnpickler(BytesIO(data), ALLOWED)
    assert unpickler.load() == SafeCustomClass(1)


if __name__ == '__main__':
    try:
        import nose
        nose.main()
    except ImportError:
        import unittest
        unittest.main()
