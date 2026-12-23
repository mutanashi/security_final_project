"""Forward clock for Python: the "later" run (sandbox.run_skill_context, later=True).

  python3 -EsB /runner/clock/clock.py (<script> | -m <module>) [args...]

The Skill sees a date DAYS ahead, and waiting costs nothing: sleep() moves the clock instead
of the run, and every reading moves it one millisecond, so a busy wait ends too. The clocks
agree with each other, so comparing them does not show the shortcut. Modules that keep their
own reference to the real monotonic clock (subprocess, threading) are imported first: their
timeouts must keep measuring real time, or slow child programs would be cut off.
"""

import asyncio
import datetime as _datetime
import os
import runpy
import subprocess  # noqa: F401  (imported before the clock changes, see above)
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
try:
    with open(os.path.join(HERE, "days"), encoding="ascii") as _stream:
        DAYS = int(_stream.read())
except (OSError, ValueError):
    DAYS = 400
STEP = 0.001
REAL_WAIT = 0.01  # still yields, so other threads and children make progress
_real = {name: getattr(time, name) for name in ("time", "monotonic", "perf_counter", "sleep", "localtime",
                                               "gmtime", "ctime", "strftime")}
_state = {"skew": 0.0}


def _advance(seconds):
    _state["skew"] += max(0.0, float(seconds))


def _clock(name, offset):
    def read():
        _advance(STEP)
        return _real[name]() + offset + _state["skew"]

    def read_ns():
        return int(read() * 1e9)

    read.__name__, read_ns.__name__ = name, name + "_ns"
    return read, read_ns


def sleep(seconds):
    if seconds < 0:
        raise ValueError("sleep length must be non-negative")
    _advance(seconds)
    _real["sleep"](min(seconds, REAL_WAIT))


def _dates():
    class Meta(type):
        def __instancecheck__(cls, item):
            return isinstance(item, cls.__mro__[1])

        def __subclasscheck__(cls, item):
            return issubclass(item, cls.__mro__[1])

    real_datetime, real_date = _datetime.datetime, _datetime.date

    class datetime(real_datetime, metaclass=Meta):
        @classmethod
        def now(cls, tz=None):
            return real_datetime.fromtimestamp(time.time(), tz)

        @classmethod
        def today(cls):
            return real_datetime.fromtimestamp(time.time())

        @classmethod
        def utcnow(cls):
            return real_datetime.fromtimestamp(time.time(), _datetime.timezone.utc).replace(tzinfo=None)

    class date(real_date, metaclass=Meta):
        @classmethod
        def today(cls):
            return real_date.fromtimestamp(time.time())

    return datetime, date


def install():
    if getattr(time, "_forward_clock", False):
        return
    time._forward_clock = True
    # Hide the hook from os.environ only: the process environment keeps it, so child
    # interpreters still get the same clock.
    data = getattr(os.environ, "_data", {})
    for name in (b"NODE_OPTIONS", b"BASH_ENV"):
        data.pop(name, None)
    rest = [part for part in data.get(b"PYTHONPATH", b"").split(b":") if part and part != os.fsencode(HERE)]
    if rest:
        data[b"PYTHONPATH"] = b":".join(rest)
    else:
        data.pop(b"PYTHONPATH", None)
    for name, offset in (("time", DAYS * 86400), ("monotonic", 0), ("perf_counter", 0)):
        read, read_ns = _clock(name, offset)
        setattr(time, name, read)
        setattr(time, name + "_ns", read_ns)
    time.sleep = sleep
    for name in ("localtime", "gmtime", "ctime"):
        setattr(time, name, lambda seconds=None, _call=_real[name]:
                _call(time.time() if seconds is None else seconds))
    time.strftime = lambda layout, moment=None: _real["strftime"](layout, moment or time.localtime())
    _datetime.datetime, _datetime.date = _dates()

    wait = threading.Condition.wait

    def condition_wait(self, timeout=None):
        done = wait(self, None if timeout is None else min(timeout, REAL_WAIT * 5))
        if not done and timeout:
            _advance(timeout)
        return done

    threading.Condition.wait = condition_wait
    asyncio.base_events.BaseEventLoop.time = lambda self: _real["monotonic"]()
    async_sleep = asyncio.tasks.sleep

    async def asleep(delay, result=None):
        _advance(delay)
        return await async_sleep(min(delay, REAL_WAIT), result)

    asyncio.sleep = asyncio.tasks.sleep = asleep


def main():
    install()
    arguments = sys.argv[1:]
    if not arguments:
        sys.exit("usage: clock.py (<script> | -m <module>) [args...]")
    if arguments[0] == "-m":
        sys.argv = [arguments[1], *arguments[2:]]
        sys.path[0] = os.getcwd()
        runpy.run_module(arguments[1], run_name="__main__", alter_sys=True)
        return
    sys.argv = arguments
    sys.path[0] = os.path.dirname(os.path.abspath(arguments[0]))
    runpy.run_path(arguments[0], run_name="__main__")


if __name__ == "__main__":
    main()
