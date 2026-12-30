"""Compile a rule text and scan a sample with it, in a process of its own: ``python -I yara_trial.py < rules``.

YARA's compile has no time limit, and many long patterns overrun a scan's ``timeout`` by minutes and gigabytes. The
caller kills this process when it takes too long; here the memory is capped. A gate, not a bound: a sample cannot
hold what every pattern is slow on. It imports nothing of the application.
"""
import resource
import sys
import time

import yara

MEMORY = 1024 ** 3
COMPILE_SECONDS, SCAN_SECONDS, OVERRUN_SECONDS = 2, 1, 2
# long runs of single characters are where a scan overruns its time limit
SAMPLE = b"\n".join(c * 100_000 for c in (b"a", b"b", b"e", b"A", b"0", b"1", b" ", b"=", b".", b"/", b"\0", b"\xff"))
SAMPLE += b"\nThe quick brown fox jumps over the lazy dog. http://example.com/ \n" * 1000

resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
began = time.monotonic()
try:
    rules = yara.compile(source=sys.stdin.buffer.read().decode("utf-8"), includes=False,
                         externals={"filename": "", "extension": ""})
except (yara.Error, UnicodeError) as error:
    print(error)
    sys.exit(2)
count = sum(1 for _ in rules)
compiled = time.monotonic()
if compiled - began > COMPILE_SECONDS:
    sys.exit(3)
try:
    rules.match(data=SAMPLE, timeout=SCAN_SECONDS, console_callback=lambda _: None, warnings_callback=lambda *_: None)
except yara.TimeoutError:
    pass  # stopping at its time limit is what a scan of a mail does too: only running past it is refused
if time.monotonic() - compiled > OVERRUN_SECONDS:
    sys.exit(3)
print(count)
