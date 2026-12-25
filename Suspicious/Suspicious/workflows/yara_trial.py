"""Compile a rule text and scan a sample with it, in a process of its own: ``python -I yara_trial.py < rules``.

YARA's compile has no time limit, and many long patterns overrun a scan's ``timeout`` by minutes and gigabytes. The
caller kills this process when it takes too long; here the memory is capped. It imports nothing of the application.
"""
import resource
import sys
import time

import yara

MEMORY = 1024 ** 3
SECONDS = 2  # to compile and to scan the sample
SAMPLE = b"a" * 200_000 + b"0" * 50_000 + b"The quick brown fox jumps over the lazy dog. http://example.com/ \n" * 1000

resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
began = time.monotonic()
try:
    rules = yara.compile(source=sys.stdin.buffer.read().decode("utf-8"), includes=False,
                         externals={"filename": "", "extension": ""})
except (yara.Error, UnicodeError) as error:
    print(error)
    sys.exit(2)
count = sum(1 for _ in rules)
try:
    rules.match(data=SAMPLE, timeout=SECONDS, console_callback=lambda _: None, warnings_callback=lambda *_: None)
except yara.TimeoutError:
    sys.exit(3)
if time.monotonic() - began > SECONDS:
    sys.exit(3)
print(count)
