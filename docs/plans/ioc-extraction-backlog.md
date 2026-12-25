# IOC extraction: redesign (backlog)

Status: not designed. Noted on 2026-12-25.

IOC extraction gives many false positives, for example hashes taken from URLs that are only random URL tokens. Redesign it as a whole rather than patching one pattern at a time.

Also seen: a link with a bracketed IPv6 address is cut at the `]`.
