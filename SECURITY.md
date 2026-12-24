# Security

sakshi reads untrusted files. It parses them with pure Python, never executes anything it finds,
never writes files out of the capture to disk by default, and never makes a network request.

If you find a crash, an infinite loop, or a parser that produces a wrong byte count on a capture you
can share, that is a bug worth reporting: open an issue with the capture (or a slice of it) and the
command you ran. If the report itself is wrong — a finding that is not supported by its own evidence
— that is the more serious bug, because the whole point of this tool is that its claims can be
checked.

Please do not attach live credentials found in a capture to a public issue.
