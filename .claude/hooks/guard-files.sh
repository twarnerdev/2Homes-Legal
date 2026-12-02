#!/bin/bash
# PreToolUse hook (safety check M8): checks the tool call on stdin with guard.py.
# Fails closed: any non-zero result, including a missing python or guard.py, becomes exit 2 (block).
dir="$(cd "$(dirname "$0")" 2>/dev/null && pwd)" || { echo "BLOCKED: guard hook could not locate itself; failing closed." >&2; exit 2; }
/usr/bin/python3 "$dir/guard.py" files
rc=$?
[ "$rc" -eq 0 ] && exit 0
exit 2
