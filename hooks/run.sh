#!/bin/sh
# Start the hook with the first Python that works. The Windows Store shortcut only pretends to be one.
here=${0%/*}
for python in python3 python; do
  found=$(command -v "$python") || continue
  case $found in
    *WindowsApps*) "$python" -c "" >/dev/null 2>&1 || continue ;;
  esac
  exec "$python" -I "$here/../skills/personal-cyber-guard/scripts/hook.py"
done
echo "personal-cyber-guard: Python 3.9 or newer was not found, so nothing can be checked. Install Python, or turn the plugin off with /plugin." >&2
exit 2
