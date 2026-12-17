#!/bin/bash
# Run next to eslogger in the QA guest. Keep only the two kill arguments,
# result and process identity. Never persist the unfiltered syscall stream.
set -euo pipefail
test "$(sysctl -n hw.model)" = VirtualMac2,1
test "$(id -u)" = 0
export TZ=UTC
/usr/bin/ktrace trace -p nelomai-unix-service -p nelomai-unix-se -f S0x040c --ndjson |
    /usr/bin/jq -c --unbuffered '
    if (.eventname // "" | contains("LOST_EVENTS")) then error("lost kernel events")
    elif .eventname == "BSC_kill" and (.execname // "" | startswith("nelomai-unix")) then
        {debugid, walltime, pid, threadid, args: .args[0:2]}
    else empty end'
