#!/bin/sh
# Run in the Linux guest only for the confirmed Quit button, after checking the dialog.
[ "$#" -gt 0 ] || exit 2
owner=$(pgrep -x nelomai-app) || owner=
case "$owner" in ''|*[!0-9]*) exec "$@";; esac
target=$(pgrep -P "$owner" -x nelomai-runtime) || target=
case "$target" in ''|*[!0-9]*) exec "$@";; esac
at=$(date +%s.%N) || exec "$@"
"$@" || exit $?
# A short-lived logger can exit before journald reads its process name.
logger --journald <<EOF || :
SYSLOG_IDENTIFIER=nelomai-qa-quit
MESSAGE_ID=417f52e3e3da45a498735122b8b01749
MESSAGE=confirmed $owner $target $at
EOF
