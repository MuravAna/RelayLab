#!/bin/sh
set -eu
[ "${RELAYLAB_USER:-}" = relaylab ]
[ "${#RELAYLAB_PASSWORD}" -ge 16 ]
umask 077
state=$(mktemp -d /tmp/relaylab-turn.XXXXXX)
cfg="$state/turnserver.conf"
cat /stand/turnserver.conf > "$cfg"
key=$(printf '%s' "$RELAYLAB_USER:relaylab.test:$RELAYLAB_PASSWORD" | md5sum)
printf 'user=%s:0x%s\n' "$RELAYLAB_USER" "${key%% *}" >> "$cfg"
unset RELAYLAB_PASSWORD
# The upstream executable has a file capability excluded by cap_drop: ALL.
# Copy without that metadata, since the lab listens on an unprivileged port.
cp /usr/bin/turnserver "$state/turnserver"
exec "$state/turnserver" -c "$cfg"
