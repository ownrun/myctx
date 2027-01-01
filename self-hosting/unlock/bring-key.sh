#!/bin/sh
# Runs on another machine than myctx. It looks regularly whether myctx waits for its key, and brings it over SSH.
#
#   SERVER=myctx@ctx.example.com KEY_COMMAND='cat /root/myctx-main-key' ./bring-key.sh
#
# Give it an SSH key of its own. On the server, this line in ~/.ssh/authorized_keys lets that key do nothing else:
#
#   restrict,command="/usr/local/bin/myctx unlock" ssh-ed25519 AAAA...
#
# SSH must know the host key of the server already. If the server was away for longer than MAX_AWAY seconds, somebody
# may have taken it. Then this stops, and a person has to start it again. It forgets the time when it ends, so nothing
# may start it automatically: no Restart= in a unit, and no start with the machine.
#
# If myctx does not stay up with the key, each new try waits twice as long as the one before, up to 10 minutes.
set -eu
: "${SERVER:?}" "${KEY_COMMAND:?}"
EVERY=${EVERY:-30} MAX_AWAY=${MAX_AWAY:-900}
# The server runs its one command, whatever this asks for. Without a key it answers "waiting" or "not waiting".
unlock() { ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 "$SERVER"; }

seen=$(date +%s) pause=$EVERY
while :; do
  if state=$(unlock </dev/null); then
    now=$(date +%s)
    if [ $((now - seen)) -gt "$MAX_AWAY" ]; then
      echo "$SERVER was away for $((now - seen)) seconds, so it gets no key" >&2
      exit 1
    fi
    seen=$now
    if [ "$state" = waiting ]; then
      if $KEY_COMMAND | unlock; then echo "$(date) $SERVER has the key"; else echo "$(date) $SERVER does not have the key" >&2; fi
      pause=$((pause * 2 < 600 ? pause * 2 : 600))
    else
      pause=$EVERY
    fi
  fi
  sleep "$pause"
done
