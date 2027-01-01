#!/bin/sh
# Runs on another machine than myctx. It looks regularly whether myctx waits for its key, and brings it over SSH.
#
#   SERVER=myctx@ctx.example.com KEY_COMMAND='cat /root/myctx-main-key' ./bring-key.sh
#
# SSH must know the host key of the server already. If the server was away for longer than MAX_AWAY seconds, somebody
# may have taken it. Then this stops, and a person has to start it again. If myctx does not get ready with the key, each
# new try waits twice as long as the one before, up to 10 minutes.
set -eu
: "${SERVER:?}" "${KEY_COMMAND:?}"
READYZ=${READYZ:-http://127.0.0.1:8090/readyz} UNLOCK=${UNLOCK:-myctx unlock}
EVERY=${EVERY:-30} MAX_AWAY=${MAX_AWAY:-900}
there() { ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 "$SERVER" "$1"; }

seen=$(date +%s) pause=$EVERY
while :; do
  if state=$(there "curl -s -m 5 $READYZ || true" </dev/null); then
    now=$(date +%s)
    if [ $((now - seen)) -gt "$MAX_AWAY" ]; then
      echo "$SERVER was away for $((now - seen)) seconds, so it gets no key" >&2
      exit 1
    fi
    seen=$now
    case $state in
      *waiting_for_key*)
        if $KEY_COMMAND | there "$UNLOCK"; then echo "$(date) brought the key to $SERVER"; else echo "$(date) $SERVER did not take the key" >&2; fi
        pause=$((pause * 2 < 600 ? pause * 2 : 600))
        ;;
      *'"ready"'*) pause=$EVERY ;;
    esac
  fi
  sleep "$pause"
done
