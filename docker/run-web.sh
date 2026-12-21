#!/bin/sh
set -eu

# static-web-server only needs to read /srv/site. Run it as www-data when
# starting as root so it cannot read /var/lib/tor, which is mode 0700 and
# owned by debian-tor.
if [ "$(id -u)" -eq 0 ]; then
  exec /usr/bin/setpriv \
    --reuid=www-data \
    --regid=www-data \
    --clear-groups \
    --no-new-privs \
    -- \
    /usr/local/bin/static-web-server "$@"
fi

exec /usr/local/bin/static-web-server "$@"
