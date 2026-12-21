#!/bin/sh
set -eu

tor_user=debian-tor

# The image starts as root so this wrapper can prepare the Tor data volume
# before dropping privileges. Docker named volumes usually keep the image
# ownership, but Fly volumes and bind mounts can arrive root-owned, and
# provisioned onion keys should not be readable by other users.
if [ "$(id -u)" -eq 0 ]; then
  mkdir -p /var/lib/tor
  chown -R "${tor_user}:${tor_user}" /var/lib/tor
  chmod 0700 /var/lib/tor

  if [ -d /var/lib/tor/onion ]; then
    find /var/lib/tor/onion -type d ! -perm 0700 -exec chmod 0700 {} +
    find /var/lib/tor/onion -type f ! -perm 0600 -exec chmod 0600 {} +
  fi

  # Tor is not meant to run as root. Drop to the unprivileged debian-tor
  # account created by the Debian tor package and forward the supervisor's
  # arguments (such as -f /etc/tor/torrc).
  exec /usr/bin/setpriv \
    --reuid="${tor_user}" \
    --regid="${tor_user}" \
    --clear-groups \
    --no-new-privs \
    -- \
    /usr/bin/tor "$@"
fi

# A deliberately unprivileged container may run Tor directly if /var/lib/tor
# is already writable by the invoking user.
exec /usr/bin/tor "$@"
