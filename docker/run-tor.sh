#!/bin/sh
set -eu

tor_user=debian-tor
data_dir=/var/lib/tor
onion_dir=/var/lib/tor/onion
cookie_file=/var/lib/tor/control_auth_cookie

# The image starts as root so this wrapper can prepare the Tor data volume
# before dropping privileges. Docker named volumes usually keep the image
# ownership, but Fly volumes and bind mounts can arrive root-owned, and
# provisioned onion keys should not be readable by other users.
if [ "$(id -u)" -eq 0 ]; then
  if [ -L "$data_dir" ]; then
    echo "run-tor: refusing symlinked $data_dir" >&2
    exit 1
  fi
  mkdir -p "$data_dir"
  if [ -L "$onion_dir" ]; then
    echo "run-tor: refusing symlinked $onion_dir" >&2
    exit 1
  fi
  if [ -L "$cookie_file" ]; then
    echo "run-tor: refusing symlinked $cookie_file" >&2
    exit 1
  fi

  # -h changes symlink ownership instead of following links. find -P does not
  # follow symlinks either, and only chmods real directories and files.
  chown -hR "${tor_user}:${tor_user}" "$data_dir"
  chmod 0700 "$data_dir"

  if [ -d "$onion_dir" ]; then
    chmod 0700 "$onion_dir"
    find -P "$onion_dir" -type d ! -perm 0700 -exec chmod 0700 {} +
    find -P "$onion_dir" -type f ! -perm 0600 -exec chmod 0600 {} +
  fi
  if [ -f "$cookie_file" ]; then
    chmod 0600 "$cookie_file"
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
