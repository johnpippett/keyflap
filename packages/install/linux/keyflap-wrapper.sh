#!/bin/sh
# Keyflap broker CLI, service mode. Installed by packages/install/linux/install.sh; runs only
# the root-owned code and runtime in /opt/keyflap with a clean environment so nothing from the
# caller's shell (PATH, HOME, NODE_OPTIONS, …) reaches a root-run command. Admin commands need sudo.
exec /usr/bin/env -i \
  KEYFLAP_MODE=service \
  PATH=/usr/bin:/bin:/usr/sbin:/sbin \
  ${SUDO_UID:+SUDO_UID="$SUDO_UID"} ${SUDO_GID:+SUDO_GID="$SUDO_GID"} ${SUDO_USER:+SUDO_USER="$SUDO_USER"} \
  ${TERM:+TERM="$TERM"} ${LANG:+LANG="$LANG"} \
  /opt/keyflap/node/bin/node --disable-warning=ExperimentalWarning /opt/keyflap/app/packages/cli/src/main.ts "$@"
