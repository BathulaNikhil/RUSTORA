#!/usr/bin/env bash
# Stops the containerd of start-isolated-containerd.sh, with all its shims and containers
# (G2E-DEC-25). Run as root, without arguments. Safe to run again and after a crash.
#
# Signals a process only if its executable is inside the harness directory and, for the
# recorded daemon, if its start time also matches.
#
# Removes: /run/rustora-g2e, the cgroups "k8s.io" that did not exist before the start, and
# /run/containerd if the start script created it and it is empty.
# Keeps: /var/lib/rustora-g2e-containerd with images, logs and downloads.
#
# Exit codes: 0 stopped, 1 something is left, 2 refused before anything was changed.
set -euo pipefail

# shellcheck source=start-isolated-containerd.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/start-isolated-containerd.sh"

stop_main() {
  [[ $# -eq 0 ]] || refuse "this script takes no arguments"
  check_environment
  take_lock
  check_dirs
  live_record >/dev/null
  if [[ ! -d $RUN && -z $(harness_processes) ]]; then
    echo "nothing to stop"
    return 0
  fi
  stop_processes
  clean_up
  echo "stopped. No process of $ROOT is left. Images and logs stay there"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  stop_main "$@"
fi
