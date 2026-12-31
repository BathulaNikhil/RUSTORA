#!/usr/bin/env bash
# Starts an isolated containerd for the Gate 2E tests (G2E-DEC-25). Test use only.
#
#   bash start-isolated-containerd.sh 1.7.24|2.0.15      (as root, on x86_64 Linux)
#
# Returns when the daemon is ready and leaves it running. stop-isolated-containerd.sh ends it.
# Both can be used in one root session: start, run the tests, stop.
#
# containerd is process 1 of its own PID and mount namespace:
#   - /run/containerd is a private tmpfs there. Shims, runc and FIFOs use it. The host sees an
#     empty directory.
#   - When containerd ends for any reason, the kernel kills its shims and containers, and
#     their mounts disappear.
#
# Writes: /var/lib/rustora-g2e-containerd/{downloads,v<version>}, /run/rustora-g2e, and an
# empty /run/containerd if there is none. The files of 2026-12-23 directly in
# /var/lib/rustora-g2e-containerd are not used and not changed.
#
# Exit codes: 0 ready, 1 failed, 2 refused before anything was changed.
#
# stop-isolated-containerd.sh and test-harness-refusals.sh load this file for its functions.
set -euo pipefail
# A refusal inside $(...) must end the script too.
shopt -s inherit_errexit

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

# Fixed on purpose. No variable or argument can change them.
readonly ROOT=/var/lib/rustora-g2e-containerd
readonly RUN=/run/rustora-g2e
readonly SOCKET=$RUN/containerd.sock
readonly RECORD=$RUN/containerd.pid
readonly CGROUPS_BEFORE=$RUN/cgroups-before
readonly MADE_HOST_RUN=$RUN/made-run-containerd
readonly HOST_RUN=/run/containerd
readonly PAUSE_IMAGE=registry.k8s.io/pause:3.10
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
readonly HERE

refuse() {
  echo "REFUSED: $*" >&2
  exit 2
}

fail() {
  echo "FAILED: $*" >&2
  exit 1
}

# ---- Checks that change nothing ----

check_environment() {
  [[ $EUID -eq 0 ]] || refuse "run this script as root"
  [[ $(uname -sm) == "Linux x86_64" ]] || refuse "only x86_64 Linux is supported"
  [[ ${RUSTORA_G2E_ROOT-$ROOT} == "$ROOT" ]] ||
    refuse "RUSTORA_G2E_ROOT is set to another directory. Only $ROOT is allowed"
  [[ ${RUSTORA_TEST_CRI_SOCKET-$SOCKET} == "$SOCKET" ]] ||
    refuse "RUSTORA_TEST_CRI_SOCKET is set to another socket. Only $SOCKET is allowed"
  local tool
  for tool in awk curl find flock install pgrep setsid sha256sum stat tar unshare; do
    command -v "$tool" >/dev/null || refuse "$tool is not installed"
  done
}

# One harness script at a time. The lock ends with the script.
take_lock() {
  exec 9</run
  flock -n 9 || refuse "another harness script is running"
}

# A directory that exists must be real, owned by root and writable only by root.
check_dir() {
  local dir=$1 owner mode
  [[ -e $dir || -L $dir ]] || return 0
  [[ -d $dir && ! -L $dir ]] || refuse "$dir is not a real directory"
  read -r owner mode < <(stat -c '%u %a' -- "$dir")
  [[ $owner == 0 ]] || refuse "$dir is not owned by root"
  (((8#$mode & 8#022) == 0)) || refuse "$dir is writable by other users"
}

check_dirs() {
  check_dir "$ROOT"
  check_dir "$RUN"
}

check_host_containerd() {
  [[ ! -L $HOST_RUN ]] || refuse "$HOST_RUN is a symbolic link"
  [[ ! -e $HOST_RUN || -d $HOST_RUN ]] || refuse "$HOST_RUN is not a directory"
  [[ ! -e $HOST_RUN/containerd.sock && ! -L $HOST_RUN/containerd.sock ]] ||
    refuse "this host has its own containerd at $HOST_RUN/containerd.sock"
}

# The runc release for each supported containerd release.
runc_version() {
  case $1 in
    1.7.24) echo 1.2.4 ;;
    2.0.15) echo 1.3.6 ;;
    *) refuse "unsupported containerd version '$1'. Use 1.7.24 or 2.0.15" ;;
  esac
}

# ---- Processes ----

# Prints the state and the start time (fields 3 and 22 of /proc/<pid>/stat).
process_stat() {
  local text fields
  { text=$(<"/proc/$1/stat"); } 2>/dev/null || return 1
  # The name in field 2 may contain spaces and parentheses.
  read -ra fields <<<"${text##*) }"
  echo "${fields[0]} ${fields[19]}"
}

# True while the process exists. A zombie has ended.
process_exists() {
  local stat
  stat=$(process_stat "$1") && [[ $stat != Z* ]]
}

# True if this is still the same process: start time, path and the file behind the path.
process_is() {
  local pid=$1 start=$2 exe=$3 stat
  stat=$(process_stat "$pid") || return 1
  [[ ${stat#* } == "$start" ]] &&
    [[ $(readlink "/proc/$pid/exe") == "$exe" ]] &&
    [[ /proc/$pid/exe -ef $exe ]]
}

# Prints "<pid> <start time> <executable>" for every process from the harness directory.
harness_processes() {
  local link pid exe stat
  for link in /proc/[0-9]*/exe; do
    exe=$(readlink "$link" 2>/dev/null) || continue
    [[ $exe == "$ROOT"/* ]] || continue
    pid=${link#/proc/}
    pid=${pid%/exe}
    stat=$(process_stat "$pid") || continue
    echo "$pid ${stat#* } $exe"
  done
}

# Checks the text of the record file and prints it.
parse_record() {
  local pattern="^[1-9][0-9]{0,9} [0-9]{1,20} $ROOT/v[0-9]+\.[0-9]+\.[0-9]+/bin/containerd$"
  [[ $1 =~ $pattern ]] || return 1
  echo "$1"
}

# Prints the record of the started daemon, or nothing. Refuses a record that cannot be trusted.
read_record() {
  [[ -e $RECORD || -L $RECORD ]] || return 0
  [[ -f $RECORD && ! -L $RECORD ]] || refuse "$RECORD is not a regular file"
  parse_record "$(<"$RECORD")" || refuse "$RECORD is damaged. No process was signalled"
}

# Refuses if the recorded PID now belongs to something else. Prints the record if it is alive.
live_record() {
  local record pid start exe
  record=$(read_record) || exit
  [[ -n $record ]] || return 0
  read -r pid start exe <<<"$record"
  process_exists "$pid" || return 0
  process_is "$pid" "$start" "$exe" ||
    refuse "PID $pid in $RECORD is not the containerd that this harness started." \
      "No process was signalled. Check the process, then delete the file"
  echo "$record"
}

# Sends a signal only to a process that is still the expected one.
signal_process() {
  local signal=$1 pid=$2 start=$3 exe=$4
  process_is "$pid" "$start" "$exe" || return 0
  echo "sending SIG$signal to $pid ($exe)"
  kill -s "$signal" -- "$pid" 2>/dev/null || true
}

# Waits until the process has ended. $4 is the limit in tenths of a second.
wait_for_end() {
  local i
  for ((i = 0; i < $4; i++)); do
    process_exists "$1" && process_is "$1" "$2" "$3" || return 0
    sleep 0.1
  done
  return 1
}

stop_processes() {
  local record pid start exe
  record=$(live_record) || exit
  if [[ -n $record ]]; then
    read -r pid start exe <<<"$record"
    signal_process TERM "$pid" "$start" "$exe"
    if ! wait_for_end "$pid" "$start" "$exe" 200; then
      signal_process KILL "$pid" "$start" "$exe"
      wait_for_end "$pid" "$start" "$exe" 100 || fail "containerd ($pid) does not end"
    fi
  fi
  # Only left if an earlier script was interrupted, because the kernel ends the namespace.
  local -a left
  mapfile -t left < <(harness_processes)
  for record in "${left[@]}"; do
    read -r pid start exe <<<"$record"
    signal_process KILL "$pid" "$start" "$exe"
    wait_for_end "$pid" "$start" "$exe" 100 || fail "$exe ($pid) does not end"
  done
  record=$(harness_processes)
  [[ -z $record ]] || fail "processes from $ROOT are still running: $record"
}

# ---- What a stopped daemon leaves behind ----

# containerd puts the containers of CRI into the cgroup "k8s.io" of every controller.
k8s_cgroups() {
  local dir
  for dir in /sys/fs/cgroup/k8s.io /sys/fs/cgroup/*/k8s.io; do
    if [[ -d $dir && ! -L $dir && ! -L ${dir%/*} ]]; then echo "$dir"; fi
  done
}

# rmdir cannot remove a cgroup that still has processes.
remove_cgroups() {
  [[ -f $CGROUPS_BEFORE ]] || return 0
  local dir i
  while IFS= read -r dir; do
    if grep -Fxq -- "$dir" "$CGROUPS_BEFORE"; then continue; fi
    for ((i = 0; i < 20; i++)); do
      find "$dir" -depth -type d -exec rmdir -- {} \; 2>/dev/null || true
      [[ -d $dir ]] || break
      sleep 0.1
    done
    [[ ! -d $dir ]] || fail "cgroup $dir is still in use"
    echo "removed cgroup $dir"
  done < <(k8s_cgroups)
  rm -f -- "$CGROUPS_BEFORE"
}

# Call only when no harness process is left. Images stay in $ROOT/v<version>/data.
clean_up() {
  local mounts
  mounts=$(awk -v a="$ROOT" -v b="$RUN" -v c="$HOST_RUN" '
    $5 == a || $5 == b || $5 == c || index($5, a "/") == 1 || index($5, b "/") == 1 ||
      index($5, c "/") == 1 { print $5 }' /proc/self/mountinfo)
  [[ -z $mounts ]] || fail "unexpected mounts, nothing was removed: $mounts"
  [[ -d $RUN ]] || return 0
  rm -f -- "$SOCKET" "$SOCKET.ttrpc" "$RECORD.new" "$RECORD"
  remove_cgroups
  if [[ -f $MADE_HOST_RUN ]]; then
    if [[ -d $HOST_RUN && ! -L $HOST_RUN ]]; then
      rmdir -- "$HOST_RUN" || fail "$HOST_RUN was created by the harness but is not empty"
    fi
    rm -f -- "$MADE_HOST_RUN"
  fi
  rmdir -- "$RUN" || fail "$RUN contains files that the harness did not create"
}

# ---- Downloads ----

# Prints the pinned SHA-256 of a file name.
pinned_hash() {
  local hash
  hash=$(awk -v name="$1" '$1 !~ /^#/ && $2 == name { print $1 }' "$HERE/checksums.sha256")
  [[ $hash =~ ^[0-9a-f]{64}$ ]] || refuse "checksums.sha256 has no single valid entry for $1"
  echo "$hash"
}

has_pinned_hash() {
  local expected actual
  expected=$(pinned_hash "$2")
  actual=$(sha256sum <"$1") || return 1
  [[ ${actual%% *} == "$expected" ]]
}

# Checks the stored copy of a file, or downloads the file to $TMP and checks it there.
obtain() {
  local name=$1 url=$2 stored=$ROOT/downloads/$1
  pinned_hash "$name" >/dev/null
  if [[ -e $stored || -L $stored ]]; then
    [[ -f $stored && ! -L $stored ]] || refuse "$stored is not a regular file"
    has_pinned_hash "$stored" "$name" ||
      refuse "$stored does not match its pinned SHA-256. It was not used or changed"
    return 0
  fi
  echo "downloading $url"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 --max-time 900 \
    -o "$TMP/$name" -- "$url" || fail "cannot download $url"
  has_pinned_hash "$TMP/$name" "$name" ||
    refuse "the download of $name does not match its pinned SHA-256. It was deleted"
}

# Keeps a checked download for the next start.
store() {
  if [[ -f $TMP/$1 ]]; then
    install -m 0600 -- "$TMP/$1" "$ROOT/downloads/$1.new"
    mv -f -- "$ROOT/downloads/$1.new" "$ROOT/downloads/$1"
  fi
  has_pinned_hash "$ROOT/downloads/$1" "$1" || fail "$ROOT/downloads/$1 changed unexpectedly"
}

# ---- Configuration ----

# Prints the configuration. Key names were checked against docs/cri/config.md of each release
# and against the output of its "containerd config dump".
# Every default path outside the harness that containerd reads or creates is redirected:
# /etc/cni, /opt/cni, /opt/containerd, /etc/cdi, /var/run/cdi, /var/run/nri, /var/run/netns.
print_config() {
  local version=$1 dir=$ROOT/v$1 format
  case $version in
    1.7.*) format=2 ;;
    2.0.*) format=3 ;;
    *) refuse "no configuration for containerd '$version'" ;;
  esac
  cat <<EOF
version = $format
imports = []
root = "$dir/data"
state = "$HOST_RUN"

[grpc]
  address = "$SOCKET"
  uid = 0
  gid = 0

[plugins."io.containerd.internal.v1.opt"]
  path = "$dir/opt"

[plugins."io.containerd.nri.v1.nri"]
  disable = true
EOF
  local runtime
  if [[ $format == 2 ]]; then
    runtime='plugins."io.containerd.grpc.v1.cri"'
    cat <<EOF

[$runtime]
  sandbox_image = "$PAUSE_IMAGE"
  cdi_spec_dirs = ["$dir/cdi"]
  netns_mounts_under_state_dir = true

[$runtime.registry]
  config_path = "$dir/certs.d"
EOF
  else
    runtime='plugins."io.containerd.cri.v1.runtime"'
    cat <<EOF

[plugins."io.containerd.cri.v1.images".pinned_images]
  sandbox = "$PAUSE_IMAGE"

[plugins."io.containerd.cri.v1.images".registry]
  config_path = "$dir/certs.d"

[plugins."io.containerd.image-verifier.v1.bindir"]
  bin_dir = "$dir/image-verifier"

[$runtime]
  cdi_spec_dirs = ["$dir/cdi"]
  netns_mounts_under_state_dir = true
EOF
  fi
  cat <<EOF

[$runtime.cni]
  bin_dir = "$dir/cni/bin"
  conf_dir = "$dir/cni/net.d"

[$runtime.containerd.runtimes.runc]
  runtime_type = "io.containerd.runc.v2"

[$runtime.containerd.runtimes.runc.options]
  BinaryName = "$dir/bin/runc"
  SystemdCgroup = false
EOF
}

# ---- Start ----

# Runs as process 1 of the new namespaces. Arguments: containerd, configuration, /run/containerd
# and the mount namespace of the host.
# shellcheck disable=SC2016  # Expanded by the inner shell.
readonly IN_NAMESPACE='
set -euo pipefail
[[ $$ -eq 1 && $(readlink /proc/self/ns/mnt) != "$4" ]] || { echo "namespaces are not private"; exit 1; }
umask 022
mount -t tmpfs -o mode=0711,nosuid,nodev rustora-g2e "$3"
exec "$1" --config "$2"
'

is_ready() {
  local bin=$1
  [[ -S $SOCKET ]] || return 1
  "$bin/ctr" --address "$SOCKET" --connect-timeout 2s --timeout 5s version >/dev/null 2>&1
}

# The daemon must be the requested version, and every CRI plugin must have loaded.
check_daemon() {
  local bin=$1 version=$2 reported
  [[ $(stat -c '%u %g %a' -- "$SOCKET") == "0 0 660" ]] || fail "$SOCKET is not root:root 0660"
  reported=$("$bin/ctr" --address "$SOCKET" --timeout 5s version |
    awk '/^Server:/ { server = 1 } server && $1 == "Version:" { v = $2 } END { print v }')
  [[ $reported == "v$version" ]] || fail "the daemon reports version '$reported'"
  "$bin/ctr" --address "$SOCKET" --timeout 5s plugins ls | awk '
    $1 == "io.containerd.grpc.v1" && $2 == "cri" { found = 1; if ($NF != "ok") bad = 1 }
    $1 == "io.containerd.cri.v1" && $NF != "ok" { bad = 1 }
    END { exit !(found && !bad) }' || fail "a CRI plugin of containerd did not load"
}

TMP=
LAUNCHER=
CHANGED=0

# Removes the temporary files. After a failed start, also ends and removes everything else.
on_exit() {
  local code=$?
  trap - EXIT
  if [[ -n $TMP ]]; then
    rm -f -- "$TMP/$ARCHIVE" "$TMP/$RUNC"
    rmdir -- "$TMP" || true
  fi
  if ((code != 0 && CHANGED)); then
    echo "undoing the failed start" >&2
    # Still our own child, so the PID cannot belong to another process.
    if [[ -n $LAUNCHER && -n $(jobs -pr) ]]; then kill -KILL "$LAUNCHER" 2>/dev/null || true; fi
    stop_processes
    clean_up
  fi
  exit "$code"
}

start_main() {
  [[ $# -eq 1 ]] || refuse "usage: start-isolated-containerd.sh 1.7.24|2.0.15"
  local version=$1 runc dir=$ROOT/v$1 bin=$ROOT/v$1/bin record left pid i
  runc=$(runc_version "$version") || exit
  check_environment
  take_lock
  check_host_containerd
  check_dirs
  check_dir "$ROOT/downloads"
  check_dir "$dir"

  record=$(live_record) || exit
  if [[ -n $record ]]; then
    [[ $record == *" $bin/containerd" ]] || refuse "another version is running: $record"
    is_ready "$bin" || refuse "containerd is running but does not answer. Stop it first: $record"
    echo "already running: $record socket=$SOCKET"
    return 0
  fi
  left=$(harness_processes)
  [[ -z $left ]] || refuse "processes of an earlier run are left. Run the stop script first: $left"

  ARCHIVE=containerd-$version-linux-amd64.tar.gz
  RUNC=runc-$runc-linux-amd64
  readonly ARCHIVE RUNC
  trap on_exit EXIT
  trap 'exit 1' HUP INT TERM
  TMP=$(mktemp -d /var/tmp/rustora-g2e.XXXXXXXXXX)
  obtain "$ARCHIVE" \
    "https://github.com/containerd/containerd/releases/download/v$version/$ARCHIVE"
  obtain "$RUNC" "https://github.com/opencontainers/runc/releases/download/v$runc/runc.amd64"

  # Everything above only checks. Changes start here.
  CHANGED=1
  clean_up # After a crash.
  install -d -m 0700 -- "$ROOT/downloads" "$dir" "$bin" "$dir/data" "$dir/opt" "$dir/cdi" \
    "$dir/certs.d" "$dir/cni" "$dir/cni/bin" "$dir/cni/net.d"
  [[ -z $(find "$dir/cni" -mindepth 2 -print -quit) ]] || fail "$dir/cni must stay empty"
  store "$ARCHIVE"
  store "$RUNC"
  # Unpacked on every start, so the binaries always come from a checked archive.
  tar -xzf "$ROOT/downloads/$ARCHIVE" -C "$bin" --no-same-owner --strip-components=1 \
    bin/containerd bin/containerd-shim-runc-v2 bin/ctr
  install -m 0755 -- "$ROOT/downloads/$RUNC" "$bin/runc"
  print_config "$version" >"$dir/config.toml"

  install -d -m 0700 -- "$RUN"
  k8s_cgroups >"$CGROUPS_BEFORE"
  if [[ ! -e $HOST_RUN ]]; then
    : >"$MADE_HOST_RUN"
    install -d -m 0711 -- "$HOST_RUN"
  fi

  local log=$dir/containerd.log
  echo "=== start $(date -Is) containerd $version runc $runc" >>"$log"
  setsid unshare --mount --propagation private --pid --fork --kill-child --mount-proc -- \
    env -i PATH="$bin:$PATH" bash -c "$IN_NAMESPACE" rustora-g2e \
    "$bin/containerd" "$dir/config.toml" "$HOST_RUN" "$(readlink /proc/self/ns/mnt)" \
    >>"$log" 2>&1 </dev/null 9>&- &
  LAUNCHER=$!

  pid=
  for ((i = 0; i < 600; i++)); do
    process_exists "$LAUNCHER" || break
    if [[ -z $pid ]]; then
      pid=$(pgrep -P "$LAUNCHER" || true)
      if [[ -n $pid && $(readlink "/proc/$pid/exe") == "$bin/containerd" ]]; then
        record=$(process_stat "$pid")
        parse_record "$pid ${record#* } $bin/containerd" >"$RECORD.new"
        mv -f -- "$RECORD.new" "$RECORD"
      else
        pid=
      fi
    elif is_ready "$bin"; then
      check_daemon "$bin" "$version"
      disown "$LAUNCHER"
      CHANGED=0
      echo "ready: containerd $version runc $runc pid=$pid socket=$SOCKET"
      echo "images: $dir/data  log: $log  ctr: $bin/ctr --address $SOCKET -n k8s.io"
      if [[ -e $ROOT/bin || -e $ROOT/data ]]; then
        echo "note: the files of 2026-12-23 in $ROOT (bin, data, state, ...) were left alone"
      fi
      return 0
    fi
    sleep 0.1
  done
  tail -n 40 -- "$log" >&2 || true
  fail "containerd did not become ready. See $log"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  start_main "$@"
fi
