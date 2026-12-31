#!/usr/bin/env bash
# Tests the safety rules of the containerd harness (G2E-DEC-25). Run as root, without
# arguments. Starts no containerd and downloads nothing.
#
# Everything runs in private mount and PID namespaces with an empty /run, /var/lib, /var/tmp and
# /sys/fs/cgroup. The fixed harness paths can be filled with bad content there, and the files,
# processes and cgroups of the host cannot be reached.
#
# Each refusal must exit with code 2, give the expected reason and change no file.
# Exit codes: 0 all passed, 1 a test failed, 2 not run.
set -euo pipefail

if [[ ${1-} != --inside ]]; then
  # Also sets HERE.
  # shellcheck source=start-isolated-containerd.sh
  source "$(dirname -- "${BASH_SOURCE[0]}")/start-isolated-containerd.sh"
  [[ $# -eq 0 ]] || refuse "this script takes no arguments"
  check_environment
  exec unshare --mount --propagation private --pid --fork --kill-child --mount-proc -- \
    bash "$HERE/test-harness-refusals.sh" --inside "$(readlink /proc/self/ns/mnt)"
fi

if [[ $$ -ne 1 || $(readlink /proc/self/ns/mnt) == "${2:?}" ]]; then
  echo "REFUSED: --inside is only for the script itself" >&2
  exit 2
fi
umask 022
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
readonly HERE
readonly CGROUPS=/sys/fs/cgroup
readonly -a REPLACED=(/run /var/lib /var/tmp "$CGROUPS")
for dir in "${REPLACED[@]}"; do
  mount -t tmpfs -o mode=0755,nosuid,nodev g2e-test "$dir"
done

readonly ROOT=/var/lib/rustora-g2e-containerd
readonly RUN=/run/rustora-g2e
readonly RECORD=$RUN/containerd.pid
readonly BIN=$ROOT/v1.7.24/bin
readonly ARCHIVE=containerd-1.7.24-linux-amd64.tar.gz
readonly START=$HERE/start-isolated-containerd.sh
readonly STOP=$HERE/stop-isolated-containerd.sh
unset RUSTORA_G2E_ROOT RUSTORA_TEST_CRI_SOCKET RUSTORA_CRI_SOCKET

passed=0
failed=0

report() {
  if [[ $1 == ok ]]; then
    passed=$((passed + 1))
    echo "ok      $2"
  else
    failed=$((failed + 1))
    echo "FAILED  $2: $3"
  fi
}

snapshot() {
  # Without the times of directories: a temporary file changes them and is allowed.
  find "${REPLACED[@]}" -type d -printf '%p %y %m %U:%G\n' | sort
  find "${REPLACED[@]}" ! -type d -printf '%p %y %m %U:%G %s %T@ %l\n' | sort
  find "${REPLACED[@]}" -type f -exec sha256sum {} + | sort
}

# Empty harness directories before every test.
reset() {
  find "${REPLACED[@]}" -mindepth 1 -delete
}

# expect <exit code> <text in the output> <name> <command...>. Exit code 2 also means: no change.
expect() {
  local code=$1 text=$2 name=$3 before after output actual=0
  shift 3
  before=$(snapshot)
  output=$("$@" 2>&1) || actual=$?
  after=$(snapshot)
  if [[ $actual -ne $code ]]; then
    report failed "$name" "exit code $actual instead of $code: $output"
  elif [[ $output != *"$text"* ]]; then
    report failed "$name" "unexpected output: $output"
  elif [[ $code -eq 2 && $before != "$after" ]]; then
    report failed "$name" "files changed: $(diff <(echo "$before") <(echo "$after") || true)"
  else
    report ok "$name"
  fi
}

check() {
  local name=$1
  shift
  if "$@"; then report ok "$name"; else report failed "$name" "false: $*"; fi
}

is_alive() {
  [[ -d /proc/$1 ]] && ! grep -q '^State:.*Z' "/proc/$1/status"
}

is_gone() {
  ! is_alive "$1"
}

is_missing() {
  [[ ! -e $1 && ! -L $1 ]]
}

start_time() {
  local text fields
  text=$(<"/proc/$1/stat")
  read -ra fields <<<"${text##*) }"
  echo "${fields[19]}"
}

# Runs a copy of "sleep" under the given path. Sets PROCESS.
run_as() {
  mkdir -p -- "${1%/*}"
  chmod 0700 "$ROOT"
  cp /usr/bin/sleep "$1"
  "$1" 600 &
  PROCESS=$!
  local i
  for ((i = 0; i < 50; i++)); do
    if [[ $(readlink "/proc/$PROCESS/exe") == "$1" ]]; then return 0; fi
    sleep 0.1
  done
  return 1
}

write_record() {
  mkdir -p -m 0700 "$RUN"
  echo "$1" >"$RECORD"
}

# --- Arguments and environment ---
reset
expect 2 "usage:" "start without a version" bash "$START"
for version in "" 1.7 1.7.23 2.0.0 ../1.7.24 "1.7.24 " latest; do
  expect 2 "unsupported containerd version" "start with version '$version'" bash "$START" "$version"
done
expect 2 "takes no arguments" "stop with an argument" bash "$STOP" 1.7.24
for script in "$START 1.7.24" "$STOP"; do
  read -ra command <<<"bash $script"
  name=${script##*/}
  expect 2 "Only $ROOT is allowed" "wrong directory: $name" \
    env RUSTORA_G2E_ROOT=/var/lib/containerd "${command[@]}"
  for socket in /run/containerd/containerd.sock /run/docker.sock ""; do
    expect 2 "Only $RUN/containerd.sock is allowed" "wrong socket '$socket': $name" \
      env RUSTORA_TEST_CRI_SOCKET="$socket" "${command[@]}"
  done
done
expect 0 "nothing to stop" "the production setting RUSTORA_CRI_SOCKET is ignored" \
  env RUSTORA_CRI_SOCKET=/run/containerd/containerd.sock bash "$STOP"

# --- Host containerd ---
mkdir /run/containerd
: >/run/containerd/containerd.sock
expect 2 "has its own containerd" "host containerd socket" bash "$START" 1.7.24
reset
mkdir /run/elsewhere
ln -s /run/elsewhere /run/containerd
expect 2 "symbolic link" "/run/containerd is a symbolic link" bash "$START" 1.7.24

# --- Harness directories ---
for dir in "$ROOT" "$RUN"; do
  for script in "$START 1.7.24" "$STOP"; do
    read -ra command <<<"bash $script"
    name="$dir, ${script##*/}"
    reset
    mkdir /var/lib/elsewhere
    ln -s /var/lib/elsewhere "$dir"
    expect 2 "not a real directory" "symbolic link: $name" "${command[@]}"
    reset
    mkdir -m 0777 "$dir"
    chmod 0777 "$dir"
    expect 2 "writable by other users" "world-writable: $name" "${command[@]}"
    reset
    mkdir "$dir"
    chown 1000 "$dir"
    expect 2 "not owned by root" "foreign owner: $name" "${command[@]}"
  done
done

# --- Checksums ---
reset
mkdir -p -m 0700 "$ROOT" "$ROOT/downloads"
echo "not containerd" >"$ROOT/downloads/$ARCHIVE"
expect 2 "does not match its pinned SHA-256" "bad checksum of a stored file" bash "$START" 1.7.24
reset
# A function replaces curl, so the real start script gets a wrong file.
# shellcheck disable=SC2016
bad_download='
source "$1"
curl() {
  while [[ $1 != -o ]]; do shift; done
  echo "not containerd" >"$2"
}
start_main 1.7.24'
expect 2 "does not match its pinned SHA-256" "bad checksum of a download" \
  bash -c "$bad_download" test "$START"
reset
mkdir /var/lib/copy
cp "$START" "$STOP" /var/lib/copy
grep -v "$ARCHIVE\$" "$HERE/checksums.sha256" >/var/lib/copy/checksums.sha256
expect 2 "no single valid entry" "missing checksum" \
  bash "/var/lib/copy/${START##*/}" 1.7.24
{ cat "$HERE/checksums.sha256"; echo "$(printf '0%.0s' {1..64})  $ARCHIVE"; } \
  >/var/lib/copy/checksums.sha256
expect 2 "no single valid entry" "two checksums for one file" \
  bash "/var/lib/copy/${START##*/}" 1.7.24

# --- Processes ---
sleep 600 &
foreign=$!
foreign_start=$(start_time "$foreign")
for script in "$START 1.7.24" "$STOP"; do
  read -ra command <<<"bash $script"
  name=${script##*/}
  reset
  write_record "$foreign $foreign_start $BIN/containerd"
  expect 2 "is not the containerd that this harness started" "foreign PID: $name" "${command[@]}"
  for record in "$foreign" "" "-1 1 $BIN/containerd" "$foreign $foreign_start /usr/bin/sleep" \
    "$foreign $foreign_start $ROOT/v1.7.24/../../../../usr/bin/sleep"; do
    write_record "$record"
    expect 2 "is damaged" "record '$record': $name" "${command[@]}"
  done

  reset
  run_as "$BIN/containerd"
  daemon=$PROCESS
  write_record "$daemon 1 $BIN/containerd"
  expect 2 "is not the containerd that this harness started" "wrong start time: $name" "${command[@]}"
  check "process with another start time survives: $name" is_alive "$daemon"
  kill -KILL "$daemon"
done
check "foreign process survives every refusal" is_alive "$foreign"

reset
run_as "$BIN/containerd-shim-runc-v2"
shim=$PROCESS
expect 2 "processes of an earlier run are left" "start while a shim is left" bash "$START" 1.7.24
check "start does not signal the shim" is_alive "$shim"

# --- The stop script does its work, and only that ---
run_as "$BIN/containerd"
daemon=$PROCESS
write_record "$daemon $(start_time "$daemon") $BIN/containerd"
mkdir -p "$CGROUPS/cpu/k8s.io/old" "$CGROUPS/memory/k8s.io/pod/container"
echo "$CGROUPS/cpu/k8s.io" >"$RUN/cgroups-before"
: >"$RUN/made-run-containerd"
mkdir /run/containerd "$ROOT/v1.7.24/data"
echo image >"$ROOT/v1.7.24/data/image"
expect 0 "stopped" "stop" bash "$STOP"
check "stop ends the recorded daemon" is_gone "$daemon"
check "stop ends a leftover shim" is_gone "$shim"
check "stop leaves other processes alone" is_alive "$foreign"
check "stop removes $RUN" is_missing "$RUN"
check "stop removes the /run/containerd of the harness" is_missing /run/containerd
check "stop removes the new cgroups" is_missing "$CGROUPS/memory/k8s.io"
check "stop keeps the cgroups that were there before" test -d "$CGROUPS/cpu/k8s.io/old"
check "stop keeps the images" test -f "$ROOT/v1.7.24/data/image"
expect 0 "nothing to stop" "stop again" bash "$STOP"

reset
sleep 0 &
ended=$!
wait "$ended"
write_record "$ended 1 $BIN/containerd"
mkdir /run/containerd
expect 0 "stopped" "stop after a crash" bash "$STOP"
check "stale record is removed" is_missing "$RUN"
check "a /run/containerd of the host stays" test -d /run/containerd

reset
mkdir -m 0700 "$RUN"
: >"$RUN/made-run-containerd"
mkdir /run/containerd
echo foreign >/run/containerd/file
expect 1 "is not empty" "a filled /run/containerd is not removed" bash "$STOP"
check "its content stays" test -f /run/containerd/file

echo "$passed passed, $failed failed"
[[ $failed -eq 0 && $passed -gt 0 ]]
