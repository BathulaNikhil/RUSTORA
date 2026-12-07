#!/usr/bin/env bash
set -euo pipefail
export PATH="/root/.cargo/bin:/usr/bin:/bin"
export PROTOC=/usr/bin/protoc
export RUSTORA_TEST_ETCD_ENDPOINTS=http://127.0.0.1:2379
export CARGO_BUILD_JOBS=2
LOG=/mnt/d/RUSTORA/tmp-wp266-linux.log
SUMMARY=/mnt/d/RUSTORA/tmp-wp266-linux-summary.txt
: > "$LOG"; : > "$SUMMARY"
echo "OS=$(grep PRETTY_NAME /etc/os-release)" | tee -a "$SUMMARY"
echo "RUSTC=$(rustc --version)" | tee -a "$SUMMARY"
if ! curl -sS --max-time 2 http://127.0.0.1:2379/version >/dev/null; then
  ETCD_BIN=/mnt/d/RUSTORA/.tools/etcd/etcd-v3.5.17-linux-amd64/etcd
  DATA=/tmp/etcd-wp266-data
  rm -rf "$DATA"; mkdir -p "$DATA"
  pkill -f 'etcd-v3.5.17-linux-amd64/etcd' 2>/dev/null || true
  nohup "$ETCD_BIN" --name wp266-linux --data-dir "$DATA" \
    --listen-client-urls http://127.0.0.1:2379 --advertise-client-urls http://127.0.0.1:2379 \
    --listen-peer-urls http://127.0.0.1:2380 --initial-advertise-peer-urls http://127.0.0.1:2380 \
    --initial-cluster wp266-linux=http://127.0.0.1:2380 --initial-cluster-token wp266-linux \
    --initial-cluster-state new > /tmp/etcd-wp266.log 2>&1 &
  sleep 2
fi
echo "ETCD=$(curl -sS http://127.0.0.1:2379/version)" | tee -a "$SUMMARY"
WORK=/root/rustora-linux-work
rsync -a --delete \
  --exclude target --exclude .git --exclude node_modules --exclude .tools \
  /mnt/d/RUSTORA/crates/ "$WORK/crates/"
rsync -a /mnt/d/RUSTORA/apps/ "$WORK/apps/"
rsync -a /mnt/d/RUSTORA/tests/ "$WORK/tests/"
rsync -a /mnt/d/RUSTORA/Cargo.toml /mnt/d/RUSTORA/Cargo.lock "$WORK/"
cd "$WORK"
run() { local n="$1"; shift; echo "===== BEGIN $n =====" | tee -a "$LOG" "$SUMMARY"; set +e; "$@" >>"$LOG" 2>&1; ec=$?; set -e; echo "===== END $n exit=$ec =====" | tee -a "$LOG" "$SUMMARY"; echo "$n|$ec" >> "$SUMMARY"; }
run FMT cargo fmt --all -- --check
run CLIPPY cargo clippy -p rustora-security -p rustora-api -p rustora-node-agent -p rustora-integration-tests --all-targets -- -D warnings
run SEC cargo test -p rustora-security --lib
run AGENT cargo test -p rustora-node-agent --lib
run API cargo test -p rustora-api --lib
run WP6 cargo test -p rustora-integration-tests --test gate2c6_wp6_expiry_reenrollment -- --include-ignored --test-threads=1
run WP5REG cargo test -p rustora-integration-tests --test gate2c6_wp5_revocation_cache -- --include-ignored --test-threads=1
echo ALL_DONE | tee -a "$SUMMARY"
