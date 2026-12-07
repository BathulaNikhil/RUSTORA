set -euo pipefail
export PATH="/root/.cargo/bin:/usr/bin:/bin"
export PROTOC=/usr/bin/protoc
export RUSTORA_TEST_ETCD_ENDPOINTS=http://127.0.0.1:2379
export RUSTORA_ETCD_ENDPOINTS=http://127.0.0.1:2379
export CARGO_BUILD_JOBS=2
LOG=/mnt/d/RUSTORA/tmp-wp264-linux-verify.log
SUMMARY=/mnt/d/RUSTORA/tmp-wp264-linux-summary.txt
: > "$LOG"; : > "$SUMMARY"
echo "OS=$(grep PRETTY_NAME /etc/os-release)" | tee -a "$SUMMARY"
echo "RUSTC=$(rustc --version)" | tee -a "$SUMMARY"
# Ensure etcd
if ! curl -sS --max-time 2 http://127.0.0.1:2379/version >/dev/null; then
  ETCD_BIN=/mnt/d/RUSTORA/.tools/etcd/etcd-v3.5.17-linux-amd64/etcd
  DATA=/tmp/etcd-wp264-data
  rm -rf "$DATA"; mkdir -p "$DATA"
  pkill -f 'etcd-v3.5.17-linux-amd64/etcd' 2>/dev/null || true
  nohup "$ETCD_BIN" --name wp264-linux --data-dir "$DATA" \
    --listen-client-urls http://127.0.0.1:2379 --advertise-client-urls http://127.0.0.1:2379 \
    --listen-peer-urls http://127.0.0.1:2380 --initial-advertise-peer-urls http://127.0.0.1:2380 \
    --initial-cluster wp264-linux=http://127.0.0.1:2380 --initial-cluster-token wp264-linux-token \
    --initial-cluster-state new > /tmp/etcd-wp264.log 2>&1 &
  sleep 2
fi
echo "ETCD=$(curl -sS http://127.0.0.1:2379/version)" | tee -a "$SUMMARY"
# Prefer synced worktree if present, else mount
WORK=""
if [ -d /root/rustora-linux-work ]; then WORK=/root/rustora-linux-work
elif [ -d /mnt/d/RUSTORA ]; then WORK=/mnt/d/RUSTORA
fi
echo "WORK=$WORK" | tee -a "$SUMMARY"
cd "$WORK"
# Sync critical changed sources from D: if using separate worktree
if [ "$WORK" = "/root/rustora-linux-work" ]; then
  rsync -a --delete \
    --exclude target --exclude .git --exclude node_modules --exclude .tools \
    /mnt/d/RUSTORA/crates/ /root/rustora-linux-work/crates/ || true
  rsync -a /mnt/d/RUSTORA/tests/tests/gate2c6_wp4_certificate_revocation.rs /root/rustora-linux-work/tests/tests/ || true
  rsync -a /mnt/d/RUSTORA/Cargo.toml /mnt/d/RUSTORA/Cargo.lock /root/rustora-linux-work/ || true
fi
run() { local n="$1"; shift; echo "===== BEGIN $n =====" | tee -a "$LOG" "$SUMMARY"; set +e; "$@" >>"$LOG" 2>&1; ec=$?; set -e; echo "===== END $n exit=$ec =====" | tee -a "$LOG" "$SUMMARY"; echo "$n|$ec" >> "$SUMMARY"; }
run FMT cargo fmt --all -- --check
run CLIPPY cargo clippy -p rustora-security -p rustora-api -p rustora-integration-tests --all-targets -- -D warnings
run SEC cargo test -p rustora-security --lib
run API cargo test -p rustora-api --lib
run WP4 cargo test -p rustora-integration-tests --test gate2c6_wp4_certificate_revocation -- --include-ignored --test-threads=1
echo ALL_DONE | tee -a "$SUMMARY"