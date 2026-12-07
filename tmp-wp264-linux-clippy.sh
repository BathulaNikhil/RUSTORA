set -euo pipefail
export PATH="/root/.cargo/bin:/usr/bin:/bin"
export PROTOC=/usr/bin/protoc
cp /mnt/d/RUSTORA/tests/tests/control_plane_api_security_events.rs /root/rustora-linux-work/tests/tests/
# also sync admin routes and related crates briefly
rsync -a /mnt/d/RUSTORA/crates/rustora-api/src/ /root/rustora-linux-work/crates/rustora-api/src/
rsync -a /mnt/d/RUSTORA/crates/rustora-security/src/ /root/rustora-linux-work/crates/rustora-security/src/
cd /root/rustora-linux-work
cargo clippy -p rustora-security -p rustora-api -p rustora-integration-tests --all-targets -- -D warnings
echo CLIPPY_EXIT=$?