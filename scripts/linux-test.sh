#!/usr/bin/env bash
# DeviceCryptor Linux end-to-end test harness (unprivileged FAT checkout path).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
# Always rebuild so the harness exercises the current tree (not a stale binary).
echo "building dc…"
cargo build --release -p dc-cli
DC="${DC:-$CARGO_TARGET_DIR/release/dc}"

WORKDIR="${WORKDIR:-$ROOT/testdata/linux-e2e}"
rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"/{mnt,mnt2,mnt-outer,mnt-hidden,mnt-ch,state,config}
chmod 700 "$WORKDIR/state" "$WORKDIR/config"
export XDG_STATE_HOME="$WORKDIR/state"
export XDG_CONFIG_HOME="$WORKDIR/config"

PASS='linux-e2e-pass-phrase'
HPASS='hidden-e2e-pass-phrase'
NEWPASS='linux-e2e-new-pass'
KF="$WORKDIR/keyfile.bin"
dd if=/dev/urandom of="$KF" bs=1024 count=4 status=none

echo "== create FAT32 volume with keyfile (human size) =="
"$DC" create "$WORKDIR/vol.dc" --size 16M --password "$PASS" --fs fat32 --keyfile "$KF"

echo "== info =="
"$DC" info "$WORKDIR/vol.dc" --password "$PASS" --keyfile "$KF"

echo "== mount / write / dismount =="
"$DC" mount "$WORKDIR/vol.dc" "$WORKDIR/mnt" --password "$PASS" --keyfile "$KF" --id e2e1
echo 'hello from linux e2e' > "$WORKDIR/mnt/readme.txt"
mkdir -p "$WORKDIR/mnt/docs"
echo 'nested' > "$WORKDIR/mnt/docs/a.txt"
"$DC" status | grep -q e2e1
# Dismount: id only — no password/keyfile (session from mount)
"$DC" dismount --id e2e1

echo "== remount verify persistence =="
"$DC" mount "$WORKDIR/vol.dc" "$WORKDIR/mnt2" --password "$PASS" --keyfile "$KF" --id e2e2
grep -q 'hello from linux e2e' "$WORKDIR/mnt2/readme.txt"
grep -q 'nested' "$WORKDIR/mnt2/docs/a.txt"
"$DC" dismount --id e2e2

echo "== wrong password rejected =="
if "$DC" info "$WORKDIR/vol.dc" --password 'wrong-password' --keyfile "$KF" 2>/dev/null; then
  echo "ERROR: wrong password should fail" >&2
  exit 1
fi
echo "ok (rejected)"

echo "== header backup / chpasswd / restore =="
"$DC" header backup "$WORKDIR/vol.dc" "$WORKDIR/vol.hdrbak"
"$DC" chpasswd "$WORKDIR/vol.dc" --password "$PASS" --new-password "$NEWPASS" --keyfile "$KF"
if "$DC" info "$WORKDIR/vol.dc" --password "$PASS" --keyfile "$KF" 2>/dev/null; then
  echo "ERROR: old password should fail after chpasswd" >&2
  exit 1
fi
"$DC" info "$WORKDIR/vol.dc" --password "$NEWPASS" --keyfile "$KF" >/dev/null
"$DC" mount "$WORKDIR/vol.dc" "$WORKDIR/mnt-ch" --password "$NEWPASS" --keyfile "$KF" --id e2e-ch
grep -q 'hello from linux e2e' "$WORKDIR/mnt-ch/readme.txt"
"$DC" dismount --id e2e-ch
# Restore pre-chpasswd headers
"$DC" header restore "$WORKDIR/vol.dc" "$WORKDIR/vol.hdrbak"
"$DC" info "$WORKDIR/vol.dc" --password "$PASS" --keyfile "$KF" >/dev/null
echo "ok (chpasswd + header backup/restore)"

echo "== duplicate mount id rejected =="
"$DC" mount "$WORKDIR/vol.dc" "$WORKDIR/mnt" --password "$PASS" --keyfile "$KF" --id e2e-dup
if "$DC" mount "$WORKDIR/vol.dc" "$WORKDIR/mnt2" --password "$PASS" --keyfile "$KF" --id e2e-dup 2>/dev/null; then
  echo "ERROR: duplicate mount id should fail" >&2
  exit 1
fi
"$DC" dismount --id e2e-dup
echo "ok (duplicate mount id rejected)"

echo "== embedded backup header recovery =="
# Note: chpasswd updated the embedded backup to $NEWPASS, while `header restore`
# intentionally restored only the front 128 KiB (back to $PASS), leaving the
# embedded backup intact at $NEWPASS.
python3 -c '
p = "'"$WORKDIR"'/vol.dc"
with open(p, "r+b") as f:
    f.seek(80)
    b = f.read(1)
    f.seek(80)
    f.write(bytes([b[0] ^ 0xff]))
'
if "$DC" info "$WORKDIR/vol.dc" --password "$PASS" --keyfile "$KF" 2>/dev/null; then
  echo "ERROR: flipped primary header should fail" >&2
  exit 1
fi
DC_PW="$NEWPASS" "$DC" header restore-embedded "$WORKDIR/vol.dc" --password-env DC_PW --keyfile "$KF"
DC_PW="$NEWPASS" "$DC" info "$WORKDIR/vol.dc" --password-env DC_PW --keyfile "$KF" >/dev/null
echo "ok (embedded backup header restore + --password-env)"

echo "== ML-KEM keywrap + tamper rejection =="
"$DC" keywrap gen --ek "$WORKDIR/ek.bin" --dk "$WORKDIR/dk.bin"
dd if=/dev/urandom of="$WORKDIR/secret.bin" bs=32 count=1 status=none
"$DC" keywrap wrap --ek "$WORKDIR/ek.bin" --infile "$WORKDIR/secret.bin" --outfile "$WORKDIR/secret.wrap"
"$DC" keywrap unwrap --dk "$WORKDIR/dk.bin" --infile "$WORKDIR/secret.wrap" --outfile "$WORKDIR/secret.out"
cmp -s "$WORKDIR/secret.bin" "$WORKDIR/secret.out"
cp "$WORKDIR/secret.wrap" "$WORKDIR/secret.bad.wrap"
python3 -c '
p = "'"$WORKDIR"'/secret.bad.wrap"
with open(p, "r+b") as f:
    f.seek(-1, 2)
    b = f.read(1)
    f.seek(-1, 2)
    f.write(bytes([b[0] ^ 0x01]))
'
if "$DC" keywrap unwrap --dk "$WORKDIR/dk.bin" --infile "$WORKDIR/secret.bad.wrap" --outfile "$WORKDIR/secret.bad.out" 2>/dev/null; then
  echo "ERROR: tampered keywrap should fail" >&2
  exit 1
fi
echo "ok (ML-KEM authenticated wrap/unwrap)"

echo "== hidden volume =="
"$DC" create "$WORKDIR/hidden.dc" --size 32M --password "$PASS" --fs fat32 \
  --hidden-size 8M --hidden-password "$HPASS"
"$DC" mount "$WORKDIR/hidden.dc" "$WORKDIR/mnt-outer" --password "$PASS" --id outer1 --fs fat32
echo 'outer-visible' > "$WORKDIR/mnt-outer/outer.txt"
"$DC" dismount --id outer1
"$DC" mount "$WORKDIR/hidden.dc" "$WORKDIR/mnt-hidden" --password "$HPASS" --id hid1 --fs fat32
echo 'secret-hidden' > "$WORKDIR/mnt-hidden/secret.txt"
"$DC" dismount --id hid1
"$DC" mount "$WORKDIR/hidden.dc" "$WORKDIR/mnt-hidden" --password "$HPASS" --id hid2 --fs fat32
grep -q 'secret-hidden' "$WORKDIR/mnt-hidden/secret.txt"
"$DC" dismount --id hid2
"$DC" mount "$WORKDIR/hidden.dc" "$WORKDIR/mnt-outer" --password "$PASS" --id outer2 --fs fat32
grep -q 'outer-visible' "$WORKDIR/mnt-outer/outer.txt"
# Outer must not show hidden file
if [[ -e "$WORKDIR/mnt-outer/secret.txt" ]]; then
  echo "ERROR: hidden file visible in outer mount" >&2
  exit 1
fi
"$DC" dismount --id outer2

echo "== unit tests =="
cargo test --release -p dc-crypto -p dc-format -p dc-volume -p dc-platform -p dc-cli -- --test-threads=1

echo
echo "ALL LINUX E2E CHECKS PASSED"
echo "Artifacts: $WORKDIR"
