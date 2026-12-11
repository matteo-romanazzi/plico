#!/usr/bin/env bash
# Layer 1: Plico against independent tools, with a throwaway authority.
#
# Starts a local time-stamp authority backed by `openssl ts -reply`, stamps a file
# with Plico, then checks the bundle with OpenSSL, the reference Go age library
# and plain zip code that share nothing with Plico. Then tampers with the
# bundle in several ways and requires Plico (and OpenSSL) to reject each.
#
# Needs: openssl, python3 (or python), go, and a built plico (PLICO=path).
# Everything it creates lives in a temporary directory; no key is kept.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash: do not rewrite /CN=... style arguments

native() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
PLICO=$(native "${PLICO:-$root/target/debug/plico}")
PY=
for candidate in python3 python; do   # on Windows, python3 can be a non-working Store stub
  if "$candidate" -c 'import sys' >/dev/null 2>&1; then PY=$candidate; break; fi
done
[ -n "$PY" ] || { echo "no working python found" >&2; exit 1; }
PASSWORD='correct horse battery staple'

work=$(mktemp -d)
cd "$work"
ZT="$(native "$here")/ziptool.py"
srv=
cleanup() { [ -n "$srv" ] && { kill "$srv" 2>/dev/null; wait "$srv" 2>/dev/null || true; }; cd /; rm -rf "$work" 2>/dev/null; true; }
trap cleanup EXIT

passed=0
ok()   { passed=$((passed + 1)); printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1" >&2; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/        /' >&2; exit 1; }

# expect_ok <label> <command...>
expect_ok() {
  local label=$1; shift
  local out
  if out=$("$@" 2>&1); then ok "$label"; else fail "$label (exit $?)" "$out"; fi
}
# expect_fail <label> <pattern> <command...>: must exit non-zero and say <pattern>
expect_fail() {
  local label=$1 pattern=$2; shift 2
  local out
  if out=$("$@" 2>&1); then fail "$label: succeeded, should have been rejected" "$out"; fi
  if printf '%s' "$out" | grep -qiE "$pattern"; then ok "$label"; else
    fail "$label: rejected, but not for the expected reason (wanted /$pattern/)" "$out"; fi
}
plico_stamp()  { printf '%s\n' "$PASSWORD" | "$PLICO" stamp "$@"; }
plico_verify() { printf '%s\n' "${PW:-$PASSWORD}" | "$PLICO" verify "$@"; }

echo "== set up: throwaway CA and TSA"
cat > tsa.cnf <<'CNF'
[ tsa ]
default_tsa = local
[ local ]
serial = tsaserial
signer_cert = tsa.crt
signer_key = tsa.key
certs = ca.crt
signer_digest = sha256
default_policy = 1.3.6.1.4.1.55555.1
digests = sha256
accuracy = secs:1
ess_cert_id_alg = sha256
[ ext ]
extendedKeyUsage = critical,timeStamping
keyUsage = critical,digitalSignature
CNF
echo 01 > tsaserial
for name in ca other; do   # "other" is a second CA nobody should trust
  openssl req -x509 -newkey rsa:2048 -nodes -keyout $name.key -out $name.crt -days 2 -subj "/CN=Plico conformance $name CA" 2>/dev/null
done
openssl req -newkey rsa:2048 -nodes -keyout tsa.key -out tsa.csr -subj "/CN=Plico conformance TSA" 2>/dev/null
openssl x509 -req -in tsa.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out tsa.crt -days 2 -extfile tsa.cnf -extensions ext 2>/dev/null

"$PY" "$(native "$here")/tsa_server.py" port.txt 2>tsa.log &
srv=$!
for _ in $(seq 50); do [ -s port.txt ] && break; sleep 0.1; done
[ -s port.txt ] || fail "the local authority did not start" "$(cat tsa.log)"
TSA="http://127.0.0.1:$(cat port.txt)"
echo "   authority at $TSA"

AGETOOL="$(native "$work")/agetool$(go env GOEXE)"
(cd "$here/agetool" && go build -o "$AGETOOL" .) || fail "cannot build agetool"
export AGE_PASSPHRASE=$PASSWORD

printf 'Plico conformance sample, %s\n' "$(date -u +%FT%TZ)" > note.txt
printf 'A different file, never stamped as note.txt\n' > other.txt

echo "== stamp"
expect_ok "plico stamp succeeds" plico_stamp note.txt --tsa "$TSA" --ca ca.crt -o note.plico
expect_ok "plico stamp (second file, used for swaps)" plico_stamp other.txt --tsa "$TSA" --ca ca.crt -o other.plico

echo "== the bundle, read by tools that are not Plico"
"$PY" "$ZT" list note.plico | cut -d' ' -f1 | sort | tr '\n' ' ' > entries.txt
if grep -qE '^container.asics.age (ocsp-[0-9]+.der )*timestamp.tst $' entries.txt; then
  ok "bundle holds only timestamp.tst, container.asics.age and any ocsp-N.der"
else fail "unexpected bundle entries" "$(cat entries.txt)"; fi

"$PY" "$ZT" extract note.plico timestamp.tst clear.tst
"$PY" "$ZT" extract note.plico container.asics.age sealed.age
"$PY" "$ZT" extract other.plico timestamp.tst other.tst
"$PY" "$ZT" extract other.plico container.asics.age other.age

expect_ok "reference age library decrypts container.asics.age" "$AGETOOL" dec sealed.age container.asics
expect_ok "ASiC-S layout: mimetype first and stored, then package, then token" "$PY" "$ZT" check-asic container.asics package.zip
"$PY" "$ZT" extract container.asics package.zip package.zip
"$PY" "$ZT" extract package.zip data/note.txt inner.txt
"$PY" "$ZT" extract package.zip timestamp-salt.txt salt.txt
"$PY" "$ZT" extract container.asics META-INF/timestamp.tst inner.tst
cmp -s inner.txt note.txt && ok "file inside the package is byte-identical to the original" || fail "file inside the package differs"
cmp -s inner.tst clear.tst && ok "sealed token is byte-identical to the clear token" || fail "sealed and clear tokens differ"
expect_ok "openssl ts -verify accepts the token for the package" \
  openssl ts -verify -token_in -in inner.tst -data package.zip -CAfile ca.crt
expect_fail "the token does not cover the bare file (it is salted)" 'Verification: FAILED' \
  openssl ts -verify -token_in -in clear.tst -data note.txt -CAfile ca.crt

echo "== plico verify, the good case"
expect_ok "plico verify accepts the bundle" plico_verify note.plico --ca ca.crt --extract extracted
cmp -s extracted/note.txt note.txt && ok "plico verify --extract returns the original bytes" || fail "extracted file differs"

echo "== several files under one token"
expect_ok "plico stamp takes two files" plico_stamp note.txt other.txt --tsa "$TSA" --ca ca.crt -o both.plico
"$PY" "$ZT" extract both.plico container.asics.age both.age
"$AGETOOL" dec both.age both.asics
"$PY" "$ZT" extract both.asics package.zip both.zip
"$PY" "$ZT" extract both.asics META-INF/timestamp.tst both.tst
expect_ok "openssl ts -verify accepts the one token for both" \
  openssl ts -verify -token_in -in both.tst -data both.zip -CAfile ca.crt
expect_ok "plico verify extracts both" plico_verify both.plico --ca ca.crt --extract both
cmp -s both/note.txt note.txt && cmp -s both/other.txt other.txt \
  && ok "both files come back byte-identical" || fail "extracted files differ"

echo "== plico check, the postmark without the password"
expect_ok "plico check accepts the bundle with no password" "$PLICO" check note.plico --ca ca.crt
expect_fail "plico check distrusts the other CA" 'chain is not trusted' "$PLICO" check note.plico --ca other.crt

echo "== things that must be rejected"
# A bundle whose sealed container is rebuilt by hand and encrypted with the Go library.
rebuild() { # rebuild <name> <datafile> <tokenfile> <clear-token-file>
  "$PY" "$ZT" asic "$1.asics" package.zip "$2" "$3"
  "$AGETOOL" enc "$1.asics" "$1.age"
  "$PY" "$ZT" replace note.plico "$1.plico" "container.asics.age=$1.age" "timestamp.tst=$4"
}
# Control: rebuilding with the genuine parts must still verify, or the cases below prove nothing.
rebuild control package.zip clear.tst clear.tst
expect_ok "control: a hand-rebuilt bundle with genuine parts verifies" plico_verify control.plico --ca ca.crt

printf 'Plico conformance sample, but edited\n' > edited.txt
"$PY" "$ZT" package edited.zip note.txt edited.txt salt.txt
rebuild tampered edited.zip clear.tst clear.tst
expect_fail "tampered file inside the package" 'token covers a different hash' plico_verify tampered.plico --ca ca.crt
expect_fail "openssl also rejects the tampered file" 'Verification: FAILED' \
  openssl ts -verify -token_in -in clear.tst -data edited.zip -CAfile ca.crt

rebuild swapped_both package.zip other.tst other.tst
expect_fail "token of another file, in both places" 'token covers a different hash' plico_verify swapped_both.plico --ca ca.crt
rebuild swapped_clear package.zip clear.tst other.tst
expect_fail "clear token swapped, sealed token genuine" 'plaintext token differs from the sealed one' plico_verify swapped_clear.plico --ca ca.crt

# Flip one bit at a chosen place in the token. A bit in the middle of the token
# can fall in the embedded copy of the root certificate, which nobody trusts
# anyway, so the places are aimed: the stamped hash, the signer certificate,
# and the signature (the last bytes of a CMS SignedData).
openssl x509 -in tsa.crt -outform DER -out tsa.der
openssl dgst -sha256 -binary package.zip > package.sha256
flip() { # flip <label> <out> <anchor-file> <offset-in-anchor>
  "$PY" - "$@" <<'PYEOF'
import sys
label, out, anchor, offset = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
token = bytearray(open("clear.tst", "rb").read())
if anchor == "END":
    at = len(token) - 1 - offset
else:
    needle = open(anchor, "rb").read()
    at = token.find(needle)
    if at < 0 or token.find(needle, at + 1) >= 0:
        sys.exit(f"{label}: anchor not found exactly once")
    at += offset
token[at] ^= 1
open(out, "wb").write(token)
PYEOF
}
for spec in "stamped hash:imprint.tst:package.sha256:5:token covers a different hash" \
            "signer certificate:cert.tst:tsa.der:60:NOT verified" \
            "signature:sig.tst:END:10:signature does not verify"; do
  IFS=: read -r label out anchor offset message <<<"$spec"
  flip "$label" "$out" "$anchor" "$offset"
  rebuild "flip_$out" package.zip "$out" "$out"
  expect_fail "one bit flipped in the $label" "$message" plico_verify "flip_$out.plico" --ca ca.crt
  expect_fail "openssl also rejects the flipped $label" 'Verification: FAILED' \
    openssl ts -verify -token_in -in "$out" -data package.zip -CAfile ca.crt
done

expect_fail "wrong password" 'wrong password' env PW='not the password' bash -c 'printf "%s\n" "$PW" | "$0" verify note.plico --ca ca.crt' "$PLICO"
expect_fail "authority not trusted (other CA given as root)" 'chain is not trusted' plico_verify note.plico --ca other.crt
expect_fail "openssl also distrusts the other CA" 'Verification: FAILED' \
  openssl ts -verify -token_in -in clear.tst -data package.zip -CAfile other.crt

echo
echo "layer 1: $passed checks passed"
