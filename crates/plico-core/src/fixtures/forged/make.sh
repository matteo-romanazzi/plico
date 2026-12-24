#!/usr/bin/env bash
# Remakes the tokens and OCSP answers here: each is properly signed, and all but
# the `good` ones must be refused for one reason. They come from a throwaway authority whose keys are
# not kept. Needs OpenSSL 3. Run from anywhere: bash make.sh
set -euo pipefail
export MSYS_NO_PATHCONV=1
# A drive path under Git Bash, as the paths are not converted for openssl.
out=$(cd "$(dirname "$0")" && { pwd -W 2>/dev/null || pwd; })
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$out/../note.tsr" "$work/"
cd "$work"

openssl ts -reply -in note.tsr -token_out -out note.tst
openssl cms -verify -noverify -binary -inform DER -in note.tst -out info.der

# The TSTInfo with another time, of the same length, so no lengths change.
at_time() { # <YYYYMMDDHHMMSSZ> <file>
  local old
  old=$(grep -aoE '20[0-9]{12}Z' info.der | head -n1)
  LC_ALL=C sed "s/$old/$1/" info.der > "$2"
}
at_time 20300101000000Z later.der
at_time 20200101000000Z earlier.der

key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"; }

cert() { # <name> <issuer> <days> <extensions>
  key "$1"
  openssl req -new -key "$1.key" -subj "/CN=Forged test $1" -out "$1.csr"
  printf '%b\n' "$4" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -set_serial "0x$(openssl rand -hex 8)" \
    -sha256 -days "$3" -extfile "$1.ext" -out "$1.pem" 2>/dev/null
}

key root
openssl req -x509 -new -key root.key -sha256 -days 36500 -subj "/CN=Forged test root" \
  -addext "keyUsage=critical,keyCertSign" -out root.pem
openssl x509 -in root.pem -outform DER -out "$out/root.der"

ca='basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign'
tsa='basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature'
stamping='extendedKeyUsage=critical,timeStamping'

cert good root 36500 "$tsa\n$stamping"
cert no-usage root 36500 "$tsa"
cert usage-not-critical root 36500 "$tsa\nextendedKeyUsage=timeStamping"
cert extra-usage root 36500 "$tsa\n$stamping,serverAuth"
cert short-lived root 1 "$tsa\n$stamping"

cert web-ca root 36500 "$ca\nextendedKeyUsage=serverAuth"
cert under-web-ca web-ca 36500 "$tsa\n$stamping"
cert not-a-ca root 36500 "$tsa"
cert under-not-a-ca not-a-ca 36500 "$tsa\n$stamping"

sign() { # <token> <signer> <info> [more options]
  local token=$1 signer=$2 info=$3
  shift 3
  openssl cms -sign -binary -nodetach -md sha256 -econtent_type 1.2.840.113549.1.9.16.1.4 \
    -in "$info" -signer "$signer.pem" -inkey "$signer.key" -outform DER -out "$out/$token.tst" "$@"
}

for name in good no-usage usage-not-critical extra-usage short-lived; do
  sign "$name" "$name" later.der
done
sign not-yet-valid good earlier.der
sign under-web-ca under-web-ca later.der -certfile web-ca.pem
sign under-not-a-ca under-not-a-ca later.der -certfile not-a-ca.pem
sign two-signers good later.der -signer good.pem -inkey good.key
sign no-attributes good later.der -noattr
sign no-certificate good later.der -nocerts

# OCSP answers about the `good` signer. A responder other than the issuer needs
# the issuer's leave to sign them.
cert responder root 36500 "$tsa\nextendedKeyUsage=OCSPSigning"
openssl ocsp -issuer root.pem -cert good.pem -no_nonce -reqout request.der

answer() { # <name> <status> <revoked at> <signer>
  printf '%s\t491231235959Z\t%s\t%s\tunknown\t/CN=Forged test good\n' \
    "$2" "$3" "$(openssl x509 -in good.pem -noout -serial | cut -d= -f2)" > index.txt
  openssl ocsp -index index.txt -CA root.pem -rsigner "$4.pem" -rkey "$4.key" -rmd sha256 \
    -reqin request.der -respout "$out/$1.ocsp" >/dev/null
}

answer good V "" root
answer revoked R 260101000000Z root
answer delegated V "" responder
# Issued by the same authority, but for time stamping, not for OCSP.
answer not-a-responder V "" good
