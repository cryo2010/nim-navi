#!/usr/bin/env bash
# Throwaway PKI for tests/interop/tls_conformance.sh.
#
#   tls_conformance_pki.sh <out-dir> <openssl> <python>
#
# Every certificate has exactly ONE defect and its own subject CN, and each is
# checked with `openssl verify` before a server uses it. Both matter:
#   * a certificate broken in two ways still "rejects" with one check disabled,
#     so it would hide the very regression it exists to find;
#   * OpenSSL 4 reports a leaf whose subject equals its issuer's as self-signed.
#
# `openssl ca -startdate/-enddate` sets the dates: `x509 -not_before` needs
# OpenSSL 3.4 and `x509 -days -1` is refused by OpenSSL 4. The CN comes from the
# config through $ENV::, so no -subj reaches the command line for MSYS to rewrite.
# Paths stay relative to <out-dir>, which keeps them readable by a native openssl.
#
# Nothing here outlives the run: the private keys stay in <out-dir> (the caller's
# mktemp directory), and even the roots are valid for days only.
set -euo pipefail
umask 077

out="$1"; ossl="$2"; py="$3"
mkdir -p "$out/new"
cd "$out"

quiet() {
  ## Run a command, showing its output only if it fails.
  if ! "$@" >step.log 2>&1; then
    echo "certificate generation failed: $*" >&2
    cat step.log >&2
    exit 3
  fi
}

# ASN.1 dates relative to now, in days, plus an epoch second for `verify -attime`.
stamp() {
  "$py" -I -c 'import sys, time
print(time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + 86400 * int(sys.argv[1]))))' "$1" \
    | tr -d '\r'
}
epoch() {
  "$py" -I -c 'import sys, time
print(int(time.time() + 86400 * int(sys.argv[1])))' "$1" | tr -d '\r'
}
ca_from="$(stamp -60)"; ca_to="$(stamp 60)"
now_from="$(stamp -5)"; now_to="$(stamp 5)"
past_from="$(stamp -30)"; past_to="$(stamp -5)"; past_mid="$(epoch -15)"
future_from="$(stamp 5)"; future_to="$(stamp 30)"; future_mid="$(epoch 15)"

: > index.txt
export NAVI_CN=unset
cat > pki.cnf <<'CNF'
[req]
distinguished_name = dn
prompt = no
string_mask = utf8only
[dn]
CN = $ENV::NAVI_CN
[ca]
default_ca = d
[d]
database = index.txt
new_certs_dir = new
rand_serial = yes
default_md = sha256
policy = p
unique_subject = no
[p]
commonName = supplied
[root]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[intermediate]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[not_a_ca]
basicConstraints = critical,CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
[leaf_wrong_name]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:wrong.invalid,IP:127.0.0.1
[leaf_wrong_ip]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.2
[leaf_ip6]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:::1
[leaf_wrong_ip6]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1,IP:::2
[leaf_client_eku]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = clientAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
CNF

request() { # name [bits]: a new key and a CSR with CN "navi test <name>"
  NAVI_CN="navi test $1" quiet "$ossl" req -new -newkey "rsa:${2:-2048}" -nodes \
    -config pki.cnf -keyout "$1.key" -out "$1.csr"
}
sign() { # issuer name extensions from to [extra openssl-ca arguments]
  local issuer="$1" name="$2" ext="$3" from="$4" to="$5"
  shift 5
  quiet "$ossl" ca -batch -notext -config pki.cnf -cert "$issuer.crt" \
    -keyfile "$issuer.key" -in "$name.csr" -out "$name.crt" \
    -extensions "$ext" -startdate "$from" -enddate "$to" "$@"
}
root() { # name [bits]: a self-signed trust anchor
  request "$@"
  quiet "$ossl" ca -batch -notext -config pki.cnf -selfsign -keyfile "$1.key" \
    -in "$1.csr" -out "$1.crt" -extensions root -startdate "$ca_from" -enddate "$ca_to"
}
leaf() { # case issuer extensions from to [extra]; the leaves share one key
  local name="$1" issuer="$2"
  shift 2
  NAVI_CN="navi test $name" quiet "$ossl" req -new -config pki.cnf \
    -key server.key -out "$name.csr"
  sign "$issuer" "$name" "$@"
}

root ca
root rogue
for name in int expired-int non-ca sha1-int; do request "$name"; done
request weak-key-int 1024
sign ca int intermediate "$ca_from" "$ca_to"
sign ca expired-int intermediate "$past_from" "$past_to"
sign ca non-ca not_a_ca "$ca_from" "$ca_to"
sign ca sha1-int intermediate "$ca_from" "$ca_to" -md sha1
sign ca weak-key-int intermediate "$ca_from" "$ca_to"

quiet "$ossl" genrsa -out server.key 2048
leaf valid int leaf "$now_from" "$now_to"
leaf expired int leaf "$past_from" "$past_to"
leaf not-yet-valid int leaf "$future_from" "$future_to"
leaf wrong-name int leaf_wrong_name "$now_from" "$now_to"
leaf wrong-ip int leaf_wrong_ip "$now_from" "$now_to"
leaf valid-ip6 int leaf_ip6 "$now_from" "$now_to"
leaf wrong-ip6 int leaf_wrong_ip6 "$now_from" "$now_to"
leaf untrusted rogue leaf "$now_from" "$now_to"
leaf expired-intermediate expired-int leaf "$now_from" "$now_to"
leaf non-ca-issuer non-ca leaf "$now_from" "$now_to"
leaf client-eku int leaf_client_eku "$now_from" "$now_to"
leaf weak-digest int leaf "$now_from" "$now_to" -md md5
leaf sha1-digest int leaf "$now_from" "$now_to" -md sha1
leaf sha1-intermediate sha1-int leaf "$now_from" "$now_to"
leaf weak-ca-key weak-key-int leaf "$now_from" "$now_to"
request weak-key 1024
sign int weak-key leaf "$now_from" "$now_to"

# A root that replaces an old, weak one comes twice: self-signed, and signed by the old
# root for whoever only knows that one. The servers send the second.
root new-root
root old-root
root weak-old-root 1024
cross() { # case old-root [extra openssl-ca arguments]
  local name="$1" old="$2"
  shift 2
  cp new-root.csr "$name-root.csr"
  sign "$old" "$name-root" intermediate "$ca_from" "$ca_to" "$@"
  leaf "$name" new-root leaf "$now_from" "$now_to"
  cat "$name.crt" "$name-root.crt" > "$name.pem"
  cat new-root.crt "$old.crt" > "$name-both.crt"
}
cross cross-sha1 old-root -md sha1
cross cross-weak-key weak-old-root

request self-signed
quiet "$ossl" ca -batch -notext -config pki.cnf -selfsign -keyfile self-signed.key \
  -in self-signed.csr -out self-signed.crt -extensions leaf \
  -startdate "$now_from" -enddate "$now_to"

# One flipped bit in the leaf's signature (the DER's last bytes).
quiet "$py" -I -c 'import ssl
der = bytearray(ssl.PEM_cert_to_DER_cert(open("valid.crt").read()))
der[-5] ^= 1
open("bad-signature.crt", "w").write(ssl.DER_cert_to_PEM_cert(bytes(der)))'

# What each server sends: the leaf, then whatever intermediates belong with it.
for name in valid expired not-yet-valid wrong-name wrong-ip valid-ip6 wrong-ip6 \
            client-eku weak-digest sha1-digest weak-key bad-signature; do
  cat "$name.crt" int.crt > "$name.pem"
done
cat expired-intermediate.crt expired-int.crt > expired-intermediate.pem
cat non-ca-issuer.crt non-ca.crt > non-ca-issuer.pem
cat sha1-intermediate.crt sha1-int.crt > sha1-intermediate.pem
cat weak-ca-key.crt weak-key-int.crt > weak-ca-key.pem
cat untrusted.crt rogue.crt > untrusted-root.pem      # the root is sent along
cat untrusted.crt > untrusted-root-omitted.pem
cat valid.crt > missing-intermediate.pem
cat self-signed.crt > self-signed.pem

# --- preflight: one defect each, and the right one ----------------------------
verify() { # expected-codes leaf [openssl verify arguments]
  local want="$1" name="$2" got status=0
  shift 2
  # Only the named CA file counts: the machine's own store must not take part.
  "$ossl" verify -no-CApath -no-CAstore -purpose sslserver -auth_level 1 "$@" \
    "$name.crt" >verify.log 2>&1 || status=$?
  got="$(tr -d '\r' <verify.log | sed -n 's/^error \([0-9][0-9]*\) at .*/\1/p' \
           | sort -nu | tr '\n' ' ' | sed 's/ $//')"
  if [ "$got" != "$want" ] || { [ -z "$want" ] && [ "$status" -ne 0 ]; } \
     || { [ -n "$want" ] && [ "$status" -eq 0 ]; }; then
    echo "preflight: $name $*: expected error '${want:-none}', got '${got:-none}' (exit $status)" >&2
    cat verify.log >&2
    exit 3
  fi
}
chain=(-CAfile ca.crt -untrusted int.crt)
verify ""   valid "${chain[@]}" -verify_ip 127.0.0.1
verify ""   valid "${chain[@]}" -verify_hostname localhost
verify "10" expired "${chain[@]}" -verify_ip 127.0.0.1
verify ""   expired "${chain[@]}" -verify_ip 127.0.0.1 -attime "$past_mid"
verify "9"  not-yet-valid "${chain[@]}" -verify_ip 127.0.0.1
verify ""   not-yet-valid "${chain[@]}" -verify_ip 127.0.0.1 -attime "$future_mid"
verify "62" wrong-name "${chain[@]}" -verify_hostname localhost
verify ""   wrong-name "${chain[@]}" -verify_ip 127.0.0.1
verify "64" wrong-ip "${chain[@]}" -verify_ip 127.0.0.1
verify ""   wrong-ip "${chain[@]}" -verify_hostname localhost
verify ""   valid-ip6 "${chain[@]}" -verify_ip ::1
verify "64" wrong-ip6 "${chain[@]}" -verify_ip ::1
verify ""   wrong-ip6 "${chain[@]}" -verify_ip 127.0.0.1
verify "18" self-signed -CAfile ca.crt -verify_ip 127.0.0.1
verify ""   self-signed -CAfile self-signed.crt -verify_ip 127.0.0.1
verify "19" untrusted -CAfile ca.crt -untrusted rogue.crt -verify_ip 127.0.0.1
verify "20" untrusted -CAfile ca.crt -verify_ip 127.0.0.1
verify ""   untrusted -CAfile rogue.crt -verify_ip 127.0.0.1
verify "20" valid -CAfile ca.crt -verify_ip 127.0.0.1
verify "10" expired-intermediate -CAfile ca.crt -untrusted expired-int.crt -verify_ip 127.0.0.1
verify ""   expired-intermediate -CAfile ca.crt -untrusted expired-int.crt -verify_ip 127.0.0.1 -no_check_time
# One defect, two reports: CA:FALSE is "invalid CA" (79) and so also "unsuitable
# purpose" (26). A client stops at the first, 79.
verify "26 79" non-ca-issuer -CAfile ca.crt -untrusted non-ca.crt -verify_ip 127.0.0.1
verify "26" client-eku "${chain[@]}" -verify_ip 127.0.0.1
verify "7"  bad-signature "${chain[@]}" -verify_ip 127.0.0.1
verify "68" weak-digest "${chain[@]}" -verify_ip 127.0.0.1
verify ""   weak-digest "${chain[@]}" -verify_ip 127.0.0.1 -auth_level 0
verify "68" sha1-digest "${chain[@]}" -verify_ip 127.0.0.1
verify ""   sha1-digest "${chain[@]}" -verify_ip 127.0.0.1 -auth_level 0
verify "68" sha1-intermediate -CAfile ca.crt -untrusted sha1-int.crt -verify_ip 127.0.0.1
verify ""   sha1-intermediate -CAfile ca.crt -untrusted sha1-int.crt -verify_ip 127.0.0.1 -auth_level 0
verify "66" weak-key "${chain[@]}" -verify_ip 127.0.0.1 -auth_level 2
verify ""   weak-key "${chain[@]}" -verify_ip 127.0.0.1
verify "67" weak-ca-key -CAfile ca.crt -untrusted weak-key-int.crt -verify_ip 127.0.0.1 -auth_level 2
verify ""   weak-ca-key -CAfile ca.crt -untrusted weak-key-int.crt -verify_ip 127.0.0.1
for name in cross-sha1 cross-weak-key; do
  verify "" "$name" -CAfile new-root.crt -untrusted "$name-root.crt" -verify_ip 127.0.0.1 \
    -auth_level 2
  verify "" "$name" -CAfile "$name-both.crt" -untrusted "$name-root.crt" \
    -verify_ip 127.0.0.1 -auth_level 2
done
old=(-CAfile old-root.crt -untrusted cross-sha1-root.crt -verify_ip 127.0.0.1)
verify "68" cross-sha1 "${old[@]}"
verify ""   cross-sha1 "${old[@]}" -auth_level 0
old=(-CAfile weak-old-root.crt -untrusted cross-weak-key-root.crt -verify_ip 127.0.0.1)
verify "67" cross-weak-key "${old[@]}" -auth_level 2
verify ""   cross-weak-key "${old[@]}"
echo "pki: $("$ossl" version | tr -d '\r'), all certificates have their one intended defect"
