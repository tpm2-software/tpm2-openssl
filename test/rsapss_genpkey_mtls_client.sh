#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
set -eufx

# mTLS where the *client* key is a TPM RSA-PSS key restricted to one hash.

PORT=4434
SERVER=

function cleanup()
{
    if [ -n "$SERVER" ]; then
        kill -term $SERVER || true
    fi
    rm -f server.key server.pem testcert.conf client.key client.pem
}

cat > testcert.conf << EOF2
[ req ]
prompt              = no
encrypt_key         = no

distinguished_name  = cert_dn
x509_extensions     = cert_ext

[ cert_dn ]
countryName         = GB
commonName          = Common Name

[ cert_ext ]
basicConstraints    = critical, CA:FALSE
subjectAltName      = @alt_names

[ alt_names ]
DNS.1               = localhost
EOF2

trap "cleanup" EXIT

# software server key and self-signed certificate
openssl req -keyout server.key -out server.pem -nodes \
            -x509 -config testcert.conf -newkey rsa:2048 -days 1

for COMBO in 2048:sha256 2048:sha384 3072:sha384 3072:sha512; do
    BITS=${COMBO%%:*}
    HASH=${COMBO##*:}

    # skip unsupported algorithms
    tpm2_getcap algorithms | grep $HASH || continue

    # generate RSA-PSS key bound to the given hash
    openssl genpkey -provider tpm2 -algorithm RSA-PSS -pkeyopt bits:$BITS \
                    -pkeyopt digest:$HASH -out client.key

    # self-signed client certificate (also the CA trusted by the server)
    openssl req -provider tpm2 -provider default -propquery '?provider=tpm2' \
                -x509 -config testcert.conf -key client.key -$HASH -out client.pem
    openssl x509 -text -noout -in client.pem

    # SSL server requiring a client certificate, TLS 1.3 only
    openssl s_server -accept $PORT -www -tls1_3 \
                     -key server.key -cert server.pem \
                     -Verify 1 -verify_return_error -CAfile client.pem &
    SERVER=$!

    # wait for the server to listen
    curl --silent --insecure --retry 5 --retry-connrefused \
         https://localhost:$PORT/ || true

    printf 'GET / HTTP/1.0\r\n\r\n' | \
        openssl s_client -provider tpm2 -provider default -propquery '?provider=tpm2' \
                         -ign_eof -connect localhost:$PORT -tls1_3 -CAfile server.pem \
                         -verify_return_error -verify_hostname localhost \
                         -cert client.pem -key client.key > response.txt
    grep -q "HTTP/1.0 200 ok" response.txt

    # stop the server, the next iteration trusts a different client certificate
    kill -term $SERVER
    wait $SERVER || true
    SERVER=

    rm client.key client.pem response.txt
done
