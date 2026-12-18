# strongSwan composite ML-DSA test fixtures

TEST-ONLY keys and self-signed certificates (valid ten years from 2026-12-18) for the composite
(RFC 10073, compsigs plugin) scenarios of `tests/strongswan-handshake.mjs`. They protect nothing.

Generated with the strongSwan 6.2.0 `pki` tool built natively (`--enable-pki --enable-ml --enable-compsigs`):

    pki --gen --type mldsa65+ecdsa256 --outform pem > mldsa65-ecdsa-p256-<role>.key
    pki --self --in <key> --type priv --dn "CN=vpn-<role>, O=PQC-Simulation" --lifetime 3650 --outform pem > mldsa65-ecdsa-p256-<role>.crt

A composite private key is `ML-DSA seed || traditional private key` and is held in process memory by the
compsigs plugin; it cannot live in a PKCS#11 token (see `compsigs_private_key.c`).
