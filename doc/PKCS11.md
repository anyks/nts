# Module `nts::pkcs11` — hardware key via PKCS#11

State: first slice (2026-12-10). The module builds, is verified on a live
YubiKey 5C NFC (firmware 5.8) and passes the style checker with zero findings.
It is not yet wired into the TLS engine — that is the next step.

## What is done

| file | content |
|---|---|
| `include/pkcs11/pkcs11.hpp` | class `pkcs11::Token`: `open`, `close`, `ready`, `sign`, `decrypt`, `certificate`, `id`, `error`; enums `error_t`, `scheme_t`, `hash_t` |
| `src/pkcs11/pkcs11.cpp` | local declaration of Cryptoki 2.40 within the used calls, dynamic loading of the token module (`dlopen`/`LoadLibrary`), parsing of the `pkcs11:` address per RFC 7512 (token, serial, id, object; percent codes), lookup of the key and certificate by `CKA_ID` |
| `CMakeLists.txt` | `src/pkcs11/pkcs11.cpp` in `SOURCE_FILES` next to `src/tpm/tpm.cpp`; the `sample/pkcs11` sample and `tests/pkcs11` checks are registered in the build |
| `tests/pkcs11/pkcs11.cpp` | GTest checks: rejected address, rejected module and operations on a closed token; the full circle on a live token is driven by `NTS_PKCS11_MODULE`, `NTS_PKCS11_URI`, `NTS_PKCS11_PIN` (skipped without them) |
| `sample/pkcs11/pkcs11.cpp` | the `pkcs11-token` sample: opens the token from arguments, outputs the certificate, makes PKCS#1 and PSS signatures, prints the openssl verification commands |

The principle is the same as of `tpm::Anchor` nearby: the tree does not include
the PKCS#11 headers, the Cryptoki interface is declared in the `.cpp`; the key
lives on the token and does not go outside. The function list is read through
`C_GetFunctionList` of the loaded module, so the same code works with libykcs11,
OpenSC and SoftHSM.

## API

```cpp
pkcs11::token_t token;
// module: path to libykcs11 / opensc-pkcs11 / softhsm2
// uri:    pkcs11:token=<label>;serial=<serial>;id=%01;object=<label>
token.open("/opt/homebrew/lib/libykcs11.dylib", "pkcs11:token=YubiKey PIV %2342054255;id=%01", "123456");
// hash signature: PKCS#1 receives a DigestInfo, PSS receives a salt of the hash size, ECDSA receives the raw hash
token.sign(digest, pkcs11::hash_t::SHA256, pkcs11::scheme_t::PSS, signature);
// envelope decryption: OAEP with SHA-256 (default) or PKCS#1 v1.5
token.decrypt(envelope, plain, true);
// the key certificate in DER (public key for fingerprints and signature checks)
token.certificate(der);
```

The key fingerprint `token.id()` is the `CKA_ID` of the found private key; on PIV
it is a single slot octet (`%01` for 9a). The certificate is searched by the same
`CKA_ID`.

## Live verification (2026-12-10)

Provisioning (factory PIN/PUK/management key were not changed):

```
ykman piv keys generate -P 123456 9a pub.pem
ykman piv keys export   -P 123456 9a pub.pem
ykman piv certificates generate -P 123456 \
  -m 010203040506070801020304050607080102030405060708 \
  --subject "CN=Danube HSM Test" 9a pub.pem
```

The harness `/tmp/p11test` (built together with `src/pkcs11/pkcs11.cpp`, not part
of the tree): opening by the address, PKCS#1 and PSS signatures over
`SHA-256("abc")`, decryption of an OAEP envelope from `openssl pkeyutl`, output
of the certificate. Result:

```
OPEN OK id=1 | PKCS1 SIGN OK 256 | PSS SIGN OK 256 | OAEP DECRYPT OK "abc" | CERT OK 708 | ALL OK
```

The signatures were checked independently: `openssl dgst -sha256 -verify pub.pem …` —
both Verified OK (PSS with `rsa_pss_saltlen:32`). YubiKey PIV mechanisms:
RSA-PKCS, RSA-PKCS-PSS, RSA-PKCS-OAEP, ECDSA (256/384).

## Integration points in the TLS engine

- `nts::internal::Engine::signing()` — `src/internal/engine/engine.cpp:5438`:
  production of the proof-of-possession signature (CertificateVerify). The hash
  is computed right there (`digest::hash(algorithm, content, ...)`), then it calls
  `rsa.make(scheme, algorithm, digest, …)` (engine.cpp:5666) or
  `ecdsa.make(algorithm, digest, …)` (engine.cpp:5635).
- `keys::Signer` — `include/keys/keys.hpp:481`: the consumer prepares it with the
  `prepare()` call; `kind()` is checked by the engine before choosing the
  signature module.
- Proposed path: a new key kind of `Signer` (or a provider alongside), where
  `Engine::signing` for RSA/ECDSA schemes calls `pkcs11::Token::sign` with the
  already computed hash and the scheme, while `kind()`/key length come from the
  token certificate. The TLS 1.3 schemes (PSS, ECDSA) are covered by the module.

## Platforms and stands

- Windows/macOS/Linux: `libykcs11` (from yubico-piv-tool) or OpenSC.
- FreeBSD/Solaris/illumos: the `pkcs11` module of the OpenSC package — a live
  check on the stands is required.
- Automated tests without hardware: SoftHSMv2 as a PKCS#11 module (the key and
  certificate are created with `softhsm2-util` + `pkcs11-tool`); the live YubiKey
  is used for manual verification only.

## Checks and sample

```
# checks without a token: three refusals, the live circle is skipped
build/tests/pkcs11/pkcs11

# checks on a live key
NTS_PKCS11_MODULE=/opt/homebrew/lib/libykcs11.dylib \
NTS_PKCS11_URI='pkcs11:token=YubiKey PIV %2342054255;id=%01' \
NTS_PKCS11_PIN=123456 build/tests/pkcs11/pkcs11

# sample
build/samples/pkcs11/pkcs11-token /opt/homebrew/lib/libykcs11.dylib \
  'pkcs11:token=YubiKey PIV %2342054255;id=%01' 123456
```

Result on the live YubiKey 5C NFC: 4/4 checks pass (PKCS#1 and PSS signatures are
verified by openssl inside the run, the OAEP envelope is decrypted), the sample
outputs the certificate and both signatures, and the external openssl answers
Verified OK.
