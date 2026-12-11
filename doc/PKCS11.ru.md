# Модуль `nts::pkcs11` — аппаратный ключ через PKCS#11

Состояние: первый срез (10.12.2026). Модуль собран, проверен на живом YubiKey
5C NFC (прошивка 5.8) и проходит сторож стиля с нулём замечаний. В TLS-движок
пока не встроен — это следующий шаг.

## Что сделано

| файл | содержание |
|---|---|
| `include/pkcs11/pkcs11.hpp` | класс `pkcs11::Token`: `open`, `close`, `ready`, `sign`, `decrypt`, `certificate`, `id`, `error`; перечисления `error_t`, `scheme_t`, `hash_t` |
| `src/pkcs11/pkcs11.cpp` | своё объявление Cryptoki 2.40 в объёме используемых вызовов, динамическая загрузка модуля токена (`dlopen`/`LoadLibrary`), разбор адреса `pkcs11:` записи RFC 7512 (token, serial, id, object; процентные коды), поиск ключа и сертификата по `CKA_ID` |
| `CMakeLists.txt` | `src/pkcs11/pkcs11.cpp` в `SOURCE_FILES` рядом с `src/tpm/tpm.cpp`; образец `sample/pkcs11` и проверки `tests/pkcs11` зарегистрированы в сборке |
| `tests/pkcs11/pkcs11.cpp` | проверки GTest: отказы адреса, модуля и операций на закрытом токене; полный круг на живом токене по переменным `NTS_PKCS11_MODULE`, `NTS_PKCS11_URI`, `NTS_PKCS11_PIN` (без них круг пропускается) |
| `sample/pkcs11/pkcs11.cpp` | пример `pkcs11-token`: открытие токена по доводам, выдача сертификата, подписи PKCS#1 и PSS, команды проверки openssl |

Принцип тот же, что у `tpm::Anchor` рядом: заголовков PKCS#11 дерево не
подключает, интерфейс Cryptoki объявлен в `.cpp`; ключ живёт на токене и наружу
не выходит. Список функций читается через `C_GetFunctionList` загруженного
модуля, поэтому один и тот же код работает с libykcs11, OpenSC и SoftHSM.

## API

```cpp
pkcs11::token_t token;
// module: путь к libykcs11 / opensc-pkcs11 / softhsm2
// uri:    pkcs11:token=<метка>;serial=<серийный>;id=%01;object=<метка>
token.open("/opt/homebrew/lib/libykcs11.dylib", "pkcs11:token=YubiKey PIV %2342054255;id=%01", "123456");
// подпись хеша: PKCS#1 получает DigestInfo, PSS — соль в размер хеша, ECDSA — сырой хеш
token.sign(digest, pkcs11::hash_t::SHA256, pkcs11::scheme_t::PSS, signature);
// расшифровка конвертов: OAEP с SHA-256 (по умолчанию) либо PKCS#1 v1.5
token.decrypt(envelope, plain, true);
// сертификат ключа в DER (открытый ключ для отпечатков и проверки подписи)
token.certificate(der);
```

Отпечаток ключа `token.id()` — это `CKA_ID` найденного закрытого ключа; у PIV
это один октет слота (`%01` у 9a). Сертификат ищется по тому же `CKA_ID`.

## Проверка на живом ключе (10.12.2026)

Провижининг (заводские PIN/PUK/management key не менялись):

```
ykman piv keys generate -P 123456 9a pub.pem
ykman piv keys export   -P 123456 9a pub.pem
ykman piv certificates generate -P 123456 \
  -m 010203040506070801020304050607080102030405060708 \
  --subject "CN=Danube HSM Test" 9a pub.pem
```

Стенд `/tmp/p11test` (собирается вместе с `src/pkcs11/pkcs11.cpp`, в дерево не
входит): открытие по адресу, подпись PKCS#1 и PSS над `SHA-256("abc")`,
расшифровка OAEP-конверта от `openssl pkeyutl`, выдача сертификата. Итог:

```
OPEN OK id=1 | PKCS1 SIGN OK 256 | PSS SIGN OK 256 | OAEP DECRYPT OK "abc" | CERT OK 708 | ALL OK
```

Подписи проверены независимо: `openssl dgst -sha256 -verify pub.pem …` — обе
Verified OK (PSS с `rsa_pss_saltlen:32`). Механизмы YubiKey PIV: RSA-PKCS,
RSA-PKCS-PSS, RSA-PKCS-OAEP, ECDSA (256/384).

## Точки стыка в TLS-движке

- `nts::internal::Engine::signing()` — `src/internal/engine/engine.cpp:5438`:
  выработка подписи владения ключом (CertificateVerify). Хеш считается там же
  (`digest::hash(algorithm, content, ...)`), затем вызываетcя
  `rsa.make(scheme, algorithm, digest, …)` (engine.cpp:5666) либо
  `ecdsa.make(algorithm, digest, …)` (engine.cpp:5635).
- `keys::Signer` — `include/keys/keys.hpp:481`: потребитель готовит его вызовом
  `prepare()`; `kind()` проверяется движком перед выбором модуля подписи.
- Предлагаемый путь: новый вид ключа у `Signer` (или провайдер рядом), при
  котором `Engine::signing` для схем RSA/ECDSA зовёт `pkcs11::Token::sign`
  с уже посчитанным хешем и схемой, а `kind()`/длина ключа берутся из
  сертификата токена. Схемы TLS 1.3 (PSS, ECDSA) модуль закрывает.

## Платформы и стенды

- Windows/macOS/Linux: `libykcs11` (из yubico-piv-tool) или OpenSC.
- FreeBSD/Solaris/illumos: модуль `pkcs11` пакета OpenSC — нужна живая проверка
  на стендах.
- Автотесты без железа: SoftHSMv2 как модуль PKCS#11 (ключ и сертификат
  заводятся `softhsm2-util` + `pkcs11-tool`), живой YubiKey — только ручная
  проверка.

## Проверки и пример

```
# проверки без токена: три отказа, живой круг пропускается
build/tests/pkcs11/pkcs11

# проверки на живом ключе
NTS_PKCS11_MODULE=/opt/homebrew/lib/libykcs11.dylib \
NTS_PKCS11_URI='pkcs11:token=YubiKey PIV %2342054255;id=%01' \
NTS_PKCS11_PIN=123456 build/tests/pkcs11/pkcs11

# пример
build/samples/pkcs11/pkcs11-token /opt/homebrew/lib/libykcs11.dylib \
  'pkcs11:token=YubiKey PIV %2342054255;id=%01' 123456
```

Итог на живом YubiKey 5C NFC: проверки 4/4 (подписи PKCS#1 и PSS сверены
openssl внутри прогона, OAEP-конверт расшифрован), пример выдаёт сертификат и
обе подписи, внешний openssl отвечает Verified OK.
