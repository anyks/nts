/**
 * @file cms.cpp
 * @date 2026-10-06
 *
 * @license{LicenseRef-A-NTS-1.0}
 *
 * @author Yuriy Lobarev
 *
 * @telegram{forman}
 * @phone{+7 (910) 983-95-90}
 *
 * @email forman@anyks.com
 * @site https://anyks.com
 *
 * @brief Модуль синтаксиса криптографических сообщений —
 *        подписанные и зашифрованные сообщения по RFC 5652,
 *        сведения о получателе KEM по RFC 9629
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартный заголовочный файл
 */
#include <cstring>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "sys/wipe.hpp"
#include "sign/rsa.hpp"
#include "asn1/asn1.hpp"
#include "keys/keys.hpp"
#include "cipher/aes.hpp"
#include "cipher/mode.hpp"
#include "digest/hkdf.hpp"
#include "digest/hmac.hpp"
#include "x509/signature.hpp"
#include "entropy/entropy.hpp"

/**
 * Подключаем заголовочный файл модуля
 */
#include "cms/cms.hpp"

/**
 * @brief Внутренние служебные объекты
 *
 */
namespace {
	/**
	 * Пространство имён библиотеки
	 */
	using namespace nts;

	/**
	 * Длина ключа шифрования содержимого AES-256
	 */
	static constexpr size_t CEK = 32;
	/**
	 * Длина блока и синхропосылки AES-CBC
	 */
	static constexpr size_t BLOCK = cipher::AES_BLOCK;

	/**
	 * Опознаватель открытого ключа RSA: RFC 8017
	 */
	static constexpr const char * OID_RSA = "1.2.840.113549.1.1.1";
	/**
	 * Опознаватель содержимого id-data: раздел 4 RFC 5652
	 */
	static constexpr const char * OID_DATA = "1.2.840.113549.1.7.1";
	/**
	 * Опознаватель содержимого id-signedData: раздел 5 RFC 5652
	 */
	static constexpr const char * OID_SIGNED = "1.2.840.113549.1.7.2";
	/**
	 * Опознаватель содержимого id-digestedData: раздел 7 RFC 5652
	 */
	static constexpr const char * OID_DIGESTED = "1.2.840.113549.1.7.5";
	/**
	 * Опознаватель содержимого id-envelopedData: раздел 6 RFC 5652
	 */
	static constexpr const char * OID_ENVELOPED = "1.2.840.113549.1.7.3";
	/**
	 * Опознаватель содержимого id-encryptedData: раздел 8 RFC 5652
	 */
	static constexpr const char * OID_ENCRYPTED = "1.2.840.113549.1.7.6";
	/**
	 * Опознаватель атрибута contentType: раздел 11.1 RFC 5652
	 */
	static constexpr const char * OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
	/**
	 * Опознаватель атрибута messageDigest: раздел 11.2 RFC 5652
	 */
	static constexpr const char * OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
	/**
	 * Опознаватель содержимого id-authenticatedData: раздел 9 RFC 5652
	 */
	static constexpr const char * OID_AUTHENTICATED = "1.2.840.113549.1.9.16.1.2";

	/**
	 * Опознаватели алгоритмов хеша: раздел 2.1 RFC 4055 и приложение B RFC 8017
	 */
	static constexpr const char * OID_SHA1 = "1.3.14.3.2.26";
	// Опознаватель хеша SHA-224
	static constexpr const char * OID_SHA224 = "2.16.840.1.101.3.4.2.4";
	// Опознаватель хеша SHA-256
	static constexpr const char * OID_SHA256 = "2.16.840.1.101.3.4.2.1";
	// Опознаватель хеша SHA-384
	static constexpr const char * OID_SHA384 = "2.16.840.1.101.3.4.2.2";
	// Опознаватель хеша SHA-512
	static constexpr const char * OID_SHA512 = "2.16.840.1.101.3.4.2.3";

	/**
	 * Опознаватели подписи RSA PKCS #1 v1.5: раздел 5 RFC 4055
	 */
	static constexpr const char * OID_SHA1_RSA = "1.2.840.113549.1.1.5";
	// Опознаватель подписи RSA с хешем SHA-224
	static constexpr const char * OID_SHA224_RSA = "1.2.840.113549.1.1.14";
	// Опознаватель подписи RSA с хешем SHA-256
	static constexpr const char * OID_SHA256_RSA = "1.2.840.113549.1.1.11";
	// Опознаватель подписи RSA с хешем SHA-384
	static constexpr const char * OID_SHA384_RSA = "1.2.840.113549.1.1.12";
	// Опознаватель подписи RSA с хешем SHA-512
	static constexpr const char * OID_SHA512_RSA = "1.2.840.113549.1.1.13";

	/**
	 * Опознаватели подписи ECDSA: раздел 3.2 RFC 5758
	 */
	static constexpr const char * OID_SHA224_ECDSA = "1.2.840.10045.4.3.1";
	// Опознаватель подписи ECDSA с хешем SHA-256
	static constexpr const char * OID_SHA256_ECDSA = "1.2.840.10045.4.3.2";
	// Опознаватель подписи ECDSA с хешем SHA-384
	static constexpr const char * OID_SHA384_ECDSA = "1.2.840.10045.4.3.3";
	// Опознаватель подписи ECDSA с хешем SHA-512
	static constexpr const char * OID_SHA512_ECDSA = "1.2.840.10045.4.3.4";

	/**
	 * Опознаватель подписи Ed25519: раздел 3 RFC 8410
	 */
	static constexpr const char * OID_ED25519 = "1.3.101.112";

	/**
	 * Опознаватели алгоритмов имитовставки HMAC: раздел 4 RFC 4231
	 */
	static constexpr const char * OID_HMAC_SHA1 = "1.3.6.1.5.5.8.1.2";
	// Опознаватель имитовставки HMAC с хешем SHA-224
	static constexpr const char * OID_HMAC_SHA224 = "1.2.840.113549.2.8";
	// Опознаватель имитовставки HMAC с хешем SHA-256
	static constexpr const char * OID_HMAC_SHA256 = "1.2.840.113549.2.9";
	// Опознаватель имитовставки HMAC с хешем SHA-384
	static constexpr const char * OID_HMAC_SHA384 = "1.2.840.113549.2.10";
	// Опознаватель имитовставки HMAC с хешем SHA-512
	static constexpr const char * OID_HMAC_SHA512 = "1.2.840.113549.2.11";

	/**
	 * Опознаватели подписи ML-DSA: раздел 4 RFC 9881
	 */
	static constexpr const char * OID_MLDSA44 = "2.16.840.1.101.3.4.3.17";
	// Опознаватель подписи ML-DSA-65
	static constexpr const char * OID_MLDSA65 = "2.16.840.1.101.3.4.3.18";
	// Опознаватель подписи ML-DSA-87
	static constexpr const char * OID_MLDSA87 = "2.16.840.1.101.3.4.3.19";

	/**
	 * Опознаватели алгоритмов ML-KEM: CSOR по FIPS 203
	 */
	static constexpr const char * OID_MLKEM512 = "2.16.840.1.101.3.4.4.1";
	// Опознаватель алгоритма ML-KEM-768
	static constexpr const char * OID_MLKEM768 = "2.16.840.1.101.3.4.4.2";
	// Опознаватель алгоритма ML-KEM-1024
	static constexpr const char * OID_MLKEM1024 = "2.16.840.1.101.3.4.4.3";

	/**
	 * Опознаватели шифров AES-CBC трёх длин ключа: раздел 4 RFC 8018
	 */
	static constexpr const char * OID_AES128_CBC = "2.16.840.1.101.3.4.1.2";
	// Опознаватель шифра AES-192-CBC
	static constexpr const char * OID_AES192_CBC = "2.16.840.1.101.3.4.1.22";
	// Опознаватель шифра AES-256-CBC
	static constexpr const char * OID_AES256_CBC = "2.16.840.1.101.3.4.1.42";

	/**
	 * Опознаватели шифров AES-KW трёх длин ключа: RFC 3394
	 */
	static constexpr const char * OID_AES128_WRAP = "2.16.840.1.101.3.4.1.5";
	// Опознаватель шифра AES-192-KW
	static constexpr const char * OID_AES192_WRAP = "2.16.840.1.101.3.4.1.25";
	// Опознаватель шифра AES-256-KW
	static constexpr const char * OID_AES256_WRAP = "2.16.840.1.101.3.4.1.45";

	/**
	 * Опознаватель сведений о получателе KEM в обёртке OtherRecipientInfo: раздел 3 RFC 9629
	 */
	static constexpr const char * OID_ORI_KEM = "1.2.840.113549.1.9.16.13.3";

	/**
	 * Опознаватели HKDF с хешами SHA-2: раздел 3 RFC 8619
	 */
	static constexpr const char * OID_HKDF_SHA256 = "2.16.840.1.101.114.1.6.2";

	/**
	 * @brief Функция перевода отказа разборщика ASN.1 в отказ модуля
	 *
	 * @param error отказ разборщика ASN.1
	 * @return      отказ модуля
	 *
	 */
	static constexpr nts::cms::error_t __nts_translate__(const asn1::error_t error) noexcept {
		// Выводим отказ модуля: нехватка памяти отдаётся своим отказом, всё прочее - отказом устройства
		return ((error == asn1::error_t::MEMORY) ? nts::cms::error_t::MEMORY : nts::cms::error_t::STRUCTURE);
	}
	/**
	 * @brief Функция разбора опознавателя объекта
	 *
	 * @param element разбираемый элемент
	 * @param result  место, в которое помещается опознаватель
	 * @return        отказ разбора опознавателя
	 *
	 */
	static __NTS_INLINE__ nts::cms::error_t __nts_oid_of__(const asn1::element_t & element, string & result) noexcept {
		// Итог разбора опознавателя
		const asn1::error_t outcome = asn1::oid(element, result);
		// Выводим переведённый отказ разбора, если он есть
		return ((outcome == asn1::error_t::NONE) ? nts::cms::error_t::NONE : __nts_translate__(outcome));
	}
	/**
	 * @brief Функция разбора записи опознавателя алгоритма
	 *
	 * @param element элемент записи опознавателя алгоритма
	 * @param oid     место, в которое помещается опознаватель алгоритма
	 * @param params  место, в которое помещается просмотр записи настроек алгоритма
	 * @return        отказ разбора записи
	 *
	 */
	static __NTS_INLINE__ nts::cms::error_t __nts_algorithm_identifier__(const asn1::element_t & element, string & oid, view_t & params) noexcept {
		// Если запись алгоритма имеет простой вид метки
		if(!element.constructed)
			// Выводим отказ устройства записи
			return nts::cms::error_t::STRUCTURE;
		// Разборщик содержимого записи алгоритма
		asn1::reader_t items(element.content);
		// Элемент опознавателя алгоритма
		asn1::element_t field;
		// Если опознаватель алгоритма разобрать не удалось
		if(!items.next(asn1::tag_t::OBJECT, field))
			// Выводим переведённый отказ разбора
			return __nts_translate__(items.error());
		// Итог разбора опознавателя алгоритма
		const nts::cms::error_t outcome = __nts_oid_of__(field, oid);
		// Если опознаватель алгоритма разобрать не удалось
		if(outcome != nts::cms::error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Если настройки алгоритма записаны
		if(!items.empty()){
			// Элемент настроек алгоритма
			asn1::element_t settings;
			// Если настройки алгоритма разобрать не удалось
			if(!items.next(settings))
				// Выводим переведённый отказ разбора
				return __nts_translate__(items.error());
			// Запоминаем запись настроек алгоритма
			params = settings.element;
			// Если после настроек остался хвост
			if(!items.empty())
				// Выводим отказ устройства записи
				return nts::cms::error_t::STRUCTURE;
		}
		// Выводим успешность разбора записи алгоритма
		return nts::cms::error_t::NONE;
	}
	/**
	 * @brief Функция разбора записи ContentInfo
	 *
	 * @param data    просмотр разбираемой записи
	 * @param kind    место, в которое помещается опознаватель вида содержимого
	 * @param content место, в которое помещается просмотр содержимого [0]
	 * @return        отказ разбора записи
	 *
	 */
	static __NTS_INLINE__ nts::cms::error_t __nts_content_info__(const view_t & data, string & kind, view_t & content) noexcept {
		// Разборщик записи
		asn1::reader_t reader(data);
		// Элемент записи ContentInfo
		asn1::element_t element;
		// Если запись ContentInfo разобрать не удалось
		if(!reader.next(asn1::tag_t::SEQUENCE, element) || !element.constructed)
			// Выводим переведённый отказ разбора
			return __nts_translate__(reader.error());
		// Если после записи остался хвост
		if(!reader.empty())
			// Выводим отказ устройства записи
			return nts::cms::error_t::STRUCTURE;
		// Разборщик содержимого записи ContentInfo
		asn1::reader_t items(element.content);
		// Элемент опознавателя вида содержимого
		asn1::element_t field;
		// Если опознаватель вида содержимого разобрать не удалось
		if(!items.next(asn1::tag_t::OBJECT, field))
			// Выводим переведённый отказ разбора
			return __nts_translate__(items.error());
		// Итог разбора опознавателя вида содержимого
		const nts::cms::error_t outcome = __nts_oid_of__(field, kind);
		// Если опознаватель вида содержимого разобрать не удалось
		if(outcome != nts::cms::error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Элемент содержимого записи
		asn1::element_t body;
		// Если содержимое записи разобрать не удалось
		if(!items.next(body))
			// Выводим переведённый отказ разбора
			return __nts_translate__(items.error());
		// Если содержимое записи не несёт метку [0] составного вида
		if(!body.constructed || (body.cls != asn1::cls_t::CONTEXT) || (body.tag != 0))
			// Выводим отказ устройства записи
			return nts::cms::error_t::STRUCTURE;
		// Если после содержимого остался хвост
		if(!items.empty())
			// Выводим отказ устройства записи
			return nts::cms::error_t::STRUCTURE;
		// Запоминаем просмотр содержимого записи
		content = body.content;
		// Выводим успешность разбора записи
		return nts::cms::error_t::NONE;
	}
	/**
	 * @brief Функция разбора записи имени издателя и порядкового номера
	 *
	 * @param element элемент записи IssuerAndSerialNumber
	 * @param issuer  место, в которое помещается просмотр записи имени издателя
	 * @param serial  место, в которое помещается просмотр порядкового номера
	 * @return        отказ разбора записи
	 *
	 */
	static __NTS_INLINE__ nts::cms::error_t __nts_issuer_and_serial__(const asn1::element_t & element, view_t & issuer, view_t & serial) noexcept {
		// Если запись имеет простой вид метки
		if(!element.constructed)
			// Выводим отказ устройства записи
			return nts::cms::error_t::STRUCTURE;
		// Разборщик содержимого записи
		asn1::reader_t items(element.content);
		// Элемент имени издателя
		asn1::element_t name;
		// Если имя издателя разобрать не удалось
		if(!items.next(asn1::tag_t::SEQUENCE, name) || !name.constructed)
			// Выводим переведённый отказ разбора
			return __nts_translate__(items.error());
		// Запоминаем запись имени издателя целиком
		issuer = name.element;
		// Элемент порядкового номера
		asn1::element_t number;
		// Если порядковый номер разобрать не удалось
		if(!items.next(asn1::tag_t::INTEGER, number))
			// Выводим переведённый отказ разбора
			return __nts_translate__(items.error());
		// Запоминаем содержимое порядкового номера
		serial = number.content;
		// Если после номера остался хвост
		if(!items.empty())
			// Выводим отказ устройства записи
			return nts::cms::error_t::STRUCTURE;
		// Выводим успешность разбора записи
		return nts::cms::error_t::NONE;
	}
	/**
	 * @brief Функция получения алгоритма хеша по его опознавателю
	 *
	 * @param oid опознаватель алгоритма хеша
	 * @return    алгоритм хеша, digest::hash_t::NONE у неизвестного
	 *
	 */
	static __NTS_INLINE__ digest::hash_t __nts_hash_of__(const string & oid) noexcept {
		// Если опознаватель — id-sha1
		if(oid == OID_SHA1)
			// Выводим алгоритм хеша SHA-1
			return digest::hash_t::SHA1;
		// Если опознаватель — id-sha224
		if(oid == OID_SHA224)
			// Выводим алгоритм хеша SHA-224
			return digest::hash_t::SHA224;
		// Если опознаватель — id-sha256
		if(oid == OID_SHA256)
			// Выводим алгоритм хеша SHA-256
			return digest::hash_t::SHA256;
		// Если опознаватель — id-sha384
		if(oid == OID_SHA384)
			// Выводим алгоритм хеша SHA-384
			return digest::hash_t::SHA384;
		// Если опознаватель — id-sha512
		if(oid == OID_SHA512)
			// Выводим алгоритм хеша SHA-512
			return digest::hash_t::SHA512;
		// Выводим отсутствие алгоритма у прочего опознавателя
		return digest::hash_t::NONE;
	}
	/**
	 * @brief Функция получения опознавателя алгоритма хеша
	 *
	 * @param hash алгоритм хеша
	 * @return     опознаватель алгоритма хеша либо nullptr
	 *
	 */
	static constexpr const char * __nts_oid_of__(const digest::hash_t hash) noexcept {
		/**
		 * Выводим опознаватель по алгоритму хеша
		 */
		switch(static_cast <uint8_t> (hash)){
			// Если хеш — SHA-1
			case static_cast <uint8_t> (digest::hash_t::SHA1):
				// Выводим опознаватель id-sha1
				return OID_SHA1;
			// Если хеш — SHA-224
			case static_cast <uint8_t> (digest::hash_t::SHA224):
				// Выводим опознаватель id-sha224
				return OID_SHA224;
			// Если хеш — SHA-256
			case static_cast <uint8_t> (digest::hash_t::SHA256):
				// Выводим опознаватель id-sha256
				return OID_SHA256;
			// Если хеш — SHA-384
			case static_cast <uint8_t> (digest::hash_t::SHA384):
				// Выводим опознаватель id-sha384
				return OID_SHA384;
			// Если хеш — SHA-512
			case static_cast <uint8_t> (digest::hash_t::SHA512):
				// Выводим опознаватель id-sha512
				return OID_SHA512;
			// Если хеш не опознан, выводим отсутствие опознавателя
			default: return nullptr;
		}
	}
	/**
	 * @brief Функция получения опознавателя имитовставки HMAC по алгоритму хеша
	 *
	 * @param hash алгоритм хеша
	 * @return     опознаватель алгоритма имитовставки либо nullptr
	 *
	 */
	static constexpr const char * __nts_hmac_oid_of__(const digest::hash_t hash) noexcept {
		/**
		 * Выводим опознаватель имитовставки по алгоритму хеша
		 */
		switch(static_cast <uint8_t> (hash)){
			// Если хеш — SHA-1
			case static_cast <uint8_t> (digest::hash_t::SHA1):
				// Выводим опознаватель hmacWithSHA1
				return OID_HMAC_SHA1;
			// Если хеш — SHA-224
			case static_cast <uint8_t> (digest::hash_t::SHA224):
				// Выводим опознаватель hmacWithSHA224
				return OID_HMAC_SHA224;
			// Если хеш — SHA-256
			case static_cast <uint8_t> (digest::hash_t::SHA256):
				// Выводим опознаватель hmacWithSHA256
				return OID_HMAC_SHA256;
			// Если хеш — SHA-384
			case static_cast <uint8_t> (digest::hash_t::SHA384):
				// Выводим опознаватель hmacWithSHA384
				return OID_HMAC_SHA384;
			// Если хеш — SHA-512
			case static_cast <uint8_t> (digest::hash_t::SHA512):
				// Выводим опознаватель hmacWithSHA512
				return OID_HMAC_SHA512;
			// Если хеш не опознан, выводим отсутствие опознавателя
			default: return nullptr;
		}
	}
	/**
	 * @brief Функция получения опознавателя алгоритма подписи RSA по опознавателю хеша
	 *
	 * @note Сведения о подписывающем вправе нести rsaEncryption вместо опознавателя
	 *       подписи: хеш подписи тогда определяется алгоритмом хеша содержимого
	 *       (примечание к разделу 5.1 RFC 5652)
	 *
	 * @param digest опознаватель алгоритма хеша
	 * @return       опознаватель алгоритма подписи либо nullptr
	 *
	 */
	static __NTS_INLINE__ const char * __nts_rsa_signature_of__(const string & digest) noexcept {
		// Если хеш — id-sha1
		if(digest == OID_SHA1)
			// Выводим опознаватель sha1WithRSAEncryption
			return OID_SHA1_RSA;
		// Если хеш — id-sha224
		if(digest == OID_SHA224)
			// Выводим опознаватель sha224WithRSAEncryption
			return OID_SHA224_RSA;
		// Если хеш — id-sha256
		if(digest == OID_SHA256)
			// Выводим опознаватель sha256WithRSAEncryption
			return OID_SHA256_RSA;
		// Если хеш — id-sha384
		if(digest == OID_SHA384)
			// Выводим опознаватель sha384WithRSAEncryption
			return OID_SHA384_RSA;
		// Если хеш — id-sha512
		if(digest == OID_SHA512)
			// Выводим опознаватель sha512WithRSAEncryption
			return OID_SHA512_RSA;
		// Выводим отсутствие опознавателя у прочего хеша
		return nullptr;
	}
	/**
	 * @brief Функция получения алгоритма хеша имитовставки по её опознавателю
	 *
	 * @param oid опознаватель алгоритма имитовставки HMAC
	 * @return    алгоритм хеша, hash_t::NONE у неизвестного
	 *
	 */
	static __NTS_INLINE__ digest::hash_t __nts_hmac_of__(const string & oid) noexcept {
		// Если опознаватель — hmacWithSHA1
		if(oid == OID_HMAC_SHA1)
			// Выводим алгоритм хеша SHA-1
			return digest::hash_t::SHA1;
		// Если опознаватель — hmacWithSHA224
		if(oid == OID_HMAC_SHA224)
			// Выводим алгоритм хеша SHA-224
			return digest::hash_t::SHA224;
		// Если опознаватель — hmacWithSHA256
		if(oid == OID_HMAC_SHA256)
			// Выводим алгоритм хеша SHA-256
			return digest::hash_t::SHA256;
		// Если опознаватель — hmacWithSHA384
		if(oid == OID_HMAC_SHA384)
			// Выводим алгоритм хеша SHA-384
			return digest::hash_t::SHA384;
		// Если опознаватель — hmacWithSHA512
		if(oid == OID_HMAC_SHA512)
			// Выводим алгоритм хеша SHA-512
			return digest::hash_t::SHA512;
		// Выводим отсутствие алгоритма у прочего опознавателя
		return digest::hash_t::NONE;
	}
	/**
	 * @brief Функция получения опознавателя алгоритма подписи по виду ключа и хешу
	 *
	 * @param signer подготовленный секретный ключ подписи
	 * @param hash   алгоритм хеша подписи
	 * @return       опознаватель алгоритма подписи либо nullptr
	 *
	 */
	static __NTS_INLINE__ const char * __nts_signature_algorithm__(const keys::signer_t & signer, const digest::hash_t hash) noexcept {
		/**
		 * Определяем опознаватель алгоритма подписи по виду ключа и хешу
		 */
		switch(signer.kind()){
			// Если ключ — RSA
			case keys::kind_t::RSA:
				/**
				 * Выводим опознаватель по хешу
				 */
				switch(hash){
					// Если хеш — SHA-1
					case digest::hash_t::SHA1:
						// Выводим опознаватель подписи RSA с хешем SHA-1
						return OID_SHA1_RSA;
					// Если хеш — SHA-224
					case digest::hash_t::SHA224:
						// Выводим опознаватель подписи RSA с хешем SHA-224
						return OID_SHA224_RSA;
					// Если хеш — SHA-256
					case digest::hash_t::SHA256:
						// Выводим опознаватель подписи RSA с хешем SHA-256
						return OID_SHA256_RSA;
					// Если хеш — SHA-384
					case digest::hash_t::SHA384:
						// Выводим опознаватель подписи RSA с хешем SHA-384
						return OID_SHA384_RSA;
					// Если хеш — SHA-512
					case digest::hash_t::SHA512:
						// Выводим опознаватель подписи RSA с хешем SHA-512
						return OID_SHA512_RSA;
					// Если хеш не опознан, выводим отсутствие опознавателя
					default: return nullptr;
				}
			// Если ключ — ECDSA
			case keys::kind_t::EC:
				/**
				 * Выводим опознаватель по хешу
				 */
				switch(hash){
					// Если хеш — SHA-224
					case digest::hash_t::SHA224:
						// Выводим опознаватель подписи ECDSA с хешем SHA-224
						return OID_SHA224_ECDSA;
					// Если хеш — SHA-256
					case digest::hash_t::SHA256:
						// Выводим опознаватель подписи ECDSA с хешем SHA-256
						return OID_SHA256_ECDSA;
					// Если хеш — SHA-384
					case digest::hash_t::SHA384:
						// Выводим опознаватель подписи ECDSA с хешем SHA-384
						return OID_SHA384_ECDSA;
					// Если хеш — SHA-512
					case digest::hash_t::SHA512:
						// Выводим опознаватель подписи ECDSA с хешем SHA-512
						return OID_SHA512_ECDSA;
					// Если хеш не опознан, выводим отсутствие опознавателя
					default: return nullptr;
				}
			// Если ключ — Ed25519
			case keys::kind_t::ED25519:
				// Выводим опознаватель подписи Ed25519
				return OID_ED25519;
			// Если ключ — ML-DSA
			case keys::kind_t::MLDSA:
				/**
				 * Выводим опознаватель по набору ключа
				 */
				switch(signer.mldsa().set()){
					// Если набор — ML-DSA-44
					case sign::mldsa_t::set_t::DSA44:
						// Выводим опознаватель подписи ML-DSA-44
						return OID_MLDSA44;
					// Если набор — ML-DSA-65
					case sign::mldsa_t::set_t::DSA65:
						// Выводим опознаватель подписи ML-DSA-65
						return OID_MLDSA65;
					// Если набор — ML-DSA-87
					case sign::mldsa_t::set_t::DSA87:
						// Выводим опознаватель подписи ML-DSA-87
						return OID_MLDSA87;
					// Если набор не опознан, выводим отсутствие опознавателя
					default: return nullptr;
				}
			// Если ключ не из числа подписывающих, выводим отсутствие опознавателя
			default: return nullptr;
		}
	}
	/**
	 * @brief Функция выработки подписи содержимого
	 *
	 * @param signer    подготовленный секретный ключ подписи
	 * @param hash      алгоритм хеша подписи (для RSA и ECDSA)
	 * @param content   подписываемое содержимое
	 * @param signature место, в которое помещается подпись
	 * @return          отказ выработки подписи
	 *
	 */
	static __NTS_INLINE__ nts::cms::error_t __nts_make_signature__(const keys::signer_t & signer, const digest::hash_t hash, const view_t & content, vector <uint8_t> & signature) noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			/**
			 * Определяем опознаватель алгоритма подписи по виду ключа и хешу
			 */
			switch(signer.kind()){
				// Ключ RSA
				case keys::kind_t::RSA: {
					// Модуль подписи RSA
					const sign::rsa_t & rsa = signer.rsa();
					// Место, в которое помещается хеш содержимого
					uint8_t digest[64];
					// Если хеш содержимого выработать не удалось
					if(!digest::hash(hash, content, digest, sizeof(digest)))
						// Выводим отказ подписи
						return nts::cms::error_t::SIGNATURE;
					// Занимаем место под подпись длиною в модуль ключа
					signature.assign(rsa.size(), 0);
					// Если подпись выработать не удалось
					if(!rsa.make(sign::scheme_t::PKCS1, hash, view_t(digest, digest::length(hash)), signature.data(), SIZE_MAX))
						// Выводим отказ подписи
						return nts::cms::error_t::SIGNATURE;
				} break;
				// Ключ ECDSA
				case keys::kind_t::EC: {
					// Модуль подписи ECDSA
					const sign::ecdsa_t & ecdsa = signer.ecdsa();
					// Место, в которое помещается хеш содержимого
					uint8_t digest[64];
					// Если хеш содержимого выработать не удалось
					if(!digest::hash(hash, content, digest, sizeof(digest)))
						// Выводим отказ подписи
						return nts::cms::error_t::SIGNATURE;
					// Место, в которое помещается подпись в сыром виде
					uint8_t raw[math::NUMBER_SIZE * 2];
					// Если подпись выработать не удалось
					if(!ecdsa.make(hash, view_t(digest, digest::length(hash)), raw))
						// Выводим отказ подписи
						return nts::cms::error_t::SIGNATURE;
					// Занимаем место под запись подписи по её пределу
					signature.assign(ecdsa.limit(), 0);
					// Длина записи подписи
					size_t written = signature.size();
					// Если подпись в запись DER перевести не удалось
					if(!sign::encode(view_t(raw, ecdsa.size()), signature.data(), written))
						// Выводим отказ подписи
						return nts::cms::error_t::SIGNATURE;
					// Усекаем запись до её длины
					signature.resize(written);
				} break;
				// Ключ Ed25519
				case keys::kind_t::ED25519: {
					// Модуль подписи Ed25519
					const sign::ed25519_t & ed25519 = signer.ed25519();
					// Занимаем место под подпись Ed25519
					signature.assign(sign::ed25519_t::SIGNATURE_SIZE, 0);
					// Если подпись выработать не удалось
					if(!ed25519.make(content, signature.data()))
						// Выводим отказ подписи
						return nts::cms::error_t::SIGNATURE;
				} break;
				// Ключ ML-DSA
				case keys::kind_t::MLDSA: {
					// Модуль подписи ML-DSA
					const sign::mldsa_t & mldsa = signer.mldsa();
					// Занимаем место под подпись набора ключа
					signature.assign(mldsa.size(), 0);
					// Если подпись выработать не удалось: контекст пуст
					if(!mldsa.make(content, view_t(nullptr, 0), signature.data()))
						// Выводим отказ подписи
						return nts::cms::error_t::SIGNATURE;
				} break;
				// Ключ, подписи в CMS не выполняющий
				default:
					// Выводим отказ ключа
					return nts::cms::error_t::KEY;
			}
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const std::bad_alloc &) {
			// Выводим отказ памяти
			return nts::cms::error_t::MEMORY;
		}
		// Выводим успешность выработки подписи
		return nts::cms::error_t::NONE;
	}
	/**
	 * @brief Функция записи опознавателя алгоритма с пустыми настройками
	 *
	 * @param writer записчик, в который ведётся запись
	 * @param oid    опознаватель алгоритма
	 * @param empty  признак записи пустых настроек NULL
	 * @return       признак успешности записи
	 *
	 */
	static __NTS_INLINE__ bool __nts_write_algorithm__(asn1::writer_t & writer, const char * oid, const bool empty) noexcept {
		// Открываем запись алгоритма
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ записи
			return false;
		// Записываем опознаватель алгоритма
		if(!writer.oid(oid))
			// Выводим отказ записи
			return false;
		// Если пустые настройки велено записать
		if(empty && !writer.nothing())
			// Выводим отказ записи
			return false;
		// Закрываем запись алгоритма и выводим итог записи
		return writer.close();
	}
	/**
	 * @brief Функция переноса готовой записи в записчик как элемента
	 *
	 * @param writer записчик, в который ведётся запись
	 * @param record переносимая запись целиком, с меткой и длиной
	 * @return       признак успешности переноса
	 *
	 */
	static __NTS_INLINE__ bool __nts_embed__(asn1::writer_t & writer, const view_t & record) noexcept {
		// Разборщик переносимой записи
		asn1::reader_t reader(record);
		// Элемент переносимой записи
		asn1::element_t element;
		// Если запись разобрать не удалось
		if(!reader.next(element))
			// Выводим отказ переноса
			return false;
		// Переносим содержимое записи с её меткой и выводим итог переноса
		return writer.element(element.cls, element.constructed, element.tag, element.content);
	}
	/**
	 * @brief Функция защиты ключа по схеме AES-KW (RFC 3394)
	 *
	 * @param kek    ключ защиты ключа
	 * @param plain  защищаемый ключ, длина кратна восьми байтам и не меньше шестнадцати
	 * @param result место, в которое помещается защищённый ключ
	 * @return       признак успешности защиты
	 *
	 */
	static __NTS_INLINE__ bool __nts_aes_wrap__(const view_t & kek, const view_t & plain, vector <uint8_t> & result) noexcept {
		// Если длина защищаемого ключа не отвечает разделу 2 RFC 3394
		if((plain.size < 16) || ((plain.size % 8) != 0))
			// Выводим отказ защиты
			return false;
		// Количество блоков защищаемого ключа
		const size_t blockCount = (plain.size / 8);
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Занимаем место под итог: полу-блок целостности и блоки ключа
			result.assign(plain.size + 8, 0);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const std::bad_alloc &) {
			// Выводим отказ защиты
			return false;
		}
		// Шифр AES
		cipher::aes_t aes;
		// Если ключ защиты установить не удалось
		if(!aes.key(kek))
			// Выводим отказ защиты
			return false;
		// Регистр целостности: начальное значение A6A6A6A6A6A6A6A6 по разделу 2.2.1 RFC 3394
		uint8_t a[8];
		// Заполняем регистр начальным значением
		::memset(a, 0xA6, sizeof(a));
		// Переносим блоки ключа в итог
		::memcpy(result.data() + 8, plain.data, plain.size);
		// Место сшивки регистра и блока
		uint8_t b[16];
		/**
		 * Шесть проходов защиты по разделу 2.2.1 RFC 3394
		 */
		for(size_t j = 0; j < 6; j++){
			/**
			 * Проход по блокам ключа
			 */
			for(size_t i = 0; i < blockCount; i++){
				// Сшиваем регистр и очередной блок
				::memcpy(b, a, 8);
				::memcpy(b + 8, result.data() + 8 + i * 8, 8);
				// Зашифровываем сшивку
				if(!aes.encrypt(b, b)){
					// Затираем сшивку
					nts::sys::wipe(b, sizeof(b));
					// Выводим отказ защиты
					return false;
				}
				// Счётчик прохода в регистре целостности: A ^ counter, counter = blockCount * j + i + 1
				const uint64_t counter = static_cast <uint64_t> (blockCount * j + i + 1);
				/**
				 * Обновляем регистр целостности
				 */
				for(size_t k = 0; k < 8; k++)
					// Складываем по модулю два со счётчиком
					a[k] = b[k] ^ static_cast <uint8_t> (counter >> (56 - k * 8));
				// Переносим младшую половину в блок итога
				::memcpy(result.data() + 8 + i * 8, b + 8, 8);
			}
		}
		// Затираем сшивку
		nts::sys::wipe(b, sizeof(b));
		// Переносим регистр целостности в голову итога
		::memcpy(result.data(), a, 8);
		// Выводим успешность защиты
		return true;
	}
	/**
	 * @brief Функция снятия защиты ключа по схеме AES-KW (RFC 3394)
	 *
	 * @param kek    ключ защиты ключа
	 * @param wrapped защищённый ключ
	 * @param result место, в которое помещается ключ
	 * @return       признак успешности снятия защиты: ложь и при нарушении целостности
	 *
	 */
	static __NTS_INLINE__ bool __nts_aes_unwrap__(const view_t & kek, const view_t & wrapped, vector <uint8_t> & result) noexcept {
		// Если длина защищённого ключа не отвечает разделу 2 RFC 3394
		if((wrapped.size < 24) || ((wrapped.size % 8) != 0))
			// Выводим отказ снятия защиты
			return false;
		// Количество блоков ключа
		const size_t blockCount = wrapped.size / 8 - 1;
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Занимаем место под итог
			result.assign(wrapped.size - 8, 0);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const std::bad_alloc &) {
			// Выводим отказ снятия защиты
			return false;
		}
		// Шифр AES
		cipher::aes_t aes;
		// Если ключ защиты установить не удалось
		if(!aes.key(kek))
			// Выводим отказ снятия защиты
			return false;
		// Регистр целостности
		uint8_t a[8];
		// Переносим регистр из головы записи
		::memcpy(a, wrapped.data, 8);
		// Переносим блоки ключа в итог
		::memcpy(result.data(), wrapped.data + 8, result.size());
		// Место сшивки регистра и блока
		uint8_t b[16];
		/**
		 * Шесть проходов снятия защиты по разделу 2.2.2 RFC 3394
		 */
		for(size_t j = 6; j-- > 0;){
			/**
			 * Проход по блокам ключа в обратном порядке
			 */
			for(size_t i = blockCount; i-- > 0;){
				// Счётчик прохода: counter = blockCount * j + i + 1
				const uint64_t counter = static_cast <uint64_t> (blockCount * j + i + 1);
				/**
				 * Сшиваем регистр со счётчиком и очередной блок
				 */
				for(size_t k = 0; k < 8; k++)
					// Складываем по модулю два со счётчиком
					b[k] = a[k] ^ static_cast <uint8_t> (counter >> (56 - k * 8));
				// Переносим блок ключа в сшивку
				::memcpy(b + 8, result.data() + i * 8, 8);
				// Расшифровываем сшивку
				if(!aes.decrypt(b, b)){
					// Затираем сшивку
					nts::sys::wipe(b, sizeof(b));
					// Выводим отказ снятия защиты
					return false;
				}
				// Обновляем регистр целостности
				::memcpy(a, b, 8);
				// Переносим младшую половину в блок итога
				::memcpy(result.data() + i * 8, b + 8, 8);
			}
		}
		// Затираем сшивку
		nts::sys::wipe(b, sizeof(b));
		// Сверяем регистр целостности с начальным значением A6A6A6A6A6A6A6A6
		bool sound = true;
		/**
		 * Проходим по байтам регистра без раннего выхода
		 */
		for(size_t k = 0; k < 8; k++)
			// Накапливаем признак целостности
			sound = (sound && (a[k] == 0xA6));
		// Затираем регистр
		nts::sys::wipe(a, sizeof(a));
		// Если целостность нарушена
		if(!sound){
			// Затираем итог
			nts::sys::wipe(result.data(), result.size());
			// Выводим отказ снятия защиты
			return false;
		}
		// Выводим успешность снятия защиты
		return true;
	}
	/**
	 * @brief Функция получения набора параметров ML-KEM по его опознавателю
	 *
	 * @param oid опознаватель алгоритма ML-KEM
	 * @return    набор параметров, agreement::kem_t::NONE у неизвестного
	 *
	 */
	static __NTS_INLINE__ agreement::kem_t __nts_kem_of__(const string & oid) noexcept {
		// Если опознаватель — id-ml-kem-512: набор параметров ML-KEM-512
		if(oid == OID_MLKEM512)
			// Выводим набор параметров ML-KEM
			return agreement::kem_t::MLKEM512;
		// Если опознаватель — id-ml-kem-768: набор параметров ML-KEM-768
		if(oid == OID_MLKEM768)
			// Выводим набор параметров ML-KEM
			return agreement::kem_t::MLKEM768;
		// Если опознаватель — id-ml-kem-1024: набор параметров ML-KEM-1024
		if(oid == OID_MLKEM1024)
			// Выводим набор параметров ML-KEM
			return agreement::kem_t::MLKEM1024;
		// Выводим отсутствие набора
		return agreement::kem_t::NONE;
	}
	/**
	 * @brief Функция получения опознавателя алгоритма ML-KEM
	 *
	 * @param kem набор параметров ML-KEM
	 * @return    опознаватель алгоритма либо nullptr
	 *
	 */
	static constexpr const char * __nts_oid_of__(const agreement::kem_t kem) noexcept {
		/**
		 * Выводим опознаватель по набору параметров
		 */
		switch(static_cast <uint8_t> (kem)){
			// Если механизм — ML-KEM-512
			case static_cast <uint8_t> (agreement::kem_t::MLKEM512):
				// Выводим опознаватель ML-KEM-512
				return OID_MLKEM512;
			// Если механизм — ML-KEM-768
			case static_cast <uint8_t> (agreement::kem_t::MLKEM768):
				// Выводим опознаватель ML-KEM-768
				return OID_MLKEM768;
			// Если механизм — ML-KEM-1024
			case static_cast <uint8_t> (agreement::kem_t::MLKEM1024):
				// Выводим опознаватель ML-KEM-1024
				return OID_MLKEM1024;
			// Если механизм не опознан, выводим отсутствие опознавателя
			default: return nullptr;
		}
	}
	/**
	 * @brief Функция выработки ключа KEK по разделу 5 RFC 9629
	 *
	 * @details Сведения CMSORIforKEMOtherInfo собираются из алгоритма защиты и длины
	 *          ключа, поле ukm не записывается; общий секрет пропускается через
	 *          HKDF-SHA-256 с этими сведениями.
	 *
	 * @param shared общий секрет инкапсуляции
	 * @param wrap   опознаватель алгоритма защиты ключа CEK
	 * @param length длина ключа KEK в байтах
	 * @param kek    место, в которое помещается ключ KEK
	 * @return       признак успешности выработки
	 *
	 */
	static __NTS_INLINE__ bool __nts_derive_kek__(const view_t & shared, const char * wrap, const uint16_t length, uint8_t * kek) noexcept {
		// Записчик сведений CMSORIforKEMOtherInfo
		asn1::writer_t info;
		// Открываем набор сведений
		if(!info.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки
			return false;
		// Записываем алгоритм защиты ключа без настроек
		if(!__nts_write_algorithm__(info, wrap, false))
			// Выводим отказ выработки
			return false;
		// Записываем длину ключа KEK
		if(!info.integer(length))
			// Выводим отказ выработки
			return false;
		// Если набор сведений закрыть не удалось
		if(!info.close())
			// Выводим отказ выработки
			return false;
		// Просмотр записи сведений
		const view_t data = info.data();
		// Вырабатываем ключ KEK по HKDF-SHA-256: соли нет, сведения - запись CMSORIforKEMOtherInfo
		return digest::hkdf(digest::hash_t::SHA256, view_t(nullptr, 0), shared, data, kek, length);
	}
	/**
	 * @brief Функция зашифрования содержимого AES-256-CBC
	 *
	 * @param content зашифровываемое содержимое
	 * @param cek     ключ шифрования содержимого
	 * @param initVector      синхропосылка
	 * @param result  место, в которое помещается шифротекст
	 * @return        отказ зашифрования
	 *
	 */
	static __NTS_INLINE__ nts::cms::error_t __nts_encrypt_content__(const view_t & content, const view_t & cek, const view_t & initVector, vector <uint8_t> & result) noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Занимаем место под шифротекст: содержимое и дополнение до блока по PKCS #7
			const size_t padded = content.size + (BLOCK - (content.size % BLOCK));
			// Занимаем место под дополненное содержимое
			vector <uint8_t> plain(padded, static_cast <uint8_t> (BLOCK - (content.size % BLOCK)));
			// Переносим содержимое
			if(content.size > 0)
				// Копируем содержимое
				::memcpy(plain.data(), content.data, content.size);
			// Занимаем место под шифротекст
			result.assign(padded, 0);
			// Шифр AES
			cipher::aes_t aes;
			// Режим CBC
			cipher::chaining_t chaining;
			// Если ключ и режим установить не удалось
			if(!aes.key(cek) || !chaining.start(cipher::block_t(aes), initVector)){
				// Затираем дополненное содержимое
				nts::sys::wipe(plain.data(), plain.size());
				// Выводим отказ зашифрования
				return nts::cms::error_t::KEY;
			}
			// Если содержимое зашифровать не удалось
			if(!chaining.encrypt(view_t(plain.data(), plain.size()), result.data())){
				// Затираем дополненное содержимое
				nts::sys::wipe(plain.data(), plain.size());
				// Выводим отказ зашифрования
				return nts::cms::error_t::KEY;
			}
			// Затираем дополненное содержимое
			nts::sys::wipe(plain.data(), plain.size());
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const std::bad_alloc &) {
			// Выводим отказ памяти
			return nts::cms::error_t::MEMORY;
		}
		// Выводим успешность зашифрования
		return nts::cms::error_t::NONE;
	}
	/**
	 * @brief Функция расшифрования содержимого AES-256-CBC
	 *
	 * @param encrypted зашифрованное содержимое
	 * @param cek       ключ шифрования содержимого
	 * @param initVector        синхропосылка
	 * @param result    место, в которое помещается содержимое
	 * @return          отказ расшифрования
	 *
	 */
	static __NTS_INLINE__ nts::cms::error_t __nts_decrypt_content__(const view_t & encrypted, const view_t & cek, const view_t & initVector, vector <uint8_t> & result) noexcept {
		// Если длина шифротекста не кратна блоку либо пуста
		if((encrypted.size == 0) || ((encrypted.size % BLOCK) != 0))
			// Выводим отказ устройства записи
			return nts::cms::error_t::STRUCTURE;
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Занимаем место под содержимое
			result.assign(encrypted.size, 0);
			// Шифр AES
			cipher::aes_t aes;
			// Режим CBC
			cipher::chaining_t chaining;
			// Если ключ и режим установить не удалось
			if(!aes.key(cek) || !chaining.start(cipher::block_t(aes), initVector))
				// Выводим отказ расшифрования
				return nts::cms::error_t::KEY;
			// Если шифротекст расшифровать не удалось
			if(!chaining.decrypt(encrypted, result.data()))
				// Выводим отказ расшифрования
				return nts::cms::error_t::KEY;
			// Количество байтов дополнения по PKCS #7
			const uint8_t padding = result.back();
			// Если дополнение негодно
			if((padding == 0) || (padding > BLOCK)){
				// Затираем итог
				nts::sys::wipe(result.data(), result.size());
				// Выводим отказ устройства записи
				return nts::cms::error_t::STRUCTURE;
			}
			// Сверяем байты дополнения без раннего выхода
			bool sound = true;
			/**
			 * Проходим по байтам дополнения
			 */
			for(size_t i = result.size() - padding; i < result.size(); i++)
				// Накапливаем признак целостности
				sound = (sound && (result[i] == padding));
			// Если дополнение нарушено
			if(!sound){
				// Затираем итог
				nts::sys::wipe(result.data(), result.size());
				// Выводим отказ устройства записи
				return nts::cms::error_t::STRUCTURE;
			}
			// Усекаем итог до содержимого
			result.resize(result.size() - padding);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const std::bad_alloc &) {
			// Выводим отказ памяти
			return nts::cms::error_t::MEMORY;
		}
		// Выводим успешность расшифрования
		return nts::cms::error_t::NONE;
	}
	/**
	 * @brief Функция сборки записи EncryptedContentInfo и обёртки ContentInfo
	 *
	 * @param recipient записчик, в который уже записаны сведения о получателе
	 * @param content   зашифровываемое содержимое
	 * @param result    место, в которое помещается запись ContentInfo
	 * @return          отказ сборки
	 *
	 */
	static __NTS_INLINE__ nts::cms::error_t __nts_build_enveloped__(asn1::writer_t & recipient, const int64_t version, const view_t & content, uint8_t * cek, vector <uint8_t> & result) noexcept {
		// Синхропосылка шифрования содержимого
		uint8_t initVector[BLOCK];
		// Если случайные байты выработать не удалось
		if(!entropy::bytes(initVector, sizeof(initVector)))
			// Выводим отказ случайности
			return nts::cms::error_t::RANDOM;
		// Шифротекст содержимого
		vector <uint8_t> encrypted;
		// Итог зашифрования содержимого
		nts::cms::error_t outcome = __nts_encrypt_content__(content, view_t(cek, CEK), view_t(initVector, sizeof(initVector)), encrypted);
		// Если содержимое зашифровать не удалось
		if(outcome != nts::cms::error_t::NONE){
			// Затираем ключ
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return outcome;
		}
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Записчик записи EnvelopedData
			asn1::writer_t body;
			// Открываем запись EnvelopedData
			if(!body.open(asn1::tag_t::SEQUENCE)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Записываем издание записи EnvelopedData
			if(!body.integer(version)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Просмотр записи сведений о получателе
			const view_t record = recipient.data();
			// Если запись сведений о получателе перенести не удалось
			if(record.data == nullptr){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Открываем набор сведений о получателях
			if(!body.open(asn1::tag_t::SET)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Переносим запись сведений о получателе как готовый элемент
			if(!__nts_embed__(body, record)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Закрываем набор сведений о получателях
			if(!body.close()){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Открываем запись EncryptedContentInfo
			if(!body.open(asn1::tag_t::SEQUENCE)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Записываем опознаватель вида содержимого id-data
			if(!body.oid(OID_DATA)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Открываем запись алгоритма шифрования содержимого
			if(!body.open(asn1::tag_t::SEQUENCE)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Записываем опознаватель шифра AES-256-CBC
			if(!body.oid(OID_AES256_CBC)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Записываем синхропосылку
			if(!body.octets(view_t(initVector, sizeof(initVector)))){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Закрываем запись алгоритма шифрования содержимого
			if(!body.close()){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Записываем зашифрованное содержимое меткой [0] простого вида
			if(!body.element(asn1::cls_t::CONTEXT, false, 0, view_t(encrypted.data(), encrypted.size()))){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Закрываем запись EncryptedContentInfo
			if(!body.close()){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Закрываем запись EnvelopedData
			if(!body.close()){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Записчик обёртки ContentInfo
			asn1::writer_t wrapper;
			// Открываем запись ContentInfo
			if(!wrapper.open(asn1::tag_t::SEQUENCE)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Записываем опознаватель вида содержимого id-envelopedData
			if(!wrapper.oid(OID_ENVELOPED)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Открываем содержимое записи меткой [0]
			if(!wrapper.open(asn1::cls_t::CONTEXT, 0)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Просмотр записи EnvelopedData
			const view_t envelope = body.data();
			// Переносим запись EnvelopedData как готовый элемент
			if(!__nts_embed__(wrapper, envelope)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Закрываем содержимое записи
			if(!wrapper.close()){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Закрываем запись ContentInfo
			if(!wrapper.close()){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return nts::cms::error_t::MEMORY;
			}
			// Просмотр собранной записи
			const view_t data = wrapper.data();
			// Переносим запись в итог
			result.assign(data.data, data.data + data.size);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const std::bad_alloc &) {
			// Затираем ключ
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ памяти
			return nts::cms::error_t::MEMORY;
		}
		// Затираем ключ шифрования содержимого
		nts::sys::wipe(cek, sizeof(cek));
		// Выводим успешность сборки
		return nts::cms::error_t::NONE;
	}
};

/**
 * @brief Конструктор класса Signer
 *
 */
nts::cms::Signer::Signer() noexcept : digest{""}, algorithm{""} {}

/**
 * @brief Конструктор класса Recipient
 *
 */
nts::cms::Recipient::Recipient() noexcept :
 kind(kind_t::RSA), kekLength(0),
 kdf{""}, kem{""}, wrap{""}, algorithm{""} {}

/**
 * @brief Метод очистки разобранных сведений
 *
 */
void nts::cms::Signed::clear() noexcept {
	// Сбрасываем причину последнего отказа
	this->_error = error_t::NONE;
	// Сбрасываем опознаватель вида содержимого
	this->_kind.clear();
	// Сбрасываем просмотр содержимого
	this->_content = view_t();
	// Сбрасываем набор сертификатов
	this->_certificates.clear();
	// Сбрасываем набор подписывающих
	this->_signers.clear();
}
/**
 * @brief Метод извлечения причины последнего отказа
 *
 * @return причина последнего отказа
 *
 */
nts::cms::error_t nts::cms::Signed::error() const noexcept {
	// Выводим причину последнего отказа
	return this->_error;
}
/**
 * @brief Метод разбора записи ContentInfo вида id-signedData
 *
 * @param data просмотр разбираемой записи
 * @return     причина отказа либо error_t::NONE
 *
 */
nts::cms::error_t nts::cms::Signed::parse(const view_t & data) noexcept {
	// Сбрасываем разобранные сведения
	this->clear();
	// Если запись пуста
	if((data.data == nullptr) || (data.size == 0))
		// Выводим отказ пустой записи
		return (this->_error = error_t::EMPTY);
	// Просмотр содержимого записи ContentInfo
	view_t body;
	// Итог разбора записи ContentInfo
	error_t outcome = ::__nts_content_info__(data, this->_kind, body);
	// Если запись ContentInfo разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return (this->_error = outcome);
	// Если вид содержимого не id-signedData
	if(this->_kind != OID_SIGNED)
		// Выводим отказ устройства записи
		return (this->_error = error_t::STRUCTURE);
	// Элемент записи SignedData
	asn1::element_t element;
	// Разборщик содержимого записи SignedData
	asn1::reader_t reader(body);
	// Если запись SignedData разобрать не удалось
	if(!reader.next(asn1::tag_t::SEQUENCE, element) || !element.constructed)
		// Выводим переведённый отказ разбора
		return (this->_error = ::__nts_translate__(reader.error()));
	// Если после записи остался хвост
	if(!reader.empty())
		// Выводим отказ устройства записи
		return (this->_error = error_t::STRUCTURE);
	// Элемент очередного поля
	asn1::element_t field;
	// Разборщик содержимого записи SignedData
	asn1::reader_t items(element.content);
	// Если издание записи разобрать не удалось
	if(!items.next(asn1::tag_t::INTEGER, field))
		// Выводим переведённый отказ разбора
		return (this->_error = ::__nts_translate__(items.error()));
	// Элемент набора алгоритмов хеша
	asn1::element_t digests;
	// Если набор алгоритмов хеша разобрать не удалось
	if(!items.next(asn1::tag_t::SET, digests) || !digests.constructed)
		// Выводим переведённый отказ разбора
		return (this->_error = ::__nts_translate__(items.error()));
	// Элемент записи EncapsulatedContentInfo
	asn1::element_t encapsulated;
	// Если запись EncapsulatedContentInfo разобрать не удалось
	if(!items.next(asn1::tag_t::SEQUENCE, encapsulated) || !encapsulated.constructed)
		// Выводим переведённый отказ разбора
		return (this->_error = ::__nts_translate__(items.error()));
	{
		// Элемент опознавателя вида содержимого
		asn1::element_t kind;
		// Разборщик содержимого записи EncapsulatedContentInfo
		asn1::reader_t content(encapsulated.content);
		// Если опознаватель вида содержимого разобрать не удалось
		if(!content.next(asn1::tag_t::OBJECT, kind))
			// Выводим переведённый отказ разбора
			return (this->_error = ::__nts_translate__(content.error()));
		// Опознаватель вида содержимого
		string sort = "";
		// Если опознаватель вида содержимого разобрать не удалось
		if((outcome = ::__nts_oid_of__(kind, sort)) != error_t::NONE)
			// Выводим отказ разбора
			return (this->_error = outcome);
		// Если содержимое вложено в запись
		if(!content.empty()){
			// Элемент содержимого
			asn1::element_t inside;
			// Если содержимое разобрать не удалось
			if(!content.next(inside))
				// Выводим переведённый отказ разбора
				return (this->_error = ::__nts_translate__(content.error()));
			// Если содержимое не несёт метку [0] составного вида
			if(!inside.constructed || (inside.cls != asn1::cls_t::CONTEXT) || (inside.tag != 0))
				// Выводим отказ устройства записи
				return (this->_error = error_t::STRUCTURE);
			// Элемент строки байтов содержимого
			asn1::element_t octets;
			// Разборщик содержимого метки
			asn1::reader_t holder(inside.content);
			// Если строка байтов содержимого разобрать не удалось
			if(!holder.next(asn1::tag_t::OCTET_STRING, octets))
				// Выводим переведённый отказ разбора
				return (this->_error = ::__nts_translate__(holder.error()));
			// Запоминаем просмотр содержимого
			this->_content = octets.content;
			// Если после содержимого остался хвост
			if(!content.empty())
				// Выводим отказ устройства записи
				return (this->_error = error_t::STRUCTURE);
		}
	}
	/**
	 * Если после записи EncapsulatedContentInfo есть поля
	 */
	while(!items.empty()){
		// Элемент очередного поля
		asn1::element_t next;
		// Если очередное поле разобрать не удалось
		if(!items.next(next))
			// Выводим переведённый отказ разбора
			return (this->_error = ::__nts_translate__(items.error()));
		// Набор сертификатов несёт метку [0]
		if(next.constructed && (next.cls == asn1::cls_t::CONTEXT) && (next.tag == 0)){
			// Разборщик содержимого набора сертификатов
			asn1::reader_t certificates(next.content);
			/**
			 * Разбираем записи сертификатов
			 */
			while(!certificates.empty()){
				// Элемент записи сертификата
				asn1::element_t certificate;
				// Если запись сертификата разобрать не удалось
				if(!certificates.next(certificate))
					// Выводим переведённый отказ разбора
					return (this->_error = ::__nts_translate__(certificates.error()));
				/**
				 * Выполняем перехват ошибок
				 */
				try {
					// Запоминаем просмотр записи сертификата целиком
					this->_certificates.push_back(certificate.element);
				/**
				 * Выполняем перехват ошибок
				 */
				} catch(const std::bad_alloc &) {
					// Выводим отказ памяти
					return (this->_error = error_t::MEMORY);
				}
			}
		// Набор списков отзыва несёт метку [1]: пропускаем
		} else if(next.constructed && (next.cls == asn1::cls_t::CONTEXT) && (next.tag == 1))
			// Списки отзыва модулем не рассматриваются
			continue;
		// Набор сведений о подписывающих
		else if(next.constructed && (next.cls == asn1::cls_t::UNIVERSAL) && (next.tag == static_cast <uint32_t> (asn1::tag_t::SET))) {
			// Разборщик содержимого набора подписывающих
			asn1::reader_t signers(next.content);
			/**
			 * Разбираем записи подписывающих
			 */
			while(!signers.empty()){
				// Элемент записи SignerInfo
				asn1::element_t info;
				// Если запись SignerInfo разобрать не удалось
				if(!signers.next(asn1::tag_t::SEQUENCE, info) || !info.constructed)
					// Выводим переведённый отказ разбора
					return (this->_error = ::__nts_translate__(signers.error()));
				// Сведения о подписывающем
				signer_info_t signer;
				{
					// Элемент издания записи
					asn1::element_t version;
					// Разборщик содержимого записи SignerInfo
					asn1::reader_t fields(info.content);
					// Если издание записи разобрать не удалось
					if(!fields.next(asn1::tag_t::INTEGER, version))
						// Выводим переведённый отказ разбора
						return (this->_error = ::__nts_translate__(fields.error()));
					// Элемент записи IssuerAndSerialNumber
					asn1::element_t sid;
					// Если запись IssuerAndSerialNumber разобрать не удалось
					if(!fields.next(asn1::tag_t::SEQUENCE, sid))
						// Выводим переведённый отказ разбора
						return (this->_error = ::__nts_translate__(fields.error()));
					// Если запись IssuerAndSerialNumber разобрать не удалось
					if((outcome = ::__nts_issuer_and_serial__(sid, signer.issuer, signer.serial)) != error_t::NONE)
						// Выводим отказ разбора
						return (this->_error = outcome);
					// Элемент записи алгоритма хеша
					asn1::element_t algorithm;
					// Если запись алгоритма хеша разобрать не удалось
					if(!fields.next(asn1::tag_t::SEQUENCE, algorithm))
						// Выводим переведённый отказ разбора
						return (this->_error = ::__nts_translate__(fields.error()));
					// Просмотр настроек алгоритма хеша
					view_t settings;
					// Если запись алгоритма хеша разобрать не удалось
					if((outcome = ::__nts_algorithm_identifier__(algorithm, signer.digest, settings)) != error_t::NONE)
						// Выводим отказ разбора
						return (this->_error = outcome);
					// Элемент записи алгоритма подписи
					asn1::element_t signature;
					// Если очередное поле - подписанные атрибуты
					{
						// Элемент очередного поля
						asn1::element_t peek;
						// Разборщик копии для заглядывания вперёд
						asn1::reader_t ahead = fields;
						// Если очередное поле - подписанные атрибуты с меткой [0]
						if(ahead.next(peek) && peek.constructed && (peek.cls == asn1::cls_t::CONTEXT) && (peek.tag == 0)){
							// Запоминаем запись атрибутов целиком
							signer.attributes = peek.element;
							// Сдвигаем разборщик за атрибуты
							fields = ahead;
						}
					}
					// Если запись алгоритма подписи разобрать не удалось
					if(!fields.next(asn1::tag_t::SEQUENCE, signature))
						// Выводим переведённый отказ разбора
						return (this->_error = ::__nts_translate__(fields.error()));
					// Если запись алгоритма подписи разобрать не удалось
					if((outcome = ::__nts_algorithm_identifier__(signature, signer.algorithm, signer.parameters)) != error_t::NONE)
						// Выводим отказ разбора
						return (this->_error = outcome);
					// Элемент подписи
					asn1::element_t value;
					// Если подпись разобрать не удалось
					if(!fields.next(asn1::tag_t::OCTET_STRING, value))
						// Выводим переведённый отказ разбора
						return (this->_error = ::__nts_translate__(fields.error()));
					// Запоминаем просмотр подписи
					signer.signature = value.content;
				}
				/**
				 * Выполняем перехват ошибок
				 */
				try {
					// Запоминаем сведения о подписывающем
					this->_signers.push_back(signer);
				/**
				 * Выполняем перехват ошибок
				 */
				} catch(const std::bad_alloc &) {
					// Выводим отказ памяти
					return (this->_error = error_t::MEMORY);
				}
			}
		// Поле чужого вида, выводим отказ устройства записи
		} else return (this->_error = error_t::STRUCTURE);
	}
	// Выводим успешность разбора записи
	return error_t::NONE;
}
/**
 * @brief Метод извлечения опознавателя вида содержимого
 *
 * @return опознаватель вида содержимого
 *
 */
const string & nts::cms::Signed::kind() const noexcept {
	// Выводим опознаватель вида содержимого
	return this->_kind;
}
/**
 * @brief Метод извлечения содержимого
 *
 * @return просмотр содержимого либо пустой просмотр при отделённом содержимом
 *
 */
const nts::view_t & nts::cms::Signed::content() const noexcept {
	// Выводим просмотр содержимого
	return this->_content;
}
/**
 * @brief Метод извлечения набора записей сертификатов
 *
 * @return набор просмотров записей сертификатов
 *
 */
const vector <nts::view_t> & nts::cms::Signed::certificates() const noexcept {
	// Выводим набор записей сертификатов
	return this->_certificates;
}
/**
 * @brief Метод извлечения набора сведений о подписывающих
 *
 * @return набор сведений о подписывающих
 *
 */
const vector <nts::cms::signer_info_t> & nts::cms::Signed::signers() const noexcept {
	// Выводим набор сведений о подписывающих
	return this->_signers;
}
/**
 * @brief Конструктор класса Signed
 *
 */
nts::cms::Signed::Signed() noexcept : _error(error_t::NONE), _kind{""} {}
/**
 * @brief Деструктор класса Signed
 *
 */
nts::cms::Signed::~Signed() noexcept = default;

/**
 * @brief Метод очистки разобранных сведений
 *
 */
void nts::cms::Enveloped::clear() noexcept {
	// Сбрасываем просмотр зашифрованного содержимого
	this->_content = view_t();
	// Сбрасываем просмотр настроек шифра
	this->_parameters = view_t();
	// Сбрасываем причину последнего отказа
	this->_error = error_t::NONE;
	// Сбрасываем опознаватель вида содержимого
	this->_kind.clear();
	// Сбрасываем опознаватель шифра содержимого
	this->_algorithm.clear();
	// Сбрасываем набор получателей
	this->_recipients.clear();
}
/**
 * @brief Метод извлечения причины последнего отказа
 *
 * @return причина последнего отказа
 *
 */
nts::cms::error_t nts::cms::Enveloped::error() const noexcept {
	// Выводим причину последнего отказа
	return this->_error;
}
/**
 * @brief Метод разбора записи ContentInfo вида id-envelopedData
 *
 * @param data просмотр разбираемой записи
 * @return     причина отказа либо error_t::NONE
 *
 */
nts::cms::error_t nts::cms::Enveloped::parse(const view_t & data) noexcept {
	// Сбрасываем разобранные сведения
	this->clear();
	// Если запись пуста
	if((data.data == nullptr) || (data.size == 0))
		// Выводим отказ пустой записи
		return (this->_error = error_t::EMPTY);
	// Просмотр содержимого записи ContentInfo
	view_t body;
	// Итог разбора записи ContentInfo
	error_t outcome = ::__nts_content_info__(data, this->_kind, body);
	// Если запись ContentInfo разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return (this->_error = outcome);
	// Если вид содержимого не id-envelopedData
	if(this->_kind != OID_ENVELOPED)
		// Выводим отказ устройства записи
		return (this->_error = error_t::STRUCTURE);
	// Элемент записи EnvelopedData
	asn1::element_t element;
	// Разборщик содержимого записи EnvelopedData
	asn1::reader_t reader(body);
	// Если запись EnvelopedData разобрать не удалось
	if(!reader.next(asn1::tag_t::SEQUENCE, element) || !element.constructed)
		// Выводим переведённый отказ разбора
		return (this->_error = ::__nts_translate__(reader.error()));
	// Если после записи остался хвост
	if(!reader.empty())
		// Выводим отказ устройства записи
		return (this->_error = error_t::STRUCTURE);
	// Элемент издания записи
	asn1::element_t version;
	// Разборщик содержимого записи EnvelopedData
	asn1::reader_t items(element.content);
	// Если издание записи разобрать не удалось
	if(!items.next(asn1::tag_t::INTEGER, version))
		// Выводим переведённый отказ разбора
		return (this->_error = ::__nts_translate__(items.error()));
	// Элемент набора сведений о получателях
	asn1::element_t recipients;
	// Если набор сведений о получателях разобрать не удалось
	if(!items.next(asn1::tag_t::SET, recipients) || !recipients.constructed)
		// Выводим переведённый отказ разбора
		return (this->_error = ::__nts_translate__(items.error()));
	// Разборщик содержимого набора сведений о получателях
	asn1::reader_t infos(recipients.content);
	/**
	 * Разбираем записи сведений о получателях
	 */
	while(!infos.empty()){
		// Элемент записи сведений о получателе
		asn1::element_t info;
		// Если запись сведений о получателе разобрать не удалось
		if(!infos.next(asn1::tag_t::SEQUENCE, info) || !info.constructed)
			// Выводим переведённый отказ разбора
			return (this->_error = ::__nts_translate__(infos.error()));
		// Элемент первого поля записи
		asn1::element_t issue;
		// Разборщик содержимого записи сведений
		asn1::reader_t fields(info.content);
		// Если первое поле записи разобрать не удалось
		if(!fields.next(issue))
			// Выводим переведённый отказ разбора
			return (this->_error = ::__nts_translate__(fields.error()));
		// Если первое поле - опознаватель: запись OtherRecipientInfo по разделу 6.2.5 RFC 5652
		if((issue.cls == asn1::cls_t::UNIVERSAL) && (issue.tag == static_cast <uint32_t> (asn1::tag_t::OBJECT))){
			// Опознаватель вида сведений
			string ori = "";
			// Если опознаватель вида сведений разобрать не удалось
			if((outcome = ::__nts_oid_of__(issue, ori)) != error_t::NONE)
				// Выводим отказ разбора
				return (this->_error = outcome);
			// Если вид сведений не KEM по RFC 9629
			if(ori != OID_ORI_KEM)
				// Выводим отказ алгоритма
				return (this->_error = error_t::ALGORITHM);
			// Элемент записи KEMRecipientInfo
			asn1::element_t value;
			// Если запись KEMRecipientInfo разобрать не удалось
			if(!fields.next(asn1::tag_t::SEQUENCE, value) || !value.constructed)
				// Выводим переведённый отказ разбора
				return (this->_error = ::__nts_translate__(fields.error()));
			// Если после записи остался хвост
			if(!fields.empty())
				// Выводим отказ устройства записи
				return (this->_error = error_t::STRUCTURE);
			// Переходим к содержимому записи KEMRecipientInfo
			fields = asn1::reader_t(value.content);
			// Если издание записи разобрать не удалось
			if(!fields.next(asn1::tag_t::INTEGER, issue))
				// Выводим переведённый отказ разбора
				return (this->_error = ::__nts_translate__(fields.error()));
		// Иное первое поле обязано быть изданием записи KeyTransRecipientInfo
		} else if((issue.cls != asn1::cls_t::UNIVERSAL) || (issue.tag != static_cast <uint32_t> (asn1::tag_t::INTEGER)))
			// Выводим отказ устройства записи
			return (this->_error = error_t::STRUCTURE);
		// Элемент записи IssuerAndSerialNumber
		asn1::element_t rid;
		// Если запись IssuerAndSerialNumber разобрать не удалось
		if(!fields.next(asn1::tag_t::SEQUENCE, rid))
			// Выводим переведённый отказ разбора
			return (this->_error = ::__nts_translate__(fields.error()));
		// Сведения о получателе
		recipient_t recipient;
		// Если запись IssuerAndSerialNumber разобрать не удалось
		if((outcome = ::__nts_issuer_and_serial__(rid, recipient.issuer, recipient.serial)) != error_t::NONE)
			// Выводим отказ разбора
			return (this->_error = outcome);
		// Элемент записи алгоритма защиты ключа
		asn1::element_t algorithm;
		// Если запись алгоритма защиты ключа разобрать не удалось
		if(!fields.next(asn1::tag_t::SEQUENCE, algorithm))
			// Выводим переведённый отказ разбора
			return (this->_error = ::__nts_translate__(fields.error()));
		// Просмотр настроек алгоритма защиты ключа
		view_t settings;
		// Если запись алгоритма защиты ключа разобрать не удалось
		if((outcome = ::__nts_algorithm_identifier__(algorithm, recipient.algorithm, settings)) != error_t::NONE)
			// Выводим отказ разбора
			return (this->_error = outcome);
		// Если алгоритм защиты ключа - KEM по RFC 9629
		if(::__nts_kem_of__(recipient.algorithm) != agreement::kem_t::NONE){
			// Элемент текста инкапсуляции
			asn1::element_t kemct;
			// Запоминаем опознаватель KEM
			recipient.kem = recipient.algorithm;
			// Запоминаем вид сведений и опознаватель KEM
			recipient.kind = recipient_t::kind_t::KEM;
			// Если текст инкапсуляции разобрать не удалось
			if(!fields.next(asn1::tag_t::OCTET_STRING, kemct))
				// Выводим переведённый отказ разбора
				return (this->_error = ::__nts_translate__(fields.error()));
			// Элемент записи алгоритма выработки ключа
			asn1::element_t kdf;
			// Запоминаем просмотр текста инкапсуляции
			recipient.kemct = kemct.content;
			// Если запись алгоритма выработки ключа разобрать не удалось
			if(!fields.next(asn1::tag_t::SEQUENCE, kdf))
				// Выводим переведённый отказ разбора
				return (this->_error = ::__nts_translate__(fields.error()));
			// Просмотр настроек алгоритма выработки ключа
			view_t kdfSettings;
			// Если запись алгоритма выработки ключа разобрать не удалось
			if((outcome = ::__nts_algorithm_identifier__(kdf, recipient.kdf, kdfSettings)) != error_t::NONE)
				// Выводим отказ разбора
				return (this->_error = outcome);
			// Элемент длины ключа KEK
			asn1::element_t length;
			// Если длину ключа KEK разобрать не удалось
			if(!fields.next(asn1::tag_t::INTEGER, length))
				// Выводим переведённый отказ разбора
				return (this->_error = ::__nts_translate__(fields.error()));
			// Число длины ключа KEK
			int64_t number = 0;
			// Если длину ключа KEK извлечь не удалось
			if(asn1::integer(length, number) != asn1::error_t::NONE)
				// Выводим отказ устройства записи
				return (this->_error = error_t::STRUCTURE);
			// Если длина ключа KEK вне пределов раздела 3 RFC 9629
			if((number < 1) || (number > 65535))
				// Выводим отказ устройства записи
				return (this->_error = error_t::STRUCTURE);
			// Запоминаем длину ключа KEK
			recipient.kekLength = static_cast <uint16_t> (number);
			// Если записано поле ukm с меткой [0]: пропускаем его
			{
				// Элемент очередного поля
				asn1::element_t peek;
				// Разборщик копии для заглядывания вперёд
				asn1::reader_t ahead = fields;
				// Если очередное поле - ukm с меткой [0]
				if(ahead.next(peek) && (peek.cls == asn1::cls_t::CONTEXT) && (peek.tag == 0))
					// Сдвигаем разборщик за поле ukm
					fields = ahead;
			}
			// Элемент записи алгоритма защиты ключа CEK
			asn1::element_t wrap;
			// Если запись алгоритма защиты ключа CEK разобрать не удалось
			if(!fields.next(asn1::tag_t::SEQUENCE, wrap))
				// Выводим переведённый отказ разбора
				return (this->_error = ::__nts_translate__(fields.error()));
			// Просмотр настроек алгоритма защиты ключа CEK
			view_t wrapSettings;
			// Если запись алгоритма защиты ключа CEK разобрать не удалось
			if((outcome = ::__nts_algorithm_identifier__(wrap, recipient.wrap, wrapSettings)) != error_t::NONE)
				// Выводим отказ разбора
				return (this->_error = outcome);
		}
		// Элемент защищённого ключа
		asn1::element_t key;
		// Если защищённый ключ разобрать не удалось
		if(!fields.next(asn1::tag_t::OCTET_STRING, key))
			// Выводим переведённый отказ разбора
			return (this->_error = ::__nts_translate__(fields.error()));
		// Запоминаем просмотр защищённого ключа
		recipient.encryptedKey = key.content;
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Запоминаем сведения о получателе
			this->_recipients.push_back(recipient);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const std::bad_alloc &) {
			// Выводим отказ памяти
			return (this->_error = error_t::MEMORY);
		}
	}
	// Элемент записи EncryptedContentInfo
	asn1::element_t encrypted;
	// Если запись EncryptedContentInfo разобрать не удалось
	if(!items.next(asn1::tag_t::SEQUENCE, encrypted) || !encrypted.constructed)
		// Выводим переведённый отказ разбора
		return (this->_error = ::__nts_translate__(items.error()));
	{
		// Элемент опознавателя вида содержимого
		asn1::element_t kind;
		// Разборщик содержимого записи EncryptedContentInfo
		asn1::reader_t content(encrypted.content);
		// Если опознаватель вида содержимого разобрать не удалось
		if(!content.next(asn1::tag_t::OBJECT, kind))
			// Выводим переведённый отказ разбора
			return (this->_error = ::__nts_translate__(content.error()));
		// Опознаватель вида содержимого
		string sort = "";
		// Если опознаватель вида содержимого разобрать не удалось
		if((outcome = ::__nts_oid_of__(kind, sort)) != error_t::NONE)
			// Выводим отказ разбора
			return (this->_error = outcome);
		// Элемент записи алгоритма шифрования содержимого
		asn1::element_t algorithm;
		// Если запись алгоритма шифрования содержимого разобрать не удалось
		if(!content.next(asn1::tag_t::SEQUENCE, algorithm))
			// Выводим переведённый отказ разбора
			return (this->_error = ::__nts_translate__(content.error()));
		// Если запись алгоритма шифрования содержимого разобрать не удалось
		if((outcome = ::__nts_algorithm_identifier__(algorithm, this->_algorithm, this->_parameters)) != error_t::NONE)
			// Выводим отказ разбора
			return (this->_error = outcome);
		// Элемент зашифрованного содержимого
		asn1::element_t inside;
		// Если зашифрованное содержимое разобрать не удалось
		if(!content.next(inside))
			// Выводим переведённый отказ разбора
			return (this->_error = ::__nts_translate__(content.error()));
		// Если зашифрованное содержимое не несёт метку [0] простого вида
		if(inside.constructed || (inside.cls != asn1::cls_t::CONTEXT) || (inside.tag != 0))
			// Выводим отказ устройства записи
			return (this->_error = error_t::STRUCTURE);
		// Запоминаем просмотр зашифрованного содержимого
		this->_content = inside.content;
		// Если после содержимого остался хвост
		if(!content.empty())
			// Выводим отказ устройства записи
			return (this->_error = error_t::STRUCTURE);
	}
	// Выводим успешность разбора записи
	return error_t::NONE;
}
/**
 * @brief Метод извлечения зашифрованного содержимого
 *
 * @return просмотр зашифрованного содержимого
 *
 */
const nts::view_t & nts::cms::Enveloped::content() const noexcept {
	// Выводим просмотр зашифрованного содержимого
	return this->_content;
}
/**
 * @brief Метод извлечения опознавателя вида содержимого
 *
 * @return опознаватель вида содержимого
 *
 */
const string & nts::cms::Enveloped::kind() const noexcept {
	// Выводим опознаватель вида содержимого
	return this->_kind;
}
/**
 * @brief Метод извлечения опознавателя шифра содержимого
 *
 * @return опознаватель шифра содержимого
 *
 */
const string & nts::cms::Enveloped::algorithm() const noexcept {
	// Выводим опознаватель шифра содержимого
	return this->_algorithm;
}
/**
 * @brief Метод извлечения записи настроек шифра содержимого
 *
 * @return просмотр записи настроек шифра содержимого
 *
 */
const nts::view_t & nts::cms::Enveloped::parameters() const noexcept {
	// Выводим просмотр настроек шифра содержимого
	return this->_parameters;
}
/**
 * @brief Метод извлечения набора сведений о получателях
 *
 * @return набор сведений о получателях
 *
 */
const vector <nts::cms::recipient_t> & nts::cms::Enveloped::recipients() const noexcept {
	// Выводим набор сведений о получателях
	return this->_recipients;
}
/**
 * @brief Конструктор класса Enveloped
 *
 */
nts::cms::Enveloped::Enveloped() noexcept :
 _error(error_t::NONE), _kind{""}, _algorithm{""} {}
/**
 * @brief Деструктор класса Enveloped
 *
 */
nts::cms::Enveloped::~Enveloped() noexcept = default;

/**
 * @brief Метод очистки разобранных сведений
 *
 */
void nts::cms::Digested::clear() noexcept {
	// Сбрасываем опознаватель алгоритма
	this->_algorithm.clear();
	// Сбрасываем просмотры
	this->_content = view_t();
	// Сбрасываем просмотр импринта
	this->_digest = view_t();
	// Сбрасываем причину отказа
	this->_error = error_t::NONE;
}
/**
 * @brief Метод извлечения причины последнего отказа
 *
 * @return причина последнего отказа
 *
 */
nts::cms::error_t nts::cms::Digested::error() const noexcept {
	// Выводим причину последнего отказа
	return this->_error;
}
/**
 * @brief Метод разбора записи ContentInfo вида id-digestedData
 *
 * @param data просмотр разбираемой записи
 * @return     причина отказа либо error_t::NONE
 *
 */
nts::cms::error_t nts::cms::Digested::parse(const view_t & data) noexcept {
	// Очищаем разобранные сведения
	this->clear();
	// Если запись не установлена
	if(data.size == 0){
		// Запоминаем причину отказа
		this->_error = error_t::EMPTY;
		// Выводим причину отказа
		return this->_error;
	}
	// Просмотр содержимого записи
	view_t body;
	// Опознаватель вида содержимого
	string kind = "";
	// Если запись ContentInfo разобрать не удалось
	if(::__nts_content_info__(data, kind, body) != error_t::NONE){
		// Запоминаем причину отказа
		this->_error = error_t::STRUCTURE;
		// Выводим причину отказа
		return this->_error;
	}
	// Если вид содержимого не id-digestedData
	if(kind != OID_DIGESTED){
		// Запоминаем причину отказа
		this->_error = error_t::STRUCTURE;
		// Выводим причину отказа
		return this->_error;
	}
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Элемент записи DigestedData
		asn1::element_t digested;
		// Разборщик записи DigestedData
		asn1::reader_t reader(body);
		// Если запись разобрать не удалось
		if(!reader.next(asn1::tag_t::SEQUENCE, digested) || !digested.constructed){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(reader.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент издания
		asn1::element_t version;
		// Разборщик содержимого записи
		asn1::reader_t items(digested.content);
		// Если издание разобрать не удалось
		if(!items.next(asn1::tag_t::INTEGER, version)){
			// Запоминаем причину отказа
			this->_error = __nts_translate__(items.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент записи алгоритма хеша
		asn1::element_t algorithm;
		// Если запись алгоритма разобрать не удалось
		if(!items.next(asn1::tag_t::SEQUENCE, algorithm)){
			// Запоминаем причину отказа
			this->_error = __nts_translate__(items.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Просмотр настроек алгоритма
		view_t params;
		// Итог разбора записи алгоритма
		const error_t outcome = ::__nts_algorithm_identifier__(algorithm, this->_algorithm, params);
		// Если запись алгоритма разобрать не удалось
		if(outcome != error_t::NONE){
			// Запоминаем причину отказа
			this->_error = outcome;
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент записи EncapsulatedContentInfo
		asn1::element_t encap;
		// Если запись разобрать не удалось
		if(!items.next(asn1::tag_t::SEQUENCE, encap) || !encap.constructed){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(items.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент опознавателя вида содержимого
		asn1::element_t contentType;
		// Разборщик содержимого EncapsulatedContentInfo
		asn1::reader_t fields(encap.content);
		// Если опознаватель разобрать не удалось
		if(!fields.next(asn1::tag_t::OBJECT, contentType)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(fields.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент содержимого [0]
		asn1::element_t content;
		// Если содержимое разобрать не удалось
		if(!fields.next(content) || (content.cls != asn1::cls_t::CONTEXT) || (content.tag != 0)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(fields.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент строки байтов содержимого
		asn1::element_t octets;
		// Разборщик содержимого [0]
		asn1::reader_t inner(content.content);
		// Если строку байтов разобрать не удалось
		if(!inner.next(asn1::tag_t::OCTET_STRING, octets)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(inner.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент хеша
		asn1::element_t digest;
		// Запоминаем содержимое
		this->_content = octets.content;
		// Если хеш разобрать не удалось
		if(!items.next(asn1::tag_t::OCTET_STRING, digest)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(items.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Запоминаем хеш
		this->_digest = digest.content;
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Запоминаем причину отказа
		this->_error = error_t::MEMORY;
		// Выводим причину отказа
		return this->_error;
	}
	// Запоминаем успешность разбора
	this->_error = error_t::NONE;
	// Выводим успешность разбора
	return this->_error;
}
/**
 * @brief Метод извлечения опознавателя алгоритма хеша
 *
 * @return опознаватель алгоритма хеша
 *
 */
const std::string & nts::cms::Digested::algorithm() const noexcept {
	// Выводим опознаватель алгоритма хеша
	return this->_algorithm;
}
/**
 * @brief Метод извлечения хеша содержимого
 *
 * @return просмотр содержимого хеша
 *
 */
const nts::view_t & nts::cms::Digested::digest() const noexcept {
	// Выводим просмотр хеша
	return this->_digest;
}
/**
 * @brief Метод извлечения содержимого
 *
 * @return просмотр содержимого
 *
 */
const nts::view_t & nts::cms::Digested::content() const noexcept {
	// Выводим просмотр содержимого
	return this->_content;
}
/**
 * @brief Конструктор класса Digested
 *
 */
nts::cms::Digested::Digested() noexcept :
 _error(error_t::NONE), _algorithm{""} {}
/**
 * @brief Деструктор класса Digested
 *
 */
nts::cms::Digested::~Digested() noexcept = default;

/**
 * @brief Метод очистки разобранных сведений
 *
 */
void nts::cms::Encrypted::clear() noexcept {
	// Сбрасываем причину отказа
	this->_error = error_t::NONE;
	// Сбрасываем опознаватель алгоритма
	this->_algorithm.clear();
	// Сбрасываем просмотр содержимого
	this->_content = view_t();
	// Сбрасываем просмотры
	this->_parameters = view_t();
}
/**
 * @brief Метод извлечения причины последнего отказа
 *
 * @return причина последнего отказа
 *
 */
nts::cms::error_t nts::cms::Encrypted::error() const noexcept {
	// Выводим причину последнего отказа
	return this->_error;
}
/**
 * @brief Метод разбора записи ContentInfo вида id-encryptedData
 *
 * @param data просмотр разбираемой записи
 * @return     причина отказа либо error_t::NONE
 *
 */
nts::cms::error_t nts::cms::Encrypted::parse(const view_t & data) noexcept {
	// Очищаем разобранные сведения
	this->clear();
	// Если запись не установлена
	if(data.size == 0){
		// Запоминаем причину отказа
		this->_error = error_t::EMPTY;
		// Выводим причину отказа
		return this->_error;
	}
	// Просмотр содержимого записи
	view_t body;
	// Опознаватель вида содержимого
	string kind = "";
	// Если запись ContentInfo разобрать не удалось
	if(::__nts_content_info__(data, kind, body) != error_t::NONE){
		// Запоминаем причину отказа
		this->_error = error_t::STRUCTURE;
		// Выводим причину отказа
		return this->_error;
	}
	// Если вид содержимого не id-encryptedData
	if(kind != OID_ENCRYPTED){
		// Запоминаем причину отказа
		this->_error = error_t::STRUCTURE;
		// Выводим причину отказа
		return this->_error;
	}
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Разборщик записи EncryptedData
		asn1::reader_t reader(body);
		// Элемент записи EncryptedData
		asn1::element_t encrypted;
		// Если запись разобрать не удалось
		if(!reader.next(asn1::tag_t::SEQUENCE, encrypted) || !encrypted.constructed){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(reader.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент издания
		asn1::element_t version;
		// Разборщик содержимого записи
		asn1::reader_t items(encrypted.content);
		// Если издание разобрать не удалось
		if(!items.next(asn1::tag_t::INTEGER, version)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(items.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент записи EncryptedContentInfo
		asn1::element_t encap;
		// Если запись разобрать не удалось
		if(!items.next(asn1::tag_t::SEQUENCE, encap) || !encap.constructed){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(items.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент опознавателя вида содержимого
		asn1::element_t contentType;
		// Разборщик содержимого EncryptedContentInfo
		asn1::reader_t fields(encap.content);
		// Если опознаватель разобрать не удалось
		if(!fields.next(asn1::tag_t::OBJECT, contentType)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(fields.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент записи алгоритма шифрования
		asn1::element_t algorithm;
		// Если запись алгоритма разобрать не удалось
		if(!fields.next(asn1::tag_t::SEQUENCE, algorithm)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(fields.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Итог разбора записи алгоритма
		const error_t outcome = ::__nts_algorithm_identifier__(algorithm, this->_algorithm, this->_parameters);
		// Если запись алгоритма разобрать не удалось
		if(outcome != error_t::NONE){
			// Запоминаем причину отказа
			this->_error = outcome;
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент зашифрованного содержимого [0]
		asn1::element_t content;
		// Если содержимое разобрать не удалось
		if(!fields.next(content) || (content.cls != asn1::cls_t::CONTEXT) || (content.tag != 0)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(fields.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Запоминаем зашифрованное содержимое
		this->_content = content.content;
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Запоминаем причину отказа
		this->_error = error_t::MEMORY;
		// Выводим причину отказа
		return this->_error;
	}
	// Запоминаем успешность разбора
	this->_error = error_t::NONE;
	// Выводим успешность разбора
	return this->_error;
}
/**
 * @brief Метод извлечения опознавателя алгоритма шифрования
 *
 * @return опознаватель алгоритма шифрования содержимого
 *
 */
const std::string & nts::cms::Encrypted::algorithm() const noexcept {
	// Выводим опознаватель алгоритма шифрования
	return this->_algorithm;
}
/**
 * @brief Метод извлечения зашифрованного содержимого
 *
 * @return просмотр зашифрованного содержимого
 *
 */
const nts::view_t & nts::cms::Encrypted::content() const noexcept {
	// Выводим просмотр зашифрованного содержимого
	return this->_content;
}
/**
 * @brief Метод извлечения настроек алгоритма шифрования
 *
 * @return просмотр записи настроек алгоритма (вектор инициализации)
 *
 */
const nts::view_t & nts::cms::Encrypted::parameters() const noexcept {
	// Выводим просмотр записи настроек
	return this->_parameters;
}
/**
 * @brief Конструктор класса Encrypted
 *
 */
nts::cms::Encrypted::Encrypted() noexcept :
 _error(error_t::NONE), _algorithm{""} {}
/**
 * @brief Деструктор класса Encrypted
 *
 */
nts::cms::Encrypted::~Encrypted() noexcept = default;

/**
 * @brief Метод очистки разобранных сведений
 *
 */
void nts::cms::Authenticated::clear() noexcept {
	// Сбрасываем опознаватель алгоритма
	this->_algorithm.clear();
	// Сбрасываем просмотр имитовставки
	this->_mac = view_t();
	// Сбрасываем просмотры
	this->_content = view_t();
	// Сбрасываем причину отказа
	this->_error = error_t::NONE;
}
/**
 * @brief Метод извлечения причины последнего отказа
 *
 * @return причина последнего отказа
 *
 */
nts::cms::error_t nts::cms::Authenticated::error() const noexcept {
	// Выводим причину последнего отказа
	return this->_error;
}
/**
 * @brief Метод разбора записи ContentInfo вида id-authenticatedData
 *
 * @param data просмотр разбираемой записи
 * @return     причина отказа либо error_t::NONE
 *
 */
nts::cms::error_t nts::cms::Authenticated::parse(const view_t & data) noexcept {
	// Очищаем разобранные сведения
	this->clear();
	// Если запись не установлена
	if(data.size == 0){
		// Запоминаем причину отказа
		this->_error = error_t::EMPTY;
		// Выводим причину отказа
		return this->_error;
	}
	// Просмотр содержимого записи
	view_t body;
	// Опознаватель вида содержимого
	string kind = "";
	// Если запись ContentInfo разобрать не удалось
	if(::__nts_content_info__(data, kind, body) != error_t::NONE){
		// Запоминаем причину отказа
		this->_error = error_t::STRUCTURE;
		// Выводим причину отказа
		return this->_error;
	}
	// Если вид содержимого не id-authenticatedData
	if(kind != OID_AUTHENTICATED){
		// Запоминаем причину отказа
		this->_error = error_t::STRUCTURE;
		// Выводим причину отказа
		return this->_error;
	}
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Разборщик записи AuthenticatedData
		asn1::reader_t reader(body);
		// Элемент записи AuthenticatedData
		asn1::element_t authenticated;
		// Если запись разобрать не удалось
		if(!reader.next(asn1::tag_t::SEQUENCE, authenticated) || !authenticated.constructed){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(reader.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент издания
		asn1::element_t version;
		// Разборщик содержимого записи
		asn1::reader_t items(authenticated.content);
		// Если издание разобрать не удалось
		if(!items.next(asn1::tag_t::INTEGER, version)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(items.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент очередного поля
		asn1::element_t field;
		// Если поле разобрать не удалось
		if(!items.next(field)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(items.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Если первое поле - originatorInfo [0]: пропускаем
		if((field.cls == asn1::cls_t::CONTEXT) && (field.tag == 0)){
			// Если поле recipientInfos разобрать не удалось
			if(!items.next(field)){
				// Запоминаем причину отказа
				this->_error = ::__nts_translate__(items.error());
				// Выводим причину отказа
				return this->_error;
			}
		}
		// Если поле recipientInfos не набор
		if((field.cls != asn1::cls_t::UNIVERSAL) || (field.tag != static_cast <uint32_t> (asn1::tag_t::SET))){
			// Запоминаем причину отказа
			this->_error = error_t::STRUCTURE;
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент записи алгоритма имитовставки
		asn1::element_t macAlgorithm;
		// Если запись алгоритма разобрать не удалось
		if(!items.next(asn1::tag_t::SEQUENCE, macAlgorithm)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(items.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Просмотр настроек алгоритма имитовставки
		view_t params;
		// Итог разбора записи алгоритма
		const error_t outcome = ::__nts_algorithm_identifier__(macAlgorithm, this->_algorithm, params);
		// Если запись алгоритма разобрать не удалось
		if(outcome != error_t::NONE){
			// Запоминаем причину отказа
			this->_error = outcome;
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент очередного поля
		asn1::element_t next;
		// Если поле разобрать не удалось
		if(!items.next(next)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(items.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Если поле - digestAlgorithm [1]: пропускаем
		if((next.cls == asn1::cls_t::CONTEXT) && (next.tag == 1)){
			// Если поле encapContentInfo разобрать не удалось
			if(!items.next(next)){
				// Запоминаем причину отказа
				this->_error = ::__nts_translate__(items.error());
				// Выводим причину отказа
				return this->_error;
			}
		}
		// Если поле encapContentInfo не набор
		if((next.cls != asn1::cls_t::UNIVERSAL) || (next.tag != static_cast <uint32_t> (asn1::tag_t::SEQUENCE))){
			// Запоминаем причину отказа
			this->_error = error_t::STRUCTURE;
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент опознавателя вида содержимого
		asn1::element_t contentType;
		// Разборщик содержимого EncapsulatedContentInfo
		asn1::reader_t fields(next.content);
		// Если опознаватель разобрать не удалось
		if(!fields.next(asn1::tag_t::OBJECT, contentType)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(fields.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент содержимого [0]
		asn1::element_t content;
		// Если содержимое разобрать не удалось
		if(!fields.next(content) || (content.cls != asn1::cls_t::CONTEXT) || (content.tag != 0)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(fields.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент строки байтов содержимого
		asn1::element_t octets;
		// Разборщик содержимого [0]
		asn1::reader_t inner(content.content);
		// Если строку байтов разобрать не удалось
		if(!inner.next(asn1::tag_t::OCTET_STRING, octets)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(inner.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Элемент очередного поля: authAttrs [2] либо mac
		asn1::element_t mac;
		// Запоминаем содержимое
		this->_content = octets.content;
		// Если поле разобрать не удалось
		if(!items.next(mac)){
			// Запоминаем причину отказа
			this->_error = ::__nts_translate__(items.error());
			// Выводим причину отказа
			return this->_error;
		}
		// Если поле - authAttrs [2]: пропускаем, следующее - mac
		if((mac.cls == asn1::cls_t::CONTEXT) && (mac.tag == 2)){
			// Если поле mac разобрать не удалось
			if(!items.next(mac)){
				// Запоминаем причину отказа
				this->_error = ::__nts_translate__(items.error());
				// Выводим причину отказа
				return this->_error;
			}
		}
		// Если поле mac не строка байтов
		if((mac.cls != asn1::cls_t::UNIVERSAL) || (mac.tag != static_cast <uint32_t> (asn1::tag_t::OCTET_STRING))){
			// Запоминаем причину отказа
			this->_error = error_t::STRUCTURE;
			// Выводим причину отказа
			return this->_error;
		}
		// Запоминаем имитовставку
		this->_mac = mac.content;
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Запоминаем причину отказа
		this->_error = error_t::MEMORY;
		// Выводим причину отказа
		return this->_error;
	}
	// Запоминаем успешность разбора
	this->_error = error_t::NONE;
	// Выводим успешность разбора
	return this->_error;
}
/**
 * @brief Метод извлечения опознавателя алгоритма имитовставки
 *
 * @return опознаватель алгоритма имитовставки
 *
 */
const std::string & nts::cms::Authenticated::algorithm() const noexcept {
	// Выводим опознаватель алгоритма имитовставки
	return this->_algorithm;
}
/**
 * @brief Метод извлечения имитовставки
 *
 * @return просмотр содержимого имитовставки
 *
 */
const nts::view_t & nts::cms::Authenticated::mac() const noexcept {
	// Выводим просмотр имитовставки
	return this->_mac;
}
/**
 * @brief Метод извлечения содержимого
 *
 * @return просмотр содержимого
 *
 */
const nts::view_t & nts::cms::Authenticated::content() const noexcept {
	// Выводим просмотр содержимого
	return this->_content;
}
/**
 * @brief Конструктор класса Authenticated
 *
 */
nts::cms::Authenticated::Authenticated() noexcept :
 _error(error_t::NONE), _algorithm{""} {}
/**
 * @brief Деструктор класса Authenticated
 *
 */
nts::cms::Authenticated::~Authenticated() noexcept = default;

/**
 * @brief Функция определения вида записи ContentInfo
 *
 * @param data просмотр разбираемой записи
 * @return     вид содержимого записи, content_t::NONE у записи иного вида
 *
 */
nts::cms::content_t nts::cms::content(const view_t & data) noexcept {
	// Просмотр содержимого записи
	view_t body;
	// Опознаватель вида содержимого и просмотр содержимого
	string kind = "";
	// Если запись ContentInfo разобрать не удалось
	if(::__nts_content_info__(data, kind, body) != error_t::NONE)
		// Выводим отсутствие вида
		return content_t::NONE;
	// Если опознаватель — id-data: вид содержимого data
	if(kind == OID_DATA)
		// Выводим вид содержимого записи: data
		return content_t::DATA;
	// Если опознаватель — id-signedData: вид содержимого signedData
	if(kind == OID_SIGNED)
		// Выводим вид содержимого записи: signedData
		return content_t::SIGNED;
	// Если опознаватель — id-envelopedData: вид содержимого envelopedData
	if(kind == OID_ENVELOPED)
		// Выводим вид содержимого записи: envelopedData
		return content_t::ENVELOPED;
	// Если опознаватель — id-digestedData: вид содержимого digestedData
	if(kind == OID_DIGESTED)
		// Выводим вид содержимого записи: digestedData
		return content_t::DIGESTED;
	// Если опознаватель — id-encryptedData: вид содержимого encryptedData
	if(kind == OID_ENCRYPTED)
		// Выводим вид содержимого записи: encryptedData
		return content_t::ENCRYPTED;
	// Если опознаватель — id-authenticatedData: вид содержимого authenticatedData
	if(kind == OID_AUTHENTICATED)
		// Выводим вид содержимого записи: authenticatedData
		return content_t::AUTHENTICATED;
	// Выводим отсутствие вида
	return content_t::NONE;
}
/**
 * @brief Функция проверки записи DigestedData
 *
 * @param digested разобранная запись
 * @return         причина отказа либо error_t::NONE
 *
 */
nts::cms::error_t nts::cms::digestVerify(const digested_t & digested) noexcept {
	// Если запись не разобрана
	if(digested.algorithm().empty() || (digested.content().size == 0))
		// Выводим отказ пустой записи
		return error_t::EMPTY;
	// Алгоритм хеша
	const digest::hash_t hash = ::__nts_hash_of__(digested.algorithm());
	// Если алгоритм хеша неизвестен
	if(hash == digest::hash_t::NONE)
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Место, в которое помещается хеш содержимого
	uint8_t computed[64];
	// Если хеш содержимого выработать не удалось
	if(!digest::hash(hash, digested.content(), computed, sizeof(computed)))
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Длина хеша
	const size_t width = digest::length(hash);
	// Если длина хеша записи не та
	if(digested.digest().size != width)
		// Выводим отказ подписи
		return error_t::SIGNATURE;
	// Сверяем хеш с записанным в постоянном времени
	uint8_t difference = 0;
	/**
	 * Перебираем байты хеша
	 */
	for(size_t i = 0; i < width; i++)
		// Накапливаем различие
		difference |= (computed[i] ^ static_cast <const uint8_t *> (digested.digest().data)[i]);
	// Выводим итог сверки
	return ((difference == 0) ? error_t::NONE : error_t::SIGNATURE);
}
/**
 * @brief Функция проверки записи AuthenticatedData
 *
 * @param authenticated разобранная запись
 * @param key           ключ имитовставки
 * @return              причина отказа либо error_t::NONE
 *
 */
nts::cms::error_t nts::cms::authenticateVerify(const authenticated_t & authenticated, const view_t & key) noexcept {
	// Если запись не разобрана либо ключ не установлен
	if(authenticated.algorithm().empty() || (authenticated.content().size == 0) || (key.size == 0))
		// Выводим отказ пустой записи
		return error_t::EMPTY;
	// Алгоритм хеша имитовставки
	const digest::hash_t hash = ::__nts_hmac_of__(authenticated.algorithm());
	// Если алгоритм имитовставки неизвестен
	if(hash == digest::hash_t::NONE)
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Место, в которое помещается имитовставка
	uint8_t mac[64];
	// Длина имитовставки
	const size_t width = digest::length(hash);
	// Если имитовставку выработать не удалось
	if(!digest::hmac(hash, key, authenticated.content(), mac, width))
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Если длина имитовставки записи не та
	if(authenticated.mac().size != width)
		// Выводим отказ подписи
		return error_t::SIGNATURE;
	// Сверяем имитовставку с записанной в постоянном времени
	uint8_t difference = 0;
	/**
	 * Перебираем байты имитовставки
	 */
	for(size_t i = 0; i < width; i++)
		// Накапливаем различие
		difference |= (mac[i] ^ static_cast <const uint8_t *> (authenticated.mac().data)[i]);
	// Выводим итог сверки
	return ((difference == 0) ? error_t::NONE : error_t::SIGNATURE);
}
/**
 * @brief Функция сборки вырожденной записи цепочки сертификатов («.p7b»)
 *
 * @param certificates набор записей сертификатов
 * @param result       место, в которое помещается запись ContentInfo
 * @return             отказ сборки
 *
 */
nts::cms::error_t nts::cms::certificates(const vector <view_t> & certificates, vector <uint8_t> & result) noexcept {
	// Если набор сертификатов пуст
	if(certificates.empty())
		// Выводим отказ пустых данных
		return error_t::EMPTY;
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Записчик записи SignedData
		asn1::writer_t signedData;
		// Открываем запись SignedData
		if(!signedData.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем издание записи: у сертификатов издание 3
		if(!signedData.integer(3))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем пустой набор алгоритмов хеша
		if(!signedData.open(asn1::tag_t::SET) || !signedData.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Открываем запись EncapsulatedContentInfo
		if(!signedData.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем вид содержимого id-data без содержимого
		if(!signedData.oid(OID_DATA))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем запись EncapsulatedContentInfo
		if(!signedData.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Открываем набор сертификатов меткой [0]
		if(!signedData.open(asn1::cls_t::CONTEXT, 0))
			// Выводим отказ сборки
			return error_t::MEMORY;
		/**
		 * Переносим записи сертификатов
		 */
		for(size_t i = 0; i < certificates.size(); i++){
			// Разборщик записи сертификата
			asn1::reader_t certificate(certificates[i]);
			// Элемент записи сертификата
			asn1::element_t element;
			// Если запись сертификата разобрать не удалось
			if(!certificate.next(element))
				// Выводим отказ устройства записи
				return error_t::STRUCTURE;
			// Переносим запись сертификата как готовый элемент
			if(!signedData.element(element.cls, element.constructed, element.tag, element.content))
				// Выводим отказ сборки
				return error_t::MEMORY;
		}
		// Закрываем набор сертификатов
		if(!signedData.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем пустой набор подписывающих
		if(!signedData.open(asn1::tag_t::SET) || !signedData.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем запись SignedData
		if(!signedData.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записчик обёртки ContentInfo
		asn1::writer_t wrapper;
		// Открываем запись ContentInfo
		if(!wrapper.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем вид содержимого id-signedData
		if(!wrapper.oid(OID_SIGNED))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Открываем содержимое записи меткой [0]
		if(!wrapper.open(asn1::cls_t::CONTEXT, 0))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Просмотр записи SignedData
		const view_t record = signedData.data();
		// Переносим запись SignedData как готовый элемент
		if(!__nts_embed__(wrapper, record))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем содержимое и запись ContentInfo
		if(!wrapper.close() || !wrapper.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Просмотр собранной записи
		const view_t data = wrapper.data();
		// Переносим запись в итог
		result.assign(data.data, data.data + data.size);
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Выводим отказ памяти
		return error_t::MEMORY;
	}
	// Выводим успешность сборки
	return error_t::NONE;
}
/**
 * @brief Функция сборки записи EncryptedData
 *
 * @param content шифруемое содержимое
 * @param key     ключ шифрования содержимого (16/24/32 байта AES)
 * @param result  место, в которое помещается запись ContentInfo
 * @return        причина отказа либо error_t::NONE
 *
 */
nts::cms::error_t nts::cms::encrypt(const view_t & content, const view_t & key, vector <uint8_t> & result) noexcept {
	// Если содержимое либо ключ не установлены
	if((content.size == 0) || (key.size == 0))
		// Выводим отказ пустой записи
		return error_t::EMPTY;
	// Опознаватель алгоритма шифрования по длине ключа
	const char * algorithm = nullptr;
	/**
	 * Определяем опознаватель алгоритма шифрования по длине ключа
	 */
	switch(key.size){
		// AES-128
		case 16: algorithm = OID_AES128_CBC; break;
		// AES-192
		case 24: algorithm = OID_AES192_CBC; break;
		// AES-256
		case 32: algorithm = OID_AES256_CBC; break;
		// Ключ чужой длины
		default:
			// Выводим отказ ключа
			return error_t::KEY;
	}
	// Место, в которое помещается синхропосылка
	uint8_t initVector[BLOCK];
	// Если синхропосылку выработать не удалось
	if(!entropy::bytes(initVector, sizeof(initVector)))
		// Выводим отказ случайности
		return error_t::RANDOM;
	// Место, в которое помещается шифротекст
	vector <uint8_t> encrypted;
	// Итог зашифрования содержимого
	const error_t outcome = ::__nts_encrypt_content__(content, key, view_t(initVector, sizeof(initVector)), encrypted);
	// Если содержимое зашифровать не удалось
	if(outcome != error_t::NONE){
		// Затираем синхропосылку
		nts::sys::wipe(initVector, sizeof(initVector));
		// Выводим отказ зашифрования
		return outcome;
	}
	// Записчик записи EncryptedData
	asn1::writer_t record;
	// Открываем запись EncryptedData
	if(!record.open(asn1::tag_t::SEQUENCE)){
		// Затираем синхропосылку
		nts::sys::wipe(initVector, sizeof(initVector));
		// Выводим отказ сборки
		return error_t::MEMORY;
	}
	// Записываем издание 0 (unprotectedAttrs нет)
	if(!record.integer(0)){
		// Затираем синхропосылку
		nts::sys::wipe(initVector, sizeof(initVector));
		// Выводим отказ сборки
		return error_t::MEMORY;
	}
	// Записываем EncryptedContentInfo
	{
		// Открываем запись EncryptedContentInfo
		if(!record.open(asn1::tag_t::SEQUENCE)){
			// Затираем синхропосылку
			nts::sys::wipe(initVector, sizeof(initVector));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записываем опознаватель вида id-data
		if(!record.oid(OID_DATA)){
			// Затираем синхропосылку
			nts::sys::wipe(initVector, sizeof(initVector));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записываем алгоритм шифрования с синхропосылкой
		{
			// Открываем запись алгоритма
			if(!record.open(asn1::tag_t::SEQUENCE)){
				// Затираем синхропосылку
				nts::sys::wipe(initVector, sizeof(initVector));
				// Выводим отказ сборки
				return error_t::MEMORY;
			}
			// Записываем опознаватель алгоритма
			if(!record.oid(algorithm)){
				// Затираем синхропосылку
				nts::sys::wipe(initVector, sizeof(initVector));
				// Выводим отказ сборки
				return error_t::MEMORY;
			}
			// Записываем синхропосылку
			if(!record.octets(view_t(initVector, sizeof(initVector)))){
				// Затираем синхропосылку
				nts::sys::wipe(initVector, sizeof(initVector));
				// Выводим отказ сборки
				return error_t::MEMORY;
			}
			// Закрываем запись алгоритма
			if(!record.close()){
				// Затираем синхропосылку
				nts::sys::wipe(initVector, sizeof(initVector));
				// Выводим отказ сборки
				return error_t::MEMORY;
			}
		}
		// Записываем зашифрованное содержимое под неявной меткой [0] примитивной формы
		if(!record.element(asn1::cls_t::CONTEXT, false, 0, view_t(encrypted.data(), encrypted.size()))){
			// Затираем синхропосылку
			nts::sys::wipe(initVector, sizeof(initVector));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Закрываем запись EncryptedContentInfo
		if(!record.close()){
			// Затираем синхропосылку
			nts::sys::wipe(initVector, sizeof(initVector));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
	}
	// Закрываем запись EncryptedData
	if(!record.close()){
		// Затираем синхропосылку
		nts::sys::wipe(initVector, sizeof(initVector));
		// Выводим отказ сборки
		return error_t::MEMORY;
	}
	// Записчик записи ContentInfo
	asn1::writer_t wrapper;
	// Открываем запись ContentInfo
	if(!wrapper.open(asn1::tag_t::SEQUENCE)){
		// Затираем синхропосылку
		nts::sys::wipe(initVector, sizeof(initVector));
		// Выводим отказ сборки
		return error_t::MEMORY;
	}
	// Записываем опознаватель вида id-encryptedData
	if(!wrapper.oid(OID_ENCRYPTED)){
		// Затираем синхропосылку
		nts::sys::wipe(initVector, sizeof(initVector));
		// Выводим отказ сборки
		return error_t::MEMORY;
	}
	// Записываем содержимое под явной меткой [0]
	{
		// Открываем явную метку [0]
		if(!wrapper.open(asn1::cls_t::CONTEXT, 0)){
			// Затираем синхропосылку
			nts::sys::wipe(initVector, sizeof(initVector));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Переносим запись EncryptedData
		if(!::__nts_embed__(wrapper, record.data())){
			// Затираем синхропосылку
			nts::sys::wipe(initVector, sizeof(initVector));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Закрываем явную метку [0]
		if(!wrapper.close()){
			// Затираем синхропосылку
			nts::sys::wipe(initVector, sizeof(initVector));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
	}
	// Закрываем запись ContentInfo
	if(!wrapper.close()){
		// Затираем синхропосылку
		nts::sys::wipe(initVector, sizeof(initVector));
		// Выводим отказ сборки
		return error_t::MEMORY;
	}
	// Затираем синхропосылку
	nts::sys::wipe(initVector, sizeof(initVector));
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Переносим запись ContentInfo в итог
		result.assign(wrapper.data().data, wrapper.data().data + wrapper.data().size);
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Выводим отказ памяти
		return error_t::MEMORY;
	}
	// Выводим успешность сборки
	return error_t::NONE;
}
/**
 * @brief Функция расшифрования записи EncryptedData
 *
 * @param encrypted разобранная запись
 * @param key       ключ шифрования содержимого
 * @param result    место, в которое помещается расшифрованное содержимое
 * @return          причина отказа либо error_t::NONE
 *
 */
nts::cms::error_t nts::cms::decrypt(const encrypted_t & encrypted, const view_t & key, vector <uint8_t> & result) noexcept {
	// Если запись не разобрана либо ключ не установлен
	if(encrypted.algorithm().empty() || (encrypted.content().size == 0) || (key.size == 0))
		// Выводим отказ пустой записи
		return error_t::EMPTY;
	// Опознаватель алгоритма шифрования по длине ключа
	const char * algorithm = nullptr;
	/**
	 * Определяем опознаватель алгоритма шифрования по длине ключа
	 */
	switch(key.size){
		// AES-128
		case 16: algorithm = OID_AES128_CBC; break;
		// AES-192
		case 24: algorithm = OID_AES192_CBC; break;
		// AES-256
		case 32: algorithm = OID_AES256_CBC; break;
		// Ключ чужой длины
		default:
			// Выводим отказ ключа
			return error_t::KEY;
	}
	// Если алгоритм записи не отвечает ключу
	if(encrypted.algorithm() != algorithm)
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Элемент записи синхропосылки
	asn1::element_t initVector;
	// Разборщик записи настроек алгоритма (синхропосылка)
	asn1::reader_t reader(encrypted.parameters());
	// Если запись синхропосылки разобрать не удалось
	if(!reader.next(asn1::tag_t::OCTET_STRING, initVector))
		// Выводим переведённый отказ разбора
		return ::__nts_translate__(reader.error());
	// Если длина синхропосылки не та
	if(initVector.content.size != BLOCK)
		// Выводим отказ устройства записи
		return error_t::STRUCTURE;
	// Расшифровываем содержимое
	return ::__nts_decrypt_content__(encrypted.content(), key, initVector.content, result);
}
/**
 * @brief Функция сборки записи DigestedData
 *
 * @param content хешируемое содержимое
 * @param hash    алгоритм хеша
 * @param result  место, в которое помещается запись ContentInfo
 * @return        причина отказа либо error_t::NONE
 *
 */
nts::cms::error_t nts::cms::digest(const view_t & content, const digest::hash_t hash, vector <uint8_t> & result) noexcept {
	// Опознаватель алгоритма хеша
	const char * algorithm = ::__nts_oid_of__(hash);
	// Если алгоритм хеша неизвестен
	if(algorithm == nullptr)
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Место, в которое помещается хеш содержимого
	uint8_t computed[64];
	// Если хеш содержимого выработать не удалось
	if(!digest::hash(hash, content, computed, sizeof(computed)))
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Записчик записи DigestedData
	asn1::writer_t digested;
	// Открываем запись DigestedData
	if(!digested.open(asn1::tag_t::SEQUENCE))
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Записываем издание 0 (содержимое id-data)
	if(!digested.integer(0))
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Записываем алгоритм хеша с пустыми настройками
	if(!::__nts_write_algorithm__(digested, algorithm, true))
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Записываем EncapsulatedContentInfo
	{
		// Открываем запись EncapsulatedContentInfo
		if(!digested.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем опознаватель вида id-data
		if(!digested.oid(OID_DATA))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем содержимое под явной меткой [0]
		{
			// Записчик записи строки байтов
			asn1::writer_t octets;
			// Записываем содержимое строкой байтов
			if(!octets.octets(content))
				// Выводим отказ сборки
				return error_t::MEMORY;
			// Открываем явную метку [0]
			if(!digested.open(asn1::cls_t::CONTEXT, 0))
				// Выводим отказ сборки
				return error_t::MEMORY;
			// Переносим запись строки байтов
			if(!::__nts_embed__(digested, octets.data()))
				// Выводим отказ сборки
				return error_t::MEMORY;
			// Закрываем явную метку [0]
			if(!digested.close())
				// Выводим отказ сборки
				return error_t::MEMORY;
		}
		// Закрываем запись EncapsulatedContentInfo
		if(!digested.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
	}
	// Записываем хеш содержимого
	if(!digested.octets(view_t(computed, digest::length(hash))))
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Закрываем запись DigestedData
	if(!digested.close())
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Записчик записи ContentInfo
	asn1::writer_t wrapper;
	// Открываем запись ContentInfo
	if(!wrapper.open(asn1::tag_t::SEQUENCE))
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Записываем опознаватель вида id-digestedData
	if(!wrapper.oid(OID_DIGESTED))
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Записываем содержимое под явной меткой [0]
	{
		// Открываем явную метку [0]
		if(!wrapper.open(asn1::cls_t::CONTEXT, 0))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Переносим запись DigestedData
		if(!::__nts_embed__(wrapper, digested.data()))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем явную метку [0]
		if(!wrapper.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
	}
	// Закрываем запись ContentInfo
	if(!wrapper.close())
		// Выводим отказ сборки
		return error_t::MEMORY;
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Переносим запись ContentInfo в итог
		result.assign(wrapper.data().data, wrapper.data().data + wrapper.data().size);
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Выводим отказ памяти
		return error_t::MEMORY;
	}
	// Выводим успешность сборки
	return error_t::NONE;
}
/**
 * @brief Функция расшифрования зашифрованного сообщения ключом RSA
 *
 * @param enveloped разобранное зашифрованное сообщение
 * @param key       секретный ключ RSA получателя
 * @param result    место, в которое помещается расшифрованное содержимое
 * @return          отказ расшифрования
 *
 */
nts::cms::error_t nts::cms::unenvelop(const enveloped_t & enveloped, const keys::key_t & key, vector <uint8_t> & result) noexcept {
	// Если ключ не RSA либо без секретной части
	if((key.kind != keys::kind_t::RSA) || !key.secret())
		// Выводим отказ ключа
		return error_t::KEY;
	// Если шифр содержимого не AES-CBC
	size_t bits = 0;
	// Если шифр содержимого — AES-128-CBC
	if(enveloped.algorithm() == OID_AES128_CBC)
		// Задаём длину ключа AES-128
		bits = 128;
	// Если шифр содержимого — AES-192-CBC
	else if(enveloped.algorithm() == OID_AES192_CBC)
		// Задаём длину ключа AES-192
		bits = 192;
	// Если шифр содержимого — AES-256-CBC
	else if(enveloped.algorithm() == OID_AES256_CBC)
		// Задаём длину ключа AES-256
		bits = 256;
	// Если шифр содержимого неизвестен
	if(bits == 0)
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Синхропосылка из настроек шифра содержимого
	view_t initVector;
	{
		// Разборщик записи настроек
		asn1::reader_t settings(enveloped.parameters());
		// Элемент синхропосылки
		asn1::element_t element;
		// Если синхропосылку разобрать не удалось
		if(!settings.next(asn1::tag_t::OCTET_STRING, element))
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Запоминаем синхропосылку
		initVector = element.content;
	}
	// Если синхропосылка негодна
	if(initVector.size != BLOCK)
		// Выводим отказ устройства записи
		return error_t::STRUCTURE;
	// Разыскиваем сведения KeyTrans
	const recipient_t * recipient = nullptr;
	/**
	 * Проходим по набору получателей
	 */
	for(size_t i = 0; i < enveloped.recipients().size(); i++){
		// Если сведения вида RSA
		if(enveloped.recipients()[i].kind == recipient_t::kind_t::RSA){
			// Запоминаем сведения
			recipient = &enveloped.recipients()[i];
			// Ищем завершёны
			break;
		}
	}
	// Если сведения KeyTrans не найдены
	if(recipient == nullptr)
		// Выводим отказ ключа
		return error_t::KEY;
	// Модуль RSA для расшифрования ключа
	sign::rsa_t rsa;
	// Если секретный ключ установить не удалось
	if(!rsa.key(view_t(key.n.data(), key.n.size()), view_t(key.e.data(), key.e.size()), view_t(key.d.data(), key.d.size()), view_t(key.p.data(), key.p.size()), view_t(key.q.data(), key.q.size()), view_t(key.dP.data(), key.dP.size()), view_t(key.dQ.data(), key.dQ.size()), view_t(key.qInv.data(), key.qInv.size())))
		// Выводим отказ ключа
		return error_t::KEY;
	// Ключ шифрования содержимого: место отводится по размеру модуля ключа
	uint8_t cek[512];
	// Длина расшифрованного ключа
	size_t size = sizeof(cek);
	// Если ключ расшифровать не удалось
	if(!rsa.decrypt(sign::scheme_t::PKCS1, digest::hash_t::NONE, recipient->encryptedKey, cek, size)){
		// Затираем ключ
		nts::sys::wipe(cek, sizeof(cek));
		// Выводим отказ ключа
		return error_t::KEY;
	}
	// Если длина ключа не отвечает шифру содержимого
	if(size != bits / 8){
		// Затираем ключ
		nts::sys::wipe(cek, sizeof(cek));
		// Выводим отказ ключа
		return error_t::KEY;
	}
	// Расшифровываем содержимое
	const error_t outcome = ::__nts_decrypt_content__(enveloped.content(), view_t(cek, size), initVector, result);
	// Затираем ключ
	nts::sys::wipe(cek, sizeof(cek));
	// Выводим итог расшифрования
	return outcome;
}
/**
 * @brief Функция расшифрования зашифрованного сообщения ключом ML-KEM
 *
 * @param enveloped разобранное зашифрованное сообщение
 * @param kem       набор параметров ML-KEM
 * @param secret    секретный ключ декапсуляции ML-KEM получателя
 * @param result    место, в которое помещается расшифрованное содержимое
 * @return          отказ расшифрования
 *
 */
nts::cms::error_t nts::cms::unenvelop(const enveloped_t & enveloped, const agreement::kem_t kem, const view_t & secret, vector <uint8_t> & result) noexcept {
	// Если набор параметров неизвестен
	if(::__nts_oid_of__(kem) == nullptr)
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Если секретный ключ негоден
	if((secret.data == nullptr) || (secret.size != agreement::decapsulation(kem)))
		// Выводим отказ ключа
		return error_t::KEY;
	// Если шифр содержимого не AES-CBC
	size_t bits = 0;
	// Если шифр содержимого — AES-128-CBC
	if(enveloped.algorithm() == OID_AES128_CBC)
		// Задаём длину ключа AES-128
		bits = 128;
	// Если шифр содержимого — AES-192-CBC
	else if(enveloped.algorithm() == OID_AES192_CBC)
		// Задаём длину ключа AES-192
		bits = 192;
	// Если шифр содержимого — AES-256-CBC
	else if(enveloped.algorithm() == OID_AES256_CBC)
		// Задаём длину ключа AES-256
		bits = 256;
	// Если шифр содержимого неизвестен
	if(bits == 0)
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Синхропосылка из настроек шифра содержимого
	view_t initVector;
	{
		// Элемент синхропосылки
		asn1::element_t element;
		// Разборщик записи настроек
		asn1::reader_t settings(enveloped.parameters());
		// Если синхропосылку разобрать не удалось
		if(!settings.next(asn1::tag_t::OCTET_STRING, element))
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Запоминаем синхропосылку
		initVector = element.content;
	}
	// Если синхропосылка негодна
	if(initVector.size != BLOCK)
		// Выводим отказ устройства записи
		return error_t::STRUCTURE;
	// Разыскиваем сведения KEM
	const recipient_t * recipient = nullptr;
	/**
	 * Проходим по набору получателей
	 */
	for(size_t i = 0; i < enveloped.recipients().size(); i++){
		// Если сведения вида KEM и набор параметров совпадает
		if((enveloped.recipients()[i].kind == recipient_t::kind_t::KEM) && (__nts_kem_of__(enveloped.recipients()[i].kem) == kem)){
			// Запоминаем сведения
			recipient = &enveloped.recipients()[i];
			// Ищем завершёны
			break;
		}
	}
	// Если сведения KEM не найдены
	if(recipient == nullptr)
		// Выводим отказ ключа
		return error_t::KEY;
	// Если алгоритм выработки ключа не HKDF-SHA-256
	if(recipient->kdf != OID_HKDF_SHA256)
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Если алгоритм защиты ключа не AES-KW
	size_t kekBits = 0;
	// Если алгоритм защиты ключа — AES-128-KW
	if(recipient->wrap == OID_AES128_WRAP)
		// Задаём длину ключа KEK AES-128
		kekBits = 128;
	// Если алгоритм защиты ключа — AES-192-KW
	else if(recipient->wrap == OID_AES192_WRAP)
		// Задаём длину ключа KEK AES-192
		kekBits = 192;
	// Если алгоритм защиты ключа — AES-256-KW
	else if(recipient->wrap == OID_AES256_WRAP)
		// Задаём длину ключа KEK AES-256
		kekBits = 256;
	// Если алгоритм защиты ключа неизвестен
	if(kekBits == 0)
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Если длина ключа KEK не отвечает алгоритму защиты
	if(recipient->kekLength != kekBits / 8)
		// Выводим отказ устройства записи
		return error_t::STRUCTURE;
	// Если текст инкапсуляции негоден
	if(recipient->kemct.size != agreement::ciphertext(kem))
		// Выводим отказ устройства записи
		return error_t::STRUCTURE;
	// Общий секрет декапсуляции
	uint8_t shared[agreement::MLKEM_SHARED];
	// Если декапсуляцию выполнить не удалось
	if(!agreement::decapsulate(kem, secret, recipient->kemct, shared)){
		// Затираем секрет
		nts::sys::wipe(shared, sizeof(shared));
		// Выводим отказ ключа
		return error_t::KEY;
	}
	// Ключ KEK
	uint8_t kek[32];
	// Вырабатываем ключ KEK по разделу 5 RFC 9629
	if(!::__nts_derive_kek__(view_t(shared, sizeof(shared)), recipient->wrap.c_str(), recipient->kekLength, kek)){
		// Затираем секрет
		nts::sys::wipe(shared, sizeof(shared));
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	}
	// Затираем общий секрет
	nts::sys::wipe(shared, sizeof(shared));
	// Ключ шифрования содержимого
	vector <uint8_t> cek;
	// Если ключ содержимого снять с защиты не удалось
	if(!::__nts_aes_unwrap__(view_t(kek, recipient->kekLength), recipient->encryptedKey, cek)){
		// Затираем ключ KEK
		nts::sys::wipe(kek, sizeof(kek));
		// Выводим отказ ключа
		return error_t::KEY;
	}
	// Затираем ключ KEK
	nts::sys::wipe(kek, sizeof(kek));
	// Если длина ключа не отвечает шифру содержимого
	if(cek.size() != bits / 8){
		// Затираем ключ
		if(!cek.empty())
			// Затираем ключ
			nts::sys::wipe(cek.data(), cek.size());
		// Выводим отказ ключа
		return error_t::KEY;
	}
	// Расшифровываем содержимое
	const error_t outcome = ::__nts_decrypt_content__(enveloped.content(), view_t(cek.data(), cek.size()), initVector, result);
	// Затираем ключ
	if(!cek.empty())
		// Затираем ключ
		nts::sys::wipe(cek.data(), cek.size());
	// Выводим итог расшифрования
	return outcome;
}
/**
 * @brief Функция сборки записи AuthenticatedData
 *
 * @param content содержимое под имитовставку
 * @param key     ключ имитовставки
 * @param hash    алгоритм хеша имитовставки HMAC
 * @param result  место, в которое помещается запись ContentInfo
 * @return        причина отказа либо error_t::NONE
 *
 */
nts::cms::error_t nts::cms::authenticate(const view_t & content, const view_t & key, const digest::hash_t hash, vector <uint8_t> & result) noexcept {
	// Если содержимое либо ключ не установлены
	if((content.size == 0) || (key.size == 0))
		// Выводим отказ пустой записи
		return error_t::EMPTY;
	// Опознаватель алгоритма имитовставки
	const char * algorithm = ::__nts_hmac_oid_of__(hash);
	// Если алгоритм имитовставки неизвестен
	if(algorithm == nullptr)
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Место, в которое помещается имитовставка
	uint8_t mac[64];
	// Если имитовставку выработать не удалось
	if(!digest::hmac(hash, key, content, mac, digest::length(hash)))
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Записчик записи AuthenticatedData
	asn1::writer_t record;
	// Открываем запись AuthenticatedData
	if(!record.open(asn1::tag_t::SEQUENCE))
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Записываем издание 0
	if(!record.integer(0))
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Записываем набор recipientInfos: пустой набор (ключ вне записи)
	if(!record.element(asn1::cls_t::UNIVERSAL, true, static_cast <uint32_t> (asn1::tag_t::SET), view_t(nullptr, 0)))
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Записываем алгоритм имитовставки с пустыми настройками
	if(!::__nts_write_algorithm__(record, algorithm, true))
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Записываем EncapsulatedContentInfo
	{
		// Открываем запись EncapsulatedContentInfo
		if(!record.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем опознаватель вида id-data
		if(!record.oid(OID_DATA))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем содержимое под явной меткой [0]
		{
			// Записчик записи строки байтов
			asn1::writer_t octets;
			// Записываем содержимое строкой байтов
			if(!octets.octets(content))
				// Выводим отказ сборки
				return error_t::MEMORY;
			// Открываем явную метку [0]
			if(!record.open(asn1::cls_t::CONTEXT, 0))
				// Выводим отказ сборки
				return error_t::MEMORY;
			// Переносим запись строки байтов
			if(!::__nts_embed__(record, octets.data()))
				// Выводим отказ сборки
				return error_t::MEMORY;
			// Закрываем явную метку [0]
			if(!record.close())
				// Выводим отказ сборки
				return error_t::MEMORY;
		}
		// Закрываем запись EncapsulatedContentInfo
		if(!record.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
	}
	// Записываем имитовставку
	if(!record.octets(view_t(mac, digest::length(hash))))
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Закрываем запись AuthenticatedData
	if(!record.close())
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Записчик записи ContentInfo
	asn1::writer_t wrapper;
	// Открываем запись ContentInfo
	if(!wrapper.open(asn1::tag_t::SEQUENCE))
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Записываем опознаватель вида id-authenticatedData
	if(!wrapper.oid(OID_AUTHENTICATED))
		// Выводим отказ сборки
		return error_t::MEMORY;
	// Записываем содержимое под явной меткой [0]
	{
		// Открываем явную метку [0]
		if(!wrapper.open(asn1::cls_t::CONTEXT, 0))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Переносим запись AuthenticatedData
		if(!::__nts_embed__(wrapper, record.data()))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем явную метку [0]
		if(!wrapper.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
	}
	// Закрываем запись ContentInfo
	if(!wrapper.close())
		// Выводим отказ сборки
		return error_t::MEMORY;
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Переносим запись ContentInfo в итог
		result.assign(wrapper.data().data, wrapper.data().data + wrapper.data().size);
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Выводим отказ памяти
		return error_t::MEMORY;
	}
	// Выводим успешность сборки
	return error_t::NONE;
}
/**
 * @brief Функция проверки подписи подписанного сообщения
 *
 * @param signed_ разобранное подписанное сообщение
 * @param signer  сведения о проверяемом подписывающем
 * @param content отделённое содержимое либо пустой просмотр, если содержимое вложено в запись
 * @param key     сведения об открытом ключе из сертификата подписывающего
 * @return        отказ проверки: NONE - подпись сошлась, SIGNATURE - не сошлась либо
 *                непригодна, ALGORITHM - алгоритм неизвестен, KEY - ключ чужого алгоритма
 *
 */
nts::cms::error_t nts::cms::verify(const signed_t & signed_, const signer_info_t & signer, const view_t & content, const x509::key_t & key) noexcept {
	// Просмотр содержимого: отделённое либо вложенное в запись
	view_t body = content;
	// Если содержимое не передано
	if(body.data == nullptr)
		// Берём содержимое из записи
		body = signed_.content();
	// Если содержимого нет
	if(body.data == nullptr)
		// Выводим отказ пустых данных
		return error_t::EMPTY;
	// Опознаватель алгоритма подписи: rsaEncryption заменяется опознавателем подписи по хешу
	string algorithm = signer.algorithm;
	// Если записан голый rsaEncryption
	if(algorithm == OID_RSA){
		// Опознаватель подписи по опознавателю хеша
		const char * mapped = ::__nts_rsa_signature_of__(signer.digest);
		// Если опознаватель подписи не найден
		if(mapped == nullptr)
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Запоминаем опознаватель подписи
		algorithm = mapped;
	}
	// Если подписанные атрибуты записаны
	if(signer.attributes.data != nullptr){
		// Алгоритм хеша содержимого
		const digest::hash_t hash = ::__nts_hash_of__(signer.digest);
		// Если алгоритм хеша неизвестен
		if(hash == digest::hash_t::NONE)
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Место, в которое помещается хеш содержимого
		uint8_t digest[64];
		// Если хеш содержимого выработать не удалось
		if(!digest::hash(hash, body, digest, sizeof(digest)))
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Длина хеша содержимого
		const size_t width = digest::length(hash);
		// Элемент записи атрибутов
		asn1::element_t element;
		// Разборщик записи атрибутов: метка [0] составного вида
		asn1::reader_t attributes(signer.attributes);
		// Если запись атрибутов разобрать не удалось
		if(!attributes.next(element) || !element.constructed || (element.cls != asn1::cls_t::CONTEXT) || (element.tag != 0))
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Разборщик содержимого записи атрибутов
		asn1::reader_t items(element.content);
		// Признаки найденных атрибутов
		bool typed = false, digested = false;
		/**
		 * Разбираем атрибуты
		 */
		while(!items.empty()){
			// Элемент атрибута
			asn1::element_t attribute;
			// Если атрибут разобрать не удалось
			if(!items.next(asn1::tag_t::SEQUENCE, attribute) || !attribute.constructed)
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(items.error());
			// Элемент опознавателя атрибута
			asn1::element_t oid;
			// Разборщик содержимого атрибута
			asn1::reader_t fields(attribute.content);
			// Если опознаватель атрибута разобрать не удалось
			if(!fields.next(asn1::tag_t::OBJECT, oid))
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(fields.error());
			// Опознаватель атрибута
			string name = "";
			// Если опознаватель атрибута разобрать не удалось
			if(::__nts_oid_of__(oid, name) != error_t::NONE)
				// Выводим отказ разбора
				return error_t::STRUCTURE;
			// Элемент набора значений атрибута
			asn1::element_t values;
			// Если набор значений атрибута разобрать не удалось
			if(!fields.next(asn1::tag_t::SET, values) || !values.constructed)
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(fields.error());
			// Элемент значения атрибута
			asn1::element_t value;
			// Разборщик содержимого набора значений
			asn1::reader_t entries(values.content);
			// Если значение атрибута разобрать не удалось
			if(!entries.next(value))
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(entries.error());
			// Атрибут contentType
			if(name == OID_CONTENT_TYPE){
				// Опознаватель вида содержимого
				string sort = "";
				// Если значение атрибута не опознаватель
				if(::__nts_oid_of__(value, sort) != error_t::NONE)
					// Выводим отказ устройства записи
					return error_t::STRUCTURE;
				// Если вид содержимого не id-data
				if(sort != OID_DATA)
					// Выводим отказ устройства записи
					return error_t::STRUCTURE;
				// Запоминаем признак атрибута
				typed = true;
			// Атрибут messageDigest
			} else if(name == OID_MESSAGE_DIGEST) {
				// Если значение атрибута не строка байтов
				if((value.cls != asn1::cls_t::UNIVERSAL) || (value.tag != static_cast <uint32_t> (asn1::tag_t::OCTET_STRING)))
					// Выводим отказ устройства записи
					return error_t::STRUCTURE;
				// Если хеш содержимого не сошёлся
				if((value.content.size != width) || (::memcmp(value.content.data, digest, width) != 0))
					// Выводим отказ подписи
					return error_t::SIGNATURE;
				// Запоминаем признак атрибута
				digested = true;
			}
		}
		// Если обязательные атрибуты не найдены
		if(!typed || !digested)
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		/**
		 * Подпись проверяется под записью SET OF атрибутов с универсальной меткой SET
		 * по разделу 5.4 RFC 5652: пересобираем содержимое атрибутов под меткой SET
		 */
		asn1::writer_t imprint;
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Открываем набор атрибутов универсальной меткой SET
			if(!imprint.open(asn1::tag_t::SET))
				// Выводим отказ памяти
				return error_t::MEMORY;
			// Разборщик содержимого записи атрибутов
			asn1::reader_t rest(element.content);
			/**
			 * Разбираем атрибуты
			 */
			while(!rest.empty()){
				// Элемент атрибута
				asn1::element_t attribute;
				// Если атрибут разобрать не удалось
				if(!rest.next(attribute))
					// Выводим переведённый отказ разбора
					return ::__nts_translate__(rest.error());
				// Переносим атрибут как готовый элемент
				if(!imprint.element(asn1::cls_t::UNIVERSAL, true, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), attribute.content))
					// Выводим отказ памяти
					return error_t::MEMORY;
			}
			// Закрываем набор атрибутов
			if(!imprint.close())
				// Выводим отказ памяти
				return error_t::MEMORY;
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const std::bad_alloc &) {
			// Выводим отказ памяти
			return error_t::MEMORY;
		}
		// Просмотр записи атрибутов под меткой SET
		const view_t record = imprint.data();
		// Проверяем подпись под записью атрибутов
		const nts::x509::error_t outcome = nts::x509::verify(record, signer.signature, algorithm, signer.parameters, key);
		/**
		 * Выводим переведённый отказ проверки
		 */
		switch(outcome){
			// Если проверка прошла без отказа
			case nts::x509::error_t::NONE:
				// Выводим отсутствие отказа
				return error_t::NONE;
			// Если отказ связан с ключом
			case nts::x509::error_t::KEY:
				// Выводим отказ ключа
				return error_t::KEY;
			// Если отказ связан с памятью
			case nts::x509::error_t::MEMORY:
				// Выводим отказ памяти
				return error_t::MEMORY;
			// В остальных случаях выводим отказ подписи
			default: return error_t::SIGNATURE;
		}
	}
	// Подписанных атрибутов нет: подпись проверяется под самим содержимым
	const nts::x509::error_t outcome = nts::x509::verify(body, signer.signature, algorithm, signer.parameters, key);
	/**
	 * Выводим переведённый отказ проверки
	 */
	switch(outcome){
		// Если проверка прошла без отказа
		case nts::x509::error_t::NONE:
			// Выводим отсутствие отказа
			return error_t::NONE;
		// Если отказ связан с ключом
		case nts::x509::error_t::KEY:
			// Выводим отказ ключа
			return error_t::KEY;
		// Если отказ связан с памятью
		case nts::x509::error_t::MEMORY:
			// Выводим отказ памяти
			return error_t::MEMORY;
		// В остальных случаях выводим отказ подписи
		default: return error_t::SIGNATURE;
	}
}
/**
 * @brief Функция сборки зашифрованного сообщения с передачей ключа по RSA
 *
 * @param content зашифровываемое содержимое
 * @param issuer  просмотр записи имени издателя сертификата получателя
 * @param serial  просмотр порядкового номера сертификата получателя
 * @param key     сведения об открытом ключе RSA из сертификата получателя
 * @param result  место, в которое помещается запись ContentInfo
 * @return        отказ сборки
 *
 */
nts::cms::error_t nts::cms::envelop(const view_t & content, const view_t & issuer, const view_t & serial, const x509::key_t & key, vector <uint8_t> & result) noexcept {
	// Если содержимое либо опознавание получателя не установлены
	if((content.data == nullptr) || (issuer.data == nullptr) || (issuer.size == 0) || (serial.data == nullptr) || (serial.size == 0))
		// Выводим отказ пустых данных
		return error_t::EMPTY;
	// Если ключ чужого алгоритма
	if(key.algorithm != OID_RSA)
		// Выводим отказ ключа
		return error_t::KEY;
	// Разбираем сведения об открытом ключе RSA
	keys::key_t publicKey;
	// Если запись SubjectPublicKeyInfo разобрать не удалось
	if(keys::decodeSubjectPublicKeyInfo(key.element, publicKey) != keys::error_t::NONE)
		// Выводим отказ ключа
		return error_t::KEY;
	// Ключ шифрования содержимого
	uint8_t cek[CEK];
	// Если случайные байты выработать не удалось
	if(!entropy::bytes(cek, sizeof(cek)))
		// Выводим отказ случайности
		return error_t::RANDOM;
	// Модуль подписи RSA для зашифрования ключа
	sign::rsa_t rsa;
	// Если ключ RSA установить не удалось
	if(!rsa.key(view_t(publicKey.n.data(), publicKey.n.size()), view_t(publicKey.e.data(), publicKey.e.size()))){
		// Затираем ключ
		nts::sys::wipe(cek, sizeof(cek));
		// Выводим отказ ключа
		return error_t::KEY;
	}
	// Защищённый ключ
	vector <uint8_t> wrapped;
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Занимаем место под защищённый ключ длиною в модуль
		wrapped.assign(rsa.size(), 0);
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Затираем ключ
		nts::sys::wipe(cek, sizeof(cek));
		// Выводим отказ памяти
		return error_t::MEMORY;
	}
	// Если ключ защитить не удалось
	if(!rsa.encrypt(sign::scheme_t::PKCS1, digest::hash_t::NONE, view_t(cek, sizeof(cek)), wrapped.data())){
		// Затираем ключ
		nts::sys::wipe(cek, sizeof(cek));
		// Выводим отказ ключа
		return error_t::KEY;
	}
	/**
	 * Сборка записи выделяет память: нехватка её отдаётся отказом, а не завершением процесса
	 */
	error_t outcome = error_t::NONE;
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Записчик записи KeyTransRecipientInfo
		asn1::writer_t recipient;
		// Открываем запись KeyTransRecipientInfo
		if(!recipient.open(asn1::tag_t::SEQUENCE)){
			// Затираем ключ
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записываем издание записи: у rid issuerAndSerialNumber издание 0
		if(!recipient.integer(0)){
			// Затираем ключ
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Открываем запись IssuerAndSerialNumber
		if(!recipient.open(asn1::tag_t::SEQUENCE)){
			// Затираем ключ
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Переносим запись имени издателя как готовый элемент
		{
			// Элемент записи имени издателя
			asn1::element_t element;
			// Разборщик записи имени издателя
			asn1::reader_t name(issuer);
			// Если запись имени издателя разобрать не удалось
			if(!name.next(asn1::tag_t::SEQUENCE, element)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ устройства записи
				return error_t::STRUCTURE;
			}
			// Переносим содержимое имени издателя
			if(!recipient.element(asn1::cls_t::UNIVERSAL, true, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), element.content)){
				// Затираем ключ
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return error_t::MEMORY;
			}
		}
		// Записываем порядковый номер сертификата
		if(!recipient.element(asn1::cls_t::UNIVERSAL, false, static_cast <uint32_t> (asn1::tag_t::INTEGER), serial)){
			// Затираем ключ
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Закрываем запись IssuerAndSerialNumber
		if(!recipient.close()){
			// Затираем ключ
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записываем алгоритм rsaEncryption с пустыми настройками
		if(!::__nts_write_algorithm__(recipient, OID_RSA, true)){
			// Затираем ключ
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записываем защищённый ключ
		if(!recipient.octets(view_t(wrapped.data(), wrapped.size()))){
			// Затираем ключ
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Закрываем запись KeyTransRecipientInfo
		if(!recipient.close()){
			// Затираем ключ
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Собираем запись EnvelopedData: издание 0 у сведений KeyTrans
		outcome = ::__nts_build_enveloped__(recipient, 0, content, cek, result);
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Затираем ключ
		nts::sys::wipe(cek, sizeof(cek));
		// Выводим отказ памяти
		return error_t::MEMORY;
	}
	// Затираем ключ шифрования содержимого
	nts::sys::wipe(cek, sizeof(cek));
	// Выводим итог сборки
	return outcome;
}
/**
 * @brief Функция сборки зашифрованного сообщения с инкапсуляцией ключа по KEM
 *
 * @param content зашифровываемое содержимое
 * @param issuer  просмотр записи имени издателя сертификата получателя
 * @param serial  просмотр порядкового номера сертификата получателя
 * @param kem     набор параметров ML-KEM
 * @param key     открытый ключ инкапсуляции ML-KEM получателя
 * @param result  место, в которое помещается запись ContentInfo
 * @return        отказ сборки
 *
 */
nts::cms::error_t nts::cms::envelop(const view_t & content, const view_t & issuer, const view_t & serial, const agreement::kem_t kem, const view_t & key, vector <uint8_t> & result) noexcept {
	// Если содержимое либо опознавание получателя не установлены
	if((content.data == nullptr) || (issuer.data == nullptr) || (issuer.size == 0) || (serial.data == nullptr) || (serial.size == 0))
		// Выводим отказ пустых данных
		return error_t::EMPTY;
	// Опознаватель алгоритма ML-KEM
	const char * kemOid = ::__nts_oid_of__(kem);
	// Если набор параметров неизвестен
	if(kemOid == nullptr)
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Если открытый ключ негоден
	if(!agreement::validate(kem, key))
		// Выводим отказ ключа
		return error_t::KEY;
	// Ключ шифрования содержимого
	uint8_t cek[CEK];
	// Если случайные байты выработать не удалось
	if(!entropy::bytes(cek, sizeof(cek)))
		// Выводим отказ случайности
		return error_t::RANDOM;
	// Текст инкапсуляции и общий секрет
	vector <uint8_t> kemct;
	// Общий секрет инкапсуляции
	uint8_t shared[agreement::MLKEM_SHARED];
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Занимаем место под текст инкапсуляции
		kemct.assign(agreement::ciphertext(kem), 0);
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Затираем ключ
		nts::sys::wipe(cek, sizeof(cek));
		// Выводим отказ памяти
		return error_t::MEMORY;
	}
	// Если инкапсуляцию выполнить не удалось
	if(!agreement::encapsulate(kem, key, kemct.data(), shared)){
		// Затираем ключ
		nts::sys::wipe(cek, sizeof(cek));
		// Выводим отказ ключа
		return error_t::KEY;
	}
	// Ключ KEK длиною под AES-256
	uint8_t kek[32];
	// Вырабатываем ключ KEK по разделу 5 RFC 9629
	if(!::__nts_derive_kek__(view_t(shared, sizeof(shared)), OID_AES256_WRAP, sizeof(kek), kek)){
		// Затираем секреты
		nts::sys::wipe(cek, sizeof(cek));
		nts::sys::wipe(shared, sizeof(shared));
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	}
	// Затираем общий секрет
	nts::sys::wipe(shared, sizeof(shared));
	// Защищённый ключ содержимого
	vector <uint8_t> wrapped;
	// Если ключ содержимого защитить не удалось
	if(!::__nts_aes_wrap__(view_t(kek, sizeof(kek)), view_t(cek, sizeof(cek)), wrapped)){
		// Затираем секреты
		nts::sys::wipe(kek, sizeof(kek));
		nts::sys::wipe(cek, sizeof(cek));
		// Выводим отказ ключа
		return error_t::KEY;
	}
	/**
	 * Сборка записи выделяет память: нехватка её отдаётся отказом, а не завершением процесса
	 */
	error_t outcome = error_t::NONE;
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Записчик записи KEMRecipientInfo
		asn1::writer_t recipient;
		// Открываем запись KEMRecipientInfo
		if(!recipient.open(asn1::tag_t::SEQUENCE)){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записываем издание записи: по разделу 3 RFC 9629 издание всегда 0
		if(!recipient.integer(0)){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Открываем запись IssuerAndSerialNumber
		if(!recipient.open(asn1::tag_t::SEQUENCE)){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Переносим запись имени издателя как готовый элемент
		{
			// Элемент записи имени издателя
			asn1::element_t element;
			// Разборщик записи имени издателя
			asn1::reader_t name(issuer);
			// Если запись имени издателя разобрать не удалось
			if(!name.next(asn1::tag_t::SEQUENCE, element)){
				// Затираем секреты
				nts::sys::wipe(kek, sizeof(kek));
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ устройства записи
				return error_t::STRUCTURE;
			}
			// Переносим содержимое имени издателя
			if(!recipient.element(asn1::cls_t::UNIVERSAL, true, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), element.content)){
				// Затираем секреты
				nts::sys::wipe(kek, sizeof(kek));
				nts::sys::wipe(cek, sizeof(cek));
				// Выводим отказ сборки
				return error_t::MEMORY;
			}
		}
		// Записываем порядковый номер сертификата
		if(!recipient.element(asn1::cls_t::UNIVERSAL, false, static_cast <uint32_t> (asn1::tag_t::INTEGER), serial)){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Закрываем запись IssuerAndSerialNumber
		if(!recipient.close()){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записываем алгоритм KEM без настроек
		if(!::__nts_write_algorithm__(recipient, kemOid, false)){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записываем текст инкапсуляции
		if(!recipient.octets(view_t(kemct.data(), kemct.size()))){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записываем алгоритм выработки ключа HKDF-SHA-256 без настроек
		if(!::__nts_write_algorithm__(recipient, OID_HKDF_SHA256, false)){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записываем длину ключа KEK
		if(!recipient.integer(static_cast <int64_t> (sizeof(kek)))){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записываем алгоритм защиты ключа AES-256-KW без настроек
		if(!::__nts_write_algorithm__(recipient, OID_AES256_WRAP, false)){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записываем защищённый ключ содержимого
		if(!recipient.octets(view_t(wrapped.data(), wrapped.size()))){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Закрываем запись KEMRecipientInfo
		if(!recipient.close()){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записчик обёртки OtherRecipientInfo по разделу 6.2.5 RFC 5652
		asn1::writer_t ori;
		// Открываем запись OtherRecipientInfo
		if(!ori.open(asn1::tag_t::SEQUENCE)){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Записываем опознаватель сведений KEM
		if(!ori.oid(OID_ORI_KEM)){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Переносим запись KEMRecipientInfo как готовый элемент
		if(!::__nts_embed__(ori, recipient.data())){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Закрываем запись OtherRecipientInfo
		if(!ori.close()){
			// Затираем секреты
			nts::sys::wipe(kek, sizeof(kek));
			nts::sys::wipe(cek, sizeof(cek));
			// Выводим отказ сборки
			return error_t::MEMORY;
		}
		// Собираем запись EnvelopedData: издание 2 у сведений OtherRecipientInfo
		outcome = ::__nts_build_enveloped__(ori, 2, content, cek, result);
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Затираем секреты
		nts::sys::wipe(kek, sizeof(kek));
		nts::sys::wipe(cek, sizeof(cek));
		// Выводим отказ памяти
		return error_t::MEMORY;
	}
	// Затираем секреты
	nts::sys::wipe(kek, sizeof(kek));
	nts::sys::wipe(cek, sizeof(cek));
	// Выводим итог сборки
	return outcome;
}
/**
 * @brief Функция сборки подписанного сообщения с содержимым id-data
 *
 * @param certificates набор записей сертификатов (первый — сертификат подписывающего)
 * @param issuer       просмотр записи имени издателя сертификата подписывающего
 * @param serial       просмотр порядкового номера сертификата подписывающего
 * @param content      подписываемое содержимое
 * @param signer       подготовленный секретный ключ подписи
 * @param hash         алгоритм хеша содержимого (для RSA и ECDSA; не рассматривается у Ed25519 и ML-DSA)
 * @param result       место, в которое помещается запись ContentInfo
 * @return             отказ сборки
 *
 */
nts::cms::error_t nts::cms::sign(const vector <view_t> & certificates, const view_t & issuer, const view_t & serial, const view_t & content, const keys::signer_t & signer, const digest::hash_t hash, vector <uint8_t> & result) noexcept {
	// Вид содержимого id-data по разделу 4 RFC 5652
	return nts::cms::sign(certificates, issuer, serial, content, OID_DATA, signer, hash, result);
}
/**
 * @brief Функция сборки подписанного сообщения с заданным видом содержимого
 *
 * @param certificates набор записей сертификатов (первый — сертификат подписывающего)
 * @param issuer       просмотр записи имени издателя сертификата подписывающего
 * @param serial       просмотр порядкового номера сертификата подписывающего
 * @param content      подписываемое содержимое
 * @param contentType  опознаватель вида содержимого, например id-ct-TSTInfo
 * @param signer       подготовленный секретный ключ подписи
 * @param hash         алгоритм хеша содержимого (для RSA и ECDSA; не рассматривается у Ed25519 и ML-DSA)
 * @param result       место, в которое помещается запись ContentInfo
 * @return             отказ сборки
 *
 */
nts::cms::error_t nts::cms::sign(const vector <view_t> & certificates, const view_t & issuer, const view_t & serial, const view_t & content, const char * contentType, const keys::signer_t & signer, const digest::hash_t hash, vector <uint8_t> & result) noexcept {
	// Дополнительных подписанных атрибутов нет
	const vector <view_t> extraAttributes;
	// Собираем подписанное сообщение без дополнительных атрибутов
	return nts::cms::sign(certificates, issuer, serial, content, contentType, extraAttributes, signer, hash, result);
}
/**
 * @brief Функция сборки подписанного сообщения
 *
 * @param certificates    набор записей сертификатов (первый — сертификат подписывающего)
 * @param issuer          просмотр записи имени издателя сертификата подписывающего
 * @param serial          просмотр порядкового номера сертификата подписывающего
 * @param content         подписываемое содержимое
 * @param contentType     опознаватель вида содержимого, например id-ct-TSTInfo
 * @param extraAttributes набор записей дополнительных подписанных атрибутов
 * @param signer          подготовленный секретный ключ подписи
 * @param hash            алгоритм хеша содержимого (для RSA и ECDSA; не рассматривается у Ed25519 и ML-DSA)
 * @param result          место, в которое помещается запись ContentInfo
 * @return                отказ сборки
 *
 */
nts::cms::error_t nts::cms::sign(const vector <view_t> & certificates, const view_t & issuer, const view_t & serial, const view_t & content, const char * contentType, const vector <view_t> & extraAttributes, const keys::signer_t & signer, const digest::hash_t hash, vector <uint8_t> & result) noexcept {
	// Если содержимое либо опознавание подписывающего не установлены
	if((content.data == nullptr) || (contentType == nullptr) || (issuer.data == nullptr) || (issuer.size == 0) || (serial.data == nullptr) || (serial.size == 0))
		// Выводим отказ пустых данных
		return error_t::EMPTY;
	// Если ключ не подготовлен
	if(!signer.ready())
		// Выводим отказ ключа
		return error_t::KEY;
	// Опознаватель алгоритма подписи
	const char * algorithm = ::__nts_signature_algorithm__(signer, hash);
	// Если алгоритм подписи неизвестен
	if(algorithm == nullptr)
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Опознаватель алгоритма хеша содержимого
	const char * digestOid = ::__nts_oid_of__(hash);
	// Если алгоритм хеша неизвестен
	if(digestOid == nullptr)
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Место, в которое помещается хеш содержимого
	uint8_t digest[64];
	// Если хеш содержимого выработать не удалось
	if(!digest::hash(hash, content, digest, sizeof(digest)))
		// Выводим отказ алгоритма
		return error_t::ALGORITHM;
	// Длина хеша содержимого
	const size_t width = digest::length(hash);
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Записчик подписанных атрибутов
		asn1::writer_t attributes;
		// Открываем набор атрибутов меткой [0]
		if(!attributes.open(asn1::cls_t::CONTEXT, 0))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Открываем атрибут contentType
		if(!attributes.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем опознаватель атрибута contentType
		if(!attributes.oid(OID_CONTENT_TYPE))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Открываем набор значений атрибута
		if(!attributes.open(asn1::tag_t::SET))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем поданный вид содержимого
		if(!attributes.oid(contentType))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем набор значений и атрибут
		if(!attributes.close() || !attributes.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Открываем атрибут messageDigest
		if(!attributes.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем опознаватель атрибута messageDigest
		if(!attributes.oid(OID_MESSAGE_DIGEST))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Открываем набор значений атрибута
		if(!attributes.open(asn1::tag_t::SET))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем хеш содержимого
		if(!attributes.octets(view_t(digest, width)))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем набор значений и атрибут
		if(!attributes.close() || !attributes.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Если заданы дополнительные подписанные атрибуты
		if(!extraAttributes.empty()){
			/**
			 * Переносим дополнительные подписанные атрибуты
			 */
			for(size_t i = 0; i < extraAttributes.size(); i++){
				// Элемент очередного атрибута
				asn1::element_t attribute;
				// Разборщик очередного атрибута
				asn1::reader_t holder(extraAttributes[i]);
				// Если атрибут разобрать не удалось
				if(!holder.next(asn1::tag_t::SEQUENCE, attribute))
					// Выводим отказ устройства записи
					return error_t::STRUCTURE;
				// Переносим атрибут как готовый элемент
				if(!attributes.element(asn1::cls_t::UNIVERSAL, true, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), attribute.content))
					// Выводим отказ сборки
					return error_t::MEMORY;
			}
		}
		// Закрываем набор атрибутов
		if(!attributes.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Просмотр записи атрибутов
		const view_t signedAttributes = attributes.data();
		/**
		 * Подпись ставится под записью SET OF атрибутов с универсальной меткой SET
		 * по разделу 5.4 RFC 5652: пересобираем содержимое атрибутов под меткой SET
		 */
		asn1::writer_t imprint;
		// Открываем набор атрибутов универсальной меткой SET
		if(!imprint.open(asn1::tag_t::SET))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Переносим содержимое атрибутов: разбираем элементы записи [0] и переписываем
		{
			// Элемент записи атрибутов
			asn1::element_t wrapper;
			// Разборщик записи атрибутов
			asn1::reader_t holder(signedAttributes);
			// Если запись атрибутов разобрать не удалось
			if(!holder.next(wrapper))
				// Выводим отказ сборки
				return error_t::MEMORY;
			// Разборщик содержимого записи атрибутов
			asn1::reader_t items(wrapper.content);
			/**
			 * Разбираем атрибуты
			 */
			while(!items.empty()){
				// Элемент атрибута
				asn1::element_t attribute;
				// Если атрибут разобрать не удалось
				if(!items.next(attribute))
					// Выводим отказ сборки
					return error_t::MEMORY;
				// Переносим атрибут как готовый элемент
				if(!imprint.element(asn1::cls_t::UNIVERSAL, true, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), attribute.content))
					// Выводим отказ сборки
					return error_t::MEMORY;
			}
		}
		// Закрываем набор атрибутов
		if(!imprint.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Просмотр записи атрибутов под меткой SET
		const view_t body = imprint.data();
		// Подпись записи атрибутов
		vector <uint8_t> signature;
		// Итог выработки подписи
		const error_t outcome = ::__nts_make_signature__(signer, hash, body, signature);
		// Если подпись выработать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ подписи
			return outcome;
		// Записчик записи SignerInfo
		asn1::writer_t info;
		// Открываем запись SignerInfo
		if(!info.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем издание записи: у sid issuerAndSerialNumber издание 1
		if(!info.integer(1))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Открываем запись IssuerAndSerialNumber
		if(!info.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Переносим запись имени издателя как готовый элемент
		{
			// Элемент записи имени издателя
			asn1::element_t element;
			// Разборщик записи имени издателя
			asn1::reader_t name(issuer);
			// Если запись имени издателя разобрать не удалось
			if(!name.next(asn1::tag_t::SEQUENCE, element))
				// Выводим отказ устройства записи
				return error_t::STRUCTURE;
			// Переносим содержимое имени издателя
			if(!info.element(asn1::cls_t::UNIVERSAL, true, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), element.content))
				// Выводим отказ сборки
				return error_t::MEMORY;
		}
		// Записываем порядковый номер сертификата
		if(!info.element(asn1::cls_t::UNIVERSAL, false, static_cast <uint32_t> (asn1::tag_t::INTEGER), serial))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем запись IssuerAndSerialNumber
		if(!info.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем алгоритм хеша с пустыми настройками
		if(!::__nts_write_algorithm__(info, digestOid, true))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Переносим запись атрибутов как готовый элемент метки [0]
		if(!::__nts_embed__(info, signedAttributes))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем алгоритм подписи с пустыми настройками
		if(!::__nts_write_algorithm__(info, algorithm, true))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем подпись
		if(!info.octets(view_t(signature.data(), signature.size())))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем запись SignerInfo
		if(!info.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записчик записи SignedData
		asn1::writer_t signedData;
		// Открываем запись SignedData
		if(!signedData.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем издание записи: у подписанных атрибутов и сертификатов издание 3
		if(!signedData.integer(3))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Открываем набор алгоритмов хеша
		if(!signedData.open(asn1::tag_t::SET))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем алгоритм хеша с пустыми настройками
		if(!::__nts_write_algorithm__(signedData, digestOid, true))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем набор алгоритмов хеша
		if(!signedData.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Открываем запись EncapsulatedContentInfo
		if(!signedData.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем поданный вид содержимого
		if(!signedData.oid(contentType))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Открываем содержимое меткой [0]
		if(!signedData.open(asn1::cls_t::CONTEXT, 0))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем содержимое строкой байтов
		if(!signedData.octets(content))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем содержимое и запись EncapsulatedContentInfo
		if(!signedData.close() || !signedData.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Если сертификаты записаны
		if(!certificates.empty()){
			// Открываем набор сертификатов меткой [0]
			if(!signedData.open(asn1::cls_t::CONTEXT, 0))
				// Выводим отказ сборки
				return error_t::MEMORY;
			/**
			 * Переносим записи сертификатов
			 */
			for(size_t i = 0; i < certificates.size(); i++){
				// Элемент записи сертификата
				asn1::element_t element;
				// Разборщик записи сертификата
				asn1::reader_t certificate(certificates[i]);
				// Если запись сертификата разобрать не удалось
				if(!certificate.next(element))
					// Выводим отказ устройства записи
					return error_t::STRUCTURE;
				// Переносим запись сертификата как готовый элемент
				if(!signedData.element(element.cls, element.constructed, element.tag, element.content))
					// Выводим отказ сборки
					return error_t::MEMORY;
			}
			// Закрываем набор сертификатов
			if(!signedData.close())
				// Выводим отказ сборки
				return error_t::MEMORY;
		}
		// Открываем набор подписывающих
		if(!signedData.open(asn1::tag_t::SET))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Просмотр записи SignerInfo
		const view_t record = info.data();
		// Переносим запись SignerInfo как готовый элемент
		if(!::__nts_embed__(signedData, record))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем набор подписывающих
		if(!signedData.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем запись SignedData
		if(!signedData.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записчик обёртки ContentInfo
		asn1::writer_t wrapper;
		// Открываем запись ContentInfo
		if(!wrapper.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Записываем вид содержимого id-signedData
		if(!wrapper.oid(OID_SIGNED))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Открываем содержимое записи меткой [0]
		if(!wrapper.open(asn1::cls_t::CONTEXT, 0))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Просмотр записи SignedData
		const view_t signedRecord = signedData.data();
		// Переносим запись SignedData как готовый элемент
		if(!::__nts_embed__(wrapper, signedRecord))
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Закрываем содержимое и запись ContentInfo
		if(!wrapper.close() || !wrapper.close())
			// Выводим отказ сборки
			return error_t::MEMORY;
		// Просмотр собранной записи
		const view_t data = wrapper.data();
		// Переносим запись в итог
		result.assign(data.data, data.data + data.size);
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Выводим отказ памяти
		return error_t::MEMORY;
	}
	// Выводим успешность сборки
	return error_t::NONE;
}
