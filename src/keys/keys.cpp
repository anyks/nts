/**
 * @file keys.cpp
 * @date 2026-09-04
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
 * @brief Исходный файл модуля кодеков ключей
 *
 * @section Намеренные решения
 *
 *  1. Открытая часть секретного ключа выводится из секретной всегда, а записанная в файле
 *    лишь сличается с выведенной. Довериться записанной значило бы принять ключ, у которого
 *    подпись вырабатывается одним числом, а проверяется другим: такой ключ разбирается, но
 *    не работает, и отказ его всплыл бы далеко от места разбора.
 *
 *  2. Настройки алгоритма RSA обязаны быть записаны пустым значением NULL. Раздел 2.3.1
 *    RFC 3279 так и велит, openssl так и пишет, а запись без настроек вовсе стандарту
 *    не отвечает. Закреплено проверкой KeysTest.Refusal.
 *
 *  3. Кривая у EC принимается только именованной. Раздел 2.1.1 RFC 5480 велит писать
 *    именно так, а явные параметры кривой требуют доверия к чужому набору чисел, тогда
 *    как известные кривые заведены самим составом библиотеки.
 *
 *  4. Негодный пароль зашифрованного ключа опознаётся по дополнению PKCS #7 и по устройству
 *    расшифрованной записи. Схема PBES2 признака подлинности не несёт, и различить негодный
 *    пароль от испорченного шифртекста ей нечем: оба отдаются одним отказом PASSWORD.
 *
 *  5. Записи ключей без пароля выходят байт в байт теми же, что у openssl издания 3:
 *    нулевое издание PrivateKeyInfo, открытый ключ внутри ECPrivateKey без повторения
 *    кривой, зерно Ed25519 строкой байтов в строке байтов. Иных способов записи стандарты
 *    дозволяют несколько, а сличение с эталоном возможно только при одном.
 *
 *  6. Соль зашифрованной записи берётся длиной в шестнадцать байтов, а не в восемь, как у
 *    openssl: раздел 4 RFC 8018 велит не меньше восьми, и большая соль стандарту не
 *    противоречит, а обороты PBKDF2 при чтении берутся из записи, а не подразумеваются.
 *
 *  7. Буферы записчика ASN.1 с секретным содержимым затираются через снятие постоянства
 *    у просмотра его накопителя (buffer(), а не data(): последнее пусто при отказе записи
 *    и при незакрытом элементе, и затирание на пути отказа через него не работало вовсе).
 *    Записчик хранит запись в обычной памяти и затирать её сам не умеет, а оставлять
 *    секретный ключ в освобождённой памяти нельзя; рост же его буфера затирает прежнюю
 *    память сам (asn1::Writer::grow), потому промежуточных копий записи не остаётся.
 *
 *  8. Подготовленный ключ (Signer) заводится один раз и не копируется. Разбор записи,
 *    проверки составляющих RSA делением, выработка открытой точки и предвычисления
 *    Монтгомери стоят у RSA-2048 вдвое дороже подписи, у ECDSA - вдвое дороже всего
 *    рукопожатия, и до круга 29 (22.09.2026) связь вела их на каждой подписи. Модули
 *    подписи на кривых держат указатель на кривую внутри ключа, потому копирование
 *    запрещено, а связи разделяют ключ общим указателем из подлинности. Закреплено
 *    проверкой KeysTest.Signer.
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные заголовочные файлы
 */
#include <new>
#include <cstring>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "sys/wipe.hpp"
#include "pem/pem.hpp"
#include "asn1/asn1.hpp"
#include "cipher/aes.hpp"
#include "cipher/mode.hpp"
#include "digest/hash.hpp"
#include "digest/hmac.hpp"
#include "digest/pbkdf2.hpp"
#include "entropy/entropy.hpp"
#include "agreement/x25519.hpp"
#include "curve/parameters.hpp"

/**
 * Подключаем заголовочный файл модуля
 */
#include "keys/keys.hpp"

/**
 * Используем стандартное пространство имён
 */
using namespace std;

/**
 * Пространство имён вспомогательных значений модуля
 */
namespace {
	/**
	 * Пространство имён библиотеки
	 */
	using namespace nts;
	/**
	 * Пространство имён модуля
	 */
	using namespace nts::keys;

	/**
	 * Затирание областей памяти берётся из открытого API библиотеки
	 */
	using nts::sys::wipe;

	/**
	 * Длина соли зашифрованной записи
	 */
	static constexpr size_t SALT = 16;
	/**
	 * Длина ключа Ed25519 и X25519
	 */
	static constexpr size_t CURVE25519 = 32;
	/**
	 * Наибольшее количество итераций PBKDF2, принимаемое из недоверенной записи
	 */
	static constexpr int64_t PBKDF2_MOST = 10000000;
	/**
	 * Длина блока и синхропосылки AES-CBC
	 */
	static constexpr size_t BLOCK = cipher::AES_BLOCK;

	/**
	 * Метка записи ECPrivateKey
	 */
	static const char * LABEL_EC = "EC PRIVATE KEY";
	/**
	 * Метка записи открытого ключа
	 */
	static const char * LABEL_PUBLIC = "PUBLIC KEY";
	/**
	 * Метка записи RSAPublicKey
	 */
	static const char * LABEL_RSA_PUBLIC = "RSA PUBLIC KEY";
	/**
	 * Метка записи RSAPrivateKey
	 */
	static const char * LABEL_RSA_SECRET = "RSA PRIVATE KEY";

	/**
	 * Опознаватель алгоритма Ed448 по RFC 8410
	 */
	static const char * OID_ED448 = "1.3.101.113";
	/**
	 * Опознаватель алгоритма X25519 по RFC 8410
	 */
	static const char * OID_X25519 = "1.3.101.110";
	/**
	 * Опознаватель алгоритма Ed25519 по RFC 8410
	 */
	static const char * OID_ED25519 = "1.3.101.112";
	/**
	 * Опознаватель алгоритма id-ecPublicKey по RFC 5480
	 */
	static const char * OID_EC = "1.2.840.10045.2.1";
	/**
	 * Опознаватель ключа SM2 по GB/T 32918 и RFC 8998
	 */
	static const char * OID_SM2 = "1.2.156.10197.1.301";
	/**
	 * Опознаватель ключа ГОСТ Р 34.10-2001
	 */
	static const char * OID_GOST2001 = "1.2.643.2.2.19";
	/**
	 * Опознаватель алгоритма rsaEncryption по RFC 8017
	 */
	static const char * OID_RSA = "1.2.840.113549.1.1.1";
	/**
	 * Опознаватель содержимого данных PKCS #7: раздел 4 RFC 2315
	 */
	static const char * OID_DATA = "1.2.840.113549.1.7.1";
	/**
	 * Опознаватель ключа ГОСТ Р 34.10-2012 длиной 256 разрядов
	 */
	static const char * OID_GOST256 = "1.2.643.7.1.1.1.1";
	/**
	 * Опознаватель ключа ГОСТ Р 34.10-2012 длиной 512 разрядов
	 */
	static const char * OID_GOST512 = "1.2.643.7.1.1.1.2";
	/**
	 * Опознаватель хеша SHA-1: раздел 2.2 RFC 8018, он же алгоритм DigestInfo имитовставки записи PKCS #12
	 */
	static const char * OID_DIGEST_SHA1 = "1.3.14.3.2.26";
	/**
	 * Опознаватель схемы PBES2 по RFC 8018
	 */
	static const char * OID_PBES2 = "1.2.840.113549.1.5.13";
	/**
	 * Опознаватель алгоритма id-RSASSA-PSS по RFC 4055: ключ, назначенный одной подписи RSASSA-PSS
	 */
	static const char * OID_RSAPSS = "1.2.840.113549.1.1.10";
	/**
	 * Опознаватель выработки ключа PBKDF2 по RFC 8018
	 */
	static const char * OID_PBKDF2 = "1.2.840.113549.1.5.12";
	/**
	 * Опознаватель имитовставки HMAC-SHA1: раздел 7.2.1 RFC 8018
	 */
	static const char * OID_HMAC_SHA1 = "1.2.840.113549.2.7";
	/**
	 * Опознаватель вида сертификата X.509 в мешке: раздел 4.2.3 RFC 7292
	 */
	static const char * OID_X509 = "1.2.840.113549.1.9.22.1";
	/**
	 * Опознаватель имитовставки HMAC-SHA224: раздел 7.2.2 RFC 8018
	 */
	static const char * OID_HMAC_SHA224 = "1.2.840.113549.2.8";
	/**
	 * Опознаватель имитовставки HMAC-SHA256: раздел 7.2.3 RFC 8018
	 */
	static const char * OID_HMAC_SHA256 = "1.2.840.113549.2.9";
	/**
	 * Опознаватель имитовставки HMAC-SHA384: раздел 7.2.4 RFC 8018
	 */
	static const char * OID_HMAC_SHA384 = "1.2.840.113549.2.10";
	/**
	 * Опознаватель имитовставки HMAC-SHA512: раздел 7.2.5 RFC 8018
	 */
	static const char * OID_HMAC_SHA512 = "1.2.840.113549.2.11";
	/**
	 * Опознаватель зашифрованного содержимого PKCS #7: раздел 13 RFC 2315
	 */
	static const char * OID_ENCRYPTED = "1.2.840.113549.1.7.6";
	/**
	 * Опознаватель ключа ML-DSA-44 по RFC 9881
	 */
	static const char * OID_MLDSA44 = "2.16.840.1.101.3.4.3.17";
	/**
	 * Опознаватель ключа ML-DSA-65 по RFC 9881
	 */
	static const char * OID_MLDSA65 = "2.16.840.1.101.3.4.3.18";
	/**
	 * Опознаватель ключа ML-DSA-87 по RFC 9881
	 */
	static const char * OID_MLDSA87 = "2.16.840.1.101.3.4.3.19";
	/**
	 * Опознаватель мешка ключа PKCS #12: раздел 4.2.1 RFC 7292
	 */
	static const char * OID_KEYBAG = "1.2.840.113549.1.12.10.1.1";
	/**
	 * Опознаватель мешка сертификата PKCS #12: раздел 4.2.3 RFC 7292
	 */
	static const char * OID_CERTBAG = "1.2.840.113549.1.12.10.1.3";
	/**
	 * Опознаватель мешка защищённого ключа PKCS #8: раздел 4.2.2 RFC 7292
	 */
	static const char * OID_SHROUDED = "1.2.840.113549.1.12.10.1.2";
	/**
	 * Опознаватель хеша SHA-224 по FIPS 180-4: алгоритм DigestInfo имитовставки записи PKCS #12
	 */
	static const char * OID_DIGEST_SHA224 = "2.16.840.1.101.3.4.2.4";
	/**
	 * Опознаватель хеша SHA-256 по FIPS 180-4: алгоритм DigestInfo имитовставки записи PKCS #12
	 */
	static const char * OID_DIGEST_SHA256 = "2.16.840.1.101.3.4.2.1";
	/**
	 * Опознаватель хеша SHA-384 по FIPS 180-4: алгоритм DigestInfo имитовставки записи PKCS #12
	 */
	static const char * OID_DIGEST_SHA384 = "2.16.840.1.101.3.4.2.2";
	/**
	 * Опознаватель хеша SHA-512 по FIPS 180-4: алгоритм DigestInfo имитовставки записи PKCS #12
	 */
	static const char * OID_DIGEST_SHA512 = "2.16.840.1.101.3.4.2.3";

	/**
	 * @brief Создаём тип данных разобранного ключа модуля
	 *
	 * @note Имя заведено своё по той же причине: key_t есть и в <sys/types.h>
	 *
	 */
	using key_t = keys::key_t;
	/**
	 * @brief Создаём тип данных отказов работы модуля
	 *
	 * @note Имя заведено своё намеренно: у glibc есть собственный error_t в глобальном
	 *       пространстве имён, и обращение к error_t из безымянного пространства выходило
	 *       бы двусмысленным
	 *
	 */
	using error_t = keys::error_t;

	/**
	 * @brief Имитовставка выработки ключа из пароля
	 *
	 */
	typedef struct Prf {
		// Опознаватель имитовставки по RFC 8018
		const char * oid = nullptr;
		// Алгоритм хеширования имитовставки
		digest::hash_t algorithm = digest::hash_t::NONE;
	} prf_t;
	/**
	 * Известные имитовставки выработки ключа из пароля
	 */
	static const prf_t PRFS[] = {
		// Имитовставка SHA1 по RFC 8018
		{"1.2.840.113549.2.7", digest::hash_t::SHA1},
		{"1.2.840.113549.2.8", digest::hash_t::SHA224},
		{"1.2.840.113549.2.9", digest::hash_t::SHA256},
		{"1.2.840.113549.2.10", digest::hash_t::SHA384},
		{"1.2.840.113549.2.11", digest::hash_t::SHA512}
	};

	/**
	 * @brief Шифр зашифрованной записи
	 *
	 */
	typedef struct Cipher {
		// Длина ключа шифра в разрядах
		size_t bits = 0;
		// Опознаватель шифра по RFC 8018
		const char * oid = nullptr;
	} cipher_t;
	/**
	 * Известные шифры зашифрованной записи: AES-CBC трёх длин ключа
	 */
	static const cipher_t CIPHERS[] = {
		// AES-CBC с ключом 128 разрядов
		{128, "2.16.840.1.101.3.4.1.2"},
		{192, "2.16.840.1.101.3.4.1.22"},
		{256, "2.16.840.1.101.3.4.1.42"}
	};

	/**
	 * @brief Функция затирания и освобождения набора байтов
	 *
	 * @param data затираемый набор байтов
	 *
	 */
	static __NTS_INLINE__ void __nts_erase__(vector <uint8_t> & data) noexcept {
		// Если набор байтов не пуст
		if(!data.empty())
			// Затираем содержимое набора байтов
			wipe(data.data(), data.size());
		// Пустой набор, которым подменяется затёртый
		vector <uint8_t> empty;
		// Освобождаем память затёртого набора: обмен памяти не выделяет
		data.swap(empty);
	}
	/**
	 * @brief Функция затирания буфера записчика
	 *
	 * @param writer записчик, буфер которого затирается
	 *
	 */
	static __NTS_INLINE__ void __nts_scrub__(asn1::writer_t & writer) noexcept {
		// Получаем просмотр накопителя записчика целиком: на пути отказа data() пуст
		const view_t data = writer.buffer();
		// Если буфер записчика не пуст
		if((data.data != nullptr) && (data.size > 0))
			// Затираем буфер: память буфера принадлежит записчику и постоянной не является
			wipe(const_cast <uint8_t *> (data.data), data.size);
		// Сбрасываем записчик
		writer.clear();
	}
	/**
	 * @brief Функция копирования области байтов в набор байтов
	 *
	 * @param data   копируемая область байтов
	 * @param size   размер копируемой области байтов
	 * @param result набор байтов, в который помещается итог копирования
	 * @return       признак успешности копирования: памяти достало
	 *
	 */
	static __NTS_INLINE__ bool __nts_copy__(const uint8_t * data, const size_t size, vector <uint8_t> & result) noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Копируем область байтов
			result.assign(data, data + size);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ копирования
			return false;
		}
		// Выводим успешность копирования
		return true;
	}
	/**
	 * @brief Функция переноса ключа с обменом содержимого
	 *
	 * @note Обмен памяти не выделяет, а прежнее содержимое места назначения
	 *       затирается вместе с источником при его уничтожении
	 *
	 * @param source ключ, содержимое которого переносится
	 * @param result ключ, в который помещается перенесённое содержимое
	 *
	 */
	static __NTS_INLINE__ void __nts_transfer__(key_t & source, key_t & result) noexcept {
		// Переносим вид ключа
		result.kind = source.kind;
		// Сбрасываем вид ключа у источника
		source.kind = kind_t::NONE;
		// Обмениваем первые координаты
		result.x.swap(source.x);
		// Обмениваем вторые координаты
		result.y.swap(source.y);
		// Обмениваем модули
		result.n.swap(source.n);
		// Обмениваем открытые показатели
		result.e.swap(source.e);
		// Обмениваем секретные составляющие
		result.d.swap(source.d);
		// Обмениваем первые сомножители
		result.p.swap(source.p);
		// Обмениваем вторые сомножители
		result.q.swap(source.q);
		// Обмениваем показатели dP
		result.dP.swap(source.dP);
		// Обмениваем показатели dQ
		result.dQ.swap(source.dQ);
		// Обмениваем опознаватели
		result.oid.swap(source.oid);
		// Обмениваем открытые ключи
		result.key.swap(source.key);
		// Обмениваем коэффициенты
		result.qInv.swap(source.qInv);
		// Обмениваем опознаватели хеша
		result.digest.swap(source.digest);
		// Обмениваем опознаватели алгоритма
		result.algorithm.swap(source.algorithm);
	}
	/**
	 * @brief Функция перевода отказа разборщика ASN.1 в отказ модуля
	 *
	 * @param error отказ разборщика ASN.1
	 * @return      отказ модуля
	 *
	 */
	static constexpr error_t __nts_translate__(const asn1::error_t error) noexcept {
		// Выводим отказ модуля: нехватка памяти отдаётся своим отказом, всё прочее - отказом устройства
		return ((error == asn1::error_t::MEMORY) ? error_t::MEMORY : error_t::STRUCTURE);
	}
	/**
	 * @brief Функция завершения записи с переносом её в набор байтов
	 *
	 * @param writer записчик, запись которого переносится
	 * @param result набор байтов, в который помещается запись
	 * @return       отказ завершения записи
	 *
	 */
	static __NTS_INLINE__ error_t __nts_finish__(asn1::writer_t & writer, vector <uint8_t> & result) noexcept {
		// Если запись завершилась отказом
		if(writer.error() != asn1::error_t::NONE)
			// Выводим переведённый отказ записи
			return ::__nts_translate__(writer.error());
		// Получаем просмотр собранной записи
		const view_t data = writer.data();
		// Если запись скопировать не удалось
		if(!::__nts_copy__(data.data, data.size, result))
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Выводим успешность завершения записи
		return error_t::NONE;
	}
	/**
	 * @brief Функция проверки принадлежности элемента заданной метке своего класса
	 *
	 * @param element     проверяемый элемент
	 * @param cls         ожидаемый класс метки
	 * @param tag         ожидаемый номер метки
	 * @param constructed ожидаемый признак составного вида
	 * @return            признак того, что элемент отвечает ожиданиям
	 *
	 */
	static constexpr bool __nts_tagged__(const asn1::element_t & element, const asn1::cls_t cls, const uint32_t tag, const bool constructed) noexcept {
		// Выводим итог сличения класса, номера метки и вида элемента
		return ((element.cls == cls) && (element.tag == tag) && (element.constructed == constructed));
	}
	/**
	 * @brief Функция разбора неотрицательного целого числа
	 *
	 * @param element разбираемый элемент
	 * @param result  набор байтов, в который помещается число без ведущих нулей
	 * @return        отказ разбора числа
	 *
	 */
	static __NTS_INLINE__ error_t __nts_unsigned_integer__(const asn1::element_t & element, vector <uint8_t> & result) noexcept {
		// Просмотр содержимого числа
		view_t value;
		// Итог разбора целого числа
		const asn1::error_t outcome = asn1::integer(element, value);
		// Если целое число разобрать не удалось
		if(outcome != asn1::error_t::NONE)
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(outcome);
		// Если число отрицательно
		if((value.size == 0) || ((value.data[0] & 0x80) != 0))
			// Выводим отказ негодного значения
			return error_t::VALUE;
		// Смещение значащей части числа: кратчайшая запись несёт не больше одного ведущего нуля
		const size_t offset = (((value.size > 1) && (value.data[0] == 0)) ? 1 : 0);
		// Если число скопировать не удалось
		if(!::__nts_copy__(value.data + offset, value.size - offset, result))
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Выводим успешность разбора числа
		return error_t::NONE;
	}
	/**
	 * @brief Функция записи неотрицательного целого числа
	 *
	 * @param writer записчик, в который помещается число
	 * @param value  записываемое число порядком от старшего байта к младшему
	 * @return       отказ записи числа
	 *
	 */
	static __NTS_INLINE__ error_t __nts_unsigned_integer__(asn1::writer_t & writer, const vector <uint8_t> & value) noexcept {
		// Смещение значащей части числа
		size_t offset = 0;
		/**
		 * Пропускаем ведущие нули: кодировка DER требует кратчайшей записи числа
		 */
		while((offset < value.size()) && (value[offset] == 0))
			// Пропускаем очередной ведущий ноль
			offset++;
		// Байты числа с местом под ведущий ноль знака
		vector <uint8_t> buffer;
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Если число нулевое
			if(offset == value.size())
				// Записываем один нулевой байт
				buffer.assign(1, 0);
			// Если старший разряд числа выставлен
			else if((value[offset] & 0x80) != 0) {
				// Заводим ведущий ноль знака
				buffer.assign(1, 0);
				// Дописываем значащую часть числа
				buffer.insert(buffer.end(), value.begin() + offset, value.end());
			// Если число записывается как есть
			} else buffer.assign(value.begin() + offset, value.end());
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		}
		// Записываем целое число
		writer.element(asn1::cls_t::UNIVERSAL, false, static_cast <uint32_t> (asn1::tag_t::INTEGER), view_t(buffer.data(), buffer.size()));
		// Затираем байты числа: оно вправе быть секретным
		::__nts_erase__(buffer);
		// Выводим итог записи
		return ((writer.error() == asn1::error_t::NONE) ? error_t::NONE : ::__nts_translate__(writer.error()));
	}
	/**
	 * @brief Функция разбора малого целого числа
	 *
	 * @param element разбираемый элемент
	 * @param result  место, в которое помещается число
	 * @return        отказ разбора числа
	 *
	 */
	static __NTS_INLINE__ error_t __nts_small_integer__(const asn1::element_t & element, int64_t & result) noexcept {
		// Итог разбора целого числа
		const asn1::error_t outcome = asn1::integer(element, result);
		// Выводим переведённый отказ разбора, если он есть
		return ((outcome == asn1::error_t::NONE) ? error_t::NONE : ::__nts_translate__(outcome));
	}
	/**
	 * @brief Функция разбора опознавателя объекта
	 *
	 * @param element разбираемый элемент
	 * @param result  место, в которое помещается опознаватель
	 * @return        отказ разбора опознавателя
	 *
	 */
	static __NTS_INLINE__ error_t __nts_identifier__(const asn1::element_t & element, string & result) noexcept {
		// Итог разбора опознавателя
		const asn1::error_t outcome = asn1::oid(element, result);
		// Выводим переведённый отказ разбора, если он есть
		return ((outcome == asn1::error_t::NONE) ? error_t::NONE : ::__nts_translate__(outcome));
	}
	/**
	 * @brief Функция копирования опознавателя в строку
	 *
	 * @param value  копируемый опознаватель
	 * @param result строка, в которую помещается опознаватель
	 * @return       признак успешности копирования: памяти достало
	 *
	 */
	static __NTS_INLINE__ bool __nts_store__(const char * value, string & result) noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Копируем опознаватель
			result.assign(value);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ копирования
			return false;
		}
		// Выводим успешность копирования
		return true;
	}
	/**
	 * @brief Функция записи опознавателя объекта из строки знаков
	 *
	 * @note Записчик принимает опознаватель строкой, а сборка строки из знаков
	 *       выделяет память: нехватка её отдаётся отказом
	 *
	 * @param writer записчик, в который помещается опознаватель
	 * @param value  записываемый опознаватель строкой знаков
	 * @return       отказ записи опознавателя
	 *
	 */
	static __NTS_INLINE__ error_t __nts_object__(asn1::writer_t & writer, const char * value) noexcept {
		// Опознаватель строкой
		string oid = "";
		// Если опознаватель скопировать не удалось
		if(!::__nts_store__(value, oid))
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Записываем опознаватель объекта
		writer.oid(oid);
		// Выводим итог записи
		return ((writer.error() == asn1::error_t::NONE) ? error_t::NONE : ::__nts_translate__(writer.error()));
	}
	/**
	 * @brief Функция разбора верхней записи с проверкой отсутствия хвоста
	 *
	 * @param der    разбираемая запись
	 * @param result место, в которое помещается набор верхней записи
	 * @return       отказ разбора верхней записи
	 *
	 */
	static __NTS_INLINE__ error_t __nts_outer__(const view_t & der, asn1::element_t & result) noexcept {
		// Если запись не передана
		if((der.data == nullptr) || (der.size == 0))
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Разборщик записи
		asn1::reader_t reader(der);
		// Если набор верхней записи разобрать не удалось
		if(!reader.next(asn1::tag_t::SEQUENCE, result) || !result.constructed)
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(reader.error());
		// Если после набора остался хвост
		if(!reader.empty())
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Выводим успешность разбора верхней записи
		return error_t::NONE;
	}
	/**
	 * @brief Функция разбора опознавателя алгоритма с настройками
	 *
	 * @param reader    разборщик, из которого берётся набор алгоритма
	 * @param algorithm место, в которое помещается опознаватель алгоритма
	 * @param params    место, в которое помещаются настройки алгоритма
	 * @param present   место, в которое помещается признак наличия настроек
	 * @return          отказ разбора опознавателя алгоритма
	 *
	 */
	static __NTS_INLINE__ error_t __nts_algorithm_identifier__(asn1::reader_t & reader, string & algorithm, asn1::element_t & params, bool & present) noexcept {
		// Сбрасываем признак наличия настроек
		present = false;
		// Набор алгоритма
		asn1::element_t element;
		// Если набор алгоритма разобрать не удалось
		if(!reader.next(asn1::tag_t::SEQUENCE, element) || !element.constructed)
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(reader.error());
		// Разборщик содержимого набора алгоритма
		asn1::reader_t items = reader.enter(element);
		// Если опознаватель алгоритма разобрать не удалось
		if(!items.next(asn1::tag_t::OBJECT, element))
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(items.error());
		// Итог разбора опознавателя алгоритма
		const error_t outcome = ::__nts_identifier__(element, algorithm);
		// Если опознаватель алгоритма разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Если настройки алгоритма записаны
		if(!items.empty()){
			// Если настройки алгоритма разобрать не удалось
			if(!items.next(params))
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(items.error());
			// Устанавливаем признак наличия настроек
			present = true;
			// Если после настроек остался хвост
			if(!items.empty())
				// Выводим отказ устройства записи
				return error_t::STRUCTURE;
		}
		// Выводим успешность разбора опознавателя алгоритма
		return error_t::NONE;
	}
	/**
	 * @brief Функция разбора настроек ключа ГОСТ
	 *
	 * @details Раздел 2.1 RFC 9215: набор из опознавателя кривой и, необязательно,
	 *          опознавателя хеша.
	 *
	 * @param params разбираемые настройки ключа
	 * @param key    ключ, в который помещаются опознаватели
	 * @return       отказ разбора настроек
	 *
	 */
	static __NTS_INLINE__ error_t __nts_gost_parameters__(const asn1::element_t & params, key_t & key) noexcept {
		// Если настройки записаны не набором
		if(!::__nts_tagged__(params, asn1::cls_t::UNIVERSAL, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), true))
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Разборщик содержимого набора настроек
		asn1::reader_t items(params.content);
		// Разбираемый элемент настроек
		asn1::element_t element;
		// Если опознаватель кривой разобрать не удалось
		if(!items.next(asn1::tag_t::OBJECT, element))
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Итог разбора опознавателя кривой
		error_t outcome = ::__nts_identifier__(element, key.oid);
		// Если опознаватель кривой разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Если опознаватель хеша записан
		if(!items.empty()){
			// Если опознаватель хеша разобрать не удалось
			if(!items.next(asn1::tag_t::OBJECT, element))
				// Выводим отказ алгоритма
				return error_t::ALGORITHM;
			// Итог разбора опознавателя хеша
			outcome = ::__nts_identifier__(element, key.digest);
			// Если опознаватель хеша разобрать не удалось
			if(outcome != error_t::NONE)
				// Выводим отказ разбора
				return outcome;
			// Если после опознавателя хеша остался хвост
			if(!items.empty())
				// Выводим отказ алгоритма
				return error_t::ALGORITHM;
		}
		// Выводим успешность разбора настроек
		return error_t::NONE;
	}
	/**
	 * @brief Функция записи настроек алгоритма ключа
	 *
	 * @param writer записчик, в который помещается набор алгоритма
	 * @param key    записываемый ключ
	 * @return       отказ записи набора алгоритма
	 *
	 */
	static __NTS_INLINE__ error_t __nts_algorithm_identifier__(asn1::writer_t & writer, const key_t & key) noexcept {
		// Открываем набор алгоритма
		writer.open(asn1::tag_t::SEQUENCE);
		/**
		 * Определяем вид ключа по опознавателю
		 */
		switch(static_cast <uint8_t> (key.kind)){
			// Если записывается ключ RSA
			case static_cast <uint8_t> (kind_t::RSA): {
				// Записываем опознаватель алгоритма
				::__nts_object__(writer, OID_RSA);
				// Записываем пустые настройки: раздел 2.3.1 RFC 3279
				writer.nothing();
			} break;
			// Если записывается ключ EC
			case static_cast <uint8_t> (kind_t::EC): {
				// Записываем опознаватель алгоритма
				::__nts_object__(writer, OID_EC);
				// Записываем именованную кривую
				writer.oid(key.oid);
			} break;
			// Если записывается ключ Ed25519
			case static_cast <uint8_t> (kind_t::ED25519):
				// Записываем опознаватель алгоритма: настроек у него нет
				::__nts_object__(writer, OID_ED25519);
			break;
			// Если записывается ключ Ed448
			case static_cast <uint8_t> (kind_t::ED448):
				// Записываем опознаватель алгоритма: настроек у него нет
				::__nts_object__(writer, OID_ED448);
			break;
			// Если записывается ключ X25519
			case static_cast <uint8_t> (kind_t::X25519):
				// Записываем опознаватель алгоритма: настроек у него нет
				::__nts_object__(writer, OID_X25519);
			break;
			// Если записывается ключ ML-DSA: настроек у него нет (раздел 5 RFC 9881)
			case static_cast <uint8_t> (kind_t::MLDSA):
				// Записываем опознаватель алгоритма ключа
				writer.oid(key.algorithm);
			break;
			// Если записывается ключ ГОСТ
			case static_cast <uint8_t> (kind_t::GOST): {
				// Записываем опознаватель алгоритма
				writer.oid(key.algorithm);
				// Открываем набор настроек
				writer.open(asn1::tag_t::SEQUENCE);
				// Записываем опознаватель кривой
				writer.oid(key.oid);
				// Если опознаватель хеша задан
				if(!key.digest.empty())
					// Записываем опознаватель хеша
					writer.oid(key.digest);
				// Закрываем набор настроек
				writer.close();
			} break;
			// Если вид ключа не установлен
			default:
				// Выводим отказ пустого ключа
				return error_t::EMPTY;
		}
		// Закрываем набор алгоритма
		writer.close();
		// Выводим итог записи
		return ((writer.error() == asn1::error_t::NONE) ? error_t::NONE : ::__nts_translate__(writer.error()));
	}
	/**
	 * @brief Функция установки кривой по опознавателю ключа
	 *
	 * @param key   ключ, кривая которого устанавливается
	 * @param curve место, в которое помещается кривая
	 * @return      отказ установки кривой
	 *
	 */
	static __NTS_INLINE__ error_t __nts_curve_of__(const key_t & key, curve::curve_t & curve) noexcept {
		// Если кривую по опознавателю установить не удалось
		if(key.oid.empty() || !curve::parameters(key.oid, curve))
			// Выводим отказ кривой
			return error_t::CURVE;
		// Выводим успешность установки кривой
		return error_t::NONE;
	}
	/**
	 * @brief Функция разбора несжатой точки по разделу 2.2 RFC 5480
	 *
	 * @param data  разбираемая запись точки
	 * @param curve кривая, которой обязана принадлежать точка
	 * @param x     место, в которое помещается первая координата
	 * @param y     место, в которое помещается вторая координата
	 * @return      отказ разбора точки
	 *
	 */
	static __NTS_INLINE__ error_t __nts_point_of__(const view_t & data, const curve::curve_t & curve, vector <uint8_t> & x, vector <uint8_t> & y) noexcept {
		// Размер координаты точки кривой
		const size_t size = curve.size();
		// Если запись точки не несёт признака несжатой записи и двух координат
		if((data.data == nullptr) || (data.size != (1 + (size * 2))) || (data.data[0] != 0x04))
			// Выводим отказ негодного значения
			return error_t::VALUE;
		// Точка, которой проверяется принадлежность кривой
		curve::point_t point;
		// Если точка кривой не принадлежит
		if(!curve.point(view_t(data.data + 1, size), view_t(data.data + 1 + size, size), point))
			// Выводим отказ кривой
			return error_t::CURVE;
		// Если координаты скопировать не удалось
		if(!::__nts_copy__(data.data + 1, size, x) || !::__nts_copy__(data.data + 1 + size, size, y))
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Выводим успешность разбора точки
		return error_t::NONE;
	}
	/**
	 * @brief Функция разворота порядка байтов
	 *
	 * @param data   разворачиваемая область байтов
	 * @param size   размер разворачиваемой области байтов
	 * @param result набор байтов, в который помещается итог разворота
	 * @return       признак успешности разворота: памяти достало
	 *
	 */
	static __NTS_INLINE__ bool __nts_reverse__(const uint8_t * data, const size_t size, vector <uint8_t> & result) noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Выделяем место под итог разворота
			result.assign(size, 0);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ разворота
			return false;
		}
		/**
		 * Переносим байты области в обратном порядке
		 */
		for(size_t i = 0; i < size; i++)
			// Переносим очередной байт
			result[i] = data[size - i - 1];
		// Выводим успешность разворота
		return true;
	}
	/**
	 * @brief Функция сличения двух наборов байтов за постоянное время
	 *
	 * @param first  первый набор байтов
	 * @param second второй набор байтов
	 * @return       признак совпадения наборов байтов
	 *
	 */
	static __NTS_INLINE__ bool __nts_same__(const vector <uint8_t> & first, const vector <uint8_t> & second) noexcept {
		// Если размеры наборов различны
		if(first.size() != second.size())
			// Выводим несовпадение
			return false;
		// Накопленное различие наборов
		uint8_t difference = 0;
		/**
		 * Сличаем байты областей за постоянное время
		 */
		for(size_t i = 0; i < first.size(); i++)
			// Накапливаем различие очередных байтов
			difference |= (first[i] ^ second[i]);
		// Выводим совпадение наборов
		return (difference == 0);
	}
	/**
	 * @brief Функция проверки согласованности составляющих ключа RSA
	 *
	 * @param key проверяемый ключ
	 * @return    отказ проверки ключа
	 *
	 */
	static __NTS_INLINE__ error_t __nts_check_rsa__(const key_t & key) noexcept {
		// Примитив RSA, которым проверяется ключ
		sign::rsa_t rsa;
		// Если ключ примитивом не принят
		if(!key.load(rsa))
			// Выводим отказ негодного значения
			return error_t::VALUE;
		// Выводим успешность проверки
		return error_t::NONE;
	}
	/**
	 * @brief Функция выведения открытой части ключа из секретной со сличением
	 *
	 * @details Открытая часть выводится из секретной всегда; записанная в файле
	 *          лишь сличается с выведенной, а при отсутствии - заполняется ею.
	 *
	 * @param key ключ, открытая часть которого выводится
	 * @return    отказ выведения открытой части
	 *
	 */
	static __NTS_NO_INLINE__ error_t __nts_derive__(key_t & key) noexcept {
		/**
		 * Определяем вид ключа по опознавателю
		 */
		switch(static_cast <uint8_t> (key.kind)){
			// Если выводится ключ RSA
			case static_cast <uint8_t> (kind_t::RSA):
				// Выводим итог проверки согласованности составляющих
				return ::__nts_check_rsa__(key);
			// Если выводится ключ EC либо ГОСТ
			case static_cast <uint8_t> (kind_t::EC):
			case static_cast <uint8_t> (kind_t::GOST): {
				// Кривая ключа
				curve::curve_t curve;
				// Примитивы, которыми выводится открытая часть
				sign::ecdsa_t ecdsa;
				// Примитив ГОСТ, которым выводится открытая часть
				sign::gost_t gost;
				// Признак ключа EC
				const bool elliptic = (key.kind == kind_t::EC);
				// Если ключ примитивом не принят
				if(elliptic ? !key.load(ecdsa, curve) : !key.load(gost, curve))
					// Выводим отказ: кривая неизвестна либо скаляр негоден
					return (curve.ready() ? error_t::VALUE : error_t::CURVE);
				// Если секретной части нет, открытая проверена самим примитивом
				if(!key.secret())
					// Выводим успешность выведения
					return error_t::NONE;
				// Места, в которые помещаются координаты выведенной точки
				uint8_t x[math::NUMBER_SIZE], y[math::NUMBER_SIZE];
				// Размер координаты точки кривой
				const size_t size = curve.size();
				// Если координаты выведенной точки получить не удалось
				if(elliptic ? !ecdsa.key(x, y, size) : !gost.key(x, y, size))
					// Выводим отказ негодного значения
					return error_t::VALUE;
				// Если открытая часть в ключе записана
				if(!key.x.empty() || !key.y.empty()){
					// Выведенные координаты
					vector <uint8_t> dx, dy;
					// Если координаты скопировать не удалось
					if(!::__nts_copy__(x, size, dx) || !::__nts_copy__(y, size, dy))
						// Выводим отказ нехватки памяти
						return error_t::MEMORY;
					// Выводим итог сличения записанной открытой части с выведенной
					return ((::__nts_same__(dx, key.x) && ::__nts_same__(dy, key.y)) ? error_t::NONE : error_t::VALUE);
				}
				// Если координаты скопировать не удалось
				if(!::__nts_copy__(x, size, key.x) || !::__nts_copy__(y, size, key.y))
					// Выводим отказ нехватки памяти
					return error_t::MEMORY;
				// Выводим успешность выведения
				return error_t::NONE;
			}
			// Если выводится ключ X25519 либо Ed25519
			case static_cast <uint8_t> (kind_t::X25519):
			case static_cast <uint8_t> (kind_t::ED25519): {
				// Если секретной части нет
				if(!key.secret()){
					// Если открытый ключ записан не своей длиной
					if(key.key.size() != CURVE25519)
						// Выводим отказ негодного значения
						return error_t::VALUE;
					// Если ключ подписи Ed25519
					if(key.kind == kind_t::ED25519){
						// Примитив Ed25519, которым проверяется точка
						sign::ed25519_t ed25519;
						// Если открытый ключ примитивом не принят
						if(!key.load(ed25519))
							// Выводим отказ негодного значения
							return error_t::VALUE;
					}
					// Выводим успешность выведения
					return error_t::NONE;
				}
				// Если зерно записано не своей длиной
				if(key.d.size() != CURVE25519)
					// Выводим отказ негодного значения
					return error_t::VALUE;
				// Место, в которое помещается выведенный открытый ключ
				uint8_t point[CURVE25519];
				// Если ключ подписи Ed25519
				if(key.kind == kind_t::ED25519){
					// Примитив Ed25519, которым выводится открытый ключ
					sign::ed25519_t ed25519;
					// Если зерно примитивом не принято либо открытый ключ получить не удалось
					if(!key.load(ed25519) || !ed25519.key(point, sizeof(point)))
						// Выводим отказ негодного значения
						return error_t::VALUE;
				// Если открытый ключ X25519 вывести не удалось
				} else if(!agreement::x25519(view_t(key.d.data(), key.d.size()), point))
					// Выводим отказ негодного значения
					return error_t::VALUE;
				// Если открытая часть в ключе записана
				if(!key.key.empty()){
					// Выведенный открытый ключ
					vector <uint8_t> derived;
					// Если открытый ключ скопировать не удалось
					if(!::__nts_copy__(point, sizeof(point), derived))
						// Выводим отказ нехватки памяти
						return error_t::MEMORY;
					// Выводим итог сличения записанной открытой части с выведенной
					return (::__nts_same__(derived, key.key) ? error_t::NONE : error_t::VALUE);
				}
				// Если открытый ключ скопировать не удалось
				if(!::__nts_copy__(point, sizeof(point), key.key))
					// Выводим отказ нехватки памяти
					return error_t::MEMORY;
				// Выводим успешность выведения
				return error_t::NONE;
			}
			// Если выводится ключ Ed448
			case static_cast <uint8_t> (kind_t::ED448): {
				// Если секретной части нет
				if(!key.secret()){
					// Если открытый ключ записан не своей длиной
					if(key.key.size() != sign::ed448_t::KEY_SIZE)
						// Выводим отказ негодного значения
						return error_t::VALUE;
					// Примитив Ed448, которым проверяется точка
					sign::ed448_t ed448;
					// Если открытый ключ примитивом не принят
					if(!ed448.key(view_t(key.key.data(), key.key.size())))
						// Выводим отказ негодного значения
						return error_t::VALUE;
					// Выводим успешность выведения
					return error_t::NONE;
				}
				// Если зерно записано не своей длиной
				if(key.d.size() != sign::ed448_t::KEY_SIZE)
					// Выводим отказ негодного значения
					return error_t::VALUE;
				// Примитив Ed448, которым выводится открытый ключ
				sign::ed448_t ed448;
				// Место, в которое помещается выведенный открытый ключ
				uint8_t point[sign::ed448_t::KEY_SIZE];
				// Если зерно примитивом не принято либо открытый ключ получить не удалось
				if(!ed448.secret(view_t(key.d.data(), key.d.size())) || !ed448.key(point, sizeof(point)))
					// Выводим отказ негодного значения
					return error_t::VALUE;
				// Если открытая часть в ключе записана
				if(!key.key.empty()){
					// Выведенный открытый ключ
					vector <uint8_t> derived;
					// Если открытый ключ скопировать не удалось
					if(!::__nts_copy__(point, sizeof(point), derived))
						// Выводим отказ нехватки памяти
						return error_t::MEMORY;
					// Выводим итог сличения записанной открытой части с выведенной
					return (::__nts_same__(derived, key.key) ? error_t::NONE : error_t::VALUE);
				}
				// Если открытый ключ скопировать не удалось
				if(!::__nts_copy__(point, sizeof(point), key.key))
					// Выводим отказ нехватки памяти
					return error_t::MEMORY;
				// Выводим успешность выведения
				return error_t::NONE;
			}
			// Если выводится ключ ML-DSA
			case static_cast <uint8_t> (kind_t::MLDSA): {
				// Если секретной части нет
				if(!key.secret()){
					// Если размер записи не отвечает ни одному набору
					if((key.key.size() != 1312) && (key.key.size() != 1952) && (key.key.size() != 2592))
						// Выводим отказ негодного значения
						return error_t::VALUE;
					// Примитив ML-DSA, которым проверяется запись
					sign::mldsa_t mldsa;
					// Выводим итог проверки записи открытого ключа
					return (key.load(mldsa) ? error_t::NONE : error_t::VALUE);
				}
				// Примитив ML-DSA, которым выводится открытая часть
				sign::mldsa_t mldsa;
				// Если ключ примитивом не принят
				if(!key.load(mldsa))
					// Выводим отказ негодного значения
					return error_t::VALUE;
				// Записываем выведенную открытую часть
				uint8_t exposed[2592];
				// Если открытую часть вывести не удалось
				if(!mldsa.key(exposed, sizeof(exposed)))
					// Выводим отказ негодного значения
					return error_t::VALUE;
				// Размер открытой части набора ключа
				const size_t size = sign::mldsa_t::publicSize(mldsa.set());
				// Если открытая часть в ключе записана
				if(!key.key.empty()){
					// Выведенная открытая часть
					vector <uint8_t> derived;
					// Если открытую часть скопировать не удалось
					if(!::__nts_copy__(exposed, size, derived))
						// Выводим отказ нехватки памяти
						return error_t::MEMORY;
					// Выводим итог сличения записанной открытой части с выведенной
					return (::__nts_same__(derived, key.key) ? error_t::NONE : error_t::VALUE);
				}
				// Если открытую часть скопировать не удалось
				if(!::__nts_copy__(exposed, size, key.key))
					// Выводим отказ нехватки памяти
					return error_t::MEMORY;
				// Выводим успешность выведения
				return error_t::NONE;
			}
		}
		// Выводим отказ пустого ключа
		return error_t::EMPTY;
	}
	/**
	 * @brief Функция разбора набора целых чисел RSA
	 *
	 * @param der   разбираемая запись
	 * @param count ожидаемое количество целых чисел
	 * @param items места, в которые помещаются числа
	 * @return      отказ разбора набора
	 *
	 */
	static __NTS_INLINE__ error_t __nts_rsa_integers__(const view_t & der, const size_t count, vector <uint8_t> ** items) noexcept {
		// Набор верхней записи
		asn1::element_t sequence;
		// Итог разбора верхней записи
		error_t outcome = ::__nts_outer__(der, sequence);
		// Если верхнюю запись разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Разборщик содержимого набора
		asn1::reader_t fields(sequence.content);
		/**
		 * Разбираем целые числа набора подряд
		 */
		for(size_t i = 0; i < count; i++){
			// Очередное поле набора
			asn1::element_t field;
			// Если очередное целое число разобрать не удалось
			if(!fields.next(asn1::tag_t::INTEGER, field))
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(fields.error());
			// Если поле есть издание записи
			if(items[i] == nullptr){
				// Издание записи
				int64_t version = -1;
				// Итог разбора издания записи
				outcome = ::__nts_small_integer__(field, version);
				// Если издание записи разобрать не удалось
				if(outcome != error_t::NONE)
					// Выводим отказ разбора
					return outcome;
				// Если издание записи не нулевое: дополнительных сомножителей библиотека не ведёт
				if(version != 0)
					// Выводим отказ устройства записи
					return error_t::STRUCTURE;
			// Если поле есть составляющая ключа
			} else {
				// Итог разбора составляющей ключа
				outcome = ::__nts_unsigned_integer__(field, * items[i]);
				// Если составляющую ключа разобрать не удалось
				if(outcome != error_t::NONE)
					// Выводим отказ разбора
					return outcome;
			}
		}
		// Если после чисел остался хвост
		if(!fields.empty())
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Выводим успешность разбора набора
		return error_t::NONE;
	}
	/**
	 * @brief Функция разбора записи RSAPublicKey
	 *
	 * @param der разбираемая запись
	 * @param key ключ, в который помещается итог разбора
	 * @return    отказ разбора записи
	 *
	 */
	static __NTS_INLINE__ error_t __nts_rsa_public__(const view_t & der, key_t & key) noexcept {
		// Места составляющих открытого ключа
		vector <uint8_t> * items[] = {&key.n, &key.e};
		// Итог разбора набора целых чисел
		const error_t outcome = ::__nts_rsa_integers__(der, 2, items);
		// Если набор разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Устанавливаем вид ключа
		key.kind = kind_t::RSA;
		// Выводим итог проверки согласованности составляющих
		return ::__nts_check_rsa__(key);
	}
	/**
	 * @brief Функция разбора записи RSAPrivateKey
	 *
	 * @param der разбираемая запись
	 * @param key ключ, в который помещается итог разбора
	 * @return    отказ разбора записи
	 *
	 */
	static __NTS_INLINE__ error_t __nts_rsa_secret__(const view_t & der, key_t & key) noexcept {
		// Места составляющих секретного ключа: издание записи места не имеет
		vector <uint8_t> * items[] = {nullptr, &key.n, &key.e, &key.d, &key.p, &key.q, &key.dP, &key.dQ, &key.qInv};
		// Итог разбора набора целых чисел
		const error_t outcome = ::__nts_rsa_integers__(der, 9, items);
		// Если набор разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Устанавливаем вид ключа
		key.kind = kind_t::RSA;
		// Выводим итог проверки согласованности составляющих
		return ::__nts_check_rsa__(key);
	}
	/**
	 * @brief Функция записи набора целых чисел RSA
	 *
	 * @param key    записываемый ключ
	 * @param secret признак записи секретного ключа
	 * @param writer записчик, в который помещается набор
	 * @return       отказ записи набора
	 *
	 */
	static __NTS_INLINE__ error_t __nts_rsa_integers__(const key_t & key, const bool secret, asn1::writer_t & writer) noexcept {
		// Если ключ не RSA либо не несёт нужной части
		if((key.kind != kind_t::RSA) || key.n.empty() || key.e.empty() || (secret && !key.secret()))
			// Выводим отказ пустого ключа
			return error_t::EMPTY;
		// Открываем набор составляющих ключа
		writer.open(asn1::tag_t::SEQUENCE);
		// Если записывается секретный ключ
		if(secret)
			// Записываем издание записи: без дополнительных сомножителей
			writer.integer(0);
		// Составляющие ключа в порядке записи
		const vector <uint8_t> * items[] = {&key.n, &key.e, &key.d, &key.p, &key.q, &key.dP, &key.dQ, &key.qInv};
		// Количество записываемых составляющих
		const size_t count = (secret ? 8 : 2);
		/**
		 * Записываем составляющие ключа в запись подряд
		 */
		for(size_t i = 0; i < count; i++){
			// Итог записи очередной составляющей
			const error_t outcome = ::__nts_unsigned_integer__(writer, * items[i]);
			// Если составляющую записать не удалось
			if(outcome != error_t::NONE)
				// Выводим отказ записи
				return outcome;
		}
		// Закрываем набор составляющих ключа
		writer.close();
		// Выводим итог записи
		return ((writer.error() == asn1::error_t::NONE) ? error_t::NONE : ::__nts_translate__(writer.error()));
	}
	/**
	 * @brief Функция разбора записи ECPrivateKey по RFC 5915
	 *
	 * @param der     разбираемая запись
	 * @param wrapped признак записи внутри обёртки PrivateKeyInfo с уже известной кривой
	 * @param key     ключ, в который помещается итог разбора
	 * @return        отказ разбора записи
	 *
	 */
	static __NTS_NO_INLINE__ error_t __nts_ec_secret__(const view_t & der, const bool wrapped, key_t & key) noexcept {
		// Набор верхней записи
		asn1::element_t sequence;
		// Итог разбора верхней записи
		error_t outcome = ::__nts_outer__(der, sequence);
		// Если верхнюю запись разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Разборщик содержимого набора
		asn1::reader_t fields(sequence.content);
		// Разбираемый элемент набора
		asn1::element_t element;
		// Если издание записи разобрать не удалось
		if(!fields.next(asn1::tag_t::INTEGER, element))
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(fields.error());
		// Издание записи
		int64_t version = -1;
		// Итог разбора издания записи
		outcome = ::__nts_small_integer__(element, version);
		// Если издание записи разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Если издание записи не единица: раздел 3 RFC 5915 иного не дозволяет
		if(version != 1)
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Если секретный скаляр разобрать не удалось
		if(!fields.next(asn1::tag_t::OCTET_STRING, element) || element.constructed)
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(fields.error());
		// Если секретный скаляр пуст
		if(element.content.size == 0)
			// Выводим отказ негодного значения
			return error_t::VALUE;
		// Если секретный скаляр скопировать не удалось
		if(!::__nts_copy__(element.content.data, element.content.size, key.d))
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Признак наличия именованной кривой в записи
		bool named = false;
		// Если необязательные поля записаны
		if(!fields.empty()){
			// Если очередное поле разобрать не удалось
			if(!fields.next(element))
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(fields.error());
			// Признак неразобранного поля
			bool pending = true;
			// Если поле есть настройки кривой
			if(::__nts_tagged__(element, asn1::cls_t::CONTEXT, 0, true)){
				// Разборщик содержимого настроек кривой
				asn1::reader_t inner = fields.enter(element);
				// Если опознаватель кривой разобрать не удалось: явные параметры кривой не принимаются
				if(!inner.next(asn1::tag_t::OBJECT, element))
					// Выводим отказ кривой
					return error_t::CURVE;
				// Опознаватель кривой из записи
				string oid;
				// Итог разбора опознавателя кривой
				outcome = ::__nts_identifier__(element, oid);
				// Если опознаватель кривой разобрать не удалось
				if(outcome != error_t::NONE)
					// Выводим отказ разбора
					return outcome;
				// Если после опознавателя кривой остался хвост
				if(!inner.empty())
					// Выводим отказ устройства записи
					return error_t::STRUCTURE;
				// Если кривая обёртки не сошлась с кривой записи
				if(wrapped && (key.oid.compare(oid) != 0))
					// Выводим отказ кривой
					return error_t::CURVE;
				// Устанавливаем опознаватель кривой: обмен памяти не выделяет
				key.oid.swap(oid);
				// Устанавливаем признак наличия именованной кривой
				named = true;
				// Снимаем признак неразобранного поля
				pending = false;
				// Если запись продолжается
				if(!fields.empty()){
					// Если очередное поле разобрать не удалось
					if(!fields.next(element))
						// Выводим переведённый отказ разбора
						return ::__nts_translate__(fields.error());
					// Устанавливаем признак неразобранного поля
					pending = true;
				}
			}
			// Если поле есть открытый ключ
			if(pending && ::__nts_tagged__(element, asn1::cls_t::CONTEXT, 1, true)){
				// Кривая ключа
				curve::curve_t curve;
				// Итог установки кривой
				outcome = ::__nts_curve_of__(key, curve);
				// Если кривую установить не удалось
				if(outcome != error_t::NONE)
					// Выводим отказ установки
					return outcome;
				// Разборщик содержимого открытого ключа
				asn1::reader_t inner = fields.enter(element);
				// Если строку битов открытого ключа разобрать не удалось
				if(!inner.next(asn1::tag_t::BIT_STRING, element))
					// Выводим переведённый отказ разбора
					return ::__nts_translate__(inner.error());
				// Если после строки битов остался хвост
				if(!inner.empty())
					// Выводим отказ устройства записи
					return error_t::STRUCTURE;
				// Просмотр байтов открытого ключа
				view_t bytes;
				// Количество неиспользуемых разрядов последнего байта
				uint8_t unused = 0;
				// Итог разбора строки битов
				const asn1::error_t parsed = asn1::bits(element, bytes, unused);
				// Если строку битов разобрать не удалось либо разряды не заняты целиком
				if((parsed != asn1::error_t::NONE) || (unused != 0))
					// Выводим отказ разбора
					return ((parsed == asn1::error_t::NONE) ? error_t::STRUCTURE : ::__nts_translate__(parsed));
				// Итог разбора точки открытого ключа
				outcome = ::__nts_point_of__(bytes, curve, key.x, key.y);
				// Если точку открытого ключа разобрать не удалось
				if(outcome != error_t::NONE)
					// Выводим отказ разбора
					return outcome;
			// Если поле не опознано
			} else if(pending)
				// Выводим отказ устройства записи
				return error_t::STRUCTURE;
			// Если после полей остался хвост
			if(!fields.empty())
				// Выводим отказ устройства записи
				return error_t::STRUCTURE;
		}
		// Если кривой запись не несёт, а объявить её больше нечему
		if(!wrapped && !named)
			// Выводим отказ кривой
			return error_t::CURVE;
		// Устанавливаем вид ключа
		key.kind = kind_t::EC;
		// Выводим итог выведения открытой части ключа
		return ::__nts_derive__(key);
	}
	/**
	 * @brief Функция записи ECPrivateKey по RFC 5915
	 *
	 * @param key    записываемый ключ
	 * @param named  признак записи именованной кривой внутри
	 * @param writer записчик, в который помещается запись
	 * @return       отказ записи
	 *
	 */
	static __NTS_NO_INLINE__ error_t __nts_ec_secret__(const key_t & key, const bool named, asn1::writer_t & writer) noexcept {
		// Если ключ не EC либо не несёт нужной части
		if((key.kind != kind_t::EC) || !key.secret() || key.x.empty() || key.y.empty())
			// Выводим отказ пустого ключа
			return error_t::EMPTY;
		// Кривая ключа
		curve::curve_t curve;
		// Итог установки кривой
		const error_t outcome = ::__nts_curve_of__(key, curve);
		// Если кривую установить не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ установки
			return outcome;
		// Размер координаты точки кривой
		const size_t size = curve.size();
		// Если скаляр либо координаты записаны не размером кривой
		if((key.d.size() > size) || (key.x.size() != size) || (key.y.size() != size))
			// Выводим отказ негодного значения
			return error_t::VALUE;
		// Скаляр, дополненный ведущими нулями до размера кривой, и несжатая точка
		vector <uint8_t> scalar, point;
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Заводим ведущие нули скаляра
			scalar.assign(size - key.d.size(), 0);
			// Дописываем скаляр
			scalar.insert(scalar.end(), key.d.begin(), key.d.end());
			// Заводим признак несжатой записи точки
			point.assign(1, 0x04);
			// Дописываем первую координату
			point.insert(point.end(), key.x.begin(), key.x.end());
			// Дописываем вторую координату
			point.insert(point.end(), key.y.begin(), key.y.end());
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Затираем скаляр
			::__nts_erase__(scalar);
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		}
		// Открываем набор записи
		writer.open(asn1::tag_t::SEQUENCE);
		// Записываем издание записи
		writer.integer(1);
		// Записываем секретный скаляр
		writer.octets(view_t(scalar.data(), scalar.size()));
		// Если кривая записывается внутри
		if(named){
			// Открываем настройки кривой
			writer.open(asn1::cls_t::CONTEXT, 0);
			// Записываем опознаватель кривой
			writer.oid(key.oid);
			// Закрываем настройки кривой
			writer.close();
		}
		// Открываем открытый ключ
		writer.open(asn1::cls_t::CONTEXT, 1);
		// Записываем несжатую точку
		writer.bits(view_t(point.data(), point.size()));
		// Закрываем открытый ключ
		writer.close();
		// Закрываем набор записи
		writer.close();
		// Затираем скаляр
		::__nts_erase__(scalar);
		// Выводим итог записи
		return ((writer.error() == asn1::error_t::NONE) ? error_t::NONE : ::__nts_translate__(writer.error()));
	}
	/**
	 * @brief Функция разбора зерна Ed25519 либо X25519 по разделу 7 RFC 8410
	 *
	 * @param der  разбираемая запись CurvePrivateKey
	 * @param kind вид разбираемого ключа записи
	 * @param key  ключ, в который помещается итог разбора
	 * @return     отказ разбора записи
	 *
	 */
	static __NTS_INLINE__ error_t __nts_seed_secret__(const view_t & der, const kind_t kind, key_t & key) noexcept {
		// Если запись не передана
		if((der.data == nullptr) || (der.size == 0))
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Разборщик записи
		asn1::reader_t reader(der);
		// Строка байтов зерна
		asn1::element_t element;
		// Если строку байтов зерна разобрать не удалось
		if(!reader.next(asn1::tag_t::OCTET_STRING, element) || element.constructed)
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(reader.error());
		// Если после зерна остался хвост
		if(!reader.empty())
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Если зерно записано не своей длиной
		if(element.content.size != CURVE25519)
			// Выводим отказ негодного значения
			return error_t::VALUE;
		// Если зерно скопировать не удалось
		if(!::__nts_copy__(element.content.data, element.content.size, key.d))
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Устанавливаем вид ключа
		key.kind = kind;
		// Выводим итог выведения открытой части ключа
		return ::__nts_derive__(key);
	}
	/**
	 * @brief Функция разбора секретного ключа ML-DSA по разделу 6 RFC 9881
	 *
	 * @details Внутри дозволены три вида записи: зерно с меткой [0] (32 байта,
	 *          рекомендовано), развёрнутый ключ строкой байтов без метки и оба вида
	 *          набором с меткой [2]; у обоих видов зерно разворачивается, а запись
	 *          сличается с поданной - несогласованность отвергается.
	 *
	 * @param der       разбираемая запись ключа
	 * @param algorithm опознаватель алгоритма ключа
	 * @param key       ключ, в который помещается итог разбора
	 * @return          отказ разбора записи
	 *
	 */
	static __NTS_NO_INLINE__ error_t __nts_mldsa_secret__(const view_t & der, const string & algorithm, key_t & key) noexcept {
		// Если запись не передана
		if((der.data == nullptr) || (der.size == 0))
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Набор параметров по опознавателю алгоритма
		sign::mldsa_t::set_t set = sign::mldsa_t::set_t::NONE;
		// Если опознаватель ML-DSA-44
		if(algorithm.compare(OID_MLDSA44) == 0)
			// Устанавливаем набор ML-DSA-44
			set = sign::mldsa_t::set_t::DSA44;
		// Если опознаватель ML-DSA-65
		else if(algorithm.compare(OID_MLDSA65) == 0)
			// Устанавливаем набор ML-DSA-65
			set = sign::mldsa_t::set_t::DSA65;
		// Если опознаватель ML-DSA-87
		else if(algorithm.compare(OID_MLDSA87) == 0)
			// Устанавливаем набор ML-DSA-87
			set = sign::mldsa_t::set_t::DSA87;
		// Если опознаватель не опознан
		if(set == sign::mldsa_t::set_t::NONE)
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Открытая часть, записанная следом за развёрнутым ключом старой записи OpenSSL
		view_t appended;
		// Просмотры зерна и развёрнутого ключа
		view_t seed, expanded;
		// Если записано голое зерно без обёртки (старая запись OpenSSL издания v1)
		if(der.size == 32)
			// Запоминаем зерно целиком
			seed = der;
		// Если записан голый развёрнутый ключ без обёртки (старая запись OpenSSL издания v1)
		else if(der.size == sign::mldsa_t::secretSize(set))
			// Запоминаем развёрнутый ключ целиком
			expanded = der;
		// Иначе запись с разновидностью ключа по разделу 6 RFC 9881
		else {
			// Разборщик записи
			asn1::reader_t reader(der);
			// Элемент разновидности ключа
			asn1::element_t element;
			// Если элемент разновидности разобрать не удалось
			if(!reader.next(element))
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(reader.error());
			// Если после разновидности остался хвост
			if(!reader.empty())
				// Выводим отказ устройства записи
				return error_t::STRUCTURE;
			// Если записано зерно: неявная метка [0] строки байтов
			if(::__nts_tagged__(element, asn1::cls_t::CONTEXT, 0, false))
				// Запоминаем зерно
				seed = element.content;
			// Если записан развёрнутый ключ: строка байтов без метки
			else if(::__nts_tagged__(element, asn1::cls_t::UNIVERSAL, static_cast <uint32_t> (asn1::tag_t::OCTET_STRING), false)) {
				// Запоминаем развёрнутый ключ
				expanded = element.content;
				// Если следом записана открытая часть (старая запись oqsprovider OpenSSL)
				if(expanded.size == (sign::mldsa_t::secretSize(set) + sign::mldsa_t::publicSize(set))){
					// Отделяем открытую часть от развёрнутого ключа
					appended = view_t((expanded.data + sign::mldsa_t::secretSize(set)), sign::mldsa_t::publicSize(set));
					// Усекаем развёрнутый ключ до его длины
					expanded.size = sign::mldsa_t::secretSize(set);
				}
			// Если записаны оба вида: набор, с меткой [2] либо без неё (как пишет OpenSSL)
			} else if(::__nts_tagged__(element, asn1::cls_t::CONTEXT, 2, true) ||
			          ::__nts_tagged__(element, asn1::cls_t::UNIVERSAL, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), true)) {
				// Разборщик набора видов
				asn1::reader_t inside(element.content);
				// Если строку байтов зерна разобрать не удалось
				if(!inside.next(asn1::tag_t::OCTET_STRING, element) || element.constructed)
					// Выводим переведённый отказ разбора
					return ::__nts_translate__(inside.error());
				// Запоминаем зерно
				seed = element.content;
				// Если строку байтов развёрнутого ключа разобрать не удалось
				if(!inside.next(asn1::tag_t::OCTET_STRING, element) || element.constructed)
					// Выводим переведённый отказ разбора
					return ::__nts_translate__(inside.error());
				// Запоминаем развёрнутый ключ
				expanded = element.content;
				// Если после видов остался хвост
				if(!inside.empty())
					// Выводим отказ устройства записи
					return error_t::STRUCTURE;
			// Иначе разновидность ключа не опознана
			} else return error_t::STRUCTURE;
		}
		// Модуль ML-DSA, которым разворачивается и проверяется ключ
		sign::mldsa_t mldsa;
		// Места развёрнутого ключа и выведенной открытой части
		uint8_t record[4896], exposed[2592];
		// Если записано зерно
		if(seed.data != nullptr){
			// Если ключ из зерна развернуть не удалось
			if(!mldsa.generate(set, seed, exposed, record))
				// Выводим отказ негодного значения
				return error_t::VALUE;
			// Если подан и развёрнутый ключ, а с развёрнутым из зерна не сошёлся
			if((expanded.data != nullptr) && ((expanded.size != sign::mldsa_t::secretSize(set)) || (::memcmp(record, expanded.data, expanded.size) != 0)))
				// Выводим отказ негодного значения
				return error_t::VALUE;
		// Иначе записан лишь развёрнутый ключ: устанавливаем его с проверкой трассировки
		} else if(!mldsa.secret(set, expanded))
			// Выводим отказ негодного значения
			return error_t::VALUE;
		// Если записан лишь развёрнутый ключ
		if(seed.data == nullptr){
			// Выводим открытую часть из установленного ключа
			if(!mldsa.key(exposed, sizeof(exposed)))
				// Выводим отказ негодного значения
				return error_t::VALUE;
			// Если развёрнутый ключ скопировать не удалось
			if(!::__nts_copy__(expanded.data, expanded.size, key.d))
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
		// Иначе ключ развёрнут из зерна
		} else {
			// Если развёрнутый ключ скопировать не удалось
			if(!::__nts_copy__(record, sign::mldsa_t::secretSize(set), key.d))
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
		}
		// Если открытую часть скопировать не удалось
		if(!::__nts_copy__(exposed, sign::mldsa_t::publicSize(set), key.key))
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Если записанная следом открытая часть с выведенной не сошлась
		if((appended.data != nullptr) && (::memcmp(exposed, appended.data, appended.size) != 0))
			// Выводим отказ негодного значения
			return error_t::VALUE;
		// Устанавливаем вид ключа
		key.kind = kind_t::MLDSA;
		// Выводим успешность разбора
		return error_t::NONE;
	}
	/**
	 * @brief Функция разбора секретного ключа ГОСТ по разделу 6 RFC 9215
	 *
	 * @details Внутри дозволены три вида записи: строка байтов даёт число порядком от
	 *          младшего байта к старшему, целое число - порядком от старшего, а набор
	 *          из издания и строки байтов - порядком от старшего.
	 *
	 * @param der разбираемая запись ключа
	 * @param key ключ, в который помещается итог разбора
	 * @return    отказ разбора записи
	 *
	 */
	static __NTS_INLINE__ error_t __nts_gost_secret__(const view_t & der, key_t & key) noexcept {
		// Если запись не передана
		if((der.data == nullptr) || (der.size == 0))
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Кривая ключа
		curve::curve_t curve;
		// Итог установки кривой
		const error_t fitted = ::__nts_curve_of__(key, curve);
		// Если кривую установить не удалось
		if(fitted != error_t::NONE)
			// Выводим отказ установки
			return fitted;
		// Разбираемый элемент записи
		asn1::element_t element;
		// Разборщик записи
		asn1::reader_t reader(der);
		// Признак разобранности записи порядком DER
		const bool parsed = reader.next(element);
		/**
		 * @brief Если запись разобрана, хвоста нет и класс метки универсальный
		 *
		 * @details Чужие работы (gost-engine) кладут скаляр в поле записи прямо, без вложенной
		 *          строки октетов: запись расходится с разделом 4 RFC 9215 на две головы записи,
		 *          а принимается обеими сторонами. Запись DER разбирается первой, а прямая
		 *          узнаётся по длине строки байтов, равной размеру координаты кривой, - иная
		 *          длина прямой записью быть не может.
		 *
		 */
		if(parsed && reader.empty() && (element.cls == asn1::cls_t::UNIVERSAL)){
			/**
			 * Определяем вид записи самого ключа по опознавателю
			 */
			switch(element.tag){
				// Если ключ записан строкой байтов порядком от младшего байта к старшему
				case static_cast <uint32_t> (asn1::tag_t::OCTET_STRING): {
					// Если строка байтов составная либо пуста
					if(element.constructed || (element.content.size == 0))
						// Выводим отказ устройства записи
						return error_t::STRUCTURE;
					// Если развёрнутый ключ скопировать не удалось
					if(!::__nts_reverse__(element.content.data, element.content.size, key.d))
						// Выводим отказ нехватки памяти
						return error_t::MEMORY;
				} break;
				// Если ключ записан целым числом порядком от старшего байта к младшему
				case static_cast <uint32_t> (asn1::tag_t::INTEGER): {
					// Итог разбора целого числа
					const error_t outcome = ::__nts_unsigned_integer__(element, key.d);
					// Если целое число разобрать не удалось
					if(outcome != error_t::NONE)
						// Выводим отказ разбора
						return outcome;
				} break;
				// Если ключ записан набором из издания и строки байтов
				case static_cast <uint32_t> (asn1::tag_t::SEQUENCE): {
					// Разборщик содержимого набора
					asn1::reader_t inner = reader.enter(element);
					// Если издание записи разобрать не удалось
					if(!inner.next(asn1::tag_t::INTEGER, element))
						// Выводим переведённый отказ разбора
						return ::__nts_translate__(inner.error());
					// Если строку байтов ключа разобрать не удалось
					if(!inner.next(asn1::tag_t::OCTET_STRING, element) || element.constructed || (element.content.size == 0))
						// Выводим отказ устройства записи
						return error_t::STRUCTURE;
					// Если после строки байтов остался хвост
					if(!inner.empty())
						// Выводим отказ устройства записи
						return error_t::STRUCTURE;
					// Если ключ скопировать не удалось
					if(!::__nts_copy__(element.content.data, element.content.size, key.d))
						// Выводим отказ нехватки памяти
						return error_t::MEMORY;
				} break;
				// Если вид записи ключа неизвестен
				default:
					// Выводим отказ устройства записи
					return error_t::STRUCTURE;
			}
		// Если запись порядком DER не разобрана, а длина её отвечает координате кривой
		} else if(der.size == curve.size()){
			// Если развёрнутый ключ скопировать не удалось
			if(!::__nts_reverse__(der.data, der.size, key.d))
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
		// Если запись не разобрана ни порядком DER, ни прямой записью
		} else return error_t::STRUCTURE;
		// Устанавливаем вид ключа
		key.kind = kind_t::GOST;
		// Выводим итог выведения открытой части ключа
		return ::__nts_derive__(key);
	}
	/**
	 * @brief Функция проверки согласованности опознавателя алгоритма ГОСТ с кривой
	 *
	 * @details У ключа 2001 года и ключа 2012 года длиной 256 разрядов координата
	 *          занимает 32 байта, у ключа 2012 года длиной 512 разрядов - 64.
	 *
	 * @param key ключ, опознаватель которого проверяется
	 * @return    признак согласованности опознавателя с кривой
	 *
	 */
	static __NTS_INLINE__ bool __nts_gost_algorithm__(const key_t & key) noexcept {
		// Размер координаты точки кривой
		const size_t size = key.size();
		// Если опознаватель алгоритма ключа 2012 года длиной 256 разрядов либо 2001 года
		if((key.algorithm.compare(OID_GOST256) == 0) || (key.algorithm.compare(OID_GOST2001) == 0))
			// Выводим согласованность с координатой в 32 байта
			return (size == 32);
		// Если опознаватель алгоритма ключа 2012 года длиной 512 разрядов
		if(key.algorithm.compare(OID_GOST512) == 0)
			// Выводим согласованность с координатой в 64 байта
			return (size == 64);
		// Выводим несогласованность: опознаватель неизвестен
		return false;
	}
	/**
	 * @brief Функция разбора открытого ключа ГОСТ по разделу 4 RFC 9215
	 *
	 * @param data разбираемая запись открытого ключа из строки битов
	 * @param key  ключ, в который помещается итог разбора
	 * @return     отказ разбора записи
	 *
	 */
	static __NTS_INLINE__ error_t __nts_gost_public__(const view_t & data, key_t & key) noexcept {
		// Кривая ключа
		curve::curve_t curve;
		// Итог установки кривой
		const error_t outcome = ::__nts_curve_of__(key, curve);
		// Если кривую установить не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ установки
			return outcome;
		// Если запись не передана
		if((data.data == nullptr) || (data.size == 0))
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Размер координаты точки кривой
		const size_t size = curve.size();
		// Разборщик записи открытого ключа
		asn1::reader_t reader(data);
		// Строка байтов координат
		asn1::element_t element;
		// Если строку байтов координат разобрать не удалось
		if(!reader.next(asn1::tag_t::OCTET_STRING, element) || element.constructed)
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(reader.error());
		// Если после строки байтов остался хвост
		if(!reader.empty())
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Если строка байтов не занимает двух координат
		if(element.content.size != (size * 2))
			// Выводим отказ негодного значения
			return error_t::VALUE;
		// Если развёрнутые координаты скопировать не удалось
		if(!::__nts_reverse__(element.content.data, size, key.x) || !::__nts_reverse__(element.content.data + size, size, key.y))
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Точка, которой проверяется принадлежность кривой
		curve::point_t point;
		// Если точка кривой не принадлежит
		if(!curve.point(view_t(key.x.data(), key.x.size()), view_t(key.y.data(), key.y.size()), point))
			// Выводим отказ кривой
			return error_t::CURVE;
		// Устанавливаем вид ключа
		key.kind = kind_t::GOST;
		// Если опознаватель алгоритма с кривой не согласован
		if(!::__nts_gost_algorithm__(key))
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Выводим успешность разбора
		return error_t::NONE;
	}
	/**
	 * @brief Функция записи строки байтов из развёрнутых чисел
	 *
	 * @param writer записчик, в который помещается строка байтов
	 * @param first  первое число порядком от старшего байта к младшему
	 * @param second второе число порядком от старшего байта к младшему, вправе быть пустым
	 * @return       отказ записи
	 *
	 */
	static __NTS_INLINE__ error_t __nts_reversed_octets__(asn1::writer_t & writer, const vector <uint8_t> & first, const vector <uint8_t> & second) noexcept {
		// Развёрнутые числа подряд
		vector <uint8_t> buffer;
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Выделяем место под оба числа
			buffer.assign(first.size() + second.size(), 0);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		}
		/**
		 * Разворачиваем первое число младшим байтом вперёд
		 */
		for(size_t i = 0; i < first.size(); i++)
			// Переносим очередной байт первого числа
			buffer[i] = first[first.size() - i - 1];
		/**
		 * Разворачиваем второе число младшим байтом вперёд
		 */
		for(size_t i = 0; i < second.size(); i++)
			// Переносим очередной байт второго числа
			buffer[first.size() + i] = second[second.size() - i - 1];
		// Записываем строку байтов
		writer.octets(view_t(buffer.data(), buffer.size()));
		// Затираем буфер: он вправе нести секрет
		::__nts_erase__(buffer);
		// Выводим итог записи
		return ((writer.error() == asn1::error_t::NONE) ? error_t::NONE : ::__nts_translate__(writer.error()));
	}
	/**
	 * @brief Функция записи тела секретного ключа внутри PrivateKeyInfo
	 *
	 * @param key    записываемый ключ
	 * @param writer записчик, в который помещается тело ключа
	 * @return       отказ записи
	 *
	 */
	static __NTS_NO_INLINE__ error_t __nts_secret_body__(const key_t & key, asn1::writer_t & writer) noexcept {
		// Если секретной части нет
		if(!key.secret())
			// Выводим отказ пустого ключа
			return error_t::EMPTY;
		/**
		 * Определяем вид ключа по опознавателю
		 */
		switch(static_cast <uint8_t> (key.kind)){
			// Если записывается ключ RSA
			case static_cast <uint8_t> (kind_t::RSA):
				// Выводим итог записи RSAPrivateKey
				return ::__nts_rsa_integers__(key, true, writer);
			// Если записывается ключ EC
			case static_cast <uint8_t> (kind_t::EC):
				// Выводим итог записи ECPrivateKey без повторения кривой
				return ::__nts_ec_secret__(key, false, writer);
			// Если записывается ключ Ed25519 либо X25519
			case static_cast <uint8_t> (kind_t::ED25519):
			case static_cast <uint8_t> (kind_t::X25519): {
				// Если зерно записано не своей длиной
				if(key.d.size() != CURVE25519)
					// Выводим отказ негодного значения
					return error_t::VALUE;
				// Записываем зерно строкой байтов
				writer.octets(view_t(key.d.data(), key.d.size()));
				// Выводим итог записи
				return ((writer.error() == asn1::error_t::NONE) ? error_t::NONE : ::__nts_translate__(writer.error()));
			}
			// Если записывается ключ Ed448
			case static_cast <uint8_t> (kind_t::ED448): {
				// Если зерно записано не своей длиной
				if(key.d.size() != sign::ed448_t::KEY_SIZE)
					// Выводим отказ негодного значения
					return error_t::VALUE;
				// Записываем зерно строкой байтов по разделу 7 RFC 8410
				writer.octets(view_t(key.d.data(), key.d.size()));
				// Выводим итог записи
				return ((writer.error() == asn1::error_t::NONE) ? error_t::NONE : ::__nts_translate__(writer.error()));
			}
			// Если записывается ключ ML-DSA
			case static_cast <uint8_t> (kind_t::MLDSA): {
				// Если записано зерно: оно пишется с неявной меткой [0] (раздел 6 RFC 9881)
				if(key.d.size() == 32)
					// Выводим итог записи зерна
					return (writer.element(asn1::cls_t::CONTEXT, false, 0, view_t(key.d.data(), key.d.size())) ? error_t::NONE : ::__nts_translate__(writer.error()));
				// Размер открытой части по размеру развёрнутого ключа
				size_t size = 0;
				// Если развёрнутый ключ набора ML-DSA-44
				if(key.d.size() == 2560)
					// Устанавливаем размер ML-DSA-44
					size = 1312;
				// Если развёрнутый ключ набора ML-DSA-65
				else if(key.d.size() == 4032)
					// Устанавливаем размер ML-DSA-65
					size = 1952;
				// Если развёрнутый ключ набора ML-DSA-87
				else if(key.d.size() == 4896)
					// Устанавливаем размер ML-DSA-87
					size = 2592;
				// Если размер не набора либо записанная открытая часть не согласована
				if((size == 0) || (!key.key.empty() && (key.key.size() != size)))
					// Выводим отказ негодного значения
					return error_t::VALUE;
				// Записываем развёрнутый ключ строкой байтов
				writer.octets(view_t(key.d.data(), key.d.size()));
				// Выводим итог записи
				return ((writer.error() == asn1::error_t::NONE) ? error_t::NONE : ::__nts_translate__(writer.error()));
			}
			// Если записывается ключ ГОСТ
			case static_cast <uint8_t> (kind_t::GOST): {
				// Кривая ключа
				curve::curve_t curve;
				// Итог установки кривой
				const error_t outcome = ::__nts_curve_of__(key, curve);
				// Если кривую установить не удалось
				if(outcome != error_t::NONE)
					// Выводим отказ установки
					return outcome;
				// Если скаляр длиннее размера кривой
				if(key.d.size() > curve.size())
					// Выводим отказ негодного значения
					return error_t::VALUE;
				// Скаляр, дополненный ведущими нулями до размера кривой
				vector <uint8_t> scalar;
				/**
				 * Выполняем перехват ошибок
				 */
				try {
					// Заводим ведущие нули скаляра
					scalar.assign(curve.size() - key.d.size(), 0);
					// Дописываем скаляр
					scalar.insert(scalar.end(), key.d.begin(), key.d.end());
				/**
				 * Выполняем перехват ошибок
				 */
				} catch(const bad_alloc &) {
					// Затираем скаляр
					::__nts_erase__(scalar);
					// Выводим отказ нехватки памяти
					return error_t::MEMORY;
				}
				// Итог записи скаляра порядком от младшего байта к старшему
				const error_t written = ::__nts_reversed_octets__(writer, scalar, vector <uint8_t> ());
				// Затираем скаляр
				::__nts_erase__(scalar);
				// Выводим итог записи
				return written;
			}
		}
		// Выводим отказ пустого ключа
		return error_t::EMPTY;
	}
	/**
	 * @brief Функция разбора настроек защиты ключа паролем по схеме PBES2
	 *
	 * @param params     разбираемые настройки схемы
	 * @param salt       место, в которое помещается просмотр соли
	 * @param iterations место, в которое помещается количество оборотов
	 * @param prf        место, в которое помещается алгоритм имитовставки
	 * @param bits       место, в которое помещается длина ключа шифра в разрядах
	 * @param synchro    место, в которое помещается просмотр синхропосылки
	 * @return           отказ разбора настроек
	 *
	 */
	static __NTS_NO_INLINE__ error_t __nts_pbes2__(const asn1::element_t & params, view_t & salt, uint32_t & iterations, digest::hash_t & prf, size_t & bits, view_t & synchro) noexcept {
		// Если настройки схемы записаны не набором
		if(!::__nts_tagged__(params, asn1::cls_t::UNIVERSAL, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), true))
			// Выводим отказ схемы
			return error_t::CIPHER;
		// Разборщик содержимого настроек схемы
		asn1::reader_t items(params.content);
		// Опознаватель алгоритма
		string algorithm;
		// Настройки алгоритма
		asn1::element_t element;
		// Признак наличия настроек алгоритма
		bool present = false;
		// Итог разбора алгоритма выработки ключа
		error_t outcome = ::__nts_algorithm_identifier__(items, algorithm, element, present);
		// Если алгоритм выработки ключа разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Если выработка ключа не PBKDF2 либо настроек нет
		if((algorithm.compare(OID_PBKDF2) != 0) || !present || !::__nts_tagged__(element, asn1::cls_t::UNIVERSAL, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), true))
			// Выводим отказ схемы
			return error_t::CIPHER;
		// Разборщик содержимого настроек PBKDF2
		asn1::reader_t kdf(element.content);
		// Если соль разобрать не удалось: соль из другого источника не принимается
		if(!kdf.next(asn1::tag_t::OCTET_STRING, element) || element.constructed)
			// Выводим отказ схемы
			return error_t::CIPHER;
		// Если соль пуста
		if(element.content.size == 0)
			// Выводим отказ схемы
			return error_t::CIPHER;
		// Устанавливаем просмотр соли
		salt = element.content;
		// Если количество оборотов разобрать не удалось
		if(!kdf.next(asn1::tag_t::INTEGER, element))
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(kdf.error());
		// Количество оборотов из записи
		int64_t count = 0;
		// Итог разбора количества оборотов
		outcome = ::__nts_small_integer__(element, count);
		// Если количество оборотов разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Если количество оборотов не укладывается в дозволенное: потолок 10^7 (openssl по умолчанию 2048), запись с 2^32 - 1 стоила бы часы на один разбор
		if((count < 1) || (count > PBKDF2_MOST))
			// Выводим отказ схемы
			return error_t::CIPHER;
		// Устанавливаем количество оборотов
		iterations = static_cast <uint32_t> (count);
		// Имитовставка по умолчанию: раздел A.2 RFC 8018
		prf = digest::hash_t::SHA1;
		// Объявленная длина ключа
		int64_t length = -1;
		// Если необязательные настройки записаны
		if(!kdf.empty()){
			// Если очередную настройку разобрать не удалось
			if(!kdf.next(element))
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(kdf.error());
			// Признак неразобранной настройки
			bool pending = true;
			// Если настройка есть длина ключа
			if(::__nts_tagged__(element, asn1::cls_t::UNIVERSAL, static_cast <uint32_t> (asn1::tag_t::INTEGER), false)){
				// Итог разбора длины ключа
				outcome = ::__nts_small_integer__(element, length);
				// Если длину ключа разобрать не удалось
				if(outcome != error_t::NONE)
					// Выводим отказ разбора
					return outcome;
				// Снимаем признак неразобранной настройки
				pending = false;
				// Если запись продолжается
				if(!kdf.empty()){
					// Если очередную настройку разобрать не удалось
					if(!kdf.next(element))
						// Выводим переведённый отказ разбора
						return ::__nts_translate__(kdf.error());
					// Устанавливаем признак неразобранной настройки
					pending = true;
				}
			}
			// Если настройка есть имитовставка
			if(pending && ::__nts_tagged__(element, asn1::cls_t::UNIVERSAL, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), true)){
				// Разборщик содержимого настроек имитовставки
				asn1::reader_t inner = kdf.enter(element);
				// Если опознаватель имитовставки разобрать не удалось
				if(!inner.next(asn1::tag_t::OBJECT, element))
					// Выводим отказ схемы
					return error_t::CIPHER;
				// Опознаватель имитовставки
				string oid;
				// Итог разбора опознавателя имитовставки
				outcome = ::__nts_identifier__(element, oid);
				// Если опознаватель имитовставки разобрать не удалось
				if(outcome != error_t::NONE)
					// Выводим отказ разбора
					return outcome;
				// Если настройки имитовставки записаны
				if(!inner.empty()){
					// Если настройки имитовставки разобрать не удалось либо они не пустое значение
					if(!inner.next(element) || !::__nts_tagged__(element, asn1::cls_t::UNIVERSAL, static_cast <uint32_t> (asn1::tag_t::NOTHING), false) || !inner.empty())
						// Выводим отказ схемы
						return error_t::CIPHER;
				}
				// Сбрасываем имитовставку: искомая обязана найтись среди известных
				prf = digest::hash_t::NONE;
				/**
				 * Проходим известные имитовставки в поиске годной
				 */
				for(size_t i = 0; i < (sizeof(PRFS) / sizeof(prf_t)); i++){
					// Если опознаватель имитовставки совпал с искомым
					if(oid.compare(PRFS[i].oid) == 0)
						// Устанавливаем алгоритм имитовставки
						prf = PRFS[i].algorithm;
				}
				// Если имитовставка неизвестна
				if(prf == digest::hash_t::NONE)
					// Выводим отказ схемы
					return error_t::CIPHER;
			// Если настройка не опознана
			} else if(pending)
				// Выводим отказ схемы
				return error_t::CIPHER;
			// Если после настроек остался хвост
			if(!kdf.empty())
				// Выводим отказ схемы
				return error_t::CIPHER;
		}
		// Итог разбора шифра
		outcome = ::__nts_algorithm_identifier__(items, algorithm, element, present);
		// Если шифр разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Если после шифра остался хвост
		if(!items.empty())
			// Выводим отказ схемы
			return error_t::CIPHER;
		// Сбрасываем длину ключа шифра: искомый обязан найтись среди известных
		bits = 0;
		/**
		 * Проходим известные шифры в поиске годного
		 */
		for(size_t i = 0; i < (sizeof(CIPHERS) / sizeof(cipher_t)); i++){
			// Если опознаватель шифра совпал с искомым
			if(algorithm.compare(CIPHERS[i].oid) == 0)
				// Устанавливаем длину ключа шифра
				bits = CIPHERS[i].bits;
		}
		// Если шифр неизвестен либо синхропосылка не записана строкой байтов в блок
		if((bits == 0) || !present || !::__nts_tagged__(element, asn1::cls_t::UNIVERSAL, static_cast <uint32_t> (asn1::tag_t::OCTET_STRING), false) || (element.content.size != BLOCK))
			// Выводим отказ схемы
			return error_t::CIPHER;
		// Если объявленная длина ключа не сошлась с длиной ключа шифра
		if((length >= 0) && (static_cast <size_t> (length) != (bits / 8)))
			// Выводим отказ схемы
			return error_t::CIPHER;
		// Устанавливаем просмотр синхропосылки
		synchro = element.content;
		// Выводим успешность разбора настроек
		return error_t::NONE;
	}
	/**
	 * @brief Функция разбора записи ключа заданной метки
	 *
	 * @param label    метка записи
	 * @param der      разбираемая запись
	 * @param password пароль последовательностью октетов
	 * @param result   ключ, в который помещается итог разбора
	 * @param known    место, в которое помещается признак известной метки
	 * @return         отказ разбора записи
	 *
	 */
	static __NTS_INLINE__ error_t __nts_labeled__(const string & label, const view_t & der, const view_t & password, key_t & result, bool & known) noexcept {
		// Устанавливаем признак известной метки
		known = true;
		// Если запись есть PrivateKeyInfo
		if(label.compare(pem::PEM_SECRET) == 0)
			// Выводим итог разбора PrivateKeyInfo
			return decodePrivateKeyInfo(der, result);
		// Если запись есть EncryptedPrivateKeyInfo
		if(label.compare(pem::PEM_ENCRYPTED) == 0)
			// Выводим итог разбора EncryptedPrivateKeyInfo
			return decodeEncryptedPrivateKeyInfo(der, password, result);
		// Если запись есть SubjectPublicKeyInfo
		if(label.compare(LABEL_PUBLIC) == 0)
			// Выводим итог разбора SubjectPublicKeyInfo
			return decodeSubjectPublicKeyInfo(der, result);
		// Если запись есть ECPrivateKey
		if(label.compare(LABEL_EC) == 0)
			// Выводим итог разбора ECPrivateKey
			return decodeECPrivateKey(der, result);
		// Если запись есть RSAPrivateKey
		if(label.compare(LABEL_RSA_SECRET) == 0)
			// Выводим итог разбора RSAPrivateKey
			return decodeRSAPrivateKey(der, result);
		// Если запись есть RSAPublicKey
		if(label.compare(LABEL_RSA_PUBLIC) == 0)
			// Выводим итог разбора RSAPublicKey
			return decodeRSAPublicKey(der, result);
		// Снимаем признак известной метки
		known = false;
		// Выводим отказ метки
		return error_t::LABEL;
	}
	/**
	 * @brief Функция обращения пароля в строку BMPString
	 *
	 * @details Приложение B.1 RFC 7292: пароль записывается знаками UCS-2 от старшего
	 *          байта с завершающим нулевым знаком; октеты пароля читаются как ASCII.
	 *
	 * @param password пароль последовательностью октетов
	 * @param result   место, в которое помещается строка BMPString
	 * @return         признак успешности обращения: памяти достало
	 *
	 */
	static __NTS_INLINE__ bool __nts_bmpstring__(const view_t & password, vector <uint8_t> & result) noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Выделяем место под строку: по два байта на октет пароля и завершающий нулевой знак
			result.assign((password.size + 1) * 2, 0);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ обращения
			return false;
		}
		/**
		 * Проходим октеты пароля с подачей в хеш
		 */
		for(size_t i = 0; i < password.size; i++)
			// Записываем очередной знак UCS-2: старший байт нулевой
			result[(i * 2) + 1] = password.data[i];
		// Выводим успешность обращения
		return true;
	}
	/**
	 * @brief Функция выработки ключа PKCS #12 по приложению B.2 RFC 7292
	 *
	 * @details Ключ выводится повторением хеша от дополненного пароля и соли: материал
	 *          собирается блоками хеша, всякий следующий - хешем от предыдущего с
	 *          дополнением из пароля. Признак diversifier задаёт назначение ключа:
	 *          1 - шифрование, 2 - синхропосылка, 3 - имитовставка записи.
	 *
	 * @param algorithm  алгоритм хеширования
	 * @param password   пароль строкой BMPString
	 * @param salt       соль выработки ключа
	 * @param iterations количество оборотов
	 * @param id         признак назначения ключа
	 * @param result     место, в которое помещается ключ
	 * @param size       длина ключа в байтах
	 * @return           признак успешности выработки ключа
	 *
	 */
	static __NTS_NO_INLINE__ bool __nts_pkcs12kdf__(const digest::hash_t algorithm, const view_t & password, const view_t & salt, const uint32_t iterations, const uint8_t id, uint8_t * result, const size_t size) noexcept {
		// Длина хеша и размер блока алгоритма
		const size_t length = digest::length(algorithm), block = digest::block(algorithm);
		// Если алгоритм неизвестен либо место не задано
		if((length == 0) || (result == nullptr) || (size == 0))
			// Выводим отказ выработки ключа
			return false;
		// Дополняем соль до кратного блоку
		vector <uint8_t> salted;
		// Дополняем пароль до кратного блоку
		vector <uint8_t> passkey;
		// Дополняем признак назначения до блока
		vector <uint8_t> diversifier;
		// Количество блоков хеша в материале
		const size_t blocks = ((size + length - 1) / length);
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Заполняем дополнение признака назначения
			diversifier.assign(block, id);
			// Количество блоков дополнения соли
			const size_t salting = (block * ((salt.size + block - 1) / block));
			// Заполняем дополнение соли повторением
			salted.assign(salting, 0);
			// Если соль задана
			if(salt.data != nullptr)
				/**
				 * Размножаем соль до длины блока хеша
				 */
				for(size_t i = 0; i < salting; i++)
					// Переносим очередной байт соли
					salted[i] = salt.data[i % salt.size];
			// Количество блоков дополнения пароля
			const size_t passing = (block * ((password.size + block - 1) / block));
			// Если пароль задан
			if(password.size > 0){
				// Заполняем дополнение пароля повторением
				passkey.assign(passing, 0);
				/**
				 * Размножаем пароль до длины блока хеша
				 */
				for(size_t i = 0; i < passing; i++)
					// Переносим очередной байт пароля
					passkey[i] = password.data[i % password.size];
			}
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ выработки ключа
			return false;
		}
		// Текущий блок материала
		uint8_t item[64];
		// Объект хеширования
		digest::hasher_t hasher(algorithm);
		// Подаём дополнение признака назначения
		hasher.update(view_t(diversifier.data(), diversifier.size()));
		// Подаём дополнение соли
		hasher.update(view_t(salted.data(), salted.size()));
		// Подаём дополнение пароля
		if(!passkey.empty())
			// Подаём дополнение пароля
			hasher.update(view_t(passkey.data(), passkey.size()));
		// Если первый блок материала снять не удалось
		if(!hasher.finish(item, length)){
			// Затираем дополнения
			::__nts_erase__(diversifier);
			// Затираем дополнения
			::__nts_erase__(salted);
			// Затираем дополнения
			::__nts_erase__(passkey);
			// Выводим отказ выработки ключа
			return false;
		}
		/**
		 * Вырабатываем первый блок нужным числом оборотов хеша
		 */
		for(uint32_t i = 1; i < iterations; i++){
			// Если очередной оборот не удался
			if(!digest::hash(algorithm, view_t(item, length), item, length)){
				// Затираем текущий блок
				wipe(item, sizeof(item));
				// Выводим отказ выработки ключа
				return false;
			}
		}
		// Позиция записи материала
		size_t written = 0;
		/**
		 * Проходим блоки материала до нужного номера
		 */
		for(size_t b = 0; b < blocks; b++){
			// Количество байтов, записываемых из очередного блока
			const size_t taken = (((size - written) < length) ? (size - written) : length);
			// Переносим очередной кусок материала
			::memcpy(result + written, item, taken);
			// Сдвигаем позицию записи материала
			written += taken;
			// Если материал выработан целиком
			if(written >= size)
				// Прерываем перебор блоков
				break;
			// Следующий блок: хеш от текущего с дополнением пароля
			digest::hasher_t next(algorithm);
			// Подаём текущий блок
			next.update(view_t(item, length));
			// Подаём дополнение пароля
			if(!passkey.empty())
				// Подаём дополнение пароля
				next.update(view_t(passkey.data(), passkey.size()));
			// Если следующий блок снять не удалось
			if(!next.finish(item, length)){
				// Затираем текущий блок
				wipe(item, sizeof(item));
				// Выводим отказ выработки ключа
				return false;
			}
			/**
			 * Вырабатываем следующий блок оставшимся числом оборотов хеша
			 */
			for(uint32_t i = 1; i < iterations; i++){
				// Если очередной оборот не удался
				if(!digest::hash(algorithm, view_t(item, length), item, length)){
					// Затираем текущий блок
					wipe(item, sizeof(item));
					// Выводим отказ выработки ключа
					return false;
				}
			}
		}
		// Затираем текущий блок
		wipe(item, sizeof(item));
		// Затираем дополнения
		::__nts_erase__(diversifier);
		// Затираем дополнения
		::__nts_erase__(salted);
		// Затираем дополнения
		::__nts_erase__(passkey);
		// Выводим успешность выработки ключа
		return true;
	}
	/**
	 * @brief Функция получения алгоритма хеша имитовставки по её опознавателю
	 *
	 * @param oid опознаватель имитовставки
	 * @return    алгоритм хеша, NONE у неизвестной имитовставки
	 *
	 */
	static __NTS_INLINE__ digest::hash_t __nts_hmac_of__(const string & oid) noexcept {
		// Если опознаватель - HMAC-SHA1 либо сам SHA-1 DigestInfo
		if((oid.compare(OID_HMAC_SHA1) == 0) || (oid.compare(OID_DIGEST_SHA1) == 0))
			// Выводим алгоритм SHA-1
			return digest::hash_t::SHA1;
		// Если опознаватель - HMAC-SHA224 либо сам SHA-224 DigestInfo
		if((oid.compare(OID_HMAC_SHA224) == 0) || (oid.compare(OID_DIGEST_SHA224) == 0))
			// Выводим алгоритм SHA-224
			return digest::hash_t::SHA224;
		// Если опознаватель - HMAC-SHA256 либо сам SHA-256 DigestInfo
		if((oid.compare(OID_HMAC_SHA256) == 0) || (oid.compare(OID_DIGEST_SHA256) == 0))
			// Выводим алгоритм SHA-256
			return digest::hash_t::SHA256;
		// Если опознаватель - HMAC-SHA384 либо сам SHA-384 DigestInfo
		if((oid.compare(OID_HMAC_SHA384) == 0) || (oid.compare(OID_DIGEST_SHA384) == 0))
			// Выводим алгоритм SHA-384
			return digest::hash_t::SHA384;
		// Если опознаватель - HMAC-SHA512 либо сам SHA-512 DigestInfo
		if((oid.compare(OID_HMAC_SHA512) == 0) || (oid.compare(OID_DIGEST_SHA512) == 0))
			// Выводим алгоритм SHA-512
			return digest::hash_t::SHA512;
		// Выводим признак неизвестной имитовставки
		return digest::hash_t::NONE;
	}
	/**
	 * @brief Функция расшифрования содержимого мешка схемой PBES2
	 *
	 * @param params    настройки схемы PBES2
	 * @param encrypted зашифрованное содержимое
	 * @param password  пароль последовательностью октетов
	 * @param plain     место, в которое помещается расшифрованное содержимое
	 * @return          отказ расшифрования
	 *
	 */
	static __NTS_NO_INLINE__ error_t __nts_undress__(const asn1::element_t & params, const view_t & encrypted, const view_t & password, vector <uint8_t> & plain) noexcept {
		// Просмотр соли
		view_t salt;
		// Количество оборотов выработки ключа
		uint32_t iterations = 0;
		// Алгоритм имитовставки
		digest::hash_t prf = digest::hash_t::NONE;
		// Длина ключа шифра в разрядах
		size_t bits = 0;
		// Просмотр синхропосылки
		view_t synchro;
		// Итог разбора настроек схемы
		error_t outcome = ::__nts_pbes2__(params, salt, iterations, prf, bits, synchro);
		// Если настройки схемы разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Если шифртекст не занимает целого количества блоков
		if((encrypted.size < BLOCK) || ((encrypted.size % BLOCK) != 0))
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Ключ шифра
		uint8_t secret[cipher::AES_KEY];
		// Если ключ шифра из пароля вывести не удалось
		if(!digest::pbkdf2(prf, password, salt, iterations, secret, bits / 8)){
			// Затираем ключ шифра
			wipe(secret, sizeof(secret));
			// Выводим отказ схемы
			return error_t::CIPHER;
		}
		// Шифр AES
		cipher::aes_t aes;
		// Признак установки ключа шифра
		const bool keyed = aes.key(view_t(secret, bits / 8));
		// Затираем ключ шифра
		wipe(secret, sizeof(secret));
		// Режим сцепления блоков
		cipher::chaining_t chaining;
		// Если ключ шифра либо синхропосылку установить не удалось
		if(!keyed || !chaining.start(cipher::block_t(aes), synchro))
			// Выводим отказ схемы
			return error_t::CIPHER;
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Выделяем место под расшифрованную запись
			plain.assign(encrypted.size, 0);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		}
		// Если расшифровать запись не удалось
		if(!chaining.decrypt(encrypted, plain.data())){
			// Затираем расшифрованную запись
			::__nts_erase__(plain);
			// Выводим отказ схемы
			return error_t::CIPHER;
		}
		// Длина дополнения PKCS #7
		const size_t padding = plain[plain.size() - 1];
		// Признак годности дополнения
		bool padded = ((padding >= 1) && (padding <= BLOCK));
		/**
		 * Проверяем байты дополнения: все они обязаны нести длину дополнения
		 */
		for(size_t i = 0; padded && (i < padding); i++)
			// Учитываем годность очередного байта дополнения
			padded = (plain[plain.size() - i - 1] == padding);
		// Если дополнение негодно: пароль не подошёл
		if(!padded){
			// Затираем расшифрованную запись
			::__nts_erase__(plain);
			// Выводим отказ пароля
			return error_t::PASSWORD;
		}
		// Усекаем запись до содержимого: усечение памяти не выделяет
		plain.resize(plain.size() - padding);
		// Выводим успешность расшифрования
		return error_t::NONE;
	}
	/**
	 * @brief Функция разбора одного мешка SafeBag записи PKCS #12
	 *
	 * @param bag      разбираемый мешок SafeBag
	 * @param bmp      пароль строкой BMPString для мешков, защищённых паролем
	 * @param key      ключ, в который помещается итог разбора мешка ключа
	 * @param chain    цепочка, в которую помещаются сертификаты мешков certBag
	 * @param keyed    место, в которое помещается признак разобранного ключа
	 * @return         отказ разбора мешка
	 *
	 */
	static __NTS_NO_INLINE__ error_t __nts_pkcs12bag__(const asn1::element_t & bag, const view_t & bmp, key_t & key, vector <vector <uint8_t>> & chain, bool & keyed) noexcept {
		// Разборщик содержимого мешка
		asn1::reader_t fields(bag.content);
		// Разбираемый элемент мешка
		asn1::element_t element;
		// Если опознаватель мешка разобрать не удалось
		if(!fields.next(asn1::tag_t::OBJECT, element))
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(fields.error());
		// Опознаватель вида мешка
		string kind;
		// Итог разбора опознавателя вида мешка
		error_t outcome = ::__nts_identifier__(element, kind);
		// Если опознаватель вида мешка разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Если значение мешка не записано явным [0]
		if(!fields.next(element) || !::__nts_tagged__(element, asn1::cls_t::CONTEXT, 0, true))
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(fields.error());
		// Если мешок - мешок ключа keyBag: значение есть PrivateKeyInfo
		if(kind.compare(OID_KEYBAG) == 0){
			// Разборщик явного значения
			asn1::reader_t holder(element.content);
			// Сведения о ключе
			asn1::element_t body;
			// Если сведения о ключе разобрать не удалось
			if(!holder.next(asn1::tag_t::SEQUENCE, body) || !body.constructed)
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(holder.error());
			// Если ключ уже разобран: второго ключа записи не бывает
			if(keyed)
				// Выводим отказ устройства записи
				return error_t::STRUCTURE;
			// Итог разбора PrivateKeyInfo
			outcome = decodePrivateKeyInfo(body.element, key);
			// Если PrivateKeyInfo разобрать не удалось
			if(outcome != error_t::NONE)
				// Выводим отказ разбора
				return outcome;
			// Отмечаем, что ключ разобран
			keyed = true;
			// Выводим успешность разбора
			return error_t::NONE;
		}
		// Если мешок - мешок защищённого ключа pkcs8ShroudedKeyBag: значение есть EncryptedPrivateKeyInfo
		if(kind.compare(OID_SHROUDED) == 0){
			// Сведения о ключе
			asn1::element_t body;
			// Разборщик явного значения
			asn1::reader_t holder(element.content);
			// Если сведения о ключе разобрать не удалось
			if(!holder.next(asn1::tag_t::SEQUENCE, body) || !body.constructed)
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(holder.error());
			// Если ключ уже разобран: второго ключа записи не бывает
			if(keyed)
				// Выводим отказ устройства записи
				return error_t::STRUCTURE;
			// Пароль октетами из строки BMPString: знаки UCS-2 без старших байтов и завершающего нуля
			vector <uint8_t> password;
			/**
			 * Выполняем перехват ошибок
			 */
			try {
				// Выделяем место под пароль октетами
				password.assign((bmp.size / 2) - 1, 0);
			/**
			 * Выполняем перехват ошибок
			 */
			} catch(const bad_alloc &) {
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
			}
			/**
			 * Проходим знаки пароля UTF-16 до нужной длины
			 */
			for(size_t i = 0; i < password.size(); i++)
				// Записываем младший байт очередного знака
				password[i] = bmp.data[(i * 2) + 1];
			// Итог разбора EncryptedPrivateKeyInfo
			outcome = decodeEncryptedPrivateKeyInfo(body.element, view_t(password.data(), password.size()), key);
			// Затираем пароль октетами
			::__nts_erase__(password);
			// Если EncryptedPrivateKeyInfo разобрать не удалось
			if(outcome != error_t::NONE)
				// Выводим отказ разбора
				return outcome;
			// Отмечаем, что ключ разобран
			keyed = true;
			// Выводим успешность разбора
			return error_t::NONE;
		}
		// Если мешок - мешок сертификата certBag: значение есть сведения о сертификате
		if(kind.compare(OID_CERTBAG) == 0){
			// Сведения о сертификате
			asn1::element_t body;
			// Разборщик явного значения
			asn1::reader_t holder(element.content);
			// Если сведения о сертификате разобрать не удалось
			if(!holder.next(asn1::tag_t::SEQUENCE, body) || !body.constructed)
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(holder.error());
			// Опознаватель вида сертификата
			string view;
			// Разборщик сведений о сертификате
			asn1::reader_t inner(body.content);
			// Если опознаватель вида сертификата разобрать не удалось
			if(!inner.next(asn1::tag_t::OBJECT, element))
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(inner.error());
			// Итог разбора опознавателя вида сертификата
			outcome = ::__nts_identifier__(element, view);
			// Если опознаватель вида сертификата разобрать не удалось
			if(outcome != error_t::NONE)
				// Выводим отказ разбора
				return outcome;
			// Если сертификат не X.509
			if(view.compare(OID_X509) != 0)
				// Выводим отказ устройства записи
				return error_t::STRUCTURE;
			// Если запись сертификата не записана явным [0]
			if(!inner.next(element) || !::__nts_tagged__(element, asn1::cls_t::CONTEXT, 0, true))
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(inner.error());
			// Разборщик явной записи сертификата
			asn1::reader_t certificate(element.content);
			// Если строку байтов сертификата разобрать не удалось
			if(!certificate.next(asn1::tag_t::OCTET_STRING, element) || element.constructed)
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(certificate.error());
			// Записываем сертификат
			vector <uint8_t> record;
			// Если запись сертификата скопировать не удалось
			if(!::__nts_copy__(element.content.data, element.content.size, record))
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
			/**
			 * Выполняем перехват ошибок
			 */
			try {
				// Добавляем сертификат в цепочку
				chain.push_back(::move(record));
			/**
			 * Выполняем перехват ошибок
			 */
			} catch(const bad_alloc &) {
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
			}
			// Выводим успешность разбора
			return error_t::NONE;
		}
		// Мешки неведомых видов пропускаются: раздел 4.2 RFC 7292 ведёт лишь три
		return error_t::NONE;
	}
};

/**
 * @brief Метод проверки наличия секретной части ключа
 *
 * @return признак наличия секретной части ключа
 *
 */
bool nts::keys::Key::secret() const noexcept {
	// Выводим наличие секретной составляющей
	return ((this->kind != kind_t::NONE) && !this->d.empty());
}
/**
 * @brief Метод получения размера ключа в байтах
 *
 * @return размер модуля у RSA, координаты у EC и ГОСТ, ключа у Ed25519 и X25519
 *
 */
size_t nts::keys::Key::size() const noexcept {
	/**
	 * Определяем вид ключа по опознавателю
	 */
	switch(static_cast <uint8_t> (this->kind)){
		// Если ключ RSA
		case static_cast <uint8_t> (kind_t::RSA):
			// Выводим размер модуля
			return this->n.size();
		// Если ключ EC либо ГОСТ
		case static_cast <uint8_t> (kind_t::EC):
		case static_cast <uint8_t> (kind_t::GOST):
			// Выводим размер координаты
			return this->x.size();
		// Если ключ Ed25519 либо X25519
		case static_cast <uint8_t> (kind_t::ED25519):
		case static_cast <uint8_t> (kind_t::X25519):
			// Выводим размер ключа
			return CURVE25519;
		// Если ключ Ed448
		case static_cast <uint8_t> (kind_t::ED448):
			// Выводим размер ключа
			return sign::ed448_t::KEY_SIZE;
	}
	// Выводим нулевой размер: ключ не установлен
	return 0;
}
/**
 * @brief Метод сброса ключа с затиранием секретных составляющих
 *
 */
void nts::keys::Key::clear() noexcept {
	// Сбрасываем вид ключа
	this->kind = kind_t::NONE;
	// Сбрасываем опознаватель кривой
	this->oid.clear();
	// Сбрасываем опознаватель алгоритма
	this->algorithm.clear();
	// Сбрасываем опознаватель хеша
	this->digest.clear();
	// Затираем модуль
	::__nts_erase__(this->n);
	// Затираем открытый показатель
	::__nts_erase__(this->e);
	// Затираем секретную составляющую
	::__nts_erase__(this->d);
	// Затираем первый сомножитель
	::__nts_erase__(this->p);
	// Затираем второй сомножитель
	::__nts_erase__(this->q);
	// Затираем показатель dP
	::__nts_erase__(this->dP);
	// Затираем показатель dQ
	::__nts_erase__(this->dQ);
	// Затираем коэффициент
	::__nts_erase__(this->qInv);
	// Затираем первую координату
	::__nts_erase__(this->x);
	// Затираем вторую координату
	::__nts_erase__(this->y);
	// Затираем открытый ключ
	::__nts_erase__(this->key);
}
/**
 * @brief Метод установки ключа RSA из разобранного ключа
 *
 * @param rsa примитив, в который устанавливается ключ
 * @return    признак успешности установки ключа
 *
 */
bool nts::keys::Key::load(sign::rsa_t & rsa) const noexcept {
	// Сбрасываем примитив
	rsa.clear();
	// Если ключ не RSA
	if(this->kind != kind_t::RSA)
		// Выводим отказ установки
		return false;
	// Если ключ несёт секретную часть
	if(this->secret())
		// Выводим итог установки секретного ключа: примитив проверяет согласованность сам
		return rsa.key(
			view_t(this->n.data(), this->n.size()), view_t(this->e.data(), this->e.size()),
			view_t(this->d.data(), this->d.size()), view_t(this->p.data(), this->p.size()),
			view_t(this->q.data(), this->q.size()), view_t(this->dP.data(), this->dP.size()),
			view_t(this->dQ.data(), this->dQ.size()), view_t(this->qInv.data(), this->qInv.size())
		);
	// Выводим итог установки открытого ключа
	return rsa.key(view_t(this->n.data(), this->n.size()), view_t(this->e.data(), this->e.size()));
}
/**
 * @brief Метод установки ключа ECDSA из разобранного ключа
 *
 * @param ecdsa примитив, в который устанавливается ключ
 * @param curve кривая, которая устанавливается по опознавателю ключа
 * @return      признак успешности установки ключа
 *
 */
bool nts::keys::Key::load(sign::ecdsa_t & ecdsa, curve::curve_t & curve) const noexcept {
	// Сбрасываем примитив
	ecdsa.clear();
	// Если ключ не EC либо кривую по опознавателю установить не удалось
	if((this->kind != kind_t::EC) || (::__nts_curve_of__(* this, curve) != error_t::NONE))
		// Выводим отказ установки
		return false;
	// Если кривую в примитив установить не удалось
	if(!ecdsa.start(curve))
		// Выводим отказ установки
		return false;
	// Если ключ несёт секретную часть
	if(this->secret())
		// Выводим итог установки ключа подписи
		return ecdsa.secret(view_t(this->d.data(), this->d.size()));
	// Выводим итог установки ключа проверки подписи
	return ecdsa.key(view_t(this->x.data(), this->x.size()), view_t(this->y.data(), this->y.size()));
}
/**
 * @brief Метод установки ключа SM2 из разобранного ключа
 *
 * @param sm2Sign примитив, в который устанавливается ключ
 * @param curve   кривая, которая устанавливается по опознавателю ключа
 * @param id      опознаватель подписывающего для выработки Z_A
 * @return        признак успешности установки ключа
 *
 */
bool nts::keys::Key::load(sign::sm2_t & sm2Sign, curve::curve_t & curve, const view_t & id) const noexcept {
	// Сбрасываем примитив
	sm2Sign.clear();
	// Если ключ не SM2 либо кривую по опознавателю установить не удалось
	if((this->kind != kind_t::SM2) || (::__nts_curve_of__(* this, curve) != error_t::NONE))
		// Выводим отказ установки
		return false;
	// Если кривую в примитив установить не удалось
	if(!sm2Sign.start(curve))
		// Выводим отказ установки
		return false;
	// Если ключ несёт секретную часть
	if(this->secret())
		// Выводим итог установки ключа подписи
		return sm2Sign.secret(view_t(this->d.data(), this->d.size()), id);
	// Выводим итог установки ключа проверки подписи
	return sm2Sign.key(view_t(this->x.data(), this->x.size()), view_t(this->y.data(), this->y.size()), id);
}
/**
 * @brief Метод установки ключа Ed25519 из разобранного ключа
 *
 * @param ed25519 примитив, в который устанавливается ключ
 * @return        признак успешности установки ключа
 *
 */
bool nts::keys::Key::load(sign::ed25519_t & ed25519) const noexcept {
	// Сбрасываем примитив
	ed25519.clear();
	// Если ключ не Ed25519
	if(this->kind != kind_t::ED25519)
		// Выводим отказ установки
		return false;
	// Если ключ несёт секретную часть
	if(this->secret())
		// Выводим итог установки ключа подписи
		return ed25519.secret(view_t(this->d.data(), this->d.size()));
	// Выводим итог установки ключа проверки подписи
	return ed25519.key(view_t(this->key.data(), this->key.size()));
}
/**
 * @brief Метод установки ключа Ed448 из разобранного ключа
 *
 * @param ed448 примитив, в который устанавливается ключ
 * @return      признак успешности установки ключа
 *
 */
bool nts::keys::Key::load(sign::ed448_t & ed448) const noexcept {
	// Сбрасываем примитив
	ed448.clear();
	// Если ключ не Ed448
	if(this->kind != kind_t::ED448)
		// Выводим отказ установки
		return false;
	// Если ключ несёт секретную часть
	if(this->secret())
		// Выводим итог установки ключа подписи
		return ed448.secret(view_t(this->d.data(), this->d.size()));
	// Выводим итог установки ключа проверки подписи
	return ed448.key(view_t(this->key.data(), this->key.size()));
}
/**
 * @brief Метод установки ключа ГОСТ Р 34.10-2012 из разобранного ключа
 *
 * @param gost  примитив, в который устанавливается ключ
 * @param curve кривая, которая устанавливается по опознавателю ключа
 * @return      признак успешности установки ключа
 *
 */
bool nts::keys::Key::load(sign::gost_t & gost, curve::curve_t & curve) const noexcept {
	// Сбрасываем примитив
	gost.clear();
	// Если ключ не ГОСТ либо кривую по опознавателю установить не удалось
	if((this->kind != kind_t::GOST) || (::__nts_curve_of__(* this, curve) != error_t::NONE))
		// Выводим отказ установки
		return false;
	// Если кривую в примитив установить не удалось
	if(!gost.start(curve))
		// Выводим отказ установки
		return false;
	// Если ключ несёт секретную часть
	if(this->secret())
		// Выводим итог установки ключа подписи
		return gost.secret(view_t(this->d.data(), this->d.size()));
	// Выводим итог установки ключа проверки подписи
	return gost.key(view_t(this->x.data(), this->x.size()), view_t(this->y.data(), this->y.size()));
}
/**
 * @brief Метод установки ключа ML-DSA из разобранного ключа
 *
 * @param mldsa примитив, в который устанавливается ключ
 * @return      признак успешности установки ключа
 *
 */
bool nts::keys::Key::load(sign::mldsa_t & mldsa) const noexcept {
	// Сбрасываем примитив
	mldsa.clear();
	// Если ключ не ML-DSA
	if(this->kind != kind_t::MLDSA)
		// Выводим отказ установки
		return false;
	// Набор параметров ключа
	sign::mldsa_t::set_t set = sign::mldsa_t::set_t::NONE;
	// Если ключ несёт секретную часть
	if(this->secret()){
		// Если запись секрета длиной набора ML-DSA-44
		if(this->d.size() == 2560)
			// Устанавливаем набор ML-DSA-44
			set = sign::mldsa_t::set_t::DSA44;
		// Если запись секрета длиной набора ML-DSA-65
		else if(this->d.size() == 4032)
			// Устанавливаем набор ML-DSA-65
			set = sign::mldsa_t::set_t::DSA65;
		// Если запись секрета длиной набора ML-DSA-87
		else if(this->d.size() == 4896)
			// Устанавливаем набор ML-DSA-87
			set = sign::mldsa_t::set_t::DSA87;
		// Если набор не определён
		if(set == sign::mldsa_t::set_t::NONE)
			// Выводим отказ установки
			return false;
		// Выводим итог установки ключа подписи
		return mldsa.secret(set, view_t(this->d.data(), this->d.size()));
	}
	// Если запись открытого ключа длиной набора ML-DSA-44
	if(this->key.size() == 1312)
		// Устанавливаем набор ML-DSA-44
		set = sign::mldsa_t::set_t::DSA44;
	// Если запись открытого ключа длиной набора ML-DSA-65
	else if(this->key.size() == 1952)
		// Устанавливаем набор ML-DSA-65
		set = sign::mldsa_t::set_t::DSA65;
	// Если запись открытого ключа длиной набора ML-DSA-87
	else if(this->key.size() == 2592)
		// Устанавливаем набор ML-DSA-87
		set = sign::mldsa_t::set_t::DSA87;
	// Если набор не определён
	if(set == sign::mldsa_t::set_t::NONE)
		// Выводим отказ установки
		return false;
	// Выводим итог установки ключа проверки подписи
	return mldsa.key(set, view_t(this->key.data(), this->key.size()));
}
/**
 * @brief Конструктор класса Key
 *
 */
nts::keys::Key::Key() noexcept : kind(kind_t::NONE) {}
/**
 * @brief Деструктор класса Key
 *
 */
nts::keys::Key::~Key() noexcept {
	// Сбрасываем ключ с затиранием секретных составляющих
	this->clear();
}

/**
 * @brief Метод проверки готовности ключа
 *
 * @return признак подготовленного ключа
 *
 */
bool nts::keys::Signer::ready() const noexcept {
	// Выводим признак подготовленного ключа
	return (this->_kind != kind_t::NONE);
}
/**
 * @brief Метод получения вида подготовленного ключа
 *
 * @return вид ключа, kind_t::NONE у неподготовленного
 *
 */
nts::keys::kind_t nts::keys::Signer::kind() const noexcept {
	// Выводим вид подготовленного ключа
	return this->_kind;
}
/**
 * @brief Метод получения кривой ключа
 *
 * @return кривая ключа EC либо ГОСТ, незаведённая у ключей иных видов
 *
 */
const nts::curve::curve_t & nts::keys::Signer::curve() const noexcept {
	// Незаведённая кривая для ключей иных видов
	static const curve::curve_t empty;
	// Выводим кривую ключа
	return (this->_curve ? (* this->_curve) : empty);
}
/**
 * @brief Метод получения модуля подписи RSA
 *
 * @return модуль подписи с установленным ключом RSA, пустой у ключей иных видов
 *
 */
const nts::sign::rsa_t & nts::keys::Signer::rsa() const noexcept {
	// Пустой модуль для ключей иных видов
	static const sign::rsa_t empty;
	// Выводим модуль подписи RSA
	return (this->_rsa ? (* this->_rsa) : empty);
}
/**
 * @brief Метод получения модуля подписи ECDSA
 *
 * @return модуль подписи с установленным ключом на кривой Вейерштрасса, пустой у ключей иных видов
 *
 */
const nts::sign::ecdsa_t & nts::keys::Signer::ecdsa() const noexcept {
	// Пустой модуль для ключей иных видов
	static const sign::ecdsa_t empty;
	// Выводим модуль подписи ECDSA
	return (this->_ecdsa ? (* this->_ecdsa) : empty);
}
/**
 * @brief Метод получения модуля подписи Ed25519
 *
 * @return модуль подписи с установленным ключом Ed25519, пустой у ключей иных видов
 *
 */
const nts::sign::ed25519_t & nts::keys::Signer::ed25519() const noexcept {
	// Пустой модуль для ключей иных видов
	static const sign::ed25519_t empty;
	// Выводим модуль подписи Ed25519
	return (this->_ed25519 ? (* this->_ed25519) : empty);
}
/**
 * @brief Метод получения модуля подписи Ed448
 *
 * @return модуль подписи с установленным ключом Ed448, пустой у ключей иных видов
 *
 */
const nts::sign::ed448_t & nts::keys::Signer::ed448() const noexcept {
	// Пустой модуль для ключей иных видов
	static const sign::ed448_t empty;
	// Выводим модуль подписи Ed448
	return (this->_ed448 ? (* this->_ed448) : empty);
}
/**
 * @brief Метод получения модуля подписи ГОСТ Р 34.10-2012
 *
 * @return модуль подписи с установленным ключом ГОСТ, пустой у ключей иных видов
 *
 */
const nts::sign::gost_t & nts::keys::Signer::gost() const noexcept {
	// Пустой модуль для ключей иных видов
	static const sign::gost_t empty;
	// Выводим модуль подписи ГОСТ
	return (this->_gost ? (* this->_gost) : empty);
}
/**
 * @brief Метод получения модуля подписи ML-DSA
 *
 * @return модуль подписи с установленным ключом ML-DSA, пустой у ключей иных видов
 *
 */
const nts::sign::mldsa_t & nts::keys::Signer::mldsa() const noexcept {
	// Пустой модуль для ключей иных видов
	static const sign::mldsa_t empty;
	// Выводим модуль подписи
	return (this->_mldsa ? (* this->_mldsa) : empty);
}
/**
 * @brief Метод получения модуля подписи SM2
 *
 * @return модуль подписи с установленным ключом SM2, пустой у ключей иных видов
 *
 */
const nts::sign::sm2_t & nts::keys::Signer::sm2() const noexcept {
	// Пустой модуль для ключей иных видов
	static const sign::sm2_t empty;
	// Выводим модуль подписи
	return (this->_sm2 ? (* this->_sm2) : empty);
}
/**
 * @brief Метод подготовки ключа по записи секретного ключа
 *
 * @param secret запись PrivateKeyInfo (PKCS #8) в DER либо в PEM без пароля
 * @return       отказ подготовки: EMPTY у пустой записи и у ключа без секретной
 *               части, ALGORITHM у ключа, подписи не выполняющего (X25519), VALUE у
 *               несогласованных составляющих, MEMORY у нехватки памяти под модуль,
 *               отказы разбора записи как у decode
 *
 */
nts::keys::error_t nts::keys::Signer::prepare(const view_t & secret) noexcept {
	// Сбрасываем прежний ключ
	this->clear();
	// Если запись ключа пуста
	if((secret.data == nullptr) || (secret.size == 0))
		// Выводим отказ пустой записи
		return error_t::EMPTY;
	// Разобранный ключ: секретные составляющие затираются при его уничтожении
	key_t key;
	/**
	 * @brief Функция разбора записи PrivateKeyInfo по RFC 5958
	 *
	 * @details Секретный ключ принимается записью PKCS #8 в DER либо в PEM: сперва пробуется
	 *          DER, ибо запись PEM начинается с текста и разбором DER отвергается сразу.
	 *
	 * @param der    разбираемая запись в кодировке DER
	 * @param result ключ, в который помещается итог разбора
	 * @return       отказ разбора записи
	 *
	 */
	error_t outcome = decodePrivateKeyInfo(secret, key);
	// Если памяти под разбор не хватило
	if(outcome == error_t::MEMORY)
		// Выводим отказ нехватки памяти
		return outcome;
	// Если запись DER не разобрана
	if(outcome != error_t::NONE){
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Текст записи PEM секретного ключа: затирается до уничтожения
			string text(reinterpret_cast <const char *> (secret.data), secret.size);
			// Разбираем запись PEM секретного ключа
			outcome = decode(text, view_t(), key);
			// Если текст записи непуст
			if(!text.empty())
				// Затираем текст записи секретного ключа
				nts::sys::wipe(reinterpret_cast <uint8_t *> (&text[0]), text.size());
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		}
		// Если запись PEM разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора записи
			return outcome;
	}
	// Если секретной части у ключа нет
	if(!key.secret())
		// Выводим отказ отсутствия секретной части
		return error_t::EMPTY;
	// Признак заведения ключа в модуле подписи
	bool loaded = false;
	/**
	 * Определяем вид ключа: модуль заводится лишь под свой вид, ибо модули иных видов
	 * стоили бы затирания их полной ёмкости при уничтожении ключа
	 */
	switch(key.kind){
		// Ключ RSA
		case kind_t::RSA: {
			// Заводим модуль подписи RSA
			this->_rsa.reset(new (nothrow) sign::rsa_t());
			// Если памяти под модуль не хватило
			if(!this->_rsa)
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
			// Заводим ключ в модуле подписи RSA
			loaded = key.load(* this->_rsa);
		} break;
		// Ключ на кривой Вейерштрасса
		case kind_t::EC: {
			// Заводим кривую и модуль подписи ECDSA
			this->_curve.reset(new (nothrow) curve::curve_t());
			// Заводим модуль подписи ECDSA
			this->_ecdsa.reset(new (nothrow) sign::ecdsa_t());
			// Если памяти под кривую либо модуль не хватило
			if(!this->_curve || !this->_ecdsa){
				// Сбрасываем ключ
				this->clear();
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
			}
			// Заводим ключ в модуле подписи ECDSA вместе с кривой
			loaded = key.load(* this->_ecdsa, * this->_curve);
		} break;
		// Ключ Ed25519
		case kind_t::ED25519: {
			// Заводим модуль подписи Ed25519
			this->_ed25519.reset(new (nothrow) sign::ed25519_t());
			// Если памяти под модуль не хватило
			if(!this->_ed25519)
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
			// Заводим ключ в модуле подписи Ed25519
			loaded = key.load(* this->_ed25519);
		} break;
		// Ключ Ed448
		case kind_t::ED448: {
			// Заводим модуль подписи Ed448
			this->_ed448.reset(new (nothrow) sign::ed448_t());
			// Если памяти под модуль не хватило
			if(!this->_ed448)
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
			// Заводим ключ в модуле подписи Ed448
			loaded = key.load(* this->_ed448);
		} break;
		// Ключ ГОСТ Р 34.10-2012
		case kind_t::GOST: {
			// Заводим кривую и модуль подписи ГОСТ
			this->_curve.reset(new (nothrow) curve::curve_t());
			// Заводим модуль подписи ГОСТ
			this->_gost.reset(new (nothrow) sign::gost_t());
			// Если памяти под кривую либо модуль не хватило
			if(!this->_curve || !this->_gost){
				// Сбрасываем ключ
				this->clear();
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
			}
			// Заводим ключ в модуле подписи ГОСТ вместе с кривой
			loaded = key.load(* this->_gost, * this->_curve);
		} break;
		// Ключ ML-DSA
		case kind_t::MLDSA: {
			// Заводим модуль подписи ML-DSA
			this->_mldsa.reset(new (nothrow) sign::mldsa_t());
			// Если памяти под модуль не хватило
			if(!this->_mldsa)
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
			// Заводим ключ в модуле подписи ML-DSA
			loaded = key.load(* this->_mldsa);
		} break;
		// Ключ SM2
		case kind_t::SM2: {
			// Заводим кривую и модуль подписи SM2
			this->_curve.reset(new (nothrow) curve::curve_t());
			// Заводим модуль подписи SM2
			this->_sm2.reset(new (nothrow) sign::sm2_t());
			// Если памяти под кривую либо модуль не хватило
			if(!this->_curve || !this->_sm2){
				// Сбрасываем ключ
				this->clear();
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
			}
			// Опознаватель подписи сертификата по RFC 8998
			static const char * ID = "1234567812345678";
			// Заводим ключ в модуле подписи SM2 вместе с кривой
			loaded = key.load(* this->_sm2, * this->_curve, view_t(reinterpret_cast <const uint8_t *> (ID), 16));
		} break;
		// Ключ, подписи не выполняющий
		default:
			// Выводим отказ вида ключа
			return error_t::ALGORITHM;
	}
	// Если ключ в модуле подписи не заведён
	if(!loaded){
		// Сбрасываем ключ
		this->clear();
		// Выводим отказ несогласованных составляющих
		return error_t::VALUE;
	}
	// Запоминаем вид подготовленного ключа
	this->_kind = key.kind;
	// Выводим успешность подготовки
	return error_t::NONE;
}
/**
 * @brief Метод подготовки ключа ГОСТ по голому скаляру
 *
 * @param scalar секретный скаляр порядком от старшего байта к младшему
 * @param curve  заведённая кривая ключа
 * @return       отказ подготовки: EMPTY у пустого скаляра, CURVE у незаведённой
 *               кривой, VALUE у скаляра вне порядка кривой, MEMORY у нехватки памяти
 *
 */
nts::keys::error_t nts::keys::Signer::prepare(const view_t & scalar, const curve::curve_t & curve) noexcept {
	// Сбрасываем прежний ключ
	this->clear();
	// Если скаляр пуст
	if((scalar.data == nullptr) || (scalar.size == 0))
		// Выводим отказ пустого скаляра
		return error_t::EMPTY;
	// Если кривая не заведена
	if(!curve.ready())
		// Выводим отказ кривой
		return error_t::CURVE;
	// Заводим модуль подписи ГОСТ
	this->_gost.reset(new (nothrow) sign::gost_t());
	// Заводим копию кривой ключа и модуль подписи ГОСТ: модуль ссылается на кривую
	this->_curve.reset(new (nothrow) curve::curve_t(curve));
	// Если памяти под кривую либо модуль не хватило
	if(!this->_curve || !this->_gost){
		// Сбрасываем ключ
		this->clear();
		// Выводим отказ нехватки памяти
		return error_t::MEMORY;
	}
	// Если кривую подписи установить либо скаляр завести не удалось
	if(!this->_gost->start(* this->_curve) || !this->_gost->secret(scalar)){
		// Сбрасываем ключ
		this->clear();
		// Выводим отказ скаляра
		return error_t::VALUE;
	}
	// Запоминаем вид подготовленного ключа
	this->_kind = kind_t::GOST;
	// Выводим успешность подготовки
	return error_t::NONE;
}
/**
 * @brief Метод сброса ключа
 *
 */
void nts::keys::Signer::clear() noexcept {
	// Сбрасываем вид ключа
	this->_kind = kind_t::NONE;
	// Уничтожаем модули подписи с затиранием: они ссылаются на кривую, потому идут первыми
	this->_rsa.reset();
	// Уничтожаем модуль подписи SM2
	this->_sm2.reset();
	// Уничтожаем модуль подписи ГОСТ
	this->_gost.reset();
	// Уничтожаем модуль подписи ML-DSA
	this->_mldsa.reset();
	// Уничтожаем модуль подписи ECDSA
	this->_ecdsa.reset();
	// Уничтожаем кривую ключа
	this->_curve.reset();
	// Уничтожаем модуль подписи Ed448
	this->_ed448.reset();
	// Уничтожаем модуль подписи Ed25519
	this->_ed25519.reset();
}
/**
 * @brief Конструктор класса Signer
 *
 */
nts::keys::Signer::Signer() noexcept : _kind(kind_t::NONE) {}
/**
 * @brief Деструктор класса Signer
 *
 */
nts::keys::Signer::~Signer() noexcept {
	// Сбрасываем ключ
	this->clear();
}

/**
 * @brief Функция разбора записи SubjectPublicKeyInfo
 *
 * @param der    разбираемая запись в кодировке DER
 * @param result ключ, в который помещается итог разбора
 * @return       отказ разбора записи
 *
 */
nts::keys::error_t nts::keys::decodeSubjectPublicKeyInfo(const view_t & der, key_t & result) noexcept {
	// Сбрасываем ключ
	result.clear();
	// Набор верхней записи
	asn1::element_t sequence;
	// Итог разбора верхней записи
	error_t outcome = ::__nts_outer__(der, sequence);
	// Если верхнюю запись разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Разборщик содержимого набора
	asn1::reader_t fields(sequence.content);
	// Разбираемый ключ
	key_t key;
	// Признак наличия настроек алгоритма
	bool present = false;
	// Опознаватель алгоритма ключа
	string algorithm = "";
	// Настройки алгоритма ключа
	asn1::element_t params;
	// Итог разбора алгоритма ключа
	outcome = ::__nts_algorithm_identifier__(fields, algorithm, params, present);
	// Если алгоритм ключа разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Строка битов открытого ключа
	asn1::element_t element;
	// Если строку битов открытого ключа разобрать не удалось
	if(!fields.next(asn1::tag_t::BIT_STRING, element))
		// Выводим переведённый отказ разбора
		return ::__nts_translate__(fields.error());
	// Если после строки битов остался хвост
	if(!fields.empty())
		// Выводим отказ устройства записи
		return error_t::STRUCTURE;
	// Просмотр байтов открытого ключа
	view_t bytes;
	// Количество неиспользуемых разрядов последнего байта
	uint8_t unused = 0;
	// Итог разбора строки битов
	const asn1::error_t parsed = asn1::bits(element, bytes, unused);
	// Если строку битов разобрать не удалось
	if(parsed != asn1::error_t::NONE)
		// Выводим переведённый отказ разбора
		return ::__nts_translate__(parsed);
	// Если разряды заняты не целиком
	if(unused != 0)
		// Выводим отказ устройства записи
		return error_t::STRUCTURE;
	// Если ключ RSA
	if(algorithm.compare(OID_RSA) == 0){
		// Если настройки не пусты: раздел 2.3.1 RFC 3279
		if(!present || !::__nts_tagged__(params, asn1::cls_t::UNIVERSAL, static_cast <uint32_t> (asn1::tag_t::NOTHING), false) || (params.content.size != 0))
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Разбираем RSAPublicKey
		outcome = ::__nts_rsa_public__(bytes, key);
	// Если ключ id-RSASSA-PSS
	} else if(algorithm.compare(OID_RSAPSS) == 0) {
		/**
		 * Настройки RSASSA-PSS по разделу 3.1 RFC 4055 вольны отсутствовать: разбору ключа они не мешают
		 */
		outcome = ::__nts_rsa_public__(bytes, key);
	// Если ключ EC
	} else if(algorithm.compare(OID_EC) == 0) {
		// Если кривая не именованная: раздел 2.1.1 RFC 5480
		if(!present || !::__nts_tagged__(params, asn1::cls_t::UNIVERSAL, static_cast <uint32_t> (asn1::tag_t::OBJECT), false))
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Итог разбора опознавателя кривой
		outcome = ::__nts_identifier__(params, key.oid);
		// Если опознаватель кривой разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Кривая ключа
		curve::curve_t curve;
		// Итог установки кривой
		outcome = ::__nts_curve_of__(key, curve);
		// Если кривую установить не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ установки
			return outcome;
		// Устанавливаем вид ключа: ключ на кривой curveSM2 есть ключ SM2, прочие EC - ECDSA
		key.kind = ((key.oid.compare(OID_SM2) == 0) ? kind_t::SM2 : kind_t::EC);
		// Разбираем несжатую точку
		outcome = ::__nts_point_of__(bytes, curve, key.x, key.y);
	// Если ключ SM2
	} else if(algorithm.compare(OID_SM2) == 0) {
		// Если настройки записаны: GB/T 32918 их не несёт, кривая curveSM2 подразумевается
		if(present)
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Запоминаем опознаватель кривой curveSM2
		key.oid = OID_SM2;
		// Кривая ключа
		curve::curve_t curve;
		// Итог установки кривой
		outcome = ::__nts_curve_of__(key, curve);
		// Если кривую установить не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ установки
			return outcome;
		// Устанавливаем вид ключа
		key.kind = kind_t::SM2;
		// Разбираем несжатую точку
		outcome = ::__nts_point_of__(bytes, curve, key.x, key.y);
	// Если ключ Ed25519 либо X25519
	} else if((algorithm.compare(OID_ED25519) == 0) || (algorithm.compare(OID_X25519) == 0)) {
		// Если настройки записаны: раздел 3 RFC 8410 их запрещает
		if(present)
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Если открытый ключ скопировать не удалось
		if(!::__nts_copy__(bytes.data, bytes.size, key.key))
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Устанавливаем вид ключа
		key.kind = ((algorithm.compare(OID_ED25519) == 0) ? kind_t::ED25519 : kind_t::X25519);
		// Проверяем открытый ключ
		outcome = ::__nts_derive__(key);
	// Если ключ Ed448
	} else if(algorithm.compare(OID_ED448) == 0) {
		// Если настройки записаны: раздел 3 RFC 8410 их запрещает
		if(present)
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Если открытый ключ записан не своей длиной
		if(bytes.size != sign::ed448_t::KEY_SIZE)
			// Выводим отказ негодного значения
			return error_t::VALUE;
		// Если открытый ключ скопировать не удалось
		if(!::__nts_copy__(bytes.data, bytes.size, key.key))
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Устанавливаем вид ключа
		key.kind = kind_t::ED448;
	// Если ключ ML-DSA
	} else if((algorithm.compare(OID_MLDSA44) == 0) || (algorithm.compare(OID_MLDSA65) == 0) || (algorithm.compare(OID_MLDSA87) == 0)) {
		// Если настройки записаны: раздел 5 RFC 9881 их запрещает
		if(present)
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Если размер открытого ключа не отвечает опознавателю набора
		if(((algorithm.compare(OID_MLDSA44) == 0) && (bytes.size != 1312)) ||
		   ((algorithm.compare(OID_MLDSA65) == 0) && (bytes.size != 1952)) ||
		   ((algorithm.compare(OID_MLDSA87) == 0) && (bytes.size != 2592)))
			// Выводим отказ негодного значения
			return error_t::VALUE;
		// Устанавливаем опознаватель алгоритма: обмен памяти не выделяет
		key.algorithm.swap(algorithm);
		// Если открытый ключ скопировать не удалось
		if(!::__nts_copy__(bytes.data, bytes.size, key.key))
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Устанавливаем вид ключа
		key.kind = kind_t::MLDSA;
	// Если ключ ГОСТ
	} else if((algorithm.compare(OID_GOST256) == 0) || (algorithm.compare(OID_GOST512) == 0) || (algorithm.compare(OID_GOST2001) == 0)) {
		// Если настройки не записаны
		if(!present)
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Устанавливаем опознаватель алгоритма: обмен памяти не выделяет
		key.algorithm.swap(algorithm);
		// Итог разбора настроек ключа
		outcome = ::__nts_gost_parameters__(params, key);
		// Если настройки ключа разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Разбираем открытый ключ
		outcome = ::__nts_gost_public__(bytes, key);
	// Если алгоритм ключа неизвестен
	} else return error_t::ALGORITHM;
	// Если ключ разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Переносим разобранный ключ в место назначения
	::__nts_transfer__(key, result);
	// Выводим успешность разбора
	return error_t::NONE;
}
/**
 * @brief Функция записи SubjectPublicKeyInfo
 *
 * @param key    записываемый ключ
 * @param result место, в которое помещается запись в кодировке DER
 * @return       отказ записи
 *
 */
nts::keys::error_t nts::keys::encodeSubjectPublicKeyInfo(const key_t & key, vector <uint8_t> & result) noexcept {
	// Записчик тела открытого ключа
	asn1::writer_t body;
	// Открытый ключ Ed25519, X25519, Ed448 либо несжатая точка EC
	vector <uint8_t> point;
	// Итог сборки тела открытого ключа
	error_t outcome = error_t::NONE;
	/**
	 * Определяем вид ключа по опознавателю
	 */
	switch(static_cast <uint8_t> (key.kind)){
		// Если записывается ключ RSA
		case static_cast <uint8_t> (kind_t::RSA):
			// Собираем RSAPublicKey
			outcome = ::__nts_rsa_integers__(key, false, body);
		break;
		// Если записывается ключ EC
		case static_cast <uint8_t> (kind_t::EC): {
			// Если координаты не заполнены либо различны длиной
			if(key.x.empty() || (key.x.size() != key.y.size()))
				// Выводим отказ пустого ключа
				return error_t::EMPTY;
			/**
			 * Выполняем перехват ошибок
			 */
			try {
				// Заводим признак несжатой записи точки
				point.assign(1, 0x04);
				// Дописываем первую координату
				point.insert(point.end(), key.x.begin(), key.x.end());
				// Дописываем вторую координату
				point.insert(point.end(), key.y.begin(), key.y.end());
			/**
			 * Выполняем перехват ошибок
			 */
			} catch(const bad_alloc &) {
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
			}
		} break;
		// Если записывается ключ X25519 либо Ed25519
		case static_cast <uint8_t> (kind_t::X25519):
		case static_cast <uint8_t> (kind_t::ED25519): {
			// Если открытый ключ записан не своей длиной
			if(key.key.size() != CURVE25519)
				// Выводим отказ пустого ключа
				return error_t::EMPTY;
			// Если открытый ключ скопировать не удалось
			if(!::__nts_copy__(key.key.data(), key.key.size(), point))
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
		} break;
		// Если записывается ключ Ed448
		case static_cast <uint8_t> (kind_t::ED448): {
			// Если открытый ключ записан не своей длиной
			if(key.key.size() != sign::ed448_t::KEY_SIZE)
				// Выводим отказ пустого ключа
				return error_t::EMPTY;
			// Если открытый ключ скопировать не удалось
			if(!::__nts_copy__(key.key.data(), key.key.size(), point))
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
		} break;
		// Если записывается ключ ML-DSA
		case static_cast <uint8_t> (kind_t::MLDSA): {
			// Если размер записи не отвечает ни одному набору
			if((key.key.size() != 1312) && (key.key.size() != 1952) && (key.key.size() != 2592))
				// Выводим отказ пустого ключа
				return error_t::EMPTY;
			// Если открытый ключ скопировать не удалось
			if(!::__nts_copy__(key.key.data(), key.key.size(), point))
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
		} break;
		// Если записывается ключ ГОСТ
		case static_cast <uint8_t> (kind_t::GOST): {
			// Если координаты не заполнены, различны длиной либо алгоритм не согласован
			if(key.x.empty() || (key.x.size() != key.y.size()) || !::__nts_gost_algorithm__(key))
				// Выводим отказ пустого ключа
				return error_t::EMPTY;
			// Собираем строку байтов координат порядком от младшего байта к старшему
			outcome = ::__nts_reversed_octets__(body, key.x, key.y);
		} break;
		// Если вид ключа не установлен
		default:
			// Выводим отказ пустого ключа
			return error_t::EMPTY;
	}
	// Если тело открытого ключа собрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ сборки
		return outcome;
	// Записчик записи
	asn1::writer_t writer;
	// Открываем набор записи
	writer.open(asn1::tag_t::SEQUENCE);
	// Итог записи набора алгоритма
	outcome = ::__nts_algorithm_identifier__(writer, key);
	// Если набор алгоритма записать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ записи
		return outcome;
	// Просмотр тела открытого ключа: у RSA и ГОСТ из записчика, у прочих из набора байтов
	const view_t bytes = (point.empty() ? body.data() : view_t(point.data(), point.size()));
	// Записываем строку битов открытого ключа
	writer.bits(bytes);
	// Закрываем набор записи
	writer.close();
	// Выводим итог завершения записи
	return ::__nts_finish__(writer, result);
}
/**
 * @brief Функция разбора записи PrivateKeyInfo по RFC 5958
 *
 * @param der    разбираемая запись в кодировке DER
 * @param result ключ, в который помещается итог разбора
 * @return       отказ разбора записи
 *
 */
nts::keys::error_t nts::keys::decodePrivateKeyInfo(const view_t & der, key_t & result) noexcept {
	// Сбрасываем ключ
	result.clear();
	// Набор верхней записи
	asn1::element_t sequence;
	// Итог разбора верхней записи
	error_t outcome = ::__nts_outer__(der, sequence);
	// Если верхнюю запись разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Разборщик содержимого набора
	asn1::reader_t fields(sequence.content);
	// Разбираемый элемент набора
	asn1::element_t element;
	// Если издание записи разобрать не удалось
	if(!fields.next(asn1::tag_t::INTEGER, element))
		// Выводим переведённый отказ разбора
		return ::__nts_translate__(fields.error());
	// Издание записи
	int64_t version = -1;
	// Итог разбора издания записи
	outcome = ::__nts_small_integer__(element, version);
	// Если издание записи разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Если издание записи не первое и не второе: раздел 2 RFC 5958
	if((version != 0) && (version != 1))
		// Выводим отказ устройства записи
		return error_t::STRUCTURE;
	// Разбираемый ключ
	key_t key;
	// Опознаватель алгоритма ключа
	string algorithm;
	// Настройки алгоритма ключа
	asn1::element_t params;
	// Признак наличия настроек алгоритма
	bool present = false;
	// Итог разбора алгоритма ключа
	outcome = ::__nts_algorithm_identifier__(fields, algorithm, params, present);
	// Если алгоритм ключа разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Если строку байтов секретного ключа разобрать не удалось
	if(!fields.next(asn1::tag_t::OCTET_STRING, element) || element.constructed)
		// Выводим переведённый отказ разбора
		return ::__nts_translate__(fields.error());
	// Просмотр записи секретного ключа
	const view_t body = element.content;
	// Просмотр записанного открытого ключа
	view_t opened;
	// Если необязательные поля записаны
	if(!fields.empty()){
		// Если очередное поле разобрать не удалось
		if(!fields.next(element))
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(fields.error());
		// Признак неразобранного поля
		bool pending = true;
		// Если поле есть набор свойств: они пропускаются
		if(::__nts_tagged__(element, asn1::cls_t::CONTEXT, 0, true)){
			// Снимаем признак неразобранного поля
			pending = false;
			// Если запись продолжается
			if(!fields.empty()){
				// Если очередное поле разобрать не удалось
				if(!fields.next(element))
					// Выводим переведённый отказ разбора
					return ::__nts_translate__(fields.error());
				// Устанавливаем признак неразобранного поля
				pending = true;
			}
		}
		// Если поле есть открытый ключ: дозволен лишь второму изданию записи
		if(pending && ::__nts_tagged__(element, asn1::cls_t::CONTEXT, 1, false)){
			// Если издание записи первое
			if(version != 1)
				// Выводим отказ устройства записи
				return error_t::STRUCTURE;
			// Количество неиспользуемых разрядов последнего байта
			uint8_t unused = 0;
			// Строка битов открытого ключа: метка неявная, разбирается как строка битов
			asn1::element_t bits = element;
			// Итог разбора строки битов
			const asn1::error_t parsed = asn1::bits(bits, opened, unused);
			// Если строку битов разобрать не удалось либо разряды не заняты целиком
			if((parsed != asn1::error_t::NONE) || (unused != 0))
				// Выводим отказ разбора
				return ((parsed == asn1::error_t::NONE) ? error_t::STRUCTURE : ::__nts_translate__(parsed));
		// Если поле не опознано
		} else if(pending)
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Если после полей остался хвост
		if(!fields.empty())
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
	}
	// Если ключ RSA
	if(algorithm.compare(OID_RSA) == 0){
		// Если настройки не пусты: раздел 2.3.1 RFC 3279
		if(!present || !::__nts_tagged__(params, asn1::cls_t::UNIVERSAL, static_cast <uint32_t> (asn1::tag_t::NOTHING), false) || (params.content.size != 0))
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Разбираем RSAPrivateKey
		outcome = ::__nts_rsa_secret__(body, key);
	// Если ключ id-RSASSA-PSS
	} else if(algorithm.compare(OID_RSAPSS) == 0) {
		/**
		 * Настройки RSASSA-PSS по разделу 3.1 RFC 4055 вольны отсутствовать: разбору ключа они не мешают
		 */
		outcome = ::__nts_rsa_secret__(body, key);
	// Если ключ EC
	} else if(algorithm.compare(OID_EC) == 0) {
		// Если кривая не именованная
		if(!present || !::__nts_tagged__(params, asn1::cls_t::UNIVERSAL, static_cast <uint32_t> (asn1::tag_t::OBJECT), false))
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Итог разбора опознавателя кривой
		outcome = ::__nts_identifier__(params, key.oid);
		// Если опознаватель кривой разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Разбираем ECPrivateKey внутри обёртки
		outcome = ::__nts_ec_secret__(body, true, key);
		// Если ключ разобран, а кривая его - curveSM2: вид ключа есть SM2, а не ECDSA
		if((outcome == error_t::NONE) && (key.oid.compare(OID_SM2) == 0))
			// Устанавливаем вид ключа
			key.kind = kind_t::SM2;
		// Если ключ разобран, а обёртка несёт открытый ключ
		if((outcome == error_t::NONE) && (opened.data != nullptr)){
			// Кривая ключа
			curve::curve_t curve;
			// Итог установки кривой
			outcome = ::__nts_curve_of__(key, curve);
			// Записанные координаты открытого ключа
			vector <uint8_t> x, y;
			// Если кривая установлена
			if(outcome == error_t::NONE)
				// Разбираем несжатую точку
				outcome = ::__nts_point_of__(opened, curve, x, y);
			// Если точка разобрана, а с выведенной не сошлась
			if((outcome == error_t::NONE) && (!::__nts_same__(x, key.x) || !::__nts_same__(y, key.y)))
				// Устанавливаем отказ негодного значения
				outcome = error_t::VALUE;
		}
	// Если ключ SM2
	} else if(algorithm.compare(OID_SM2) == 0) {
		// Если настройки записаны: GB/T 32918 их не несёт, кривая curveSM2 подразумевается
		if(present)
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Запоминаем опознаватель кривой curveSM2
		key.oid = OID_SM2;
		// Разбираем ECPrivateKey внутри обёртки
		outcome = ::__nts_ec_secret__(body, true, key);
		// Если ключ разобран, вид его - SM2
		if(outcome == error_t::NONE)
			// Устанавливаем вид ключа
			key.kind = kind_t::SM2;
		// Если ключ разобран, а обёртка несёт открытый ключ
		if((outcome == error_t::NONE) && (opened.data != nullptr)){
			// Кривая ключа
			curve::curve_t curve;
			// Итог установки кривой
			outcome = ::__nts_curve_of__(key, curve);
			// Записанные координаты открытого ключа
			vector <uint8_t> x, y;
			// Если кривая установлена
			if(outcome == error_t::NONE)
				// Разбираем несжатую точку
				outcome = ::__nts_point_of__(opened, curve, x, y);
			// Если точка разобрана, а с выведенной не сошлась
			if((outcome == error_t::NONE) && (!::__nts_same__(x, key.x) || !::__nts_same__(y, key.y)))
				// Устанавливаем отказ негодного значения
				outcome = error_t::VALUE;
		}
	// Если ключ Ed25519 либо X25519
	} else if((algorithm.compare(OID_ED25519) == 0) || (algorithm.compare(OID_X25519) == 0)) {
		// Если настройки записаны: раздел 3 RFC 8410 их запрещает
		if(present)
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Если обёртка несёт открытый ключ
		if(opened.data != nullptr){
			// Если открытый ключ скопировать не удалось: выведение сличит его с зерном
			if(!::__nts_copy__(opened.data, opened.size, key.key))
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
		}
		// Разбираем зерно
		outcome = ::__nts_seed_secret__(body, ((algorithm.compare(OID_ED25519) == 0) ? kind_t::ED25519 : kind_t::X25519), key);
	// Если ключ Ed448
	} else if(algorithm.compare(OID_ED448) == 0) {
		// Если настройки записаны: раздел 3 RFC 8410 их запрещает
		if(present)
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Если обёртка несёт открытый ключ
		if(opened.data != nullptr){
			// Если открытый ключ скопировать не удалось: выведение сличит его с зерном
			if(!::__nts_copy__(opened.data, opened.size, key.key))
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
		}
		// Строка байтов зерна
		asn1::element_t grain;
		// Разборщик записи зерна
		asn1::reader_t reader(body);
		// Если строку байтов зерна разобрать не удалось
		if(!reader.next(asn1::tag_t::OCTET_STRING, grain) || grain.constructed)
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(reader.error());
		// Если после зерна остался хвост
		if(!reader.empty())
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Если зерно записано не своей длиной
		if(grain.content.size != sign::ed448_t::KEY_SIZE)
			// Выводим отказ негодного значения
			return error_t::VALUE;
		// Если зерно скопировать не удалось
		if(!::__nts_copy__(grain.content.data, grain.content.size, key.d))
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Устанавливаем вид ключа
		key.kind = kind_t::ED448;
		// Выведение открытой части ключа
		outcome = ::__nts_derive__(key);
	// Если ключ ML-DSA
	} else if((algorithm.compare(OID_MLDSA44) == 0) || (algorithm.compare(OID_MLDSA65) == 0) || (algorithm.compare(OID_MLDSA87) == 0)) {
		// Если настройки записаны: раздел 5 RFC 9881 их запрещает
		if(present)
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Устанавливаем опознаватель алгоритма: обмен памяти не выделяет
		key.algorithm.swap(algorithm);
		// Разбираем секретный ключ
		outcome = ::__nts_mldsa_secret__(body, key.algorithm, key);
		// Если ключ разобран, а обёртка несёт открытый ключ, а с выведенным не сошёлся
		if((outcome == error_t::NONE) && (opened.data != nullptr) &&
		  ((opened.size != key.key.size()) || (::memcmp(opened.data, key.key.data(), key.key.size()) != 0)))
			// Устанавливаем отказ негодного значения
			outcome = error_t::VALUE;
	// Если ключ ГОСТ
	} else if((algorithm.compare(OID_GOST256) == 0) || (algorithm.compare(OID_GOST512) == 0) || (algorithm.compare(OID_GOST2001) == 0)) {
		// Если настройки не записаны
		if(!present)
			// Выводим отказ алгоритма
			return error_t::ALGORITHM;
		// Устанавливаем опознаватель алгоритма: обмен памяти не выделяет
		key.algorithm.swap(algorithm);
		// Итог разбора настроек ключа
		outcome = ::__nts_gost_parameters__(params, key);
		// Если настройки ключа разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Разбираем секретный ключ
		outcome = ::__nts_gost_secret__(body, key);
		// Если ключ разобран, а опознаватель алгоритма с кривой не согласован
		if((outcome == error_t::NONE) && !::__nts_gost_algorithm__(key))
			// Устанавливаем отказ алгоритма
			outcome = error_t::ALGORITHM;
	// Если алгоритм ключа неизвестен
	} else return error_t::ALGORITHM;
	// Если ключ разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Переносим разобранный ключ в место назначения
	::__nts_transfer__(key, result);
	// Выводим успешность разбора
	return error_t::NONE;
}
/**
 * @brief Функция записи PrivateKeyInfo по RFC 5958
 *
 * @param key    записываемый ключ
 * @param result место, в которое помещается запись в кодировке DER
 * @return       отказ записи
 *
 */
nts::keys::error_t nts::keys::encodePrivateKeyInfo(const key_t & key, vector <uint8_t> & result) noexcept {
	// Если секретной части нет
	if(!key.secret())
		// Выводим отказ пустого ключа
		return error_t::EMPTY;
	// Записчик тела секретного ключа
	asn1::writer_t body;
	// Итог сборки тела секретного ключа
	error_t outcome = ::__nts_secret_body__(key, body);
	// Если тело секретного ключа собрать не удалось
	if(outcome != error_t::NONE){
		// Затираем буфер записчика
		::__nts_scrub__(body);
		// Выводим отказ сборки
		return outcome;
	}
	// Записчик записи
	asn1::writer_t writer;
	// Открываем набор записи
	writer.open(asn1::tag_t::SEQUENCE);
	// Записываем издание записи: открытого ключа обёртка не несёт
	writer.integer(0);
	// Итог записи набора алгоритма
	outcome = ::__nts_algorithm_identifier__(writer, key);
	// Если набор алгоритма записать не удалось
	if(outcome != error_t::NONE){
		// Затираем буфер записчика
		::__nts_scrub__(body);
		// Выводим отказ записи
		return outcome;
	}
	// Записываем тело секретного ключа строкой байтов
	writer.octets(body.data());
	// Закрываем набор записи
	writer.close();
	// Затираем буфер тела
	::__nts_scrub__(body);
	// Итог завершения записи
	outcome = ::__nts_finish__(writer, result);
	// Затираем буфер записи
	::__nts_scrub__(writer);
	// Выводим итог завершения записи
	return outcome;
}
/**
 * @brief Функция разбора записи ECPrivateKey по RFC 5915 вне обёртки
 *
 * @param der    разбираемая запись в кодировке DER
 * @param result ключ, в который помещается итог разбора
 * @return       отказ разбора записи
 *
 */
nts::keys::error_t nts::keys::decodeECPrivateKey(const view_t & der, key_t & result) noexcept {
	// Сбрасываем ключ
	result.clear();
	// Разбираемый ключ
	key_t key;
	// Итог разбора ECPrivateKey с кривой внутри
	const error_t outcome = ::__nts_ec_secret__(der, false, key);
	// Если ключ разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Переносим разобранный ключ в место назначения
	::__nts_transfer__(key, result);
	// Выводим успешность разбора
	return error_t::NONE;
}
/**
 * @brief Функция записи ECPrivateKey по RFC 5915 вне обёртки
 *
 * @param key    записываемый ключ
 * @param result место, в которое помещается запись в кодировке DER
 * @return       отказ записи
 *
 */
nts::keys::error_t nts::keys::encodeECPrivateKey(const key_t & key, vector <uint8_t> & result) noexcept {
	// Записчик записи
	asn1::writer_t writer;
	// Итог сборки ECPrivateKey с кривой внутри
	error_t outcome = ::__nts_ec_secret__(key, true, writer);
	// Если запись собрана
	if(outcome == error_t::NONE)
		// Завершаем запись
		outcome = ::__nts_finish__(writer, result);
	// Затираем буфер записи
	::__nts_scrub__(writer);
	// Выводим итог записи
	return outcome;
}
/**
 * @brief Функция разбора записи RSAPrivateKey по RFC 8017
 *
 * @param der    разбираемая запись в кодировке DER
 * @param result ключ, в который помещается итог разбора
 * @return       отказ разбора записи
 *
 */
nts::keys::error_t nts::keys::decodeRSAPrivateKey(const view_t & der, key_t & result) noexcept {
	// Сбрасываем ключ
	result.clear();
	// Разбираемый ключ
	key_t key;
	// Итог разбора RSAPrivateKey
	const error_t outcome = ::__nts_rsa_secret__(der, key);
	// Если ключ разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Переносим разобранный ключ в место назначения
	::__nts_transfer__(key, result);
	// Выводим успешность разбора
	return error_t::NONE;
}
/**
 * @brief Функция записи RSAPrivateKey по RFC 8017
 *
 * @param key    записываемый ключ
 * @param result место, в которое помещается запись в кодировке DER
 * @return       отказ записи
 *
 */
nts::keys::error_t nts::keys::encodeRSAPrivateKey(const key_t & key, vector <uint8_t> & result) noexcept {
	// Записчик записи
	asn1::writer_t writer;
	// Итог сборки RSAPrivateKey
	error_t outcome = ::__nts_rsa_integers__(key, true, writer);
	// Если запись собрана
	if(outcome == error_t::NONE)
		// Завершаем запись
		outcome = ::__nts_finish__(writer, result);
	// Затираем буфер записи
	::__nts_scrub__(writer);
	// Выводим итог записи
	return outcome;
}
/**
 * @brief Функция разбора записи RSAPublicKey по RFC 8017
 *
 * @param der    разбираемая запись в кодировке DER
 * @param result ключ, в который помещается итог разбора
 * @return       отказ разбора записи
 *
 */
nts::keys::error_t nts::keys::decodeRSAPublicKey(const view_t & der, key_t & result) noexcept {
	// Сбрасываем ключ
	result.clear();
	// Разбираемый ключ
	key_t key;
	// Итог разбора RSAPublicKey
	const error_t outcome = ::__nts_rsa_public__(der, key);
	// Если ключ разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Переносим разобранный ключ в место назначения
	::__nts_transfer__(key, result);
	// Выводим успешность разбора
	return error_t::NONE;
}
/**
 * @brief Функция записи RSAPublicKey по RFC 8017
 *
 * @param key    записываемый ключ
 * @param result место, в которое помещается запись в кодировке DER
 * @return       отказ записи
 *
 */
nts::keys::error_t nts::keys::encodeRSAPublicKey(const key_t & key, vector <uint8_t> & result) noexcept {
	// Записчик записи
	asn1::writer_t writer;
	// Итог сборки RSAPublicKey
	const error_t outcome = ::__nts_rsa_integers__(key, false, writer);
	// Если запись собрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ сборки
		return outcome;
	// Выводим итог завершения записи
	return ::__nts_finish__(writer, result);
}
/**
 * @brief Функция разбора записи EncryptedPrivateKeyInfo по схеме PBES2 из RFC 8018
 *
 * @param der      разбираемая запись в кодировке DER
 * @param password пароль последовательностью октетов
 * @param result   ключ, в который помещается итог разбора
 * @return         отказ разбора записи
 *
 */
nts::keys::error_t nts::keys::decodeEncryptedPrivateKeyInfo(const view_t & der, const view_t & password, key_t & result) noexcept {
	// Сбрасываем ключ
	result.clear();
	// Набор верхней записи
	asn1::element_t sequence;
	// Итог разбора верхней записи
	error_t outcome = ::__nts_outer__(der, sequence);
	// Если верхнюю запись разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Разборщик содержимого набора
	asn1::reader_t fields(sequence.content);
	// Опознаватель схемы защиты
	string algorithm;
	// Настройки схемы защиты
	asn1::element_t params;
	// Признак наличия настроек схемы
	bool present = false;
	// Итог разбора схемы защиты
	outcome = ::__nts_algorithm_identifier__(fields, algorithm, params, present);
	// Если схему защиты разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Если схема защиты не PBES2 либо настроек нет
	if((algorithm.compare(OID_PBES2) != 0) || !present)
		// Выводим отказ схемы
		return error_t::CIPHER;
	// Просмотр соли
	view_t salt;
	// Количество оборотов выработки ключа
	uint32_t iterations = 0;
	// Алгоритм имитовставки
	digest::hash_t prf = digest::hash_t::NONE;
	// Длина ключа шифра в разрядах
	size_t bits = 0;
	// Просмотр синхропосылки
	view_t synchro;
	// Итог разбора настроек схемы
	outcome = ::__nts_pbes2__(params, salt, iterations, prf, bits, synchro);
	// Если настройки схемы разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Строка байтов шифртекста
	asn1::element_t element;
	// Если шифртекст разобрать не удалось
	if(!fields.next(asn1::tag_t::OCTET_STRING, element) || element.constructed)
		// Выводим переведённый отказ разбора
		return ::__nts_translate__(fields.error());
	// Если после шифртекста остался хвост
	if(!fields.empty())
		// Выводим отказ устройства записи
		return error_t::STRUCTURE;
	// Просмотр шифртекста
	const view_t encrypted = element.content;
	// Если шифртекст не занимает целого количества блоков
	if((encrypted.size < BLOCK) || ((encrypted.size % BLOCK) != 0))
		// Выводим отказ устройства записи
		return error_t::STRUCTURE;
	// Ключ шифра
	uint8_t secret[cipher::AES_KEY];
	// Если ключ шифра из пароля вывести не удалось
	if(!digest::pbkdf2(prf, password, salt, iterations, secret, bits / 8)){
		// Затираем ключ шифра
		wipe(secret, sizeof(secret));
		// Выводим отказ схемы
		return error_t::CIPHER;
	}
	// Шифр AES
	cipher::aes_t aes;
	// Признак установки ключа шифра
	const bool keyed = aes.key(view_t(secret, bits / 8));
	// Затираем ключ шифра
	wipe(secret, sizeof(secret));
	// Режим сцепления блоков
	cipher::chaining_t chaining;
	// Если ключ шифра либо синхропосылку установить не удалось
	if(!keyed || !chaining.start(cipher::block_t(aes), synchro))
		// Выводим отказ схемы
		return error_t::CIPHER;
	// Расшифрованная запись
	vector <uint8_t> plain;
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Выделяем место под расшифрованную запись
		plain.assign(encrypted.size, 0);
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const bad_alloc &) {
		// Выводим отказ нехватки памяти
		return error_t::MEMORY;
	}
	// Если расшифровать запись не удалось
	if(!chaining.decrypt(encrypted, plain.data())){
		// Затираем расшифрованную запись
		::__nts_erase__(plain);
		// Выводим отказ схемы
		return error_t::CIPHER;
	}
	// Длина дополнения PKCS #7
	const size_t padding = plain[plain.size() - 1];
	// Признак годности дополнения
	bool padded = ((padding >= 1) && (padding <= BLOCK));
	/**
	 * Проверяем байты дополнения: все они обязаны нести длину дополнения
	 */
	for(size_t i = 0; padded && (i < padding); i++)
		// Учитываем годность очередного байта дополнения
		padded = (plain[plain.size() - i - 1] == padding);
	// Если дополнение негодно: пароль не подошёл
	if(!padded){
		// Затираем расшифрованную запись
		::__nts_erase__(plain);
		// Выводим отказ пароля
		return error_t::PASSWORD;
	}
	// Разбираем расшифрованную запись
	outcome = decodePrivateKeyInfo(view_t(plain.data(), plain.size() - padding), result);
	// Затираем расшифрованную запись
	::__nts_erase__(plain);
	// Если запись разобрать не удалось и это не нехватка памяти: расшифровано не то
	if((outcome != error_t::NONE) && (outcome != error_t::MEMORY))
		// Выводим отказ пароля
		return error_t::PASSWORD;
	// Выводим итог разбора
	return outcome;
}
/**
 * @brief Функция разбора записи PKCS #12 по RFC 7292: ключа с цепочкой сертификатов
 *
 * @param der      разбираемая запись PFX в кодировке DER
 * @param password пароль последовательностью октетов
 * @param key      ключ, в который помещается итог разбора
 * @param chain    цепочка сертификатов, в которую помещаются разобранные записи DER
 * @return         отказ разбора записи
 *
 */
nts::keys::error_t nts::keys::decodePkcs12(const view_t & der, const view_t & password, key_t & key, vector <vector <uint8_t>> & chain) noexcept {
	// Сбрасываем ключ
	key.clear();
	// Сбрасываем цепочку сертификатов
	chain.clear();
	// Набор верхней записи PFX
	asn1::element_t pfx;
	// Итог разбора верхней записи
	error_t outcome = ::__nts_outer__(der, pfx);
	// Если верхнюю запись разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Разборщик содержимого записи PFX
	asn1::reader_t fields(pfx.content);
	// Разбираемый элемент записи
	asn1::element_t element;
	// Если издание записи разобрать не удалось
	if(!fields.next(asn1::tag_t::INTEGER, element))
		// Выводим переведённый отказ разбора
		return ::__nts_translate__(fields.error());
	// Издание записи
	int64_t version = -1;
	// Итог разбора издания записи
	outcome = ::__nts_small_integer__(element, version);
	// Если издание записи разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Если издание записи не третье: раздел 4.1 RFC 7292
	if(version != 3)
		// Выводим отказ устройства записи
		return error_t::STRUCTURE;
	// Сведения о содержимом AuthenticatedSafe
	asn1::element_t content;
	// Если сведения о содержимом разобрать не удалось
	if(!fields.next(asn1::tag_t::SEQUENCE, content) || !content.constructed)
		// Выводим переведённый отказ разбора
		return ::__nts_translate__(fields.error());
	// Опознаватель вида содержимого
	string kind = "";
	// Разборщик сведений о содержимом
	asn1::reader_t wrapper(content.content);
	// Если опознаватель вида содержимого разобрать не удалось
	if(!wrapper.next(asn1::tag_t::OBJECT, element))
		// Выводим переведённый отказ разбора
		return ::__nts_translate__(wrapper.error());
	// Итог разбора опознавателя вида содержимого
	outcome = ::__nts_identifier__(element, kind);
	// Если опознаватель вида содержимого разобрать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ разбора
		return outcome;
	// Если содержимое не данные PKCS #7
	if(kind.compare(OID_DATA) != 0)
		// Выводим отказ устройства записи
		return error_t::STRUCTURE;
	// Если содержимое данных не записано явным образом
	if(!wrapper.next(element) || !::__nts_tagged__(element, asn1::cls_t::CONTEXT, 0, true))
		// Выводим переведённый отказ разбора
		return ::__nts_translate__(wrapper.error());
	// Разборщик явного содержимого
	asn1::reader_t explicit_(element.content);
	// Если строку байтов AuthenticatedSafe разобрать не удалось
	if(!explicit_.next(asn1::tag_t::OCTET_STRING, element) || element.constructed)
		// Выводим переведённый отказ разбора
		return ::__nts_translate__(explicit_.error());
	// Просмотр соли имитовставки записи
	view_t macSalt;
	// Просмотр имитовставки записи
	view_t macValue;
	// Просмотр записи AuthenticatedSafe
	const view_t safe = element.content;
	// Признак наличия имитовставки записи
	bool macPresent = false;
	// Количество оборотов имитовставки записи
	uint32_t macIterations = 0;
	// Алгоритм хеша имитовставки записи
	digest::hash_t macHash = digest::hash_t::NONE;
	// Если запись продолжается: за содержимым идут сведения имитовставки MacData
	if(!fields.empty()){
		// Если сведения имитовставки разобрать не удалось
		if(!fields.next(asn1::tag_t::SEQUENCE, element) || !element.constructed)
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(fields.error());
		// Сведения о хеше имитовставки
		asn1::element_t digest;
		// Разборщик сведений имитовставки
		asn1::reader_t mac(element.content);
		// Если сведения о хеше разобрать не удалось
		if(!mac.next(asn1::tag_t::SEQUENCE, digest) || !digest.constructed)
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(mac.error());
		// Сведения об алгоритме хеша AlgorithmIdentifier
		asn1::element_t algorithmId;
		// Разборщик сведений о хеше
		asn1::reader_t info(digest.content);
		// Если сведения об алгоритме хеша разобрать не удалось: DigestInfo несёт AlgorithmIdentifier первым
		if(!info.next(asn1::tag_t::SEQUENCE, algorithmId) || !algorithmId.constructed)
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(info.error());
		// Опознаватель алгоритма хеша
		string algorithm = "";
		// Разборщик сведений об алгоритме хеша
		asn1::reader_t inner(algorithmId.content);
		// Если опознаватель алгоритма хеша разобрать не удалось
		if(!inner.next(asn1::tag_t::OBJECT, element))
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(inner.error());
		// Итог разбора опознавателя алгоритма хеша
		outcome = ::__nts_identifier__(element, algorithm);
		// Если опознаватель алгоритма хеша разобрать не удалось
		if(outcome != error_t::NONE)
			// Выводим отказ разбора
			return outcome;
		// Устанавливаем алгоритм хеша имитовставки
		macHash = ::__nts_hmac_of__(algorithm);
		// Если алгоритм хеша неизвестен
		if(macHash == digest::hash_t::NONE)
			// Выводим отказ схемы
			return error_t::CIPHER;
		// Если имитовставку из сведений о хеше разобрать не удалось: DigestInfo несёт её вторым элементом
		if(!info.next(asn1::tag_t::OCTET_STRING, element) || element.constructed)
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(info.error());
		// Устанавливаем просмотр имитовставки
		macValue = element.content;
		// Если соль имитовставки разобрать не удалось
		if(!mac.next(asn1::tag_t::OCTET_STRING, element) || element.constructed)
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(mac.error());
		// Устанавливаем просмотр соли имитовставки
		macSalt = element.content;
		// Если количество оборотов записано
		if(!mac.empty()){
			// Если количество оборотов разобрать не удалось
			if(!mac.next(asn1::tag_t::INTEGER, element))
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(mac.error());
			// Количество оборотов из записи
			int64_t count = 0;
			// Итог разбора количества оборотов
			outcome = ::__nts_small_integer__(element, count);
			// Если количество оборотов разобрать не удалось
			if(outcome != error_t::NONE)
				// Выводим отказ разбора
				return outcome;
			// Если количество оборотов не укладывается в дозволенное
			if((count < 1) || (count > PBKDF2_MOST))
				// Выводим отказ схемы
				return error_t::CIPHER;
			// Устанавливаем количество оборотов
			macIterations = static_cast <uint32_t> (count);
		// Иначе количество оборотов по умолчанию: раздел 6.1 RFC 7292
		} else macIterations = 1;
		// Если после сведений имитовставки остался хвост
		if(!mac.empty())
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
		// Отмечаем наличие имитовставки записи
		macPresent = true;
	}
	// Если после записи остался хвост
	if(!fields.empty())
		// Выводим отказ устройства записи
		return error_t::STRUCTURE;
	// Строка BMPString пароля
	vector <uint8_t> bmp;
	// Если пароль в строку BMPString обратить не удалось
	if(!::__nts_bmpstring__(password, bmp))
		// Выводим отказ нехватки памяти
		return error_t::MEMORY;
	// Если имитовставка записи задана: сверяем её прежде разбора мешков
	if(macPresent){
		// Ключ имитовставки записи
		uint8_t secret[64];
		// Длина ключа имитовставки: длина хеша алгоритма
		const size_t width = digest::length(macHash);
		// Если ключ имитовставки вывести не удалось: назначение 3 - имитовставка записи
		if(!::__nts_pkcs12kdf__(macHash, view_t(bmp.data(), bmp.size()), macSalt, macIterations, 3, secret, width)){
			// Затираем строку пароля
			::__nts_erase__(bmp);
			// Выводим отказ схемы
			return error_t::CIPHER;
		}
		// Выработанная имитовставка записи
		uint8_t computed[64];
		// Объект выработки имитовставки
		digest::mac_t macer;
		// Если ключ имитовставки установить не удалось
		if(!macer.start(macHash, view_t(secret, width))){
			// Затираем ключ имитовставки
			wipe(secret, sizeof(secret));
			// Затираем строку пароля
			::__nts_erase__(bmp);
			// Выводим отказ схемы
			return error_t::CIPHER;
		}
		// Подаём запись AuthenticatedSafe
		macer.update(safe);
		// Снимаем выработанную имитовставку
		const bool made = macer.finish(computed, width);
		// Затираем ключ имитовставки
		wipe(secret, sizeof(secret));
		// Если имитовставку выработать не удалось
		if(!made){
			// Затираем строку пароля
			::__nts_erase__(bmp);
			// Выводим отказ схемы
			return error_t::CIPHER;
		}
		// Если имитовставка записи не сошлась: пароль не подошёл
		if((macValue.size != width) || (::memcmp(macValue.data, computed, width) != 0)){
			// Затираем выработанную имитовставку
			wipe(computed, sizeof(computed));
			// Затираем строку пароля
			::__nts_erase__(bmp);
			// Выводим отказ пароля
			return error_t::PASSWORD;
		}
		// Затираем выработанную имитовставку
		wipe(computed, sizeof(computed));
	}
	// Набор записи AuthenticatedSafe
	asn1::element_t sequence;
	// Итог разбора записи AuthenticatedSafe
	outcome = ::__nts_outer__(safe, sequence);
	// Если запись AuthenticatedSafe разобрать не удалось
	if(outcome != error_t::NONE){
		// Затираем строку пароля
		::__nts_erase__(bmp);
		// Выводим отказ разбора
		return outcome;
	}
	// Признак того, что ключ разобран
	bool keyed = false;
	// Разборщик содержимого AuthenticatedSafe: сведений о содержимом мешков
	asn1::reader_t contents(sequence.content);
	/**
	 * Проходим сведения о содержимом мешков подряд
	 */
	while(!contents.empty()){
		// Если очередные сведения о содержимом разобрать не удалось
		if(!contents.next(asn1::tag_t::SEQUENCE, content) || !content.constructed){
			// Затираем строку пароля
			::__nts_erase__(bmp);
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(contents.error());
		}
		// Опознаватель вида содержимого
		string bag = "";
		// Разборщик сведений о содержимом
		asn1::reader_t inner(content.content);
		// Если опознаватель вида содержимого разобрать не удалось
		if(!inner.next(asn1::tag_t::OBJECT, element)){
			// Затираем строку пароля
			::__nts_erase__(bmp);
			// Выводим переведённый отказ разбора
			return ::__nts_translate__(inner.error());
		}
		// Итог разбора опознавателя вида содержимого
		outcome = ::__nts_identifier__(element, bag);
		// Если опознаватель вида содержимого разобрать не удалось
		if(outcome != error_t::NONE){
			// Затираем строку пароля
			::__nts_erase__(bmp);
			// Выводим отказ разбора
			return outcome;
		}
		// Просмотр записи SafeContents мешка
		view_t bags;
		// Если содержимое - данные PKCS #7: мешки открыты
		if(bag.compare(OID_DATA) == 0){
			// Если содержимое данных не записано явным образом
			if(!inner.next(element) || !::__nts_tagged__(element, asn1::cls_t::CONTEXT, 0, true)){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(inner.error());
			}
			// Разборщик явного содержимого
			asn1::reader_t holder(element.content);
			// Если строку байтов SafeContents разобрать не удалось
			if(!holder.next(asn1::tag_t::OCTET_STRING, element) || element.constructed){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(holder.error());
			}
			// Устанавливаем просмотр записи SafeContents
			bags = element.content;
		// Если содержимое - зашифрованные данные PKCS #7: мешки защищены паролем
		} else if(bag.compare(OID_ENCRYPTED) == 0) {
			// Если содержимое не записано явным образом
			if(!inner.next(element) || !::__nts_tagged__(element, asn1::cls_t::CONTEXT, 0, true)){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(inner.error());
			}
			// Разборщик явного содержимого
			asn1::reader_t holder(element.content);
			// Сведения зашифрованного содержимого
			asn1::element_t encrypted;
			// Если сведения зашифрованного содержимого разобрать не удалось
			if(!holder.next(asn1::tag_t::SEQUENCE, encrypted) || !encrypted.constructed){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(holder.error());
			}
			// Разборщик сведений зашифрованного содержимого
			asn1::reader_t body(encrypted.content);
			// Если издание зашифрованного содержимого разобрать не удалось: EncryptedData несёт его первым
			if(!body.next(asn1::tag_t::INTEGER, element)){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(body.error());
			}
			// Сведения о зашифрованном содержимом EncryptedContentInfo
			asn1::element_t contentInfo;
			// Если сведения о зашифрованном содержимом разобрать не удалось
			if(!body.next(asn1::tag_t::SEQUENCE, contentInfo) || !contentInfo.constructed){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(body.error());
			}
			// Разборщик сведений о зашифрованном содержимом
			asn1::reader_t info(contentInfo.content);
			// Опознаватель вида зашифрованного содержимого
			string view;
			// Если опознаватель вида разобрать не удалось
			if(!info.next(asn1::tag_t::OBJECT, element)){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(info.error());
			}
			// Итог разбора опознавателя вида
			outcome = ::__nts_identifier__(element, view);
			// Если опознаватель вида разобрать не удалось
			if(outcome != error_t::NONE){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим отказ разбора
				return outcome;
			}
			// Если зашифрованное содержимое не данные
			if(view.compare(OID_DATA) != 0){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим отказ устройства записи
				return error_t::STRUCTURE;
			}
			// Опознаватель схемы защиты
			string scheme;
			// Настройки схемы защиты
			asn1::element_t params;
			// Признак наличия настроек схемы
			bool present = false;
			// Итог разбора схемы защиты
			outcome = ::__nts_algorithm_identifier__(info, scheme, params, present);
			// Если схему защиты разобрать не удалось
			if(outcome != error_t::NONE){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим отказ разбора
				return outcome;
			}
			// Если схема защиты не PBES2 либо настроек нет
			if((scheme.compare(OID_PBES2) != 0) || !present){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим отказ схемы
				return error_t::CIPHER;
			}
			/**
			 * Если шифртекст разобрать не удалось: он идёт неявным [0] примитивной формы,
			 * содержимое его есть сам шифртекст (раздел 13.3 RFC 2315)
			 */
			if(!info.next(element) || (element.cls != asn1::cls_t::CONTEXT) || (element.tag != 0)){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(info.error());
			}
			// Расшифрованная запись SafeContents
			vector <uint8_t> plain;
			// Итог расшифрования содержимого
			outcome = ::__nts_undress__(params, element.content, password, plain);
			// Если содержимое расшифровать не удалось
			if(outcome != error_t::NONE){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим отказ расшифрования
				return outcome;
			}
			// Набор расшифрованной записи SafeContents
			asn1::element_t unwrapped;
			// Итог разбора расшифрованной записи
			outcome = ::__nts_outer__(view_t(plain.data(), plain.size()), unwrapped);
			// Если расшифрованную запись разобрать не удалось: пароль не подошёл
			if(outcome != error_t::NONE){
				// Затираем расшифрованную запись
				::__nts_erase__(plain);
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим отказ пароля
				return error_t::PASSWORD;
			}
			// Устанавливаем просмотр записи SafeContents: она живёт в plain до конца разбора мешков
			bags = unwrapped.content;
			// Разборщик мешков SafeContents
			asn1::reader_t reader(bags);
			/**
			 * Проходим мешки SafeContents подряд
			 */
			while(!reader.empty()){
				// Если очередной мешок разобрать не удалось
				if(!reader.next(asn1::tag_t::SEQUENCE, element) || !element.constructed){
					// Затираем расшифрованную запись
					::__nts_erase__(plain);
					// Затираем строку пароля
					::__nts_erase__(bmp);
					// Выводим переведённый отказ разбора
					return ::__nts_translate__(reader.error());
				}
				// Итог разбора мешка
				outcome = ::__nts_pkcs12bag__(element, view_t(bmp.data(), bmp.size()), key, chain, keyed);
				// Если мешок разобрать не удалось
				if(outcome != error_t::NONE){
					// Затираем расшифрованную запись
					::__nts_erase__(plain);
					// Затираем строку пароля
					::__nts_erase__(bmp);
					// Выводим отказ разбора
					return outcome;
				}
			}
			// Затираем расшифрованную запись
			::__nts_erase__(plain);
			// Переходим к следующим сведениям о содержимом
			continue;
		// Иначе вид содержимого неведом
		} else {
			// Затираем строку пароля
			::__nts_erase__(bmp);
			// Выводим отказ устройства записи
		return error_t::STRUCTURE;
		}
		// Набор записи SafeContents
		asn1::element_t unwrapped;
		// Итог разбора записи SafeContents
		outcome = ::__nts_outer__(bags, unwrapped);
		// Если запись SafeContents разобрать не удалось
		if(outcome != error_t::NONE){
			// Затираем строку пароля
			::__nts_erase__(bmp);
			// Выводим отказ разбора
			return outcome;
		}
		// Разборщик мешков SafeContents
		asn1::reader_t reader(unwrapped.content);
		/**
		 * Проходим мешки SafeContents подряд
		 */
		while(!reader.empty()){
			// Если очередной мешок разобрать не удалось
			if(!reader.next(asn1::tag_t::SEQUENCE, element) || !element.constructed){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим переведённый отказ разбора
				return ::__nts_translate__(reader.error());
			}
			// Итог разбора мешка
			outcome = ::__nts_pkcs12bag__(element, view_t(bmp.data(), bmp.size()), key, chain, keyed);
			// Если мешок разобрать не удалось
			if(outcome != error_t::NONE){
				// Затираем строку пароля
				::__nts_erase__(bmp);
				// Выводим отказ разбора
				return outcome;
			}
		}
	}
	// Затираем строку пароля
	::__nts_erase__(bmp);
	// Если ключ так и не разобран
	if(!keyed)
		// Выводим отказ пустой записи
		return error_t::EMPTY;
	// Выводим успешность разбора
	return error_t::NONE;
}
/**
 * @brief Функция записи EncryptedPrivateKeyInfo по схеме PBES2 из RFC 8018
 *
 * @param key        записываемый ключ
 * @param password   пароль последовательностью октетов
 * @param result     место, в которое помещается запись в кодировке DER
 * @param bits       длина ключа AES в разрядах: 128, 192 либо 256
 * @param iterations количество оборотов PBKDF2, не меньше одного
 * @return           отказ записи
 *
 */
nts::keys::error_t nts::keys::encodeEncryptedPrivateKeyInfo(const key_t & key, const view_t & password, vector <uint8_t> & result, const size_t bits, const uint32_t iterations) noexcept {
	// Опознаватель шифра по длине ключа
	const char * oid = nullptr;
	/**
	 * Проходим известные шифры в поиске годного
	 */
	for(size_t i = 0; i < (sizeof(CIPHERS) / sizeof(cipher_t)); i++){
		// Если длина ключа шифра совпала с искомой
		if(CIPHERS[i].bits == bits)
			// Устанавливаем опознаватель шифра
			oid = CIPHERS[i].oid;
	}
	// Если длина ключа шифра неизвестна либо оборотов нет
	if((oid == nullptr) || (iterations == 0))
		// Выводим отказ схемы
		return error_t::CIPHER;
	// Записываем PrivateKeyInfo ровно по длине
	vector <uint8_t> exact;
	// Итог записи PrivateKeyInfo
	error_t outcome = encodePrivateKeyInfo(key, exact);
	// Если PrivateKeyInfo записать не удалось
	if(outcome != error_t::NONE)
		// Выводим отказ записи
		return outcome;
	// Открытая запись ключа с дополнением
	vector <uint8_t> plain;
	// Длина дополнения PKCS #7: от одного байта до целого блока
	const size_t padding = (BLOCK - (exact.size() % BLOCK));
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Выделяем место под запись с дополнением
		plain.reserve(exact.size() + BLOCK);
		// Переносим запись ключа
		plain.assign(exact.begin(), exact.end());
		// Дописываем дополнение
		plain.insert(plain.end(), padding, static_cast <uint8_t> (padding));
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const bad_alloc &) {
		// Затираем запись ровно по длине
		::__nts_erase__(exact);
		// Затираем открытую запись
		::__nts_erase__(plain);
		// Выводим отказ нехватки памяти
		return error_t::MEMORY;
	}
	// Затираем запись ровно по длине
	::__nts_erase__(exact);
	// Соль и синхропосылка
	uint8_t salt[SALT], synchro[BLOCK];
	// Если случайные байты выработать не удалось
	if(!entropy::bytes(salt, sizeof(salt)) || !entropy::bytes(synchro, sizeof(synchro))){
		// Затираем открытую запись
		::__nts_erase__(plain);
		// Выводим отказ случайности
		return error_t::RANDOM;
	}
	// Ключ шифра
	uint8_t secret[cipher::AES_KEY];
	// Признак выработки ключа шифра
	bool ready = digest::pbkdf2(digest::hash_t::SHA256, password, view_t(salt, sizeof(salt)), iterations, secret, bits / 8);
	// Шифр AES
	cipher::aes_t aes;
	// Учитываем установку ключа шифра
	ready = (ready && aes.key(view_t(secret, bits / 8)));
	// Затираем ключ шифра
	wipe(secret, sizeof(secret));
	// Зашифрованная запись
	vector <uint8_t> encrypted;
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Выделяем место под зашифрованную запись
		encrypted.assign(plain.size(), 0);
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const bad_alloc &) {
		// Затираем открытую запись
		::__nts_erase__(plain);
		// Выводим отказ нехватки памяти
		return error_t::MEMORY;
	}
	// Режим сцепления блоков
	cipher::chaining_t chaining;
	// Учитываем запуск режима и зашифрование записи
	ready = (ready && chaining.start(cipher::block_t(aes), view_t(synchro, sizeof(synchro))) && chaining.encrypt(view_t(plain.data(), plain.size()), encrypted.data()));
	// Затираем открытую запись
	::__nts_erase__(plain);
	// Если запись зашифровать не удалось
	if(!ready)
		// Выводим отказ схемы
		return error_t::CIPHER;
	// Записчик записи
	asn1::writer_t writer;
	// Открываем набор записи
	writer.open(asn1::tag_t::SEQUENCE);
	// Открываем набор схемы защиты
	writer.open(asn1::tag_t::SEQUENCE);
	// Записываем опознаватель схемы
	::__nts_object__(writer, OID_PBES2);
	// Открываем настройки схемы
	writer.open(asn1::tag_t::SEQUENCE);
	// Открываем набор выработки ключа
	writer.open(asn1::tag_t::SEQUENCE);
	// Записываем опознаватель выработки ключа
	::__nts_object__(writer, OID_PBKDF2);
	// Открываем настройки выработки ключа
	writer.open(asn1::tag_t::SEQUENCE);
	// Записываем соль
	writer.octets(view_t(salt, sizeof(salt)));
	// Записываем количество оборотов
	writer.integer(static_cast <int64_t> (iterations));
	// Открываем набор имитовставки
	writer.open(asn1::tag_t::SEQUENCE);
	// Записываем опознаватель имитовставки hmacWithSHA256
	::__nts_object__(writer, PRFS[2].oid);
	// Записываем пустые настройки имитовставки
	writer.nothing();
	// Закрываем набор имитовставки
	writer.close();
	// Закрываем настройки выработки ключа
	writer.close();
	// Закрываем набор выработки ключа
	writer.close();
	// Открываем набор шифра
	writer.open(asn1::tag_t::SEQUENCE);
	// Записываем опознаватель шифра
	::__nts_object__(writer, oid);
	// Записываем синхропосылку
	writer.octets(view_t(synchro, sizeof(synchro)));
	// Закрываем набор шифра
	writer.close();
	// Закрываем настройки схемы
	writer.close();
	// Закрываем набор схемы защиты
	writer.close();
	// Записываем шифртекст
	writer.octets(view_t(encrypted.data(), encrypted.size()));
	// Закрываем набор записи
	writer.close();
	// Выводим итог завершения записи
	return ::__nts_finish__(writer, result);
}
/**
 * @brief Функция разбора ключа из текста в обёртке PEM
 *
 * @param text     разбираемый текст
 * @param password пароль последовательностью октетов, нужен лишь зашифрованному ключу
 * @param result   ключ, в который помещается итог разбора
 * @return         отказ разбора текста
 *
 */
nts::keys::error_t nts::keys::decode(const string & text, const view_t & password, key_t & result) noexcept {
	// Сбрасываем ключ
	result.clear();
	// Разобранные записи текста
	vector <pem::block_t> blocks;
	// Итог разбора обёртки
	const pem::error_t parsed = pem::decode(text, blocks);
	// Если обёртку разобрать не удалось
	if(parsed != pem::error_t::NONE){
		// Если памяти не хватило
		if(parsed == pem::error_t::MEMORY)
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Выводим отказ: записей нет либо обёртка испорчена
		return ((parsed == pem::error_t::EMPTY) ? error_t::LABEL : error_t::STRUCTURE);
	}
	// Итог разбора записи
	error_t outcome = error_t::LABEL;
	/**
	 * Проходим разобранные записи в поиске ключей
	 */
	for(auto & block : blocks){
		// Признак известной метки записи
		bool known = false;
		// Разбираем запись по её метке
		outcome = ::__nts_labeled__(block.label, view_t(block.data.data(), block.data.size()), password, result, known);
		// Затираем тело записи: оно вправе нести секрет
		::__nts_erase__(block.data);
		// Если метка записи известна
		if(known)
			// Прерываем перебор: разбирается первая запись известного вида
			break;
	}
	/**
	 * Затираем тела оставшихся записей ключа
	 */
	for(auto & block : blocks)
		// Затираем тело очередной записи
		::__nts_erase__(block.data);
	// Выводим итог разбора
	return outcome;
}
/**
 * @brief Функция записи ключа в текст в обёртке PEM
 *
 * @param key        записываемый ключ
 * @param container  вид записи ключа
 * @param result     текст, в который помещается итог записи
 * @param password   пароль последовательностью октетов, нужен лишь зашифрованной записи
 * @param bits       длина ключа AES в разрядах у зашифрованной записи
 * @param iterations количество оборотов PBKDF2 у зашифрованной записи
 * @return           отказ записи
 *
 */
nts::keys::error_t nts::keys::encode(const key_t & key, const container_t container, string & result, const view_t & password, const size_t bits, const uint32_t iterations) noexcept {
	// Сбрасываем текст: обёртка дописывается к нему, а не заменяет его
	result.clear();
	// Записываемая запись
	pem::block_t block;
	// Метка записи
	const char * label = nullptr;
	// Итог записи в кодировке DER
	error_t outcome = error_t::NONE;
	/**
	 * Определяем вид записи по опознавателю
	 */
	switch(static_cast <uint8_t> (container)){
		// Если записывается PrivateKeyInfo
		case static_cast <uint8_t> (container_t::PRIVATE): {
			// Устанавливаем метку записи
			label = pem::PEM_SECRET;
			// Записываем PrivateKeyInfo
			outcome = encodePrivateKeyInfo(key, block.data);
		} break;
		// Если записывается EncryptedPrivateKeyInfo
		case static_cast <uint8_t> (container_t::ENCRYPTED): {
			// Устанавливаем метку записи
			label = pem::PEM_ENCRYPTED;
			// Записываем EncryptedPrivateKeyInfo
			outcome = encodeEncryptedPrivateKeyInfo(key, password, block.data, bits, iterations);
		} break;
		// Если записывается SubjectPublicKeyInfo
		case static_cast <uint8_t> (container_t::PUBLIC): {
			// Устанавливаем метку записи
			label = LABEL_PUBLIC;
			// Записываем SubjectPublicKeyInfo
			outcome = encodeSubjectPublicKeyInfo(key, block.data);
		} break;
		// Если вид записи неизвестен
		default:
			// Выводим отказ устройства записи
			return error_t::STRUCTURE;
	}
	// Если запись в кодировке DER не удалась
	if(outcome != error_t::NONE){
		// Затираем тело записи
		::__nts_erase__(block.data);
		// Выводим отказ записи
		return outcome;
	}
	// Если метку записи скопировать не удалось
	if(!::__nts_store__(label, block.label)){
		// Затираем тело записи
		::__nts_erase__(block.data);
		// Выводим отказ нехватки памяти
		return error_t::MEMORY;
	}
	// Итог записи обёртки
	const pem::error_t wrapped = pem::encode(block, result);
	// Затираем тело записи
	::__nts_erase__(block.data);
	// Если обёртку записать не удалось
	if(wrapped != pem::error_t::NONE)
		// Выводим отказ: нехватка памяти либо устройство записи
		return ((wrapped == pem::error_t::MEMORY) ? error_t::MEMORY : error_t::STRUCTURE);
	// Выводим успешность записи
	return error_t::NONE;
}
/**
 * @brief Функция получения названия отказа
 *
 * @param error отказ, название которого извлекается
 * @return      название отказа
 *
 */
const char * nts::keys::name(const error_t error) noexcept {
	/**
	 * Определяем причину отказа разбора
	 */
	switch(static_cast <uint8_t> (error)){
		// Если отказа нет
		case static_cast <uint8_t> (error_t::NONE):
			// Выводим название отказа
			return "NONE";
		// Если ключ не установлен
		case static_cast <uint8_t> (error_t::EMPTY):
			// Выводим название отказа
			return "EMPTY";
		// Если запись не отвечает устройству
		case static_cast <uint8_t> (error_t::STRUCTURE):
			// Выводим название отказа
			return "STRUCTURE";
		// Если алгоритм неизвестен
		case static_cast <uint8_t> (error_t::ALGORITHM):
			// Выводим название отказа
			return "ALGORITHM";
		// Если кривая неизвестна
		case static_cast <uint8_t> (error_t::CURVE):
			// Выводим название отказа
			return "CURVE";
		// Если составляющие негодны
		case static_cast <uint8_t> (error_t::VALUE):
			// Выводим название отказа
			return "VALUE";
		// Если схема защиты неизвестна
		case static_cast <uint8_t> (error_t::CIPHER):
			// Выводим название отказа
			return "CIPHER";
		// Если пароль не подошёл
		case static_cast <uint8_t> (error_t::PASSWORD):
			// Выводим название отказа
			return "PASSWORD";
		// Если записи известного вида нет
		case static_cast <uint8_t> (error_t::LABEL):
			// Выводим название отказа
			return "LABEL";
		// Если случайные байты не выработаны
		case static_cast <uint8_t> (error_t::RANDOM):
			// Выводим название отказа
			return "RANDOM";
		// Если памяти не хватило
		case static_cast <uint8_t> (error_t::MEMORY):
			// Выводим название отказа
			return "MEMORY";
	}
	// Выводим название неизвестного отказа
	return "UNKNOWN";
}
