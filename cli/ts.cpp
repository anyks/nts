/**
 * @file ts.cpp
 * @date 2026-12-21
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
 * @brief Команда ts консольной утилиты a-nts: выпуск ответа сервиса меток времени
 *
 * @details Ответ TimeStampResp по RFC 3161: разбор запроса TimeStampReq, тело TSTInfo
 *          и подписанный CMS-токен сертификатом подписывающего с назначением меток
 *          времени. Параметры выпуска подаются флагами вместо настройки openssl ts.
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные заголовочные файлы
 */
#include <ctime>
#include <cstdlib>
#include <cstring>
#include <iostream>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "common.hpp"
#include "ts.hpp"
#include "pem/pem.hpp"
#include "cms/cms.hpp"
#include "tsp/tsp.hpp"
#include "keys/keys.hpp"
#include "asn1/asn1.hpp"
#include "x509/x509.hpp"
#include "digest/hash.hpp"
#include "entropy/entropy.hpp"

/**
 * Используем стандартное пространство имён
 */
using namespace std;

/**
 * Подписываемся на пространство имён библиотеки
 */
using namespace nts;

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
	 * Пространство имён помощников консольной утилиты
	 */
	using namespace nts::cli;

	/**
	 * @brief Сведения выпуска метки времени
	 *
	 */
	typedef struct Stamp {
		// Признак наличия миллисекунд точности
		bool millis;
		// Признак наличия микросекунд точности
		bool micros;
		// Признак включения имени подписывающего
		bool tsaName;
		// Признак упорядоченности меток
		bool ordering;
		// Признак наличия точности времени
		bool accuracy;
		// Время составления метки в секундах от начала эпохи
		int64_t moment;
		// Секунды точности времени
		int64_t seconds;
		// Миллисекунды точности времени
		int64_t millisValue;
		// Микросекунды точности времени
		int64_t microsValue;
		// Опознаватель политики сервиса
		string policy;
		// Случайное число запроса либо пустой просмотр
		view_t nonce;
		// Порядковый номер метки
		view_t serial;
		// Тело отпечатка сообщения из запроса
		view_t imprint;
		// Записываем имень владельца сертификата подписывающего
		view_t subject;
		/**
		 * @brief Конструктор класса Stamp
		 *
		 */
		explicit Stamp() noexcept :
		 millis(false), micros(false),
		 tsaName(false), ordering(false),
		 accuracy(false), moment(0), seconds(0),
		 millisValue(0), microsValue(0), policy{""} {}
	} stamp_t;

	/**
	 * @brief Функция печати подсказки команды
	 *
	 */
	static __NTS_INLINE__ void __nts_usage__() noexcept {
		// Печатаем подсказку команды
		cout << "usage: a-nts ts -reply -queryfile request -signer cert -inkey key -policy OID [-out file] [-digests list] [-signer_digest hash] [-accuracy secs[:millis[:micros]]] [-ordering yes|no] [-tsa_name yes|no] [-certs chain] [-passin password]" << endl;
	}
	/**
	 * @brief Функция перевода имени хеша в вид алгоритма
	 *
	 * @param name имя хеша вида sha256
	 * @return     вид алгоритма хеша, NONE у неизвестного имени
	 *
	 */
	static __NTS_INLINE__ digest::hash_t __nts_hash__(const string & name) noexcept {
		// Если имя SHA-1
		if(name == "sha1")
			// Выводим вид SHA-1
			return digest::hash_t::SHA1;
		// Если имя SHA-224
		if(name == "sha224")
			// Выводим вид SHA-224
			return digest::hash_t::SHA224;
		// Если имя SHA-256
		if(name == "sha256")
			// Выводим вид SHA-256
			return digest::hash_t::SHA256;
		// Если имя SHA-384
		if(name == "sha384")
			// Выводим вид SHA-384
			return digest::hash_t::SHA384;
		// Если имя SHA-512
		if(name == "sha512")
			// Выводим вид SHA-512
			return digest::hash_t::SHA512;
		// Выводим отсутствие вида
		return digest::hash_t::NONE;
	}
	/**
	 * @brief Функция перевода вида хеша в опознаватель алгоритма
	 *
	 * @param hash вид алгоритма хеша
	 * @return     опознаватель алгоритма либо пустой указатель
	 *
	 */
	static constexpr const char * __nts_hash_oid__(const digest::hash_t hash) noexcept {
		/**
		 * Определяем вид алгоритма хеша
		 */
		switch(static_cast <uint8_t> (hash)){
			// Если вид SHA-1
			case static_cast <uint8_t> (digest::hash_t::SHA1):
				// Выводим опознаватель SHA-1
				return "1.3.14.3.2.26";
			// Если вид SHA-224
			case static_cast <uint8_t> (digest::hash_t::SHA224):
				// Выводим опознаватель SHA-224
				return "2.16.840.1.101.3.4.2.4";
			// Если вид SHA-256
			case static_cast <uint8_t> (digest::hash_t::SHA256):
				// Выводим опознаватель SHA-256
				return tsp::SHA256;
			// Если вид SHA-384
			case static_cast <uint8_t> (digest::hash_t::SHA384):
				// Выводим опознаватель SHA-384
				return "2.16.840.1.101.3.4.2.2";
			// Если вид SHA-512
			case static_cast <uint8_t> (digest::hash_t::SHA512):
				// Выводим опознаватель SHA-512
				return "2.16.840.1.101.3.4.2.3";
		}
		// Выводим отсутствие опознавателя
		return nullptr;
	}
	/**
	 * @brief Функция перевода опознавателя хеша в вид алгоритма
	 *
	 * @param oid опознаватель алгоритма хеша
	 * @return    вид алгоритма хеша, NONE у неизвестного опознавателя
	 *
	 */
	static __NTS_INLINE__ digest::hash_t __nts_hash_of_oid__(const string & oid) noexcept {
		// Если опознаватель SHA-1
		if(oid == "1.3.14.3.2.26")
			// Выводим вид SHA-1
			return digest::hash_t::SHA1;
		// Если опознаватель SHA-224
		if(oid == "2.16.840.1.101.3.4.2.4")
			// Выводим вид SHA-224
			return digest::hash_t::SHA224;
		// Если опознаватель SHA-256
		if(oid == tsp::SHA256)
			// Выводим вид SHA-256
			return digest::hash_t::SHA256;
		// Если опознаватель SHA-384
		if(oid == "2.16.840.1.101.3.4.2.2")
			// Выводим вид SHA-384
			return digest::hash_t::SHA384;
		// Если опознаватель SHA-512
		if(oid == "2.16.840.1.101.3.4.2.3")
			// Выводим вид SHA-512
			return digest::hash_t::SHA512;
		// Выводим отсутствие вида
		return digest::hash_t::NONE;
	}
	/**
	 * @brief Функция разбора десятичного числа целиком
	 *
	 * @param text   разбираемая строка числа
	 * @param result место, в которое помещается число
	 * @return       признак успешности разбора
	 *
	 */
	static __NTS_INLINE__ bool __nts_number__(const string & text, int64_t & result) noexcept {
		// Если строка пуста
		if(text.empty())
			// Выводим отказ разбора
			return false;
		// Указатель конца разбора
		char * end = nullptr;
		// Разобранное число
		const unsigned long value = ::strtoul(text.c_str(), &end, 10);
		// Если разбор не дошёл до конца строки
		if((end == text.c_str()) || (*end != '\0'))
			// Выводим отказ разбора
			return false;
		// Запоминаем число
		result = static_cast <int64_t> (value);
		// Выводим успешность разбора
		return true;
	}
	/**
	 * @brief Функция получения пароля из источника pass:/file:/строка
	 *
	 * @param source источник пароля либо пустой указатель
	 * @param result место, в которое помещается пароль
	 * @return       признак успешности получения пароля
	 *
	 */
	static __NTS_INLINE__ bool __nts_password__(const char * source, string & result) noexcept {
		// Если источника пароля нет
		if((source == nullptr) || (source[0] == '\0'))
			// Пароля нет
			return true;
		// Если пароль задан прямо
		if(::strncmp(source, "pass:", 5) == 0){
			// Запоминаем пароль
			result = (source + 5);
			// Выводим успешность получения пароля
			return true;
		}
		// Если пароль задан файлом
		if(::strncmp(source, "file:", 5) == 0){
			// Область прочитанного файла
			vector <uint8_t> bytes;
			// Если файл прочитать не удалось
			if(!cli::readBytes(source + 5, bytes))
				// Выводим отказ получения пароля
				return false;
			// Пароль из прочитанных байтов
			result.assign(reinterpret_cast <const char *> (bytes.data()), bytes.size());
			// Убираем завершающий перевод строки
			if(!result.empty() && (result.back() == '\n'))
				// Убираем перевод строки
				result.pop_back();
			// Выводим успешность получения пароля
			return true;
		}
		// Иначе пароль задан прямо
		result = source;
		// Выводим успешность получения пароля
		return true;
	}
	/**
	 * @brief Функция подготовки подписывающего ключа из файла
	 *
	 * @param path     путь к файлу ключа
	 * @param password пароль зашифрованного ключа
	 * @param signer   подготавливаемый подписывающий ключ
	 * @return         признак успешности подготовки
	 *
	 */
	static __NTS_INLINE__ bool __nts_prepare_signer__(const char * path, const string & password, keys::signer_t & signer) noexcept {
		// Область прочитанного файла ключа
		vector <uint8_t> bytes;
		// Если ключ прочитать не удалось
		if(!cli::readBytes(path, bytes))
			// Выводим отказ подготовки
			return false;
		// Текст записи ключа
		const string text(reinterpret_cast <const char *> (bytes.data()), bytes.size());
		// Разобранный ключ
		keys::key_t key;
		// Пароль последовательностью октетов
		const view_t secret(reinterpret_cast <const uint8_t *> (password.data()), password.size());
		// Если ключ разобрать не удалось
		if(keys::decode(text, secret, key) != keys::error_t::NONE)
			// Выводим отказ подготовки
			return false;
		// Записываем секретный ключ в кодировке DER
		vector <uint8_t> der;
		// Если секретный ключ в DER записать не удалось
		if(keys::encodePrivateKeyInfo(key, der) != keys::error_t::NONE)
			// Выводим отказ подготовки
			return false;
		// Выводим итог подготовки подписывающего ключа
		return signer.prepare(view_t(der.data(), der.size())) == keys::error_t::NONE;
	}
	/**
	 * @brief Функция разбора запроса метки времени TimeStampReq
	 *
	 * @details Издание обязано быть первым, отпечаток сообщения читается целиком,
	 *          случайное число запоминается при наличии; прочие необязательные
	 *          поля запроса выпуск не меняют и пропускаются.
	 *
	 * @param query       запрос в кодировке DER
	 * @param imprintOid  место, в которое помещается опознаватель хеша отпечатка
	 * @param imprintBody место, в которое помещается тело отпечатка сообщения
	 * @param imprintSize место, в которое помещается длина строки отпечатка
	 * @param nonce       место, в которое помещается случайное число запроса
	 * @return            признак успешности разбора
	 *
	 */
	static __NTS_INLINE__ bool __nts_query__(const view_t & query, string & imprintOid, view_t & imprintBody, size_t & imprintSize, view_t & nonce) noexcept {
		// Элемент записи запроса
		asn1::element_t req;
		// Разборщик записи запроса
		asn1::reader_t outer(query);
		// Если запрос не разобран
		if(!outer.next(asn1::tag_t::SEQUENCE, req))
			// Выводим отказ разбора
			return false;
		// Разборщик тела запроса
		asn1::reader_t fields = outer.enter(req);
		// Элемент издания
		asn1::element_t version;
		// Элемент отпечатка сообщения
		asn1::element_t message;
		// Если издание либо отпечаток не разобраны
		if(!fields.next(version) || !fields.next(asn1::tag_t::SEQUENCE, message))
			// Выводим отказ разбора
			return false;
		// Издание запроса
		int64_t edition = 0;
		// Если издание не разобрано либо не равно ожидаемому
		if((asn1::integer(version, edition) != asn1::error_t::NONE) || (edition != tsp::VERSION))
			// Выводим отказ разбора
			return false;
		// Запоминаем тело отпечатка сообщения
		imprintBody = message.content;
		// Разборщик записи отпечатка
		asn1::reader_t imprint = fields.enter(message);
		// Элемент записи алгоритма
		asn1::element_t algorithm;
		// Элемент строки отпечатка
		asn1::element_t hash;
		// Если алгоритм либо строка не разобраны
		if(!imprint.next(asn1::tag_t::SEQUENCE, algorithm) || !imprint.next(asn1::tag_t::OCTET_STRING, hash))
			// Выводим отказ разбора
			return false;
		// Запоминаем длину строки отпечатка
		imprintSize = hash.content.size;
		// Разборщик записи алгоритма
		asn1::reader_t algorithmFields = imprint.enter(algorithm);
		// Элемент опознавателя
		asn1::element_t identifier;
		// Если опознаватель не разобран либо не извлечён
		if(!algorithmFields.next(asn1::tag_t::OBJECT, identifier) || (asn1::oid(identifier, imprintOid) != asn1::error_t::NONE))
			// Выводим отказ разбора
			return false;
		// Случайного числа пока нет
		nonce = view_t();
		/**
		 * Перебираем необязательные поля запроса
		 */
		while(!fields.empty()){
			// Элемент необязательного поля
			asn1::element_t field;
			// Если поле не разобрано
			if(!fields.next(field))
				// Выводим отказ разбора
				return false;
			// Если поле несёт случайное число
			if((field.cls == asn1::cls_t::UNIVERSAL) && (field.tag == static_cast <uint32_t> (asn1::tag_t::INTEGER)))
				// Запоминаем случайное число
				nonce = field.content;
		}
		// Выводим успешность разбора
		return true;
	}
	/**
	 * @brief Функция сборки тела TSTInfo по разделу 2.4.2 RFC 3161
	 *
	 * @param stamp  сведения выпуска метки времени
	 * @param result место, в которое помещается тело в кодировке DER
	 * @return       признак успешности сборки
	 *
	 */
	static __NTS_INLINE__ bool __nts_tst_info__(const stamp_t & stamp, vector <uint8_t> & result) noexcept {
		// Записчик тела TSTInfo
		asn1::writer_t writer;
		// Открываем запись TSTInfo
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return false;
		// Записываем издание записи
		if(!writer.integer(tsp::VERSION))
			// Выводим отказ сборки
			return false;
		// Записываем опознаватель политики сервиса
		if(!writer.oid(stamp.policy))
			// Выводим отказ сборки
			return false;
		// Переносим отпечаток сообщения из запроса
		if(!writer.element(asn1::cls_t::UNIVERSAL, true, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), stamp.imprint))
			// Выводим отказ сборки
			return false;
		// Записываем порядковый номер метки
		if(!writer.element(asn1::cls_t::UNIVERSAL, false, static_cast <uint32_t> (asn1::tag_t::INTEGER), stamp.serial))
			// Выводим отказ сборки
			return false;
		// Записываем время составления метки
		if(!writer.time(asn1::tag_t::GENERALIZED_TIME, stamp.moment))
			// Выводим отказ сборки
			return false;
		// Если точность времени задана
		if(stamp.accuracy){
			// Открываем запись точности
			if(!writer.open(asn1::tag_t::SEQUENCE))
				// Выводим отказ сборки
				return false;
			// Записываем секунды точности
			if(!writer.integer(stamp.seconds))
				// Выводим отказ сборки
				return false;
			// Если миллисекунды заданы
			if(stamp.millis){
				// Открываем поле миллисекунд меткой [0]
				if(!writer.open(asn1::cls_t::CONTEXT, 0))
					// Выводим отказ сборки
					return false;
				// Записываем миллисекунды
				if(!writer.integer(stamp.millisValue))
					// Выводим отказ сборки
					return false;
				// Закрываем поле миллисекунд
				if(!writer.close())
					// Выводим отказ сборки
					return false;
			}
			// Если микросекунды заданы
			if(stamp.micros){
				// Открываем поле микросекунд меткой [1]
				if(!writer.open(asn1::cls_t::CONTEXT, 1))
					// Выводим отказ сборки
					return false;
				// Записываем микросекунды
				if(!writer.integer(stamp.microsValue))
					// Выводим отказ сборки
					return false;
				// Закрываем поле микросекунд
				if(!writer.close())
					// Выводим отказ сборки
					return false;
			}
			// Закрываем запись точности
			if(!writer.close())
				// Выводим отказ сборки
				return false;
		}
		// Если метки упорядочены
		if(stamp.ordering)
			// Записываем признак упорядоченности
			if(!writer.boolean(true))
				// Выводим отказ сборки
				return false;
		// Если случайное число запроса задано
		if(stamp.nonce.size > 0)
			// Переносим случайное число запроса
			if(!writer.element(asn1::cls_t::UNIVERSAL, false, static_cast <uint32_t> (asn1::tag_t::INTEGER), stamp.nonce))
				// Выводим отказ сборки
				return false;
		// Если имя подписывающего включается
		if(stamp.tsaName){
			// Открываем поле имени меткой [0]
			if(!writer.open(asn1::cls_t::CONTEXT, 0))
				// Выводим отказ сборки
				return false;
			// Открываем имя владельца меткой [4]
			if(!writer.open(asn1::cls_t::CONTEXT, 4))
				// Выводим отказ сборки
				return false;
			// Элемент записи имени
			asn1::element_t element;
			// Разборщик записи имени владельца
			asn1::reader_t name(stamp.subject);
			// Если имя не разобрано
			if(!name.next(asn1::tag_t::SEQUENCE, element))
				// Выводим отказ сборки
				return false;
			// Переносим имя владельца
			if(!writer.element(asn1::cls_t::UNIVERSAL, true, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), element.content))
				// Выводим отказ сборки
				return false;
			// Закрываем имя и поле имени
			if(!writer.close() || !writer.close())
				// Выводим отказ сборки
				return false;
		}
		// Закрываем запись TSTInfo
		if(!writer.close())
			// Выводим отказ сборки
			return false;
		// Просмотр собранной записи
		const view_t data = writer.data();
		// Переносим запись в итог
		result.assign(data.data, data.data + data.size);
		// Выводим успешность сборки
		return true;
	}
	/**
	 * @brief Функция сборки атрибута signingCertificateV2 по RFC 5035
	 *
	 * @details Атрибут id-aa-signingCertificateV2 несёт ESSCertIDv2 с хешем SHA-256
	 *          сертификата и его издателем с порядковым номером. Без него строгая
	 *          проверка RFC 3161 в метке отказывает.
	 *
	 * @param certificate сертификат подписывающего
	 * @param der         тело сертификата подписывающего в кодировке DER
	 * @param result      место, в которое помещается запись атрибута
	 * @return            признак успешности сборки
	 *
	 */
	static __NTS_INLINE__ bool __nts_signing_certificate__(const x509::certificate_t & certificate, const vector <uint8_t> & der, vector <uint8_t> & result) noexcept {
		// Хеш сертификата подписывающего
		uint8_t digest[32];
		// Если хеш сертификата выработать не удалось
		if(!digest::hash(digest::hash_t::SHA256, view_t(der.data(), der.size()), digest, sizeof(digest)))
			// Выводим отказ сборки
			return false;
		// Записчик атрибута
		asn1::writer_t writer;
		// Открываем запись атрибута
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return false;
		// Записываем опознаватель атрибута id-aa-signingCertificateV2
		if(!writer.oid("1.2.840.113549.1.9.16.2.47"))
			// Выводим отказ сборки
			return false;
		// Открываем набор значений атрибута
		if(!writer.open(asn1::tag_t::SET))
			// Выводим отказ сборки
			return false;
		// Открываем запись SigningCertificateV2
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return false;
		// Открываем набор сертификатов
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return false;
		// Открываем запись ESSCertIDv2
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return false;
		// Записываем хеш сертификата: алгоритм SHA-256 умолчальный, в записи его нет
		if(!writer.octets(view_t(digest, sizeof(digest))))
			// Выводим отказ сборки
			return false;
		// Открываем запись IssuerSerial
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return false;
		// Открываем набор имён издателя
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return false;
		// Открываем имя издателя меткой [4]
		if(!writer.open(asn1::cls_t::CONTEXT, 4))
			// Выводим отказ сборки
			return false;
		// Элемент записи имени
		asn1::element_t element;
		// Разборщик записи имени издателя
		asn1::reader_t name(certificate.issuers().element);
		// Если имя не разобрано
		if(!name.next(asn1::tag_t::SEQUENCE, element))
			// Выводим отказ сборки
			return false;
		// Переносим имя издателя
		if(!writer.element(asn1::cls_t::UNIVERSAL, true, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), element.content))
			// Выводим отказ сборки
			return false;
		// Закрываем имя издателя и набор имён
		if(!writer.close() || !writer.close())
			// Выводим отказ сборки
			return false;
		// Записываем порядковый номер сертификата
		if(!writer.element(asn1::cls_t::UNIVERSAL, false, static_cast <uint32_t> (asn1::tag_t::INTEGER), certificate.number()))
			// Выводим отказ сборки
			return false;
		// Закрываем IssuerSerial и ESSCertIDv2
		if(!writer.close() || !writer.close())
			// Выводим отказ сборки
			return false;
		// Закрываем набор сертификатов, SigningCertificateV2, набор значений и атрибут
		if(!writer.close() || !writer.close() || !writer.close() || !writer.close())
			// Выводим отказ сборки
			return false;
		// Просмотр собранной записи
		const view_t data = writer.data();
		// Переносим запись в итог
		result.assign(data.data, data.data + data.size);
		// Выводим успешность сборки
		return true;
	}
};

/**
 * @brief Функция выпуска ответа сервиса меток времени
 *
 * @param argc длина списка параметров
 * @param argv список параметров
 * @return     код выхода из команды
 *
 */
int32_t nts::cli::tsReply(const int32_t argc, const char * const argv[]) noexcept {
	// Имя файла вывода
	const char * out = cli::value(argc, argv, "-out");
	// Признак выпуска ответа сервиса
	const bool reply = cli::flag(argc, argv, "-reply");
	// Имя файла цепочки сертификатов
	const char * certs = cli::value(argc, argv, "-certs");
	// Имя файла ключа подписывающего
	const char * inkey = cli::value(argc, argv, "-inkey");
	// Опознаватель политики сервиса
	const char * policy = cli::value(argc, argv, "-policy");
	// Источник пароля ключа
	const char * passin = cli::value(argc, argv, "-passin");
	// Список допустимых хешей запроса
	const char * digests = cli::value(argc, argv, "-digests");
	// Включение имени подписывающего
	const char * tsaName = cli::value(argc, argv, "-tsa_name");
	// Точность времени метки
	const char * accuracy = cli::value(argc, argv, "-accuracy");
	// Имя файла сертификата подписывающего
	const char * signerCert = cli::value(argc, argv, "-signer");
	// Упорядоченность меток
	const char * ordering = cli::value(argc, argv, "-ordering");
	// Имя файла запроса
	const char * queryfile = cli::value(argc, argv, "-queryfile");
	// Имя хеша подписи токена
	const char * signerDigest = cli::value(argc, argv, "-signer_digest");
	// Если выпуск не запрошен либо обязательные параметры не заданы
	if(!reply || (queryfile == nullptr) || (queryfile[0] == '\0') || (signerCert == nullptr) || (signerCert[0] == '\0') || (inkey == nullptr) || (inkey[0] == '\0') || (policy == nullptr) || (policy[0] == '\0')){
		// Печатаем подсказку команды
		::__nts_usage__();
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Хеш подписи токена: по умолчанию SHA-256
	const digest::hash_t signerHash = ::__nts_hash__((signerDigest != nullptr) ? signerDigest : "sha256");
	// Если хеш подписи неизвестен
	if(signerHash == digest::hash_t::NONE){
		// Печатаем подсказку команды
		::__nts_usage__();
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Начало очередной составляющей списка
	size_t start = 0;
	// Набор допустимых опознавателей хеша
	vector <string> allowed;
	// Список допустимых хешей: по умолчанию sha256,sha384,sha512
	const string list = (((digests != nullptr) && (digests[0] != '\0')) ? digests : "sha256,sha384,sha512");
	/**
	 * Перебираем имена хешей списка
	 */
	while(start <= list.size()){
		// Позиция разделителя составляющих
		const size_t stop = list.find(',', start);
		// Имя очередного хеша
		const string name = list.substr(start, (stop == string::npos) ? string::npos : (stop - start));
		// Вид очередного хеша
		const digest::hash_t hash = ::__nts_hash__(name);
		// Если имя хеша неизвестно
		if(hash == digest::hash_t::NONE){
			// Печатаем подсказку команды
			::__nts_usage__();
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Запоминаем опознаватель допустимого хеша
		allowed.push_back(::__nts_hash_oid__(hash));
		// Если составляющие окончились
		if(stop == string::npos)
			// Прекращаем перебор
			break;
		// Переносим начало за разделитель
		start = (stop + 1);
	}
	// Признак упорядоченности меток
	bool orderingYes = false;
	// Если упорядоченность задана
	if((ordering != nullptr) && (ordering[0] != '\0')){
		// Если значение не yes/no
		if((::strcmp(ordering, "yes") != 0) && (::strcmp(ordering, "no") != 0)){
			// Печатаем подсказку команды
			::__nts_usage__();
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Запоминаем упорядоченность
		orderingYes = (::strcmp(ordering, "yes") == 0);
	}
	// Признак включения имени подписывающего
	bool tsaNameYes = false;
	// Если включение имени задано
	if((tsaName != nullptr) && (tsaName[0] != '\0')){
		// Если значение не yes/no
		if((::strcmp(tsaName, "yes") != 0) && (::strcmp(tsaName, "no") != 0)){
			// Печатаем подсказку команды
			::__nts_usage__();
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Запоминаем включение имени
		tsaNameYes = (::strcmp(tsaName, "yes") == 0);
	}
	// Сведения выпуска метки времени
	stamp_t stamp;
	// Запоминаем политику сервиса
	stamp.policy = policy;
	// Миллисекунд точности нет
	stamp.millis = false;
	// Микросекунд точности нет
	stamp.micros = false;
	// Точности времени пока нет
	stamp.accuracy = false;
	// Секунды точности обнуляем
	stamp.seconds = 0;
	// Миллисекунды точности обнуляем
	stamp.millisValue = 0;
	// Микросекунды точности обнуляем
	stamp.microsValue = 0;
	// Запоминаем упорядоченность
	stamp.ordering = orderingYes;
	// Запоминаем включение имени
	stamp.tsaName = tsaNameYes;
	// Если точность времени задана
	if((accuracy != nullptr) && (accuracy[0] != '\0')){
		// Строка точности
		const string text = accuracy;
		// Позиция первого разделителя
		const size_t first = text.find(':');
		// Позиция второго разделителя
		const size_t second = (first == string::npos) ? string::npos : text.find(':', first + 1);
		// Если секунды точности не разобраны
		if(!::__nts_number__(text.substr(0, first), stamp.seconds)){
			// Печатаем подсказку команды
			::__nts_usage__();
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Отмечаем наличие точности
		stamp.accuracy = true;
		// Если миллисекунды заданы
		if(first != string::npos){
			// Строка миллисекунд
			const string millisText = text.substr(first + 1, (second == string::npos) ? string::npos : (second - first - 1));
			// Если миллисекунды не разобраны
			if(!::__nts_number__(millisText, stamp.millisValue)){
				// Печатаем подсказку команды
				::__nts_usage__();
				// Сообщаем об отказе команды
				return EXIT_FAILURE;
			}
			// Отмечаем наличие миллисекунд
			stamp.millis = true;
		}
		// Если микросекунды заданы
		if(second != string::npos){
			// Если микросекунды не разобраны
			if(!::__nts_number__(text.substr(second + 1), stamp.microsValue)){
				// Печатаем подсказку команды
				::__nts_usage__();
				// Сообщаем об отказе команды
				return EXIT_FAILURE;
			}
			// Отмечаем наличие микросекунд
			stamp.micros = true;
		}
	}
	// Область прочитанного файла запроса
	vector <uint8_t> queryBytes;
	// Если запрос прочитать не удалось
	if(!cli::readBytes(queryfile, queryBytes)){
		// Печатаем сообщение об отказе чтения
		cout << "Failed to read the query" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Случайное число запроса
	view_t nonce;
	// Тело отпечатка сообщения запроса
	view_t imprintBody;
	// Длина строки отпечатка запроса
	size_t imprintSize = 0;
	// Опознаватель хеша отпечатка запроса
	string imprintOid = "";
	// Если запрос не разобран
	if(!::__nts_query__(view_t(queryBytes.data(), queryBytes.size()), imprintOid, imprintBody, imprintSize, nonce)){
		// Печатаем сообщение об отказе разбора
		cout << "Failed to parse the query" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Признак допустимости хеша запроса
	bool allowedHash = false;
	// Хеш отпечатка запроса
	const digest::hash_t queryHash = ::__nts_hash_of_oid__(imprintOid);
	/**
	 * Перебираем допустимые опознаватели
	 */
	for(size_t i = 0; i < allowed.size(); i++)
		// Если опознаватель допустим
		if(allowed[i] == imprintOid)
			// Отмечаем допустимость
			allowedHash = true;
	// Если хеш запроса не допустим либо длина отпечатка не сошлась
	if(!allowedHash || (queryHash == digest::hash_t::NONE) || (imprintSize != digest::length(queryHash))){
		// Печатаем сообщение об отказе выпуска
		cout << "Unsupported digest of the time stamp request" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Запоминаем случайное число запроса
	stamp.nonce = nonce;
	// Запоминаем отпечаток сообщения запроса
	stamp.imprint = imprintBody;
	// Область прочитанного файла сертификата
	vector <uint8_t> signerBytes;
	// Если сертификат прочитать не удалось
	if(!cli::readBytes(signerCert, signerBytes)){
		// Печатаем сообщение об отказе чтения
		cout << "Failed to read the signer certificate" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Текст записи сертификата
	const string signerText(reinterpret_cast <const char *> (signerBytes.data()), signerBytes.size());
	// Набор записей сертификатов файла
	vector <vector <uint8_t>> signerRecords;
	// Если записи разобрать не удалось либо их нет
	if((pem::decode(signerText, "CERTIFICATE", signerRecords) != pem::error_t::NONE) || signerRecords.empty()){
		// Печатаем сообщение об отказе разбора
		cout << "Failed to parse the signer certificate" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Разобранный сертификат подписывающего
	x509::certificate_t certificate;
	// Тело сертификата подписывающего
	const vector <uint8_t> signerDer = signerRecords.front();
	// Если сертификат не разобран
	if(certificate.parse(view_t(signerDer.data(), signerDer.size())) != x509::error_t::NONE){
		// Печатаем сообщение об отказе разбора
		cout << "Failed to parse the signer certificate" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Набор сертификатов цепочки
	vector <vector <uint8_t>> chain;
	// Запоминаем имя владельца сертификата
	stamp.subject = certificate.subjects().element;
	// Если цепочка задана
	if((certs != nullptr) && (certs[0] != '\0')){
		// Область прочитанного файла цепочки
		vector <uint8_t> chainBytes;
		// Если файл цепочки прочитать не удалось
		if(!cli::readBytes(certs, chainBytes)){
			// Печатаем сообщение об отказе чтения
			cout << "Failed to read the chain certificates" << endl;
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Текст записей цепочки
		const string chainText(reinterpret_cast <const char *> (chainBytes.data()), chainBytes.size());
		// Если записи цепочки разобрать не удалось
		if(pem::decode(chainText, "CERTIFICATE", chain) != pem::error_t::NONE){
			// Печатаем сообщение об отказе разбора
			cout << "Failed to parse the chain certificates" << endl;
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
	}
	// Пароль ключа подписывающего
	string password = "";
	// Если пароль чтения получить не удалось
	if(!::__nts_password__(passin, password)){
		// Печатаем сообщение об отказе получения пароля
		cout << "Failed to get the password" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Подписывающий ключ сервиса
	keys::signer_t signer;
	// Если подписывающий ключ подготовить не удалось
	if(!::__nts_prepare_signer__(inkey, password, signer)){
		// Печатаем сообщение об отказе подготовки ключа
		cout << "Failed to prepare the key" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Порядковый номер метки
	vector <uint8_t> serial;
	// Отводим место под порядковый номер
	serial.assign(16, 0);
	// Если случайные байты выработать не удалось
	if(!entropy::bytes(serial.data(), serial.size())){
		// Печатаем сообщение об отказе выработки
		cout << "Failed to generate the serial number" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Старший бит снимаем: номер остаётся положительным
	serial[0] &= 0x7F;
	// Если номер нулевой, ставим единицу
	if(serial[0] == 0)
		// Единица в старшем байте
		serial[0] = 1;
	// Запоминаем порядковый номер метки
	stamp.serial = view_t(serial.data(), serial.size());
	// Время составления метки берём из часов машины
	stamp.moment = static_cast <int64_t> (::time(nullptr));
	// Тело TSTInfo в кодировке DER
	vector <uint8_t> info;
	// Если тело метки не собрано
	if(!::__nts_tst_info__(stamp, info)){
		// Печатаем сообщение об отказе сборки
		cout << "Failed to build the time stamp token" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Набор записей сертификатов токена
	vector <view_t> certificates;
	// Запоминаем сертификат подписывающего первым
	certificates.push_back(view_t(signerDer.data(), signerDer.size()));
	/**
	 * Переносим сертификаты цепочки
	 */
	for(size_t i = 0; i < chain.size(); i++)
		// Запоминаем очередной сертификат цепочки
		certificates.push_back(view_t(chain[i].data(), chain[i].size()));
	// Атрибут signingCertificateV2 сертификата подписывающего
	vector <uint8_t> signingCertificate;
	// Если атрибут собрать не удалось
	if(!::__nts_signing_certificate__(certificate, signerDer, signingCertificate)){
		// Печатаем сообщение об отказе сборки
		cout << "Failed to build the signing certificate attribute" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Подписанный CMS-токен метки времени
	vector <uint8_t> token;
	// Набор дополнительных подписанных атрибутов
	vector <view_t> extraAttributes;
	// Запоминаем атрибут signingCertificateV2
	extraAttributes.push_back(view_t(signingCertificate.data(), signingCertificate.size()));
	// Если токен подписать не удалось
	if(cms::sign(certificates, certificate.issuers().element, certificate.number(), view_t(info.data(), info.size()), tsp::TST_INFO, extraAttributes, signer, signerHash, token) != cms::error_t::NONE){
		// Печатаем сообщение об отказе подписи
		cout << "Failed to sign the time stamp token" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Записчик ответа TimeStampResp
	asn1::writer_t response;
	// Открываем запись ответа
	if(!response.open(asn1::tag_t::SEQUENCE)){
		// Печатаем сообщение об отказе сборки
		cout << "Failed to build the time stamp response" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Открываем запись состояния выдачи
	if(!response.open(asn1::tag_t::SEQUENCE)){
		// Печатаем сообщение об отказе сборки
		cout << "Failed to build the time stamp response" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Записываем состояние выдачи: метка выдана
	if(!response.integer(0)){
		// Печатаем сообщение об отказе сборки
		cout << "Failed to build the time stamp response" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Закрываем запись состояния
	if(!response.close()){
		// Печатаем сообщение об отказе сборки
		cout << "Failed to build the time stamp response" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Элемент записи токена
	asn1::element_t tokenElement;
	// Разборщик записи токена
	asn1::reader_t tokenReader(view_t(token.data(), token.size()));
	// Если токен не разобран
	if(!tokenReader.next(tokenElement)){
		// Печатаем сообщение об отказе сборки
		cout << "Failed to build the time stamp response" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Переносим токен в ответ
	if(!response.element(tokenElement.cls, tokenElement.constructed, tokenElement.tag, tokenElement.content)){
		// Печатаем сообщение об отказе сборки
		cout << "Failed to build the time stamp response" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Закрываем запись ответа
	if(!response.close()){
		// Печатаем сообщение об отказе сборки
		cout << "Failed to build the time stamp response" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Просмотр собранного ответа
	const view_t answer = response.data();
	// Если ответ записать не удалось
	if(!cli::writeBytes(out, answer.data, answer.size)){
		// Печатаем сообщение об отказе записи
		cout << "Failed to write the response" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Сообщаем об успешности команды
	return EXIT_SUCCESS;
}
