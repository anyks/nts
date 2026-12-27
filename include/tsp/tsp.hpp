/**
 * @file tsp.hpp
 * @date 2026-12-09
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
 * \~russian
 * @brief Заголовочный файл модуля меток времени по RFC 3161 — составление запроса,
 *        проверка токена метки времени против хеша сообщения и доверенной цепочки,
 *        якорь срока жизни поверх обмена с сервисом времени
 *
 * \~english
 * @brief Header file of the module of time stamps according to RFC 3161 — composition of a
 *        request, check of a time stamp token against the hash of a message and a trusted
 *        chain, an anchor of the lifetime on top of the exchange with a time service
 *
 * \~
 * @copyright Copyright © 2026
 *
 */

/**
 * Экранируем повторную инициализацию модуля
 */
#pragma once

/**
 * Стандартные заголовочные файлы
 */
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "sys/global.hpp"
#include "cms/cms.hpp"
#include "asn1/asn1.hpp"
#include "x509/x509.hpp"
#include "digest/hash.hpp"
#include "trust/trust.hpp"

/**
 * \~russian
 * @brief Основное пространство имён
 *
 * \~english
 * @brief Main namespace
 *
 * \~
 */
namespace nts {
	/**
	 * Подписываемся на стандартное пространство имён
	 */
	using namespace std;

	/**
	 * \~russian
	 * @brief Пространство имён модуля меток времени TSP
	 *
	 * @details Модуль ввода и вывода не ведёт вовсе: запрос сервису времени собирает
	 *          октетами, ответ разбирает и проверяет, а сам обмен несёт потребитель
	 *          своим транспортом. Разбор идёт по RFC 3161 поверх модулей ASN.1, X.509 и
	 *          CMS; двоичные поля отдаются просмотром внутрь разбираемой записи, и время
	 *          жизни записи обязан обеспечить вызывающий.
	 *
	 *          Часов модуль не читает: цепочка сертификатов судится на время составления
	 *          метки по полю genTime токена, иначе проверку нельзя было бы ни повторить,
	 *          ни проверить. Текущее время якорь берёт из того же поля проверенного
	 *          токена того же сервиса, а не из часов машины.
	 *
	 * \~english
	 * @brief Namespace of the module of time stamps TSP
	 *
	 * @details The module does not lead the input and the output at all: it composes the
	 *          request to the time service as octets, parses and checks the response, and
	 *          the exchange itself is carried by the consumer with its own transport. The
	 *          parsing follows RFC 3161 on top of the ASN.1, X.509 and CMS modules; the
	 *          binary fields are given out as views inside the encoding being parsed, and
	 *          the lifetime of the encoding is up to the caller.
	 *
	 *          The module does not read the clock: the chain of certificates is judged at
	 *          the time of the composition of the stamp by the field genTime of the token,
	 *          otherwise the check could be neither repeated nor checked. The anchor takes
	 *          the current time from the same field of a checked token of the same service,
	 *          and not from the clock of the machine.
	 *
	 * \~
	 */
	namespace tsp {
		/**
		 * \~russian
		 * @brief Издание записи метки времени по разделу 2.4.2 RFC 3161
		 *
		 * \~english
		 * @brief The version of the time stamp record according to the section 2.4.2 of RFC 3161
		 *
		 * \~
		 */
		static constexpr int64_t VERSION = 1;
		/**
		 * \~russian
		 * @brief Длина отпечатка сообщения SHA-256 в октетах
		 *
		 * \~english
		 * @brief The length of the imprint of a message SHA-256 in octets
		 *
		 * \~
		 */
		static constexpr size_t IMPRINT = 32;

		/**
		 * \~russian
		 * @brief Опознаватель хеша SHA-256, которым считается отпечаток сообщения
		 *
		 * \~english
		 * @brief The identifier of the hash SHA-256 by which the imprint of a message is counted
		 *
		 * \~
		 */
		static constexpr char SHA256[] = "2.16.840.1.101.3.4.2.1";
		/**
		 * \~russian
		 * @brief Опознаватель атрибута contentType по разделу 11.1 RFC 5652
		 *
		 * \~english
		 * @brief The identifier of the attribute contentType according to the section 11.1 of RFC 5652
		 *
		 * \~
		 */
		static constexpr char CONTENT_TYPE[] = "1.2.840.113549.1.9.3";
		/**
		 * \~russian
		 * @brief Опознаватель содержимого id-ct-TSTInfo по разделу 2.4.2 RFC 3161
		 *
		 * \~english
		 * @brief The identifier of the content id-ct-TSTInfo according to the section 2.4.2 of RFC 3161
		 *
		 * \~
		 */
		static constexpr char TST_INFO[] = "1.2.840.113549.1.9.16.1.4";
		/**
		 * \~russian
		 * @brief Опознаватель атрибута messageDigest по разделу 11.2 RFC 5652
		 *
		 * \~english
		 * @brief The identifier of the attribute messageDigest according to the section 11.2 of RFC 5652
		 *
		 * \~
		 */
		static constexpr char MESSAGE_DIGEST[] = "1.2.840.113549.1.9.4";
		
		/**
		 * \~russian
		 * @brief Причины отказа модуля меток времени
		 *
		 * \~english
		 * @brief The reasons of the failure of the module of time stamps
		 *
		 * \~
		 */
		enum class error_t : uint8_t {
			// Отказа не произошло
			NONE = 0x00, /*!< \~russian Отказа нет \~english There is no failure \~ */
			// Записываем оборван
			HUNGRY = 0x01, /*!< \~russian Запись оборвана \~english The record is truncated \~ */
			// Длина поля негодна
			LENGTH = 0x02, /*!< \~russian Длина поля негодна \~english The length of a field is unfit \~ */
			// Памяти не хватило
			MEMORY = 0x03, /*!< \~russian Памяти не хватило \~english There was not enough memory \~ */
			// Запись не по RFC 3161
			FORMAT = 0x04, /*!< \~russian Запись не по RFC 3161 \~english The record is not according to RFC 3161 \~ */
			// Сервис отказал в метке
			STATUS = 0x05, /*!< \~russian Сервис отказал в метке \~english The service refused the stamp \~ */
			// Отпечаток сообщения не сошёлся
			IMPRINT = 0x06, /*!< \~russian Отпечаток сообщения не сошёлся \~english The imprint of the message did not match \~ */
			// Случайное число запроса не сошлось
			NONCE = 0x07, /*!< \~russian Случайное число запроса не сошлось \~english The random number of the request did not match \~ */
			// Подпись токена не сошлась
			SIGNATURE = 0x08, /*!< \~russian Подпись токена не сошлась \~english The signature of the token did not match \~ */
			// Цепочка сертификатов не доверена
			CHAIN = 0x09, /*!< \~russian Цепочка сертификатов не доверена \~english The chain of certificates is not trusted \~ */
			// Обмен с сервисом не состоялся
			TRANSPORT = 0x0A, /*!< \~russian Обмен с сервисом не состоялся \~english The exchange with the service did not happen \~ */
			// Время токена негодно
			TIME = 0x0B  /*!< \~russian Время токена негодно \~english The time of the token is unfit \~ */
		};

		/**
		 * \~russian
		 * @brief Функция обмена с сервисом времени, которую несёт потребитель
		 *
		 * @details Модуль ввода и вывода не ведёт: транспорт (HTTP либо иной) подаёт
		 *          потребитель, а модуль собирает запрос и разбирает ответ.
		 *
		 * @param request  запрос метки времени в кодировке DER
		 * @param response накопитель, в который кладётся ответ сервиса в кодировке DER
		 * @param context  указатель сведений потребителя
		 * @return         признак того, что обмен состоялся
		 *
		 * \~english
		 * @brief Function of the exchange with the time service which the consumer carries
		 *
		 * @details The module does not lead the input and the output: the transport (HTTP or
		 *          other) is given by the consumer, and the module composes the request and
		 *          parses the response.
		 *
		 * @param request  the request of the time stamp in the DER encoding
		 * @param response the accumulator into which the response of the service in the DER encoding is put
		 * @param context  the pointer of the data of the consumer
		 * @return         the sign that the exchange happened
		 *
		 * \~
		 */
		typedef bool (* transport_t)(const view_t & request, vector <uint8_t> & response, void * context);

		/**
		 * \~russian
		 * @brief Функция составления запроса метки времени TimeStampReq
		 *
		 * @details Раздел 2.4.1 RFC 3161: издание 1, отпечаток SHA-256, просьба о
		 *          сертификатах certReq истинна, случайное число подаётся при наличии.
		 *
		 * @param imprint отпечаток сообщения SHA-256, 32 октета
		 * @param nonce   случайное число запроса либо пустой просмотр
		 * @param result  накопитель, в который складывается запрос в кодировке DER
		 * @return        отказ составления: NONE - запрос собран
		 *
		 * \~english
		 * @brief Function of composing the request of a time stamp TimeStampReq
		 *
		 * @details The section 2.4.1 of RFC 3161: the version 1, the imprint SHA-256, the
		 *          request of certificates certReq is true, the random number is given if present.
		 *
		 * @param imprint the imprint of the message SHA-256, 32 octets
		 * @param nonce   the random number of the request or an empty view
		 * @param result  the accumulator into which the request in the DER encoding is put
		 * @return        the failure of the composition: NONE - the request is composed
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ error_t request(const view_t & imprint, const view_t & nonce, vector <uint8_t> & result) noexcept;
		/**
		 * \~russian
		 * @brief Функция проверки токена метки времени TimeStampToken
		 *
		 * @details Раздел 2.4.2 RFC 3161 и раздел 5 RFC 5652: содержимое токена обязано
		 *          быть TSTInfo, отпечаток и случайное число обязаны сойтись, подпись
		 *          подписывающего проверяется по подписанным атрибутам, а цепочка его
		 *          сертификата - по складу доверия на время составления метки.
		 *
		 * @param token       токен метки времени в кодировке DER (ContentInfo id-signedData)
		 * @param imprint     отпечаток сообщения SHA-256, с которым сверяется токен
		 * @param nonce       случайное число запроса либо пустой просмотр
		 * @param store       склад доверенных сертификатов цепочки сервиса
		 * @param genTime     время составления метки по полю genTime токена, в секундах
		 * @param certificate сертификат подписавшего сервис в кодировке DER
		 * @return            отказ проверки: NONE - токен верен
		 *
		 * \~english
		 * @brief Function of checking the token of a time stamp TimeStampToken
		 *
		 * @details The section 2.4.2 of RFC 3161 and the section 5 of RFC 5652: the content
		 *          of the token must be TSTInfo, the imprint and the random number must
		 *          match, the signature of the signer is checked by the signed attributes,
		 *          and the chain of its certificate - by the store of trust at the time of the composition of the stamp.
		 *
		 * @param token       the token of the time stamp in the DER encoding (ContentInfo id-signedData)
		 * @param imprint     the imprint of the message SHA-256 with which the token is compared
		 * @param nonce       the random number of the request or an empty view
		 * @param store       the store of the trusted certificates of the chain of the service
		 * @param genTime     the time of the composition of the stamp by the field genTime of the token, in seconds
		 * @param certificate the certificate of the signing service in the DER encoding
		 * @return            the failure of the check: NONE - the token is valid
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ error_t verify(const view_t & token, const view_t & imprint, const view_t & nonce, const trust::store_t & store, int64_t & genTime, vector <uint8_t> & certificate) noexcept;
		
		/**
		 * \~russian
		 * @brief Класс якоря срока жизни поверх сервиса меток времени
		 *
		 * @details Якорь подписывает сообщение доказательства токеном метки времени того
		 *          же сервиса: sign собирает запрос по хешу SHA-256 сообщения, несёт его
		 *          транспортом потребителя, проверяет токен и отдаёт его октетами как
		 *          подпись; check проверяет токен против хеша сообщения и доверенной
		 *          цепочки; now берёт текущее время из поля genTime проверенного токена.
		 *          Отказ всякого метода - false, исключений наружу нет.
		 *
		 * \~english
		 * @brief Class of the anchor of the lifetime on top of the service of time stamps
		 *
		 * @details The anchor signs the message of the proof with a token of the time stamp
		 *          of the same service: sign composes the request by the hash SHA-256 of the
		 *          message, carries it by the transport of the consumer, checks the token and
		 *          gives it out as octets as the signature; check checks the token against the
		 *          hash of the message and the trusted chain; now takes the current time from
		 *          the field genTime of a checked token. The failure of any method is false,
		 *          there are no exceptions outside.
		 *
		 * \~
		 */
		typedef class __NTS_SHARED_EXPORT__ Anchor {
			private:
				// Склад доверенных сертификатов цепочки сервиса
				trust::store_t _store;
				// Функция обмена с сервисом времени
				transport_t _transport;
			private:
				// Сертификат подписавшего сервис в кодировке DER
				vector <uint8_t> _certificate;
			private:
				// Указатель сведений потребителя
				void * _context;
			public:
				/**
				 * \~russian
				 * @brief Метод получения текущего времени сервиса меток времени
				 *
				 * @param time текущее время в секундах от начала эпохи
				 * @return     признак того, что время получено
				 *
				 * @details Время берётся из поля genTime проверенного токена того же
				 *          сервиса, а не из часов машины; при недоступности сервиса
				 *          метод отвечает false
				 *
				 * \~english
				 * @brief Method of obtaining the current time of the service of time stamps
				 *
				 * @param time the current time in seconds from the beginning of the epoch
				 * @return     the sign that the time is obtained
				 *
				 * @details The time is taken from the field genTime of a checked token of the
				 *          same service, and not from the clock of the machine; at the
				 *          unavailability of the service the method answers false
				 *
				 * \~
				 */
				bool now(uint64_t & time) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод получения сертификата проверки подписавшего сервис
				 *
				 * @return сертификат подписавшего сервис в кодировке DER, пуст до первой
				 *         успешной проверки токена
				 *
				 * \~english
				 * @brief Method of obtaining the certificate of the check of the signing service
				 *
				 * @return the certificate of the signing service in the DER encoding, empty
				 *         until the first successful check of a token
				 *
				 * \~
				 */
				const vector <uint8_t> & certificate() const noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод подписи сообщения доказательства токеном метки времени
				 *
				 * @param message   сообщение доказательства
				 * @param size      размер сообщения в октетах
				 * @param signature накопитель, в который кладётся токен в кодировке DER
				 * @return          признак того, что сообщение подписано
				 *
				 * \~english
				 * @brief Method of signing the message of the proof with a token of the time stamp
				 *
				 * @param message   the message of the proof
				 * @param size      the size of the message in octets
				 * @param signature the accumulator into which the token in the DER encoding is put
				 * @return          the sign that the message is signed
				 *
				 * \~
				 */
				bool sign(const void * message, const size_t size, vector <uint8_t> & signature) noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки токена метки времени против сообщения
				 *
				 * @param message   сообщение доказательства
				 * @param size      размер сообщения в октетах
				 * @param signature токен метки времени в кодировке DER
				 * @return          признак того, что токен верен
				 *
				 * \~english
				 * @brief Method of checking the token of the time stamp against the message
				 *
				 * @param message   the message of the proof
				 * @param size      the size of the message in octets
				 * @param signature the token of the time stamp in the DER encoding
				 * @return          the sign that the token is valid
				 *
				 * \~
				 */
				bool check(const void * message, const size_t size, const vector <uint8_t> & signature) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Конструктор класса Anchor
				 *
				 * @param transport функция обмена с сервисом времени
				 * @param context   указатель сведений потребителя
				 * @param store     склад доверенных сертификатов цепочки сервиса
				 *
				 * \~english
				 * @brief Constructor of the class Anchor
				 *
				 * @param transport the function of the exchange with the time service
				 * @param context   the pointer of the data of the consumer
				 * @param store     the store of the trusted certificates of the chain of the service
				 *
				 * \~
				 */
				explicit Anchor(const transport_t transport, void * context, const trust::store_t & store) noexcept;
		} anchor_t;
	};
};
