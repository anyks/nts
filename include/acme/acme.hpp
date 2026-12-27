/**
 * @file acme.hpp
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
 * \~russian
 * @brief Заголовочный файл модуля протокола ACME —
 *        сообщения управления сертификатами по RFC 8555
 *
 * \~english
 * @brief Header file of the ACME protocol module —
 *        the certificate management messages according to RFC 8555
 *
 * \~
 *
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
#include "jws/jws.hpp"
#include "sys/global.hpp"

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
	 * @brief Пространство имён модуля протокола ACME
	 *
	 * \~english
	 * @brief Namespace of the ACME protocol module
	 *
	 * \~
	 */
	namespace acme {
		/**
		 * \~russian
		 * @brief Виды идентификаторов ACME
		 *
		 * \~english
		 * @brief Kinds of the ACME identifiers
		 *
		 * \~
		 */
		enum class identifier_t : uint8_t {
			/**
			 * \~russian
			 * @brief Идентификатор не установлен
			 *
			 * \~english
			 * @brief The identifier is not set
			 *
			 * \~
			 */
			NONE = 0x00,
			/**
			 * \~russian
			 * @brief Адрес IP по RFC 8738
			 *
			 * \~english
			 * @brief An IP address according to RFC 8738
			 *
			 * \~
			 */
			IP = 0x01,
			/**
			 * \~russian
			 * @brief Доменное имя по разделу 9.7.7 RFC 8555
			 *
			 * \~english
			 * @brief A domain name according to the section 9.7.7 of RFC 8555
			 *
			 * \~
			 */
			DNS = 0x02
		};
		/**
		 * \~russian
		 * @brief Отказы работы с сообщениями ACME
		 *
		 * \~english
		 * @brief Failures of the work with the ACME messages
		 *
		 * \~
		 */
		enum class error_t : uint8_t {
			/**
			 * \~russian
			 * @brief Отказа нет, работа удалась
			 *
			 * \~english
			 * @brief There is no failure, the work has succeeded
			 *
			 * \~
			 */
			NONE = 0x00,
			/**
			 * \~russian
			 * @brief Сообщение пусто либо ключ не установлен
			 *
			 * \~english
			 * @brief The message is empty or the key is not set
			 *
			 * \~
			 */
			EMPTY = 0x01,
			/**
			 * \~russian
			 * @brief Сообщение не отвечает устройству своего вида
			 *
			 * \~english
			 * @brief The message does not meet the structure of its kind
			 *
			 * \~
			 */
			STRUCTURE = 0x02,
			/**
			 * \~russian
			 * @brief Алгоритм подписи неизвестен либо ключ ему не отвечает
			 *
			 * \~english
			 * @brief The signature algorithm is unknown or the key does not meet it
			 *
			 * \~
			 */
			ALGORITHM = 0x03,
			/**
			 * \~russian
			 * @brief Подпись не сошлась либо выработать её не удалось
			 *
			 * \~english
			 * @brief The signature has not converged or its production has failed
			 *
			 * \~
			 */
			SIGNATURE = 0x04,
			/**
			 * \~russian
			 * @brief Не удалось выделить память под итог работы
			 *
			 * \~english
			 * @brief Failed to allocate the memory for the result of the work
			 *
			 * \~
			 */
			MEMORY = 0x05
		};

		/**
		 * \~russian
		 * @brief Класс записи каталога службы ACME
		 *
		 * @details Разобранный ответ ресурса directory по разделу 7.1.1 RFC 8555:
		 *          адреса ресурсов службы. Поля, которых ответ не несёт, остаются пустыми.
		 *
		 * \~english
		 * @brief Class of the ACME service directory record
		 *
		 * @details The parsed answer of the directory resource according to the section
		 *          7.1.1 of RFC 8555: the addresses of the service resources. The fields
		 *          the answer does not carry stay empty.
		 *
		 * \~
		 */
		typedef class __NTS_SHARED_EXPORT__ Directory {
			public:
				// Адрес ресурса выдачи метки новизны
				string newNonce;
				// Адрес ресурса заведения заказа
				string newOrder;
				// Адрес ресурса заведения заказа с немедленным выпуском по RFC 8737
				string newAuthz;
				// Адрес ресурса смены ключа учётной записи
				string keyChange;
				// Адрес ресурса отзыва сертификата
				string revokeCert;
				// Адрес ресурса заведения учётной записи
				string newAccount;
				// Адрес ресурса продления записи по черновику арифметики продления
				string renewalInfo;
			public:
				/**
				 * \~russian
				 * @brief Метод очистки разобранных сведений
				 *
				 * \~english
				 * @brief Method of clearing the parsed info
				 *
				 * \~
				 */
				void clear() noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод разбора ответа ресурса directory
				 *
				 * @param data просмотр разбираемого ответа
				 * @return     причина отказа либо error_t::NONE
				 *
				 * \~english
				 * @brief Method of parsing the answer of the directory resource
				 *
				 * @param data the view of the answer being parsed
				 * @return     the reason of the failure or error_t::NONE
				 *
				 * \~
				 */
				error_t parse(const view_t & data) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Конструктор класса записи каталога службы ACME
				 *
				 * \~english
				 * @brief Constructor of the ACME service directory record class
				 *
				 * \~
				 */
				explicit Directory() noexcept;
		} directory_t;
		/**
		 * \~russian
		 * @brief Класс записи учётной записи ACME
		 *
		 * @details Разобранный ответ ресурса учётной записи по разделу 7.1.2 RFC 8555.
		 *
		 * \~english
		 * @brief Class of the ACME account record
		 *
		 * @details The parsed answer of the account resource according to the section
		 *          7.1.2 of RFC 8555.
		 *
		 * \~
		 */
		typedef class __NTS_SHARED_EXPORT__ Account {
			public:
				// Состояние записи: valid, deactivated, revoked
				string status;
			public:
				// Набор адресов заказов записи
				vector <string> orders;
			public:
				/**
				 * \~russian
				 * @brief Метод очистки разобранных сведений
				 *
				 * \~english
				 * @brief Method of clearing the parsed info
				 *
				 * \~
				 */
				void clear() noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод разбора ответа ресурса учётной записи
				 *
				 * @param data просмотр разбираемого ответа
				 * @return     причина отказа либо error_t::NONE
				 *
				 * \~english
				 * @brief Method of parsing the answer of the account resource
				 *
				 * @param data the view of the answer being parsed
				 * @return     the reason of the failure or error_t::NONE
				 *
				 * \~
				 */
				error_t parse(const view_t & data) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Конструктор класса записи учётной записи ACME
				 *
				 * \~english
				 * @brief Constructor of the ACME account record class
				 *
				 * \~
				 */
				explicit Account() noexcept;
		} account_t;
		/**
		 * \~russian
		 * @brief Класс записи заказа ACME
		 *
		 * @details Разобранный ответ ресурса заказа по разделу 7.1.3 RFC 8555.
		 *
		 * \~english
		 * @brief Class of the ACME order record
		 *
		 * @details The parsed answer of the order resource according to the section
		 *          7.1.3 of RFC 8555.
		 *
		 * \~
		 */
		typedef class __NTS_SHARED_EXPORT__ Order {
			public:
				// Состояние заказа: pending, ready, processing, valid, invalid
				string status;
				// Срок действия заказа в записи RFC 3339, пустой при его отсутствии
				string expires;
				// Адрес ресурса завершения заказа
				string finalize;
				// Адрес ресурса выданного сертификата, пустой до выдачи
				string certificate;
			public:
				// Набор адресов записей полномочий заказа
				vector <string> authorizations;
				// Набор идентификаторов заказа: вид и значение
				vector <pair <identifier_t, string>> identifiers;
			public:
				/**
				 * \~russian
				 * @brief Метод очистки разобранных сведений
				 *
				 * \~english
				 * @brief Method of clearing the parsed info
				 *
				 * \~
				 */
				void clear() noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод разбора ответа ресурса заказа
				 *
				 * @param data просмотр разбираемого ответа
				 * @return     причина отказа либо error_t::NONE
				 *
				 * \~english
				 * @brief Method of parsing the answer of the order resource
				 *
				 * @param data the view of the answer being parsed
				 * @return     the reason of the failure or error_t::NONE
				 *
				 * \~
				 */
				error_t parse(const view_t & data) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Конструктор класса записи заказа ACME
				 *
				 * \~english
				 * @brief Constructor of the ACME order record class
				 *
				 * \~
				 */
				explicit Order() noexcept;
		} order_t;
		/**
		 * \~russian
		 * @brief Класс записи испытания ACME
		 *
		 * @details Разобранная запись испытания записи полномочий по разделу 7.1.5 RFC 8555.
		 *
		 * \~english
		 * @brief Class of the ACME challenge record
		 *
		 * @details The parsed record of a challenge of the authorization record according
		 *          to the section 7.1.5 of RFC 8555.
		 *
		 * \~
		 */
		typedef class __NTS_SHARED_EXPORT__ Challenge {
			public:
				// Адрес ресурса испытания
				string url;
				// Вид испытания: http-01, dns-01, tls-alpn-01 и прочие
				string type;
				// Метка испытания
				string token;
				// Состояние испытания: pending, processing, valid, invalid
				string status;
				// Дата проверки испытания в записи RFC 3339, пустая до проверки
				string validated;
			public:
				/**
				 * \~russian
				 * @brief Метод очистки разобранных сведений
				 *
				 * \~english
				 * @brief Method of clearing the parsed info
				 *
				 * \~
				 */
				void clear() noexcept;
			public:
				/**
				 * \~russian
				 * @brief Конструктор класса записи испытания ACME
				 *
				 * \~english
				 * @brief Constructor of the ACME challenge record class
				 *
				 * \~
				 */
				explicit Challenge() noexcept;
		} challenge_t;
		/**
		 * \~russian
		 * @brief Класс записи полномочий ACME
		 *
		 * @details Разобранный ответ ресурса записи полномочий по разделу 7.1.4 RFC 8555.
		 *
		 * \~english
		 * @brief Class of the ACME authorization record
		 *
		 * @details The parsed answer of the authorization resource according to the
		 *          section 7.1.4 of RFC 8555.
		 *
		 * \~
		 */
		typedef class __NTS_SHARED_EXPORT__ Authorization {
			public:
				// Признак записи с маской
				bool wildcard;
			public:
				// Состояние записи: pending, valid, invalid, deactivated, expired, revoked
				string status;
				// Срок действия записи в записи RFC 3339, пустой при его отсутствии
				string expires;
			public:
				// Набор испытаний записи
				vector <challenge_t> challenges;
			public:
				// Идентификатор записи: вид и значение
				pair <identifier_t, string> identifier;
			public:
				/**
				 * \~russian
				 * @brief Метод очистки разобранных сведений
				 *
				 * \~english
				 * @brief Method of clearing the parsed info
				 *
				 * \~
				 */
				void clear() noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод разбора ответа ресурса записи полномочий
				 *
				 * @param data просмотр разбираемого ответа
				 * @return     причина отказа либо error_t::NONE
				 *
				 * \~english
				 * @brief Method of parsing the answer of the authorization resource
				 *
				 * @param data the view of the answer being parsed
				 * @return     the reason of the failure or error_t::NONE
				 *
				 * \~
				 */
				error_t parse(const view_t & data) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Конструктор класса записи полномочий ACME
				 *
				 * \~english
				 * @brief Constructor of the ACME authorization record class
				 *
				 * \~
				 */
				explicit Authorization() noexcept;
		} authorization_t;
		/**
		 * \~russian
		 * @brief Класс записи отказа ACME
		 *
		 * @details Разобранный ответ application/problem+json по RFC 7807
		 *          и разделу 6.7 RFC 8555.
		 *
		 * \~english
		 * @brief Class of the ACME problem record
		 *
		 * @details The parsed application/problem+json answer according to RFC 7807
		 *          and the section 6.7 of RFC 8555.
		 *
		 * \~
		 */
		typedef class __NTS_SHARED_EXPORT__ Problem {
			public:
				// Состояние ответа HTTP, ноль при его отсутствии
				uint32_t status;
			public:
				// Опознаватель вида отказа: urn:ietf:params:acme:error:…
				string type;
				// Краткое описание отказа
				string detail;
			public:
				/**
				 * \~russian
				 * @brief Метод очистки разобранных сведений
				 *
				 * \~english
				 * @brief Method of clearing the parsed info
				 *
				 * \~
				 */
				void clear() noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод разбора ответа об отказе
				 *
				 * @param data просмотр разбираемого ответа
				 * @return     причина отказа либо error_t::NONE
				 *
				 * \~english
				 * @brief Method of parsing the failure answer
				 *
				 * @param data the view of the answer being parsed
				 * @return     the reason of the failure or error_t::NONE
				 *
				 * \~
				 */
				error_t parse(const view_t & data) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Конструктор класса записи отказа ACME
				 *
				 * \~english
				 * @brief Constructor of the ACME problem record class
				 *
				 * \~
				 */
				explicit Problem() noexcept;
		} problem_t;

		/**
		 * \~russian
		 * @brief Функция сборки полезной нагрузки ответа на испытание
		 *
		 * @details Ответ на испытание по разделу 7.5.1 RFC 8555: пустой объект.
		 *
		 * @param result строка, в которую помещается полезная нагрузка
		 *
		 * \~english
		 * @brief Function of assembling the payload of the answer to a challenge
		 *
		 * @details The answer to a challenge according to the section 7.5.1 of RFC 8555:
		 *          an empty object.
		 *
		 * @param result the string the payload is put into
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ void answer(string & result) noexcept;
		/**
		 * \~russian
		 * @brief Функция сборки полезной нагрузки завершения заказа
		 *
		 * @details Полезная нагрузка запроса finalize по разделу 7.4 RFC 8555:
		 *          запись запроса кодируется в base64url.
		 *
		 * @param csr    запись запроса на сертификат в кодировке DER
		 * @param result строка, в которую помещается полезная нагрузка
		 *
		 * \~english
		 * @brief Function of assembling the payload of the order finalization
		 *
		 * @details The payload of the finalize request according to the section 7.4
		 *          of RFC 8555: the request record is encoded into base64url.
		 *
		 * @param csr    the certificate request record in the DER encoding
		 * @param result the string the payload is put into
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ void finalize(const view_t & csr, string & result) noexcept;
		/**
		 * \~russian
		 * @brief Функция сборки полезной нагрузки отзыва сертификата
		 *
		 * @details Полезная нагрузка запроса revokeCert по разделу 7.6 RFC 8555:
		 *          запись сертификата кодируется в base64url.
		 *
		 * @param certificate запись сертификата в кодировке DER
		 * @param reason      причина отзыва по разделу 5.3.1 RFC 5280
		 * @param result      строка, в которую помещается полезная нагрузка
		 *
		 * \~english
		 * @brief Function of assembling the payload of the certificate revocation
		 *
		 * @details The payload of the revokeCert request according to the section 7.6
		 *          of RFC 8555: the certificate record is encoded into base64url.
		 *
		 * @param certificate the certificate record in the DER encoding
		 * @param reason      the reason of the revocation according to the section 5.3.1 of RFC 5280
		 * @param result      the string the payload is put into
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ void revokeCert(const view_t & certificate, const uint8_t reason, string & result) noexcept;
		/**
		 * \~russian
		 * @brief Функция выработки владения ключом испытания
		 *
		 * @details Владение ключом по разделу 8.1 RFC 8555: token ‖ '.' ‖ отпечаток
		 *          JWK ключа учётной записи. Им отвечают на испытание http-01.
		 *
		 * @param token  метка испытания
		 * @param key    сведения об открытом ключе учётной записи
		 * @param result строка, в которую помещается владение
		 * @return       причина отказа либо error_t::NONE
		 *
		 * \~english
		 * @brief Function of the production of the key possession of a challenge
		 *
		 * @details The key possession according to the section 8.1 of RFC 8555: token
		 *          ‖ '.' ‖ the JWK thumbprint of the account key. The challenge
		 *          http-01 is answered by it.
		 *
		 * @param token  the token of the challenge
		 * @param key    the info of the public key of the account
		 * @param result the string the possession is put into
		 * @return       the reason of the failure or error_t::NONE
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ error_t keyPossession(const string & token, const keys::key_t & key, string & result) noexcept;
		/**
		 * \~russian
		 * @brief Функция выработки полномочного ключа испытания
		 *
		 * @details Полномочный ключ по разделу 8.1 RFC 8555: base64url(SHA-256(token
		 *          ‖ '.' ‖ отпечаток JWK ключа учётной записи)). Им отвечают на
		 *          испытания http-01 и dns-01.
		 *
		 * @param token  метка испытания
		 * @param key    сведения об открытом ключе учётной записи
		 * @param result строка, в которую помещается ключ в base64url
		 * @return       причина отказа либо error_t::NONE
		 *
		 * \~english
		 * @brief Function of the production of the key authorization of a challenge
		 *
		 * @details The key authorization according to the section 8.1 of RFC 8555:
		 *          base64url(SHA-256(token ‖ '.' ‖ the JWK thumbprint of the account
		 *          key)). The challenges http-01 and dns-01 are answered by it.
		 *
		 * @param token  the token of the challenge
		 * @param key    the info of the public key of the account
		 * @param result the string the key in base64url is put into
		 * @return       the reason of the failure or error_t::NONE
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ error_t keyAuthorization(const string & token, const keys::key_t & key, string & result) noexcept;
		/**
		 * \~russian
		 * @brief Функция сборки полезной нагрузки заведения заказа
		 *
		 * @details Полезная нагрузка запроса newOrder по разделу 7.4 RFC 8555.
		 *
		 * @param identifiers набор идентификаторов заказа: вид и значение
		 * @param result      строка, в которую помещается полезная нагрузка
		 * @return            причина отказа либо error_t::NONE
		 *
		 * \~english
		 * @brief Function of assembling the payload of the order creation
		 *
		 * @details The payload of the newOrder request according to the section 7.4 of RFC 8555.
		 *
		 * @param identifiers the set of the identifiers of the order: kind and value
		 * @param result      the string the payload is put into
		 * @return            the reason of the failure or error_t::NONE
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ error_t newOrder(const vector <pair <identifier_t, string>> & identifiers, string & result) noexcept;
		/**
		 * \~russian
		 * @brief Функция сборки полезной нагрузки заведения учётной записи
		 *
		 * @details Полезная нагрузка запроса newAccount по разделу 7.3 RFC 8555.
		 *
		 * @param contacts             набор адресов связи («mailto:…»), вправе быть пустым
		 * @param termsOfServiceAgreed признак согласия с условиями службы
		 * @param onlyReturnExisting   признак запроса лишь существующей записи
		 * @param result               строка, в которую помещается полезная нагрузка
		 *
		 * \~english
		 * @brief Function of assembling the payload of the account creation
		 *
		 * @details The payload of the newAccount request according to the section 7.3 of RFC 8555.
		 *
		 * @param contacts             the set of the contact addresses («mailto:…»), may be empty
		 * @param termsOfServiceAgreed the flag of the agreement with the terms of the service
		 * @param onlyReturnExisting   the flag of the request of an existing account alone
		 * @param result               the string the payload is put into
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ void newAccount(const vector <string> & contacts, const bool termsOfServiceAgreed, const bool onlyReturnExisting, string & result) noexcept;
		/**
		 * \~russian
		 * @brief Функция сборки запроса ACME
		 *
		 * @details Запрос собирается по разделу 6.2 RFC 8555: заголовок JWS несёт
		 *          члены alg, nonce, url и kid либо jwk (у запросов newAccount и
		 *          revokeCert ключом учётной записи), полезная нагрузка и подпись
		 *          кодируются в base64url. Пустая полезная нагрузка записывается
		 *          пустой строкой, как велит раздел 6.3.
		 *
		 * @param url     адрес ресурса запроса
		 * @param nonce   метка новизны из ответа службы
		 * @param kid     адрес учётной записи, пустой при записи ключа JWK
		 * @param key     сведения об открытом ключе учётной записи для записи JWK
		 * @param payload полезная нагрузка запроса, пустая у запроса POST-as-GET
		 * @param signer  подготовленный секретный ключ учётной записи
		 * @param result  строка, в которую помещается тело запроса application/jose+json
		 * @return        причина отказа либо error_t::NONE
		 *
		 * \~english
		 * @brief Function of assembling an ACME request
		 *
		 * @details The request is assembled according to the section 6.2 of RFC 8555:
		 *          the JWS header carries the members alg, nonce, url and either kid or
		 *          jwk (at the requests newAccount and revokeCert by the account key),
		 *          the payload and the signature are encoded into base64url. An empty
		 *          payload is written by an empty string, as the section 6.3 orders.
		 *
		 * @param url     the address of the resource of the request
		 * @param nonce   the nonce from the answer of the service
		 * @param kid     the address of the account, empty at a record of the JWK key
		 * @param key     the info of the public key of the account for the JWK record
		 * @param payload the payload of the request, empty at a POST-as-GET request
		 * @param signer  the prepared secret key of the account
		 * @param result  the string the application/jose+json request body is put into
		 * @return        the reason of the failure or error_t::NONE
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ error_t request(const string & url, const string & nonce, const string & kid, const keys::key_t & key, const view_t & payload, const keys::signer_t & signer, string & result) noexcept;
	};
};
