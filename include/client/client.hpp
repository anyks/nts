/**
 * @file client.hpp
 * @date 2026-08-30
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
 * @brief Заголовочный файл фасада связи клиента протокола TLS 1.3
 *
 * \~english
 * @brief Header file of the facade of a connection of the client of the TLS 1.3 protocol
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
#include <memory>
#include <cstdint>
#include <cstddef>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "sys/global.hpp"
#include "ocsp/ocsp.hpp"
#include "trust/trust.hpp"
#include "context/context.hpp"
#include "fingerprint/fingerprint.hpp"
#include "datagram/datagram.hpp"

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
	 * @brief Пространство имён внутренних модулей библиотеки
	 *
	 * \~english
	 * @brief Namespace of the internal modules of the library
	 *
	 * \~
	 */
	namespace internal {
		/**
		 * \~russian
		 * @brief Ведение связи протокола TLS 1.3
		 *
		 * @note Устройство ведения связи наружному договору библиотеки не принадлежит:
		 *       здесь оно лишь объявлено, а лежит во внутренних модулях
		 *
		 * \~english
		 * @brief Leading of a connection of the TLS 1.3 protocol
		 *
		 * @note The structure of the leading of a connection does not belong to the outward contract
		 *       of the library: here it is only declared, and it lies in the internal modules
		 *
		 * \~
		 */
		class Engine;
	};

	/**
	 * \~russian
	 * @brief Пространство имён фасада связи клиента
	 *
	 * \~english
	 * @brief Namespace of the facade of a connection of the client
	 *
	 * \~
	 */
	namespace client {
		/**
		 * \~russian
		 * @brief Связь протокола TLS 1.3 со стороны клиента
		 *
		 * @details Ввода и вывода связь не ведёт вовсе: принятые байты подаются ей вызовом
		 *          push, а отправляемые она складывает в накопитель, откуда их забирают
		 *          вызовами output и consume. Сеть, файл или память - дело того, кто связь ведёт.
		 *
		 * @note Настройки устанавливаются до заведения связи вызовом start: за ним они уже
		 *       не действуют
		 *
		 * \~english
		 * @brief Connection of the TLS 1.3 protocol from the side of the client
		 *
		 * @details The connection does not lead the input and the output at all: the received bytes are
		 *          given to it by a call of push, and it puts the sent ones into an accumulator they are
		 *          taken from by the calls of output and consume. A network, a file or a memory is the
		 *          business of the one who leads the connection.
		 *
		 * @note The settings are set before the establishment of the connection by a call of start: after
		 *       it they do not take effect any more
		 *
		 * \~
		 */
		typedef class __NTS_SHARED_EXPORT__ Context {
			private:
				// Объект ведения связи протокола
				unique_ptr <internal::Engine> _engine;
			public:
				/**
				 * \~russian
				 * @brief Метод получения состояния связи
				 *
				 * @return состояние связи
				 *
				 * \~english
				 * @brief Method of getting the state of the connection
				 *
				 * @return the state of the connection
				 *
				 * \~
				 */
				context::state_t state() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения отказа, которым связь оборвана
				 *
				 * @return отказ, которым связь оборвана
				 *
				 * @note Здесь лишь отказы самой связи: обрыв рукопожатия либо приёма. Отказ
				 *       заведения `start()` (например MEMORY при нехватке памяти под настройки)
				 *       выводится возвратом `start()`, а `error()` при этом отвечает NONE и
				 *       `state()` остаётся NONE - судить о заведении по возврату `start()`
				 *
				 * \~english
				 * @brief Method of getting the failure the connection is torn by
				 *
				 * @return the failure the connection is torn by
				 *
				 * @note Only the failures of the connection itself are here: the abort of the handshake or of
				 *       the reception. The failure of the start `start()` (for example MEMORY at the lack of
				 *       memory for the settings) is given by the return of `start()`, while `error()` answers
				 *       NONE and `state()` stays NONE - judge the start by the return of `start()`
				 *
				 * \~
				 */
				context::error_t error() const noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки установленности связи
				 *
				 * @return признак того, что рукопожатие пройдено обеими сторонами
				 *
				 * \~english
				 * @brief Method of checking the establishment of the connection
				 *
				 * @return the flag of the handshake being passed by both sides
				 *
				 * \~
				 */
				bool established() const noexcept;
				/**
				 * \~russian
				 * @brief Метод отправки запроса сердцебиения (RFC 6520)
				 *
				 * @param payload нагрузка запроса: ответ собеседника обязан вернуть её слово в слово
				 *
				 * @details Запрос идёт лишь по установленной связи издания TLS 1.2 либо DTLS 1.2, при
				 *          предложенном расширении heartbeat (0x000F, из профиля отпечатка) и дозволении
				 *          собеседника peer_allowed_to_send, по одному до ответа (раздел 4 RFC 6520). Сообщение
				 *          несёт вид, длину нагрузки, нагрузку и шестнадцать случайных байтов заполнения.
				 *          Ответ с ожидаемой нагрузкой считается в `pulses()`, иной роняется молча
				 *
				 * @return  отказ отправки: STATE вне установленной связи либо при запросе в пути, SETTINGS без
				 *          расширения либо дозволения, LIMIT при нагрузке шире записи
				 *
				 * \~english
				 * @brief Method of sending a heartbeat request (RFC 6520)
				 *
				 * @param payload the payload of the request: the response of the peer must return it word for word
				 *
				 * @details The request goes only over an established connection of the edition TLS 1.2 or DTLS 1.2,
				 *          with the heartbeat extension offered (0x000F, from a fingerprint profile) and the
				 *          peer_allowed_to_send permission of the peer, one at a time until a response (the section 4
				 *          of RFC 6520). The message carries the type, the length of the payload, the payload and
				 *          sixteen random bytes of padding. A response with the expected payload is counted in
				 *          `pulses()`, another one is dropped silently
				 *
				 * @return  the failure of the sending: STATE outside an established connection or with a request in
				 *          flight, SETTINGS without the extension or the permission, LIMIT at a payload wider than a record
				 *
				 * \~
				 */
				context::error_t heartbeat(const view_t & payload) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения количества принятых ответов на свои запросы сердцебиения
				 *
				 * @return количество ответов с ожидаемой нагрузкой
				 *
				 * \~english
				 * @brief Method of getting the number of the received responses to one's own heartbeat requests
				 *
				 * @return the number of the responses with the expected payload
				 *
				 * \~
				 */
				size_t pulses() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения предела длины открытого содержимого отправляемой записи
				 *
				 * @details Предел, объявленный собеседником расширением record_size_limit (RFC 8449)
				 *          либо max_fragment_length (раздел 4 RFC 6066); без договора - предел
				 *          протокола RECORD_PLAINTEXT. Учитывается нарезкой всякой записи связи
				 *
				 * @return  предел в байтах
				 *
				 * \~english
				 * @brief Method of getting the limit of the length of the plaintext content of a record being sent
				 *
				 * @details The limit declared by the peer with the record_size_limit (RFC 8449) or
				 *          max_fragment_length (the section 4 of RFC 6066) extension; without an agreement,
				 *          the protocol limit RECORD_PLAINTEXT. Respected by the splitting of every record
				 *
				 * @return  the limit in bytes
				 *
				 * \~
				 */
				size_t ceiling() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения предела длины открытого содержимого принимаемой записи
				 *
				 * @details Свой предел, объявленный и подтверждённый собеседником; без договора -
				 *          предел протокола RECORD_PLAINTEXT. Запись длиннее отвергается извещением
				 *          record_overflow
				 *
				 * @return  предел в байтах
				 *
				 * \~english
				 * @brief Method of getting the limit of the length of the plaintext content of a record being received
				 *
				 * @details The own limit declared and confirmed by the peer; without an agreement, the
				 *          protocol limit RECORD_PLAINTEXT. A longer record is rejected with the
				 *          record_overflow alert
				 *
				 * @return  the limit in bytes
				 *
				 * \~
				 */
				size_t threshold() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения извещения, которым связь оборвана
				 *
				 * @return извещение, которым связь оборвана
				 *
				 * @note Извещение выводится и своё, и принятое от собеседника: связь рвёт та
				 *       сторона, которая отказ заметила первой
				 *
				 * \~english
				 * @brief Method of getting the alert the connection is torn by
				 *
				 * @return the alert the connection is torn by
				 *
				 * @note Both one's own alert and the one received from the interlocutor are output: the
				 *       connection is torn by the side which noticed the failure first
				 *
				 * \~
				 */
				const alert::alert_t & alert() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения набора шифрования связи
				 *
				 * @return согласованный сторонами набор шифрования
				 *
				 * \~english
				 * @brief Method of getting the cipher suite of the connection
				 *
				 * @return the cipher suite agreed upon by the sides
				 *
				 * \~
				 */
				protect::suite_t suite() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения группы обмена ключами связи
				 *
				 * @return согласованная сторонами группа обмена ключами
				 *
				 * @note До установления связи и у возобновления по билету без обмена ключами - NONE;
				 *       у гибрида X25519MLKEM768 отдаётся именно он - так потребитель считает,
				 *       сколько связей сложилось постквантовым обменом
				 *
				 * \~english
				 * @brief Method of getting the key exchange group of the connection
				 *
				 * @return the key exchange group agreed upon by the sides
				 *
				 * @note Before the establishment of the connection and at a resumption by a ticket without a key
				 *       exchange - NONE; at the X25519MLKEM768 hybrid it is the one given - so the
				 *       consumer counts how many connections were made by the post-quantum exchange
				 *
				 * \~
				 */
				extension::group_t group() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения цепочки сертификатов собеседника
				 *
				 * @return цепочка сертификатов, предъявленная собеседником
				 *
				 * @details Связь сличает подпись владения ключом с ключом первого сертификата
				 *          цепочки: этим рукопожатие и привязано к предъявившей его стороне
				 *
				 * @note Доверие к издателю цепочки связь не проверяет: запас доверенных
				 *       сертификатов принадлежит тому, кто связь ведёт, и решение это его
				 *
				 * \~english
				 * @brief Method of getting the chain of the certificates of the interlocutor
				 *
				 * @return the chain of the certificates presented by the interlocutor
				 *
				 * @details The connection compares the signature of the possession of the key against the
				 *          key of the first certificate of the chain: by this the handshake is tied to the
				 *          side which presented it
				 *
				 * @note The connection does not check the trust to the issuer of the chain: the store of the
				 *       trusted certificates belongs to the one who leads the connection, and this decision
				 *       is theirs
				 *
				 * \~
				 */
				const vector <vector <uint8_t>> & peer() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения алгоритма сжатия цепочки сертификатов направления
				 *
				 * @param direction направление связи относительно своей стороны
				 * @return          опознаватель алгоритма по реестру RFC 8879, ноль у несжатой цепочки
				 *
				 * @details Чтение отвечает цепочке собеседника: ноль означает, что она пришла обычным
				 *          сообщением Certificate. Запись отвечает своей цепочке: ноль означает, что
				 *          общего алгоритма не нашлось либо сжатие у потребителя отказало
				 *
				 * \~english
				 * @brief Method of getting the algorithm of the compression of the chain of the certificates of a direction
				 *
				 * @param direction the direction of the connection relative to one's own side
				 * @return          the identifier of the algorithm by the registry of RFC 8879, zero at an uncompressed chain
				 *
				 * @details The reading answers to the chain of the interlocutor: zero means that it came by the
				 *          ordinary Certificate message. The writing answers to one's own chain: zero means that
				 *          no common algorithm was found or the compression at the consumer has refused
				 *
				 * \~
				 */
				uint16_t compression(const context::direction_t direction) const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения прикладного протокола связи
				 *
				 * @return прикладной протокол, выбранный сторонами связи
				 *
				 * @details Раздел 3.2 RFC 7301: протокол выбирается сервером из предложенного
				 *          клиентом, и объявляется он под защитой рукопожатия
				 *
				 * @note Пустое название значит, что протокол сторонами не выбирался вовсе:
				 *       предлагать его связи никто не поручал
				 *
				 * \~english
				 * @brief Method of getting the application protocol of the connection
				 *
				 * @return the application protocol chosen by the sides of the connection
				 *
				 * @details The section 3.2 of RFC 7301: the protocol is chosen by the server out of the one
				 *          offered by the client, and it is declared under the protection of the handshake
				 *
				 * @note An empty name means that the protocol was not chosen by the sides at all: nobody
				 *       instructed the connection to offer it
				 *
				 * \~
				 */
				const string & protocol() const noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки согласования прикладных настроек ALPS
				 *
				 * @return признак того, что прикладные настройки сторонами согласованы
				 *
				 * @details Черновик draft-vvv-tls-alps: настройки согласованы, когда обе стороны
				 *          объявили их для выбранного прикладного протокола одной точкой кода;
				 *          при принятых упреждающих данных состояние унаследовано от билета
				 *
				 * \~english
				 * @brief Method of checking the negotiation of the application settings ALPS
				 *
				 * @return the flag of the application settings having been negotiated by the sides
				 *
				 * @details The draft-vvv-tls-alps: the settings are negotiated when both sides have declared
				 *          them for the chosen application protocol by one code point; with the accepted
				 *          early data the state is inherited from the ticket
				 *
				 * \~
				 */
				bool settled() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения прикладных настроек собеседника
				 *
				 * @return прикладные настройки собеседника как есть
				 *
				 * @note Пустые настройки означают либо пустые настройки собеседника, либо их
				 *       отсутствие - различать их велит settled()
				 *
				 * \~english
				 * @brief Method of getting the application settings of the peer
				 *
				 * @return the application settings of the peer as they are
				 *
				 * @note Empty settings mean either the empty settings of the peer or their absence -
				 *       settled() tells them apart
				 *
				 * \~
				 */
				const vector <uint8_t> & settings() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения точки кода расширения прикладных настроек ALPS
				 *
				 * @return вид расширения, которым ведётся связь: SETTINGS либо SETTINGS_OLD
				 *
				 * \~english
				 * @brief Method of getting the code point of the extension of the application settings ALPS
				 *
				 * @return the type of the extension by which the connection goes: SETTINGS or SETTINGS_OLD
				 *
				 * \~
				 */
				extension::type_t codepoint() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения билетов возобновления связи
				 *
				 * @return билеты возобновления связи, принятые от сервера
				 *
				 * @note Билет и ключ к нему хранит тот, кто связь ведёт: связь их лишь выдаёт,
				 *       а держать их между связями ей негде
				 *
				 * \~english
				 * @brief Method of getting the tickets of the resumption of the connection
				 *
				 * @return the tickets of the resumption of the connection received from the server
				 *
				 * @note The ticket and the key to it are kept by the one who leads the connection: the connection
				 *       only outputs them, and it has nowhere to keep them between the connections
				 *
				 * \~
				 */
				const vector <context::ticket_t> & tickets() const noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки возобновления связи билетом
				 *
				 * @return признак того, что связь возобновлена заранее разделённым ключом
				 *
				 * @note При возобновлении цепочки сертификатов не бывает вовсе: подлинность
				 *       сторон подтверждена билетом, а не сертификатом
				 *
				 * \~english
				 * @brief Method of checking the resumption of the connection by a ticket
				 *
				 * @return the flag of the connection being resumed by a pre-shared key
				 *
				 * @note At a resumption there is no chain of the certificates at all: the authenticity of the
				 *       sides is confirmed by the ticket and not by a certificate
				 *
				 * \~
				 */
				bool shared() const noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод установки предлагаемых наборов шифрования
				 *
				 * @param suites устанавливаемые наборы шифрования
				 *
				 * @note Наборы перечисляются от предпочтительного к запасному
				 * @note Пустой список установку пропускает, сохраняя набор, установленный прежде
				 * @note Умолчание - классика без ГОСТ; наборы ГОСТ («Кузнечик» и «Магма» в MGM)
				 *       объявляет сам потребитель: как поддержку, дописав их к перечню из
				 *       получателя suites(), либо как единственный вариант, заменив перечень целиком
				 *
				 * \~english
				 * @brief Method of setting the offered cipher suites
				 *
				 * @param suites the cipher suites being set
				 *
				 * @note The suites are listed from the preferable one to the spare one
				 * @note An empty list skips the setting, keeping the set having been set before
				 * @note The default is the classic without GOST; the GOST suites (Kuznyechik and Magma in MGM)
				 *       are declared by the consumer itself: as a support, appending them to the list from the
				 *       getter suites(), or as the only option, replacing the list wholly
				 *
				 * \~
				 */
				void suites(const vector <protect::suite_t> & suites) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки журнала секретов связи
				 *
				 * @param keylog журнал секретов: вызов и контекст потребителя
				 *
				 * @details NSS Key Log Format: записи CLIENT_RANDOM (TLS 1.2),
				 *          CLIENT_HANDSHAKE_TRAFFIC_SECRET, SERVER_HANDSHAKE_TRAFFIC_SECRET,
				 *          CLIENT_TRAFFIC_SECRET_0, SERVER_TRAFFIC_SECRET_0 (TLS 1.3)
				 *          для Wireshark
				 *
				 * \~english
				 * @brief Method of setting the connection secrets log
				 *
				 * @param keylog the secrets log: the call and the context of the consumer
				 *
				 * @details NSS Key Log Format: records CLIENT_RANDOM (TLS 1.2),
				 *          CLIENT_HANDSHAKE_TRAFFIC_SECRET, SERVER_HANDSHAKE_TRAFFIC_SECRET,
				 *          CLIENT_TRAFFIC_SECRET_0, SERVER_TRAFFIC_SECRET_0 (TLS 1.3)
				 *          for Wireshark
				 *
				 * \~
				 */
				void keylog(const context::keylog_t & keylog) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки закреплённого сырого открытого ключа сервера
				 *
				 * @param pinned закреплённый ключ SPKI DER; пустой - проверка X.509
				 *
				 * @details RFC 7250: при заданном ключе связь предлагает RawPublicKey,
				 *          а принятый ключ сверяется с закреплённым побайтно. Для DTLS,
				 *          IoT и служб без X.509
				 *
				 * \~english
				 * @brief Method of setting the pinned raw public key of the server
				 *
				 * @param pinned the pinned SPKI DER key; empty - X.509 verification
				 *
				 * @details RFC 7250: when the key is set, the connection offers RawPublicKey,
				 *          and the received key is compared with the pinned one byte by byte.
				 *          For DTLS, IoT and services without X.509
				 *
				 * \~
				 */
				void pinned(const view_t & pinned) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения согласованного вида сертификата сервера
				 *
				 * @return вид сертификата: X.509 либо RawPublicKey
				 *
				 * \~english
				 * @brief Method of getting the negotiated certificate type of the server
				 *
				 * @return the certificate type: X.509 or RawPublicKey
				 *
				 * \~
				 */
				extension::cert_t certtype() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения предлагаемых наборов шифрования
				 *
				 * @return перечень наборов шифрования: назначенный потребителем либо умолчание
				 *
				 * @note Умолчание - классика: AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM и
				 *       наборы издания 1.2; наборов ГОСТ в нём нет, их потребитель объявляет
				 *       сам вызовом suites(), дописав к этому перечню либо заменив его целиком
				 *
				 * \~english
				 * @brief Method of getting the offered cipher suites
				 *
				 * @return the list of the cipher suites: the one set by the consumer or the default
				 *
				 * @note The default is the classic: AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM and the suites
				 *       of the 1.2 edition; there are no GOST suites in it, the consumer declares them by the
				 *       call of suites(), appending to this list or replacing it wholly
				 *
				 * \~
				 */
				const vector <protect::suite_t> & suites() const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки пределов издания протокола
				 *
				 * @param lowest  наименьшее дозволенное издание: 0x0303 (издание 1.2) либо 0x0304 (издание 1.3)
				 * @param highest наибольшее дозволенное издание: 0x0303 либо 0x0304
				 * @return        отказ установки: SETTINGS у издания ниже TLS 1.2 либо перевёрнутых
				 *                пределов, STATE у уже заведённой связи
				 *
				 * @details Раздел 4.2.1 RFC 8446 и приложение D RFC 8446: клиент объявляет издания
				 *          расширением supported_versions, сервер выбирает высшее общее; чужая
				 *          сторона без расширения ведёт связь изданием заголовка приветствия -
				 *          TLS 1.2. Умолчание - от 1.2 до 1.3; режим «только 1.3» - оба предела
				 *          0x0304; ниже 1.2 связь не опускается никогда
				 *
				 * @note Издания задаются и отдаются кодами TLS 0x0303/0x0304 на любом переносе; на
				 *       проводе DTLS они ложатся как 0xFEFD/0xFEFC. Поверх дейтаграмм 0x0303 отвечает
				 *       DTLS 1.2 (RFC 6347), 0x0304 - DTLS 1.3 (RFC 9147); под QUIC связь знает одно
				 *       издание 1.3. Коды провода DTLS на входе НЕ принимаются: versions(0xFEFD, 0xFEFD)
				 *       отвечает SETTINGS - издание DTLS 1.2 закрепляется как versions(0x0303, 0x0303)
				 *       . Когда предлагается одно лишь издание 1.2 (оба предела 0x0303), приветствие клиента
				 *       идёт без расширения supported_versions, как у openssl: издание сервер берёт из
				 *       заголовка приветствия (раздел 4.2.1 RFC 8446); с изданием 1.3 либо DTLS 1.0 в
				 *       перечне расширение кладётся
				 *
				 * \~english
				 * @brief Method of setting the limits of the edition of the protocol
				 *
				 * @param lowest  the lowest allowed edition: 0x0303 (TLS 1.2) or 0x0304 (TLS 1.3)
				 * @param highest the highest allowed edition: 0x0303 or 0x0304
				 * @return        the failure of the setting: SETTINGS at an edition below TLS 1.2 or at inverted
				 *                limits, STATE at an already established connection
				 *
				 * @details The section 4.2.1 of RFC 8446 and the appendix D of RFC 8446: the client announces the
				 *          editions by the supported_versions extension, the server chooses the highest common one;
				 *          a foreign side without the extension conducts the connection by the edition of the header
				 *          of the greeting - TLS 1.2. The default is from 1.2 to 1.3; the «1.3 only» mode - both
				 *          limits 0x0304; the connection never goes below 1.2
				 *
				 * @note The editions are set and returned by the TLS codes 0x0303/0x0304 on any transport; on the
				 *       DTLS wire they are laid as 0xFEFD/0xFEFC. Over datagrams 0x0303 stands for DTLS 1.2
				 *       (RFC 6347), 0x0304 - for DTLS 1.3 (RFC 9147); under QUIC the connection knows the 1.3
				 *       edition alone. The DTLS wire codes are NOT accepted as input: versions(0xFEFD, 0xFEFD)
				 *       answers SETTINGS - the DTLS 1.2 edition is pinned as versions(0x0303, 0x0303)
				 *       . When the 1.2 edition alone is offered (both limits 0x0303), the greeting of the client
				 *       goes without the supported_versions extension, like at openssl: the server takes the
				 *       edition from the header of the greeting (the section 4.2.1 of RFC 8446); with the 1.3
				 *       or the DTLS 1.0 edition in the list the extension is put
				 *
				 * \~
				 */
				context::error_t versions(const uint16_t lowest, const uint16_t highest) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки обязательности расширенного главного секрета издания 1.2
				 *
				 * @param mandatory отвергается ли собеседник без расширения RFC 7627
				 *
				 * @details Решение 16 движка: расширение extended_master_secret предлагается и
				 *          подтверждается всегда; умолчанием, как у openssl и BoringSSL, собеседник без
				 *          него ведёт связь обычным главным секретом (раздел 8.1 RFC 5246) - иначе издание
				 *          1.2 не сходилось бы со стеками без RFC 7627 (LibreSSL). Обязательность закрывает
				 *          тройное рукопожатие: собеседник без расширения отвергается handshake_failure
				 *
				 * @note Значимо лишь изданию 1.2; у издания 1.3 главный секрет расширен по устройству
				 *
				 * \~english
				 * @brief Method of setting the obligation of the extended master secret of the 1.2 edition
				 *
				 * @param mandatory whether a peer without the RFC 7627 extension is rejected
				 *
				 * @details Decision 16 of the engine: the extended_master_secret extension is always offered and
				 *          confirmed; by default, like at openssl and BoringSSL, a peer without it conducts the
				 *          connection by the ordinary master secret (the section 8.1 of RFC 5246) - otherwise the
				 *          1.2 edition would not converge with the stacks without RFC 7627 (LibreSSL). The obligation
				 *          closes the triple handshake: a peer without the extension is rejected by handshake_failure
				 *
				 * @note Matters only to the 1.2 edition; at the 1.3 edition the master secret is extended by design
				 *
				 * \~
				 */
				void master(const bool mandatory) noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки обязательности расширенного главного секрета издания 1.2
				 *
				 * @return признак того, что собеседник без расширения RFC 7627 отвергается
				 *
				 * \~english
				 * @brief Method of checking the obligation of the extended master secret of the 1.2 edition
				 *
				 * @return the sign that a peer without the RFC 7627 extension is rejected
				 *
				 * \~
				 */
				bool master() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения наименьшего дозволенного издания протокола
				 *
				 * @return наименьшее дозволенное издание протокола
				 *
				 * \~english
				 * @brief Method of getting the lowest allowed edition of the protocol
				 *
				 * @return the lowest allowed edition of the protocol
				 *
				 * \~
				 */
				uint16_t lowest() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения наибольшего дозволенного издания протокола
				 *
				 * @return наибольшее дозволенное издание протокола
				 *
				 * \~english
				 * @brief Method of getting the highest allowed edition of the protocol
				 *
				 * @return the highest allowed edition of the protocol
				 *
				 * \~
				 */
				uint16_t highest() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения издания протокола, согласованного сторонами
				 *
				 * @return 0x0304 у издания 1.3, 0x0303 у издания 1.2, ноль до согласования
				 *
				 * @note Издания задаются и отдаются кодами TLS 0x0303/0x0304 на любом переносе; на
				 *       проводе DTLS они ложатся как 0xFEFD/0xFEFC. Проводное издание наружу не
				 *       показывается: 0x0303 поверх дейтаграмм означает DTLS 1.2, 0x0304 - DTLS 1.3
				 *
				 * \~english
				 * @brief Method of getting the edition of the protocol agreed by the sides
				 *
				 * @return 0x0304 at the 1.3 edition, 0x0303 at the 1.2 edition, a zero before the agreement
				 *
				 * @note The editions are set and returned by the TLS codes 0x0303/0x0304 on any transport; on the
				 *       DTLS wire they are laid as 0xFEFD/0xFEFC. The wire edition is not shown outside: 0x0303
				 *       over datagrams means DTLS 1.2, 0x0304 - DTLS 1.3
				 *
				 * \~
				 */
				uint16_t version() const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки предлагаемых кривых обмена ключами
				 *
				 * @param groups устанавливаемые кривые обмена ключами
				 *
				 * @note Кривые перечисляются от предпочтительной к запасной
				 * @note Пустой список установку пропускает, сохраняя набор, установленный прежде
				 * @note Умолчание - классика без ГОСТ; кривые ГОСТ (GC256A…GC512C) объявляет сам
				 *       потребитель: как поддержку, дописав их к перечню из получателя groups(),
				 *       либо как единственный вариант, заменив перечень целиком
				 *
				 * \~english
				 * @brief Method of setting the offered curves of the key exchange
				 *
				 * @param groups the curves of the key exchange being set
				 *
				 * @note The curves are listed from the preferable one to the spare one
				 * @note An empty list skips the setting, keeping the set having been set before
				 * @note The default is the classic without GOST; the GOST curves (GC256A…GC512C) are declared by
				 *       the consumer itself: as a support, appending them to the list from the getter groups(),
				 *       or as the only option, replacing the list wholly
				 *
				 * \~
				 */
				void groups(const vector <extension::group_t> & groups) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения предлагаемых кривых обмена ключами
				 *
				 * @return перечень кривых обмена ключами: назначенный потребителем либо умолчание
				 *
				 * @note Умолчание - порядок браузеров после предупреждения АНБ (Mozilla,
				 *       03.12.2026): X25519MLKEM768, secp384r1, X25519, secp256r1; кривых
				 *       ГОСТ в нём нет, их потребитель объявляет сам вызовом groups(),
				 *       дописав к этому перечню либо заменив его целиком
				 *
				 * \~english
				 * @brief Method of getting the offered curves of the key exchange
				 *
				 * @return the list of the curves of the key exchange: the one set by the consumer or the default
				 *
				 * @note The default is the order of the browsers after the NSA warning (Mozilla,
				 *       03.12.2026): X25519MLKEM768, secp384r1, X25519, secp256r1; there are no
				 *       GOST curves in it, the consumer declares them by the call of groups(),
				 *       appending to this list or replacing it wholly
				 *
				 * \~
				 */
				const vector <extension::group_t> & groups() const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки групп обмена, по которым приветствием шлются доли ключа
				 *
				 * @param shares устанавливаемые группы долей ключа
				 *
				 * @details Раздел 4.2.8 RFC 8446: поддержка групп объявляется одним перечнем, а
				 *          доли ключа шлются по другому, обычно по одной группе. Всякая группа
				 *          доли обязана входить в перечень поддерживаемых
				 *
				 * @note Пустой перечень возвращает умолчание: доля по первой из поддерживаемых и
				 *       по первой группе каждого ещё не представленного рода - кривые ГОСТ, гибриды
				 *       с ML-KEM, классические кривые; группы конечного поля долю получают лишь
				 *       первыми. Так у умолчаний доли идут по X25519MLKEM768 и X25519, как шлют
				 *       браузеры, и сервер без ML-KEM берёт долю кривой без просьбы о повторе, а у
				 *       связи с объявленным ГОСТ доля ГОСТ есть всегда
				 *
				 * @note Под группу, связи неведомую, доля шлётся произвольной (RFC 8701)
				 *
				 * \~english
				 * @brief Method of setting the groups of the exchange the key shares are sent by the greeting for
				 *
				 * @param shares the groups of the key shares being set
				 *
				 * @details The section 4.2.8 of RFC 8446: the support of the groups is declared by one list,
				 *          while the key shares are sent by another one, usually by a single group. Every
				 *          group of a share is obliged to enter the list of the supported ones
				 *
				 * @note An empty list returns the default: a share by the first of the supported groups and by
				 *       the first group of every kind not yet represented - the GOST curves, the hybrids with
				 *       ML-KEM, the classic curves; the finite field groups get a share only being the first. So
				 *       at the defaults the shares go by X25519MLKEM768 and X25519, as the browsers send, and a
				 *       server without ML-KEM takes the share of the curve without a request of a retry, while a
				 *       connection with the declared GOST always has a GOST share
				 *
				 * @note For a group unknown to the connection the share is sent arbitrary (RFC 8701)
				 *
				 * \~
				 */
				void shares(const vector <extension::group_t> & shares) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения групп обмена, по которым приветствием шлются доли ключа
				 *
				 * @return перечень групп долей ключа, назначенный потребителем; пустой при умолчании
				 *
				 * @note При умолчании доли идут по первой из поддерживаемых групп и по первой группе
				 *       каждого ещё не представленного рода: кривые ГОСТ, гибриды с ML-KEM,
				 *       классические кривые
				 *
				 * \~english
				 * @brief Method of getting the groups of the exchange the key shares are sent by the greeting for
				 *
				 * @return the list of the groups of the key shares set by the consumer; empty at the default
				 *
				 * @note At the default the shares go by the first of the supported groups and by the first group
				 *       of every kind not yet represented: the GOST curves, the hybrids with ML-KEM, the classic curves
				 *
				 * \~
				 */
				const vector <extension::group_t> & shares() const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки признаваемых схем подписи
				 *
				 * @param schemes устанавливаемые схемы подписи
				 *
				 * @note Схемы перечисляются от предпочтительной к запасной; перечень объявляется
				 *       собеседнику и им же выбирается схема своей подписи по своему ключу
				 *
				 * @note Пустой список установку пропускает, сохраняя набор, установленный прежде
				 * @note Умолчание - классика без ГОСТ; схемы ГОСТ (S256A…S512C) объявляет сам
				 *       потребитель: как поддержку, дописав их к перечню из получателя schemes(),
				 *       либо как единственный вариант, заменив перечень целиком. Подлинность ГОСТ
				 *       без объявленных обеими сторонами схем ГОСТ подписать ничего не сможет
				 *
				 * \~english
				 * @brief Method of setting the recognized signature schemes
				 *
				 * @param schemes the signature schemes being set
				 *
				 * @note The schemes are listed from the preferable one to the spare one; the list is declared
				 *       to the peer and by it the scheme of the own signature is chosen by the own key
				 *
				 * @note An empty list skips the setting, keeping the set having been set before
				 * @note The default is the classic without GOST; the GOST schemes (S256A…S512C) are declared by
				 *       the consumer itself: as a support, appending them to the list from the getter schemes(),
				 *       or as the only option, replacing the list wholly. A GOST credential without the GOST
				 *       schemes declared by both sides is unable to sign anything
				 *
				 * \~
				 */
				void schemes(const vector <extension::scheme_t> & schemes) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения признаваемых схем подписи
				 *
				 * @return перечень схем подписи: назначенный потребителем либо умолчание
				 *
				 * @note Умолчание - классика: ECDSA, RSA-PSS, Ed25519, RSA PKCS #1; схем ГОСТ в нём
				 *       нет, их потребитель объявляет сам вызовом schemes(), дописав к этому
				 *       перечню либо заменив его целиком. Подлинность ГОСТ без объявленных схем
				 *       ГОСТ подписать ничего не сможет
				 *
				 * \~english
				 * @brief Method of getting the recognized signature schemes
				 *
				 * @return the list of the signature schemes: the one set by the consumer or the default
				 *
				 * @note The default is the classic: ECDSA, RSA-PSS, Ed25519, RSA PKCS #1; there are no GOST
				 *       schemes in it, the consumer declares them by the call of schemes(), appending to this
				 *       list or replacing it wholly. A GOST credential without the declared GOST schemes is
				 *       unable to sign anything
				 *
				 * \~
				 */
				const vector <extension::scheme_t> & schemes() const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки алгоритмов сжатия цепочки сертификатов
				 *
				 * @param codecs    устанавливаемые алгоритмы в порядке предпочтения
				 * @param inflation предел длины цепочки после распаковки в байтах, ноль оставляет умолчание 65536
				 *
				 * @details RFC 8879: алгоритмы предоставляет потребитель, библиотека ни одного не
				 *          несёт. Клиент объявляет перечень приветствием и сжимает свою цепочку по
				 *          перечню запроса подлинности сервера.
				 *          Цепочка сжимается первым общим алгоритмом по порядку объявившей стороны;
				 *          неведомые значения собеседника пропускаются молча
				 *
				 * @note Пустой перечень выключает сжатие: расширение не объявляется, и рукопожатие
				 *       идёт байт в байт как без него
				 *
				 * @note Алгоритм без обоих вызовов либо с нулевым опознавателем заводить связь не
				 *       даёт: отказ настроек
				 *
				 * \~english
				 * @brief Method of setting the algorithms of the compression of the chain of the certificates
				 *
				 * @param codecs    the algorithms being set in the order of the preference
				 * @param inflation the limit of the length of the chain after the decompression in bytes, zero keeps the default of 65536
				 *
				 * @details RFC 8879: the algorithms are provided by the consumer, the library carries none.
				 *          The client announces the list by the greeting and compresses its own chain by
				 *          the list of the request of the authenticity of the server.
				 *          The chain is compressed by the first common algorithm in the order of the announcing
				 *          side; the values of the peer unknown to the connection are skipped silently
				 *
				 * @note An empty list switches the compression off: the extension is not announced, and the
				 *       handshake goes byte for byte as without it
				 *
				 * @note An algorithm without both calls or with a zero identifier does not let the connection
				 *       be established: the failure of the settings
				 *
				 * \~
				 */
				void codecs(const vector <context::codec_t> & codecs, const size_t inflation) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки запроса состояния сертификата собеседника
				 *
				 * @param request запрашивается ли состояние сертификата собеседника
				 *
				 * @details Раздел 4.4.2.1 RFC 8446 и раздел 8 RFC 6066: запрос идёт расширением
				 *          status_request (0x0005) приветствия клиента; ответ приходит расширением записи
				 *          цепочки сертификатов собеседника и доступен вызовом status()
				 *
				 * @note Отсутствие ответа при запросе отказом не считается: собеседник вправе
				 *       не отвечать, а потребитель узнаёт об этом пустым ответом
				 *
				 * @note Запрос самодостаточен: расширение уходит и без иных настроек связи,
				 *       а полученный ответ сам по себе связь не судит - проверка включается
				 *       только явно вызовом verification(), иначе ответ лишь отдаётся наружу
				 *
				 * \~english
				 * @brief Method of setting the request of the certificate status of the peer
				 *
				 * @param request whether the certificate status of the peer is requested
				 *
				 * @details The section 4.4.2.1 of RFC 8446 and the section 8 of RFC 6066: the request goes as the
				 *          extension status_request (0x0005) of the client hello; the response comes as an extension of the
				 *          entry of the certificate chain of the peer and is available by the call of status()
				 *
				 * @note The absence of a response upon the request is not considered a failure: the peer is entitled
				 *       not to respond, and the consumer learns about it by an empty response
				 *
				 * @note The request is self-sufficient: the extension goes without any other settings of the connection,
				 *       and a received response does not judge the connection by itself - the check is enabled only
				 *       explicitly by the call of verification(), otherwise the response is merely given outside
				 *
				 * \~
				 */
				void status(const bool request) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки запроса меток времени сертификата собеседника
				 *
				 * @param request запрашиваются ли метки времени подписанного сертификата
				 *
				 * @details Раздел 3.3 RFC 6962 и раздел 4.4.2.1 RFC 8446: запрос идёт пустым
				 *          расширением signed_certificate_timestamp (0x0012) приветствия клиента;
				 *          ответ изданием 1.3 приходит расширением записи листа цепочки, изданием
				 *          1.2 - расширением приветствия сервера, и доступен вызовом timestamps()
				 *
				 * @note Отсутствие ответа отказом не считается; перечень связь не толкует - ни
				 *       журналы, ни подписи меток; профиль отпечатка с этим расширением включает
				 *       запрос сам
				 *
				 * \~english
				 * @brief Method of setting the request of the certificate timestamps of the peer
				 *
				 * @param request whether the signed certificate timestamps are requested
				 *
				 * @details The section 3.3 of RFC 6962 and the section 4.4.2.1 of RFC 8446: the request goes as the
				 *          empty extension signed_certificate_timestamp (0x0012) of the client hello; the response
				 *          comes in the 1.3 edition as an extension of the leaf entry of the chain, in the 1.2
				 *          edition as an extension of the server hello, and is available by the call of timestamps()
				 *
				 * @note The absence of a response is not considered a failure; the connection does not interpret
				 *       the list - neither the logs nor the signatures of the timestamps; a fingerprint profile
				 *       with this extension enables the request itself
				 *
				 * \~
				 */
				void timestamps(const bool request) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки выработки следующего протокола NPN
				 *
				 * @param negotiation предлагается ли выработка NPN
				 *
				 * @details Черновик draft-agl-tls-nextprotoneg: расширение 0x3374 идёт пустым в
				 *          приветствии клиента изданию 1.2 потоком; сервер объявляет свои протоколы,
				 *          клиент выбирает первый из своих protocols(), объявленный сервером (без общего -
				 *          первый свой), и шлёт NextProtocol за сменой набора; итог в protocol()
				 *
				 * @note NPN и ALPN вместе не бывает: при выбранном ALPN расширение сервера обрывает
				 *       связь illegal_parameter; изданием 1.3 и поверх дейтаграмм выработка не идёт;
				 *       профиль отпечатка с 0x3374 предлагает расширение сам
				 *
				 * \~english
				 * @brief Method of setting the next protocol negotiation NPN
				 *
				 * @param negotiation whether the NPN negotiation is offered
				 *
				 * @details The draft-agl-tls-nextprotoneg: the extension 0x3374 goes empty in the client hello of
				 *          the 1.2 edition over a stream; the server declares its protocols, the client chooses the
				 *          first of its protocols() declared by the server (without a common one - the first own)
				 *          and sends NextProtocol after the change of the cipher; the result is in protocol()
				 *
				 * @note NPN and ALPN never go together: with the chosen ALPN the extension of the server aborts
				 *       the connection by illegal_parameter; in the 1.3 edition and over datagrams the
				 *       negotiation does not go; a fingerprint profile with 0x3374 offers the extension itself
				 *
				 * \~
				 */
				void negotiation(const bool negotiation) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки ответа о состоянии своего сертификата для сшивки
				 *
				 * @param response запись ответа OCSP по RFC 6960, пустая снимает ответ
				 * @param index    место сертификата в своей цепочке, ноль - лист
				 *
				 * @details Ответ ответчика получает потребитель сам (адрес - ocsp::responder,
				 *          запрос - ocsp::request) и подаёт октетами; связь его не разбирает,
				 *          а сшивает в расширение status_request записи цепочки по запросу
				 *          собеседника (раздел 4.4.2.1 RFC 8446, раздел 8 RFC 6066)
				 *
				 * \~english
				 * @brief Method of setting the status response of the own certificate for the stapling
				 *
				 * @param response the record of the OCSP response according to RFC 6960, an empty one removes the response
				 * @param index    the place of the certificate in the own chain, zero is the leaf
				 *
				 * @details The response of the responder is obtained by the consumer itself (the address is
				 *          ocsp::responder, the request is ocsp::request) and is given as octets; the connection
				 *          does not parse it but staples it into the extension status_request of the entry of the
				 *          chain upon the request of the peer (the section 4.4.2.1 of RFC 8446, the section 8 of RFC 6066)
				 *
				 * \~
				 */
				void status(const vector <uint8_t> & response, const size_t index = 0) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения ответа о состоянии сертификата собеседника
				 *
				 * @return запись ответа OCSP по RFC 6960 либо пустой накопитель
				 *
				 * @note Ответ отдаётся как принят - и без проверки, и с ней; разобрать его
				 *       потребитель вправе модулем ocsp
				 *
				 * \~english
				 * @brief Method of getting the certificate status response of the peer
				 *
				 * @return the record of the OCSP response according to RFC 6960 or an empty accumulator
				 *
				 * @note The response is given out as received - both without the check and with it; the consumer
				 *       is entitled to parse it by the ocsp module
				 *
				 * \~
				 */
				const vector <uint8_t> & status() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения ответов о состоянии сертификатов цепочки собеседника
				 *
				 * @return записи принятых ответов OCSP по местам в цепочке либо пустой накопитель
				 *
				 * @details RFC 8446 §4.4.2.1: status_request в каждом CertificateEntry;
				 *          ответ относится к сертификату своей записи. Пустой элемент - нет ответа
				 *
				 * \~english
				 * @brief Method of getting the responses about the status of the certificates of the peer chain
				 *
				 * @return the received OCSP responses by the places in the chain or an empty accumulator
				 *
				 * @details RFC 8446 §4.4.2.1: status_request in each CertificateEntry;
				 *          the response refers to the certificate of its entry. An empty element - no response
				 *
				 * \~
				 */
				const vector <vector <uint8_t>> & statuses() const noexcept;
				/**
				 * \~russian
				 * @brief Метод вывода экспортируемого ключевого материала связи
				 *
				 * @param label   метка назначения экспортируемого материала
				 * @param context привязка экспортируемого материала к потребителю
				 * @param result  место, в которое помещается экспортируемый материал
				 * @param size    требуемая длина экспортируемого материала в байтах
				 * @param early   признак раннего вывода из значения раннего экспорта
				 * @return        отказ вывода экспортируемого материала
				 *
				 * @details RFC 8446 §7.5 (издание 1.3) и RFC 5705 (издания 1.0-1.2): обе
				 *          стороны выводят одинаковый материал по установленной связи; до
				 *          установления связи вывод отвергается. Ранний вывод изданием
				 *          1.3 дозволен до установления связи: материал берётся из значения
				 *          раннего экспорта, выведенного меткою «e exp master»
				 *
				 * \~english
				 * @brief Method of the derivation of the exported key material of the connection
				 *
				 * @param label   the label of the purpose of the material being exported
				 * @param context the binding of the material being exported to the consumer
				 * @param result  the place the exported material is put into
				 * @param size    the required length of the exported material in bytes
				 * @param early   the flag of the early derivation from the value of the early export
				 * @return        the failure of the derivation of the exported material
				 *
				 * @details RFC 8446 §7.5 (edition 1.3) and RFC 5705 (editions 1.0-1.2): both
				 *          parties derive the same material over the established connection; before
				 *          the establishment of the connection the derivation is rejected. The early
				 *          derivation by edition 1.3 is allowed before the establishment of the
				 *          connection: the material is taken from the value of the early export
				 *          derived by the «e exp master» label
				 *
				 * \~
				 */
				context::error_t exporting(const view_t & label, const view_t & context, uint8_t * result, const size_t size, const bool early = false) const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки профилей защиты RTP, предлагаемых связью
				 *
				 * @param profiles предлагаемые профили защиты RTP
				 *
				 * @details RFC 5764 §4.1.2 и RFC 7714: SRTP_AES128_CM_HMAC_SHA1_80 (0x0001),
				 *          SRTP_AES128_CM_HMAC_SHA1_32 (0x0002), SRTP_AEAD_AES_128_GCM (0x0007),
				 *          SRTP_AEAD_AES_256_GCM (0x0008); ключи SRTP выводятся exporting()
				 *          меткой «EXTRACTOR-dtls_srtp»
				 *
				 * \~english
				 * @brief Method of the setting of the protection profiles of the RTP offered by the connection
				 *
				 * @param profiles the protection profiles of the RTP being offered
				 *
				 * @details RFC 5764 §4.1.2 and RFC 7714: SRTP_AES128_CM_HMAC_SHA1_80 (0x0001),
				 *          SRTP_AES128_CM_HMAC_SHA1_32 (0x0002), SRTP_AEAD_AES_128_GCM (0x0007),
				 *          SRTP_AEAD_AES_256_GCM (0x0008); the SRTP keys are derived by exporting()
				 *          with the «EXTRACTOR-dtls_srtp» label
				 *
				 * \~
				 */
				void profiles(const vector <uint16_t> & profiles) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения профиля защиты RTP, выбранного сторонами связи
				 *
				 * @return выбранный профиль защиты RTP; 0, если профиль не выбран
				 *
				 * \~english
				 * @brief Method of getting the protection profile of the RTP chosen by the parties of the connection
				 *
				 * @return the chosen protection profile of the RTP; 0 if no profile is chosen
				 *
				 * \~
				 */
				uint16_t profile() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения перечня меток времени сертификата собеседника
				 *
				 * @return перечень SignedCertificateTimestampList как записан, пустой без ответа
				 *
				 * @note Записи перечня выделяет extension::timestamps(); проверка меток по
				 *       журналам CT за потребителем
				 *
				 * \~english
				 * @brief Method of getting the list of the certificate timestamps of the peer
				 *
				 * @return the SignedCertificateTimestampList as it is written, empty without a response
				 *
				 * @note The entries of the list are split by extension::timestamps(); the check of the
				 *       timestamps against the CT logs is up to the consumer
				 *
				 * \~
				 */
				const vector <uint8_t> & timestamps() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения перечня доверенных удостоверяющих центров из запроса подлинности
				 *
				 * @return имена центров как записаны (DER X.501 Name), пусто без запроса либо без перечня
				 *
				 * @details Раздел 4.2.4 RFC 8446 и раздел 7.4.4 RFC 5246: сервер объявляет запросом
				 *          подлинности, чьи сертификаты примет; выбор сертификата по перечню за
				 *          потребителем - связь несёт заданную заранее подлинность
				 *
				 * @note Перечень доступен по принятии запроса подлинности, до завершения рукопожатия
				 *
				 * \~english
				 * @brief Method of getting the list of the trusted certificate authorities from the request of the authenticity
				 *
				 * @return the names of the authorities as they are written (DER X.501 Name), empty without a request or without a list
				 *
				 * @details The section 4.2.4 of RFC 8446 and the section 7.4.4 of RFC 5246: the server declares by the
				 *          request of the authenticity whose certificates it accepts; the choice of the certificate by
				 *          the list is up to the consumer - the connection carries the authenticity set beforehand
				 *
				 * @note The list is available upon the acceptance of the request of the authenticity, before the
				 *       completion of the handshake
				 *
				 * \~
				 */
				const vector <vector <uint8_t>> & authorities() const noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки выработки протокола связи через NPN
				 *
				 * @return признак того, что protocol() взят выработкой NPN, а не ALPN
				 *
				 * \~english
				 * @brief Method of checking the negotiation of the protocol of the connection by NPN
				 *
				 * @return the flag of protocol() having been taken by the NPN negotiation, not by ALPN
				 *
				 * \~
				 */
				bool negotiated() const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки проверки принятого ответа о состоянии сертификата
				 *
				 * @param verify проверяется ли принятый ответ связью
				 * @param leeway дозволенный люфт сроков ответа в секундах в обе стороны
				 * @param store  запас доверенных сертификатов для розыска издателя собеседника
				 *
				 * @details Ответ проверяется модулем ocsp против первого сертификата цепочки
				 *          собеседника и его издателя: издатель берётся вторым звеном цепочки,
				 *          у самоподписанного сертификата - им самим, а у цепочки из одного
				 *          сертификата - из запаса по имени издателя. Сроки судятся мигом,
				 *          установленным вызовом moment(); нулевой миг сроки не судит,
				 *          а миг, отстоящий от срока ответа, законно даёт отказ EXPIRED - это
				 *          не порок ответчика, а часы потребителя.
				 *          Негодный ответ и отозванный сертификат обрывают связь извещением
				 *          «bad_certificate_status_response» (113); неведомый ответчику
				 *          сертификат связь не обрывает - состояние доступно вызовом certified()
				 *
				 * \~english
				 * @brief Method of setting the check of the received certificate status response
				 *
				 * @param verify whether the received response is checked by the connection
				 * @param leeway the allowed slack of the validity of the response in seconds in both directions
				 * @param store  the store of the trusted certificates for the search of the issuer of the peer
				 *
				 * @details The response is checked by the ocsp module against the first certificate of the chain of
				 *          the peer and its issuer: the issuer is taken as the second link of the chain, for a
				 *          self-signed certificate - as itself, and for a chain of a single certificate - from the
				 *          store by the name of the issuer. The validity is judged by the moment set by the call of
				 *          moment(); a zero moment does not judge the validity, while a moment away from the
				 *          validity of the response lawfully yields the failure EXPIRED - that is not a fault of the
				 *          responder but the clock of the consumer. An unsuitable response and a revoked
				 *          certificate tear the connection by the alert «bad_certificate_status_response» (113); a
				 *          certificate unknown to the responder does not tear the connection - the status is
				 *          available by the call of certified()
				 *
				 * \~
				 */
				void verification(const bool verify, const int64_t leeway, const trust::store_t & store) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения состояния сертификата собеседника
				 *
				 * @return состояние по проверенному ответу либо ocsp::status_t::NONE
				 *
				 * \~english
				 * @brief Method of getting the certificate status of the peer
				 *
				 * @return the status by the checked response or ocsp::status_t::NONE
				 *
				 * \~
				 */
				ocsp::status_t certified() const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки подлинности своей стороны связи
				 *
				 * @param credential устанавливаемая подлинность своей стороны
				 *
				 * @note Подлинность клиента нужна лишь тогда, когда её запрашивает сервер: без запроса
				 *       цепочка не отправляется вовсе
				 *
				 * @note Ключ подлинности стоит подготовить один раз (credential_t::prepare()):
				 *       подготовленный ключ разделяется всеми связями, а без подготовки связь
				 *       готовит его сама при первой надобности
				 *
				 * \~english
				 * @brief Method of setting the authenticity of one's own side of the connection
				 *
				 * @param credential the authenticity of one's own side being set
				 *
				 * @note The authenticity of the client is needed only when the server requests it: without a
				 *       request the chain is not sent at all
				 *
				 * @note The key of the authenticity is worth preparing once (credential_t::prepare()): a
				 *       prepared key is shared by all the connections, and without the preparation the
				 *       connection prepares it itself at the first need
				 *
				 * \~
				 */
				void credential(const context::credential_t & credential) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки имени узла, запрашиваемого у сервера
				 *
				 * @param name устанавливаемое имя узла
				 *
				 * @details Раздел 3 RFC 6066: имя объявляет серверу, за каким из узлов клиент
				 *          пришёл, - по нему сервер выбирает, какой подлинностью отвечать
				 *
				 * \~english
				 * @brief Method of setting the name of the node requested from the server
				 *
				 * @param name the name of the node being set
				 *
				 * @details The section 3 of RFC 6066: the name declares to the server which of the nodes the
				 *          client came for — by it the server chooses which authenticity to answer by
				 *
				 * \~
				 */
				void name(const string & name) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки предлагаемых прикладных протоколов
				 *
				 * @param protocols устанавливаемые прикладные протоколы
				 *
				 * @details Раздел 3.1 RFC 7301: порядок перечня объявляет предпочтение стороны,
				 *          а выбор из него делает сервер
				 *
				 * @note Пустой перечень отключает выбор прикладного протокола вовсе
				 *
				 * \~english
				 * @brief Method of setting the offered application protocols
				 *
				 * @param protocols the application protocols being set
				 *
				 * @details The section 3.1 of RFC 7301: the order of the list declares the preference of the
				 *          side, and the choice out of it is made by the server
				 *
				 * @note An empty list disables the choice of the application protocol at all
				 *
				 * \~
				 */
				void protocols(const vector <string> & protocols) noexcept;
				/**
				 * \~russian
				 * @brief Метод объявления прикладных настроек ALPS для прикладного протокола
				 *
				 * @param protocol прикладной протокол, для которого объявляются настройки
				 * @param value    прикладные настройки как есть
				 *
				 * @details Черновик draft-vvv-tls-alps: настройки прикладного уровня согласуются
				 *          рукопожатием издания 1.3 для выбранного протокола; вызовы копятся по
				 *          протоколам, повтор по тому же протоколу заменяет настройки. Протокол
				 *          обязан значиться в protocols(), иначе заведение связи отвечает PROTOCOL
				 *
				 * @note Смысл настроек за потребителем: связь несёт их байтами как есть; пустые
				 *       настройки согласуются наравне с непустыми
				 *
				 * \~english
				 * @brief Method of declaring the application settings ALPS for an application protocol
				 *
				 * @param protocol the application protocol for which the settings are declared
				 * @param value    the application settings as they are
				 *
				 * @details The draft-vvv-tls-alps: the settings of the application layer are negotiated by
				 *          the handshake of the 1.3 edition for the chosen protocol; the calls accumulate by
				 *          protocols, a repeat for the same protocol replaces the settings. The protocol must
				 *          be listed in protocols(), otherwise the start of the connection answers PROTOCOL
				 *
				 * @note The meaning of the settings is up to the consumer: the connection carries them as
				 *       bytes as they are; empty settings are negotiated on a par with non-empty ones
				 *
				 * \~
				 */
				void settings(const string & protocol, const vector <uint8_t> & value) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки точки кода расширения прикладных настроек ALPS
				 *
				 * @param type вид расширения: SETTINGS (0x44CD, новая точка) либо SETTINGS_OLD (0x4469, прежняя)
				 *
				 * @details Точки кода сторон обязаны совпасть, иначе связь идёт без настроек молча;
				 *          умолчание - новая точка, как у BoringSSL. Профиль отпечатка с расширением
				 *          ALPS выставляет точку профиля сам
				 *
				 * @note Иной вид расширения точку не меняет
				 *
				 * \~english
				 * @brief Method of setting the code point of the extension of the application settings ALPS
				 *
				 * @param type the type of the extension: SETTINGS (0x44CD, the new point) or SETTINGS_OLD (0x4469, the former)
				 *
				 * @details The code points of the sides must coincide, otherwise the connection goes without
				 *          the settings silently; the default is the new point, as at BoringSSL. A fingerprint
				 *          profile with the ALPS extension sets the point of the profile itself
				 *
				 * @note Another type of the extension does not change the point
				 *
				 * \~
				 */
				void codepoint(const extension::type_t type) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки мига, которым судятся сроки билетов
				 *
				 * @param moment устанавливаемый миг в секундах
				 *
				 * @details Раздел 4.6.1 RFC 8446: билет годен не дольше объявленного срока,
				 *          а раздел 4.2.10 велит сличать объявленный возраст билета с
				 *          наблюдаемым, прежде чем принимать упреждающие данные
				 *
				 * @note Часов связь не читает: миг подаётся ей доводом, оттого ход её
				 *       повторим и проверяем. Нулевой миг сроки судить запрещает вовсе -
				 *       билет тогда идёт в дело как есть
				 *
				 * @note Повторную подачу упреждающих данных этот миг не ловит: второй раз
				 *       билет предъявляется уже другой связи, и заслон от повтора ставит
				 *       тот, кому принадлежат билеты
				 *
				 * \~english
				 * @brief Method of setting the moment the terms of the tickets are judged by
				 *
				 * @param moment the moment being set in the seconds
				 *
				 * @details The section 4.6.1 of RFC 8446: a ticket is valid no longer than the declared term,
				 *          and the section 4.2.10 orders to compare the declared age of a ticket against the
				 *          observed one before accepting the early data
				 *
				 * @note The connection does not read the clock: the moment is given to it by an argument, so
				 *       its course is repeatable and checkable. A zero moment forbids judging the terms at
				 *       all — a ticket then goes into the work as it is
				 *
				 * @note This moment does not catch the repeated submission of the early data: the second time
				 *       a ticket is presented to a different connection already, and the guard against the
				 *       repetition is set by the one the tickets belong to
				 *
				 * \~
				 */
				void moment(const int64_t moment) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод предъявления билета возобновления связи
				 *
				 * @param ticket предъявляемый серверу билет возобновления связи
				 *
				 * @details Раздел 2.2 RFC 8446: билетом связь возобновляется без подлинности
				 *          сервера - стороны опознали друг друга прошлой связью, а билет тому
				 *          доказательством. Ключ кривой при этом всё равно вырабатывается.
				 *
				 * @note Сервер вправе билет и не признать: тогда связь идёт полным рукопожатием,
				 *       и признак возобновления это покажет
				 *
				 * \~english
				 * @brief Method of the presentation of a ticket of the resumption of a connection
				 *
				 * @param ticket the ticket of the resumption of the connection presented to the server
				 *
				 * @details The section 2.2 of RFC 8446: by a ticket a connection is resumed without the
				 *          authenticity of the server — the sides identified each other by a past connection,
				 *          and the ticket is the proof of it. A key of a curve is produced all the same.
				 *
				 * @note The server is entitled not to recognize the ticket: then the connection goes by a full
				 *       handshake, and the flag of the resumption will show it
				 *
				 * \~
				 */
				void resume(const context::ticket_t & ticket) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки заранее разделённого ключа издания TLS 1.2
				 *
				 * @param psk настройки заранее разделённого ключа: опознаватель и ключ клиента, необязательный вызов advise по подсказке сервера
				 *
				 * @details RFC 4279 и RFC 5489: наборы PSK-AES128/256-CBC-SHA, ECDHE-PSK-AES128/256-CBC-SHA
				 *          и ECDHE-PSK-CHACHA20-POLY1305 ведут рукопожатие без сертификатов; клиент предлагает их лишь при заданном ключе либо вызове; подсказка psk_identity_hint сервера доставляется вызовом advise, и потребитель вправе выбрать по ней иные опознаватель и ключ
				 *
				 * @note Раздел 5.3 RFC 4279: опознаватель не длиннее 128 байтов, ключ - не длиннее 64,
				 *       иное заведение связи отвергает отказом SETTINGS; неверный ключ обрывает
				 *       рукопожатие на завершении извещением decrypt_error (51)
				 *
				 * \~english
				 * @brief Method of setting the pre-shared key of the TLS 1.2 edition
				 *
				 * @param psk the settings of the pre-shared key: the identity and the key of the client, the optional advise call by the hint of the server
				 *
				 * @details RFC 4279 and RFC 5489: the PSK-AES128/256-CBC-SHA, ECDHE-PSK-AES128/256-CBC-SHA and
				 *          ECDHE-PSK-CHACHA20-POLY1305 suites conduct the handshake without certificates; the client offers them only at a set key or call; the psk_identity_hint of the server is delivered by the advise call, and the consumer may choose another identity and key by it
				 *
				 * @note The section 5.3 of RFC 4279: the identity is not longer than 128 bytes, the key - not longer
				 *       than 64, otherwise the establishment refuses by SETTINGS; a wrong key tears the handshake at
				 *       the completion by the decrypt_error alert (51)
				 *
				 * \~
				 */
				void psk(const context::psk_t & psk) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки требования порядка «шифрование, затем имитовставка» RFC 7366
				 *
				 * @param required обязателен ли порядок encrypt_then_mac при наборе CBC
				 *
				 * @details Раздел 3 RFC 7366: порядок предлагается клиентом и подтверждается сервером
				 *          всегда, когда в деле набор CBC, - без него запись идёт в порядке
				 *          MAC-then-encrypt раздела 6.2.3.2 RFC 5246 (защита от Lucky13 постоянным
				 *          временем разбора). Требование обрывает рукопожатие извещением
				 *          handshake_failure и отказом ETM, если собеседник выбрал набор CBC, а
				 *          порядка не поддержал; наборов AEAD требование не касается
				 *
				 * \~english
				 * @brief Method of setting the requirement of the «encrypt, then MAC» order of RFC 7366
				 *
				 * @param required whether the encrypt_then_mac order is mandatory at a CBC suite
				 *
				 * @details The section 3 of RFC 7366: the order is offered by the client and confirmed by the server
				 *          whenever a CBC suite is in play - without it a record goes in the MAC-then-encrypt order
				 *          of the section 6.2.3.2 of RFC 5246 (the protection against Lucky13 by a constant-time
				 *          parsing). The requirement tears the handshake by the handshake_failure alert and the ETM
				 *          failure when the interlocutor chose a CBC suite but did not support the order; the AEAD
				 *          suites are not concerned by the requirement
				 *
				 * \~
				 */
				void etm(const bool required) noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки согласованного порядка «шифрование, затем имитовставка»
				 *
				 * @return признак того, что записи CBC идут в порядке encrypt_then_mac RFC 7366
				 *
				 * @note У наборов AEAD и до согласования набора признак ложен: потребитель судит по
				 *       нему, идёт ли связь набором CBC в порядке MAC-then-encrypt
				 *
				 * \~english
				 * @brief Method of checking the negotiated «encrypt, then MAC» order
				 *
				 * @return the flag of the CBC records going in the encrypt_then_mac order of RFC 7366
				 *
				 * @note At the AEAD suites and before the negotiation of the suite the flag is false: the consumer
				 *       judges by it whether the connection goes by a CBC suite in the MAC-then-encrypt order
				 *
				 * \~
				 */
				bool etm() const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки вставки своих значений GREASE (RFC 8701)
				 *
				 * @param grease вставляются ли значения GREASE
				 *
				 * @details Раздел 3.1 RFC 8701, поведение BoringSSL при SSL_CTX_set_grease_enabled:
				 *          приветствие клиента несёт набор GREASE первым в перечне наборов, пустое
				 *          расширение GREASE первым и расширение GREASE с телом в один нулевой байт
				 *          последним среди расширений (заранее разделённый ключ остаётся за ним),
				 *          группу GREASE первой в перечне групп, долю GREASE с телом в один байт
				 *          первой в перечне долей и издание GREASE первым в перечне изданий. Значения
				 *          вида 0x?A?A выводятся из энтропии на связь, два расширения различны, и
				 *          повторное приветствие после просьбы о повторе несёт те же значения
				 *
				 * @note По умолчанию выключено: байты приветствия прежние. Собеседник значения
				 *       GREASE не выбирает ни при каких условиях; при заданном профиле отпечатка
				 *       места и количество значений берутся из профиля, а ручка на него не влияет
				 *
				 * \~english
				 * @brief Method of setting the insertion of the own GREASE values (RFC 8701)
				 *
				 * @param grease whether the GREASE values are inserted
				 *
				 * @details The section 3.1 of RFC 8701, the behaviour of BoringSSL at SSL_CTX_set_grease_enabled:
				 *          the greeting of the client carries a GREASE suite first in the list of the suites, an empty
				 *          GREASE extension first and a GREASE extension with a body of a single zero byte last among
				 *          the extensions (the pre-shared key stays behind it), a GREASE group first in the list of
				 *          the groups, a GREASE share with a body of a single byte first in the list of the shares
				 *          and a GREASE version first in the list of the versions. The values of the form 0x?A?A are
				 *          derived from the entropy per connection, the two extensions differ, and the repeated
				 *          greeting after the retry request carries the same values
				 *
				 * @note Disabled by default: the bytes of the greeting are the former ones. The interlocutor never
				 *       selects a GREASE value; with a fingerprint profile set the places and the number of the
				 *       values are taken from the profile, and the switch does not affect it
				 *
				 * \~
				 */
				void grease(const bool grease) noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки вставки своих значений GREASE
				 *
				 * @return признак того, что значения GREASE вставляются
				 *
				 * \~english
				 * @brief Method of checking the insertion of the own GREASE values
				 *
				 * @return the flag of the GREASE values being inserted
				 *
				 * \~
				 */
				bool grease() const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки классов затирания памяти связи
				 *
				 * @param classes классы затирания context::wiping_t
				 *
				 * @details Умолчание связи - только SECRETS: секреты рукопожатия и ключи
				 *          затираются сразу, как только из них нечего более выводить. Класс
				 *          PLAINTEXT добавляет затирание открытого текста принятых записей
				 *          между записями, после выдачи вызовом read и при закрытии - на
				 *          каждую запись, как SSL_OP_CLEANSE_PLAINTEXT у OpenSSL. Пустой
				 *          перечень выключает затирания связи вовсе; укрытое хранилище,
				 *          объекты-значения и примитивы затирают своё всегда
				 *
				 * @note Копия принятых данных, выданная вызовом read, - потребителя: её
				 *       затирание за ним (sys::wipe)
				 *
				 * \~english
				 * @brief Method of setting the classes of the wiping of the memory of the connection
				 *
				 * @param classes the classes of the wiping context::wiping_t
				 *
				 * @details The default of a connection is SECRETS only: the secrets of the handshake and the
				 *          keys are wiped as soon as there is nothing more to derive from them. The PLAINTEXT
				 *          class adds the wiping of the plaintext of the received records between the records,
				 *          after the hand-over by the read call and on closing - per record, like
				 *          SSL_OP_CLEANSE_PLAINTEXT of OpenSSL. An empty list disables the wipings of the
				 *          connection at all; the sheltered vault, the value objects and the primitives always
				 *          wipe their own
				 *
				 * @note The copy of the received data handed over by the read call is the consumer's: its
				 *       wiping is up to them (sys::wipe)
				 *
				 * \~
				 */
				void wiping(const vector <context::wiping_t> & classes) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения классов затирания памяти связи
				 *
				 * @return классы затирания, объявленные потребителем; умолчание - SECRETS
				 *
				 * \~english
				 * @brief Method of getting the classes of the wiping of the memory of the connection
				 *
				 * @return the classes of the wiping declared by the consumer; the default is SECRETS
				 *
				 * \~
				 */
				const vector <context::wiping_t> & wiping() const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки профиля отпечатка, по которому складывается приветствие клиента
				 *
				 * @param profile профиль отпечатка, снятый с приветствия обозревателя (`fingerprint::parse`, `fingerprint::load`)
				 * @return        отказ установки: STATE после `start()`, SETTINGS у пустого профиля либо профиля
				 *                без единого набора или группы, ведомых связи, MEMORY при нехватке памяти
				 *
				 * @details Приветствие клиента складывается по профилю, а не по умолчаниям движка:
				 *          издание приветствия, длина опознавателя связи (свежие случайные байты той же
				 *          длины), способы сжатия, порядок наборов со значениями GREASE на записанных
				 *          местах (значения свежие), порядок и состав расширений дословно, тела статичных
				 *          расширений как записаны, группы и издания с GREASE на местах, доли ключа
				 *          свежими ключами по записанным группам, заполнение по RFC 7685 до 512 байтов.
				 *          Имя узла берётся из `name()` (без имени расширение не идёт), прикладные
				 *          протоколы и алгоритмы сжатия - свои, если заданы потребителем, иначе профиля;
				 *          зашифрованное приветствие (0xFE0D) идёт значением GREASE случайным телом
				 *          записанной длины; заранее разделённые ключи - лишь при предъявлении билета.
				 *          Перечни наборов, групп, долей и схем связи сужаются до ведомых связи значений
				 *          профиля в порядке профиля, пределы изданий берутся из профиля. Наборы и группы,
				 *          связи неведомые, предлагаются как записаны: выбери их сервер - связь обрывается
				 *          отказом PROFILE. Доля X25519MLKEM768 (0x11EC) идёт свежей гибридной парой: ключ
				 *          инкапсуляции ML-KEM-768 и точка X25519 в 1216 байтов, как у Chrome; доли прочих
				 *          постквантовых групп опускаются, а группы остаются в перечне
				 *
				 * @note Профиль ставится лишь до `start()` и лишь клиенту; ручка `grease` на него не влияет
				 *
				 * \~english
				 * @brief Method of setting the fingerprint profile the greeting of the client is composed by
				 *
				 * @param profile the fingerprint profile taken from a greeting of a browser (`fingerprint::parse`, `fingerprint::load`)
				 * @return        the failure of the setting: STATE after `start()`, SETTINGS at an empty profile or a profile
				 *                without a single suite or group known to the connection, MEMORY at the lack of memory
				 *
				 * @details The greeting of the client is composed by the profile instead of the defaults of the engine:
				 *          the edition of the greeting, the length of the session identifier (fresh random bytes of the
				 *          same length), the compression methods, the order of the suites with the GREASE values at the
				 *          recorded places (the values are fresh), the order and the set of the extensions verbatim, the
				 *          bodies of the static extensions as recorded, the groups and the editions with GREASE at their
				 *          places, the key shares by fresh keys of the recorded groups, the padding by RFC 7685 up to 512
				 *          bytes. The host name is taken from `name()` (without a name the extension does not go), the
				 *          application protocols and the compression algorithms are the own ones when set by the consumer,
				 *          otherwise the ones of the profile; the encrypted client hello (0xFE0D) goes as a GREASE value
				 *          with a random body of the recorded length; the pre-shared keys go only at the presentation of a
				 *          ticket. The lists of the suites, groups, shares and schemes of the connection are narrowed to the
				 *          values of the profile known to the connection in the order of the profile, the limits of the
				 *          editions are taken from the profile. The suites and the groups unknown to the connection are
				 *          offered as recorded: should the server select them, the connection is aborted by PROFILE. The
				 *          share of X25519MLKEM768 (0x11EC) goes as a fresh hybrid pair: the ML-KEM-768 encapsulation
				 *          key and the X25519 point of 1216 bytes, as at Chrome; the shares of the other post-quantum
				 *          groups are omitted while the groups stay in the list
				 *
				 * @note The profile is set only before `start()` and only at the client; the `grease` switch does not affect it
				 *
				 * \~
				 */
				context::error_t profile(const fingerprint::profile_t & profile) noexcept;
				/**
				 * \~russian
				 * @brief Метод установки конфигураций зашифрованного приветствия ECH (RFC 9849)
				 *
				 * @param configs перечень ECHConfigList байтами, как получен из записи DNS HTTPS (ключ `ech`)
				 * @return        отказ установки: STATE после `start()`, ECH у перечня без единой признаваемой
				 *                конфигурации (издание 0xFE0D, KEM X25519, наборы HPKE модуля), MEMORY
				 *
				 * @details Берётся первая признаваемая конфигурация. Приветствие складывается движком
				 *          как обычно и становится внутренним (с расширением ECH внутреннего вида и
				 *          своим случайным значением); внешнее несёт публичное имя конфигурации и
				 *          шифротекст HPKE закодированного внутреннего с заполнением по разделу 6.1.3.
				 *          Принятие судится по подтверждению в приветствии сервера либо просьбе о
				 *          повторе (`shrouded()`); при отказе сервера рукопожатие складывается по
				 *          публичному имени, запасные конфигурации кладутся в `retry()`, и связь
				 *          обрывается извещением ech_required с отказом ECH - как велит раздел 6.1.7.
				 *          Билет возобновления с ECH не предъявляется (связь идёт полным
				 *          рукопожатием); поверх дейтаграмм ECH не предлагается
				 *
				 * @note Без конфигураций при включённом `grease(true)` идёт значение GREASE ECH
				 *
				 * \~english
				 * @brief Method of setting the configurations of the encrypted client hello ECH (RFC 9849)
				 *
				 * @param configs the ECHConfigList list by bytes as received from the DNS HTTPS record (the `ech` key)
				 * @return        the failure of the setting: STATE after `start()`, ECH at a list without a single recognized
				 *                configuration (the edition 0xFE0D, the X25519 KEM, the HPKE suites of the module), MEMORY
				 *
				 * @details The first recognized configuration is taken. The greeting is composed by the engine as usual
				 *          and becomes the inner one (with the ECH extension of the inner type and its own random value);
				 *          the outer one carries the public name of the configuration and the HPKE ciphertext of the encoded
				 *          inner one with the padding by the section 6.1.3. The acceptance is judged by the confirmation in
				 *          the greeting of the server or the retry request (`shrouded()`); at the rejection by the server the
				 *          handshake completes by the public name, the retry configurations are put into `retry()`, and the
				 *          connection is aborted by the ech_required alert with the ECH failure - as the section 6.1.7
				 *          prescribes. A resumption ticket is not presented with ECH (the connection goes by the full
				 *          handshake); over datagrams ECH is not offered
				 *
				 * @note Without configurations at the enabled `grease(true)` a GREASE ECH value goes
				 *
				 * \~
				 */
				context::error_t ech(const vector <uint8_t> & configs) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения заданных конфигураций ECH
				 *
				 * @return перечень ECHConfigList байтами, как задан (пусто без ECH)
				 *
				 * \~english
				 * @brief Method of getting the set ECH configurations
				 *
				 * @return the ECHConfigList list by bytes as set (empty without ECH)
				 *
				 * \~
				 */
				const vector <uint8_t> & ech() const noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки принятия ECH сервером
				 *
				 * @return признак того, что рукопожатие идёт по внутреннему приветствию (имя узла скрыто)
				 *
				 * \~english
				 * @brief Method of checking the acceptance of ECH by the server
				 *
				 * @return the flag of the handshake going by the inner greeting (the host name is hidden)
				 *
				 * \~
				 */
				bool shrouded() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения запасных конфигураций ECH, присланных сервером
				 *
				 * @return перечень ECHConfigList из защищённых расширений сервера (пусто, если не присылался)
				 *
				 * @details Раздел 6.1.7 RFC 9849: отвергший ECH сервер присылает свои конфигурации;
				 *          если среди них есть признаваемая, потребитель вправе повторить связь с
				 *          ними; если перечень пуст либо неведом - ECH сервером надёжно отключён
				 *
				 * \~english
				 * @brief Method of getting the retry ECH configurations sent by the server
				 *
				 * @return the ECHConfigList list from the encrypted extensions of the server (empty if not sent)
				 *
				 * @details The section 6.1.7 of RFC 9849: the server that has rejected ECH sends its configurations; if there
				 *          is a recognized one among them, the consumer may retry the connection with them; if the list is
				 *          empty or unknown - ECH is securely disabled by the server
				 *
				 * \~
				 */
				const vector <uint8_t> & retry() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения имени, которым шло внешнее приветствие ECH
				 *
				 * @return публичное имя конфигурации ECH (пусто без ECH)
				 *
				 * @details Раздел 6.1.7 RFC 9849: удостоверение сервера по имени ведёт потребитель
				 *          над `peer()`; при принятом ECH (`shrouded()`) сертификат обязан отвечать
				 *          имени `name()`, при отвергнутом - этому публичному имени, и лишь после
				 *          удостоверения решение о повторе с `retry()` считается надёжным. Имя
				 *          известно с момента `ech(configs)` - имя первой признаваемой конфигурации
				 *
				 * @note С заданными конфигурациями `versions()` с нижним пределом ниже 1.3 отвечает SETTINGS
				 *
				 * \~english
				 * @brief Method of getting the name the outer ECH greeting went by
				 *
				 * @return the public name of the ECH configuration (empty without ECH)
				 *
				 * @details The section 6.1.7 of RFC 9849: the verification of the server by the name is conducted by
				 *          the consumer over `peer()`; at the accepted ECH (`shrouded()`) the certificate is obliged to
				 *          match the `name()`, at the rejected one - this public name, and only after the verification
				 *          the decision about the retry with `retry()` is considered secure
				 *
				 * @note With the configurations set, `versions()` with the lower bound below 1.3 answers SETTINGS
				 *
				 * \~
				 */
				const string & visible() const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки предложения упреждающих данных серверу
				 *
				 * @param advance предлагаются ли упреждающие данные
				 * @param limit   предел упреждающих данных в байтах, объявляемый билетом
				 *
				 * @details Раздел 2.3 RFC 8446: упреждающие данные уходят вместе с приветствием
				 *          клиента, не дожидаясь ответа сервера, и защищены ключами, выведенными
				 *          из одного лишь билета возобновления связи.
				 *
				 * @note Повтор упреждающих данных протоколом не отсекается: та же запись, посланная
				 *       злоумышленником заново, будет принята повторно, и заслон этому ставит тот,
				 *       кто связь ведёт, - повторяемые запросы упреждающими данными не слать
				 *
				 * \~english
				 * @brief Method of setting the offer of the early data to the server
				 *
				 * @param advance whether the early data is offered
				 * @param limit   the limit of the early data in the bytes declared by a ticket
				 *
				 * @details The section 2.3 of RFC 8446: the early data goes together with the greeting of the
				 *          client without waiting for the answer of the server, and it is protected by the keys
				 *          derived from the ticket of the resumption of the connection alone.
				 *
				 * @note A repetition of the early data is not cut off by the protocol: the same record sent
				 *       anew by an attacker will be accepted repeatedly, and the barrier to it is set by the
				 *       one who leads the connection — not to send repeatable requests by the early data
				 *
				 * \~
				 */
				void advance(const bool advance, const uint32_t limit = 16384) noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки приёма упреждающих данных сервером
				 *
				 * @return признак того, что упреждающие данные сервером приняты
				 *
				 * @note Отвергнутые упреждающие данные пропадают безвозвратно: послать их заново
				 *       по установленной связи - дело того, кто связь ведёт
				 *
				 * \~english
				 * @brief Method of checking the acceptance of the early data by the server
				 *
				 * @return the flag of the early data being accepted by the server
				 *
				 * @note The rejected early data disappears irretrievably: to send it anew by the established
				 *       connection is the business of the one who leads the connection
				 *
				 * \~
				 */
				bool accepted() const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки порядка смены ключей по счётчику записей
				 *
				 * @param automatic сменяет ли движок ключи сам по счётчику записей
				 * @param records   количество записей направления, по которому идёт смена
				 *
				 * @details Раздел 5.5 RFC 8446: смена ключевого материала обязана идти впереди
				 *          предела порядковых номеров записей. В самодеятельном порядке движок
				 *          сменяет ключи своего направления сам, дойдя счётчиком до порога, а у
				 *          собеседника испрашивает смену просьбою в KeyUpdate; в ручном порядке
				 *          за счётчиком следит тот, кто связь ведёт, методами sequence() и update()
				 *
				 * @note Нулевое количество записей означает половину предела набора шифрования: столько
				 *       же места остаётся собеседнику ответить на просьбу, сколько берёт своё
				 *       направление. По умолчанию порядок самодеятельный
				 *
				 * \~english
				 * @brief Method of setting the order of the change of the keys by the counter of the records
				 *
				 * @param automatic whether the engine changes the keys itself by the counter of the records
				 * @param records   the number of the records of a direction at which the change goes
				 *
				 * @details The section 5.5 of RFC 8446: the change of the key material must go ahead of the
				 *          limit of the sequence numbers of the records. In the automatic order the engine
				 *          changes the keys of its own direction itself having reached the threshold by the
				 *          counter, and asks the interlocutor for the change by the request in KeyUpdate; in
				 *          the manual order the one who leads the connection watches the counter by the
				 *          methods sequence() and update()
				 *
				 * @note The zero number of the records means a half of the limit of the cipher suite: as much
				 *       room is left to the interlocutor to answer the request as one's own direction takes.
				 *       The automatic order is the default
				 *
				 * \~
				 */
				void renewal(const bool automatic, const uint64_t records = 0) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения счётчика записей направления связи
				 *
				 * @param incoming запрашивается ли направление собеседника
				 * @return         количество записей направления на текущих ключах
				 *
				 * @details Раздел 5.3 RFC 8446: счётчик начинается заново с каждой сменой ключей
				 *          направления, оттого он равен количеству записей, прошедших на текущих ключах
				 *
				 * \~english
				 * @brief Method of getting the counter of the records of a direction of the connection
				 *
				 * @param incoming whether the direction of the interlocutor is requested
				 * @return         the number of the records of the direction under the current keys
				 *
				 * @details The section 5.3 of RFC 8446: the counter starts anew with each change of the keys of
				 *          the direction, hence it equals the number of the records passed under the current keys
				 *
				 * \~
				 */
				uint64_t sequence(const bool incoming = false) const noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод установки способа переноса рукопожатия
				 *
				 * @param transport устанавливаемый способ переноса
				 *
				 * @details Записями протокола (умолчание) связь ведёт TLS поверх потока: сама
				 *          защищает записи и разбирает их заголовки. Сообщениями по уровням она
				 *          ведёт рукопожатие под QUIC (RFC 9001): принимает и выдаёт голые
				 *          сообщения рукопожатия с пометкой уровня защиты, а записи, извещения,
				 *          смена ключей KeyUpdate и конец упреждающих данных в этом переносе не
				 *          идут вовсе - их берёт на себя перенос QUIC
				 *
				 * @note Способ переноса устанавливается до заведения связи
				 *
				 * @note Перенос по уровням без прикладных протоколов protocols() и без
				 *       параметров переноса parameters() связь не заводит (отказ SETTINGS):
				 *       под QUIC и то, и другое обязательно, и молчание тут было бы дефектом
				 *
				 * \~english
				 * @brief Method of setting the way of the transport of the handshake
				 *
				 * @param transport the way of the transport being set
				 *
				 * @details By the records of the protocol (the default) the connection leads TLS over a stream:
				 *          it protects the records and parses their headers itself. By the messages by levels it
				 *          leads the handshake under QUIC (RFC 9001): it accepts and gives out bare messages of
				 *          the handshake marked with a protection level, while the records, the alerts, the change
				 *          of the keys by KeyUpdate and the end of the early data do not go in this transport at
				 *          all — the QUIC transport takes them upon itself
				 *
				 * @note The way of the transport is set before the establishment of the connection
				 *
				 * @note The transport by levels without the application protocols protocols() and without the
				 *       transport parameters parameters() does not establish the connection (the failure SETTINGS):
				 *       under QUIC both are mandatory, and silence here would be a defect
				 *
				 * \~
				 */
				void transport(const context::transport_t transport) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения способа переноса рукопожатия
				 *
				 * @return способ переноса рукопожатия связи
				 *
				 * \~english
				 * @brief Method of getting the way of the transport of the handshake
				 *
				 * @return the way of the transport of the handshake of the connection
				 *
				 * \~
				 */
				context::transport_t transport() const noexcept;
				/**
				 * \~russian
				 * @brief Метод установки своих параметров переноса QUIC
				 *
				 * @param parameters устанавливаемые параметры переноса в записи QUIC
				 *
				 * @details Раздел 8.2 RFC 9001: параметры уходят расширением
				 *          quic_transport_parameters как есть - связь их не толкует. Клиент кладёт
				 *          их в приветствие, сервер - в защищённые расширения
				 *
				 * @note Расширение идёт лишь при переносе по уровням; переносу записями оно не
				 *       положено, и принятое там отвергается
				 *
				 * \~english
				 * @brief Method of setting one's own QUIC transport parameters
				 *
				 * @param parameters the transport parameters being set in the QUIC encoding
				 *
				 * @details The section 8.2 of RFC 9001: the parameters go by the quic_transport_parameters
				 *          extension as they are — the connection does not interpret them. The client puts them
				 *          into the greeting, the server — into the encrypted extensions
				 *
				 * @note The extension goes only at the transport by levels; the transport by records is not
				 *       entitled to it, and one received there is rejected
				 *
				 * \~
				 */
				void parameters(const vector <uint8_t> & parameters) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения параметров переноса QUIC собеседника
				 *
				 * @return параметры переноса, принятые от собеседника как есть
				 *
				 * @note Приняты ли параметры вовсе, говорит acquired(): пустые параметры от
				 *       отсутствующих пустотой не отличить
				 *
				 * \~english
				 * @brief Method of getting the QUIC transport parameters of the interlocutor
				 *
				 * @return the transport parameters received from the interlocutor as they are
				 *
				 * @note Whether the parameters are received at all is told by acquired(): empty parameters
				 *       cannot be distinguished from absent ones by the emptiness
				 *
				 * \~
				 */
				const vector <uint8_t> & parameters() const noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки приёма параметров переноса собеседника
				 *
				 * @return признак того, что параметры переноса собеседника приняты
				 *
				 * \~english
				 * @brief Method of checking the receipt of the transport parameters of the interlocutor
				 *
				 * @return the flag of the transport parameters of the interlocutor being received
				 *
				 * \~
				 */
				bool acquired() const noexcept;
				/**
				 * \~russian
				 * @brief Метод подачи связи сообщений рукопожатия уровня защиты
				 *
				 * @param level уровень защиты, на котором сообщения приняты
				 * @param data  принятые сообщения рукопожатия без обвязки записей (данные CRYPTO)
				 * @return      отказ разбора принятых сообщений
				 *
				 * @details Раздел 4.1.3 RFC 9001: сообщения подаются как пришли по потоку CRYPTO
				 *          уровня, границы сообщений связь восстанавливает сама. Раздел 4.1.4:
				 *          сообщение не на своём уровне обрывает связь отказом LEVEL с извещением
				 *          unexpected_message; уровень упреждающих данных сообщений не несёт
				 *
				 * @note Подача переносу записями отвечает отказом LEVEL без обрыва связи
				 *
				 * \~english
				 * @brief Method of the giving of the messages of the handshake of a protection level to the connection
				 *
				 * @param level the protection level the messages are received at
				 * @param data  the received messages of the handshake without the records framing (the CRYPTO data)
				 * @return      the failure of the parsing of the received messages
				 *
				 * @details The section 4.1.3 of RFC 9001: the messages are given as they came by the CRYPTO stream
				 *          of the level, the connection restores the boundaries of the messages itself. The section
				 *          4.1.4: a message not at its level tears the connection by the LEVEL failure with the
				 *          unexpected_message alert; the level of the early data carries no messages
				 *
				 * @note The giving to the transport by records answers by the LEVEL failure without tearing the connection
				 *
				 * \~
				 */
				context::error_t push(const context::level_t level, const view_t & data) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения сообщений рукопожатия, отправляемых на уровне защиты
				 *
				 * @param level уровень защиты, сообщения которого запрашиваются
				 * @return      накопленные сообщения рукопожатия уровня без обвязки записей
				 *
				 * \~english
				 * @brief Method of getting the messages of the handshake sent at a protection level
				 *
				 * @param level the protection level whose messages are requested
				 * @return      the accumulated messages of the handshake of the level without the records framing
				 *
				 * \~
				 */
				view_t output(const context::level_t level) const noexcept;
				/**
				 * \~russian
				 * @brief Метод снятия отправленных сообщений с накопителя уровня защиты
				 *
				 * @param level уровень защиты, с накопителя которого снимаются сообщения
				 * @param size  размер снимаемых байтов
				 *
				 * \~english
				 * @brief Method of the removal of the sent messages from the accumulator of a protection level
				 *
				 * @param level the protection level whose accumulator the messages are removed from
				 * @param size  the size of the bytes being removed
				 *
				 * \~
				 */
				void consume(const context::level_t level, const size_t size) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения значения направления связи уровня защиты
				 *
				 * @param level     уровень защиты: EARLY, HANDSHAKE либо APPLICATION
				 * @param direction направление связи относительно своей стороны
				 * @param result    место, в которое помещается значение; nullptr - лишь опрос длины
				 * @param size      место, в которое помещается длина значения по хешу набора
				 * @return          признак того, что значение уровня уже выведено
				 *
				 * @details Раздел 7.1 RFC 8446: выдаются client_early_traffic_secret,
				 *          {client,server}_handshake_traffic_secret и
				 *          {client,server}_application_traffic_secret; ключ, вектор и защиту
				 *          заголовка (метки «quic key», «quic iv», «quic hp» по разделу 5.1 RFC
				 *          9001) выводит из них тот, кто связь ведёт. Значения прикладных данных
				 *          доступны и после рукопожатия: следующее поколение по разделу 6 RFC 9001
				 *          («quic ku») выводится из текущего
				 *
				 * @note Место под значение обязано вмещать schedule::SCHEDULE_WIDEST байтов
				 *
				 * \~english
				 * @brief Method of getting the traffic secret of a direction of the connection of a protection level
				 *
				 * @param level     the protection level: EARLY, HANDSHAKE or APPLICATION
				 * @param direction the direction of the connection relative to one's own side
				 * @param result    the place the secret is put into; nullptr — only the query of the length
				 * @param size      the place the length of the secret by the hash of the suite is put into
				 * @return          the flag of the secret of the level being already derived
				 *
				 * @details The section 7.1 of RFC 8446: client_early_traffic_secret,
				 *          {client,server}_handshake_traffic_secret and {client,server}_application_traffic_secret
				 *          are given out; the key, the vector and the header protection (the labels «quic key»,
				 *          «quic iv», «quic hp» by the section 5.1 of RFC 9001) are derived from them by the one who
				 *          leads the connection. The secrets of the application data are available after the
				 *          handshake too: the next generation by the section 6 of RFC 9001 («quic ku») is derived
				 *          from the current one
				 *
				 * @note The place for the secret must hold schedule::SCHEDULE_WIDEST bytes
				 *
				 * \~
				 */
				bool secret(const context::level_t level, const context::direction_t direction, uint8_t * result, size_t & size) const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения уровня защиты, ключи которого готовы направлению
				 *
				 * @param direction направление связи относительно своей стороны
				 * @return          наивысший уровень защиты, ключи которого у направления есть
				 *
				 * @note Упреждающие данные клиента объявляются уровнем EARLY, пока стороны не
				 *       перешли к ключам рукопожатия
				 *
				 * \~english
				 * @brief Method of getting the protection level whose keys are ready for a direction
				 *
				 * @param direction the direction of the connection relative to one's own side
				 * @return          the highest protection level whose keys the direction has
				 *
				 * @note The early data of the client is announced by the EARLY level until the sides have moved
				 *       to the keys of the handshake
				 *
				 * \~
				 */
				context::level_t level(const context::direction_t direction) const noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки хода упреждающих данных прямо сейчас
				 *
				 * @return признак того, что упреждающие данные идут прямо сейчас
				 *
				 * \~english
				 * @brief Method of checking the early data going right now
				 *
				 * @return the flag of the early data going right now
				 *
				 * \~
				 */
				bool earlying() const noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки отказа сервера от предложенных упреждающих данных
				 *
				 * @return признак того, что упреждение предлагалось и сервером отвергнуто
				 *
				 * @details Раздел 4.6.2 RFC 9001: отвергнутые упреждающие данные пропали, и тот,
				 *          кто связь ведёт, обязан сбросить их состояние и послать заново ключами
				 *          прикладных данных
				 *
				 * \~english
				 * @brief Method of checking the rejection of the offered early data by the server
				 *
				 * @return the flag of the early data being offered and rejected by the server
				 *
				 * @details The section 4.6.2 of RFC 9001: the rejected early data is lost, and the one who leads the
				 *          connection must reset its state and send it anew by the keys of the application data
				 *
				 * \~
				 */
				bool rejected() const noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод установки размера дейтаграммы связи
				 *
				 * @param mtu устанавливаемый размер дейтаграммы в байтах
				 *
				 * @details Раздел 4.4 RFC 9147: поверх дейтаграмм всякая выдаваемая дейтаграмма не
				 *          длиннее этого размера, а сообщения рукопожатия дробятся под него на
				 *          куски. Умолчание - 1200 байтов; размер ниже наименьшего дозволенного
				 *          (DATAGRAM_MTU_LEAST) поднимается до него, верхнего предела нет: по SCTP
				 *          сообщения бывают длиннее 1500 байтов, а запись протокола и так не
				 *          шире 2^14 байтов. Принимаемые дейтаграммы этим размером не
				 *          ограничены: стороны с разным размером сходятся
				 *
				 * @note Размер устанавливается до заведения связи и значим лишь переносу дейтаграммами
				 *
				 * \~english
				 * @brief Method of setting the size of a datagram of the connection
				 *
				 * @param mtu the size of a datagram in bytes being set
				 *
				 * @details The section 4.4 of RFC 9147: over datagrams every datagram given out is not longer
				 *          than this size, and the messages of the handshake are split into fragments under it.
				 *          The default is 1200 bytes; a size below the least allowed one (DATAGRAM_MTU_LEAST) is
				 *          raised up to it, there is no upper limit: over SCTP the messages happen to be longer
				 *          than 1500 bytes, and a record of the protocol is not wider than 2^14 bytes anyway. The
				 *          received datagrams are not bound by this size: the sides with different sizes converge
				 *
				 * @note The size is set before the establishment of the connection and matters only to the
				 *       transport by datagrams
				 *
				 * \~
				 */
				void mtu(const size_t mtu) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения размера дейтаграммы связи
				 *
				 * @return размер дейтаграммы в байтах
				 *
				 * \~english
				 * @brief Method of getting the size of a datagram of the connection
				 *
				 * @return the size of a datagram in bytes
				 *
				 * \~
				 */
				size_t mtu() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения срока ожидания повторной передачи
				 *
				 * @return срок ожидания в миллисекундах, ноль, когда ждать нечего
				 *
				 * @details Раздел 5.8.2 RFC 9147: часов у связи нет - срок отдаётся тому, кто связь
				 *          ведёт, а по его истечении зовётся elapsed. Начальный срок - секунда,
				 *          всякая попытка его удваивает до шестидесяти секунд, продвижение залпа
				 *          возвращает его к начальному
				 *
				 * \~english
				 * @brief Method of getting the term of the waiting for a retransmission
				 *
				 * @return the term of the waiting in milliseconds, a zero when there is nothing to wait for
				 *
				 * @details The section 5.8.2 of RFC 9147: the connection has no clock — the term is given to the
				 *          one who leads the connection, and on its expiry elapsed is called. The initial term is
				 *          a second, every attempt doubles it up to sixty seconds, a progress of the flight
				 *          returns it to the initial one
				 *
				 * \~
				 */
				uint32_t timeout() const noexcept;
				/**
				 * \~russian
				 * @brief Метод извещения связи об истечении срока ожидания
				 *
				 * @return отказ повторной передачи: TIMEOUT по исчерпании попыток
				 *
				 * @details Неподтверждённые куски последнего залпа нарезаются заново и раскладываются по
				 *          дейтаграммам новыми номерами записей; по исчерпании попыток связь обрывается
				 *
				 * \~english
				 * @brief Method of notifying the connection about the expiry of the term of the waiting
				 *
				 * @return the failure of the retransmission: TIMEOUT on the exhaustion of the attempts
				 *
				 * @details The unacknowledged fragments of the last flight are split anew and laid out over the
				 *          datagrams by new numbers of the records; on the exhaustion of the attempts the
				 *          connection is torn
				 *
				 * \~
				 */
				context::error_t elapsed() noexcept;
				/**
				 * \~russian
				 * @brief Метод получения числа молча отброшенных записей и дейтаграмм
				 *
				 * @return количество отброшенных записей и дейтаграмм
				 *
				 * @details Раздел 4.5.2 RFC 9147: порча записи, повтор, неведомая пора ключей,
				 *          чужая метка возврата состояния и опознаватель связи отбрасываются молча,
				 *          без извещений; счётчик даёт о них знать тому, кто связь ведёт
				 *
				 * \~english
				 * @brief Method of getting the number of the records and datagrams discarded silently
				 *
				 * @return the number of the discarded records and datagrams
				 *
				 * @details The section 4.5.2 of RFC 9147: a corruption of a record, a repetition, an unknown epoch,
				 *          a foreign label of the return of the state and a connection identifier are discarded
				 *          silently, without alerts; the counter lets the one who leads the connection know about them
				 *
				 * \~
				 */
				uint64_t discarded() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения числа отброшенного по причине
				 *
				 * @param reason причина отброса
				 * @return       количество записей и дейтаграмм, отброшенных по этой причине
				 *
				 * @note Сумма по всем причинам равна общему счётчику discarded
				 *
				 * \~english
				 * @brief Method of getting the number of the discarded by a reason
				 *
				 * @param reason the reason of the discarding
				 * @return       the number of the records and datagrams discarded by this reason
				 *
				 * @note The sum over all the reasons equals the total counter discarded
				 *
				 * \~
				 */
				uint64_t discarded(const datagram::reason_t reason) const noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод заведения связи
				 *
				 * @return отказ заведения связи
				 *
				 * @details Приветствие клиента складывается в накопитель сразу же: связь заводится тем,
				 *          что клиент первым и говорит
				 *
				 * \~english
				 * @brief Method of the establishment of the connection
				 *
				 * @return the failure of the establishment of the connection
				 *
				 * @details The greeting of the client is put into the accumulator right away: the connection is
				 *          established by what the client says first
				 *
				 * \~
				 */
				context::error_t start() noexcept;
				/**
				 * \~russian
				 * @brief Метод сброса состояния связи
				 *
				 * @note Настройки связи сбросом не затрагиваются: связь заводится заново теми же
				 *
				 * \~english
				 * @brief Method of the reset of the state of the connection
				 *
				 * @note The settings of the connection are not affected by the reset: the connection is
				 *       established anew by the same ones
				 *
				 * \~
				 */
				void clear() noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод подачи связи принятых байтов
				 *
				 * @param data принятые от собеседника байты
				 * @return     отказ разбора принятых байтов
				 *
				 * @note Байты подаются как пришли: границы записей протокола связь
				 *       восстанавливает сама
				 *
				 * \~english
				 * @brief Method of the giving of the received bytes to the connection
				 *
				 * @param data the bytes received from the interlocutor
				 * @return     the failure of the parsing of the received bytes
				 *
				 * @note The bytes are given as they came: the connection restores the boundaries of the
				 *       records of the protocol itself
				 *
				 * \~
				 */
				context::error_t push(const view_t & data) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения байтов, отправляемых собеседнику
				 *
				 * @return накопленные байты, отправляемые собеседнику
				 *
				 * @details Поверх дейтаграмм вызов отдаёт ровно одну готовую дейтаграмму - первую
				 *          из очереди; за одну подачу либо отправку готовых дейтаграмм может быть
				 *          несколько, и звать output и consume надлежит, пока просмотр не
				 *          опустеет, иначе остальные дейтаграммы ждут в очереди. Всякая готовая
				 *          запись прикладных данных либо извещения уходит своей дейтаграммой,
				 *          ни одна не теряется и с соседней не сливается
				 *
				 * @note Просмотр смотрит внутрь накопителя связи: снятие байтов вызовом consume
				 *       его обесценивает
				 *
				 * \~english
				 * @brief Method of getting the bytes sent to the interlocutor
				 *
				 * @return the accumulated bytes sent to the interlocutor
				 *
				 * @details Over datagrams the call gives out exactly one ready datagram — the first of the queue;
				 *          per a single feeding or sending there may be several ready datagrams, and output and
				 *          consume are to be called until the view gets empty, otherwise the rest of the datagrams
				 *          wait in the queue. Every ready record of the application data or of an alert goes by
				 *          its own datagram, none is lost and none merges with the neighbouring one
				 *
				 * @note The view looks inside the accumulator of the connection: the removal of the bytes
				 *       by a call of consume invalidates it
				 *
				 * \~
				 */
				view_t output() const noexcept;
				/**
				 * \~russian
				 * @brief Метод снятия отправленных байтов с накопителя
				 *
				 * @param size размер снимаемых байтов
				 *
				 * @note Снимается ровно столько, сколько ушло собеседнику: связь не знает, дошло
				 *       ли отправленное, и судит об этом лишь по этому вызову
				 *
				 * \~english
				 * @brief Method of the removal of the sent bytes from the accumulator
				 *
				 * @param size the size of the bytes being removed
				 *
				 * @note Exactly as much is removed as went to the interlocutor: the connection does not know
				 *       whether the sent has arrived and judges of it only by this call
				 *
				 * \~
				 */
				void consume(const size_t size) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод отправки прикладных данных собеседнику
				 *
				 * @param data отправляемые прикладные данные
				 * @return     отказ отправки прикладных данных
				 *
				 * @note Данные нарезаются на записи протокола сами: длина записи протоколом
				 *       ограничена, а длина отправляемого - нет
				 *
				 * \~english
				 * @brief Method of the sending of the application data to the interlocutor
				 *
				 * @param data the application data being sent
				 * @return     the failure of the sending of the application data
				 *
				 * @note The data is cut into the records of the protocol by itself: the length of a record is
				 *       limited by the protocol, and the length of the sent is not
				 *
				 * \~
				 */
				context::error_t write(const view_t & data) noexcept;
				/**
				 * \~russian
				 * @brief Метод получения принятых прикладных данных
				 *
				 * @param result накопитель, в который переносятся принятые данные
				 * @return       отказ получения принятых прикладных данных
				 *
				 * @note Принятые данные с накопителя связи снимаются: повторный вызов выдаст
				 *       лишь то, что пришло после. Выдача идёт обменом накопителей без копии:
				 *       прежнее содержимое накопителя result уходит связи под следующие записи
				 *       и затирается по классу PLAINTEXT
				 *
				 * \~english
				 * @brief Method of getting the received application data
				 *
				 * @param result the accumulator the received data is transferred into
				 * @return       the failure of getting the received application data
				 *
				 * @note The received data is removed from the accumulator of the connection: a repeated call
				 *       will output only what came after. The hand-over swaps the accumulators without a copy:
				 *       the previous contents of result go to the connection for the following records and
				 *       are wiped by the PLAINTEXT class
				 *
				 * \~
				 */
				context::error_t read(vector <uint8_t> & result) noexcept;
				/**
				 * \~russian
				 * @brief Метод смены ключевого материала своего направления связи
				 *
				 * @param request просьба к собеседнику сменить свои ключи в ответ
				 * @return        отказ смены ключевого материала своего направления
				 *
				 * @details Раздел 4.6.3 RFC 8446: сторона вправе сменить ключи своего направления
				 *          связи в любой миг после рукопожатия, и счётчик записей направления при
				 *          этом начинается заново
				 *
				 * @note Сообщение о смене уходит прежними ключами, а новые ставятся уже за ним:
				 *       иначе собеседник не смог бы прочесть само извещение о смене
				 *
				 * \~english
				 * @brief Method of the change of the key material of one’s own direction of the connection
				 *
				 * @param request the request to the interlocutor to change their keys in return
				 * @return        the failure of the change of the key material of one’s own direction
				 *
				 * @details The section 4.6.3 of RFC 8446: a side is entitled to change the keys of its direction
				 *          of the connection at any moment after the handshake, and the counter of the records of
				 *          the direction starts anew at that
				 *
				 * @note The message about the change goes by the previous keys, and the new ones are set already
				 *       behind it: otherwise the interlocutor would not be able to read the very notification
				 *       about the change
				 *
				 * \~
				 */
				context::error_t update(const bool request = false) noexcept;
				/**
				 * \~russian
				 * @brief Метод закрытия связи
				 *
				 * @return отказ закрытия связи
				 *
				 * @details Раздел 6.1 RFC 8446: закрытие завершает лишь свою передачу. Отправка
				 *          после него отвергается, а приём идёт дальше, пока собеседник не
				 *          завершит свою передачу таким же извещением; принятое извещение
				 *          о закрытии связь отвечает своим сама и после него принятое
				 *          пропускает
				 *
				 * @note Извещение о завершении передачи складывается в накопитель: отправить его
				 *       собеседнику - дело того, кто связь ведёт
				 *
				 * @note Состояние закрытия наступает по любой из сторон; кончился ли приём,
				 *       говорит не оно, а отсутствие принятых данных после подачи
				 *
				 * \~english
				 * @brief Method of the closing of the connection
				 *
				 * @return the failure of the closing of the connection
				 *
				 * @details The section 6.1 of RFC 8446: the closing finishes only the own transfer. The sending
				 *          after it is refused, and the receiving goes on until the interlocutor finishes its
				 *          transfer by the same alert; the connection answers a received alert about the closing
				 *          by its own one itself and skips what is received after it
				 *
				 * @note The alert about the finishing of the transfer is put into the accumulator: to send it
				 *       to the interlocutor is the business of the one who leads the connection
				 *
				 * @note The state of the closing comes by any of the sides; whether the receiving is over is
				 *       told not by it but by the absence of the received data after a submission
				 *
				 * \~
				 */
				context::error_t close() noexcept;
			public:
				/**
				 * \~russian
				 * @brief Конструктор класса Context
				 *
				 * \~english
				 * @brief Constructor of the class Context
				 *
				 * \~
				 */
				Context() noexcept;
				/**
				 * \~russian
				 * @brief Конструктор копирования
				 *
				 * @note Связь копированию не подлежит: два её списка вели бы одно и то же
				 *       состояние защиты записей, а счётчик записей у него один
				 *
				 * \~english
				 * @brief Copy constructor
				 *
				 * @note The connection is not subject to the copying: two copies of it would lead one and the
				 *       same state of the protection of the records, while the counter of the records of it
				 *       is a single one
				 *
				 * \~
				 */
				Context(const Context &) = delete;
				/**
				 * \~russian
				 * @brief Оператор присваивания
				 *
				 * @return связь, которой присваивается значение
				 *
				 * \~english
				 * @brief Assignment operator
				 *
				 * @return the connection the value is assigned to
				 *
				 * \~
				 */
				Context & operator = (const Context &) = delete;
				/**
				 * \~russian
				 * @brief Деструктор класса Context
				 *
				 * \~english
				 * @brief Destructor of the class Context
				 *
				 * \~
				 */
				~Context() noexcept;
		} context_t;
	};
};

