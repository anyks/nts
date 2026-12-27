/**
 * @file pkcs11.hpp
 * @date 2026-12-11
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
 * @brief Заголовочный файл модуля аппаратного ключа PKCS#11 — операции с ключом,
 *        живущим на токене: подпись, расшифровка и выдача сертификата
 *
 * \~english
 * @brief Header file of the module of the hardware key PKCS#11 — operations with the key
 *        living on a token: signature, decryption and certificate output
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
	 * @brief Пространство имён модуля аппаратного ключа PKCS#11
	 *
	 * @details Модуль держит ту же меру, что и модуль TPM рядом: заголовков PKCS#11
	 *          не подключает, интерфейс Cryptoki объявляет сам, а сам модуль токена
	 *          (libykcs11, OpenSC, SoftHSM) загружает динамически по переданному пути.
	 *          Ключ подписи и расшифровки живёт на токене и наружу не выходит: наружу
	 *          отдаются только открытый сертификат и подпись. Токен ищется по адресу
	 *          pkcs11: в записи RFC 7512 (token, serial, id, label, type), PIN задаёт
	 *          потребитель; без PIN работают только открытые операции.
	 *
	 * \~english
	 * @brief Namespace of the module of the hardware key PKCS#11
	 *
	 * @details The module keeps the same measure as the TPM module nearby: it does not
	 *          include the headers of PKCS#11, it declares the interface of Cryptoki itself,
	 *          and it loads the token module (libykcs11, OpenSC, SoftHSM) dynamically by the
	 *          passed path. The key of the signature and of the decryption lives on the token
	 *          and does not go outside: only the public certificate and the signature are
	 *          given outside. The token is searched by the address pkcs11: in the record
	 *          RFC 7512 (token, serial, id, label, type), the PIN is set by the consumer;
	 *          without a PIN only the open operations work.
	 *
	 * \~
	 */
	namespace pkcs11 {
		/**
		 * \~russian
		 * @brief Схема подписи на токене
		 *
		 * \~english
		 * @brief The scheme of the signature on the token
		 *
		 * \~
		 */
		enum class scheme_t : uint8_t {
			// Схема RSASSA-PKCS1-v1_5: подпись идёт над DigestInfo переданного хеша
			PKCS1 = 0x00, /*!< \~russian RSASSA-PKCS1-v1_5 \~english RSASSA-PKCS1-v1_5 \~ */
			// Схема RSASSA-PSS: соль равна размеру хеша, маска MGF1 на том же хеше
			PSS = 0x01, /*!< \~russian RSASSA-PSS \~english RSASSA-PSS \~ */
			// Схема ECDSA: подпись идёт над сырым хешем сообщения
			ECDSA = 0x02  /*!< \~russian ECDSA \~english ECDSA \~ */
		};
		/**
		 * \~russian
		 * @brief Хеш подписи
		 *
		 * \~english
		 * @brief The hash of the signature
		 *
		 * \~
		 */
		enum class hash_t : uint8_t {
			// Хеш SHA-1: DigestInfo и параметры схем для подписи
			SHA1 = 0x00, /*!< \~russian SHA-1 \~english SHA-1 \~ */
			// Хеш SHA-256: DigestInfo и параметры схем для подписи
			SHA256 = 0x01, /*!< \~russian SHA-256 \~english SHA-256 \~ */
			// Хеш SHA-384: DigestInfo и параметры схем для подписи
			SHA384 = 0x02, /*!< \~russian SHA-384 \~english SHA-384 \~ */
			// Хеш SHA-512: DigestInfo и параметры схем для подписи
			SHA512 = 0x03  /*!< \~russian SHA-512 \~english SHA-512 \~ */
		};
		/**
		 * \~russian
		 * @brief Причины отказа модуля PKCS#11
		 *
		 * \~english
		 * @brief The reasons of the failure of the module PKCS#11
		 *
		 * \~
		 */
		enum class error_t : uint8_t {
			// Отказа не произошло: вызов завершился успешно
			NONE = 0x00, /*!< \~russian Отказа нет \~english There is no failure \~ */
			// Модуль токена не загружен: путь пуст либо библиотека не найдена
			MODULE = 0x01, /*!< \~russian Модуль токена не загружен \~english The token module is not loaded \~ */
			// Интерфейс Cryptoki не получен: модуль не объявляет C_GetFunctionList
			INTERFACE = 0x02, /*!< \~russian Интерфейс Cryptoki не получен \~english The Cryptoki interface is not obtained \~ */
			// Токен по адресу не найден: ни метка, ни серийный номер не совпали
			SLOT = 0x03, /*!< \~russian Токен по адресу не найден \~english The token is not found by the address \~ */
			// Сессия токена не открыта: слот отверг и режим записи, и режим чтения
			SESSION = 0x04, /*!< \~russian Сессия токена не открыта \~english The session of the token is not opened \~ */
			// Вход по PIN отвергнут: PIN неверен либо попытки исчерпаны
			LOGIN = 0x05, /*!< \~russian Вход по PIN отвергнут \~english The login by the PIN is rejected \~ */
			// Объект ключа не найден: на токене нет закрытого ключа по отпечатку
			OBJECT = 0x06, /*!< \~russian Объект ключа не найден \~english The object of the key is not found \~ */
			// Сертификат не получен: объекта сертификата с этим отпечатком нет
			CERTIFICATE = 0x07, /*!< \~russian Сертификат не получен \~english The certificate is not obtained \~ */
			// Подпись не выполнена: механизм либо ключ ответил отказом
			SIGNATURE = 0x08, /*!< \~russian Подпись не выполнена \~english The signature is not made \~ */
			// Расшифровка не выполнена: механизм либо ключ ответил отказом
			DECRYPT = 0x09, /*!< \~russian Расшифровка не выполнена \~english The decryption is not made \~ */
			// Адрес pkcs11: не разобран: запись пуста либо не по RFC 7512
			URI = 0x0A  /*!< \~russian Адрес pkcs11: не разобран \~english The address pkcs11: is not parsed \~ */
		};

		/**
		 * \~russian
		 * @brief Карта, найденная в модуле PKCS#11
		 *
		 * @details Метка и серийный номер карты в записи Cryptoki дополнены пробелами
		 *          до полной длины поля; структура хранит их уже без хвостовых пробелов,
		 *          чтобы по ним собирался адрес pkcs11:serial=… либо pkcs11:token=….
		 *
		 * \~english
		 * @brief A card found in the module PKCS#11
		 *
		 * @details The label and the serial number of the card in the record of Cryptoki are
		 *          padded with spaces to the full length of the field; the structure keeps them
		 *          already without the trailing spaces, so that the address pkcs11:serial=… or
		 *          pkcs11:token=… can be assembled from them.
		 *
		 * \~
		 */
		typedef struct __NTS_SHARED_EXPORT__ Card {
			// Метка карты без хвостовых пробелов
			string label;
			// Серийный номер карты без хвостовых пробелов
			string serial;
			/**
			 * \~russian
			 * @brief Конструктор класса Card
			 *
			 * \~english
			 * @brief Constructor of the class Card
			 *
			 * \~
			 */
			explicit Card() noexcept;
		} card_t;
		/**
		 * \~russian
		 * @brief Класс аппаратного ключа PKCS#11
		 *
		 * @details Класс загружает модуль токена по пути, ищет токен по адресу pkcs11:
		 *          и работает с единственным ключом, привязанным к найденному объекту
		 *          (CKA_ID ключа и сертификата совпадают, как их заводит PIV). Расшифровка
		 *          идёт схемой OAEP с SHA-256 по умолчанию, подпись — по переданному хешу:
		 *          PKCS#1 получает DigestInfo, собранный здесь же, PSS — параметры соли
		 *          в размер хеша, ECDSA — сырой хеш.
		 *
		 * \~english
		 * @brief Class of the hardware key PKCS#11
		 *
		 * @details The class loads the module of the token by the path, searches the token
		 *          by the address pkcs11: and works with the single key bound to the found
		 *          object (the CKA_ID of the key and of the certificate coincide as the PIV
		 *          establishes them). The decryption goes by the scheme OAEP with SHA-256 by
		 *          default, the signature goes by the passed hash: PKCS#1 receives the
		 *          DigestInfo composed here, PSS receives the salt parameters in the size of
		 *          the hash, ECDSA receives the raw hash.
		 *
		 * \~
		 */
		typedef class __NTS_SHARED_EXPORT__ Token {
			private:
				// Номер слота токена
				uint64_t _slot;
				// Описатель сессии токена
				uint64_t _session;
			private:
				// Текст последнего отказа
				string _error;
			private:
				// Отпечаток ключа токена (CKA_ID)
				vector <uint8_t> _id;
			private:
				// Интерфейс Cryptoki загруженного модуля
				void * _interface;
			private:
				/**
				 * \~russian
				 * @brief Метод внутренней части закрытия токена
				 *
				 * \~english
				 * @brief Method of the inner part of closing the token
				 *
				 * \~
				 */
				void closeSession() noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод закрытия токена
				 *
				 * @details Сессия закрывается, владение инициализацией библиотеки
				 *          освобождается (сама библиотека завершается при последнем
				 *          владении), отпечаток прежнего ключа сбрасывается; повторное
				 *          открытие возможно после close. Модуль не выгружается: он остаётся
				 *          загруженным до конца жизни процесса, поскольку фоновые нити
				 *          модуля вправе жить дольше закрытия токена.
				 *
				 * \~english
				 * @brief Method of closing the token
				 *
				 * @details The session is closed, the ownership of the library initialization
				 *          is released (the library itself is finalized at the last ownership),
				 *          the fingerprint of the previous key is dropped; the repeated opening
				 *          is possible after close. The module is not unloaded: it stays loaded
				 *          until the end of the process lifetime, as the background threads of
				 *          the module are entitled to outlive the closing of the token.
				 *
				 * \~
				 */
				void close() noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки готовности токена
				 *
				 * @return признак открытого токена
				 *
				 * \~english
				 * @brief Method of checking the readiness of the token
				 *
				 * @return the sign of the opened token
				 *
				 * \~
				 */
				bool ready() const noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод получения текста последнего отказа
				 *
				 * @return текст последнего отказа
				 *
				 * \~english
				 * @brief Method of getting the text of the last failure
				 *
				 * @return the text of the last failure
				 *
				 * \~
				 */
				const string & error() const noexcept;
				/**
				 * \~russian
				 * @brief Метод получения отпечатка ключа токена
				 *
				 * @return отпечаток CKA_ID найденного ключа
				 *
				 * \~english
				 * @brief Method of getting the fingerprint of the key of the token
				 *
				 * @return the fingerprint CKA_ID of the found key
				 *
				 * \~
				 */
				const vector <uint8_t> & id() const noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод выдачи сертификата ключа
				 *
				 * @param der накопитель, в который кладётся сертификат в DER
				 * @return    признак полученного сертификата
				 *
				 * \~english
				 * @brief Method of the output of the certificate of the key
				 *
				 * @param der the accumulator into which the certificate in DER is put
				 * @return    the sign that the certificate is obtained
				 *
				 * \~
				 */
				bool certificate(vector <uint8_t> & der) noexcept;
				/**
				 * \~russian
				 * @brief Метод выдачи сертификата ключа по отпечатку
				 *
				 * @details Ищет объект сертификата с переданным отпечатком CKA_ID и отдаёт
				 *          его запись в DER; отпечаток берётся из перечисления identities()
				 *          либо из адреса, которым открыт токен.
				 *
				 * @param id  отпечаток ключа CKA_ID
				 * @param der накопитель, в который кладётся сертификат в DER
				 * @return    признак полученного сертификата
				 *
				 * \~english
				 * @brief Method of the output of the certificate of the key by the fingerprint
				 *
				 * @details Searches the object of the certificate with the passed fingerprint CKA_ID
				 *          and outputs its record in DER; the fingerprint is taken from the enumeration
				 *          identities() or from the address the token was opened by.
				 *
				 * @param id  the fingerprint of the key CKA_ID
				 * @param der the accumulator into which the certificate in DER is put
				 * @return    the sign that the certificate is obtained
				 *
				 * \~
				 */
				bool certificate(const vector <uint8_t> & id, vector <uint8_t> & der) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод перечисления отпечатков ключей токена
				 *
				 * @details Перебирает объекты сертификатов открытого токена и собирает их
				 *          отпечатки CKA_ID уникальными; оставляет только те, у которых на
				 *          токене есть закрытый ключ, — остальные для подписи и расшифровки
				 *          непригодны.
				 *
				 * @param ids накопитель, в который кладутся отпечатки ключей
				 * @return    признак собранного перечня
				 *
				 * \~english
				 * @brief Method of the enumeration of the fingerprints of the keys of the token
				 *
				 * @details Iterates the objects of the certificates of the opened token and collects
				 *          their fingerprints CKA_ID uniquely; keeps only those for which the token
				 *          holds a private key — the rest are unfit for the signature and decryption.
				 *
				 * @param ids the accumulator into which the fingerprints of the keys are put
				 * @return    the sign that the list is collected
				 *
				 * \~
				 */
				bool identities(vector <vector <uint8_t>> & ids) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод перечисления карт модуля PKCS#11
				 *
				 * @details Загружает модуль токена по пути, обходит слоты с картами и
				 *          отдаёт метки и серийные номера найденных карт; слоты без метки
				 *          и серийного номера пропускаются, сессия не открывается, вход
				 *          не выполняется — перечисление открытое.
				 *
				 * @param module путь к динамическому модулю PKCS#11
				 * @param list   накопитель, в который кладутся найденные карты
				 * @return       признак собранного перечня
				 *
				 * \~english
				 * @brief Method of the enumeration of the cards of the module PKCS#11
				 *
				 * @details Loads the token module by the path, walks the slots with cards and
				 *          outputs the labels and serial numbers of the found cards; slots without
				 *          a label and a serial number are skipped, no session is opened and no
				 *          login is performed — the enumeration is open.
				 *
				 * @param module the path to the dynamic module PKCS#11
				 * @param list   the accumulator into which the found cards are put
				 * @return       the sign that the list is collected
				 *
				 * \~
				 */
				static bool cards(const string & module, vector <card_t> & list) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод открытия токена
				 *
				 * @details Модуль загружается по пути (libykcs11, opensc-pkcs11, softhsm2),
				 *          токен ищется по адресу pkcs11: записи RFC 7512, затем открывается
				 *          сессия и выполняется вход по PIN, если он передан.
				 *
				 * @param module путь к динамическому модулю PKCS#11
				 * @param uri    адрес токена и ключа в записи RFC 7512
				 * @param pin    PIN пользователя, пусто у открытых операций
				 * @return       признак успешно открытого токена
				 *
				 * \~english
				 * @brief Method of opening the token
				 *
				 * @details The module is loaded by the path (libykcs11, opensc-pkcs11, softhsm2),
				 *          the token is searched by the address pkcs11: of the record RFC 7512,
				 *          then a session is opened and the login by the PIN is performed if it
				 *          is passed.
				 *
				 * @param module the path to the dynamic module PKCS#11
				 * @param uri    the address of the token and of the key in the record RFC 7512
				 * @param pin    the PIN of the user, empty at the open operations
				 * @return       the sign that the token is opened successfully
				 *
				 * \~
				 */
				bool open(const string & module, const string & uri, const char * pin = nullptr) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод расшифровки данных ключом токена
				 *
				 * @param data  зашифрованные данные
				 * @param plain накопитель, в который кладётся открытый текст
				 * @param oaep  признак схемы OAEP с SHA-256, ложь — PKCS#1 v1.5
				 * @return      признак выполненной расшифровки
				 *
				 * \~english
				 * @brief Method of the decryption of the data by the key of the token
				 *
				 * @param data  the encrypted data
				 * @param plain the accumulator into which the plain text is put
				 * @param oaep  the sign of the scheme OAEP with SHA-256, false — PKCS#1 v1.5
				 * @return      the sign that the decryption is made
				 *
				 * \~
				 */
				bool decrypt(const vector <uint8_t> & data, vector <uint8_t> & plain, const bool oaep = true) noexcept;
				/**
				 * \~russian
				 * @brief Метод подписи хеша ключом токена
				 *
				 * @param hash      хеш подписываемого сообщения
				 * @param hashType  вид хеша, из которого собирается DigestInfo для PKCS#1
				 * @param scheme    схема подписи
				 * @param signature накопитель, в который кладётся подпись
				 * @return          признак выполненной подписи
				 *
				 * \~english
				 * @brief Method of the signature of the hash by the key of the token
				 *
				 * @param hash      the hash of the message being signed
				 * @param hashType  the kind of the hash from which the DigestInfo is composed for PKCS#1
				 * @param scheme    the scheme of the signature
				 * @param signature the accumulator into which the signature is put
				 * @return          the sign that the signature is made
				 *
				 * \~
				 */
				bool sign(const vector <uint8_t> & hash, const hash_t hashType, const scheme_t scheme, vector <uint8_t> & signature) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Конструктор класса Token
				 *
				 * \~english
				 * @brief Constructor of the class Token
				 *
				 * \~
				 */
				explicit Token() noexcept;
				/**
				 * \~russian
				 * @brief Деструктор класса Token
				 *
				 * \~english
				 * @brief Destructor of the class Token
				 *
				 * \~
				 */
				~Token() noexcept;
		} token_t;
	};
};
