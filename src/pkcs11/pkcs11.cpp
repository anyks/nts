/**
 * @file pkcs11.cpp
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
 * @brief Модуль аппаратного ключа PKCS#11 — свои объявления Cryptoki, разбор
 *        адреса pkcs11: записи RFC 7512 и операции подписи, расшифровки и
 *        выдачи сертификата ключом, живущим на токене
 *
 * @details Заголовков PKCS#11 модуль не подключает: интерфейс Cryptoki объявлен
 *          здесь по спецификации 2.40 в объёме используемых вызовов, а сам модуль
 *          токена (libykcs11, OpenSC, SoftHSM) загружается динамически по пути,
 *          переданному потребителем. Ключ подписи и расшифровки живёт на токене
 *          и наружу не выходит; наружу отдаются только подпись и сертификат.
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные заголовочные файлы
 */
#include <map>
#include <mutex>
#include <cstdio>
#include <cstring>

/**
 * Системные заголовочные файлы: Windows
 */
#if defined(_WIN32)
	/**
	 * Системный заголовочный файл
	 */
	#include <windows.h>
/**
 * Системные заголовочные файлы: POSIX
 */
#else
	/**
	 * Системный заголовочный файл
	 */
	#include <dlfcn.h>
#endif

/**
 * Подключаем заголовочный файл модуля
 */
#include "pkcs11/pkcs11.hpp"

/**
 * Используем стандартное пространство имён
 */
using namespace std;

/**
 * @brief Пространство имён вспомогательных средств
 *
 */
namespace {
	/**
	 * Пространство имён библиотеки
	 */
	using namespace nts;
	/**
	 * Пространство имён модуля
	 */
	using namespace nts::pkcs11;

	/**
	 * @brief Тип одного байта Cryptoki 2.40 в объёме используемых вызовов
	 *
	 */
	using ck_byte_t = unsigned char;
	/**
	 * @brief Белый знак Cryptoki 2.40 в объёме используемых вызовов
	 *
	 */
	using ck_bbool_t = ck_byte_t;
	/**
	 * @brief Тип длинного целого Cryptoki 2.40 в объёме используемых вызовов
	 *
	 */
	using ck_ulong_t = unsigned long;
	/**
	 * @brief Код возврата Cryptoki 2.40 в объёме используемых вызовов
	 *
	 */
	using ck_rv_t = ck_ulong_t;
	/**
	 * @brief Номер слота Cryptoki 2.40 в объёме используемых вызовов
	 *
	 */
	using ck_slot_id_t = ck_ulong_t;
	/**
	 * @brief Описатель сессии Cryptoki 2.40 в объёме используемых вызовов
	 *
	 */
	using ck_session_handle_t = ck_ulong_t;
	/**
	 * @brief Описатель объекта Cryptoki 2.40 в объёме используемых вызовов
	 *
	 */
	using ck_object_handle_t = ck_ulong_t;
	/**
	 * @brief Флаги вызовов Cryptoki 2.40 в объёме используемых вызовов
	 *
	 */
	using ck_flags_t = ck_ulong_t;
	/**
	 * @brief Вид механизма Cryptoki 2.40 в объёме используемых вызовов
	 *
	 */
	using ck_mechanism_type_t = ck_ulong_t;
	/**
	 * @brief Вид атрибута Cryptoki 2.40 в объёме используемых вызовов
	 *
	 */
	using ck_attribute_type_t = ck_ulong_t;
	/**
	 * @brief Класс объекта Cryptoki 2.40 в объёме используемых вызовов
	 *
	 */
	using ck_object_class_t = ck_ulong_t;
	/**
	 * @brief Вид пользователя Cryptoki 2.40 в объёме используемых вызовов
	 *
	 */
	using ck_user_type_t = ck_ulong_t;

	/**
	 * @brief Структура версии интерфейса
	 *
	 */
	typedef struct ck_version {
		// Старший разряд номера версии интерфейса Cryptoki
		ck_byte_t major = 0;
		// Младший разряд номера версии интерфейса Cryptoki
		ck_byte_t minor = 0;
	} ck_version_t;
	/**
	 * @brief Структура атрибута объекта
	 *
	 * @details Порядок полей задан спецификацией Cryptoki 2.40: вид атрибута,
	 *          адрес значения и длина значения; менять порядок нельзя, модуль
	 *          заполняет поля по этим смещениям.
	 *
	 */
	typedef struct ck_attribute {
		// Вид атрибута по таблице Cryptoki, задающий смысл значения
		ck_attribute_type_t type = 0;
		// Адрес значения атрибута, который заполняет вызывающий
		void * value = nullptr;
		// Длина значения атрибута в октетах, заполняемая Cryptoki
		ck_ulong_t size = 0;
	} ck_attribute_t;
	/**
	 * @brief Структура механизма операции
	 *
	 * @details Порядок полей задан спецификацией Cryptoki 2.40: вид механизма,
	 *          адрес записи параметров и длина записи; менять порядок нельзя.
	 *
	 */
	typedef struct ck_mechanism {
		// Вид механизма операции по таблице Cryptoki
		ck_mechanism_type_t mechanism = 0;
		// Адрес записи параметров механизма либо nullptr при их отсутствии
		void * value = nullptr;
		// Длина записи параметров механизма в октетах
		ck_ulong_t size = 0;
	} ck_mechanism_t;
	/**
	 * @brief Структура параметров схемы RSA-PSS
	 *
	 * @details Порядок полей задан спецификацией Cryptoki 2.40: хеш, функция
	 *          маски и длина соли; менять порядок нельзя.
	 *
	 */
	typedef struct ck_rsa_pkcs_pss_params {
		// Хеш, которым схема порождает маску и соль
		ck_mechanism_type_t hash = 0;
		// Функция порождения маски MGF1 на том же хеше
		ck_mechanism_type_t mask = 0;
		// Длина соли в октетах, равная размеру выбранного хеша
		ck_ulong_t size = 0;
	} ck_rsa_pkcs_pss_params_t;
	/**
	 * @brief Структура параметров схемы RSA-OAEP
	 *
	 * @details Порядок полей задан спецификацией Cryptoki 2.40: хеш, функция
	 *          маски, источник метки, адрес метки и длина метки.
	 *
	 */
	typedef struct ck_rsa_pkcs_oaep_params {
		// Хеш, которым схема порождает маску и метку
		ck_mechanism_type_t hash = 0;
		// Функция порождения маски MGF1 на том же хеше
		ck_mechanism_type_t mask = 0;
		// Источник метки схемы: данные заданы вызывающим
		ck_mechanism_type_t source = 0;
		// Адрес записи метки схемы либо nullptr при её отсутствии
		char * value = nullptr;
		// Длина записи метки схемы в октетах
		ck_ulong_t size = 0;
	} ck_rsa_pkcs_oaep_params_t;
	/**
	 * @brief Структура сведений о токене
	 *
	 * @details Порядок полей задан спецификацией Cryptoki 2.40: текстовые поля,
	 *          флаги, счётчики сессий, длины PIN, память, версии и часы; модуль
	 *          заполняет поля по этим смещениям, менять порядок нельзя.
	 *
	 */
	typedef struct ck_token_info {
		// Метка токена: имя из сведений Cryptoki, дополненное пробелами до полной длины поля
		char label[32];
		// Изготовитель токена по сведениям Cryptoki
		char manufacturerID[32];
		// Модель токена по сведениям Cryptoki
		char model[16];
		// Серийный номер токена, дополненный пробелами до полной длины поля
		char serialNumber[16];
		// Флаги токена: вход, смена PIN и работа с закрытыми объектами
		ck_flags_t flags;
		// Предел числа одновременно открытых сессий
		ck_ulong_t maxSessionCount;
		// Текущее число открытых сессий
		ck_ulong_t sessionCount;
		// Предел числа сессий чтения и записи
		ck_ulong_t maxRwSessionCount;
		// Текущее число сессий чтения и записи
		ck_ulong_t rwSessionCount;
		// Предельная длина PIN в знаках
		ck_ulong_t maxPinSize;
		// Наименьшая допустимая длина PIN в знаках
		ck_ulong_t minPinSize;
		// Объём памяти токена под открытые объекты
		ck_ulong_t totalPublicMemory;
		// Свободная память токена под открытые объекты
		ck_ulong_t freePublicMemory;
		// Объём памяти токена под закрытые объекты
		ck_ulong_t totalPrivateMemory;
		// Свободная память токена под закрытые объекты
		ck_ulong_t freePrivateMemory;
		// Версия изготовления токена
		ck_version_t hardwareVersion;
		// Версия прошивки токена
		ck_version_t firmwareVersion;
		// Часы токена в записи UTC либо пробелы при их отсутствии
		char utcTime[16];
	} ck_token_info_t;
	/**
	 * @brief Структура аргументов инициализации Cryptoki 2.40
	 *
	 * @details Порядок полей задан спецификацией: четыре вызова блокировок
	 *          модуля, флаги и резерв; менять порядок нельзя, модуль читает
	 *          поля по этим смещениям.
	 *
	 */
	typedef struct ck_initialize_args {
		// Вызов создания блокировки модуля либо nullptr
		void * createMutex = nullptr;
		// Вызов уничтожения блокировки модуля либо nullptr
		void * destroyMutex = nullptr;
		// Вызов захвата блокировки модуля либо nullptr
		void * lockMutex = nullptr;
		// Вызов освобождения блокировки модуля либо nullptr
		void * unlockMutex = nullptr;
		// Флаги инициализации: собственная блокировка модуля задаёт синхронизацию
		ck_flags_t flags = 0;
		// Резерв: всегда nullptr по спецификации
		void * reserved = nullptr;
	} ck_initialize_args_t;
	/**
	 * @brief Список функций модуля Cryptoki по порядку спецификации 2.40
	 *
	 * @details Порядок членов задан спецификацией и менять его нельзя: модуль
	 *          отдаёт указатель на эту запись, и вызов читается по смещению.
	 *          Объявлен до signFinal включительно, дальше список не читается;
	 *          неиспользуемые вызовы объявлены одинаковой заглушкой — важен
	 *          лишь их размер.
	 *
	 */
	typedef struct ck_function_list {
		// Номер версии интерфейса Cryptoki, объявленный загруженным модулем
		ck_version_t version;
		// Инициализируем библиотеку Cryptoki: первый вызов до любой работы с токеном
		ck_rv_t (* initialize)(void *);
		// Завершаем работу библиотеки Cryptoki и освобождение её состояния
		ck_rv_t (* finalize)(void *);
		// Сведения о библиотеке Cryptoki: изготовитель и версия
		ck_rv_t (* getInfo)(void);
		// Список функций Cryptoki: точка входа загруженного модуля
		ck_rv_t (* getFunctionList)(void);
		// Список слотов: все либо только занятые токенами
		ck_rv_t (* getSlotList)(ck_bbool_t, ck_slot_id_t *, ck_ulong_t *);
		// Сведения о слоте: описание и флаги аппаратной части
		ck_rv_t (* getSlotInfo)(void);
		// Сведения о токене: метка, серийный номер и версии
		ck_rv_t (* getTokenInfo)(ck_slot_id_t, ck_token_info_t *);
		// Список механизмов, которые поддерживает токен
		ck_rv_t (* getMechanismList)(void);
		// Сведения о механизме: разрядность ключа и допустимые операции
		ck_rv_t (* getMechanismInfo)(void);
		// Инициализируем токен: метка и первичный PIN
		ck_rv_t (* initToken)(void);
		// Инициализируем PIN пользователя в открытой сессии
		ck_rv_t (* initPIN)(void);
		// Смена PIN пользователя в открытой сессии
		ck_rv_t (* setPIN)(void);
		// Открываем сессиу с токеном: только чтение либо чтение и запись
		ck_rv_t (* openSession)(ck_slot_id_t, ck_flags_t, void *, void *, ck_session_handle_t *);
		// Закрытие ранее открытой сессии с токеном
		ck_rv_t (* closeSession)(ck_session_handle_t);
		// Закрываем всехи сессий, открытых приложением с этим токеном
		ck_rv_t (* closeAllSessions)(void);
		// Сведения о сессии: слот, состояние и флаги
		ck_rv_t (* getSessionInfo)(void);
		// Состояние открытой операции для переноса в другую сессию
		ck_rv_t (* getOperationState)(void);
		// Установка ранее снятого состояния операции
		ck_rv_t (* setOperationState)(void);
		// Вход пользователя на токен по PIN либо иному секрету
		ck_rv_t (* login)(ck_session_handle_t, ck_user_type_t, const char *, ck_ulong_t);
		// Выход пользователя и закрытие доступа к закрытым объектам
		ck_rv_t (* logout)(void);
		// Создание объекта на токене: ключа, сертификата либо данных
		ck_rv_t (* createObject)(void);
		// Копируем существующий объект на токене
		ck_rv_t (* copyObject)(void);
		// Уничтожение объекта на токене
		ck_rv_t (* destroyObject)(void);
		// Размер объекта на токене в октетах
		ck_rv_t (* getObjectSize)(void);
		// Читаем значение атрибута найденного объекта
		ck_rv_t (* getAttributeValue)(ck_session_handle_t, ck_object_handle_t, ck_attribute_t *, ck_ulong_t);
		// Записываем значение атрибута найденного объекта
		ck_rv_t (* setAttributeValue)(void);
		// Открываем поисок объектов по шаблону атрибутов
		ck_rv_t (* findObjectsInit)(ck_session_handle_t, ck_attribute_t *, ck_ulong_t);
		// Выдаём очереднойы порции найденных объектов
		ck_rv_t (* findObjects)(ck_session_handle_t, ck_object_handle_t *, ck_ulong_t, ck_ulong_t *);
		// Завершаем поисок объектов и освобождение его состояния
		ck_rv_t (* findObjectsFinal)(ck_session_handle_t);
		// Открываем шифрование выбранным механизмом и ключом
		ck_rv_t (* encryptInit)(void);
		// Шифрование данных одним вызовом
		ck_rv_t (* encrypt)(void);
		// Продолжаем шифрование порциями
		ck_rv_t (* encryptUpdate)(void);
		// Завершаем шифрование и выдача последней порции
		ck_rv_t (* encryptFinal)(void);
		// Открываем расшифровку выбранным механизмом и ключом
		ck_rv_t (* decryptInit)(ck_session_handle_t, ck_mechanism_t *, ck_object_handle_t);
		// Расшифровка данных одним вызовом
		ck_rv_t (* decrypt)(ck_session_handle_t, ck_byte_t *, ck_ulong_t, ck_byte_t *, ck_ulong_t *);
		// Продолжаем расшифровку порциями
		ck_rv_t (* decryptUpdate)(void);
		// Завершаем расшифровку и выдача последней порции
		ck_rv_t (* decryptFinal)(void);
		// Открываем хеширование выбранным механизмом
		ck_rv_t (* digestInit)(void);
		// Хеширование данных одним вызовом
		ck_rv_t (* digest)(void);
		// Продолжаем хеширование порциями
		ck_rv_t (* digestUpdate)(void);
		// Примешивание ключа токена к открытому хешированию
		ck_rv_t (* digestKey)(void);
		// Завершаем хеширование и выдача значения
		ck_rv_t (* digestFinal)(void);
		// Открываем подписю выбранным механизмом и ключом
		ck_rv_t (* signInit)(ck_session_handle_t, ck_mechanism_t *, ck_object_handle_t);
		// Подпись данных одним вызовом
		ck_rv_t (* sign)(ck_session_handle_t, ck_byte_t *, ck_ulong_t, ck_byte_t *, ck_ulong_t *);
		// Продолжаем подписю порциями
		ck_rv_t (* signUpdate)(void);
		// Завершаем подписю и выдача её значения
		ck_rv_t (* signFinal)(void);
	} ck_function_list_t;

	/**
	 * @brief Признак сессии Cryptoki с правом записи объектов на токен
	 *
	 */
	static constexpr ck_flags_t CKF_RW_SESSION = 0x00000002;
	/**
	 * @brief Признак сессии Cryptoki с последовательным доступом к объектам токена
	 *
	 */
	static constexpr ck_flags_t CKF_SERIAL_SESSION = 0x00000004;
	/**
	 * @brief Признак собственной блокировки модуля при инициализации Cryptoki
	 *
	 */
	static constexpr ck_flags_t CKF_OS_LOCKING_OK = 0x00000008;

	/**
	 * @brief Вид входящего пользователя токена: обычный пользователь
	 *
	 */
	static constexpr ck_user_type_t CKU_USER = 0x00000001;

	/**
	 * @brief Класс объекта Cryptoki: сертификат открытого ключа
	 *
	 */
	static constexpr ck_object_class_t CKO_CERTIFICATE = 0x00000001;
	/**
	 * @brief Класс объекта Cryptoki: закрытый ключ
	 *
	 */
	static constexpr ck_object_class_t CKO_PRIVATE_KEY = 0x00000003;

	/**
	 * @brief Атрибут Cryptoki: класс объекта
	 *
	 */
	static constexpr ck_attribute_type_t CKA_CLASS = 0x00000000;
	/**
	 * @brief Атрибут Cryptoki: значение объекта
	 *
	 */
	static constexpr ck_attribute_type_t CKA_VALUE = 0x00000011;
	/**
	 * @brief Атрибут Cryptoki: отпечаток ключа, связывающий ключ и сертификат
	 *
	 */
	static constexpr ck_attribute_type_t CKA_ID = 0x00000102;

	/**
	 * @brief Механизм RSASSA-PKCS1-v1_5 над готовым DigestInfo
	 *
	 */
	static constexpr ck_mechanism_type_t CKM_RSA_PKCS = 0x00000001;
	/**
	 * @brief Механизм RSA-OAEP с хешем и маской по параметрам
	 *
	 */
	static constexpr ck_mechanism_type_t CKM_RSA_PKCS_OAEP = 0x00000009;
	/**
	 * @brief Механизм RSASSA-PSS с солью и маской по параметрам
	 *
	 */
	static constexpr ck_mechanism_type_t CKM_RSA_PKCS_PSS = 0x0000000D;
	/**
	 * @brief Механизм ECDSA над сырым хешем сообщения
	 *
	 */
	static constexpr ck_mechanism_type_t CKM_ECDSA = 0x00001041;
	/**
	 * @brief Хеш SHA-1 для параметров схем и DigestInfo
	 *
	 */
	static constexpr ck_mechanism_type_t CKM_SHA_1 = 0x00000220;
	/**
	 * @brief Хеш SHA-256 для параметров схем и DigestInfo
	 *
	 */
	static constexpr ck_mechanism_type_t CKM_SHA256 = 0x00000250;
	/**
	 * @brief Хеш SHA-384 для параметров схем и DigestInfo
	 *
	 */
	static constexpr ck_mechanism_type_t CKM_SHA384 = 0x00000260;
	/**
	 * @brief Хеш SHA-512 для параметров схем и DigestInfo
	 *
	 */
	static constexpr ck_mechanism_type_t CKM_SHA512 = 0x00000270;

	/**
	 * @brief Функция порождения маски MGF1 на хеше SHA-1
	 *
	 */
	static constexpr ck_mechanism_type_t CKG_MGF1_SHA1 = 0x00000001;
	/**
	 * @brief Функция порождения маски MGF1 на хеше SHA-256
	 *
	 */
	static constexpr ck_mechanism_type_t CKG_MGF1_SHA256 = 0x00000002;
	/**
	 * @brief Функция порождения маски MGF1 на хеше SHA-384
	 *
	 */
	static constexpr ck_mechanism_type_t CKG_MGF1_SHA384 = 0x00000003;
	/**
	 * @brief Функция порождения маски MGF1 на хеше SHA-512
	 *
	 */
	static constexpr ck_mechanism_type_t CKG_MGF1_SHA512 = 0x00000004;

	/**
	 * @brief Источник метки OAEP: данные заданы вызывающим
	 *
	 */
	static constexpr ck_mechanism_type_t CKZ_DATA_SPECIFIED = 0x00000001;

	/**
	 * @brief Код возврата Cryptoki: вызов завершился успехом
	 *
	 */
	static constexpr ck_rv_t CKR_OK = 0x00000000;
	/**
	 * @brief Код возврата Cryptoki: пользователь уже вошёл на токен
	 *
	 */
	static constexpr ck_rv_t CKR_USER_ALREADY_LOGGED_IN = 0x00000100;
	/**
	 * @brief Код возврата Cryptoki: библиотека уже инициализирована ранее
	 *
	 */
	static constexpr ck_rv_t CKR_CRYPTOKI_ALREADY_INITIALIZED = 0x00000191;

	/**
	 * @brief Длины подготовительных блоков DigestInfo
	 *
	 */
	static constexpr const size_t DIGEST_INFO_SIZE[] = {
		// Блок SHA-1
		15,
		// Блок SHA-256
		19,
		// Блок SHA-384
		19,
		// Блок SHA-512
		19
	};
	/**
	 * @brief Размеры хешей по видам
	 *
	 */
	static constexpr const size_t HASH_SIZE[] = {
		// Хеш SHA-1
		20,
		// Хеш SHA-256
		32,
		// Хеш SHA-384
		48,
		// Хеш SHA-512
		64
	};
	/**
	 * @brief Подготовительные блоки DigestInfo схемы PKCS#1
	 *
	 */
	static constexpr const char * DIGEST_INFO[] = {
		// Блок SHA-1
		"\x30\x21\x30\x09\x06\x05\x2B\x0E\x03\x02\x1A\x05\x00\x04\x14",
		// Блок SHA-256
		"\x30\x31\x30\x0D\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20",
		// Блок SHA-384
		"\x30\x41\x30\x0D\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\x04\x30",
		// Блок SHA-512
		"\x30\x51\x30\x0D\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40"
	};

	/**
	 * @brief Состояние общей сериализации вызовов Cryptoki в процессе
	 *
	 * @details Спецификация Cryptoki 2.40 возлагает на приложение одну обязанность:
	 *          во время C_Finalize ни один другой поток не должен находиться внутри
	 *          вызова Cryptoki. Все вызовы модуля потому идут под одним рекурсивным
	 *          мьютексом, а инициализация считается владениями по загруженным
	 *          модулям: завершение библиотеки выполняется при последнем владении,
	 *          всё ещё под тем же мьютексом.
	 *
	 */
	typedef struct Guard {
		// Мьютекс всех вызовов Cryptoki процесса
		std::mutex mutex;
		// Число живых владений инициализацией по описателям модулей
		map <void *, size_t> counts;
	} guard_t;

	/**
	 * @brief Функция записи текста последнего отказа с кодом возврата Cryptoki
	 *
	 * @param call   имя вызова Cryptoki
	 * @param status код возврата вызова
	 * @param text   накопитель текста отказа
	 *
	 */
	static __NTS_INLINE__ void __nts_rv__(const char * call, const ck_rv_t status, string & text) noexcept {
		// Буфер текста отказа
		char buffer[96];
		// Собираем текст отказа с кодом возврата
		::snprintf(buffer, sizeof(buffer), "%s status=0x%08lX", call, static_cast <unsigned long> (status));
		// Запоминаем текст отказа
		text = buffer;
	}
	/**
	 * @brief Функция проверки шестнадцатеричного знака
	 *
	 * @param sign проверяемый знак
	 * @return     признак шестнадцатеричного знака
	 *
	 */
	static constexpr bool __nts_ishex__(const char sign) noexcept {
		// Проверяем разряды цифр, строчных и заглавных знаков
		return (((sign >= '0') && (sign <= '9')) || ((sign >= 'a') && (sign <= 'f')) || ((sign >= 'A') && (sign <= 'F')));
	}
	/**
	 * @brief Функция раскрытия процентной записи адреса RFC 7512
	 *
	 * @param text запись с процентными кодами
	 * @return     раскрытая запись
	 *
	 */
	static __NTS_INLINE__ string __nts_unescape__(const string & text) noexcept {
		// Результат раскрытия
		string result;
		// Резервируем место под результат
		result.reserve(text.size());
		/**
		 * Перебираем знаки записи
		 */
		for(size_t i = 0; i < text.size(); i++){
			// Если знак начинает процентный код и код полон
			if((text[i] == '%') && ((i + 2) < text.size())){
				// Старший знак кода
				const char hiSign = text[i + 1];
				// Младший знак кода
				const char loSign = text[i + 2];
				// Если оба знака шестнадцатеричные
				if(::__nts_ishex__(hiSign) && ::__nts_ishex__(loSign)){
					// Значение старшего разряда
					const uint8_t high = ((hiSign <= '9') ? (hiSign - '0') : ((hiSign | 0x20) - 'a' + 10));
					// Значение младшего разряда
					const uint8_t low = ((loSign <= '9') ? (loSign - '0') : ((loSign | 0x20) - 'a' + 10));
					// Дописываем раскрытый знак
					result.push_back(static_cast <char> ((high << 4) | low));
					// Перескакиваем код
					i += 2;
					// Переходим к следующему знаку
					continue;
				}
			}
			// Дописываем знак как есть
			result.push_back(text[i]);
		}
		// Выводим результат
		return result;
	}
	/**
	 * @brief Функция разбора адреса pkcs11: записи RFC 7512
	 *
	 * @param uri    адрес токена и ключа
	 * @param token  метка токена
	 * @param serial серийный номер токена
	 * @param id     отпечаток ключа
	 * @param label  метка объекта
	 * @return       признак разобранного адреса
	 *
	 */
	static __NTS_INLINE__ bool __nts_uri__(const string & uri, string & token, string & serial, vector <uint8_t> & id, string & label) noexcept {
		// Если адрес не задан
		if(uri.empty())
			// Адрес не разобран
			return false;
		// Если адрес не в записи pkcs11:
		if(uri.compare(0, 7, "pkcs11:") != 0)
			// Адрес не разобран
			return false;
		// Начало очередного поля
		size_t begin = 7;
		/**
		 * Перебираем поля адреса
		 */
		while(begin < uri.size()){
			// Конец очередного поля
			const size_t end = uri.find_first_of(";?", begin);
			// Берём очередное поле
			const string field = uri.substr(begin, ((end == string::npos) ? string::npos : (end - begin)));
			// Позиция равенства в поле
			const size_t assign = field.find('=');
			// Если равенство в поле найдено
			if(assign != string::npos){
				// Имя поля
				const string name = field.substr(0, assign);
				// Значение поля
				const string value = field.substr(assign + 1);
				// Если поле задаёт метку токена
				if(name == "token")
					// Запоминаем метку токена
					token = ::__nts_unescape__(value);
				// Если поле задаёт серийный номер токена
				else if(name == "serial")
					// Запоминаем серийный номер
					serial = ::__nts_unescape__(value);
				// Если поле задаёт метку объекта
				else if(name == "object")
					// Запоминаем метку объекта
					label = ::__nts_unescape__(value);
				// Если поле задаёт отпечаток ключа
				else if(name == "id"){
					// Раскрытая запись отпечатка
					const string bytes = ::__nts_unescape__(value);
					// Запоминаем отпечаток октетами
					id.assign(bytes.begin(), bytes.end());
				}
			}
			// Если полей больше нет
			if(end == string::npos)
				// Выходим из цикла
				break;
			// Переходим к следующему полю
			begin = end + 1;
		}
		// Адрес разобран
		return true;
	}
	/**
	 * @brief Функция сверки метки токена из сведений Cryptoki с искомой
	 *
	 * @details Метка в сведениях дополнена пробелами до полной длины, поэтому
	 *          сверка идёт по значащей части без хвостовых пробелов.
	 *
	 * @param field  поле метки из сведений о токене
	 * @param size   полная длина поля
	 * @param wanted искомая метка
	 * @return       признак совпадения
	 *
	 */
	static __NTS_INLINE__ bool __nts_label__(const char * field, const size_t size, const string & wanted) noexcept {
		// Если искомая метка не задана
		if(wanted.empty())
			// Совпадение не требуется
			return true;
		// Значащая длина метки
		size_t length = size;
		/**
		 * Отбрасываем хвостовые пробелы метки
		 */
		while((length > 0) && (field[length - 1] == ' '))
			// Укорачиваем значащую часть
			length--;
		// Сверяем значащую часть с искомой меткой
		return (wanted.size() == length) && (::memcmp(field, wanted.data(), length) == 0);
	}
	/**
	 * @brief Функция снятия хвостовых пробелов поля сведений Cryptoki
	 *
	 * @details Текстовые поля сведений о карте дополнены пробелами до полной длины,
	 *          поэтому значащая часть отдаётся без хвостовых пробелов
	 *
	 * @param field поле сведений Cryptoki
	 * @param size  полная длина поля
	 * @return      значащая часть поля
	 *
	 */
	static __NTS_INLINE__ string __nts_trim__(const char * field, const size_t size) noexcept {
		// Значащая длина поля
		size_t length = size;
		/**
		 * Отбрасываем хвостовые пробелы поля
		 */
		while((length > 0) && (field[length - 1] == ' '))
			// Укорачиваем значащую часть
			length--;
		// Выводим значащую часть поля
		return string(field, length);
	}
	/**
	 * @brief Функция загрузки модуля токена по пути
	 *
	 * @param module путь к динамическому модулю PKCS#11
	 * @return       указатель на загруженный модуль либо nullptr
	 *
	 */
	static __NTS_INLINE__ void * __nts_load__(const string & module) noexcept {
		// Если путь не задан
		if(module.empty())
			// Модуль не загружен
			return nullptr;
		/**
		 * Загрузка модуля средствами Windows
		 */
		#if defined(_WIN32)
			// Загружаем модуль средствами Windows
			return reinterpret_cast <void *> (::LoadLibraryA(module.c_str()));
		/**
		 * Загрузка модуля средствами POSIX
		 */
		#else
			// Загружаем модуль средствами POSIX
			return ::dlopen(module.c_str(), RTLD_NOW | RTLD_LOCAL);
		#endif
	}
	/**
	 * @brief Функция выгрузки модуля токена
	 *
	 * @param module указатель на загруженный модуль
	 *
	 */
	static __NTS_INLINE__ void __nts_unload__(void * module) noexcept {
		// Если модуль загружен
		if(module != nullptr){
			/**
			 * Выгрузка модуля средствами Windows
			 */
			#if defined(_WIN32)
				// Выгружаем модуль средствами Windows
				::FreeLibrary(reinterpret_cast <HMODULE> (module));
			/**
			 * Выгрузка модуля средствами POSIX
			 */
			#else
				// Выгружаем модуль средствами POSIX
				::dlclose(module);
			#endif
		}
	}
	/**
	 * @brief Функция поиска адреса вызова в загруженном модуле
	 *
	 * @param module указатель на загруженный модуль
	 * @param name   имя вызова
	 * @return       адрес вызова либо nullptr
	 *
	 */
	static __NTS_INLINE__ void * __nts_symbol__(void * module, const char * name) noexcept {
		/**
		 * Поиск вызова средствами Windows
		 */
		#if defined(_WIN32)
			// Ищем вызов средствами Windows
			return reinterpret_cast <void *> (::GetProcAddress(reinterpret_cast <HMODULE> (module), name));
		/**
		 * Поиск вызова средствами POSIX
		 */
		#else
			// Ищем вызов средствами POSIX
			return ::dlsym(module, name);
		#endif
	}
	/**
	 * @brief Функция получения списка функций Cryptoki загруженного модуля
	 *
	 * @param module указатель на загруженный модуль
	 * @return       список функций либо nullptr
	 *
	 */
	static __NTS_INLINE__ ck_function_list_t * __nts_list__(void * module) noexcept {
		// Указатель на вызов получения списка
		ck_rv_t (* getList)(ck_function_list_t **) = nullptr;
		// Ищем вызов получения списка функций
		void * symbol = ::__nts_symbol__(module, "C_GetFunctionList");
		// Если вызов не найден
		if(symbol == nullptr)
			// Список функций не получен
			return nullptr;
		// Приводим вызов к его записи
		::memcpy(&getList, &symbol, sizeof(getList));
		// Список функций модуля
		ck_function_list_t * list = nullptr;
		// Запрашиваем список функций у модуля
		if(getList(&list) != CKR_OK)
			// Список функций не получен
			return nullptr;
		// Выводим список функций
		return list;
	}
	/**
	 * @brief Функция инициализации библиотеки Cryptoki с собственной блокировкой модуля
	 *
	 * @details Вызовы блокировок не задаются: признак CKF_OS_LOCKING_OK отдаёт
	 *          синхронизацию самому модулю; без него модуль вправе считать
	 *          приложение однопоточным.
	 *
	 * @param list список функций Cryptoki загруженного модуля
	 * @return     код возврата инициализации
	 *
	 */
	static __NTS_INLINE__ ck_rv_t __nts_initialize__(ck_function_list_t * list) noexcept {
		// Аргументы инициализации: блокировки свои, флаги задают собственную
		ck_initialize_args_t args;
		// Признак собственной блокировки модуля задаёт синхронизацию модулю
		args.flags = CKF_OS_LOCKING_OK;
		// Инициализируем библиотеку Cryptoki
		return list->initialize(&args);
	}
	/**
	 * @brief Функция получения состояния общей сериализации
	 *
	 * @return указатель на состояние
	 *
	 */
	static __NTS_INLINE__ guard_t * __nts_guard__() noexcept {
		// Состояние сериализации: одно на процесс
		static guard_t guard;
		// Выводим указатель на состояние
		return &guard;
	}
	/**
	 * @brief Функция занятия владения инициализацией модуля
	 *
	 * @details Вызывается под мьютексом состояния. Первое владение инициализирует
	 *          библиотеку с собственной блокировкой модуля; уже инициализированная
	 *          потребителем библиотека считается инициализацией состоявшейся.
	 *
	 * @param module описатель загруженного модуля
	 * @param list   список функций Cryptoki загруженного модуля
	 * @return       код возврата инициализации: CKR_OK при состоявшемся владении
	 *
	 */
	static __NTS_INLINE__ ck_rv_t __nts_retain__(void * module, ck_function_list_t * list) noexcept {
		// Число живых владений инициализацией модуля
		size_t & count = ::__nts_guard__()->counts[module];
		// Если модуль ещё не инициализирован
		if(count == 0){
			// Инициализируем библиотеку с собственной блокировкой модуля
			ck_rv_t status = ::__nts_initialize__(list);
			// Уже инициализированная потребителем — состоявшаяся инициализация
			if(status == CKR_CRYPTOKI_ALREADY_INITIALIZED)
				// Считаем инициализацию состоявшейся
				status = CKR_OK;
			// Если инициализация не состоялась, владения нет
			if(status != CKR_OK)
				// Выводим отказ владения
				return status;
		}
		// Запоминаем ещё одно владение инициализацией
		count++;
		// Выводим успешность владения
		return CKR_OK;
	}
	/**
	 * @brief Функция освобождения владения инициализацией модуля
	 *
	 * @details Вызывается под мьютексом состояния. При последнем владении
	 *          библиотека завершается; модуль при этом не выгружается.
	 *
	 * @param module описатель загруженного модуля
	 * @param list   список функций Cryptoki загруженного модуля
	 *
	 */
	static __NTS_INLINE__ void __nts_release__(void * module, ck_function_list_t * list) noexcept {
		// Ищем счётчик владений модуля в состоянии
		map <void *, size_t>::iterator item = ::__nts_guard__()->counts.find(module);
		// Если счётчика нет, освобождать нечего
		if(item == ::__nts_guard__()->counts.end())
			// Прерываем освобождение
			return;
		// Если владение ещё живо, отдаём одно владение
		if(item->second > 0)
			// Отдаём одно владение инициализацией
			item->second--;
		// Если владений не осталось, завершаем библиотеку
		if(item->second == 0)
			// Завершаем работу библиотеки
			list->finalize(nullptr);
	}
};

/**
 * @brief Конструктор класса Card
 *
 */
nts::pkcs11::Card::Card() noexcept : label{""}, serial{""} {}

/**
 * @brief Метод внутренней части закрытия токена: вызывается под мьютексом состояния
 *
 */
void nts::pkcs11::Token::closeSession() noexcept {
	// Если модуль загружен
	if(this->_interface != nullptr){
		// Получаем список функций Cryptoki
		ck_function_list_t * list = ::__nts_list__(this->_interface);
		/**
		 * Список функций получен — закрываем сессию и отдаём владение.
		 * Модуль не выгружается: фоновые нити модуля вправе жить дальше
		 * закрытия токена, а выгрузка оставила бы их по адресу без кода
		 */
		if(list != nullptr){
			// Выходим из сеанса пользователя
			if(this->_session != 0)
				// Закрываем сессию токена
				list->closeSession(this->_session);
			// Отдаём владение инициализацией модуля
			::__nts_release__(this->_interface, list);
		}
	}
	// Сбрасываем номер слота
	this->_slot = 0;
	// Сбрасываем описатель сессии
	this->_session = 0;
	// Сбрасываем указатель модуля: сама библиотека остаётся загруженной
	this->_interface = nullptr;
	// Сбрасываем отпечаток ключа
	this->_id.clear();
}
/**
 * @brief Метод закрытия токена
 *
 */
void nts::pkcs11::Token::close() noexcept {
	// Все вызовы Cryptoki процесса идут под одним мьютексом состояния
	lock_guard <std::mutex> lock(::__nts_guard__()->mutex);
	// Закрываем токен внутренней частью под захваченным мьютексом
	this->closeSession();
}
/**
 * @brief Метод проверки готовности токена
 *
 * @return признак открытого токена
 *
 */
bool nts::pkcs11::Token::ready() const noexcept {
	// Токен готов, если модуль загружен и сессия открыта
	return (this->_interface != nullptr) && (this->_session != 0);
}
/**
 * @brief Метод получения текста последнего отказа
 *
 * @return текст последнего отказа
 *
 */
const string & nts::pkcs11::Token::error() const noexcept {
	// Выводим текст последнего отказа
	return this->_error;
}
/**
 * @brief Метод получения отпечатка ключа токена
 *
 * @return отпечаток CKA_ID найденного ключа
 *
 */
const vector <uint8_t> & nts::pkcs11::Token::id() const noexcept {
	// Выводим отпечаток ключа
	return this->_id;
}
/**
 * @brief Метод выдачи сертификата ключа
 *
 * @param der накопитель, в который кладётся сертификат в DER
 * @return    признак полученного сертификата
 *
 */
bool nts::pkcs11::Token::certificate(vector <uint8_t> & der) noexcept {
	// Сертификат ищется по отпечатку открытого ключа токена
	return this->certificate(this->_id, der);
}
/**
 * @brief Метод выдачи сертификата ключа
 *
 * @param der накопитель, в который кладётся сертификат в DER
 * @return    признак полученного сертификата
 *
 */
bool nts::pkcs11::Token::certificate(const vector <uint8_t> & id, vector <uint8_t> & der) noexcept {
	// Все вызовы Cryptoki процесса идут под одним мьютексом состояния
	lock_guard <std::mutex> lock(::__nts_guard__()->mutex);
	// Сбрасываем прежний сертификат
	der.clear();
	// Очищаем текст последнего отказа
	this->_error.clear();
	/**
	 * Токен не открыт либо отпечаток ключа не известен — сообщаем об отказе
	 */
	if(!this->ready() || id.empty()){
		// Запоминаем отказ готовности
		this->_error = (!this->ready() ? "the token is not opened" : "the fingerprint of the key is not known");
		// Выводим результат
		return false;
	}
	// Класс искомого объекта
	ck_object_class_t kind = CKO_CERTIFICATE;
	// Список функций Cryptoki
	ck_function_list_t * list = ::__nts_list__(this->_interface);
	// Шаблон поиска сертификата
	ck_attribute_t search[2] = {{CKA_CLASS, nullptr, 0}, {CKA_ID, nullptr, 0}};
	// Заполняем класс искомого объекта
	search[0].value = &kind;
	// Заполняем длину класса
	search[0].size = sizeof(kind);
	// Отпечаток искомого сертификата
	search[1].value = this->_id.data();
	// Длина отпечатка искомого сертификата
	search[1].size = static_cast <ck_ulong_t> (this->_id.size());
	// Открываем поиск сертификата
	ck_rv_t status = list->findObjectsInit(this->_session, search, 2);
	/**
	 * Поиск сертификата не открыт — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ поиска сертификата
		::__nts_rv__("findObjectsInit", status, this->_error);
		// Выводим результат
		return false;
	}
	// Число найденных сертификатов
	ck_ulong_t foundCount = 0;
	// Описатель найденного сертификата
	ck_object_handle_t handle = 0;
	// Ищем сертификат по шаблону
	status = list->findObjects(this->_session, &handle, 1, &foundCount);
	// Завершаем поиск сертификата
	list->findObjectsFinal(this->_session);
	/**
	 * Сертификат не найден — сообщаем об отказе
	 */
	if((status != CKR_OK) || (foundCount == 0)){
		// Текст отказа
		if(status != CKR_OK)
			// Запоминаем отказ поиска сертификата
			::__nts_rv__("findObjects", status, this->_error);
		// Сертификат на токене не найден
		else this->_error = "the certificate of the token is not found";
		// Выводим результат
		return false;
	}
	// Атрибут значения сертификата
	ck_attribute_t value = {CKA_VALUE, nullptr, 0};
	// Запрашиваем длину значения сертификата
	status = list->getAttributeValue(this->_session, handle, &value, 1);
	/**
	 * Длина значения сертификата не получена — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ длины сертификата
		::__nts_rv__("getAttributeValue", status, this->_error);
		// Выводим результат
		return false;
	}
	// Резервируем место под сертификат
	der.resize(value.size);
	// Заполняем значение сертификата
	value.value = der.data();
	// Запрашиваем значение сертификата
	status = list->getAttributeValue(this->_session, handle, &value, 1);
	/**
	 * Значение сертификата не получено — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ значения сертификата
		::__nts_rv__("getAttributeValue", status, this->_error);
		// Сбрасываем неполный сертификат
		der.clear();
		// Выводим результат
		return false;
	}
	// Укорачиваем сертификат до полученной длины
	der.resize(value.size);
	// Сертификат получен
	return true;
}
/**
 * @brief Метод перечисления отпечатков ключей токена
 *
 * @details Перебирает сертификаты открытого токена, собирает их отпечатки CKA_ID
 *          уникальными и оставляет только те, у которых есть закрытый ключ.
 *
 * @param ids накопитель, в который кладутся отпечатки ключей
 * @return    признак собранного перечня
 *
 */
bool nts::pkcs11::Token::identities(vector <vector <uint8_t>> & ids) noexcept {
	// Все вызовы Cryptoki процесса идут под одним мьютексом состояния
	lock_guard <std::mutex> lock(::__nts_guard__()->mutex);
	// Очищаем текст последнего отказа и прежний перечень
	this->_error.clear();
	// Сбрасываем прежний перечень отпечатков
	ids.clear();
	// На токене без открытой сессии перечислять нечего
	if(!this->ready()){
		// Запоминаем отказ готовности
		this->_error = "the token is not opened";
		// Сообщаем об отказе
		return false;
	}
	// Список функций Cryptoki
	ck_function_list_t * list = ::__nts_list__(this->_interface);
	// Шаблон поиска сертификатов: только класс объекта
	ck_attribute_t search = {0};
	// Класс искомого объекта
	ck_object_class_t kind = CKO_CERTIFICATE;
	// Заполняем класс искомого объекта
	search.type = CKA_CLASS;
	// Адрес значения класса
	search.value = &kind;
	// Длина значения класса
	search.size = sizeof(kind);
	// Открываем поиск сертификатов
	ck_rv_t status = list->findObjectsInit(this->_session, &search, 1);
	/**
	 * Поиск сертификатов не открыт — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ поиска
		::__nts_rv__("findObjectsInit", status, this->_error);
		// Сообщаем об отказе
		return false;
	}
	// Число найденных объектов порции
	ck_ulong_t count = 0;
	// Описатели найденных сертификатов порцией
	ck_object_handle_t handles[16];
	/**
	 * Выбираем сертификаты порциями до исчерпания
	 */
	do {
		// Запрашиваем очередную порцию объектов
		status = list->findObjects(this->_session, handles, 16, &count);
		// Если запрос отвергнут, поиск прекращаем
		if(status != CKR_OK)
			// Выходим из цикла
			break;
		/**
		 * Перебираем объекты порции
		 */
		for(ck_ulong_t i = 0; i < count; i++){
			// Атрибут отпечатка очередного сертификата
			ck_attribute_t id = {0};
			// Заполняем вид атрибута
			id.type = CKA_ID;
			// Запрашиваем длину отпечатка
			if(list->getAttributeValue(this->_session, handles[i], &id, 1) != CKR_OK)
				// Переходим к следующему объекту
				continue;
			// Отпечаток очередного сертификата
			vector <uint8_t> value(id.size, 0);
			// Заполняем адрес значения отпечатка
			id.value = value.data();
			// Запрашиваем отпечаток
			if(list->getAttributeValue(this->_session, handles[i], &id, 1) != CKR_OK)
				// Переходим к следующему объекту
				continue;
			// Укорачиваем отпечаток до прочитанного
			value.resize(id.size);
			// Дописываем отпечаток в перечень
			ids.push_back(::move(value));
		}
	} while(count == 16);
	// Завершаем поиск сертификатов
	list->findObjectsFinal(this->_session);
	/**
	 * Оставляем только отпечатки, у которых на токене есть закрытый ключ:
	 * без него подпись и расшифровка невозможны
	 */
	for(size_t i = 0; i < ids.size(); ){
		// Шаблон поиска закрытого ключа по отпечатку
		ck_attribute_t pair[2] = {{0}, {0}};
		// Класс искомого объекта
		ck_object_class_t secret = CKO_PRIVATE_KEY;
		// Заполняем класс искомого объекта
		pair[0].type = CKA_CLASS;
		// Адрес значения класса
		pair[0].value = &secret;
		// Длина значения класса
		pair[0].size = sizeof(secret);
		// Заполняем отпечаток искомого ключа
		pair[1].type = CKA_ID;
		// Адрес значения отпечатка
		pair[1].value = const_cast <uint8_t *> (ids[i].data());
		// Длина значения отпечатка
		pair[1].size = static_cast <ck_ulong_t> (ids[i].size());
		// Открываем поиск закрытого ключа
		status = list->findObjectsInit(this->_session, pair, 2);
		// Флаг найденного закрытого ключа
		bool found = false;
		/**
		 * Ключ ищется, если поиск открылся
		 */
		if(status == CKR_OK){
			// Число найденных ключей
			ck_ulong_t keys = 0;
			// Описатель найденного ключа
			ck_object_handle_t handle = 0;
			// Ищем закрытый ключ по отпечатку
			found = (list->findObjects(this->_session, &handle, 1, &keys) == CKR_OK) && (keys > 0);
			// Завершаем поиск ключа
			list->findObjectsFinal(this->_session);
		}
		/**
		 * Сертификат без закрытого ключа из перечня убирается
		 */
		if(!found)
			// Вычёркиваем отпечаток
			ids.erase(ids.begin() + static_cast <ptrdiff_t> (i));
		// Иначе переходим к следующему отпечатку
		else i++;
	}
	// Перечень собран
	return true;
}
/**
 * @brief Метод перечисления карт модуля PKCS#11
 *
 * @details Обходит слоты модуля с картами и отдаёт метку и серийный номер каждой;
 *          слоты без метки и серийного номера пропускаются, сессия не открывается
 *          и вход не выполняется.
 *
 * @param module путь к динамическому модулю PKCS#11
 * @param list   накопитель, в который кладутся найденные карты
 * @return       признак собранного перечня
 *
 */
bool nts::pkcs11::Token::cards(const string & module, vector <card_t> & list) noexcept {
	// Все вызовы Cryptoki процесса идут под одним мьютексом состояния
	lock_guard <std::mutex> lock(::__nts_guard__()->mutex);
	// Сбрасываем прежний перечень карт
	list.clear();
	// Загружаем модуль токена по пути
	void * handle = ::__nts_load__(module);
	/**
	 * Модуль не загружен — перечень пуст
	 */
	if(handle == nullptr)
		// Сообщаем об отказе
		return false;
	// Получаем список функций Cryptoki
	ck_function_list_t * list_ = ::__nts_list__(handle);
	/**
	 * Список функций не получен — выгружаем модуль
	 */
	if(list_ == nullptr){
		// Выгружаем модуль
		::__nts_unload__(handle);
		// Сообщаем об отказе
		return false;
	}
	// Занимаем владение инициализацией библиотеки
	const ck_rv_t retained = ::__nts_retain__(handle, list_);
	// Код возврата перечисления слотов
	ck_rv_t status = retained;
	// Число слотов с картами
	ck_ulong_t slots = 0;
	/**
	 * Список слотов запрашивается, если инициализация состоялась
	 */
	if(status == CKR_OK)
		// Запрашиваем число слотов с картами
		status = list_->getSlotList(1, nullptr, &slots);
	/**
	 * Слоты получены — перебираем карты
	 */
	if((status == CKR_OK) && (slots > 0)){
		// Номера слотов с картами
		vector <ck_slot_id_t> ids(slots, 0);
		// Запрашиваем номера слотов
		status = list_->getSlotList(1, ids.data(), &slots);
		/**
		 * Номера слотов получены — снимаем сведения о картах
		 */
		if(status == CKR_OK){
			/**
			 * Перебираем слоты с картами
			 */
			for(ck_ulong_t i = 0; i < slots; i++){
				// Сведения об очередной карте
				ck_token_info_t info;
				// Если сведения получены, карта попадает в перечень
				if(list_->getTokenInfo(ids[i], &info) == CKR_OK){
					// Карта с меткой и серийным номером без хвостовых пробелов
					card_t card;
					// Запоминаем метку карты
					card.label = ::__nts_trim__(info.label, sizeof(info.label));
					// Запоминаем серийный номер карты
					card.serial = ::__nts_trim__(info.serialNumber, sizeof(info.serialNumber));
					// Слот без метки и серийного номера — неинициализированный токен
					if(card.label.empty() && card.serial.empty())
						// Переходим к следующему слоту
						continue;
					// Дописываем карту в перечень
					list.push_back(::move(card));
				}
			}
		}
	}
	/**
	 * Отдаём владение инициализацией: при последнем библиотека завершается
	 * под тем же мьютексом, а модуль не выгружается
	 */
	if(retained == CKR_OK)
		// Освобождаем владение инициализацией модуля
		::__nts_release__(handle, list_);
	// Перечень карт собран
	return true;
}
/**
 * @brief Метод открытия токена
 *
 * @param module путь к динамическому модулю PKCS#11
 * @param uri    адрес токена и ключа в записи RFC 7512
 * @param pin    PIN пользователя, пусто у открытых операций
 * @return       признак успешно открытого токена
 *
 */
bool nts::pkcs11::Token::open(const string & module, const string & uri, const char * pin) noexcept {
	// Все вызовы Cryptoki процесса идут под одним мьютексом состояния
	lock_guard <std::mutex> lock(::__nts_guard__()->mutex);
	// Сбрасываем прежнее состояние токена
	this->closeSession();
	// Очищаем текст последнего отказа
	this->_error.clear();
	// Метка объекта из адреса
	string label = "";
	// Метка токена из адреса
	string token = "";
	// Серийный номер токена из адреса
	string serial = "";
	/**
	 * Разбираем адрес токена и ключа
	 */
	if(!::__nts_uri__(uri, token, serial, this->_id, label)){
		// Запоминаем отказ разбора адреса
		this->_error = "the address pkcs11: is not parsed";
		// Выводим результат
		return false;
	}
	/**
	 * Загружаем модуль токена по пути, лишь когда он ещё не загружен:
	 * загруженный модуль не выгружается до конца жизни процесса
	 */
	if(this->_interface == nullptr)
		// Загружаем модуль токена по пути
		this->_interface = ::__nts_load__(module);
	/**
	 * Модуль не загружен — сообщаем об отказе
	 */
	if(this->_interface == nullptr){
		// Запоминаем отказ загрузки модуля
		this->_error = "the module of the token is not loaded: " + module;
		// Выводим результат
		return false;
	}
	// Получаем список функций Cryptoki
	ck_function_list_t * list = ::__nts_list__(this->_interface);
	/**
	 * Список функций не получен — сообщаем об отказе
	 */
	if(list == nullptr){
		// Запоминаем отказ интерфейса Cryptoki
		this->_error = "the interface of Cryptoki is not obtained";
		// Выводим результат
		return false;
	}
	// Занимаем владение инициализацией библиотеки
	ck_rv_t status = ::__nts_retain__(this->_interface, list);
	/**
	 * Инициализация не состоялась — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ инициализации
		::__nts_rv__("initialize", status, this->_error);
		// Выводим результат
		return false;
	}
	// Число слотов с токенами
	ck_ulong_t slots = 0;
	// Запрашиваем число слотов с токенами
	status = list->getSlotList(1, nullptr, &slots);
	/**
	 * Список слотов не получен либо токенов нет — сообщаем об отказе
	 */
	if((status != CKR_OK) || (slots == 0)){
		// Текст отказа
		if(status != CKR_OK)
			// Запоминаем отказ списка слотов
			::__nts_rv__("getSlotList", status, this->_error);
		// Токенов нет
		else this->_error = "the token is not found by the address";
		// Закрываем токен
		this->closeSession();
		// Выводим результат
		return false;
	}
	// Номера слотов с токенами
	vector <ck_slot_id_t> ids(slots, 0);
	// Запрашиваем номера слотов с токенами
	status = list->getSlotList(1, ids.data(), &slots);
	/**
	 * Номера слотов не получены — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ списка слотов
		::__nts_rv__("getSlotList", status, this->_error);
		// Закрываем токен
		this->closeSession();
		// Выводим результат
		return false;
	}
	// Флаг найденного токена
	bool found = false;
	/**
	 * Ищем токен по метке и серийному номеру из адреса
	 */
	for(size_t i = 0; i < slots; i++){
		// Сведения об очередном токене
		ck_token_info_t info;
		// Запрашиваем сведения об очередном токене
		if(list->getTokenInfo(ids[i], &info) == CKR_OK){
			// Совпадение по метке токена
			const bool matchToken = ::__nts_label__(info.label, sizeof(info.label), token);
			// Совпадение по серийному номеру
			const bool matchSerial = ::__nts_label__(info.serialNumber, sizeof(info.serialNumber), serial);
			/**
			 * Токен совпал по всем заданным полям адреса
			 */
			if((found = (matchToken && matchSerial))){
				// Запоминаем номер слота
				this->_slot = ids[i];
				// Выходим из цикла
				break;
			}
		}
	}
	/**
	 * Токен по адресу не найден — сообщаем об отказе
	 */
	if(!found){
		// Запоминаем отказ поиска токена
		this->_error = "the token is not found by the address";
		// Закрываем токен
		this->closeSession();
		// Выводим результат
		return false;
	}
	// Описатель открываемой сессии
	ck_session_handle_t session = 0;
	// Открываем сессию чтения и записи
	status = list->openSession(static_cast <ck_slot_id_t> (this->_slot), (CKF_SERIAL_SESSION | CKF_RW_SESSION), nullptr, nullptr, &session);
	/**
	 * Сессия чтения и записи не открылась — пробуем сессию только чтения
	 */
	if(status != CKR_OK)
		// Открываем сессию только чтения
		status = list->openSession(static_cast <ck_slot_id_t> (this->_slot), CKF_SERIAL_SESSION, nullptr, nullptr, &session);
	// Запоминаем описатель открытой сессии
	this->_session = session;
	/**
	 * Сессия не открыта — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ открытия сессии
		::__nts_rv__("openSession", status, this->_error);
		// Закрываем токен
		this->closeSession();
		// Выводим результат
		return false;
	}
	/**
	 * Вход по PIN выполняется, если PIN передан
	 */
	if((pin != nullptr) && (*pin != '\0')){
		// Входим на токен по PIN
		status = list->login(this->_session, CKU_USER, pin, static_cast <ck_ulong_t> (::strlen(pin)));
		/**
		 * Повторный вход на тот же токен не является отказом: состояние входа
		 * принадлежит токену, а не сессии
		 */
		if(status == CKR_USER_ALREADY_LOGGED_IN)
			// Считаем вход состоявшимся
			status = CKR_OK;
		/**
		 * Вход по PIN отвергнут — сообщаем об отказе
		 */
		if(status != CKR_OK){
			// Запоминаем отказ входа
			::__nts_rv__("login", status, this->_error);
			// Закрываем токен
			this->closeSession();
			// Выводим результат
			return false;
		}
	}
	// Число полей шаблона
	ck_ulong_t count = 1;
	// Класс искомого объекта
	ck_object_class_t kind = CKO_PRIVATE_KEY;
	// Шаблон поиска закрытого ключа
	ck_attribute_t search[2] = {{CKA_CLASS, nullptr, 0}, {CKA_ID, nullptr, 0}};
	// Заполняем класс искомого объекта
	search[0].value = &kind;
	// Заполняем длину класса
	search[0].size = sizeof(kind);
	/**
	 * Отпечаток ключа из адреса уточняет поиск
	 */
	if(!this->_id.empty()){
		// Дополняем шаблон отпечатком
		count = 2;
		// Заполняем отпечаток искомого ключа
		search[1].value = this->_id.data();
		// Заполняем длину отпечатка
		search[1].size = static_cast <ck_ulong_t> (this->_id.size());
	}
	// Открываем поиск объектов
	status = list->findObjectsInit(this->_session, search, count);
	/**
	 * Поиск объектов не открыт — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ поиска объектов
		::__nts_rv__("findObjectsInit", status, this->_error);
		// Закрываем токен
		this->closeSession();
		// Выводим результат
		return false;
	}
	// Число найденных объектов
	ck_ulong_t foundCount = 0;
	// Описатель найденного ключа
	ck_object_handle_t handle = 0;
	// Ищем объекты по шаблону
	status = list->findObjects(this->_session, &handle, 1, &foundCount);
	// Завершаем поиск объектов
	list->findObjectsFinal(this->_session);
	/**
	 * Ключ не найден — сообщаем об отказе
	 */
	if((status != CKR_OK) || (foundCount == 0)){
		// Текст отказа
		if(status != CKR_OK)
			// Запоминаем отказ поиска объектов
			::__nts_rv__("findObjects", status, this->_error);
		// Ключпо адресу не найден
		else this->_error = "the key of the token is not found by the address";
		// Закрываем токен
		this->closeSession();
		// Выводим результат
		return false;
	}
	/**
	 * Отпечаток ключа из адреса не задан — читаем отпечаток найденного ключа
	 */
	if(this->_id.empty()){
		// Атрибут отпечатка ключа
		ck_attribute_t id = {CKA_ID, nullptr, 0};
		// Запрашиваем длину отпечатка
		status = list->getAttributeValue(this->_session, handle, &id, 1);
		/**
		 * Длина отпечатка получена
		 */
		if(status == CKR_OK){
			// Резервируем место под отпечаток
			this->_id.resize(id.size);
			// Заполняем значение отпечатка
			id.value = this->_id.data();
			// Запрашиваем отпечаток
			if(list->getAttributeValue(this->_session, handle, &id, 1) == CKR_OK)
				// Укорачиваем отпечаток до прочитанного
				this->_id.resize(id.size);
			// Отпечаток не прочитан
			else this->_id.clear();
		}
	}
	// Токен открыт
	return true;
}
/**
 * @brief Метод расшифровки данных ключом токена
 *
 * @param data  зашифрованные данные
 * @param plain накопитель, в который кладётся открытый текст
 * @param oaep  признак схемы OAEP с SHA-256, ложь — PKCS#1 v1.5
 * @return      признак выполненной расшифровки
 *
 */
bool nts::pkcs11::Token::decrypt(const vector <uint8_t> & data, vector <uint8_t> & plain, const bool oaep) noexcept {
	// Все вызовы Cryptoki процесса идут под одним мьютексом состояния
	lock_guard <std::mutex> lock(::__nts_guard__()->mutex);
	// Сбрасываем прежний открытый текст
	plain.clear();
	// Очищаем текст последнего отказа
	this->_error.clear();
	/**
	 * Токен не открыт либо данные пусты — сообщаем об отказе
	 */
	if(!this->ready() || data.empty()){
		// Запоминаем отказ готовности
		this->_error = (!this->ready() ? "the token is not opened" : "the data of the decryption is empty");
		// Выводим результат
		return false;
	}
	// Класс искомого объекта
	ck_object_class_t kind = CKO_PRIVATE_KEY;
	// Список функций Cryptoki
	ck_function_list_t * list = ::__nts_list__(this->_interface);
	// Шаблон поиска закрытого ключа
	ck_attribute_t search[2] = {{CKA_CLASS, nullptr, 0}, {CKA_ID, nullptr, 0}};
	// Заполняем класс искомого объекта
	search[0].value = &kind;
	// Заполняем длину класса
	search[0].size = sizeof(kind);
	// Отпечаток искомого ключа
	search[1].value = this->_id.data();
	// Длина отпечатка искомого ключа
	search[1].size = static_cast <ck_ulong_t> (this->_id.size());
	// Открываем поиск ключа
	ck_rv_t status = list->findObjectsInit(this->_session, search, this->_id.empty() ? 1 : 2);
	/**
	 * Поиск ключа не открыт — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ поиска ключа
		::__nts_rv__("findObjectsInit", status, this->_error);
		// Выводим результат
		return false;
	}
	// Число найденных ключей
	ck_ulong_t foundCount = 0;
	// Описатель найденного ключа
	ck_object_handle_t handle = 0;
	// Ищем ключ по шаблону
	status = list->findObjects(this->_session, &handle, 1, &foundCount);
	// Завершаем поиск ключа
	list->findObjectsFinal(this->_session);
	/**
	 * Ключ не найден — сообщаем об отказе
	 */
	if((status != CKR_OK) || (foundCount == 0)){
		// Текст отказа
		if(status != CKR_OK)
			// Запоминаем отказ поиска ключа
			::__nts_rv__("findObjects", status, this->_error);
		// Ключ на токене не найден
		else this->_error = "the key of the token is not found";
		// Выводим результат
		return false;
	}
	// Механизм расшифровки
	ck_mechanism_t mechanism = {CKM_RSA_PKCS, nullptr, 0};
	// Параметры схемы OAEP с SHA-256
	ck_rsa_pkcs_oaep_params_t oaepParams = {CKM_SHA256, CKG_MGF1_SHA256, CKZ_DATA_SPECIFIED, nullptr, 0};
	/**
	 * Схема OAEP задаёт свои параметры механизма
	 */
	if(oaep){
		// Механизм расшифровки схемы OAEP
		mechanism.mechanism = CKM_RSA_PKCS_OAEP;
		// Параметры механизма расшифровки
		mechanism.value = &oaepParams;
		// Длина параметров механизма
		mechanism.size = sizeof(oaepParams);
	}
	// Открываем расшифровку ключом токена
	status = list->decryptInit(this->_session, &mechanism, handle);
	/**
	 * Расшифровка не открыта — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ открытия расшифровки
		::__nts_rv__("decryptInit", status, this->_error);
		// Выводим результат
		return false;
	}
	// Длина открытого текста
	ck_ulong_t length = 0;
	// Запрашиваем длину открытого текста
	status = list->decrypt(this->_session, const_cast <ck_byte_t *> (data.data()), static_cast <ck_ulong_t> (data.size()), nullptr, &length);
	/**
	 * Длина открытого текста не получена — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ длины открытого текста
		::__nts_rv__("decrypt", status, this->_error);
		// Выводим результат
		return false;
	}
	// Резервируем место под открытый текст
	plain.resize(length);
	// Расшифровываем данные ключом токена
	status = list->decrypt(this->_session, const_cast <ck_byte_t *> (data.data()), static_cast <ck_ulong_t> (data.size()), plain.data(), &length);
	/**
	 * Расшифровка не выполнена — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ расшифровки
		::__nts_rv__("decrypt", status, this->_error);
		// Сбрасываем неполный открытый текст
		plain.clear();
		// Выводим результат
		return false;
	}
	// Укорачиваем открытый текст до полученной длины
	plain.resize(length);
	// Расшифровка выполнена
	return true;
}
/**
 * @brief Метод подписи хеша ключом токена
 *
 * @param hash      хеш подписываемого сообщения
 * @param hashType  вид хеша, из которого собирается DigestInfo для PKCS#1
 * @param scheme    схема подписи
 * @param signature накопитель, в который кладётся подпись
 * @return          признак выполненной подписи
 *
 */
bool nts::pkcs11::Token::sign(const vector <uint8_t> & hash, const hash_t hashType, const scheme_t scheme, vector <uint8_t> & signature) noexcept {
	// Все вызовы Cryptoki процесса идут под одним мьютексом состояния
	lock_guard <std::mutex> lock(::__nts_guard__()->mutex);
	// Сбрасываем прежнюю подпись
	signature.clear();
	// Очищаем текст последнего отказа
	this->_error.clear();
	/**
	 * Токен не открыт либо хеш пуст — сообщаем об отказе
	 */
	if(!this->ready() || hash.empty()){
		// Запоминаем отказ готовности
		this->_error = (!this->ready() ? "the token is not opened" : "the hash of the signature is empty");
		// Выводим результат
		return false;
	}
	// Класс искомого объекта
	ck_object_class_t kind = CKO_PRIVATE_KEY;
	// Список функций Cryptoki
	ck_function_list_t * list = ::__nts_list__(this->_interface);
	// Шаблон поиска закрытого ключа
	ck_attribute_t search[2] = {{CKA_CLASS, nullptr, 0}, {CKA_ID, nullptr, 0}};
	// Заполняем класс искомого объекта
	search[0].value = &kind;
	// Заполняем длину класса
	search[0].size = sizeof(kind);
	// Отпечаток искомого ключа
	search[1].value = this->_id.data();
	// Длина отпечатка искомого ключа
	search[1].size = static_cast <ck_ulong_t> (this->_id.size());
	// Открываем поиск ключа
	ck_rv_t status = list->findObjectsInit(this->_session, search, this->_id.empty() ? 1 : 2);
	/**
	 * Поиск ключа не открыт — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ поиска ключа
		::__nts_rv__("findObjectsInit", status, this->_error);
		// Выводим результат
		return false;
	}
	// Число найденных ключей
	ck_ulong_t foundCount = 0;
	// Описатель найденного ключа
	ck_object_handle_t handle = 0;
	// Ищем ключ по шаблону
	status = list->findObjects(this->_session, &handle, 1, &foundCount);
	// Завершаем поиск ключа
	list->findObjectsFinal(this->_session);
	/**
	 * Ключ не найден — сообщаем об отказе
	 */
	if((status != CKR_OK) || (foundCount == 0)){
		// Текст отказа
		if(status != CKR_OK)
			// Запоминаем отказ поиска ключа
			::__nts_rv__("findObjects", status, this->_error);
		// Ключ на токене не найден
		else this->_error = "the key of the token is not found";
		// Выводим результат
		return false;
	}
	// Данные, подаваемые на подпись
	vector <uint8_t> data = hash;
	// Механизм подписи
	ck_mechanism_t mechanism = {CKM_RSA_PKCS, nullptr, 0};
	// Параметры схемы RSA-PSS
	ck_rsa_pkcs_pss_params_t pss = {CKM_SHA256, CKG_MGF1_SHA256, 0};
	/**
	 * Схема PKCS#1 получает DigestInfo, собранный над переданным хешем
	 */
	if(scheme == scheme_t::PKCS1){
		// Вид хеша в таблицах модуля
		const size_t kind = static_cast <size_t> (hashType);
		// Очищаем данные подписи
		data.clear();
		// Дописываем подготовительный блок DigestInfo
		data.insert(data.end(), DIGEST_INFO[kind], DIGEST_INFO[kind] + DIGEST_INFO_SIZE[kind]);
		// Дописываем хеш сообщения
		data.insert(data.end(), hash.begin(), hash.end());
	/**
	 * Схема PSS получает параметры со солью в размер хеша
	 */
	} else if(scheme == scheme_t::PSS) {
		// Вид хеша в таблицах модуля
		const size_t kind = static_cast <size_t> (hashType);
		// Хеш схемы PSS
		pss.hash = ((hashType == hash_t::SHA1) ? CKM_SHA_1 : ((hashType == hash_t::SHA256) ? CKM_SHA256 : ((hashType == hash_t::SHA384) ? CKM_SHA384 : CKM_SHA512)));
		// Функция маски схемы PSS
		pss.mask = ((hashType == hash_t::SHA1) ? CKG_MGF1_SHA1 : ((hashType == hash_t::SHA256) ? CKG_MGF1_SHA256 : ((hashType == hash_t::SHA384) ? CKG_MGF1_SHA384 : CKG_MGF1_SHA512)));
		// Соль схемы PSS в размер хеша
		pss.size = static_cast <ck_ulong_t> (HASH_SIZE[kind]);
		// Параметры механизма подписи
		mechanism.value = &pss;
		// Механизм подписи схемы PSS
		mechanism.mechanism = CKM_RSA_PKCS_PSS;
		// Длина параметров механизма
		mechanism.size = sizeof(pss);
	/**
	 * Схема ECDSA получает сырой хеш
	 */
	} else
		// Механизм подписи схемы ECDSA
		mechanism.mechanism = CKM_ECDSA;
	// Открываем подпись ключом токена
	status = list->signInit(this->_session, &mechanism, handle);
	/**
	 * Подпись не открыта — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ открытия подписи
		::__nts_rv__("signInit", status, this->_error);
		// Выводим результат
		return false;
	}
	// Длина подписи
	ck_ulong_t length = 0;
	// Запрашиваем длину подписи
	status = list->sign(this->_session, data.data(), static_cast <ck_ulong_t> (data.size()), nullptr, &length);
	/**
	 * Длина подписи не получена — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ длины подписи
		::__nts_rv__("sign", status, this->_error);
		// Выводим результат
		return false;
	}
	// Резервируем место под подпись
	signature.resize(length);
	// Подписываем хеш ключом токена
	status = list->sign(this->_session, data.data(), static_cast <ck_ulong_t> (data.size()), signature.data(), &length);
	/**
	 * Подпись не выполнена — сообщаем об отказе
	 */
	if(status != CKR_OK){
		// Запоминаем отказ подписи
		::__nts_rv__("sign", status, this->_error);
		// Сбрасываем неполную подпись
		signature.clear();
		// Выводим результат
		return false;
	}
	// Укорачиваем подпись до полученной длины
	signature.resize(length);
	// Подпись выполнена
	return true;
}
/**
 * @brief Конструктор класса Token
 *
 */
nts::pkcs11::Token::Token() noexcept :
 _slot(0), _session(0), _error{""}, _interface(nullptr) {}
/**
 * @brief Деструктор класса Token
 *
 */
nts::pkcs11::Token::~Token() noexcept {
	// Закрываем токен
	this->close();
}
