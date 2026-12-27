/**
 * @file tpm.cpp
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
 * @brief Модуль доверенного платформенного модуля TPM 2.0 — проводной протокол
 *        команд и якорь срока жизни поверх ключа, живущего в TPM
 *
 * @details Ввода и вывода модуль не ведёт: команду TPM собирает октетами, ответ
 *          разбирает, а обмен несёт потребитель своим транспортом. Ключ подписи
 *          живёт в TPM и наружу не выходит; наружу отдаётся лишь открытый ключ.
 *          Часы TPM не настенные: платформа обязана выставить их вызовом
 *          TPM2_ClockSet, и время якоря сравнимо со сроком жизни лишь после этого.
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные заголовочные файлы
 */
#include <cstring>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "sign/rsa.hpp"
#include "asn1/asn1.hpp"
#include "keys/keys.hpp"
#include "digest/hash.hpp"
#include "x509/x509.hpp"
#include "x509/signature.hpp"

/**
 * Подключаем заголовочный файл модуля
 */
#include "tpm/tpm.hpp"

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
	using namespace nts::tpm;

	/**
	 * Дескриптор парольной сессии
	 */
	static constexpr uint32_t RS_PW = 0x40000009;

	/**
	 * Признак порождённого TPM значения
	 */
	static constexpr uint32_t GENERATED = 0xFF544347;

	/**
	 * Дескриптор пустой иерархии
	 */
	static constexpr uint32_t RH_NULL = 0x40000007;
	/**
	 * Дескриптор иерархии владельца
	 */
	static constexpr uint32_t RH_OWNER = 0x40000001;
	/**
	 * Дескриптор иерархии подтверждения
	 */
	static constexpr uint32_t RH_ENDORSEMENT = 0x4000000B;

	/**
	 * Алгоритм RSA
	 */
	static constexpr uint16_t ALG_RSA = 0x0001;
	/**
	 * Отсутствие алгоритма
	 */
	static constexpr uint16_t ALG_NULL = 0x0010;
	/**
	 * Алгоритм хеша SHA-256
	 */
	static constexpr uint16_t ALG_SHA256 = 0x000B;
	/**
	 * Схема подписи RSASSA
	 */
	static constexpr uint16_t ALG_RSASSA = 0x0014;

	/**
	 * Метка команды с сессиями
	 */
	static constexpr uint16_t ST_SESSIONS = 0x8002;
	/**
	 * Метка проверки хеша
	 */
	static constexpr uint16_t ST_HASHCHECK = 0x8024;
	/**
	 * Метка команды без сессий
	 */
	static constexpr uint16_t ST_NO_SESSIONS = 0x8001;
	/**
	 * Метка аттестации времени
	 */
	static constexpr uint16_t ST_ATTEST_TIME = 0x8019;

	/**
	 * Признаки ключа подписи: закреплён, происхождение в TPM, подпись, неограничен
	 */
	static constexpr uint32_t ATTR_SIGN = 0x00040072;
	/**
	 * Признаки ключа аттестации: то же и ограничен
	 */
	static constexpr uint32_t ATTR_ATTEST = 0x00050072;

	/**
	 * Код команды TPM2_Sign
	 */
	static constexpr uint32_t CC_SIGN = 0x0000015D;
	/**
	 * Код команды TPM2_GetTime
	 */
	static constexpr uint32_t CC_GET_TIME = 0x0000014C;
	/**
	 * Код команды TPM2_ReadPublic
	 */
	static constexpr uint32_t CC_READ_PUBLIC = 0x00000173;
	/**
	 * Код команды TPM2_CreatePrimary
	 */
	static constexpr uint32_t CC_CREATE_PRIMARY = 0x00000131;
	/**
	 * Код команды TPM2_FlushContext
	 */
	static constexpr uint32_t CC_FLUSH_CONTEXT = 0x00000165;

	/**
	 * @brief Курсор чтения ответа TPM
	 *
	 */
	typedef struct Cursor {
		// Признак отказа чтения
		bool bad = false;
		// Место, до которого чтение дошло
		size_t place = 0;
		// Просмотр ответа
		view_t view;
	} cursor_t;

	/**
	 * @brief Функция дописывания числа старшим октетом вперёд
	 *
	 * @param buffer накопитель команды
	 * @param value  дописываемое число
	 * @param width  разрядность числа в октетах
	 *
	 */
	static __NTS_INLINE__ void __nts_put__(vector <uint8_t> & buffer, const uint64_t value, const size_t width) noexcept {
		/**
		 * Дописываем октеты числа от старшего к младшему
		 */
		for(size_t i = width; i > 0; i--)
			// Дописываем очередной октет
			buffer.push_back(static_cast <uint8_t> ((value >> ((i - 1) * 8)) & 0xFF));
	}
	/**
	 * @brief Функция дописывания поля с размерным префиксом TPM2B
	 *
	 * @param buffer накопитель команды
	 * @param data   содержимое поля
	 * @param size   размер содержимого
	 *
	 */
	static __NTS_INLINE__ void __nts_put2b__(vector <uint8_t> & buffer, const uint8_t * data, const size_t size) noexcept {
		// Дописываем размер поля
		::__nts_put__(buffer, size, 2);
		/**
		 * Дописываем содержимое поля
		 */
		for(size_t i = 0; i < size; i++)
			// Дописываем очередной октет
			buffer.push_back(data[i]);
	}
	/**
	 * @brief Функция чтения числа старшим октетом вперёд
	 *
	 * @param cursor курсор чтения
	 * @param width  разрядность числа в октетах
	 * @return       прочитанное число, ноль при отказе
	 *
	 */
	static __NTS_INLINE__ uint64_t __nts_get__(cursor_t & cursor, const size_t width) noexcept {
		// Если чтение уже отказало либо октетов не хватает
		if(cursor.bad || cursor.place + width > cursor.view.size){
			// Отмечаем отказ чтения
			cursor.bad = true;
			// Возвращаем ноль как признак отказа чтения
			return 0;
		}
		// Прочитанное число
		uint64_t value = 0;
		/**
		 * Собираем число от старшего октета к младшему
		 */
		for(size_t i = 0; i < width; i++)
			// Прибавляем очередной октет
			value = (value << 8) | cursor.view.data[cursor.place++];
		// Выводим прочитанное число
		return value;
	}
	/**
	 * @brief Функция чтения поля с размерным префиксом TPM2B
	 *
	 * @param cursor курсор чтения
	 * @return       просмотр содержимого поля, пустой при отказе
	 *
	 */
	static __NTS_INLINE__ view_t __nts_get2b__(cursor_t & cursor) noexcept {
		// Размер поля
		const size_t size = static_cast <size_t> (::__nts_get__(cursor, 2));
		// Если чтение отказало либо октетов не хватает
		if(cursor.bad || cursor.place + size > cursor.view.size){
			// Отмечаем отказ чтения
			cursor.bad = true;
			// Выводим пустой просмотр
			return view_t();
		}
		// Просмотр содержимого поля
		const view_t result(cursor.view.data + cursor.place, size);
		// Сдвигаем место чтения
		cursor.place += size;
		// Выводим просмотр содержимого
		return result;
	}
	/**
	 * @brief Функция дописывания парольной сессии с пустым паролем
	 *
	 * @param buffer накопитель команды
	 *
	 */
	static __NTS_INLINE__ void __nts_password__(vector <uint8_t> & buffer) noexcept {
		// Дескриптор парольной сессии
		::__nts_put__(buffer, RS_PW, 4);
		// Пустое случайное число сессии
		::__nts_put__(buffer, 0, 2);
		// Признаки сессии
		::__nts_put__(buffer, 0, 1);
		// Пустой пароль
		::__nts_put__(buffer, 0, 2);
	}
	/**
	 * @brief Функция разбора заголовка ответа TPM
	 *
	 * @param response ответ TPM
	 * @param cursor   курсор чтения тела ответа
	 * @return         отказ разбора: NONE - ответ принят
	 *
	 */
	static __NTS_INLINE__ nts::tpm::error_t __nts_response__(const vector <uint8_t> & response, cursor_t & cursor) noexcept {
		// Если ответ короче заголовка
		if(response.size() < 10)
			// Выводим отказ оборванной записи
			return nts::tpm::error_t::HUNGRY;
		// Курсор чтения заголовка
		cursor_t head = {false, 0, view_t(response.data(), response.size())};
		// Метка ответа
		::__nts_get__(head, 2);
		// Размер ответа
		const size_t size = static_cast <size_t> (::__nts_get__(head, 4));
		// Код ответа
		const uint64_t code = ::__nts_get__(head, 4);
		// Если размер не сошёлся либо TPM ответил отказом
		if(head.bad || size != response.size() || code != 0)
			// Выводим отказ TPM
			return nts::tpm::error_t::TPM;
		// Курсор чтения тела ответа
		cursor.view = view_t(response.data(), response.size());
		// Место чтения после заголовка
		cursor.place = 10;
		// Признак отказа чтения
		cursor.bad = false;
		// Выводим успешность разбора
		return nts::tpm::error_t::NONE;
	}
	/**
	 * @brief Функция сборки открытого ключа RSA в кодировке SubjectPublicKeyInfo
	 *
	 * @param modulus  модуль ключа
	 * @param exponent показатель ключа
	 * @param result   накопитель записи SubjectPublicKeyInfo
	 * @return         признак того, что запись собрана
	 *
	 */
	static __NTS_INLINE__ bool __nts_spki__(const view_t & modulus, const uint32_t exponent, vector <uint8_t> & result) noexcept {
		// Записчик записи RSAPublicKey
		asn1::writer_t inner;
		// Открываем запись RSAPublicKey
		if(!inner.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return false;
		// Модуль — положительное INTEGER: ведущий ноль при установленном старшем бите
		vector <uint8_t> positive;
		// Если старший бит модуля установлен, добавляем ведущий ноль
		if(modulus.size > 0 && (modulus.data[0] & 0x80) != 0)
			// Ведущий ноль сохраняет знак положительным
			positive.push_back(0x00);
		// Дописываем байты модуля
		positive.insert(positive.end(), modulus.data, modulus.data + modulus.size);
		// Дописываем модуль ключа
		if(!inner.element(asn1::cls_t::UNIVERSAL, false, static_cast <uint32_t> (asn1::tag_t::INTEGER), view_t(positive.data(), positive.size())))
			// Выводим отказ сборки
			return false;
		// Дописываем показатель ключа
		if(!inner.integer(exponent))
			// Выводим отказ сборки
			return false;
		// Закрываем запись RSAPublicKey
		if(!inner.close())
			// Выводим отказ сборки
			return false;
		// Записчик записи SubjectPublicKeyInfo
		asn1::writer_t outer;
		// Открываем запись SubjectPublicKeyInfo
		if(!outer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return false;
		// Открываем запись AlgorithmIdentifier
		if(!outer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ сборки
			return false;
		// Дописываем опознаватель rsaEncryption
		if(!outer.oid("1.2.840.113549.1.1.1"))
			// Выводим отказ сборки
			return false;
		// Дописываем отсутствие настроек
		if(!outer.nothing())
			// Выводим отказ сборки
			return false;
		// Закрываем запись AlgorithmIdentifier
		if(!outer.close())
			// Выводим отказ сборки
			return false;
		// Дописываем открытый ключ строкой битов
		if(!outer.bits(inner.data()))
			// Выводим отказ сборки
			return false;
		// Закрываем запись SubjectPublicKeyInfo
		if(!outer.close())
			// Выводим отказ сборки
			return false;
		// Кладём собранную запись в накопитель
		result.assign(outer.data().data, outer.data().data + outer.data().size);
		// Выводим успешность сборки
		return true;
	}
	/**
	 * @brief Функция сборки заголовка команды и области полномочий
	 *
	 * @param code     код команды
	 * @param handles  дескрипторы команды
	 * @param count    число дескрипторов
	 * @param sessions число парольных сессий
	 * @param body     тело команды после области полномочий
	 * @param result   накопитель собранной команды
	 *
	 */
	static __NTS_INLINE__ void __nts_command__(const uint32_t code, const uint32_t * handles, const size_t count, const size_t sessions, const vector <uint8_t> & body, vector <uint8_t> & result) noexcept {
		// Тело команды: дескрипторы, область полномочий и параметры
		vector <uint8_t> inner;
		/**
		 * Дописываем дескрипторы команды
		 */
		for(size_t i = 0; i < count; i++)
			// Дописываем очередной дескриптор
			::__nts_put__(inner, handles[i], 4);
		// Если команда с сессиями
		if(sessions > 0){
			// Размер области полномочий
			::__nts_put__(inner, sessions * 9, 4);
			/**
			 * Дописываем парольные сессии
			 */
			for(size_t i = 0; i < sessions; i++)
				// Дописываем очередную сессию
				::__nts_password__(inner);
		}
		// Дописываем параметры команды
		inner.insert(inner.end(), body.begin(), body.end());
		// Метка команды
		const uint16_t tag = ((sessions > 0) ? ST_SESSIONS : ST_NO_SESSIONS);
		// Дописываем метку
		::__nts_put__(result, tag, 2);
		// Дописываем размер команды
		::__nts_put__(result, 10 + inner.size(), 4);
		// Дописываем код команды
		::__nts_put__(result, code, 4);
		// Дописываем тело команды
		result.insert(result.end(), inner.begin(), inner.end());
	}
	/**
	 * @brief Функция заведения ключа в TPM и чтения его открытой части
	 *
	 * @param transport  функция обмена с TPM
	 * @param context    указатель сведений потребителя
	 * @param attributes признаки ключа
	 * @param restricted признак ограниченного ключа
	 * @param handle     дескриптор заведённого ключа
	 * @param spki       накопитель открытого ключа в кодировке SubjectPublicKeyInfo
	 * @return           признак того, что ключ заведён
	 *
	 */
	static __NTS_INLINE__ bool __nts_create__(const transport_t & transport, void * context, const uint32_t attributes, const bool restricted, uint32_t & handle, vector <uint8_t> & spki) noexcept {
		// Тело команды TPM2_CreatePrimary
		vector <uint8_t> body;
		// Записчик открытой части ключа TPMT_PUBLIC
		vector <uint8_t> tpl;
		// Тип ключа RSA
		::__nts_put__(tpl, ALG_RSA, 2);
		// Алгоритм имени ключа SHA-256
		::__nts_put__(tpl, ALG_SHA256, 2);
		// Признаки ключа
		::__nts_put__(tpl, attributes, 4);
		// Пустая политика полномочий
		::__nts_put__(tpl, 0, 2);
		// Симметрия отсутствует
		::__nts_put__(tpl, ALG_NULL, 2);
		// Если ключ ограниченный: схема подписи RSASSA с SHA-256
		if(restricted){
			// Схема подписи RSASSA
			::__nts_put__(tpl, ALG_RSASSA, 2);
			// Хеш схемы SHA-256
			::__nts_put__(tpl, ALG_SHA256, 2);
		// Если ключ неограниченный: схема задаётся при подписи
		} else
			// Схема отсутствует
			::__nts_put__(tpl, ALG_NULL, 2);
		// Разрядность ключа 2048
		::__nts_put__(tpl, 2048, 2);
		// Показатель по умолчанию
		::__nts_put__(tpl, 0, 4);
		// Пустая уникальная часть
		::__nts_put__(tpl, 0, 2);
		// Чувствительная часть: пустые пароль и данные — первый параметр CreatePrimary
		const uint8_t sensitive[] = {0x00, 0x04, 0x00, 0x00, 0x00, 0x00};
		// Дописываем чувствительную часть первой (порядок параметров TPM2_CreatePrimary)
		body.insert(body.end(), sensitive, sensitive + sizeof(sensitive));
		// Дописываем открытую часть с размерным префиксом вторым параметром
		::__nts_put2b__(body, tpl.data(), tpl.size());
		// Пустые внешние сведения
		::__nts_put__(body, 0, 2);
		// Пустой набор регистров PCR
		::__nts_put__(body, 0, 4);
		// Собранная команда
		vector <uint8_t> command;
		// Дескриптор иерархии владельца
		const uint32_t hierarchy = RH_OWNER;
		// Собираем команду
		::__nts_command__(CC_CREATE_PRIMARY, &hierarchy, 1, 1, body, command);
		// Ответ TPM
		vector <uint8_t> response;
		// Если обмен не состоялся
		if(!transport(view_t(command.data(), command.size()), response, context))
			// Выводим отказ заведения
			return false;
		// Курсор чтения ответа
		cursor_t cursor = {false, 0, view_t()};
		// Если ответ не принят
		if(::__nts_response__(response, cursor) != nts::tpm::error_t::NONE)
			// Выводим отказ заведения
			return false;
		// Дескриптор заведённого ключа
		handle = static_cast <uint32_t> (::__nts_get__(cursor, 4));
		// Если чтение отказало
		if(cursor.bad)
			// Выводим отказ заведения
			return false;
		// Читаем открытую часть ключа командой TPM2_ReadPublic
		vector <uint8_t> readBody;
		// Собранная команда чтения
		vector <uint8_t> readCommand;
		// Собираем команду чтения
		::__nts_command__(CC_READ_PUBLIC, &handle, 1, 0, readBody, readCommand);
		// Ответ на чтение
		vector <uint8_t> readResponse;
		// Если обмен не состоялся
		if(!transport(view_t(readCommand.data(), readCommand.size()), readResponse, context))
			// Выводим отказ заведения
			return false;
		// Курсор чтения ответа
		cursor_t readCursor = {false, 0, view_t()};
		// Если ответ не принят
		if(::__nts_response__(readResponse, readCursor) != nts::tpm::error_t::NONE)
			// Выводим отказ заведения
			return false;
		// Открытая часть ключа TPM2B_PUBLIC
		const view_t outPublic = ::__nts_get2b__(readCursor);
		// Если открытая часть не прочитана
		if(readCursor.bad || outPublic.size == 0)
			// Выводим отказ заведения
			return false;
		// Курсор чтения открытой части
		cursor_t pub = {false, 0, outPublic};
		// Тип ключа
		::__nts_get__(pub, 2);
		// Алгоритм имени
		::__nts_get__(pub, 2);
		// Признаки ключа
		::__nts_get__(pub, 4);
		// Политика полномочий
		::__nts_get2b__(pub);
		// Симметрия открытой части
		::__nts_get__(pub, 2);
		// Схема подписи
		const uint16_t scheme = static_cast <uint16_t> (::__nts_get__(pub, 2));
		// Если схема не отсутствует: читаем её хеш
		if(scheme != ALG_NULL)
			// Хеш схемы
			::__nts_get__(pub, 2);
		// Разрядность ключа
		::__nts_get__(pub, 2);
		// Показатель ключа
		const uint32_t exponent = static_cast <uint32_t> (::__nts_get__(pub, 4));
		// Модуль ключа
		const view_t modulus = ::__nts_get2b__(pub);
		// Если чтение отказало
		if(pub.bad || modulus.size == 0)
			// Выводим отказ заведения
			return false;
		// Показатель по умолчанию 65537
		const uint32_t real = ((exponent == 0) ? 65537 : exponent);
		// Собираем открытый ключ в кодировку SubjectPublicKeyInfo
		return ::__nts_spki__(modulus, real, spki);
	}
	/**
	 * @brief Функция сброса transient-объекта TPM
	 *
	 * @param transport функция обмена с TPM
	 * @param context   указатель сведений потребителя
	 * @param handle    дескриптор сбрасываемого объекта
	 *
	 */
	static __NTS_INLINE__ void __nts_flush__(const transport_t & transport, void * context, const uint32_t handle) noexcept {
		// Нулевой дескриптор сбрасывать нечего
		if(handle == 0)
			// Выходим без обмена
			return;
		// Собранная команда сброса
		vector <uint8_t> command;
		// Ответ на сброс
		vector <uint8_t> response;
		// Пустое тело команды FlushContext
		const vector <uint8_t> body;
		// FlushContext идёт без сессий и параметров: один дескриптор объекта
		::__nts_command__(CC_FLUSH_CONTEXT, &handle, 1, 0, body, command);
		// Обмен сброса: итог не важен, объект освобождается по факту команды
		[[maybe_unused]] auto result = transport(view_t(command.data(), command.size()), response, context);
	}
};

/**
 * @brief Метод заведения ключей в TPM
 *
 * @return признак того, что ключи заведены
 *
 */
bool nts::tpm::Anchor::provision() noexcept {
	// Если ключи уже заведены
	if(this->_ready)
		// Повторное заведение не нужно, ключи готовы
		return true;
	// Если транспорт не подан
	if(this->_transport == nullptr)
		// Без транспорта заведение ключей невозможно
		return false;
	// Заводим ключ подписи сообщений
	if(!::__nts_create__(this->_transport, this->_context, ATTR_SIGN, false, this->_sign, this->_public))
		// Выводим отказ заведения
		return false;
	// Заводим ключ аттестации времени
	if(!::__nts_create__(this->_transport, this->_context, ATTR_ATTEST, true, this->_attest, this->_attestPublic))
		// Выводим отказ заведения
		return false;
	// Отмечаем заведённые ключи
	this->_ready = true;
	// Выводим успешность заведения
	return true;
}
/**
 * @brief Метод получения текущего времени, подписанного TPM
 *
 * @param time текущее время в секундах от начала эпохи
 * @return     признак того, что время получено
 *
 */
bool nts::tpm::Anchor::now(uint64_t & time) noexcept {
	// Если ключи не заведены
	if(!this->provision())
		// Выводим отказ получения времени
		return false;
	// Тело команды TPM2_GetTime
	vector <uint8_t> body;
	// Пустые qualifyingData
	::__nts_put__(body, 0, 2);
	// Схема отсутствует: берётся схема ключа
	::__nts_put__(body, ALG_NULL, 2);
	// Собранная команда
	vector <uint8_t> command;
	// Дескрипторы: иерархия подтверждения и ключ аттестации
	const uint32_t handles[] = {RH_ENDORSEMENT, this->_attest};
	// Собираем команду времени
	::__nts_command__(CC_GET_TIME, handles, 2, 2, body, command);
	// Ответ TPM
	vector <uint8_t> response;
	// Если обмен не состоялся
	if(!this->_transport(view_t(command.data(), command.size()), response, this->_context))
		// Выводим отказ получения времени
		return false;
	// Курсор чтения ответа
	cursor_t cursor = {false, 0, view_t()};
	// Если ответ не принят
	if(::__nts_response__(response, cursor) != nts::tpm::error_t::NONE)
		// Выводим отказ получения времени
		return false;
	// Ответ с сессией несёт parameterSize перед параметрами: пропускаем его
	::__nts_get__(cursor, 4);
	// Аттестация времени TPM2B_ATTEST
	const view_t attest = ::__nts_get2b__(cursor);
	// Алгоритм подписи аттестации
	::__nts_get__(cursor, 2);
	// Хеш подписи аттестации
	::__nts_get__(cursor, 2);
	// Подпись аттестации
	const view_t signature = ::__nts_get2b__(cursor);
	// Если аттестация не прочитана
	if(cursor.bad || attest.size == 0 || signature.size == 0)
		// Выводим отказ получения времени
		return false;
	// Разборщик открытого ключа аттестации
	keys::key_t key;
	// Если открытый ключ не разобран
	if(keys::decodeSubjectPublicKeyInfo(view_t(this->_attestPublic.data(), this->_attestPublic.size()), key) != keys::error_t::NONE)
		// Выводим отказ получения времени
		return false;
	// Модуль подписи RSA открытым ключом аттестации
	sign::rsa_t rsa;
	// Если ключ не установлен
	if(!rsa.key(view_t(key.n.data(), key.n.size()), view_t(key.e.data(), key.e.size())))
		// Выводим отказ получения времени
		return false;
	// Хеш аттестации SHA-256
	uint8_t digest[32];
	// Если хеш не посчитан
	if(!digest::hash(digest::hash_t::SHA256, attest, digest, sizeof(digest)))
		// Выводим отказ получения времени
		return false;
	// Если подпись аттестации не сошлась
	if(!rsa.check(sign::scheme_t::PKCS1, digest::hash_t::SHA256, view_t(digest, sizeof(digest)), signature))
		// Выводим отказ получения времени
		return false;
	// Курсор чтения аттестации
	cursor_t attestCursor = {false, 0, attest};
	// Признак порождённого значения
	const uint32_t magic = static_cast <uint32_t> (::__nts_get__(attestCursor, 4));
	// Тип аттестации
	const uint16_t type = static_cast <uint16_t> (::__nts_get__(attestCursor, 2));
	// Если аттестация не порождена TPM либо не времени
	if(attestCursor.bad || magic != GENERATED || type != ST_ATTEST_TIME)
		// Выводим отказ получения времени
		return false;
	// Имя подписавшего
	::__nts_get2b__(attestCursor);
	// Внешние сведения
	::__nts_get2b__(attestCursor);
	// Часы TPM
	const uint64_t clock = ::__nts_get__(attestCursor, 8);
	// Число сбросов
	::__nts_get__(attestCursor, 4);
	// Число перезапусков
	::__nts_get__(attestCursor, 4);
	// Признак надёжности часов
	const uint8_t safe = static_cast <uint8_t> (::__nts_get__(attestCursor, 1));
	// Если чтение отказало либо часы могли идти назад
	if(attestCursor.bad || safe != 1)
		// Выводим отказ ненадёжных часов
		return false;
	// Отдаём время в секундах
	time = clock / 1000;
	// Выводим успешность получения времени
	return true;
}
/**
 * @brief Метод получения открытого ключа проверки подписи
 *
 * @return открытый ключ подписи в кодировке SubjectPublicKeyInfo DER
 *
 */
const vector <uint8_t> & nts::tpm::Anchor::certificate() const noexcept {
	// Выводим открытый ключ подписи
	return this->_public;
}
/**
 * @brief Метод подписи сообщения доказательства ключом TPM
 *
 * @param message   сообщение доказательства
 * @param size      размер сообщения в октетах
 * @param signature накопитель, в который кладётся подпись
 * @return          признак того, что сообщение подписано
 *
 */
bool nts::tpm::Anchor::sign(const void * message, const size_t size, vector <uint8_t> & signature) noexcept {
	// Если сообщение пусто
	if(message == nullptr || size == 0)
		// Выводим отказ подписи
		return false;
	// Если ключи не заведены
	if(!this->provision())
		// Выводим отказ подписи
		return false;
	// Хеш сообщения SHA-256
	uint8_t digest[32];
	// Если хеш не посчитан
	if(!digest::hash(digest::hash_t::SHA256, view_t(static_cast <const uint8_t *> (message), size), digest, sizeof(digest)))
		// Выводим отказ подписи
		return false;
	// Тело команды TPM2_Sign
	vector <uint8_t> body;
	// Дописываем хеш сообщения
	::__nts_put2b__(body, digest, sizeof(digest));
	// Схема подписи RSASSA
	::__nts_put__(body, ALG_RSASSA, 2);
	// Хеш схемы SHA-256
	::__nts_put__(body, ALG_SHA256, 2);
	// Метка проверки хеша
	::__nts_put__(body, ST_HASHCHECK, 2);
	// Пустая иерархия проверки
	::__nts_put__(body, RH_NULL, 4);
	// Пустой хеш проверки
	::__nts_put__(body, 0, 2);
	// Собранная команда
	vector <uint8_t> command;
	// Собираем команду подписи
	::__nts_command__(CC_SIGN, &this->_sign, 1, 1, body, command);
	// Ответ TPM
	vector <uint8_t> response;
	// Если обмен не состоялся
	if(!this->_transport(view_t(command.data(), command.size()), response, this->_context))
		// Выводим отказ подписи
		return false;
	// Курсор чтения ответа
	cursor_t cursor = {false, 0, view_t()};
	// Если ответ не принят
	if(::__nts_response__(response, cursor) != nts::tpm::error_t::NONE)
		// Выводим отказ подписи
		return false;
	// Ответ с сессией несёт parameterSize перед параметрами: пропускаем его
	::__nts_get__(cursor, 4);
	// Алгоритм подписи
	::__nts_get__(cursor, 2);
	// Хеш подписи
	::__nts_get__(cursor, 2);
	// Подпись RSA
	const view_t raw = ::__nts_get2b__(cursor);
	// Если подпись не прочитана
	if(cursor.bad || raw.size == 0)
		// Выводим отказ подписи
		return false;
	// Кладём подпись в накопитель
	signature.assign(raw.data, raw.data + raw.size);
	// Выводим успешность подписи
	return true;
}
/**
 * @brief Метод проверки подписи сообщения открытым ключом TPM
 *
 * @param message   сообщение доказательства
 * @param size      размер сообщения в октетах
 * @param signature подпись сообщения
 * @return          признак того, что подпись верна
 *
 */
bool nts::tpm::Anchor::check(const void * message, const size_t size, const vector <uint8_t> & signature) noexcept {
	// Если сообщение пусто либо подпись пуста
	if(message == nullptr || size == 0 || signature.empty())
		// Выводим отказ проверки
		return false;
	// Если ключи не заведены
	if(!this->provision())
		// Выводим отказ проверки
		return false;
	// Разборщик открытого ключа подписи
	keys::key_t key;
	// Если открытый ключ не разобран
	if(keys::decodeSubjectPublicKeyInfo(view_t(this->_public.data(), this->_public.size()), key) != keys::error_t::NONE)
		// Выводим отказ проверки
		return false;
	// Модуль подписи RSA открытым ключом
	sign::rsa_t rsa;
	// Если ключ не установлен
	if(!rsa.key(view_t(key.n.data(), key.n.size()), view_t(key.e.data(), key.e.size())))
		// Выводим отказ проверки
		return false;
	// Хеш сообщения SHA-256
	uint8_t digest[32];
	// Если хеш не посчитан
	if(!digest::hash(digest::hash_t::SHA256, view_t(static_cast <const uint8_t *> (message), size), digest, sizeof(digest)))
		// Выводим отказ проверки
		return false;
	// Выводим итог проверки подписи
	return rsa.check(sign::scheme_t::PKCS1, digest::hash_t::SHA256, view_t(digest, sizeof(digest)), view_t(signature.data(), signature.size()));
}
/**
 * @brief Конструктор класса Anchor
 *
 * @param transport функция обмена с TPM
 * @param context   указатель сведений потребителя
 *
 */
nts::tpm::Anchor::Anchor(const transport_t transport, void * context) noexcept :
 _ready(false), _sign(0), _attest(0), _transport(::move(transport)), _context(context) {}
/**
 * @brief Деструктор: сброс transient-объектов ключей
 *
 */
nts::tpm::Anchor::~Anchor() noexcept {
	// Если ключи заведены, сбрасываем их объекты, чтобы они не копились в TPM между процессами
	if(this->_ready){
		// Сбрасываем объект ключа подписи
		::__nts_flush__(this->_transport, this->_context, this->_sign);
		// Сбрасываем объект ключа аттестации
		::__nts_flush__(this->_transport, this->_context, this->_attest);
	}
}
