/**
 * @file hello.cpp
 * @date 2026-08-29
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
 * @brief Исходный файл модуля приветствий рукопожатия протокола TLS
 *
 * @section Намеренные решения
 *
 *  1. Тела расширений не переписываются, а смотрят внутрь разбираемой области. Приветствие
 *    клиента несёт до сотни расширений, и самое крупное из них - открытая часть ключа
 *    обмена: переписывать их значило бы копировать всё приветствие второй раз ради того,
 *    что потом разберут на месте.
 *
 *  2. Повторный вид расширения отвергается разбором. Раздел 4.2 RFC 8446 запрещает его
 *    прямо, а последствия у пропуска тяжёлые: разборщики расширений разыскивают своё
 *    расширение по виду, и который из двух они найдут, зависело бы от порядка поиска.
 *
 *  3. Поля, доставшиеся от предыдущих изданий, разбираются, но не истолковываются. Способ
 *    сжатия, опознаватель связи и версия в теле приветствия своего назначения в издании
 *    TLS 1.3 не имеют, а правила о них принадлежат состоянию рукопожатия, а не разбору
 *    тела: разбор обязан прочесть их и выдать наверх.
 *
 *  4. Лишние байты за телом приветствия - отказ. Длина сообщения объявлена его обвязкой, и
 *    остаток за разобранными полями означает, что либо длина, либо содержимое лгут.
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
 * Подключаем заголовочный файл проекта
 */
#include "field/field.hpp"

/**
 * Подключаем заголовочный файл модуля
 */
#include "hello/hello.hpp"

/**
 * Используем стандартное пространство имён
 */
using namespace std;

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
	 * Пространство имён модуля
	 */
	using namespace nts::hello;

	/**
	 * @brief Отказы работы модуля
	 *
	 * @note Имя заведено своё намеренно: у glibc есть собственный error_t в глобальном
	 *       пространстве имён (расширение GNU в <errno.h>), а помощники лежат в
	 *       безымянном пространстве, откуда поиск имени уходит сразу в глобальное - и
	 *       всякое обращение к error_t выходит там двусмысленным. Своё имя поиск
	 *       находит прежде глобального, и двусмысленности не возникает
	 *
	 */
	using error_t = hello::error_t;

	/**
	 * @brief Случайное значение просьбы о повторе приветствия клиента
	 *
	 * @details Раздел 4.1.3 RFC 8446: значение назначено заранее и есть хеш строки
	 *          «HelloRetryRequest» по алгоритму SHA-256
	 *
	 */
	static const uint8_t RETRY[HELLO_RANDOM] = {
		// Хеш строки просьбы о повторе приветствия
		0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
		0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
	};

	/**
	 * @brief Функция перевода отказа составителя полей в отказ модуля
	 *
	 * @note Нехватка памяти обязана дойти до вызывающего своим именем: составитель
	 *       перехватывает её сам и отвечает отказом, а не исключением, и молчаливый
	 *       перевод этого отказа в невхождение поля прятал бы истинную причину
	 *
	 * @param failure отказ, которым ответил составитель полей
	 * @return        отказ модуля, отвечающий отказу составителя
	 *
	 */
	static constexpr error_t __nts_translate__(const field::error_t failure) noexcept {
		// Если составитель полей отказом не ответил
		if(failure == field::error_t::NONE)
			// Выводим успешность составления
			return error_t::NONE;
		// Если памяти под накопитель составителя не хватило
		if(failure == field::error_t::MEMORY)
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		// Выводим отказ невхождения поля в свою длину
		return error_t::LENGTH;
	}
	/**
	 * @brief Функция разбора перечня расширений приветствия
	 *
	 * @param data   разбираемая область расширений приветствия
	 * @param result перечень, в который помещаются разобранные расширения
	 * @return       отказ разбора перечня расширений
	 *
	 */
	static __NTS_INLINE__ error_t __nts_extensions__(const view_t & data, vector <extension_t> & result) noexcept {
		// Объект разборщика полей перечня расширений
		field::scanner_t scanner;
		// Устанавливаем разбираемую область расширений приветствия
		scanner.start(data);
		// Битовая карта встреченных видов расширений: повтор ловится за постоянное время, а не обходом перечня (16383 пустых расширения давали 1,3·10^8 сравнений)
		uint64_t seen[1024] = {0};
		/**
		 * Перебираем расширения приветствия до конца перечня
		 */
		while(scanner.left() > 0){
			// Вид очередного расширения приветствия
			uint32_t type = 0;
			// Если вид очередного расширения прочитать не удалось
			if(scanner.number(type, 2) != field::error_t::NONE)
				// Выводим отказ разбора перечня расширений
				return error_t::EXTENSION;
			// Тело очередного расширения приветствия
			view_t body;
			// Если тело очередного расширения прочитать не удалось
			if(scanner.vector(body, 2) != field::error_t::NONE)
				// Выводим отказ разбора перечня расширений
				return error_t::EXTENSION;
			/**
			 * Раздел 4.2 RFC 8446: расширение одного вида дважды объявлено быть не вправе
			 */
			if((seen[type / 64] >> (type % 64)) & 1)
				// Выводим отказ повторного объявления расширения
				return error_t::EXTENSION;
			// Отмечаем вид расширения встреченным
			seen[type / 64] |= (static_cast <uint64_t> (1) << (type % 64));
			/**
			 * Выполняем перехват ошибок
			 */
			try {
				// Добавляем очередное расширение в перечень расширений приветствия
				result.push_back(extension_t(static_cast <uint16_t> (type), body));
			/**
			 * Выполняем перехват ошибок
			 */
			} catch(const std::bad_alloc &) {
				// Выводим отказ нехватки памяти
				return error_t::MEMORY;
			}
		}
		// Выводим успешность разбора перечня расширений
		return error_t::NONE;
	}
	/**
	 * @brief Функция составления перечня расширений приветствия
	 *
	 * @param extensions составляемый перечень расширений приветствия
	 * @param builder    составитель, в который дописывается перечень расширений
	 * @return           отказ составления перечня расширений
	 *
	 */
	static __NTS_INLINE__ error_t __nts_compose__(const vector <extension_t> & extensions, field::builder_t & builder) noexcept {
		// Отказ, которым ответил составитель полей
		field::error_t failure = field::error_t::NONE;
		// Если перечень расширений приветствия открыть не удалось
		if((failure = builder.open(2)) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return __nts_translate__(failure);
		/**
		 * Перебираем расширения составляемого приветствия
		 */
		for(auto & item : extensions){
			// Если вид очередного расширения записать не удалось
			if((failure = builder.number(static_cast <uint32_t> (item.type), 2)) != field::error_t::NONE)
				// Выводим отказ, которым ответил составитель полей
				return __nts_translate__(failure);
			// Если тело очередного расширения открыть не удалось
			if((failure = builder.open(2)) != field::error_t::NONE)
				// Выводим отказ, которым ответил составитель полей
				return __nts_translate__(failure);
			// Если тело очередного расширения записать не удалось
			if((failure = builder.bytes(item.data)) != field::error_t::NONE)
				// Выводим отказ, которым ответил составитель полей
				return __nts_translate__(failure);
			// Если тело очередного расширения закрыть не удалось
			if((failure = builder.close()) != field::error_t::NONE)
				// Выводим отказ, которым ответил составитель полей
				return __nts_translate__(failure);
		}
		// Если перечень расширений приветствия закрыть не удалось
		if((failure = builder.close()) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return __nts_translate__(failure);
		// Выводим успешность составления перечня расширений
		return error_t::NONE;
	}
};

/**
 * @brief Конструктор класса Client
 *
 */
nts::hello::Client::Client() noexcept : version(0) {
	// Обнуляем случайное значение приветствия
	::memset(this->random, 0, sizeof(this->random));
}
/**
 * @brief Конструктор класса Server
 *
 */
nts::hello::Server::Server() noexcept : version(0), suite(0), method(0) {
	// Обнуляем случайное значение приветствия
	::memset(this->random, 0, sizeof(this->random));
}
/**
 * @brief Функция поиска расширения приветствия по его виду
 *
 * @param extensions перечень расширений приветствия
 * @param type       разыскиваемый вид расширения
 * @return           найденное расширение либо nullptr
 *
 */
const extension_t * nts::hello::extension(const vector <extension_t> & extensions, const uint16_t type) noexcept {
	/**
	 * Перебираем расширения приветствия
	 */
	for(auto & item : extensions){
		// Если разыскиваемое расширение приветствия найдено
		if(item.type == type)
			// Выводим найденное расширение приветствия
			return &item;
	}
	// Выводим признак того, что расширение в приветствии не объявлено
	return nullptr;
}
/**
 * @brief Функция проверки того, что приветствие сервера есть просьба о повторе
 *
 * @param hello проверяемое приветствие сервера
 * @return      признак того, что сервер просит повторить приветствие клиента
 *
 */
bool nts::hello::retry(const server_t & hello) noexcept {
	// Выводим признак схождения случайного значения с назначенным заранее
	return (::memcmp(hello.random, RETRY, HELLO_RANDOM) == 0);
}
/**
 * @brief Функция разбора тела приветствия клиента
 *
 * @param data   разбираемое тело приветствия клиента
 * @param result приветствие, в которое помещается итог разбора
 * @return       отказ разбора приветствия клиента
 *
 */
nts::hello::error_t nts::hello::parse(const view_t & data, client_t & result) noexcept {
	// Выводим итог разбора приветствия переноса записями: метки возврата состояния в нём нет
	return parse(data, result, false);
}
/**
 * @brief Функция разбора тела приветствия клиента с учётом переноса
 *
 * @param data     разбираемое тело приветствия клиента
 * @param result   приветствие, в которое помещается итог разбора
 * @param datagram признак приветствия поверх дейтаграмм: за опознавателем связи идёт метка возврата состояния
 * @return         отказ разбора приветствия клиента
 *
 */
nts::hello::error_t nts::hello::parse(const view_t & data, client_t & result, const bool datagram) noexcept {
	// Объект разборщика полей тела приветствия
	field::scanner_t scanner;
	// Устанавливаем разбираемое тело приветствия клиента
	scanner.start(data);
	// Версия протокола, доставшаяся от предыдущих изданий
	uint32_t version = 0;
	// Если версию протокола прочитать не удалось
	if(scanner.number(version, 2) != field::error_t::NONE)
		// Выводим отказ обрыва тела приветствия
		return error_t::HUNGRY;
	// Случайное значение приветствия клиента
	view_t random;
	// Если случайное значение приветствия прочитать не удалось
	if(scanner.bytes(random, HELLO_RANDOM) != field::error_t::NONE)
		// Выводим отказ обрыва тела приветствия
		return error_t::HUNGRY;
	// Опознаватель связи, доставшийся от предыдущих изданий
	view_t session;
	// Если опознаватель связи прочитать не удалось
	if(scanner.vector(session, 1) != field::error_t::NONE)
		// Выводим отказ обрыва тела приветствия
		return error_t::HUNGRY;
	// Если опознаватель связи длиннее дозволенного протоколом
	if(session.size > HELLO_SESSION)
		// Выводим отказ недозволенной длины опознавателя связи
		return error_t::SESSION;
	// Метка возврата состояния приветствия поверх дейтаграмм
	view_t cookie;
	// Раздел 4.2.1 RFC 6347 и раздел 5.3 RFC 9147: поверх дейтаграмм за опознавателем идёт метка с однобайтовой длиной
	if(datagram && (scanner.vector(cookie, 1) != field::error_t::NONE))
		// Выводим отказ обрыва тела приветствия
		return error_t::HUNGRY;
	// Перечень предлагаемых наборов шифрования
	view_t suites;
	// Если перечень наборов шифрования прочитать не удалось
	if(scanner.vector(suites, 2) != field::error_t::NONE)
		// Выводим отказ обрыва тела приветствия
		return error_t::HUNGRY;
	// Если перечень наборов шифрования пуст либо оборван посреди набора
	if((suites.size == 0) || ((suites.size % 2) != 0))
		// Выводим отказ неверного перечня наборов шифрования
		return error_t::SUITE;
	// Перечень способов сжатия, доставшийся от предыдущих изданий
	view_t methods;
	// Если перечень способов сжатия прочитать не удалось
	if(scanner.vector(methods, 1) != field::error_t::NONE)
		// Выводим отказ обрыва тела приветствия
		return error_t::HUNGRY;
	// Если перечень способов сжатия пуст
	if(methods.size == 0)
		// Выводим отказ пустого перечня способов сжатия
		return error_t::METHOD;
	// Перечень расширений приветствия клиента
	view_t extensions;
	/**
	 * Раздел 4.1.2 RFC 8446: приветствие прежних изданий поля расширений может не
	 * нести вовсе, и наличие расширений узнаётся по байтам за способами сжатия.
	 * Такое приветствие годно, а об издании рассудит движок
	 */
	if((scanner.left() > 0) && (scanner.vector(extensions, 2) != field::error_t::NONE))
		// Выводим отказ обрыва тела приветствия
		return error_t::HUNGRY;
	// Если за телом приветствия идут лишние байты
	if(scanner.left() > 0)
		// Выводим отказ лишних байтов за телом приветствия
		return error_t::TRAILING;
	// Разобранный перечень расширений приветствия клиента
	vector <extension_t> list;
	// Разбираем перечнь расширений приветствия
	const error_t error = ::__nts_extensions__(extensions, list);
	// Если перечень расширений приветствия разобрать не удалось
	if(error != error_t::NONE)
		// Выводим отказ разбора перечня расширений
		return error;
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Устанавливаем перечень предлагаемых наборов шифрования
		result.suites.assign((suites.size / 2), 0);
		/**
		 * Перебираем предлагаемые наборы шифрования
		 */
		for(size_t i = 0; i < result.suites.size(); i++)
			// Устанавливаем очередной предлагаемый набор шифрования
			result.suites[i] = static_cast <uint16_t> ((static_cast <uint16_t> (suites.data[i * 2]) << 8) | static_cast <uint16_t> (suites.data[(i * 2) + 1]));
		// Устанавливаем опознаватель связи приветствия клиента
		result.session.assign(session.data, session.data + session.size);
		// Устанавливаем метку возврата состояния приветствия клиента: пустую у переноса записями
		result.cookie.assign(cookie.data, cookie.data + cookie.size);
		// Устанавливаем перечень способов сжатия приветствия клиента
		result.methods.assign(methods.data, methods.data + methods.size);
		// Устанавливаем перечень расширений приветствия клиента
		result.extensions = list;
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Выводим отказ нехватки памяти
		return error_t::MEMORY;
	}
	// Устанавливаем версию протокола приветствия клиента
	result.version = static_cast <uint16_t> (version);
	// Устанавливаем случайное значение приветствия клиента
	::memcpy(result.random, random.data, HELLO_RANDOM);
	// Выводим успешность разбора приветствия клиента
	return error_t::NONE;
}
/**
 * @brief Функция разбора тела приветствия сервера
 *
 * @param data   разбираемое тело приветствия сервера
 * @param result приветствие, в которое помещается итог разбора
 * @return       отказ разбора приветствия сервера
 *
 */
nts::hello::error_t nts::hello::parse(const view_t & data, server_t & result) noexcept {
	// Объект разборщика полей тела приветствия
	field::scanner_t scanner;
	// Устанавливаем разбираемое тело приветствия сервера
	scanner.start(data);
	// Версия протокола, доставшаяся от предыдущих изданий
	uint32_t version = 0;
	// Если версию протокола прочитать не удалось
	if(scanner.number(version, 2) != field::error_t::NONE)
		// Выводим отказ обрыва тела приветствия
		return error_t::HUNGRY;
	// Случайное значение приветствия сервера
	view_t random;
	// Если случайное значение приветствия прочитать не удалось
	if(scanner.bytes(random, HELLO_RANDOM) != field::error_t::NONE)
		// Выводим отказ обрыва тела приветствия
		return error_t::HUNGRY;
	// Опознаватель связи, повторённый за приветствием клиента
	view_t session;
	// Если опознаватель связи прочитать не удалось
	if(scanner.vector(session, 1) != field::error_t::NONE)
		// Выводим отказ обрыва тела приветствия
		return error_t::HUNGRY;
	// Если опознаватель связи длиннее дозволенного протоколом
	if(session.size > HELLO_SESSION)
		// Выводим отказ недозволенной длины опознавателя связи
		return error_t::SESSION;
	// Выбранный сервером набор шифрования
	uint32_t suite = 0;
	// Если выбранный набор шифрования прочитать не удалось
	if(scanner.number(suite, 2) != field::error_t::NONE)
		// Выводим отказ обрыва тела приветствия
		return error_t::HUNGRY;
	// Выбранный способ сжатия, доставшийся от предыдущих изданий
	uint32_t method = 0;
	// Если выбранный способ сжатия прочитать не удалось
	if(scanner.number(method, 1) != field::error_t::NONE)
		// Выводим отказ обрыва тела приветствия
		return error_t::HUNGRY;
	// Перечень расширений приветствия сервера
	view_t extensions;
	// Если перечень расширений есть и прочитать его не удалось: раздел 7.4.1.3 RFC 5246 дозволяет серверу 1.2 ответить без блока расширений
	if((scanner.left() > 0) && (scanner.vector(extensions, 2) != field::error_t::NONE))
		// Выводим отказ обрыва тела приветствия
		return error_t::HUNGRY;
	// Если за телом приветствия идут лишние байты
	if(scanner.left() > 0)
		// Выводим отказ лишних байтов за телом приветствия
		return error_t::TRAILING;
	// Разобранный перечень расширений приветствия сервера
	vector <extension_t> list;
	// Разбираем перечнь расширений приветствия
	const error_t error = ::__nts_extensions__(extensions, list);
	// Если перечень расширений приветствия разобрать не удалось
	if(error != error_t::NONE)
		// Выводим отказ разбора перечня расширений
		return error;
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Устанавливаем опознаватель связи приветствия сервера
		result.session.assign(session.data, session.data + session.size);
		// Устанавливаем перечень расширений приветствия сервера
		result.extensions = list;
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Выводим отказ нехватки памяти
		return error_t::MEMORY;
	}
	// Устанавливаем версию протокола приветствия сервера
	result.version = static_cast <uint16_t> (version);
	// Устанавливаем случайное значение приветствия сервера
	::memcpy(result.random, random.data, HELLO_RANDOM);
	// Устанавливаем выбранный сервером набор шифрования
	result.suite = static_cast <uint16_t> (suite);
	// Устанавливаем выбранный способ сжатия
	result.method = static_cast <uint8_t> (method);
	// Выводим успешность разбора приветствия сервера
	return error_t::NONE;
}
/**
 * @brief Функция составления тела приветствия клиента
 *
 * @param hello  составляемое приветствие клиента
 * @param result накопитель, в конец которого дописывается тело приветствия
 * @return       отказ составления приветствия клиента
 *
 */
nts::hello::error_t nts::hello::build(const client_t & hello, vector <uint8_t> & result) noexcept {
	// Выводим итог составления приветствия переноса записями: метка возврата состояния в нём не пишется
	return build(hello, result, false);
}
/**
 * @brief Функция составления тела приветствия клиента с учётом переноса
 *
 * @param hello    составляемое приветствие клиента
 * @param result   накопитель, в конец которого дописывается тело приветствия
 * @param datagram признак приветствия поверх дейтаграмм: за опознавателем связи пишется метка возврата состояния
 * @return         отказ составления приветствия клиента: COOKIE у метки длиннее 255 байтов
 *
 */
nts::hello::error_t nts::hello::build(const client_t & hello, vector <uint8_t> & result, const bool datagram) noexcept {
	// Если опознаватель связи длиннее дозволенного протоколом
	if(hello.session.size() > HELLO_SESSION)
		// Выводим отказ недозволенной длины опознавателя связи
		return error_t::SESSION;
	// Раздел 4.2.1 RFC 6347: метка возврата состояния несёт однобайтовую длину
	if(datagram && (hello.cookie.size() > HELLO_COOKIE))
		// Выводим отказ недозволенной длины метки возврата состояния
		return error_t::COOKIE;
	// Если перечень предлагаемых наборов шифрования пуст
	if(hello.suites.empty())
		// Выводим отказ пустого перечня наборов шифрования
		return error_t::SUITE;
	// Если перечень способов сжатия пуст
	if(hello.methods.empty())
		// Выводим отказ пустого перечня способов сжатия
		return error_t::METHOD;
	// Объект составителя полей тела приветствия
	field::builder_t builder;
	// Отказ, которым ответил составитель полей
	field::error_t failure = field::error_t::NONE;
	// Отказ, которым завершилось составление тела приветствия
	error_t outcome = error_t::NONE;
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Записываем версию протокола, доставшуюся от предыдущих изданий
		if((failure = builder.number(static_cast <uint32_t> (hello.version), 2)) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Записываем случайное значение приветствия клиента
		if((failure = builder.bytes(view_t(hello.random, HELLO_RANDOM))) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Открываем поле опознавателя связи
		if((failure = builder.open(1)) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Записываем опознаватель связи приветствия клиента
		if((failure = builder.bytes(view_t(hello.session.data(), hello.session.size()))) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Закрываем поле опознавателя связи
		if((failure = builder.close()) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Если приветствие идёт поверх дейтаграмм
		if(datagram){
			// Открываем поле метки возврата состояния
			if((failure = builder.open(1)) != field::error_t::NONE)
				// Выводим отказ, которым ответил составитель полей
				return ::__nts_translate__(failure);
			// Записываем метку возврата состояния: пустую у DTLS 1.3, из HelloVerifyRequest у DTLS 1.2
			if((failure = builder.bytes(view_t(hello.cookie.data(), hello.cookie.size()))) != field::error_t::NONE)
				// Выводим отказ, которым ответил составитель полей
				return ::__nts_translate__(failure);
			// Закрываем поле метки возврата состояния
			if((failure = builder.close()) != field::error_t::NONE)
				// Выводим отказ, которым ответил составитель полей
				return ::__nts_translate__(failure);
		}
		// Открываем перечень предлагаемых наборов шифрования
		if((failure = builder.open(2)) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		/**
		 * Перебираем предлагаемые наборы шифрования
		 */
		for(auto & item : hello.suites)
			// Записываем очередной предлагаемый набор шифрования
			if((failure = builder.number(static_cast <uint32_t> (item), 2)) != field::error_t::NONE)
				// Выводим отказ, которым ответил составитель полей
				return ::__nts_translate__(failure);
		// Если перечень наборов шифрования закрыть не удалось
		if((failure = builder.close()) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Открываем перечень способов сжатия
		if((failure = builder.open(1)) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Записываем перечень способов сжатия приветствия клиента
		if((failure = builder.bytes(view_t(hello.methods.data(), hello.methods.size()))) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Если перечень способов сжатия закрыть не удалось
		if((failure = builder.close()) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Составление перечня расширений приветствия
		outcome = ::__nts_compose__(hello.extensions, builder);
		// Если тело приветствия клиента составлено
		if(outcome == error_t::NONE){
			// Получаем составленное тело приветствия клиента
			const view_t data = builder.data();
			// Дописывание тела приветствия в накопитель
			result.insert(result.end(), data.data, data.data + data.size);
		}
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Запоминаем отказ нехватки памяти
		outcome = error_t::MEMORY;
	}
	// Выводим отказ, которым завершилось составление приветствия клиента
	return outcome;
}
/**
 * @brief Функция составления тела приветствия сервера
 *
 * @param hello  составляемое приветствие сервера
 * @param result накопитель, в конец которого дописывается тело приветствия
 * @return       отказ составления приветствия сервера
 *
 */
nts::hello::error_t nts::hello::build(const server_t & hello, vector <uint8_t> & result) noexcept {
	// Если опознаватель связи длиннее дозволенного протоколом
	if(hello.session.size() > HELLO_SESSION)
		// Выводим отказ недозволенной длины опознавателя связи
		return error_t::SESSION;
	// Объект составителя полей тела приветствия
	field::builder_t builder;
	// Отказ, которым ответил составитель полей
	field::error_t failure = field::error_t::NONE;
	// Отказ, которым завершилось составление тела приветствия
	error_t outcome = error_t::NONE;
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Записываем версию протокола, доставшуюся от предыдущих изданий
		if((failure = builder.number(static_cast <uint32_t> (hello.version), 2)) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Записываем случайное значение приветствия сервера
		if((failure = builder.bytes(view_t(hello.random, HELLO_RANDOM))) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Открываем поле опознавателя связи
		if((failure = builder.open(1)) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Записываем опознаватель связи приветствия сервера
		if((failure = builder.bytes(view_t(hello.session.data(), hello.session.size()))) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Закрываем поле опознавателя связи
		if((failure = builder.close()) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Записываем выбранный сервером набор шифрования
		if((failure = builder.number(static_cast <uint32_t> (hello.suite), 2)) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Записываем выбранный способ сжатия
		if((failure = builder.number(static_cast <uint32_t> (hello.method), 1)) != field::error_t::NONE)
			// Выводим отказ, которым ответил составитель полей
			return ::__nts_translate__(failure);
		// Составление перечня расширений приветствия
		outcome = ::__nts_compose__(hello.extensions, builder);
		// Если тело приветствия сервера составлено
		if(outcome == error_t::NONE){
			// Получаем составленное тело приветствия сервера
			const view_t data = builder.data();
			// Дописывание тела приветствия в накопитель
			result.insert(result.end(), data.data, data.data + data.size);
		}
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const std::bad_alloc &) {
		// Запоминаем отказ нехватки памяти
		outcome = error_t::MEMORY;
	}
	// Выводим отказ, которым завершилось составление приветствия сервера
	return outcome;
}

/**
 * @brief Конструктор класса Extension
 *
 */
nts::hello::Extension::Extension() noexcept : type(0) {}
/**
 * @brief Конструктор класса Extension
 *
 * @param type вид расширения приветствия
 * @param data тело расширения приветствия
 *
 */
nts::hello::Extension::Extension(const uint16_t type, const view_t & data) noexcept : type(type), data(data) {}
