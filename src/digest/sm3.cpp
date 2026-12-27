/**
 * @file sm3.cpp
 * @date 2026-10-04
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
 * @brief Модуль хеширования SM3 по GB/T 32905-2016
 *
 * @details Преобразование над восемью словами в 32 разряда с блоком в 64 байта и 64
 *          кругами; слова читаются и пишутся от старшего байта
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Подключаем заголовочный файл проекта
 */
#include "sys/wipe.hpp"

/**
 * Подключаем заголовочный файл модуля
 */
#include "digest/sm3.hpp"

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
	using namespace nts::digest;

	/**
	 * Затирание областей памяти берётся из открытого API библиотеки
	 */
	using nts::sys::wipe;

	/**
	 * @brief Начальные значения хеша
	 *
	 * @details Раздел 5.3 GB/T 32905-2016
	 *
	 */
	static constexpr uint32_t H[8] = {
		// Первые четыре начальных значения хеша
		0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
		0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E
	};

	/**
	 * @brief Функция кругового сдвига слова влево
	 *
	 * @param value сдвигаемое слово
	 * @param count количество разрядов сдвига
	 * @return      сдвинутое слово
	 *
	 */
	static constexpr uint32_t __nts_rotl__(const uint32_t value, const unsigned count) noexcept {
		// Если сдвиг нулевой, слово не меняется: сдвиг вправо на 32 разряда не определён
		if(count == 0)
			// Выводим слово без сдвига
			return value;
		// Выводим слово, сдвинутое по кругу
		return ((value << count) | (value >> (32 - count)));
	}
	/**
	 * @brief Функция чтения слова от старшего байта
	 *
	 * @param data читаемые байты
	 * @return     прочитанное слово
	 *
	 */
	static __NTS_INLINE__ uint32_t __nts_load__(const uint8_t * data) noexcept {
		// Выводим слово, собранное от старшего байта
		return (
			(static_cast <uint32_t> (data[0]) << 24) | (static_cast <uint32_t> (data[1]) << 16) |
			(static_cast <uint32_t> (data[2]) << 8) | static_cast <uint32_t> (data[3])
		);
	}
	/**
	 * @brief Функция записи слова от старшего байта
	 *
	 * @param value записываемое слово
	 * @param data  место, в которое записываются байты
	 *
	 */
	static __NTS_INLINE__ void __nts_store__(const uint32_t value, uint8_t * data) noexcept {
		// Записываем старший байт слова
		data[0] = static_cast <uint8_t> (value >> 24);
		// Записываем второй байт слова
		data[1] = static_cast <uint8_t> (value >> 16);
		// Записываем третий байт слова
		data[2] = static_cast <uint8_t> (value >> 8);
		// Записываем младший байт слова
		data[3] = static_cast <uint8_t> (value);
	}
	/**
	 * @brief Функция перестановки P0 расширения расписания
	 *
	 * @param value переставляемое слово
	 * @return      переставленное слово
	 *
	 */
	static __NTS_INLINE__ uint32_t __nts_p0__(const uint32_t value) noexcept {
		// Выводим слово, переставленное по правилу P0
		return (value ^ __nts_rotl__(value, 9) ^ __nts_rotl__(value, 17));
	}
	/**
	 * @brief Функция перестановки P1 расширения расписания
	 *
	 * @param value переставляемое слово
	 * @return      переставленное слово
	 *
	 */
	static __NTS_INLINE__ uint32_t __nts_p1__(const uint32_t value) noexcept {
		// Выводим слово, переставленное по правилу P1
		return (value ^ __nts_rotl__(value, 15) ^ __nts_rotl__(value, 23));
	}
	/**
	 * @brief Функция функции FF круга
	 *
	 * @param x      первое слово
	 * @param y      второе слово
	 * @param z      третье слово
	 * @param round  номер круга
	 * @return       значение функции круга
	 *
	 */
	static __NTS_INLINE__ uint32_t __nts_ff__(const uint32_t x, const uint32_t y, const uint32_t z, const size_t round) noexcept {
		// Если идёт первая шестнадцатка кругов
		if(round < 16)
			// Выводим функцию чётности
			return (x ^ y ^ z);
		// Выводим функцию большинства
		return ((x & y) | (x & z) | (y & z));
	}
	/**
	 * @brief Функция функции GG круга
	 *
	 * @param x      первое слово
	 * @param y      второе слово
	 * @param z      третье слово
	 * @param round  номер круга
	 * @return       значение функции круга
	 *
	 */
	static __NTS_INLINE__ uint32_t __nts_gg__(const uint32_t x, const uint32_t y, const uint32_t z, const size_t round) noexcept {
		// Если идёт первая шестнадцатка кругов
		if(round < 16)
			// Выводим функцию чётности
			return (x ^ y ^ z);
		// Выводим функцию выбора
		return ((x & y) | ((~x) & z));
	}
};

/**
 * @brief Метод разбора блока сообщения
 *
 * @param block разбираемый блок: накопитель либо сам кусок сообщения
 *
 */
void nts::digest::Sm3::compress(const uint8_t * block) noexcept {
	// Расписание слов сообщения
	uint32_t w[68];
	// Расширение расписания слов сообщения
	uint32_t w1[64];
	/**
	 * Читаем шестнадцать слов блока
	 */
	for(size_t i = 0; i < 16; i++)
		// Читаем очередное слово блока от старшего байта
		w[i] = ::__nts_load__(block + (i * 4));
	/**
	 * Расширяем расписание до 68 слов
	 */
	for(size_t i = 16; i < 68; i++)
		// Складываем очередное слово расписания по правилу расширения
		w[i] = (::__nts_p1__(w[i - 16] ^ w[i - 9] ^ ::__nts_rotl__(w[i - 3], 15)) ^ ::__nts_rotl__(w[i - 13], 7) ^ w[i - 6]);
	/**
	 * Расширяем расписание до 64 слов
	 */
	for(size_t i = 0; i < 64; i++)
		// Складываем очередное слово расширения
		w1[i] = (w[i] ^ w[i + 4]);
	// Рабочие переменные круга
	uint32_t a = this->_hash[0], b = this->_hash[1], c = this->_hash[2], d = this->_hash[3];
	// Рабочие переменные круга
	uint32_t e = this->_hash[4], f = this->_hash[5], g = this->_hash[6], h = this->_hash[7];
	/**
	 * Проходим 64 круга преобразования
	 */
	for(size_t i = 0; i < 64; i++){
		// Постоянная круга: 0x79CC4519 первой шестнадцатки, 0x7A879D8A остальных
		const uint32_t t = ((i < 16) ? 0x79CC4519 : 0x7A879D8A);
		// Промежуточная сумма круга
		const uint32_t sum1 = ::__nts_rotl__((::__nts_rotl__(a, 12) + e + ::__nts_rotl__(t, static_cast <unsigned> (i & 31))), 7);
		// Промежуточная сумма круга
		const uint32_t sum2 = (sum1 ^ ::__nts_rotl__(a, 12));
		// Промежуточная сумма круга
		const uint32_t term1 = (::__nts_ff__(a, b, c, i) + d + sum2 + w1[i]);
		// Промежуточная сумма круга
		const uint32_t term2 = (::__nts_gg__(e, f, g, i) + h + sum1 + w[i]);
		// Сдвигаем рабочие переменные
		d = c;
		// Сдвигаем рабочие переменные с круговым сдвигом
		c = ::__nts_rotl__(b, 9);
		// Сдвигаем рабочие переменные
		b = a;
		// Складываем новое значение переменной a
		a = term1;
		// Сдвигаем рабочие переменные
		h = g;
		// Сдвигаем рабочие переменные с круговым сдвигом
		g = ::__nts_rotl__(f, 19);
		// Сдвигаем рабочие переменные
		f = e;
		// Складываем новое значение переменной e с перестановкой P0
		e = ::__nts_p0__(term2);
	}
	// Складываем итог круга с прежним значением хеша
	this->_hash[0] ^= a;
	// Складываем итог круга с прежним значением хеша
	this->_hash[1] ^= b;
	// Складываем итог круга с прежним значением хеша
	this->_hash[2] ^= c;
	// Складываем итог круга с прежним значением хеша
	this->_hash[3] ^= d;
	// Складываем итог круга с прежним значением хеша
	this->_hash[4] ^= e;
	// Складываем итог круга с прежним значением хеша
	this->_hash[5] ^= f;
	// Складываем итог круга с прежним значением хеша
	this->_hash[6] ^= g;
	// Складываем итог круга с прежним значением хеша
	this->_hash[7] ^= h;
}
/**
 * @brief Метод сброса состояния хеширования
 *
 */
void nts::digest::Sm3::reset() noexcept {
	// Сбрасываем признак снятого хеша
	this->_finished = false;
	// Сбрасываем количество байтов незавершённого блока
	this->_size = 0;
	// Сбрасываем количество разобранных байтов
	this->_count = 0;
	/**
	 * Переносим начальные значения хеша
	 */
	for(size_t i = 0; i < 8; i++)
		// Переносим очередное начальное значение
		this->_hash[i] = H[i];
	// Затираем накопитель незавершённого блока
	wipe(this->_block, sizeof(this->_block));
}
/**
 * @brief Метод подачи куска сообщения
 *
 * @param data подаваемый кусок сообщения
 *
 */
void nts::digest::Sm3::update(const view_t & data) noexcept {
	// Если кусок задан длиной без места: подача порчена, хеш сниматься не будет (договор тот же, что у Hasher)
	if((data.data == nullptr) && (data.size > 0)){
		// Запоминаем порчу подачи: снятие хеша отказывает
		this->_finished = true;
		// Выходим из метода
		return;
	}
	// Если хеш уже снят либо кусок сообщения пуст
	if(this->_finished || (data.data == nullptr) || (data.size == 0))
		// Выходим из метода
		return;
	// Число ещё не разобранных байтов куска
	size_t left = data.size;
	// Позиция чтения куска
	const uint8_t * cursor = data.data;
	// Считаем поданные байты
	this->_count += static_cast <uint64_t> (data.size);
	// Если в накопителе есть незавершённый блок
	if(this->_size > 0){
		// Количество байтов, которых накопителю не хватает до целого блока
		const size_t needed = (64 - this->_size);
		// Количество байтов, переносимых в накопитель из куска
		const size_t taken = ((left < needed) ? left : needed);
		/**
		 * Переносим байты куска в накопитель
		 */
		for(size_t i = 0; i < taken; i++)
			// Переносим очередной байт куска
			this->_block[this->_size + i] = cursor[i];
		// Считаем перенесённые байты
		this->_size += taken;
		// Сдвигаем позицию чтения куска
		cursor += taken;
		// Уменьшаем количество не разобранных байтов
		left -= taken;
		// Если блок набрался целиком
		if(this->_size == 64){
			// Разбираем накопленный блок
			this->compress(this->_block);
			// Сбрасываем количество байтов незавершённого блока
			this->_size = 0;
		// Иначе весь кусок ушёл в накопитель, и блок ещё не полон
		} else return;
	}
	/**
	 * Разбираем целые блоки куска прямо из него
	 */
	while(left >= 64){
		// Разбираем очередный блок куска
		this->compress(cursor);
		// Сдвигаем позицию чтения куска
		cursor += 64;
		// Уменьшаем количество не разобранных байтов
		left -= 64;
	}
	/**
	 * Переносим хвост куска в накопитель
	 */
	for(size_t i = 0; i < left; i++)
		// Переносим очередной байт хвоста
		this->_block[i] = cursor[i];
	// Запоминаем количество байтов незавершённого блока
	this->_size = left;
}
/**
 * @brief Метод снятия выработанного хеша
 *
 * @param result место, в которое записывается хеш
 * @param size   размер места в байтах, не меньше длины хеша
 * @return       признак успешности снятия хеша
 *
 */
bool nts::digest::Sm3::finish(uint8_t * result, const size_t size) noexcept {
	// Если хеш уже снят, либо места под него нет, либо оно мало
	if(this->_finished || (result == nullptr) || (size < 32))
		// Выводим отказ снятия хеша
		return false;
	// Количество разобранных разрядов сообщения
	const uint64_t bits = (this->_count << 3);
	// Записываем байт-отделитель за последним байтом сообщения
	this->_block[this->_size++] = 0x80;
	// Если места под поле длины в этом блоке не осталось
	if(this->_size > 56){
		/**
		 * Дополняем блок нулями до конца
		 */
		for(size_t i = this->_size; i < 64; i++)
			// Записываем очередной нулевой байт
			this->_block[i] = 0;
		// Разбираем дополненный блок
		this->compress(this->_block);
		// Сбрасываем количество байтов незавершённого блока
		this->_size = 0;
	}
	/**
	 * Дополняем блок нулями до поля длины
	 */
	for(size_t i = this->_size; i < 56; i++)
		// Записываем очередной нулевой байт
		this->_block[i] = 0;
	// Записываем старшую половину длины сообщения
	::__nts_store__(static_cast <uint32_t> (bits >> 32), this->_block + 56);
	// Записываем младшую половину длины сообщения
	::__nts_store__(static_cast <uint32_t> (bits), this->_block + 60);
	// Разбираем последний блок
	this->compress(this->_block);
	/**
	 * Записываем слова хеша от старшего байта
	 */
	for(size_t i = 0; i < 8; i++)
		// Записываем очередное слово хеша
		::__nts_store__(this->_hash[i], result + (i * 4));
	// Затираем значение хеша
	wipe(this->_hash, sizeof(this->_hash));
	// Затираем накопитель незавершённого блока
	wipe(this->_block, sizeof(this->_block));
	// Сбрасываем количество байтов незавершённого блока
	this->_size = 0;
	// Запоминаем, что хеш снят
	this->_finished = true;
	// Выводим успешность снятия хеша
	return true;
}
/**
 * @brief Конструктор класса Sm3
 *
 */
nts::digest::Sm3::Sm3() noexcept : _finished(true), _size(0), _count(0) {
	// Сбрасываем состояние хеширования
	this->reset();
}
/**
 * @brief Деструктор класса Sm3
 *
 */
nts::digest::Sm3::~Sm3() noexcept {
	// Затираем значение хеша
	wipe(this->_hash, sizeof(this->_hash));
	// Затираем накопитель незавершённого блока
	wipe(this->_block, sizeof(this->_block));
}
/**
 * @brief Функция выработки хеша SM3 целого сообщения
 *
 * @param data   хешируемое сообщение
 * @param result место, в которое записывается хеш
 * @param size   размер места в байтах, не меньше длины хеша
 * @return       признак успешности выработки хеша
 *
 */
bool nts::digest::sm3(const view_t & data, uint8_t * result, const size_t size) noexcept {
	// Объект хеширования
	sm3_t hasher;
	// Подачу целого сообщения
	hasher.update(data);
	// Выводим итог снятия хеша
	return hasher.finish(result, size);
}
