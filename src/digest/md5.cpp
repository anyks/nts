/**
 * @file md5.cpp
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
 * @brief Модуль хеширования MD5 по RFC 1321
 *
 * @details Преобразование над четырьмя словами в 32 разряда с блоком в 64 байта и
 *          64 кругами; слова читаются и пишутся от младшего байта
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
#include "digest/md5.hpp"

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
	 * @brief Круговые постоянные
	 *
	 * @details Целые части чисел 2^32 · |sin(i + 1)|, раздел 3.4 RFC 1321.
	 *
	 */
	static constexpr uint32_t K[64] = {
		// Первые восемь круговых постоянных
		0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE, 0xF57C0FAF, 0x4787C62A, 0xA8304613, 0xFD469501,
		0x698098D8, 0x8B44F7AF, 0xFFFF5BB1, 0x895CD7BE, 0x6B901122, 0xFD987193, 0xA679438E, 0x49B40821,
		0xF61E2562, 0xC040B340, 0x265E5A51, 0xE9B6C7AA, 0xD62F105D, 0x02441453, 0xD8A1E681, 0xE7D3FBC8,
		0x21E1CDE6, 0xC33707D6, 0xF4D50D87, 0x455A14ED, 0xA9E3E905, 0xFCEFA3F8, 0x676F02D9, 0x8D2A4C8A,
		0xFFFA3942, 0x8771F681, 0x6D9D6122, 0xFDE5380C, 0xA4BEEA44, 0x4BDECFA9, 0xF6BB4B60, 0xBEBFBC70,
		0x289B7EC6, 0xEAA127FA, 0xD4EF3085, 0x04881D05, 0xD9D4D039, 0xE6DB99E5, 0x1FA27CF8, 0xC4AC5665,
		0xF4292244, 0x432AFF97, 0xAB9423A7, 0xFC93A039, 0x655B59C3, 0x8F0CCC92, 0xFFEFF47D, 0x85845DD1,
		0x6FA87E4F, 0xFE2CE6E0, 0xA3014314, 0x4E0811A1, 0xF7537E82, 0xBD3AF235, 0x2AD7D2BB, 0xEB86D391
	};
	/**
	 * @brief Величины круговых сдвигов по кругам
	 *
	 * @details Раздел 3.4 RFC 1321: по четыре величины на каждую из четырёх четвертей.
	 *
	 */
	static constexpr unsigned S[64] = {
		// Величины сдвигов первой четверти кругов
		7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
		5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
		4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
		6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
	};
	/**
	 * @brief Начальные значения хеша
	 *
	 * @details Раздел 3.3 RFC 1321
	 *
	 */
	static constexpr uint32_t H[4] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476};

	/**
	 * @brief Функция кругового сдвига слова влево
	 *
	 * @param value сдвигаемое слово
	 * @param count количество разрядов сдвига
	 * @return      сдвинутое слово
	 *
	 */
	static constexpr uint32_t __nts_rotl__(const uint32_t value, const unsigned count) noexcept {
		// Выводим слово, сдвинутое по кругу
		return ((value << count) | (value >> (32 - count)));
	}
	/**
	 * @brief Функция чтения слова от младшего байта
	 *
	 * @param data читаемые байты
	 * @return     прочитанное слово
	 *
	 */
	static __NTS_INLINE__ uint32_t __nts_load__(const uint8_t * data) noexcept {
		// Выводим слово, собранное от младшего байта
		return (
			static_cast <uint32_t> (data[0]) | (static_cast <uint32_t> (data[1]) << 8) |
			(static_cast <uint32_t> (data[2]) << 16) | (static_cast <uint32_t> (data[3]) << 24)
		);
	}
	/**
	 * @brief Функция записи слова от младшего байта
	 *
	 * @param value записываемое слово
	 * @param data  место, в которое записываются байты
	 *
	 */
	static __NTS_INLINE__ void __nts_store__(const uint32_t value, uint8_t * data) noexcept {
		// Записываем младший байт слова
		data[0] = static_cast <uint8_t> (value);
		// Записываем второй байт слова
		data[1] = static_cast <uint8_t> (value >> 8);
		// Записываем третий байт слова
		data[2] = static_cast <uint8_t> (value >> 16);
		// Записываем старший байт слова
		data[3] = static_cast <uint8_t> (value >> 24);
	}
};

/**
 * @brief Метод разбора блока сообщения
 *
 * @param block разбираемый блок: накопитель либо сам кусок сообщения
 *
 */
void nts::digest::Md5::compress(const uint8_t * block) noexcept {
	// Шестнадцать слов блока сообщения
	uint32_t words[16];
	/**
	 * Разбираем блок на шестнадцать слов
	 */
	for(size_t i = 0; i < 16; i++)
		// Читаем очередное слово блока от младшего байта
		words[i] = ::__nts_load__(block + (i * 4));
	// Рабочие регистры круга из текущего значения хеша
	uint32_t regA = this->_hash[0], regB = this->_hash[1], regC = this->_hash[2], regD = this->_hash[3];
	/**
	 * Проходим 64 круга преобразования
	 */
	for(size_t i = 0; i < 64; i++){
		// Номер слова сообщения, берущегося в круге
		size_t wordIndex = 0;
		// Значение булевой функции круга
		uint32_t roundFunction = 0;
		// Если идёт первая четверть кругов
		if(i < 16){
			// Функция F: по маске b берём c, иначе d
			roundFunction = ((regB & regC) | ((~regB) & regD));
			// Берём слово сообщения по номеру круга
			wordIndex = i;
		// Если идёт вторая четверть кругов
		} else if(i < 32) {
			// Функция G: по маске d берём b, иначе c
			roundFunction = ((regD & regB) | ((~regD) & regC));
			// Берём слово со смещением (5 * i + 1) по модулю 16
			wordIndex = (((5 * i) + 1) % 16);
		// Если идёт третья четверть кругов
		} else if(i < 48) {
			// Функция H: исключающее или регистров b, c, d
			roundFunction = (regB ^ regC ^ regD);
			// Берём слово со смещением (3 * i + 5) по модулю 16
			wordIndex = (((3 * i) + 5) % 16);
		// Если идёт последняя четверть кругов
		} else {
			// Функция I: c xor (b или не d)
			roundFunction = (regC ^ (regB | (~regD)));
			// Берём слово со смещением 7 * i по модулю 16
			wordIndex = ((7 * i) % 16);
		}
		// Сумма круга: регистр a, функция, постоянная и слово сообщения
		const uint32_t roundSum = (regA + roundFunction + K[i] + words[wordIndex]);
		// Переносим прежний регистр d в a
		regA = regD;
		// Переносим прежний регистр c в d
		regD = regC;
		// Переносим прежний регистр b в c
		regC = regB;
		// Новое b — прежнее b плюс круговой сдвиг суммы
		regB = (regB + ::__nts_rotl__(roundSum, S[i]));
	}
	// Прибавляем регистр a к первому слову хеша
	this->_hash[0] += regA;
	// Прибавляем регистр b ко второму слову хеша
	this->_hash[1] += regB;
	// Прибавляем регистр c к третьему слову хеша
	this->_hash[2] += regC;
	// Прибавляем регистр d к четвёртому слову хеша
	this->_hash[3] += regD;
}
/**
 * @brief Метод сброса состояния хеширования
 *
 */
void nts::digest::Md5::reset() noexcept {
	// Сбрасываем количество байтов незавершённого блока
	this->_size = 0;
	// Сбрасываем количество разобранных байтов
	this->_count = 0;
	// Сбрасываем признак снятого хеша
	this->_finished = false;
	/**
	 * Переносим начальные значения хеша
	 */
	for(size_t i = 0; i < 4; i++)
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
void nts::digest::Md5::update(const view_t & data) noexcept {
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
bool nts::digest::Md5::finish(uint8_t * result, const size_t size) noexcept {
	// Если хеш уже снят, либо места под него нет, либо оно мало
	if(this->_finished || (result == nullptr) || (size < 16))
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
	// Записываем младшую половину длины сообщения от младшего байта
	::__nts_store__(static_cast <uint32_t> (bits), this->_block + 56);
	// Записываем старшую половину длины сообщения от младшего байта
	::__nts_store__(static_cast <uint32_t> (bits >> 32), this->_block + 60);
	// Разбираем последний блок
	this->compress(this->_block);
	/**
	 * Записываем слова хеша от младшего байта
	 */
	for(size_t i = 0; i < 4; i++)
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
 * @brief Конструктор класса Md5
 *
 */
nts::digest::Md5::Md5() noexcept : _finished(true), _size(0), _count(0) {
	// Сбрасываем состояние хеширования
	this->reset();
}
/**
 * @brief Деструктор класса Md5
 *
 */
nts::digest::Md5::~Md5() noexcept {
	// Затираем значение хеша
	wipe(this->_hash, sizeof(this->_hash));
	// Затираем накопитель незавершённого блока
	wipe(this->_block, sizeof(this->_block));
}
/**
 * @brief Функция выработки хеша MD5 целого сообщения
 *
 * @param data   хешируемое сообщение
 * @param result место, в которое записывается хеш
 * @param size   размер места в байтах, не меньше длины хеша
 * @return       признак успешности выработки хеша
 *
 */
bool nts::digest::md5(const view_t & data, uint8_t * result, const size_t size) noexcept {
	// Объект хеширования
	md5_t hasher;
	// Подачу целого сообщения
	hasher.update(data);
	// Выводим итог снятия хеша
	return hasher.finish(result, size);
}
