/**
 * @file hqc.cpp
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
 * @brief Модуль инкапсуляции ключа на кодах HQC по спецификации 2026-10-12 —
 *        конкатенированный укороченный Reed-Solomon и дублированный Reed-Muller,
 *        кольцо F2[X]/(X^deg-1), преобразование Fujisaki-Okamoto с неявным отказом
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные заголовочные файлы
 */
#include <vector>
#include <cstring>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "digest/sha3.hpp"
#include "entropy/entropy.hpp"

/**
 * Подключаем заголовочный файл модуля
 */
#include "agreement/hqc.hpp"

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
	using namespace nts::agreement;

	/**
	 * @brief Параметры набора HQC
	 *
	 */
	typedef struct Params {
		// Маска значащих бит последнего байта вектора кольца
		uint8_t mask = 0;
		// Ёмкость исправления ошибок Reed-Solomon
		size_t t1 = 0;
		// Степень кольца F2[X]/(X^deg-1), она же длина векторов
		size_t deg = 0;
		// Длина укороченного слова Reed-Solomon в байтах
		size_t rsN = 0;
		// Длина дублированного блока Reed-Muller в байтах
		size_t rmN = 0;
		// Кратность дублирования блока Reed-Muller
		size_t mult = 0;
		// Размерность сообщения Reed-Solomon в битах
		size_t msgBits = 0;
		// Вес секретных векторов при выработке пары ключей
		size_t secWeight = 0;
		// Вес векторов случайности и ошибки при шифровании
		size_t errWeight = 0;
	} params_t;

	/**
	 * Порождающий многочлен укороченного Reed-Solomon [46,16,31] для HQC-128
	 */
	static constexpr const uint8_t G1[] = {74,81,224,114,221,115,110,88,91,151,139,151,84,184,21,242,97,199,87,113,104,184,197,111,89,81,156,71,128,217,1};
	/**
	 * Порождающий многочлен укороченного Reed-Solomon [56,24,33] для HQC-192
	 */
	static constexpr const uint8_t G3[] = {56,180,145,30,131,105,28,60,107,33,206,184,155,249,153,231,112,11,231,1,144,201,71,62,8,150,142,246,33,214,26,150,1};
	/**
	 * Порождающий многочлен укороченного Reed-Solomon [90,32,59] для HQC-256
	 */
	static constexpr const uint8_t G5[] = {35,203,35,52,165,121,125,73,136,42,235,82,232,122,67,98,51,188,230,82,164,117,103,184,209,218,244,181,122,10,25,138,216,182,225,145,100,244,5,142,213,238,15,150,59,28,244,222,252,85,125,59,52,215,180,34,173,208,1};
	/**
	 * Порождающая матрица Reed-Muller RM(1,7): восемь строк по шестнадцать байтов
	 */
	static constexpr const uint8_t RM_GEN[8][16] = {
		{0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF},
		{0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF},
		{0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF},
		{0x00,0x00,0xFF,0xFF,0x00,0x00,0xFF,0xFF,0x00,0x00,0xFF,0xFF,0x00,0x00,0xFF,0xFF},
		{0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF},
		{0x0F,0x0F,0x0F,0x0F,0x0F,0x0F,0x0F,0x0F,0x0F,0x0F,0x0F,0x0F,0x0F,0x0F,0x0F,0x0F},
		{0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33},
		{0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55}
	};

	/**
	 * Таблица экспонент поля F256 по образующей 3, удвоенная для сложения логарифмов
	 */
	static uint8_t __nts_gf_exp__[512];
	/**
	 * Таблица дискретных логарифмов поля F256 по образующей 3
	 */
	static uint8_t __nts_gf_log__[256];
	/**
	 * Признак того, что таблицы поля уже построены
	 */
	static bool __nts_gf_ready__ = false;

	/**
	 * @brief Функция построения таблиц поля F256
	 *
	 */
	static __NTS_INLINE__ void __nts_gf_init__() noexcept {
		// Таблицы строятся один раз за время работы модуля
		if(__nts_gf_ready__)
			// Повторное построение не нужно
			return;
		// Текущая степень образующей, начиная с единицы поля
		uint32_t value = 1;
		/**
		 * Заполняем экспоненту и логарифм степенями образующей 3 по многочлену 0x11B
		 */
		for(size_t i = 0; i < 255; i++){
			// Запоминаем элемент поля как степень образующей
			__nts_gf_exp__[i] = static_cast <uint8_t> (value);
			// Запоминаем показатель степени для этого элемента
			__nts_gf_log__[value] = static_cast <uint8_t> (i);
			// Умножаем на образующую 3 сдвигом и сложением: (value<<1) ^ value
			value = (value << 1) ^ value;
			// Вышли за восьмой разряд — приводим по неприводимому многочлену
			if(value & 0x100)
				// Складываем с многочленом 0x11B
				value ^= 0x11B;
		}
		/**
		 * Дублируем таблицу экспонент, чтобы сумма логарифмов не требовала приведения
		 */
		for(size_t i = 255; i < 512; i++)
			// Вторая половина повторяет первую по периоду 255
			__nts_gf_exp__[i] = __nts_gf_exp__[i - 255];
		// Отмечаем таблицы построенными
		__nts_gf_ready__ = true;
	}
	/**
	 * @brief Функция умножения в поле F256
	 *
	 * @param left  первый множитель
	 * @param right второй множитель
	 * @return      произведение элементов поля
	 *
	 */
	static __NTS_INLINE__ uint8_t __nts_gf_mul__(const uint8_t left, const uint8_t right) noexcept {
		// Нуль поглощает умножение, логарифм нуля не определён
		if(left == 0 || right == 0)
			// Произведение с нулём равно нулю
			return 0;
		// Складываем логарифмы и берём экспоненту суммы
		return __nts_gf_exp__[static_cast <size_t> (__nts_gf_log__[left]) + __nts_gf_log__[right]];
	}
	/**
	 * @brief Функция обращения в поле F256
	 *
	 * @param value обращаемый ненулевой элемент
	 * @return      обратный элемент поля
	 *
	 */
	static __NTS_INLINE__ uint8_t __nts_gf_inv__(const uint8_t value) noexcept {
		// Обратный элемент есть степень образующей с показателем 255 минус логарифм
		return __nts_gf_exp__[255 - __nts_gf_log__[value]];
	}
	/**
	 * @brief Функция получения степени образующей поля
	 *
	 * @param exponent показатель степени образующей
	 * @return         элемент поля alpha^exponent
	 *
	 */
	static __NTS_INLINE__ uint8_t __nts_gf_pow__(const size_t exponent) noexcept {
		// Показатель приводится по периоду 255 мультипликативной группы
		return __nts_gf_exp__[exponent % 255];
	}
	/**
	 * @brief Функция получения параметров набора
	 *
	 * @param kem набор параметров HQC
	 * @return    указатель параметров либо nullptr для негодного набора
	 *
	 */
	static __NTS_INLINE__ const params_t * __nts_params__(const hqc_t kem) noexcept {
		// Параметры набора HQC-128 уровня стойкости 1
		static constexpr const params_t P1 = {0x1F, 15, 17669, 46, 48, 3, 128, 67, 76};
		// Параметры набора HQC-192 уровня стойкости 3
		static constexpr const params_t P3 = {0x07, 16, 35851, 56, 80, 5, 15, 101, 114};
		// Параметры набора HQC-256 уровня стойкости 5
		static constexpr const params_t P5 = {0x1F, 29, 57637, 90, 80, 5, 256, 132, 150};
		/**
		 * Выбираем таблицу параметров по значению перечисления набора
		 */
		switch(static_cast <uint8_t> (kem)){
			// Набор соответствует HQC-128
			case static_cast <uint8_t> (hqc_t::HQC128):
				// Возвращаем параметры HQC-128
				return &P1;
			// Набор соответствует HQC-192
			case static_cast <uint8_t> (hqc_t::HQC192):
				// Возвращаем параметры HQC-192
				return &P3;
			// Набор соответствует HQC-256
			case static_cast <uint8_t> (hqc_t::HQC256):
				// Возвращаем параметры HQC-256
				return &P5;
			// Набор не определён — параметров нет
			default: return nullptr;
		}
	}
	/**
	 * @brief Функция получения порождающего многочлена Reed-Solomon
	 *
	 * @param kem набор параметров HQC
	 * @return    указатель порождающего многочлена набора
	 *
	 */
	static constexpr const uint8_t * __nts_rs_gen__(const hqc_t kem) noexcept {
		/**
		 * Выбираем порождающий многочлен по набору параметров
		 */
		switch(static_cast <uint8_t> (kem)){
			// Набор соответствует HQC-128
			case static_cast <uint8_t> (hqc_t::HQC128):
				// Возвращаем многочлен Reed-Solomon [46,16,31]
				return G1;
			// Набор соответствует HQC-192
			case static_cast <uint8_t> (hqc_t::HQC192):
				// Возвращаем многочлен Reed-Solomon [56,24,33]
				return G3;
			// Остальные наборы используют многочлен HQC-256
			default: return G5;
		}
	}

	/**
	 * @brief Контекст расширяемой функции SHAKE256
	 *
	 */
	typedef struct Xof {
		// Состояние губки Keccak в режиме SHAKE256
		digest::keccak_t keccak;
		/**
		 * @brief Метод инициализации контекста зерном
		 *
		 * @param seed зерно поглощаемое губкой
		 *
		 */
		void init(const view_t & seed) noexcept {
			// Сбрасываем губку в режим SHAKE256
			this->keccak.reset(digest::sha3_t::SHAKE256);
			// Поглощаем зерно выборки
			this->keccak.update(seed);
		}
		/**
		 * @brief Метод получения октетов расширяемого вывода
		 *
		 * @param buffer буфер принимающий октеты
		 * @param size   число запрашиваемых октетов
		 *
		 */
		void get(uint8_t * buffer, const size_t size) noexcept {
			// Выжимаем запрошенное число октетов из губки
			this->keccak.squeeze(buffer, size);
		}
		/**
		 * @brief Конструктор класса Xof
		 *
		 */
		explicit Xof() noexcept : keccak(digest::sha3_t::SHAKE256) {}
	} xof_t;

	/**
	 * @brief Функция хеша G/I на SHA3-512 с разделителем домена
	 *
	 * @param data   хешируемые данные
	 * @param domain разделитель домена хеша
	 * @param result буфер итога в шестьдесят четыре байта
	 *
	 */
	static __NTS_INLINE__ void __nts_hash512__(const view_t & data, const uint8_t domain, uint8_t * result) noexcept {
		// Губка Keccak в режиме SHA3-512
		digest::keccak_t keccak(digest::sha3_t::SHA3_512);
		// Поглощаем хешируемые данные
		keccak.update(data);
		// Поглощаем разделитель домена последним октетом
		keccak.update(view_t(&domain, 1));
		// Завершаем хеш и выжимаем шестьдесят четыре байта
		keccak.finish(result, 64);
	}
	/**
	 * @brief Функция хеша H/J на SHA3-256 с разделителем домена
	 *
	 * @param data   хешируемые данные
	 * @param domain разделитель домена хеша
	 * @param result буфер итога в тридцать два байта
	 *
	 */
	static __NTS_INLINE__ void __nts_hash256__(const view_t & data, const uint8_t domain, uint8_t * result) noexcept {
		// Губка Keccak в режиме SHA3-256
		digest::keccak_t keccak(digest::sha3_t::SHA3_256);
		// Поглощаем хешируемые данные
		keccak.update(data);
		// Поглощаем разделитель домена последним октетом
		keccak.update(view_t(&domain, 1));
		// Завершаем хеш и выжимаем тридцать два байта
		keccak.finish(result, 32);
	}
	/**
	 * @brief Функция выборки равномерного вектора кольца
	 *
	 * @param ctx контекст расширяемой функции
	 * @param par параметры набора
	 * @param vec буфер вектора в байтах
	 *
	 */
	static __NTS_INLINE__ void __nts_sample_vect__(xof_t & ctx, const params_t & par, uint8_t * vec) noexcept {
		// Число байтов, нужное для хранения deg бит вектора
		const size_t bytes = (par.deg + 7) / 8;
		// Получаем октеты вектора из расширяемого вывода
		ctx.get(vec, bytes);
		// Обнуляем неиспользуемые старшие биты последнего байта
		vec[bytes - 1] &= par.mask;
	}
	/**
	 * @brief Функция выборки вектора фиксированного веса по SampleSupport2
	 *
	 * @param ctx    контекст расширяемой функции
	 * @param par    параметры набора
	 * @param weight требуемый вес вектора
	 * @param vec    буфер вектора в байтах
	 *
	 */
	static __NTS_INLINE__ void __nts_sample_weight__(xof_t & ctx, const params_t & par, const size_t weight, uint8_t * vec) noexcept {
		// Число байтов, нужное для хранения deg бит вектора
		const size_t bytes = ((par.deg + 7) / 8);
		// Обнуляем вектор перед расстановкой единичных бит
		::memset(vec, 0, bytes);
		// Позиции единичных бит вектора
		vector <uint32_t> support(weight);
		// Случайные октеты для отбора позиций, по четыре на позицию
		vector <uint8_t> rnd(4 * weight);
		// Получаем случайные октеты из расширяемого вывода
		ctx.get(rnd.data(), rnd.size());
		/**
		 * Строим поддержку отбором Лемира без остатка от деления
		 */
		for(size_t i = 0; i < weight; i++){
			// Собираем 32-битное число младшим октетом вперёд
			const uint64_t num = static_cast <uint64_t> (rnd[4 * i]) | (static_cast <uint64_t> (rnd[4 * i + 1]) << 8) | (static_cast <uint64_t> (rnd[4 * i + 2]) << 16) | (static_cast <uint64_t> (rnd[4 * i + 3]) << 24);
			// Позиция отбирается в сужающемся диапазоне оставшихся индексов
			support[i] = static_cast <uint32_t> (i + ((num * (par.deg - i)) >> 32));
		}
		/**
		 * Устраняем совпадения позиций заменой на собственный индекс
		 */
		for(size_t i = weight; i > 0; i--){
			/**
			 * Сравниваем текущую позицию с последующими
			 */
			for(size_t j = i; j < weight; j++)
				// Позиции совпали — устраняем коллизию
				if(support[i - 1] == support[j])
					// Заменяем совпавшую позицию её индексом
					support[i - 1] = static_cast <uint32_t> (i - 1);
		}
		/**
		 * Расставляем единичные биты вектора по найденной поддержке
		 */
		for(size_t i = 0; i < weight; i++)
			// Ставим бит в байте и разряде, соответствующих позиции
			vec[support[i] / 8] |= static_cast <uint8_t> (1u << (support[i] % 8));
	}
	/**
	 * @brief Функция умножения 64-битных слов без переносов
	 *
	 * @param left  первый множитель
	 * @param right второй множитель
	 * @param low   младшие шестьдесят четыре бита произведения
	 * @param high  старшие шестьдесят четыре бита произведения
	 *
	 */
	static constexpr void __nts_clmul__(const uint64_t left, const uint64_t right, uint64_t & low, uint64_t & high) noexcept {
		// Обнуляем младшую часть произведения
		low = 0;
		// Обнуляем старшую часть произведения
		high = 0;
		/**
		 * Складываем сдвиги первого множителя по единичным битам второго
		 */
		for(size_t i = 0; i < 64; i++){
			// Учитываем только установленные биты второго множителя
			if((right >> i) & 1){
				// Прибавляем первый множитель, сдвинутый влево на i
				low ^= (i == 0) ? left : (left << i);
				// Прибавляем вытесненные старшие биты сдвига
				high ^= (i == 0) ? 0 : (left >> (64 - i));
			}
		}
	}
	/**
	 * @brief Функция умножения многочленов над F2 школьным приёмом над словами
	 *
	 * @param left  первый многочлен в словах
	 * @param right второй многочлен в словах
	 * @return      произведение многочленов в словах
	 *
	 */
	static __NTS_INLINE__ vector <uint64_t> __nts_poly_mul__(const vector <uint64_t> & left, const vector <uint64_t> & right) noexcept {
		// Произведение занимает сумму длин множителей в словах
		vector <uint64_t> result(left.size() + right.size(), 0);
		/**
		 * Перемножаем слова первого многочлена на слова второго
		 */
		for(size_t i = 0; i < left.size(); i++){
			// Нулевое слово не даёт вклада в произведение
			if(left[i] == 0)
				// Пропускаем нулевое слово первого многочлена
				continue;
			/**
			 * Умножаем текущее слово на все слова второго многочлена
			 */
			for(size_t j = 0; j < right.size(); j++){
				// Младшая и старшая части произведения слов без переносов
				uint64_t low = 0, high = 0;
				// Перемножаем слова без переносов
				::__nts_clmul__(left[i], right[j], low, high);
				// Прибавляем младшую часть в позицию i+j
				result[i + j] ^= low;
				// Прибавляем старшую часть в позицию i+j+1
				result[i + j + 1] ^= high;
			}
		}
		// Возвращаем произведение многочленов
		return result;
	}
	/**
	 * @brief Функция приведения многочлена по X^deg-1
	 *
	 * @param poly  приводимый многочлен в словах
	 * @param deg   степень кольца
	 * @param words число слов результата
	 * @return      приведённый многочлен в словах
	 *
	 */
	static __NTS_INLINE__ vector <uint64_t> __nts_poly_reduce__(const vector <uint64_t> & poly, const size_t deg, const size_t words) noexcept {
		// Результат приведения занимает words слов
		vector <uint64_t> result(words, 0);
		/**
		 * Переносим младшие слова произведения без изменения
		 */
		for(size_t i = 0; i < words && i < poly.size(); i++)
			// Младшие deg бит остаются на месте
			result[i] = poly[i];
		// Сдвиг на deg бит разложен на целые слова и остаток бит
		const size_t wordShift = (deg / 64), bitShift = (deg % 64);
		/**
		 * Сворачиваем старшие биты произведения назад на deg по модулю X^deg-1
		 */
		for(size_t i = wordShift; i < poly.size(); i++){
			// Текущее слово произведения выше границы кольца
			const uint64_t word = poly[i];
			// Нулевое слово не даёт вклада в свёртку
			if(word == 0)
				// Пропускаем нулевое слово
				continue;
			// Позиция слова после сдвига назад на deg бит
			const size_t wordAt = (i - wordShift);
			// Свёрнутое слово попадает в младшую часть результата
			if(wordAt < words)
				// Прибавляем слово, сдвинутое вправо на остаток бит
				result[wordAt] ^= ((bitShift == 0) ? word : (word >> bitShift));
			// Вытесненные биты уходят в предыдущее слово результата
			if((bitShift != 0) && (wordAt > 0))
				// Прибавляем остаток бит в нижнее слово
				result[wordAt - 1] ^= (word << (64 - bitShift));
		}
		// Обнуляем неиспользуемые старшие биты последнего слова
		if((deg % 64) != 0)
			// Маска оставляет только значащие биты последнего слова
			result[words - 1] &= ((static_cast <uint64_t> (1) << (deg % 64)) - 1);
		// Возвращаем приведённый многочлен
		return result;
	}
	/**
	 * @brief Функция умножения в кольце F2[X]/(X^deg-1)
	 *
	 * @param left  первый вектор в байтах
	 * @param right второй вектор в байтах
	 * @param deg   степень кольца
	 * @return      произведение в кольце, в байтах
	 *
	 */
	static __NTS_INLINE__ vector <uint8_t> __nts_ring_mul__(const uint8_t * left, const uint8_t * right, const size_t deg) noexcept {
		// Число слов для хранения deg бит вектора
		const size_t words = (deg + 63) / 64;
		// Число байтов для хранения deg бит вектора
		const size_t bytes = (deg + 7) / 8;
		// Первый множитель, развёрнутый в слова
		vector <uint64_t> polyLeft(words, 0);
		// Второй множитель, развёрнутый в слова
		vector <uint64_t> polyRight(words, 0);
		// Переносим байты первого множителя в слова
		::memcpy(polyLeft.data(), left, bytes);
		// Переносим байты второго множителя в слова
		::memcpy(polyRight.data(), right, bytes);
		// Перемножаем многочлены школьным приёмом
		const vector <uint64_t> product = ::__nts_poly_mul__(polyLeft, polyRight);
		// Приводим произведение по X^deg-1
		const vector <uint64_t> reduced = ::__nts_poly_reduce__(product, deg, words);
		// Результат в байтовом представлении
		vector <uint8_t> result(bytes, 0);
		// Переносим приведённые слова в байты результата
		::memcpy(result.data(), reduced.data(), bytes);
		// Возвращаем произведение в кольце
		return result;
	}
	/**
	 * @brief Функция сложения векторов кольца
	 *
	 * @param left  первый вектор в байтах
	 * @param right второй вектор в байтах
	 * @param bytes число байтов векторов
	 * @return      покоординатная сумма векторов
	 *
	 */
	static __NTS_INLINE__ vector <uint8_t> __nts_ring_add__(const uint8_t * left, const uint8_t * right, const size_t bytes) noexcept {
		// Сумма векторов кольца в байтах
		vector <uint8_t> result(bytes);
		/**
		 * Складываем октеты векторов побитовым исключающим ИЛИ
		 */
		for(size_t i = 0; i < bytes; i++)
			// Складываем в F2 есть побитовое исключающее ИЛИ
			result[i] = left[i] ^ right[i];
		// Возвращаем сумму векторов
		return result;
	}
	/**
	 * @brief Функция кодирования Reed-Solomon сдвиговым регистром
	 *
	 * @param message   сообщение размерности msgBits/8 байтов
	 * @param par       параметры набора
	 * @param generator порождающий многочлен Reed-Solomon
	 * @param out       кодовое слово rsN байтов
	 *
	 */
	static __NTS_INLINE__ void __nts_rs_encode__(const uint8_t * message, const params_t & par, const uint8_t * generator, uint8_t * out) noexcept {
		// Обнуляем кодовое слово перед вычислением избыточности
		::memset(out, 0, par.rsN);
		/**
		 * Вычисляем избыточные октеты сдвиговым регистром с обратной связью
		 */
		for(size_t i = 0; i < par.msgBits / 8; i++){
			// Значение вентиля обратной связи из сообщения и старшего октета регистра
			const uint8_t gate = message[par.msgBits / 8 - 1 - i] ^ out[par.rsN - par.msgBits / 8 - 1];
			/**
			 * Сдвигаем регистр и прибавляем произведения на коэффициенты многочлена
			 */
			for(size_t j = par.rsN - par.msgBits / 8 - 1; j > 0; j--)
				// Сдвиг с обратной связью через коэффициент порождающего многочлена
				out[j] = out[j - 1] ^ __nts_gf_mul__(gate, generator[j]);
			// Первый октет регистра получает произведение на нулевой коэффициент
			out[0] = __nts_gf_mul__(gate, generator[0]);
		}
		// Кладём сообщение в старшие позиции систематического кодового слова
		::memcpy(out + par.rsN - par.msgBits / 8, message, par.msgBits / 8);
	}
	/**
	 * @brief Функция вычисления значения многочлена в точке поля
	 *
	 * @param poly   коэффициенты многочлена
	 * @param degree степень многочлена
	 * @param point  точка вычисления
	 * @return       значение многочлена в точке
	 *
	 */
	static __NTS_INLINE__ uint8_t __nts_rs_eval__(const uint8_t * poly, const size_t degree, const uint8_t point) noexcept {
		// Текущая степень точки, начиная с первой
		uint8_t power = point;
		// Значение многочлена, начиная со свободного члена
		uint8_t value = poly[0];
		/**
		 * Вычисляем значение по схеме Горнера
		 */
		for(size_t i = 1; i <= degree; i++){
			// Прибавляем член многочлена, умноженный на степень точки
			value ^= __nts_gf_mul__(poly[i], power);
			// Возводим точку в следующую степень
			power = __nts_gf_mul__(power, point);
		}
		// Возвращаем значение многочлена в точке
		return value;
	}
	/**
	 * @brief Функция декодирования Reed-Solomon
	 *
	 * @param word принятое слово rsN байтов
	 * @param par  параметры набора
	 * @param out  исправленное сообщение msgBits/8 байтов
	 *
	 */
	static __NTS_INLINE__ void __nts_rs_decode__(const uint8_t * word, const params_t & par, uint8_t * out) noexcept {
		// Синдромы принятого слова в степенях образующей
		uint8_t syndrome[64];
		/**
		 * Вычисляем синдромы как значения слова в точках alpha^(i+1)
		 */
		for(size_t i = 0; i < 2 * par.t1; i++)
			// Синдром есть значение многочлена слова в очередной степени образующей
			syndrome[i] = ::__nts_rs_eval__(word, par.rsN - 1, ::__nts_gf_pow__(i + 1));
		// Многочлен локатора ошибок
		uint8_t sigma[64] = {0};
		// Сохранённый локатор до обновления текущей ступени
		uint8_t sigmaSaved[64] = {0};
		// Предыдущий локатор для обновления по Берлекэмпу-Мэсси
		uint8_t sigmaPrev[64] = {0};
		// Текущая степень локатора ошибок
		size_t degree = 0;
		// Степень сохранённого локатора
		size_t degSaved = 0;
		// Степень предыдущего локатора
		size_t degPrev = 0;
		// Невязка текущей ступени алгоритма
		uint8_t discrepancy = syndrome[0];
		// Локатор инициализируется единицей
		sigma[0] = 1;
		// Индекс предыдущего обновления локатора
		int prevStep = -1;
		// Невязка на предыдущем обновлении
		uint8_t prevDiscrepancy = 1;
		/**
		 * Алгоритм Берлекэмпа-Мэсси по спецификации HQC
		 */
		for(size_t step = 0; step < 2 * par.t1; step++){
			// Обновляем локатор нужно только при ненулевой невязке
			if(discrepancy != 0){
				// Сохраняем текущий локатор перед обновлением
				::memcpy(sigmaSaved, sigma, sizeof(sigmaSaved));
				// Запоминаем степень сохранённого локатора
				degSaved = degree;
				// Расстояние от предыдущего обновления
				const int span = static_cast <int> (step) - prevStep;
				// Обновление допустимо в пределах ёмкости исправления
				if(span >= 0 && static_cast <size_t> (span) <= par.t1){
					// Верхняя граница обновления по степеням локаторов
					const size_t limit = (degPrev < par.t1 - static_cast <size_t> (span)) ? degPrev : par.t1 - static_cast <size_t> (span);
					/**
					 * Обновляем коэффициенты локатора по предыдущему локатору
					 */
					for(size_t i = 0; i <= limit; i++){
						// Позиция обновляемого коэффициента локатора
						const size_t pos = i + static_cast <size_t> (span);
						// Прибавляем масштабированный коэффициент предыдущего локатора
						sigma[pos] ^= __nts_gf_mul__(discrepancy, __nts_gf_mul__(__nts_gf_inv__(prevDiscrepancy), sigmaPrev[i]));
					}
				}
				// Кандидат на новую степень локатора
				const size_t candidate = static_cast <size_t> (span) + degPrev;
				// Степень растёт только если кандидат больше текущей
				if(candidate > degree)
					// Поднимаем степень локатора, не превышая ёмкость исправления
					degree = (candidate < par.t1) ? candidate : par.t1;
				// Условие сдвига предыдущего локатора по Берлекэмпу-Мэсси
				if(static_cast <int> (step) - static_cast <int> (degSaved) > prevStep - static_cast <int> (degPrev)){
					// Запоминаем сохранённый локатор как предыдущий
					::memcpy(sigmaPrev, sigmaSaved, sizeof(sigmaPrev));
					// Степень предыдущего локатора
					degPrev = degSaved;
					// Индекс предыдущего обновления
					prevStep = static_cast <int> (step);
					// Невязка предыдущего обновления
					prevDiscrepancy = discrepancy;
				}
			}
			// Невязка следующей ступени вычисляется только если она есть
			if(step + 1 < 2 * par.t1){
				// Начинаем невязку со следующего синдрома
				discrepancy = syndrome[step + 1];
				/**
				 * Складываем невязку с свёрткой локатора и синдромов
				 */
				for(size_t i = 1; i <= degree; i++)
					// Прибавляем произведение коэффициента локатора на синдром
					discrepancy ^= __nts_gf_mul__(sigma[i], syndrome[step + 1 - i]);
			}
		}
		// Признаки ошибочных позиций сообщения
		bool positions[128] = {false};
		/**
		 * Ищем корни локатора среди позиций сообщения
		 */
		for(size_t i = 0; i < par.msgBits / 8; i++){
			// Позиция октета сообщения в кодовом слове
			const size_t pos = par.rsN - par.msgBits / 8 + i;
			// Корень локатора указывает на ошибочную позицию
			if(::__nts_rs_eval__(sigma, par.t1, ::__nts_gf_inv__(::__nts_gf_pow__(pos))) == 0)
				// Отмечаем позицию ошибочной
				positions[i] = true;
		}
		// Многочлен оценки величин ошибок
		uint8_t evaluator[64] = {0};
		// Нечётная часть локатора для знаменателя Форни
		uint8_t sigmaOdd[64] = {0};
		// Свободный член многочлена оценки равен единице
		evaluator[0] = 1;
		/**
		 * Строим многочлен оценки ошибок по синдромам и локатору
		 */
		for(size_t i = 0; i < par.t1; i++){
			// Прибавляем очередной синдром
			evaluator[i + 1] ^= syndrome[i];
			/**
			 * Складываем свёртку локатора с синдромами
			 */
			for(size_t j = 0; j < i; j++)
				// Прибавляем произведение коэффициента локатора на синдром
				evaluator[i + 1] ^= __nts_gf_mul__(sigma[j + 1], syndrome[i - 1 - j]);
			// Прибавляем коэффициент самого локатора
			evaluator[i + 1] ^= sigma[i + 1];
		}
		/**
		 * Выделяем нечётные коэффициенты локатора для формулы Форни
		 */
		for(size_t i = 1; i <= par.t1; i += 2)
			// Копируем нечётный коэффициент локатора
			sigmaOdd[i] = sigma[i];
		/**
		 * Исправляем ошибки сообщения по формуле Форни
		 */
		for(size_t i = 0; i < par.msgBits / 8; i++){
			// Позиция октета сообщения в кодовом слове
			const size_t pos = par.rsN - par.msgBits / 8 + i;
			// Точка вычисления многочленов для этой позиции
			const uint8_t point = ::__nts_gf_inv__(::__nts_gf_pow__(pos));
			// Числитель величины ошибки из многочлена оценки
			const uint8_t numerator = ::__nts_rs_eval__(evaluator, par.t1, point);
			// Знаменатель величины ошибки из нечётной части локатора
			const uint8_t denominator = ::__nts_rs_eval__(sigmaOdd, par.t1, point);
			// Начинаем с принятого октета сообщения
			out[i] = word[pos];
			// Исправление нужно только на ошибочной позиции при ненулевом знаменателе
			if(positions[i] && denominator != 0)
				// Прибавляем величину ошибки к принятому октету
				out[i] ^= __nts_gf_mul__(numerator, __nts_gf_inv__(denominator));
		}
	}
	/**
	 * @brief Функция кодирования одного октета Reed-Muller
	 *
	 * @param byte кодируемый октет сообщения
	 * @param out  кодовое слово в шестнадцать байтов
	 *
	 */
	static __NTS_INLINE__ void __nts_rm_encode__(const uint8_t byte, uint8_t * out) noexcept {
		// Обнуляем кодовое слово перед сложением строк матрицы
		::memset(out, 0, 16);
		/**
		 * Складываем строки порождающей матрицы по единичным битам октета
		 */
		for(size_t i = 0; i < 8; i++){
			// Строка участвует только если соответствующий бит сообщения установлен
			if((byte >> (7 - i)) & 1){
				/**
				 * Прибавляем строку порождающей матрицы к кодовому слову
				 */
				for(size_t j = 0; j < 16; j++)
					// Складываем строки в F2 есть побитовое исключающее ИЛИ
					out[j] ^= RM_GEN[i][j];
			}
		}
	}
	/**
	 * @brief Функция кодирования дублированного Reed-Muller
	 *
	 * @param message сообщение rsN байтов
	 * @param par     параметры набора
	 * @param out     кодовое слово rsN*rmN байтов
	 *
	 */
	static __NTS_INLINE__ void __nts_drm_encode__(const uint8_t * message, const params_t & par, uint8_t * out) noexcept {
		/**
		 * Кодируем каждый октет Reed-Muller и дублируем блок
		 */
		for(size_t i = 0; i < par.rsN; i++){
			// Смещение блока текущего октета в кодовом слове
			const size_t pos = i * 16 * par.mult;
			// Кодируем октет в первый блок Reed-Muller
			::__nts_rm_encode__(message[i], out + pos);
			/**
			 * Дублируем закодированный блок нужное число раз
			 */
			for(size_t j = 1; j < par.mult; j++)
				// Копируем первый блок в очередной дубликат
				::memcpy(out + pos + 16 * j, out + pos, 16);
		}
	}
	/**
	 * @brief Функция декодирования дублированного Reed-Muller
	 *
	 * @param word принятое слово rsN*rmN байтов
	 * @param par  параметры набора
	 * @param out  декодированное сообщение rsN байтов
	 *
	 */
	static __NTS_INLINE__ void __nts_drm_decode__(const uint8_t * word, const params_t & par, uint8_t * out) noexcept {
		/**
		 * Декодируем каждый октет по сумме дубликатов и преобразованию Адамара
		 */
		for(size_t i = 0; i < par.rsN; i++){
			// Начало дублированного блока текущего октета
			const uint8_t * block = word + i * par.rmN;
			// Суммы единичных бит по всем дубликатам блока
			int sums[128] = {0};
			/**
			 * Накапливаем биты по всем дубликатам блока
			 */
			for(size_t rep = 0; rep < par.mult; rep++){
				/**
				 * Перебираем байты очередного дубликата
				 */
				for(size_t j = 0; j < 16; j++){
					/**
					 * Перебираем биты байта
					 */
					for(size_t k = 0; k < 8; k++)
						// Прибавляем единицу бита к сумме по дубликатам
						sums[8 * j + k] += (block[rep * 16 + j] >> (7 - k)) & 1;
				}
			}
			// Коэффициенты преобразования Адамара
			int coeffs[128];
			// Рабочая копия сумм для ступеней преобразования
			int work[128];
			// Копируем суммы в рабочий буфер
			::memcpy(work, sums, sizeof(work));
			/**
			 * Семь ступеней быстрого преобразования Адамара
			 */
			for(size_t stage = 0; stage < 7; stage++){
				/**
				 * Бабочки очередной ступени преобразования
				 */
				for(size_t j = 0; j < 64; j++){
					// Левое значение бабочки
					const int left = work[2 * j];
					// Правое значение бабочки
					const int right = work[2 * j + 1];
					// Сумма пары бабочки
					coeffs[j] = left + right;
					// Разность пары бабочки
					coeffs[j + 64] = left - right;
				}
				// Перестановка нужна между ступенями, но не после последней
				if(stage != 6)
					// Переносим результат ступени в рабочий буфер
					::memcpy(work, coeffs, sizeof(work));
			}
			// Вычитаем вклад постоянного столбца из нулевого коэффициента
			coeffs[0] -= static_cast <int> (64 * par.mult);
			// Позиция пика преобразования Адамара
			size_t peak = 0;
			// Величина найденного пика
			int magnitude = 0;
			/**
			 * Ищем коэффициент наибольшей абсолютной величины
			 */
			for(size_t j = 0; j < 128; j++){
				// Абсолютная величина коэффициента Адамара
				const int absValue = (coeffs[j] < 0) ? -coeffs[j] : coeffs[j];
				// Обновляем пик только при большей величине
				if(absValue > magnitude){
					// Запоминаем величину нового пика
					magnitude = absValue;
					// Запоминаем позицию нового пика
					peak = j;
				}
			}
			// Декодированный октет из позиции пика
			uint8_t byte = static_cast <uint8_t> (peak);
			// Знак пика задаёт старший бит октета
			if(coeffs[peak] > 0)
				// Положительный пик ставит старший бит
				byte |= 0x80;
			// Кладём декодированный октет сообщения
			out[i] = byte;
		}
	}
	/**
	 * @brief Функция кодирования конкатенированного кода
	 *
	 * @param message сообщение msgBits/8 байтов
	 * @param kem     набор параметров
	 * @param par     параметры набора
	 * @param out     кодовое слово rsN*rmN байтов
	 *
	 */
	static __NTS_INLINE__ void __nts_code_encode__(const uint8_t * message, const hqc_t kem, const params_t & par, uint8_t * out) noexcept {
		// Промежуточное слово Reed-Solomon
		uint8_t rsWord[128];
		// Кодируем сообщение внешним кодом Reed-Solomon
		::__nts_rs_encode__(message, par, ::__nts_rs_gen__(kem), rsWord);
		// Кодируем слово Reed-Solomon внутренним дублированным Reed-Muller
		::__nts_drm_encode__(rsWord, par, out);
	}
	/**
	 * @brief Функция декодирования конкатенированного кода
	 *
	 * @param word принятое слово rsN*rmN байтов
	 * @param par  параметры набора
	 * @param out  декодированное сообщение msgBits/8 байтов
	 *
	 */
	static __NTS_INLINE__ void __nts_code_decode__(const uint8_t * word, const params_t & par, uint8_t * out) noexcept {
		// Промежуточное слово Reed-Solomon
		uint8_t rsWord[128];
		// Декодируем внутренний дублированный Reed-Muller
		::__nts_drm_decode__(word, par, rsWord);
		// Декодируем внешний Reed-Solomon и исправляем остаточные ошибки
		::__nts_rs_decode__(rsWord, par, out);
	}
	/**
	 * @brief Функция выработки пары ключей PKE из зерна
	 *
	 * @param seedPKE зерно выработки PKE
	 * @param par     параметры набора
	 * @param ek      ключ инкапсуляции PKE
	 * @param dk      ключ декапсуляции PKE
	 *
	 */
	static __NTS_INLINE__ void __nts_pke_keygen__(const uint8_t * seedPKE, const params_t & par, uint8_t * ek, uint8_t * dk) noexcept {
		// Зерна выборки секретного и открытого векторов
		uint8_t seeds[64];
		// Разделяем зерно PKE хешем I на два зерна выборки
		::__nts_hash512__(view_t(seedPKE, 32), 0x02, seeds);
		// Контекст выборки секретных векторов
		xof_t ctxDk;
		// Инициализируем контекст первым зерном
		ctxDk.init(view_t(seeds, 32));
		// Число байтов вектора кольца
		const size_t bytes = (par.deg + 7) / 8;
		// Секретный вектор y фиксированного веса
		vector <uint8_t> secretY(bytes);
		// Секретный вектор x фиксированного веса
		vector <uint8_t> secretX(bytes);
		// Выбираем вектор y из контекста секретного зерна
		::__nts_sample_weight__(ctxDk, par, par.secWeight, secretY.data());
		// Выбираем вектор x из контекста секретного зерна
		::__nts_sample_weight__(ctxDk, par, par.secWeight, secretX.data());
		// Контекст выборки открытого вектора
		xof_t ctxEk;
		// Инициализируем контекст вторым зерном
		ctxEk.init(view_t(seeds + 32, 32));
		// Открытый равномерный вектор h
		vector <uint8_t> publicH(bytes);
		// Выбираем вектор h из контекста открытого зерна
		::__nts_sample_vect__(ctxEk, par, publicH.data());
		// Произведение h*y в кольце
		const vector <uint8_t> hTimesY = ::__nts_ring_mul__(publicH.data(), secretY.data(), par.deg);
		// Открытый вектор s = x + h*y
		const vector <uint8_t> publicS = ::__nts_ring_add__(secretX.data(), hTimesY.data(), bytes);
		// Ключ инкапсуляции несёт открытое зерно и вектор s
		::memcpy(ek, seeds + 32, 32);
		// Дописываем вектор s к открытому зерну
		::memcpy(ek + 32, publicS.data(), bytes);
		// Ключ декапсуляции PKE есть секретное зерно выборки
		::memcpy(dk, seeds, 32);
	}
	/**
	 * @brief Функция шифрования PKE
	 *
	 * @param ek      ключ инкапсуляции PKE
	 * @param message сообщение msgBits/8 байтов
	 * @param theta   зерно случайности шифрования
	 * @param par     параметры набора
	 * @param kem     набор параметров
	 * @param out     шифртекст PKE
	 *
	 */
	static __NTS_INLINE__ void __nts_pke_encrypt__(const uint8_t * ek, const uint8_t * message, const uint8_t * theta, const params_t & par, const hqc_t kem, uint8_t * out) noexcept {
		// Число байтов вектора кольца
		const size_t bytes = (par.deg + 7) / 8;
		// Длина кодового слова конкатенированного кода
		const size_t code = par.rsN * par.rmN;
		// Контекст восстановления открытого вектора
		xof_t ctxEk;
		// Инициализируем контекст открытым зерном из ключа
		ctxEk.init(view_t(ek, 32));
		// Открытый равномерный вектор h
		vector <uint8_t> publicH(bytes);
		// Восстанавливаем вектор h из открытого зерна
		::__nts_sample_vect__(ctxEk, par, publicH.data());
		// Контекст выборки случайности шифрования
		xof_t ctxTheta;
		// Инициализируем контекст зерном случайности
		ctxTheta.init(view_t(theta, 32));
		// Векторы случайности r2, ошибки e и случайности r1
		vector <uint8_t> randR2(bytes), errorVec(bytes), randR1(bytes);
		// Выбираем вектор r2 фиксированного веса
		::__nts_sample_weight__(ctxTheta, par, par.errWeight, randR2.data());
		// Выбираем вектор ошибки e фиксированного веса
		::__nts_sample_weight__(ctxTheta, par, par.errWeight, errorVec.data());
		// Выбираем вектор r1 фиксированного веса
		::__nts_sample_weight__(ctxTheta, par, par.errWeight, randR1.data());
		// Произведение h*r2 в кольце
		const vector <uint8_t> hTimesR2 = ::__nts_ring_mul__(publicH.data(), randR2.data(), par.deg);
		// Первая часть шифртекста u = r1 + h*r2
		const vector <uint8_t> cipherU = ::__nts_ring_add__(randR1.data(), hTimesR2.data(), bytes);
		// Открытый вектор s из ключа инкапсуляции
		const uint8_t * publicS = ek + 32;
		// Произведение s*r2 в кольце
		const vector <uint8_t> sTimesR2 = ::__nts_ring_mul__(publicS, randR2.data(), par.deg);
		// Маска s*r2 + e для второй части шифртекста
		const vector <uint8_t> sTimesR2PlusE = ::__nts_ring_add__(sTimesR2.data(), errorVec.data(), bytes);
		// Кодовое слово сообщения
		vector <uint8_t> codeword(code);
		// Кодируем сообщение конкатенированным кодом
		::__nts_code_encode__(message, kem, par, codeword.data());
		/**
		 * Вторая часть шифртекста v = C.Encode(m) + Truncate(s*r2+e)
		 */
		for(size_t i = 0; i < code; i++)
			// Прибавляем маску к кодовому слову сообщения
			codeword[i] ^= sTimesR2PlusE[i];
		// Кладём первую часть шифртекста u
		::memcpy(out, cipherU.data(), bytes);
		// Кладём вторую часть шифртекста v
		::memcpy(out + bytes, codeword.data(), code);
	}
	/**
	 * @brief Функция расшифрования PKE
	 *
	 * @param dk  ключ декапсуляции PKE
	 * @param in  шифртекст PKE
	 * @param par параметры набора
	 * @param out сообщение msgBits/8 байтов
	 *
	 */
	static __NTS_INLINE__ void __nts_pke_decrypt__(const uint8_t * dk, const uint8_t * in, const params_t & par, uint8_t * out) noexcept {
		// Число байтов вектора кольца
		const size_t bytes = (par.deg + 7) / 8;
		// Длина кодового слова конкатенированного кода
		const size_t code = par.rsN * par.rmN;
		// Контекст восстановления секретного вектора
		xof_t ctxDk;
		// Инициализируем контекст секретным зерном
		ctxDk.init(view_t(dk, 32));
		// Секретный вектор y фиксированного веса
		vector <uint8_t> secretY(bytes);
		// Восстанавливаем вектор y из секретного зерна
		::__nts_sample_weight__(ctxDk, par, par.secWeight, secretY.data());
		// Первая часть шифртекста u
		const uint8_t * cipherU = in;
		// Вторая часть шифртекста v
		const uint8_t * cipherV = in + bytes;
		// Произведение u*y в кольце
		const vector <uint8_t> uTimesY = ::__nts_ring_mul__(cipherU, secretY.data(), par.deg);
		// Снятая маска v - Truncate(u*y)
		vector <uint8_t> decoded(code);
		/**
		 * Снимаем маску умножением первой части на секретный вектор
		 */
		for(size_t i = 0; i < code; i++)
			// Вычитаем произведение u*y из второй части шифртекста
			decoded[i] = cipherV[i] ^ uTimesY[i];
		// Декодируем конкатенированный код в сообщение
		::__nts_code_decode__(decoded.data(), par, out);
	}
};

/**
 * @brief Функция получения длины сообщения инкапсуляции набора
 *
 * @param kem набор параметров
 * @return    длина сообщения в байтах либо нуль
 *
 */
size_t nts::agreement::message(const hqc_t kem) noexcept {
	// Параметры запрошенного набора
	const params_t * par = ::__nts_params__(kem);
	// Негодный набор не имеет длины сообщения
	if(par == nullptr)
		// Возвращаем нуль для негодного набора
		return 0;
	// Сообщение несёт октеты размерности и соль инкапсуляции
	return par->msgBits / 8 + HQC_SALT;
}
/**
 * @brief Функция получения длины шифртекста набора
 *
 * @param kem набор параметров
 * @return    длина шифртекста в байтах либо нуль
 *
 */
size_t nts::agreement::ciphertext(const hqc_t kem) noexcept {
	// Параметры запрошенного набора
	const params_t * par = ::__nts_params__(kem);
	// Негодный набор не имеет длины шифртекста
	if(par == nullptr)
		// Возвращаем нуль для негодного набора
		return 0;
	// Шифртекст несёт вектор u, кодовое слово v и соль
	return ((par->deg + 7) / 8 + par->rsN * par->rmN + HQC_SALT);
}
/**
 * @brief Функция получения длины ключа инкапсуляции набора
 *
 * @param kem набор параметров
 * @return    длина ключа инкапсуляции в байтах либо нуль
 *
 */
size_t nts::agreement::encapsulation(const hqc_t kem) noexcept {
	// Параметры запрошенного набора
	const params_t * par = ::__nts_params__(kem);
	// Негодный набор не имеет длины ключа
	if(par == nullptr)
		// Возвращаем нуль для негодного набора
		return 0;
	// Ключ инкапсуляции несёт открытое зерно и вектор s
	return HQC_SEED + (par->deg + 7) / 8;
}
/**
 * @brief Функция получения длины ключа декапсуляции набора
 *
 * @param kem набор параметров
 * @return    длина ключа декапсуляции в байтах либо нуль
 *
 */
size_t nts::agreement::decapsulation(const hqc_t kem) noexcept {
	// Параметры запрошенного набора
	const params_t * par = ::__nts_params__(kem);
	// Негодный набор не имеет длины ключа
	if(par == nullptr)
		// Возвращаем нуль для негодного набора
		return 0;
	// Ключ декапсуляции несёт только зерно в сжатом формате
	return HQC_SEED;
}
/**
 * @brief Функция выработки пары ключей набора со случайным зерном
 *
 * @param kem    набор параметров
 * @param key    ключ инкапсуляции
 * @param secret ключ декапсуляции (зерно)
 * @return       признак успешности выработки
 *
 */
bool nts::agreement::generate(const hqc_t kem, uint8_t * key, uint8_t * secret) noexcept {
	// Зерно выработки ключей
	uint8_t seed[HQC_SEED];
	// Набираем случайное зерно из источника энтропии
	if(!entropy::bytes(seed, sizeof(seed)))
		// Отказываем при недоступности энтропии
		return false;
	// Вырабатываем пару из набранного зерна
	return generate(kem, view_t(seed, sizeof(seed)), key, secret);
}
/**
 * @brief Функция выработки пары ключей набора из зерна
 *
 * @param kem    набор параметров
 * @param seed   зерно выработки, тридцать два байта
 * @param key    ключ инкапсуляции
 * @param secret ключ декапсуляции (зерно)
 * @return       признак успешности выработки
 *
 */
bool nts::agreement::generate(const hqc_t kem, const view_t & seed, uint8_t * key, uint8_t * secret) noexcept {
	// Параметры запрошенного набора
	const params_t * par = ::__nts_params__(kem);
	// Проверяем годность набора, длину зерна и наличие буферов
	if(par == nullptr || seed.size != HQC_SEED || key == nullptr || secret == nullptr)
		// Отказываем при негодных входных данных
		return false;
	// Строим таблицы поля F256 перед умножениями
	::__nts_gf_init__();
	// Контекст расширяемой функции KEM
	xof_t ctx;
	// Инициализируем контекст зерном выработки
	ctx.init(seed);
	// Зерно выработки пары PKE
	uint8_t seedPKE[32];
	// Получаем зерно PKE из расширяемого вывода
	ctx.get(seedPKE, 32);
	// Ключ декапсуляции PKE
	uint8_t dk[32];
	// Вырабатываем пару ключей PKE из зерна
	::__nts_pke_keygen__(seedPKE, *par, key, dk);
	// Ключ декапсуляции KEM есть исходное зерно в сжатом формате
	::memcpy(secret, seed.data, HQC_SEED);
	// Пара ключей выработана
	return true;
}
/**
 * @brief Функция декапсуляции общего секрета
 *
 * @param kem    набор параметров
 * @param secret ключ декапсуляции (зерно)
 * @param cipher шифртекст
 * @param shared общий секрет, тридцать два байта
 * @return       признак успешности декапсуляции
 *
 */
bool nts::agreement::decapsulate(const hqc_t kem, const view_t & secret, const view_t & cipher, uint8_t * shared) noexcept {
	// Параметры запрошенного набора
	const params_t * par = ::__nts_params__(kem);
	// Проверяем годность набора, длины зерна и шифртекста, наличие буфера
	if(par == nullptr || secret.size != HQC_SEED || cipher.size != ciphertext(kem) || shared == nullptr)
		// Отказываем при негодных входных данных
		return false;
	// Строим таблицы поля F256 перед умножениями
	::__nts_gf_init__();
	// Число байтов вектора кольца
	const size_t bytes = (par->deg + 7) / 8;
	// Длина кодового слова конкатенированного кода
	const size_t code = par->rsN * par->rmN;
	// Контекст расширяемой функции KEM
	xof_t ctx;
	// Инициализируем контекст зерном декапсуляции
	ctx.init(secret);
	// Зерно выработки пары PKE
	uint8_t seedPKE[32];
	// Получаем зерно PKE из расширяемого вывода
	ctx.get(seedPKE, 32);
	// Зерно неявного отказа
	vector <uint8_t> sigma(par->msgBits / 8);
	// Получаем зерно отказа из расширяемого вывода
	ctx.get(sigma.data(), sigma.size());
	// Ключ инкапсуляции PKE для повторного шифрования
	vector <uint8_t> ek(encapsulation(kem));
	// Ключ декапсуляции PKE
	uint8_t dk[32];
	// Пересчитываем пару PKE из зерна декапсуляции
	::__nts_pke_keygen__(seedPKE, *par, ek.data(), dk);
	// Шифртекст PKE собеседника
	const uint8_t * cPKE = cipher.data;
	// Соль инкапсуляции в конце шифртекста
	const uint8_t * salt = cipher.data + bytes + code;
	// Расшифрованное сообщение m'
	vector <uint8_t> message(par->msgBits / 8);
	// Расшифровываем сообщение PKE своим ключом
	::__nts_pke_decrypt__(dk, cPKE, *par, message.data());
	// Хеш пересчитанного ключа инкапсуляции
	uint8_t hkey[32];
	// Вычисляем H(ek) с разделителем домена
	::__nts_hash256__(view_t(ek.data(), ek.size()), 0x01, hkey);
	// Буфер входа хеша G: H(ek) || m' || salt
	vector <uint8_t> gBuffer;
	// Кладём хеш ключа инкапсуляции
	gBuffer.insert(gBuffer.end(), hkey, hkey + 32);
	// Кладём расшифрованное сообщение
	gBuffer.insert(gBuffer.end(), message.data(), message.data() + message.size());
	// Кладём соль инкапсуляции
	gBuffer.insert(gBuffer.end(), salt, salt + HQC_SALT);
	// Итог хеша G в шестьдесят четыре байта
	uint8_t gDigest[64];
	// Вычисляем G для проверки и общего секрета
	::__nts_hash512__(view_t(gBuffer.data(), gBuffer.size()), 0x00, gDigest);
	// Повторный шифртекст PKE для сравнения
	vector <uint8_t> cipher2(bytes + code);
	// Шифруем расшифрованное сообщение повторно на зерне из G
	::__nts_pke_encrypt__(ek.data(), message.data(), gDigest + 32, *par, kem, cipher2.data());
	// Сравниваем повторный шифртекст с принятым
	const bool same = (::memcmp(cipher2.data(), cPKE, bytes + code) == 0);
	// Совпадение подтверждает годность шифртекста
	if(same)
		// Общий секрет берём из старшей половины итога G
		::memcpy(shared, gDigest, HQC_SHARED);
	// Несовпадение означает неявный отказ без сообщения об ошибке
	else {
		// Буфер входа хеша J: H(ek) || sigma || cKEM
		vector <uint8_t> jBuffer;
		// Кладём хеш ключа инкапсуляции
		jBuffer.insert(jBuffer.end(), hkey, hkey + 32);
		// Кладём зерно неявного отказа
		jBuffer.insert(jBuffer.end(), sigma.data(), sigma.data() + sigma.size());
		// Кладём весь шифртекст KEM
		jBuffer.insert(jBuffer.end(), cipher.data, cipher.data + cipher.size);
		// Неявно отвергнутый секрет есть J(z || c) с разделителем домена
		::__nts_hash256__(view_t(jBuffer.data(), jBuffer.size()), 0x03, shared);
	}
	// Декапсуляция выполнена, в том числе с неявным отказом
	return true;
}
/**
 * @brief Функция инкапсуляции общего секрета со случайным сообщением
 *
 * @param kem    набор параметров
 * @param key    ключ инкапсуляции
 * @param cipher шифртекст
 * @param shared общий секрет, тридцать два байта
 * @return       признак успешности инкапсуляции
 *
 */
bool nts::agreement::encapsulate(const hqc_t kem, const view_t & key, uint8_t * cipher, uint8_t * shared) noexcept {
	// Параметры запрошенного набора
	const params_t * par = ::__nts_params__(kem);
	// Негодный набор не допускает инкапсуляции
	if(par == nullptr)
		// Отказываем при негодном наборе
		return false;
	// Буфер случайного сообщения m || salt
	vector <uint8_t> message(par->msgBits / 8 + HQC_SALT);
	// Набираем случайное сообщение из источника энтропии
	if(!entropy::bytes(message.data(), message.size()))
		// Отказываем при недоступности энтропии
		return false;
	// Инкапсулируем общий секрет на набранном сообщении
	return encapsulate(kem, key, view_t(message.data(), message.size()), cipher, shared);
}
/**
 * @brief Функция инкапсуляции общего секрета с поданным сообщением
 *
 * @param kem     набор параметров
 * @param key     ключ инкапсуляции
 * @param message сообщение m || salt
 * @param cipher  шифртекст
 * @param shared  общий секрет, тридцать два байта
 * @return        признак успешности инкапсуляции
 *
 */
bool nts::agreement::encapsulate(const hqc_t kem, const view_t & key, const view_t & message, uint8_t * cipher, uint8_t * shared) noexcept {
	// Параметры запрошенного набора
	const params_t * par = ::__nts_params__(kem);
	// Проверяем годность набора, длины ключа и сообщения, наличие буферов
	if(par == nullptr || key.size != encapsulation(kem) || message.size != par->msgBits / 8 + HQC_SALT || cipher == nullptr || shared == nullptr)
		// Отказываем при негодных входных данных
		return false;
	// Строим таблицы поля F256 перед умножениями
	::__nts_gf_init__();
	// Хеш ключа инкапсуляции
	uint8_t hkey[32];
	// Октеты сообщения m
	const uint8_t * msgData = message.data;
	// Соль инкапсуляции после сообщения
	const uint8_t * salt = (message.data + par->msgBits / 8);
	// Вычисляем H(ek) с разделителем домена
	::__nts_hash256__(key, 0x01, hkey);
	// Буфер входа хеша G: H(ek) || m || salt
	vector <uint8_t> gBuffer;
	// Кладём хеш ключа инкапсуляции
	gBuffer.insert(gBuffer.end(), hkey, hkey + 32);
	// Кладём октеты сообщения
	gBuffer.insert(gBuffer.end(), msgData, msgData + par->msgBits / 8);
	// Кладём соль инкапсуляции
	gBuffer.insert(gBuffer.end(), salt, salt + HQC_SALT);
	// Итог хеша G в шестьдесят четыре байта
	uint8_t gDigest[64];
	// Вычисляем G: старшая половина — общий секрет, младшая — зерно случайности
	::__nts_hash512__(view_t(gBuffer.data(), gBuffer.size()), 0x00, gDigest);
	// Шифруем сообщение PKE на зерне случайности из G
	::__nts_pke_encrypt__(key.data, msgData, gDigest + 32, *par, kem, cipher);
	// Дописываем соль в конец шифртекста KEM
	::memcpy(cipher + (par->deg + 7) / 8 + par->rsN * par->rmN, salt, HQC_SALT);
	// Общий секрет есть старшая половина итога G
	::memcpy(shared, gDigest, HQC_SHARED);
	// Инкапсуляция выполнена
	return true;
}
