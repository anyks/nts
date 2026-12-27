/**
 * @file umac.cpp
 * @date 2026-10-10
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
 * @brief Модуль имитовставки UMAC (RFC 4418)
 *
 * @details Имитовставка считается по RFC 4418: из ключа связи блочным шифром AES
 *          выводятся ключи универсального хеширования (KDF в режиме счётчика) и
 *          подложка от одноразового числа (PDF). Сообщение проходит три слоя UHASH:
 *          NH разбивает его на блоки по 1024 байта и множит пары слов, POLY сводит
 *          длинное сообщение полиномом по простому модулю, L3 сжимает итог до четырёх
 *          байтов на итерацию. Итог UHASH складывается с подложкой по модулю два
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
 * Подключаем заголовочные файлы проекта
 */
#include "sys/wipe.hpp"
#include "math/wide.hpp"
#include "cipher/aes.hpp"

/**
 * Подключаем заголовочный файл модуля
 */
#include "digest/umac.hpp"

/**
 * Если сборка ведётся под x86-64: слой NH идёт SSE2 (базовый на архитектуре)
 */
#if (defined(__x86_64__) || defined(__NTS_MSVC_X64__)) && !defined(NTS_NO_MACHINE)
	/**
	 * Подключаем заголовочный файл внутренних функций x86-64
	 */
	#include <immintrin.h>

	/**
	 * Объявляем наличие векторного пути NH SSE2
	 */
	#define __NTS_UMAC_SSE__ 1
/**
 * Если сборка ведётся под ARM64: слой NH идёт NEON
 */
#elif (defined(__aarch64__) || defined(__NTS_MSVC_ARM64__)) && !defined(NTS_NO_MACHINE)
	/**
	 * Подключаем заголовочный файл команд ARM
	 */
	#include <arm_neon.h>

	/**
	 * Объявляем наличие векторного пути NH NEON
	 */
	#define __NTS_UMAC_NEON__ 1
#endif

/**
 * @brief Служебные объекты модуля
 *
 */
namespace {
	/**
	 * Подписываемся на представление данных
	 */
	using nts::view_t;
	/**
	 * Подписываемся на метод затирания памяти
	 */
	using nts::sys::wipe;
	/**
	 * Подписываемся на целое число двойной разрядности
	 */
	using nts::math::wide_t;
	/**
	 * Подписываемся на шифр AES
	 */
	using nts::cipher::aes_t;
	/**
	 * Подписываемся на длину итога в восемь байтов
	 */
	using nts::digest::UMAC_64;
	/**
	 * Подписываемся на длину итога в шестнадцать байтов
	 */
	using nts::digest::UMAC_128;
	/**
	 * Подписываемся на константы модуля
	 */
	using nts::digest::UMAC_KEY;

	/**
	 * @brief Размер блока AES в байтах
	 *
	 */
	constexpr size_t BLOCK = 16;
	/**
	 * @brief Длина блока сообщения у слоя NH в байтах
	 *
	 */
	constexpr size_t L1_BLOCK = 1024;

	/**
	 * @brief Функция записи числа старшим байтом вперёд
	 *
	 * @param value  записываемое число
	 * @param result место, в которое помещаются байты
	 * @param size   количество байтов записи
	 *
	 */
	static __NTS_INLINE__ void __nts_store__(const uint64_t value, uint8_t * result, const size_t size) noexcept {
		/**
		 * Записываем байты от старшего к младшему
		 */
		for(size_t i = 0; i < size; i++)
			// Записываем очередной байт числа
			result[i] = static_cast <uint8_t> (value >> ((size - 1 - i) * 8));
	}
	/**
	 * @brief Функция чтения числа старшим байтом вперёд
	 *
	 * @param data байты числа
	 * @param size количество байтов (до восьми)
	 * @return     прочитанное число
	 *
	 */
	static __NTS_INLINE__ uint64_t __nts_fetch__(const uint8_t * data, const size_t size) noexcept {
		// Прочитанное число
		uint64_t result = 0;
		/**
		 * Читаем байты от старшего к младшему
		 */
		for(size_t i = 0; i < size; i++)
			// Присоединяем очередной байт числа
			result = ((result << 8) | data[i]);
		// Выводим прочитанное число
		return result;
	}
	/**
	 * @brief Функция вывода ключевого материала из ключа связи (раздел 3.2.1 RFC 4418)
	 *
	 * @details Блок шифруется счётчиком: первые восемь байтов несут опознаватель
	 *          выводимого ключа, последние восемь - номер блока, оба старшим байтом
	 *          вперёд.
	 *
	 * @param aes    шифр с установленным ключом связи
	 * @param index  опознаватель выводимого ключа
	 * @param result место, в которое помещается материал
	 * @param size   длина выводимого материала в байтах
	 *
	 */
	static __NTS_NO_INLINE__ void __nts_kdf__(aes_t & aes, const uint64_t index, uint8_t * result, const size_t size) noexcept {
		// Блок счётчика и его шифрованный образ
		uint8_t input[BLOCK], output[BLOCK];
		// Количество блоков выводимого материала
		const size_t count = ((size + BLOCK - 1) / BLOCK);
		/**
		 * Перебираем блоки выводимого материала
		 */
		for(size_t i = 0; i < count; i++){
			// Записываем опознаватель ключа в первые восемь байтов блока
			__nts_store__(index, input, BLOCK - 8);
			// Записываем номер блока в последние восемь байтов блока
			__nts_store__(i + 1, input + (BLOCK - 8), 8);
			// Шифруем блок счётчика
			aes.encrypt(input, output);
			// Длина переносимой доли блока
			const size_t part = ((size - i * BLOCK < BLOCK) ? (size - i * BLOCK) : BLOCK);
			// Переносим долю блока в выводимый материал
			::memcpy(result + i * BLOCK, output, part);
		}
		// Затираем блоки счётчика
		wipe(input, sizeof(input));
		wipe(output, sizeof(output));
	}
	/**
	 * Если есть векторный путь SSE2: разворот байтов в каждом слове чисто сдвигами
	 * (SSE2, без SSSE3, чтобы путь собирался и на базовом x86-64)
	 */
	#if defined(__NTS_UMAC_SSE__)
		/**
		 * @brief Функция разворота байтов в каждом 32-разрядном слове вектора
		 *
		 * @param value вектор слов младшим байтом вперёд
		 * @return      вектор слов старшим байтом вперёд
		 *
		 */
		static __NTS_INLINE__ __m128i __nts_reverse32__(const __m128i value) noexcept {
			// Обмен соседних байтов в каждой 16-разрядной половине
			const __m128i swapped = _mm_or_si128(_mm_slli_epi16(value, 8), _mm_srli_epi16(value, 8));
			// Обмен двух 16-разрядных половин в каждом 32-разрядном слове
			return _mm_or_si128(_mm_slli_epi32(swapped, 16), _mm_srli_epi32(swapped, 16));
		}
	#endif
	/**
	 * @brief Функция слоя NH: умножение пар слов сообщения и ключа (раздел 5.2.2 RFC 4418)
	 *
	 * @details Блок сообщения разворачивается по четырём байтам (ENDIAN-SWAP), после
	 *          чего пары слов через четыре позиции множатся: к словам сообщения и ключа
	 *          прибавляются по модулю 2^32, произведения складываются по модулю 2^64.
	 *
	 * @param key    ключ слоя NH (1024 байта)
	 * @param data   блок сообщения (кратно 32 байтам, не длиннее ключа)
	 * @param size   длина блока сообщения в байтах
	 * @return       накопленное значение слоя
	 *
	 */
	static __NTS_NO_INLINE__ uint64_t __nts_nh__(const uint8_t * key, const uint8_t * data, const size_t size) noexcept {
		/**
		 * Если есть векторный путь SSE2: разворот четвёрок и произведения сумм идут
		 * векторно, без побайтового чтения и скалярного накопления
		 */
		#if defined(__NTS_UMAC_SSE__)
			// Накопитель произведений (два слова по 64 разряда)
			__m128i acc = _mm_setzero_si128();
			/**
			 * Перебираем группы по восемь слов (32 байта)
			 */
			for(size_t i = 0; i < size; i += 32){
				// Первые четыре слова сообщения (младшим байтом вперёд) и ключа (старшим вперёд)
				const __m128i m1 = _mm_loadu_si128(reinterpret_cast <const __m128i *> (data + i));
				// Ключ первой пары, развёрнутый старшим байтом вперёд
				const __m128i k1 = __nts_reverse32__(_mm_loadu_si128(reinterpret_cast <const __m128i *> (key + i)));
				// Вторые четыре слова сообщения и ключа (через четыре позиции)
				const __m128i m2 = _mm_loadu_si128(reinterpret_cast <const __m128i *> (data + i + 16));
				// Ключ второй пары, развёрнутый старшим байтом вперёд
				const __m128i k2 = __nts_reverse32__(_mm_loadu_si128(reinterpret_cast <const __m128i *> (key + i + 16)));
				// Суммы слов по модулю 2^32
				const __m128i a = _mm_add_epi32(m1, k1);
				// Суммы вторых пар слов по модулю 2^32
				const __m128i b = _mm_add_epi32(m2, k2);
				// Произведения чётных пар (слова 0 и 2) по модулю 2^64
				const __m128i prodEven = _mm_mul_epu32(a, b);
				// Произведения нечётных пар (слова 1 и 3)
				const __m128i prodOdd = _mm_mul_epu32(_mm_srli_epi64(a, 32), _mm_srli_epi64(b, 32));
				// Накапливаем произведения
				acc = _mm_add_epi64(acc, _mm_add_epi64(prodEven, prodOdd));
			}
			// Складываем два слова накопителя
			return static_cast <uint64_t> (_mm_cvtsi128_si64(acc)) + static_cast <uint64_t> (_mm_cvtsi128_si64(_mm_srli_si128(acc, 8)));
		/**
		 * Если есть векторный путь NEON
		 */
		#elif defined(__NTS_UMAC_NEON__)
			// Накопитель произведений
			uint64x2_t acc = vdupq_n_u64(0);
			/**
			 * Перебираем группы по восемь слов (32 байта)
			 */
			for(size_t i = 0; i < size; i += 32){
				// Первые четыре слова сообщения (младшим байтом вперёд) и ключа (старшим вперёд)
				const uint32x4_t m1 = vreinterpretq_u32_u8(vld1q_u8(data + i));
				// Ключ первой пары, развёрнутый старшим байтом вперёд
				const uint32x4_t k1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(key + i)));
				// Вторые четыре слова сообщения и ключа
				const uint32x4_t m2 = vreinterpretq_u32_u8(vld1q_u8(data + i + 16));
				// Ключ второй пары, развёрнутый старшим байтом вперёд
				const uint32x4_t k2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(key + i + 16)));
				// Суммы слов по модулю 2^32
				const uint32x4_t a = vaddq_u32(m1, k1);
				// Суммы вторых пар слов по модулю 2^32
				const uint32x4_t b = vaddq_u32(m2, k2);
				// Произведения младших и старших пар слов по модулю 2^64
				const uint64x2_t p0 = vmull_u32(vget_low_u32(a), vget_low_u32(b));
				// Произведения старших пар слов (слова 2 и 3)
				const uint64x2_t p1 = vmull_high_u32(a, b);
				// Накапливаем произведения
				acc = vaddq_u64(acc, vaddq_u64(p0, p1));
			}
			// Складываем два слова накопителя
			return vgetq_lane_u64(acc, 0) + vgetq_lane_u64(acc, 1);
		/**
		 * Иначе переносимый путь побайтовым разворотом и скалярным накоплением
		 */
		#else
			// Накопленное значение слоя
			uint64_t acc = 0;
			// Развёрнутый блок сообщения
			uint8_t swapped[L1_BLOCK];
			/**
			 * Разворачиваем каждую четвёрку байтов блока (ENDIAN-SWAP)
			 */
			for(size_t i = 0; i < size; i += 4){
				// Разворачиваем очередную четвёрку байтов
				swapped[i] = data[i + 3];
				// Переносим второй байт четвёрки
				swapped[i + 1] = data[i + 2];
				// Переносим третий байт четвёрки
				swapped[i + 2] = data[i + 1];
				// Переносим четвёртый байт четвёрки
				swapped[i + 3] = data[i];
			}
			/**
			 * Перебираем группы по восемь слов (32 байта)
			 */
			for(size_t i = 0; i < size; i += 32){
				/**
				 * Перебираем четыре пары слов в группе
				 */
				for(size_t j = 0; j < 4; j++){
					// Слово сообщения и слово ключа первой пары
					const uint32_t m1 = static_cast <uint32_t> (__nts_fetch__(swapped + i + j * 4, 4));
					// Слово ключа первой пары
					const uint32_t k1 = static_cast <uint32_t> (__nts_fetch__(key + i + j * 4, 4));
					// Слово сообщения и слово ключа второй пары (через четыре позиции)
					const uint32_t m2 = static_cast <uint32_t> (__nts_fetch__(swapped + i + j * 4 + 16, 4));
					// Слово ключа второй пары
					const uint32_t k2 = static_cast <uint32_t> (__nts_fetch__(key + i + j * 4 + 16, 4));
					// Накапливаем произведение сумм по модулю 2^64
					acc += (static_cast <uint64_t> (m1 + k1) * static_cast <uint64_t> (m2 + k2));
				}
			}
			// Затираем развёрнутый блок
			wipe(swapped, sizeof(swapped));
			// Выводим накопленное значение
			return acc;
		#endif
	}
	/**
	 * @brief Функция слоя L1-HASH (раздел 5.2.1 RFC 4418)
	 *
	 * @details Сообщение разбивается на блоки по 1024 байта; значение каждого блока
	 *          (NH с прибавленной длиной блока в битах) записывается старшим байтом
	 *          вперёд, и вывод слоя - их слитная строка по восемь байтов на блок.
	 *
	 * @param key    ключ слоя (1024 байта)
	 * @param data   сообщение любой длины
	 * @param result место, в которое помещается вывод слоя (по восемь байтов на блок)
	 * @return       длина вывода слоя в байтах
	 *
	 */
	static __NTS_INLINE__ size_t __nts_l1hash__(const uint8_t * key, const view_t & data, uint8_t * result) noexcept {
		// Смещение пройденной части сообщения и длина вывода
		size_t offset = 0, length = 0;
		/**
		 * Перебираем полные блоки сообщения по 1024 байта
		 */
		while(data.size - offset > L1_BLOCK){
			// Записываем значение блока с длиной полного блока в битах старшим байтом вперёд
			__nts_store__(__nts_nh__(key, data.data + offset, L1_BLOCK) + static_cast <uint64_t> (L1_BLOCK) * 8, result + length, 8);
			// Сдвигаем смещение и длину на пройденный блок
			offset += L1_BLOCK;
			// Сдвигаем длину на значение блока
			length += 8;
		}
		// Длина оставшейся части сообщения
		const size_t rest = (data.size - offset);
		// Добитый до кратного 32 байтам остаток сообщения
		uint8_t tail[L1_BLOCK] = {};
		// Переносим остаток сообщения
		if(rest > 0)
			// Переносим остаток сообщения
			::memcpy(tail, data.data + offset, rest);
		// Длина добитого остатка (кратная 32 байтам, не меньше одного блока по 32 байта)
		const size_t padded = ((rest == 0) ? 32 : ((rest + 31) / 32) * 32);
		// Записываем значение остатка с его длиной в битах старшим байтом вперёд
		__nts_store__(__nts_nh__(key, tail, padded) + static_cast <uint64_t> (rest) * 8, result + length, 8);
		// Сдвигаем длину на остаток
		length += 8;
		// Затираем добитый остаток
		wipe(tail, sizeof(tail));
		// Выводим длину вывода слоя
		return length;
	}
	/**
	 * @brief Функция шага полинома по модулю 2^64 - 59: y = k·y + m (раздел 5.3.2 RFC 4418)
	 *
	 * @details Произведение k·y - в 128 разрядов; по модулю 2^64 - 59 старшее слово
	 *          заменяется умножением на 59 (2^64 сравнимо с 59), итог приводится
	 *          вычитанием модуля.
	 *
	 * @param k ключ полинома
	 * @param y накопленное значение полинома
	 * @param m очередное слово
	 * @return  новое значение полинома по модулю
	 *
	 */
	static __NTS_INLINE__ uint64_t __nts_poly64step__(const uint64_t k, const uint64_t y, const uint64_t m) noexcept {
		// Простой модуль 2^64 - 59
		const uint64_t modulus = (~static_cast <uint64_t> (0)) - 58;
		// Произведение ключа на значение в 128 разрядов
		const wide_t product = (wide_t(k) * y);
		// Старшее и младшее слова произведения
		const uint64_t hi = static_cast <uint64_t> (product >> 64);
		// Младшее слово произведения
		const uint64_t lo = static_cast <uint64_t> (product);
		// Приведение: hi·2^64 + lo сравнимо с hi·59 + lo (2^64 сравнимо с 59)
		const wide_t reduced = (wide_t(hi) * 59 + lo + m);
		// Младшее слово приведённого значения
		uint64_t result = static_cast <uint64_t> (reduced);
		// Старшее слово приведённого значения (не больше единицы после первого шага)
		const uint64_t extra = static_cast <uint64_t> (reduced >> 64);
		// Складываем перенос умножением на 59
		result += (extra * 59);
		// Приводим вычитанием модуля, пока значение не меньше модуля
		if(result >= modulus)
			// Вычитаем модуль
			result -= modulus;
		// Выводим значение полинома по модулю
		return result;
	}
	/**
	 * @brief Функция слоя POLY по модулю 2^64 - 59 (раздел 5.3.2 RFC 4418)
	 *
	 * @param key  ключ слоя (восемь байтов)
	 * @param data значение слоя L1 (кратно восьми байтам)
	 * @return     значение полинома по модулю
	 *
	 */
	static __NTS_INLINE__ uint64_t __nts_poly64__(const uint64_t key, const view_t & data) noexcept {
		// Дополняем модуль до 2^64 (2^64 - modulus)
		const uint64_t offset = 59;
		// Метка модуля (modulus - 1)
		const uint64_t marker = (~static_cast <uint64_t> (0)) - 59;
		// Наибольшее слово, берущееся напрямую: 2^64 - 2^32
		const uint64_t maxword = ((~static_cast <uint64_t> (0)) - (static_cast <uint64_t> (1) << 32) + 1);
		// Ключ полинома с наложенной маской (раздел 5.3.1 RFC 4418)
		const uint64_t k = (key & 0x01FFFFFF01FFFFFFULL);
		// Накопленное значение полинома
		uint64_t y = 1;
		/**
		 * Перебираем слова значения по восемь байтов
		 */
		for(size_t i = 0; i < data.size; i += 8){
			// Очередное слово значения старшим байтом вперёд
			const uint64_t m = __nts_fetch__(data.data + i, 8);
			// Если слово не берётся напрямую
			if(m >= maxword){
				// Шаг полинома с меткой модуля
				y = __nts_poly64step__(k, y, marker);
				// Шаг полинома со сдвинутым словом
				y = __nts_poly64step__(k, y, m - offset);
			// Иначе слово берётся напрямую
			} else {
				// Шаг полинома со словом
				y = __nts_poly64step__(k, y, m);
			}
		}
		// Выводим накопленное значение полинома
		return y;
	}
	/**
	 * @brief Функция слоя L3-HASH (раздел 5.4.1 RFC 4418)
	 *
	 * @details Восемь двухбайтовых слов значения множатся на восьмибайтовые слова
	 *          ключа по модулю 2^36 - 5, сумма усечением до 2^32 складывается с ключом
	 *          по модулю два.
	 *
	 * @param k1    первый ключ слоя (64 байта)
	 * @param k2    второй ключ слоя (4 байта)
	 * @param value значение слоя L2 (16 байтов)
	 * @return      итог слоя (четыре байта)
	 *
	 */
	static __NTS_INLINE__ uint32_t __nts_l3hash__(const uint8_t * k1, const uint8_t * k2, const uint8_t * value) noexcept {
		// Простой модуль 2^36 - 5
		const uint64_t modulus = ((static_cast <uint64_t> (1) << 36) - 5);
		// Накопленная сумма произведений
		uint64_t acc = 0;
		/**
		 * Перебираем восемь пар слов
		 */
		for(size_t i = 0; i < 8; i++){
			// Двухбайтовое слово значения старшим байтом вперёд
			const uint64_t m = __nts_fetch__(value + i * 2, 2);
			// Восьмибайтовое слово ключа по модулю 2^36 - 5
			const uint64_t k = (__nts_fetch__(k1 + i * 8, 8) % modulus);
			// Накапливаем произведение по модулю 2^36 - 5
			acc = ((acc + m * k) % modulus);
		}
		// Усекаем сумму до 2^32
		const uint32_t y = static_cast <uint32_t> (acc & 0xFFFFFFFFULL);
		// Второй ключ слоя
		const uint32_t pad = static_cast <uint32_t> (__nts_fetch__(k2, 4));
		// Выводим итог слоя, сложенный с ключом по модулю два
		return (y ^ pad);
	}
	/**
	 * @brief Функция вывода подложки от одноразового числа (раздел 3.3.1 RFC 4418)
	 *
	 * @details Одноразовое число складывается по модулю два с его индексом подстроки
	 *          блока, добивается нулями до блока и шифруется ключом, выведенным из ключа
	 *          связи опознавателем ноль; подложка - подстрока образа по индексу.
	 *
	 * @param aes    шифр с установленным ключом связи
	 * @param nonce  одноразовое число
	 * @param result место, в которое помещается подложка
	 * @param size   длина подложки в байтах (8 или 16)
	 *
	 */
	static __NTS_INLINE__ void __nts_pdf__(aes_t & aes, const view_t & nonce, uint8_t * result, const size_t size) noexcept {
		// Ключ подложки, выводимый из ключа связи
		uint8_t subkey[UMAC_KEY];
		// Выводим ключ подложки опознавателем ноль
		__nts_kdf__(aes, 0, subkey, sizeof(subkey));
		// Шифр подложки
		aes_t pad;
		// Устанавливаем ключ подложки
		pad.key(view_t(subkey, sizeof(subkey)));
		// Добитый нулями блок одноразового числа
		uint8_t block[BLOCK] = {};
		// Переносим одноразовое число
		::memcpy(block, nonce.data, nonce.size);
		// Индекс подстроки блока по одноразовому числу
		const uint64_t index = (__nts_fetch__(nonce.data, nonce.size) % (BLOCK / size));
		// Складываем одноразовое число с индексом по модулю два
		__nts_store__(__nts_fetch__(block, nonce.size) ^ index, block, nonce.size);
		// Шифрованный образ блока одноразового числа
		uint8_t output[BLOCK];
		// Шифруем блок одноразового числа
		pad.encrypt(block, output);
		// Переносим подстроку образа по индексу
		::memcpy(result, output + index * size, size);
		// Затираем ключ и блоки подложки
		wipe(subkey, sizeof(subkey));
		wipe(block, sizeof(block));
		wipe(output, sizeof(output));
		// Затираем шифр подложки
		pad.clear();
	}
};

/**
 * @brief Функция вычисления имитовставки UMAC
 *
 * @param key    ключ в шестнадцать байтов
 * @param nonce  одноразовое число (от одного до шестнадцати байтов)
 * @param data   сообщение любой длины
 * @param result место, в которое помещается итог
 * @param size   длина итога: 8 (UMAC-64) или 16 (UMAC-128)
 * @return       признак того, что итог вычислен
 *
 */
bool nts::digest::umac(const view_t & key, const view_t & nonce, const view_t & data, uint8_t * result, const size_t size) noexcept {
	// Если ключ, одноразовое число либо длина итога не годятся
	if((key.data == nullptr) || (key.size != UMAC_KEY) || (nonce.data == nullptr) || (nonce.size == 0) ||
	   (nonce.size > BLOCK) || ((size != UMAC_64) && (size != UMAC_128)) || (result == nullptr))
		// Выводим отказ вычисления
		return false;
	// Количество итераций по длине итога
	const size_t iters = (size / 4);
	// Шифр с ключом связи
	aes_t aes;
	// Если ключ связи не установлен
	if(!aes.key(key))
		// Выводим отказ вычисления
		return false;
	// Ключи слоёв универсального хеширования
	uint8_t l1key[1024 + (UMAC_128 / 4 - 1) * 16], l2key[(UMAC_128 / 4) * 24], l3key1[(UMAC_128 / 4) * 64], l3key2[(UMAC_128 / 4) * 4];
	// Выводим ключ слоя L1 опознавателем один
	::__nts_kdf__(aes, 1, l1key, 1024 + (iters - 1) * 16);
	// Выводим ключ слоя L2 опознавателем два
	::__nts_kdf__(aes, 2, l2key, iters * 24);
	// Выводим первый ключ слоя L3 опознавателем три
	::__nts_kdf__(aes, 3, l3key1, iters * 64);
	// Выводим второй ключ слоя L3 опознавателем четыре
	::__nts_kdf__(aes, 4, l3key2, iters * 4);
	// Итог универсального хеширования (по четыре байта на итерацию)
	uint8_t hashed[UMAC_128];
	// Выводим слоь L1: по восемь байтов на каждый блок сообщения в 1024 байта
	uint8_t * l1Buffer = nullptr;
	// Если сообщение длиннее ключа слоя L1, вывод слоя L1 идёт потоком в слой L2
	if(data.size > 1024){
		// Выделяем место под вывод слоя L1
		l1Buffer = new(std::nothrow) uint8_t[((data.size / L1_BLOCK) + 1) * 8];
		// Если место под вывод слоя L1 не выделено
		if(l1Buffer == nullptr){
			// Затираем ключи слоёв
			wipe(l1key, sizeof(l1key));
			wipe(l2key, sizeof(l2key));
			wipe(l3key1, sizeof(l3key1));
			wipe(l3key2, sizeof(l3key2));
			// Затираем шифр с ключом связи
			aes.clear();
			// Выводим отказ вычисления
			return false;
		}
	}
	/**
	 * Перебираем итерации по длине итога
	 */
	for(size_t i = 0; i < iters; i++){
		// Значение слоя L2: шестнадцать байтов
		uint8_t b[16] = {};
		// Если сообщение не длиннее ключа слоя L1, слой L2 - нули и значение L1
		if(data.size <= 1024){
			// Значение слоя L1 ключом этой итерации
			uint8_t av[8];
			// Вычисляем значение слоя L1
			::__nts_l1hash__(l1key + i * 16, data, av);
			// Записываем значение слоя L1 в младшие восемь байтов слоя L2
			::memcpy(b + 8, av, 8);
			// Затираем значение слоя L1
			wipe(av, sizeof(av));
		// Иначе значение слоя L1 сводится полиномом от потока его значений
		} else {
			// Вычисляем вывод слоя L1 потоком значений по блокам
			const size_t length = ::__nts_l1hash__(l1key + i * 16, data, l1Buffer);
			// Сводим поток полиномом по модулю 2^64 - 59
			const uint64_t reduced = ::__nts_poly64__(::__nts_fetch__(l2key + i * 24, 8), view_t(l1Buffer, length));
			// Записываем сведённое значение старшим байтом вперёд в младшие восемь байтов слоя L2
			::__nts_store__(reduced, b + 8, 8);
		}
		// Итог слоя L3 ключами этой итерации старшим байтом вперёд
		::__nts_store__(::__nts_l3hash__(l3key1 + i * 64, l3key2 + i * 4, b), hashed + i * 4, 4);
		// Затираем значение слоя L2
		wipe(b, sizeof(b));
	}
	// Освобождаем вывод слоя L1
	if(l1Buffer != nullptr){
		// Затираем вывод слоя L1
		wipe(l1Buffer, ((data.size / L1_BLOCK) + 1) * 8);
		// Освобождаем вывод слоя L1
		delete[] l1Buffer;
	}
	// Подложка от одноразового числа длиной в итог
	uint8_t pad[UMAC_128];
	// Выводим подложку
	::__nts_pdf__(aes, nonce, pad, size);
	/**
	 * Складываем итог хеширования с подложкой по модулю два
	 */
	for(size_t i = 0; i < size; i++)
		// Складываем очередной байт итога с подложкой
		result[i] = (hashed[i] ^ pad[i]);
	// Затираем итог хеширования и подложку
	wipe(hashed, sizeof(hashed));
	wipe(pad, sizeof(pad));
	// Затираем ключи слоёв
	wipe(l1key, sizeof(l1key));
	wipe(l2key, sizeof(l2key));
	wipe(l3key1, sizeof(l3key1));
	wipe(l3key2, sizeof(l3key2));
	// Затираем шифр с ключом связи
	aes.clear();
	// Выводим признак вычисления итога
	return true;
}
