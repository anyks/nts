/**
 * @file argon2.cpp
 * @date 2026-09-07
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
 * @brief Модуль вывода ключа из пароля Argon2 по RFC 9106
 *
 * @details Матрица блоков по 1024 байта: p дорожек на q столбцов, четыре среза на проход.
 *          Первые два блока дорожки выводятся из H0 хешем переменной длины H', остальные -
 *          сжатием G предыдущего блока с опорным, выбранным по J1/J2: у Argon2d из самого
 *          предыдущего блока, у Argon2i из счётчика через G(0, G(0, Z)), у Argon2id первые
 *          два среза первого прохода как 2i, далее как 2d. Издание 0x13: со второго прохода
 *          новый блок складывается со старым.
 *
 * @section Намеренные решения
 *
 *  1. Дорожки считаются последовательно одним потоком: итог Argon2 от числа потоков не
 *    зависит по устройству, а библиотека потоков не заводит; параллелизм - дело потребителя.
 *
 *  2. Память под матрицу занимается на время вызова обычным new с перехватом bad_alloc и при
 *    нехватке метод отвечает false: перебор m до гибибайтов есть законная настройка, и падение
 *    на ней недопустимо. Обычный new, а не nothrow: он идёт через заменяемый оператор, и паёк
 *    выделений проверок ловит тот же путь, что настоящая нехватка.
 *
 *  3. Блок хеша переменной длины H' строится над BLAKE2b библиотеки, без отдельного кода.
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные заголовочные файлы
 */
#include <memory>
#include <cstring>
#include <cstdlib>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "sys/wipe.hpp"
#include "digest/blake2.hpp"
#include "internal/codec/base64.hpp"

/**
 * Подключаем заголовочный файл модуля
 */
#include "digest/argon2.hpp"

/**
 * Используем стандартное пространство имён
 */
using namespace std;

/**
 * @brief Служебные объекты модуля
 *
 */
namespace {
	/**
	 * Подписываемся на пространство имён библиотеки
	 */
	using namespace nts;
	/**
	 * Подписываемся на метод затирания памяти
	 */
	using nts::sys::wipe;

	/**
	 * Число срезов прохода
	 */
	static constexpr size_t SLICES = 4;
	/**
	 * Количество слов в блоке
	 */
	static constexpr size_t WORDS = 128;
	/**
	 * Длина блока в байтах
	 */
	static constexpr size_t BLOCK = 1024;
	/**
	 * Начальные значения BLAKE2b (IV SHA-512) для встроенного хеша цепочки H'
	 */
	static constexpr uint64_t H_IV[8] = {
		0x6A09E667F3BCC908ULL, 0xBB67AE8584CAA73BULL, 0x3C6EF372FE94F82BULL, 0xA54FF53A5F1D36F1ULL,
		0x510E527FADE682D1ULL, 0x9B05688C2B3E6C1FULL, 0x1F83D9ABFB41BD6BULL, 0x5BE0CD19137E2179ULL
	};

	/**
	 * @brief Блок матрицы
	 *
	 */
	typedef struct Block {
		// Сто двадцать восемь слов блока
		uint64_t words[WORDS];
	} block_t;
	/**
	 * @brief Контекст встроенного BLAKE2b для H0 и растяжки H'
	 *
	 * @details Инлайн-реализация: на e2k/lcc вызов внешнего compress выгружает рабочий
	 *          вектор на стек и даёт зависящую от данных задержку; инлайн держит вектор
	 *          в регистрах (постоянное время). Счётчик 64-битный: входы Argon2 малы
	 *
	 */
	typedef struct B2Ctx {
		// Байтов в буфере
		size_t size;
		// Длина итога
		size_t length;
		// Всего байтов
		uint64_t count;
		// Состояние хеша
		uint64_t state[8];
		// Буфер блока
		uint8_t block[128];
		/**
		 * @brief Конструктор структуры B2Ctx
		 *
		 */
		explicit B2Ctx() noexcept :
		 size(0), length(0), count(0),
		 state{0}, block{0} {}
	} b2ctx_t;

	/**
	 * @brief Функция записи 32-разрядного числа от младшего байта
	 *
	 * @param value записываемое число
	 * @param out   четыре байта выхода
	 *
	 */
	static __NTS_INLINE__ void __nts_quartet__(const uint32_t value, uint8_t * out) noexcept {
		// Записываем четыре байта числа от младшего
		out[0] = static_cast <uint8_t> (value);
		// Второй байт со сдвигом на восемь разрядов
		out[1] = static_cast <uint8_t> (value >> 8);
		// Третий байт со сдвигом на шестнадцать разрядов
		out[2] = static_cast <uint8_t> (value >> 16);
		// Четвёртый байт со сдвигом на двадцать четыре разряда
		out[3] = static_cast <uint8_t> (value >> 24);
	}
	/**
	 * @brief Функция смешивания четвёрки слов G для встроенного BLAKE2b цепочки H'
	 *
	 * @param a первое слово четвёрки
	 * @param b второе слово четвёрки
	 * @param c третье слово четвёрки
	 * @param d четвёртое слово четвёрки
	 * @param x первое слово сообщения
	 * @param y второе слово сообщения
	 *
	 */
	static constexpr void __nts_gmix__(uint64_t & a, uint64_t & b, uint64_t & c, uint64_t & d, const uint64_t x, const uint64_t y) noexcept {
		// Первое сложение
		a = (a + b + x);
		// Первый круговой сдвиг на 32
		d = (((d ^ a) >> 32) | ((d ^ a) << 32));
		// Второе сложение
		c = (c + d);
		// Второй круговой сдвиг на 24
		b = (((b ^ c) >> 24) | ((b ^ c) << 40));
		// Третье сложение
		a = (a + b + y);
		// Третий круговой сдвиг на 16
		d = (((d ^ a) >> 16) | ((d ^ a) << 48));
		// Четвёртое сложение
		c = (c + d);
		// Четвёртый круговой сдвиг на 63
		b = (((b ^ c) >> 63) | ((b ^ c) << 1));
	}
	/**
	 * @brief Функция чтения 64-разрядного слова из байтов от младшего для цепочки H'
	 *
	 * @param data восемь байтов от младшего
	 * @return     собранное слово
	 *
	 */
	static __NTS_INLINE__ uint64_t __nts_hfetch__(const uint8_t * data) noexcept {
		// Накопитель слова
		uint64_t result = 0;
		/**
		 * Складываем байты слова от младшего
		 */
		for(size_t i = 0; i < 8; i++)
			// Байт на своё место
			result |= (static_cast <uint64_t> (data[i]) << (8 * i));
		// Выводим слово
		return result;
	}
	/**
	 * @brief Функция BLAKE2b-64 над 64-байтовым сообщением для цепочки H'
	 *
	 * @details Встроенная реализация: на e2k/lcc вызов внешнего compress выгружает
	 *          рабочий вектор на стек, и цепочка H' получает зависящую от данных
	 *          задержку; инлайн держит вектор в регистрах и делает время постоянным
	 *          (замер 21.12.2026: noinline 13.5%, inline 0%). Итог 64, ключ пуст,
	 *          один последний блок 64 байта.
	 *
	 * @param msg 64 байта сообщения
	 * @param out 64 байта итога
	 *
	 */
	static __NTS_INLINE__ void __nts_blake2b64__(const uint8_t * msg, uint8_t * out) noexcept {
		// Состояние: IV с блоком параметров (итог 64, ключ 0, веер 1, глубина 1)
		uint64_t state0 = (H_IV[0] ^ 0x01010040ULL), state1 = H_IV[1], state2 = H_IV[2], state3 = H_IV[3];
		// Вторая четвёрка состояния
		uint64_t state4 = H_IV[4], state5 = H_IV[5], state6 = H_IV[6], state7 = H_IV[7];
		// Рабочий вектор: регистровые переменные вместо массива
		uint64_t v0 = state0, v1 = state1, v2 = state2, v3 = state3, v4 = state4, v5 = state5, v6 = state6, v7 = state7;
		// Вторая половина рабочего вектора — IV
		uint64_t v8 = H_IV[0], v9 = H_IV[1], v10 = H_IV[2], v11 = H_IV[3];
		// Третья четвёрка рабочего вектора
		uint64_t v12 = H_IV[4], v13 = H_IV[5], v14 = H_IV[6], v15 = H_IV[7];
		// Слова сообщения в регистрах: без загрузок m[s[i]] в критическом пути (e2k)
		uint64_t m0 = ::__nts_hfetch__(msg), m1 = ::__nts_hfetch__(msg + 8), m2 = ::__nts_hfetch__(msg + 16), m3 = ::__nts_hfetch__(msg + 24);
		// Вторая четвёрка слов сообщения
		uint64_t m4 = ::__nts_hfetch__(msg + 32), m5 = ::__nts_hfetch__(msg + 40), m6 = ::__nts_hfetch__(msg + 48), m7 = ::__nts_hfetch__(msg + 56);
		// Старшие слова сообщения нулевые (блок 64 байта)
		uint64_t m8 = 0, m9 = 0, m10 = 0, m11 = 0, m12 = 0, m13 = 0, m14 = 0, m15 = 0;
		// Счётчик байтов 64
		v12 ^= 64;
		// Признак последнего блока
		v14 ^= 0xFFFFFFFFFFFFFFFFULL;
		// Двенадцать кругов смешивания развёрнуты, индексы SIGMA жёсткие
		::__nts_gmix__(v0, v4, v8, v12, m0, m1);
		::__nts_gmix__(v1, v5, v9, v13, m2, m3);
		::__nts_gmix__(v2, v6, v10, v14, m4, m5);
		::__nts_gmix__(v3, v7, v11, v15, m6, m7);
		::__nts_gmix__(v0, v5, v10, v15, m8, m9);
		::__nts_gmix__(v1, v6, v11, v12, m10, m11);
		::__nts_gmix__(v2, v7, v8, v13, m12, m13);
		::__nts_gmix__(v3, v4, v9, v14, m14, m15);
		// Круг 1
		::__nts_gmix__(v0, v4, v8, v12, m14, m10);
		::__nts_gmix__(v1, v5, v9, v13, m4, m8);
		::__nts_gmix__(v2, v6, v10, v14, m9, m15);
		::__nts_gmix__(v3, v7, v11, v15, m13, m6);
		::__nts_gmix__(v0, v5, v10, v15, m1, m12);
		::__nts_gmix__(v1, v6, v11, v12, m0, m2);
		::__nts_gmix__(v2, v7, v8, v13, m11, m7);
		::__nts_gmix__(v3, v4, v9, v14, m5, m3);
		// Круг 2
		::__nts_gmix__(v0, v4, v8, v12, m11, m8);
		::__nts_gmix__(v1, v5, v9, v13, m12, m0);
		::__nts_gmix__(v2, v6, v10, v14, m5, m2);
		::__nts_gmix__(v3, v7, v11, v15, m15, m13);
		::__nts_gmix__(v0, v5, v10, v15, m10, m14);
		::__nts_gmix__(v1, v6, v11, v12, m3, m6);
		::__nts_gmix__(v2, v7, v8, v13, m7, m1);
		::__nts_gmix__(v3, v4, v9, v14, m9, m4);
		// Круг 3
		::__nts_gmix__(v0, v4, v8, v12, m7, m9);
		::__nts_gmix__(v1, v5, v9, v13, m3, m1);
		::__nts_gmix__(v2, v6, v10, v14, m13, m12);
		::__nts_gmix__(v3, v7, v11, v15, m11, m14);
		::__nts_gmix__(v0, v5, v10, v15, m2, m6);
		::__nts_gmix__(v1, v6, v11, v12, m5, m10);
		::__nts_gmix__(v2, v7, v8, v13, m4, m0);
		::__nts_gmix__(v3, v4, v9, v14, m15, m8);
		// Круг 4
		::__nts_gmix__(v0, v4, v8, v12, m9, m0);
		::__nts_gmix__(v1, v5, v9, v13, m5, m7);
		::__nts_gmix__(v2, v6, v10, v14, m2, m4);
		::__nts_gmix__(v3, v7, v11, v15, m10, m15);
		::__nts_gmix__(v0, v5, v10, v15, m14, m1);
		::__nts_gmix__(v1, v6, v11, v12, m11, m12);
		::__nts_gmix__(v2, v7, v8, v13, m6, m8);
		::__nts_gmix__(v3, v4, v9, v14, m3, m13);
		// Круг 5
		::__nts_gmix__(v0, v4, v8, v12, m2, m12);
		::__nts_gmix__(v1, v5, v9, v13, m6, m10);
		::__nts_gmix__(v2, v6, v10, v14, m0, m11);
		::__nts_gmix__(v3, v7, v11, v15, m8, m3);
		::__nts_gmix__(v0, v5, v10, v15, m4, m13);
		::__nts_gmix__(v1, v6, v11, v12, m7, m5);
		::__nts_gmix__(v2, v7, v8, v13, m15, m14);
		::__nts_gmix__(v3, v4, v9, v14, m1, m9);
		// Круг 6
		::__nts_gmix__(v0, v4, v8, v12, m12, m5);
		::__nts_gmix__(v1, v5, v9, v13, m1, m15);
		::__nts_gmix__(v2, v6, v10, v14, m14, m13);
		::__nts_gmix__(v3, v7, v11, v15, m4, m10);
		::__nts_gmix__(v0, v5, v10, v15, m0, m7);
		::__nts_gmix__(v1, v6, v11, v12, m6, m3);
		::__nts_gmix__(v2, v7, v8, v13, m9, m2);
		::__nts_gmix__(v3, v4, v9, v14, m8, m11);
		// Круг 7
		::__nts_gmix__(v0, v4, v8, v12, m13, m11);
		::__nts_gmix__(v1, v5, v9, v13, m7, m14);
		::__nts_gmix__(v2, v6, v10, v14, m12, m1);
		::__nts_gmix__(v3, v7, v11, v15, m3, m9);
		::__nts_gmix__(v0, v5, v10, v15, m5, m0);
		::__nts_gmix__(v1, v6, v11, v12, m15, m4);
		::__nts_gmix__(v2, v7, v8, v13, m8, m6);
		::__nts_gmix__(v3, v4, v9, v14, m2, m10);
		// Круг 8
		::__nts_gmix__(v0, v4, v8, v12, m6, m15);
		::__nts_gmix__(v1, v5, v9, v13, m14, m9);
		::__nts_gmix__(v2, v6, v10, v14, m11, m3);
		::__nts_gmix__(v3, v7, v11, v15, m0, m8);
		::__nts_gmix__(v0, v5, v10, v15, m12, m2);
		::__nts_gmix__(v1, v6, v11, v12, m13, m7);
		::__nts_gmix__(v2, v7, v8, v13, m1, m4);
		::__nts_gmix__(v3, v4, v9, v14, m10, m5);
		// Круг 9
		::__nts_gmix__(v0, v4, v8, v12, m10, m2);
		::__nts_gmix__(v1, v5, v9, v13, m8, m4);
		::__nts_gmix__(v2, v6, v10, v14, m7, m6);
		::__nts_gmix__(v3, v7, v11, v15, m1, m5);
		::__nts_gmix__(v0, v5, v10, v15, m15, m11);
		::__nts_gmix__(v1, v6, v11, v12, m9, m14);
		::__nts_gmix__(v2, v7, v8, v13, m3, m12);
		::__nts_gmix__(v3, v4, v9, v14, m13, m0);
		// Круг 10
		::__nts_gmix__(v0, v4, v8, v12, m0, m1);
		::__nts_gmix__(v1, v5, v9, v13, m2, m3);
		::__nts_gmix__(v2, v6, v10, v14, m4, m5);
		::__nts_gmix__(v3, v7, v11, v15, m6, m7);
		::__nts_gmix__(v0, v5, v10, v15, m8, m9);
		::__nts_gmix__(v1, v6, v11, v12, m10, m11);
		::__nts_gmix__(v2, v7, v8, v13, m12, m13);
		::__nts_gmix__(v3, v4, v9, v14, m14, m15);
		// Круг 11
		::__nts_gmix__(v0, v4, v8, v12, m14, m10);
		::__nts_gmix__(v1, v5, v9, v13, m4, m8);
		::__nts_gmix__(v2, v6, v10, v14, m9, m15);
		::__nts_gmix__(v3, v7, v11, v15, m13, m6);
		::__nts_gmix__(v0, v5, v10, v15, m1, m12);
		::__nts_gmix__(v1, v6, v11, v12, m0, m2);
		::__nts_gmix__(v2, v7, v8, v13, m11, m7);
		::__nts_gmix__(v3, v4, v9, v14, m5, m3);
		// Итог: состояние ^ половины рабочего вектора
		uint64_t outWords[8] = {(state0 ^ v0 ^ v8), (state1 ^ v1 ^ v9), (state2 ^ v2 ^ v10), (state3 ^ v3 ^ v11), (state4 ^ v4 ^ v12), (state5 ^ v5 ^ v13), (state6 ^ v6 ^ v14), (state7 ^ v7 ^ v15)};
		/**
		 * Записываем итог от младшего байта
		 */
		for(size_t i = 0; i < 8; i++)
			/**
			 * Перебираем байты слова
			 */
			for(size_t j = 0; j < 8; j++)
				// Очередной байт слова
				out[(i * 8) + j] = static_cast <uint8_t> (outWords[i] >> (8 * j));
		// Затираем слова сообщения через временный массив
		uint64_t mw[16] = {m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15};
		// Затираем временный массив слов сообщения
		wipe(mw, sizeof(mw));
		// Затираем итоговые слова
		wipe(outWords, sizeof(outWords));
	}
	/**
	 * @brief Функция заведения контекста BLAKE2b
	 *
	 * @param ctx    контекст
	 * @param length длина итога в байтах
	 *
	 */
	static __NTS_INLINE__ void __nts_b2init__(b2ctx_t & ctx, const size_t length) noexcept {
		/**
		 * Заполняем состояние начальными значениями
		 */
		for(size_t i = 0; i < 8; i++)
			// Начальное значение
			ctx.state[i] = H_IV[i];
		// Блок параметров: итог length, ключ 0, веер 1, глубина 1
		ctx.state[0] ^= (0x01010000ULL | static_cast <uint64_t> (length));
		// Байтов в буфере нет
		ctx.size = 0;
		// Всего байтов нет
		ctx.count = 0;
		// Длина итога
		ctx.length = length;
	}
	/**
	 * @brief Функция сжатия блока встроенного BLAKE2b
	 *
	 * @param ctx  контекст
	 * @param last признак последнего блока
	 *
	 */
	static __NTS_INLINE__ void __nts_b2compress__(b2ctx_t & ctx, const bool last) noexcept {
		// Рабочий вектор: регистровые переменные вместо массива
		uint64_t v0 = ctx.state[0], v1 = ctx.state[1], v2 = ctx.state[2], v3 = ctx.state[3], v4 = ctx.state[4], v5 = ctx.state[5], v6 = ctx.state[6], v7 = ctx.state[7];
		// Вторая половина рабочего вектора — IV
		uint64_t v8 = H_IV[0], v9 = H_IV[1], v10 = H_IV[2], v11 = H_IV[3], v12 = H_IV[4], v13 = H_IV[5], v14 = H_IV[6], v15 = H_IV[7];
		// Счётчик байтов (младшая половина)
		v12 ^= ctx.count;
		// Если блок последний
		if(last)
			// Обращаем слово завершения
			v14 ^= 0xFFFFFFFFFFFFFFFFULL;
		// Слова сообщения в регистрах: без загрузок m[s[i]] в критическом пути (e2k)
		uint64_t m0 = ::__nts_hfetch__(ctx.block), m1 = ::__nts_hfetch__(ctx.block + 8), m2 = ::__nts_hfetch__(ctx.block + 16), m3 = ::__nts_hfetch__(ctx.block + 24);
		// Вторая четвёрка слов сообщения
		uint64_t m4 = ::__nts_hfetch__(ctx.block + 32), m5 = ::__nts_hfetch__(ctx.block + 40), m6 = ::__nts_hfetch__(ctx.block + 48), m7 = ::__nts_hfetch__(ctx.block + 56);
		// Третья четвёрка слов сообщения
		uint64_t m8 = ::__nts_hfetch__(ctx.block + 64), m9 = ::__nts_hfetch__(ctx.block + 72), m10 = ::__nts_hfetch__(ctx.block + 80), m11 = ::__nts_hfetch__(ctx.block + 88);
		// Четвёртая четвёрка слов сообщения
		uint64_t m12 = ::__nts_hfetch__(ctx.block + 96), m13 = ::__nts_hfetch__(ctx.block + 104), m14 = ::__nts_hfetch__(ctx.block + 112), m15 = ::__nts_hfetch__(ctx.block + 120);
		// Двенадцать кругов смешивания развёрнуты, индексы SIGMA жёсткие
		// Круг 0
		::__nts_gmix__(v0, v4, v8, v12, m0, m1);
		::__nts_gmix__(v1, v5, v9, v13, m2, m3);
		::__nts_gmix__(v2, v6, v10, v14, m4, m5);
		::__nts_gmix__(v3, v7, v11, v15, m6, m7);
		::__nts_gmix__(v0, v5, v10, v15, m8, m9);
		::__nts_gmix__(v1, v6, v11, v12, m10, m11);
		::__nts_gmix__(v2, v7, v8, v13, m12, m13);
		::__nts_gmix__(v3, v4, v9, v14, m14, m15);
		// Круг 1
		::__nts_gmix__(v0, v4, v8, v12, m14, m10);
		::__nts_gmix__(v1, v5, v9, v13, m4, m8);
		::__nts_gmix__(v2, v6, v10, v14, m9, m15);
		::__nts_gmix__(v3, v7, v11, v15, m13, m6);
		::__nts_gmix__(v0, v5, v10, v15, m1, m12);
		::__nts_gmix__(v1, v6, v11, v12, m0, m2);
		::__nts_gmix__(v2, v7, v8, v13, m11, m7);
		::__nts_gmix__(v3, v4, v9, v14, m5, m3);
		// Круг 2
		::__nts_gmix__(v0, v4, v8, v12, m11, m8);
		::__nts_gmix__(v1, v5, v9, v13, m12, m0);
		::__nts_gmix__(v2, v6, v10, v14, m5, m2);
		::__nts_gmix__(v3, v7, v11, v15, m15, m13);
		::__nts_gmix__(v0, v5, v10, v15, m10, m14);
		::__nts_gmix__(v1, v6, v11, v12, m3, m6);
		::__nts_gmix__(v2, v7, v8, v13, m7, m1);
		::__nts_gmix__(v3, v4, v9, v14, m9, m4);
		// Круг 3
		::__nts_gmix__(v0, v4, v8, v12, m7, m9);
		::__nts_gmix__(v1, v5, v9, v13, m3, m1);
		::__nts_gmix__(v2, v6, v10, v14, m13, m12);
		::__nts_gmix__(v3, v7, v11, v15, m11, m14);
		::__nts_gmix__(v0, v5, v10, v15, m2, m6);
		::__nts_gmix__(v1, v6, v11, v12, m5, m10);
		::__nts_gmix__(v2, v7, v8, v13, m4, m0);
		::__nts_gmix__(v3, v4, v9, v14, m15, m8);
		// Круг 4
		::__nts_gmix__(v0, v4, v8, v12, m9, m0);
		::__nts_gmix__(v1, v5, v9, v13, m5, m7);
		::__nts_gmix__(v2, v6, v10, v14, m2, m4);
		::__nts_gmix__(v3, v7, v11, v15, m10, m15);
		::__nts_gmix__(v0, v5, v10, v15, m14, m1);
		::__nts_gmix__(v1, v6, v11, v12, m11, m12);
		::__nts_gmix__(v2, v7, v8, v13, m6, m8);
		::__nts_gmix__(v3, v4, v9, v14, m3, m13);
		// Круг 5
		::__nts_gmix__(v0, v4, v8, v12, m2, m12);
		::__nts_gmix__(v1, v5, v9, v13, m6, m10);
		::__nts_gmix__(v2, v6, v10, v14, m0, m11);
		::__nts_gmix__(v3, v7, v11, v15, m8, m3);
		::__nts_gmix__(v0, v5, v10, v15, m4, m13);
		::__nts_gmix__(v1, v6, v11, v12, m7, m5);
		::__nts_gmix__(v2, v7, v8, v13, m15, m14);
		::__nts_gmix__(v3, v4, v9, v14, m1, m9);
		// Круг 6
		::__nts_gmix__(v0, v4, v8, v12, m12, m5);
		::__nts_gmix__(v1, v5, v9, v13, m1, m15);
		::__nts_gmix__(v2, v6, v10, v14, m14, m13);
		::__nts_gmix__(v3, v7, v11, v15, m4, m10);
		::__nts_gmix__(v0, v5, v10, v15, m0, m7);
		::__nts_gmix__(v1, v6, v11, v12, m6, m3);
		::__nts_gmix__(v2, v7, v8, v13, m9, m2);
		::__nts_gmix__(v3, v4, v9, v14, m8, m11);
		// Круг 7
		::__nts_gmix__(v0, v4, v8, v12, m13, m11);
		::__nts_gmix__(v1, v5, v9, v13, m7, m14);
		::__nts_gmix__(v2, v6, v10, v14, m12, m1);
		::__nts_gmix__(v3, v7, v11, v15, m3, m9);
		::__nts_gmix__(v0, v5, v10, v15, m5, m0);
		::__nts_gmix__(v1, v6, v11, v12, m15, m4);
		::__nts_gmix__(v2, v7, v8, v13, m8, m6);
		::__nts_gmix__(v3, v4, v9, v14, m2, m10);
		// Круг 8
		::__nts_gmix__(v0, v4, v8, v12, m6, m15);
		::__nts_gmix__(v1, v5, v9, v13, m14, m9);
		::__nts_gmix__(v2, v6, v10, v14, m11, m3);
		::__nts_gmix__(v3, v7, v11, v15, m0, m8);
		::__nts_gmix__(v0, v5, v10, v15, m12, m2);
		::__nts_gmix__(v1, v6, v11, v12, m13, m7);
		::__nts_gmix__(v2, v7, v8, v13, m1, m4);
		::__nts_gmix__(v3, v4, v9, v14, m10, m5);
		// Круг 9
		::__nts_gmix__(v0, v4, v8, v12, m10, m2);
		::__nts_gmix__(v1, v5, v9, v13, m8, m4);
		::__nts_gmix__(v2, v6, v10, v14, m7, m6);
		::__nts_gmix__(v3, v7, v11, v15, m1, m5);
		::__nts_gmix__(v0, v5, v10, v15, m15, m11);
		::__nts_gmix__(v1, v6, v11, v12, m9, m14);
		::__nts_gmix__(v2, v7, v8, v13, m3, m12);
		::__nts_gmix__(v3, v4, v9, v14, m13, m0);
		// Круг 10
		::__nts_gmix__(v0, v4, v8, v12, m0, m1);
		::__nts_gmix__(v1, v5, v9, v13, m2, m3);
		::__nts_gmix__(v2, v6, v10, v14, m4, m5);
		::__nts_gmix__(v3, v7, v11, v15, m6, m7);
		::__nts_gmix__(v0, v5, v10, v15, m8, m9);
		::__nts_gmix__(v1, v6, v11, v12, m10, m11);
		::__nts_gmix__(v2, v7, v8, v13, m12, m13);
		::__nts_gmix__(v3, v4, v9, v14, m14, m15);
		// Круг 11
		::__nts_gmix__(v0, v4, v8, v12, m14, m10);
		::__nts_gmix__(v1, v5, v9, v13, m4, m8);
		::__nts_gmix__(v2, v6, v10, v14, m9, m15);
		::__nts_gmix__(v3, v7, v11, v15, m13, m6);
		::__nts_gmix__(v0, v5, v10, v15, m1, m12);
		::__nts_gmix__(v1, v6, v11, v12, m0, m2);
		::__nts_gmix__(v2, v7, v8, v13, m11, m7);
		::__nts_gmix__(v3, v4, v9, v14, m5, m3);
		// Складываем половины рабочего вектора с состоянием
		ctx.state[0] ^= (v0 ^ v8); ctx.state[1] ^= (v1 ^ v9); ctx.state[2] ^= (v2 ^ v10); ctx.state[3] ^= (v3 ^ v11);
		// Вторая четвёрка состояния
		ctx.state[4] ^= (v4 ^ v12); ctx.state[5] ^= (v5 ^ v13); ctx.state[6] ^= (v6 ^ v14); ctx.state[7] ^= (v7 ^ v15);
		// Затираем слова сообщения через временный массив
		uint64_t mw[16] = {m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15};
		// Затираем временный массив слов сообщения
		wipe(mw, sizeof(mw));
	}
	/**
	 * @brief Функция подачи байтов во встроенный BLAKE2b
	 *
	 * @param ctx    контекст
	 * @param buffer буфер входящих байтов
	 * @param size   количество байт в буфере
	 *
	 */
	static __NTS_INLINE__ void __nts_b2update__(b2ctx_t & ctx, const uint8_t * buffer, const size_t size) noexcept {
		/**
		 * Подаём байты, сжимая полные блоки
		 */
		for(size_t i = 0; i < size; i++){
			// Если буфер полон
			if(ctx.size == 128){
				// Наращиваем счётчик
				ctx.count += 128;
				// Сжимаем полный блок
				::__nts_b2compress__(ctx, false);
				// Освобождаем буфер
				ctx.size = 0;
			}
			// Кладём байт в буфер
			ctx.block[ctx.size++] = buffer[i];
		}
	}
	/**
	 * @brief Функция снятия итога встроенного BLAKE2b
	 *
	 * @param ctx контекст
	 * @param out место итога длиной length
	 *
	 */
	static __NTS_INLINE__ void __nts_b2finish__(b2ctx_t & ctx, uint8_t * out) noexcept {
		// Наращиваем счётчик на остаток буфера
		ctx.count += ctx.size;
		/**
		 * Дополняем буфер нулями
		 */
		for(size_t i = ctx.size; i < 128; i++)
			// Нулевой байт
			ctx.block[i] = 0;
		// Сжимаем последний блок
		::__nts_b2compress__(ctx, true);
		/**
		 * Записываем итог от младшего байта
		 */
		for(size_t i = 0; i < ctx.length; i++)
			// Очередной байт итога
			out[i] = static_cast <uint8_t> (ctx.state[i / 8] >> (8 * (i % 8)));
		// Затираем состояние
		wipe(ctx.state, sizeof(ctx.state));
		// Затираем буфер блока
		wipe(ctx.block, sizeof(ctx.block));
	}
	/**
	 * @brief Функция подачи длины и байтов во встроенный BLAKE2b: LE32(длина) || байты
	 *
	 * @param ctx  контекст
	 * @param data подаваемые байты
	 *
	 */
	static __NTS_INLINE__ void __nts_b2feed__(b2ctx_t & ctx, const view_t & data) noexcept {
		// Буфер четырёх байтов длины LE32
		uint8_t lenbuf[4];
		// Записываем длину байтов LE32
		::__nts_quartet__(static_cast <uint32_t> (data.size), lenbuf);
		// Подаём длину
		::__nts_b2update__(ctx, lenbuf, sizeof(lenbuf));
		// Подаём байты
		::__nts_b2update__(ctx, data.data, data.size);
	}
	/**
	 * @brief Функция хеширования переменной длины H' по разделу 3.3 RFC 9106
	 *
	 * @param data   хешируемые байты
	 * @param result место итога заданной длины
	 * @param size   длина итога в байтах
	 * @return       истина, когда вся последовательность хешей снята
	 *
	 */
	static __NTS_NO_INLINE__ bool __nts_stretch__(const view_t & data, uint8_t * result, const size_t size) noexcept {
		// Буфер четырёх байтов длины итога LE32
		uint8_t length[4];
		// Записываем длину итога LE32
		::__nts_quartet__(static_cast <uint32_t> (size), length);
		// Если итог помещается в один хеш
		if(size <= digest::BLAKE2B_LENGTH){
			// Встроенный BLAKE2b длиной итога (инлайн, постоянное время на e2k)
			b2ctx_t ctx;
			// Заводим контекст
			::__nts_b2init__(ctx, size);
			// Подаём длину итога
			::__nts_b2update__(ctx, length, sizeof(length));
			// Подаём вход
			::__nts_b2update__(ctx, data.data, data.size);
			// Снимаем итог
			::__nts_b2finish__(ctx, result);
			// Сообщаем об успехе
			return true;
		}
		// Количество полных шагов по 32 байта
		const size_t steps = (((size + 31) / 32) - 2);
		// Текущее значение V
		uint8_t current[digest::BLAKE2B_LENGTH];
		// Контекст первого значения V (встроенный BLAKE2b, инлайн)
		b2ctx_t ctx;
		// Заводим контекст на 64 байта
		::__nts_b2init__(ctx, digest::BLAKE2B_LENGTH);
		// Подаём длину итога
		::__nts_b2update__(ctx, length, sizeof(length));
		// Подаём вход
		::__nts_b2update__(ctx, data.data, data.size);
		// Снимаем первое значение V
		::__nts_b2finish__(ctx, current);
		// Смещение записи в выход
		size_t offset = 0;
		/**
		 * Строим выход шагами по 32 байта
		 */
		for(size_t i = 0; i < steps; i++){
			// Копируем первые 32 байта значения V в выход
			::memcpy(result + offset, current, 32);
			// Продвигаем место записи на 32 байта
			offset += 32;
			// Если шаг не последний: следующее значение V_{i+1} = H(V_i); последний хеш берётся над V_r
			if((i + 1) < steps){
				// Следующее значение V встроенным BLAKE2b-64: инлайн держит вектор в регистрах (постоянное время на e2k)
				::__nts_blake2b64__(current, current);
			}
		}
		// Длина хвоста
		const size_t tail = (size - offset);
		// Контекст последнего хеша длиной хвоста (встроенный BLAKE2b, инлайн)
		b2ctx_t last;
		// Заводим контекст
		::__nts_b2init__(last, tail);
		// Подаём текущее значение V
		::__nts_b2update__(last, current, sizeof(current));
		// Снимаем хвост итога
		::__nts_b2finish__(last, result + offset);
		// Стираем текущее значение V последовательности
		wipe(current, sizeof(current));
		// Сообщаем об успешной выработке последовательности
		return true;
	}
	/**
	 * @brief Функция кругового сдвига вправо
	 *
	 * @param word  сдвигаемое слово
	 * @param count количество разрядов сдвига
	 * @return      слово, сдвинутое по кругу вправо
	 *
	 */
	static constexpr uint64_t __nts_spin__(const uint64_t word, const size_t count) noexcept {
		// Выводим круговой сдвиг слова вправо
		return ((word >> count) | (word << (64 - count)));
	}
	/**
	 * @brief Функция остатка от деления за постоянное время
	 *
	 * @details Восстанавливающее деление с ровно тридцатью двумя шагами и без ветвлений по
	 *          делимому: на платформах, где деление не постоянно по времени (e2k/lcc), задержка
	 *          штатного остатка зависит от старших разрядов делимого и выдаёт пароль через
	 *          адресацию Argon2d/2id. Делимое здесь не старше 32 разрядов (J2 - старшая половина
	 *          слова), делитель - публичное число дорожек, поэтому разрядов остатка хватает.
	 *
	 * @param value   делимое, не старше 32 разрядов
	 * @param divisor делитель, не меньше единицы и не старше 24 разрядов
	 * @return        остаток от деления value на divisor
	 *
	 */
	static constexpr uint32_t __nts_remain__(const uint32_t value, const uint32_t divisor) noexcept {
		// Накопитель остатка, всегда меньше делителя
		uint32_t rest = 0;
		/**
		 * Перебираем разряды делимого от старшего к младшему за фиксированные 32 шага
		 */
		for(int bit = 31; bit >= 0; bit--){
			// Сдвигаем остаток и вносим очередной разряд делимого
			rest = ((rest << 1) | ((value >> bit) & 1U));
			// Маска вычитания делителя, когда остаток достиг его
			const uint32_t mask = (0U - static_cast <uint32_t> (rest >= divisor));
			// Вычитаем делитель без ветвления по тайному остатку
			rest -= (divisor & mask);
		}
		// Выводим остаток от деления
		return rest;
	}
	/**
	 * @brief Функция смешивания четырёх слов GB по разделу 3.6
	 *
	 * @param first  первое слово четвёрки
	 * @param second второе слово четвёрки
	 * @param third  третье слово четвёрки
	 * @param fourth четвёртое слово четвёрки
	 *
	 */
	static __NTS_INLINE__ void __nts_blend__(uint64_t & first, uint64_t & second, uint64_t & third, uint64_t & fourth) noexcept {
		// Маска младших 32 разрядов
		static constexpr uint64_t LOW = 0xFFFFFFFFULL;
		// Складываем первые два слова с удвоенным произведением младших половин
		first = (first + second + (2 * (first & LOW) * (second & LOW)));
		// Сдвигаем четвёртое слово на 32 разряда
		fourth = ::__nts_spin__(fourth ^ first, 32);
		// Складываем третье и четвёртое слова
		third = (third + fourth + (2 * (third & LOW) * (fourth & LOW)));
		// Сдвигаем второе слово на 24 разряда
		second = ::__nts_spin__(second ^ third, 24);
		// Повторяем пару для первых двух слов
		first = (first + second + (2 * (first & LOW) * (second & LOW)));
		// Сдвигаем четвёртое слово на 16 разрядов
		fourth = ::__nts_spin__(fourth ^ first, 16);
		// Повторяем пару для третьего и четвёртого слов
		third = (third + fourth + (2 * (third & LOW) * (fourth & LOW)));
		// Сдвигаем второе слово на 63 разряда
		second = ::__nts_spin__(second ^ third, 63);
	}
	/**
	 * @brief Функция перестановки P из раздела 3.6: восемь смешиваний GB над шестнадцатью словами
	 *
	 * @details Шестнадцать слов образуют матрицу 4×4. Первые четыре смешивания GB идут по её
	 *          строкам: четвёрки (0,4,8,12), (1,5,9,13), (2,6,10,14), (3,7,11,15); следующие
	 *          четыре - по столбцам: четвёрки (0,5,10,15), (1,6,11,12), (2,7,8,13), (3,4,9,14).
	 *          Сжатие G применяет P сперва к каждой строке блока, затем к каждому столбцу.
	 *
	 * @param words места шестнадцати слов одной строки либо одного столбца блока
	 *
	 */
	static __NTS_INLINE__ void __nts_permute__(uint64_t ** words) noexcept {
		// Смешиваем строки матрицы 4×4 четвёрками слов
		::__nts_blend__(*words[0], *words[4], *words[8], *words[12]);
		::__nts_blend__(*words[1], *words[5], *words[9], *words[13]);
		::__nts_blend__(*words[2], *words[6], *words[10], *words[14]);
		::__nts_blend__(*words[3], *words[7], *words[11], *words[15]);
		// Смешиваем столбцы матрицы 4×4 четвёрками слов
		::__nts_blend__(*words[0], *words[5], *words[10], *words[15]);
		::__nts_blend__(*words[1], *words[6], *words[11], *words[12]);
		::__nts_blend__(*words[2], *words[7], *words[8], *words[13]);
		::__nts_blend__(*words[3], *words[4], *words[9], *words[14]);
	}
	/**
	 * @brief Функция сжатия G по разделу 3.5
	 *
	 * @param first   первый блок сжатия X
	 * @param second  второй блок сжатия Y
	 * @param result  блок Z - результат сжатия
	 * @param overlay признак сложения итога с прежним содержимым (издание 0x13, проходы после первого)
	 *
	 */
	static __NTS_NO_INLINE__ void __nts_compress__(const block_t & first, const block_t & second, block_t & result, const bool overlay) noexcept {
		// Блок R - поразрядная сумма входов
		block_t mixed;
		/**
		 * Складываем входы по разрядам: R = X ⊕ Y
		 */
		for(size_t i = 0; i < WORDS; i++)
			// Складываем слова входов по разрядам
			mixed.words[i] = (first.words[i] ^ second.words[i]);
		// Блок Q - матрица из восьми строк по шестнадцать слов: перестановка P идёт по строкам, затем по столбцам
		block_t shuffled = mixed;
		/**
		 * Перебираем строки матрицы по шестнадцати слов
		 */
		for(size_t row = 0; row < 8; row++){
			// Собираем шестнадцать слов строки блока
			uint64_t * words[16];
			/**
			 * Перебираем слова строки
			 */
			for(size_t i = 0; i < 16; i++)
				// Указатель очередного слова строки
				words[i] = &shuffled.words[(row * 16) + i];
			// Переставляем слова строки перестановкой P
			::__nts_permute__(words);
		}
		/**
		 * Перебираем столбцы матрицы по шестнадцати слов: пары слов из каждой строки
		 */
		for(size_t column = 0; column < 8; column++){
			// Собираем шестнадцать слов столбца: по паре из каждой строки блока
			uint64_t * words[16];
			/**
			 * Перебираем строки матрицы: собираем пары слов
			 */
			for(size_t row = 0; row < 8; row++){
				// Первое слово пары
				words[2 * row] = &shuffled.words[(row * 16) + (2 * column)];
				// Второе слово пары
				words[(2 * row) + 1] = &shuffled.words[(row * 16) + (2 * column) + 1];
			}
			// Переставляем слова столбца перестановкой P
			::__nts_permute__(words);
		}
		/**
		 * Складываем итог Z с R и, при наложении, с прежним итогом
		 */
		for(size_t i = 0; i < WORDS; i++)
			// Складываем слова итога по разрядам
			result.words[i] = ((overlay ? result.words[i] : 0) ^ shuffled.words[i] ^ mixed.words[i]);
		// Стираем слова блока R
		wipe(mixed.words, sizeof(mixed.words));
		// Стираем слова блока Q
		wipe(shuffled.words, sizeof(shuffled.words));
	}
	/**
	 * @brief Функция чтения 64-разрядного слова из байтов от младшего
	 *
	 * @param data восемь байтов от младшего
	 * @return     слово, собранное из байтов
	 *
	 */
	static __NTS_INLINE__ uint64_t __nts_octet__(const uint8_t * data) noexcept {
		// Накопитель слова из восьми байтов
		uint64_t result = 0;
		/**
		 * Складываем байты слова от младшего
		 */
		for(size_t i = 0; i < 8; i++)
			// Ставим байт в его разряды слова
			result |= (static_cast <uint64_t> (data[i]) << (8 * i));
		// Выводим собранное слово
		return result;
	}
	/**
	 * @brief Функция перевода блока в байты от младшего
	 *
	 * @param block записываемый блок
	 * @param out   1024 байта выхода от младшего
	 *
	 */
	static __NTS_INLINE__ void __nts_store__(const block_t & block, uint8_t * out) noexcept {
		/**
		 * Перебираем слова блока
		 */
		for(size_t i = 0; i < WORDS; i++)
			/**
			 * Перебираем байты слова
			 */
			for(size_t j = 0; j < 8; j++)
				// Записываем очередной байт слова от младшего
				out[(i * 8) + j] = static_cast <uint8_t> (block.words[i] >> (8 * j));
	}
	/**
	 * @brief Функция перевода байтов в блок
	 *
	 * @param data  1024 байта входа от младшего
	 * @param block блок, собранный из байтов
	 *
	 */
	static __NTS_INLINE__ void __nts_load__(const uint8_t * data, block_t & block) noexcept {
		/**
		 * Перебираем слова блока
		 */
		for(size_t i = 0; i < WORDS; i++)
			// Собираем слово из восьми байтов
			block.words[i] = ::__nts_octet__(data + (i * 8));
	}
	/**
	 * @brief Функция записи байтов в base64 без дополнения
	 *
	 * @param data   кодируемые байты
	 * @param result строка, к которой дописываются знаки base64
	 *
	 */
	static __NTS_INLINE__ void __nts_enbase__(const vector <uint8_t> & data, string & result) {
		// Знаки кода во временной строке: кодек очищает место, а строка PHC собирается дописыванием
		string encoded;
		// Кодируем кодеком с пробросом нехватки памяти вызывающему
		codec::rawEncode(view_t(data.data(), data.size()), encoded, false, codec::alphabet_t::STANDARD);
		// Дописываем знаки к собираемой строке
		result += encoded;
	}
	/**
	 * @brief Функция разбора base64 без дополнения
	 *
	 * @param text   строка знаков base64
	 * @param result разобранные байты
	 * @return       истина, когда строка целиком разобрана
	 *
	 */
	static __NTS_INLINE__ bool __nts_debase__(const string & text, vector <uint8_t> & result) {
		// Выводим итог разбора кодеком с пробросом нехватки памяти вызывающему
		return codec::rawDecode(view_t(reinterpret_cast <const uint8_t *> (text.data()), text.size()), result, codec::alphabet_t::STANDARD, false, false);
	}
	/**
	 * @brief Функция разбора десятичного числа без знака
	 *
	 * @param text   строка десятичных знаков
	 * @param result разобранное число
	 * @return       истина, когда строка - число до 32 разрядов
	 *
	 */
	static __NTS_INLINE__ bool __nts_decimal__(const string & text, uint32_t & result) noexcept {
		// Если строка пуста, длиннее десяти знаков либо ведущий нуль у ненулевого
		if(text.empty() || (text.size() > 10) || ((text.size() > 1) && (text[0] == '0')))
			// Отвергаем строку
			return false;
		// Накопитель числа из знаков строки
		uint64_t value = 0;
		/**
		 * Перебираем знаки строки
		 */
		for(size_t i = 0; i < text.size(); i++){
			// Если знак не десятичный
			if((text[i] < '0') || (text[i] > '9'))
				// Отвергаем строку
				return false;
			// Наращиваем число на следующий знак
			value = ((value * 10) + static_cast <uint64_t> (text[i] - '0'));
		}
		// Если число не вмещается в 32 разряда
		if(value > 0xFFFFFFFFULL)
			// Отвергаем число свыше 32 разрядов
			return false;
		// Переносим итог в 32 разряда результата
		result = static_cast <uint32_t> (value);
		// Сообщаем об успешном разборе числа
		return true;
	}
};

/**
 * @brief Функция вывода ключа из пароля Argon2
 *
 * @param params     параметры: разновидность, память, проходы, дорожки
 * @param password   пароль (P)
 * @param salt       соль (S), не короче восьми байтов
 * @param secret     тайное значение (K) либо пустой вид
 * @param associated связанные данные (X) либо пустой вид
 * @param result     место, в которое помещается метка (T)
 * @param size       длина метки в байтах, не меньше четырёх
 * @return           признак того, что метка выведена
 *
 */
bool nts::digest::argon2(const argon_params_t & params, const view_t & password, const view_t & salt, const view_t & secret, const view_t & associated, uint8_t * result, const size_t size) noexcept {
	// Раздел 3.1: длины метки, пароля, соли, тайны и связанных данных кодируются 32 разрядами
	if((size > 0xFFFFFFFFU) || (password.size > 0xFFFFFFFFU) ||
	   (salt.size > 0xFFFFFFFFU) || (secret.size > 0xFFFFFFFFU) || (associated.size > 0xFFFFFFFFU))
		// Отвергаем вызов: какая-то длина не влезает в LE32
		return false;
	// Раздел 3.1: пределы параметров
	if((result == nullptr) || (size < 4) || (params.lanes == 0) || (params.lanes > 0xFFFFFF) ||
	   (params.passes == 0) || (params.memory < (8 * params.lanes)) || (salt.size < 8) ||
	   ((salt.size > 0) && (salt.data == nullptr)) || ((password.size > 0) && (password.data == nullptr)))
		// Отвергаем нулевое место, короткую метку или соль
		return false;
	// Разновидность как параметр y
	const uint32_t kind = static_cast <uint32_t> (params.type);
	// Если разновидность неизвестна
	if(kind > 2)
		// Отвергаем неизвестную разновидность
		return false;
	// Количество блоков: округление вниз до кратного 4·p
	const size_t blocks = (static_cast <size_t> (params.memory) / (4 * params.lanes)) * (4 * params.lanes);
	// Длина дорожки
	const size_t lane = (blocks / params.lanes);
	// Длина среза
	const size_t segment = (lane / SLICES);
	// H0 по разделу 3.2
	uint8_t h0[digest::BLAKE2B_LENGTH];
	{
		// Контекст нулевого хеша H0 (встроенный BLAKE2b, инлайн)
		b2ctx_t ctx;
		// Заводим контекст на 64 байта
		::__nts_b2init__(ctx, digest::BLAKE2B_LENGTH);
		// 24 байта шести чисел от младшего
		uint8_t numbers[24];
		// Число дорожек p
		::__nts_quartet__(params.lanes, numbers);
		// Длина метки T
		::__nts_quartet__(static_cast <uint32_t> (size), numbers + 4);
		// Количество блоков памяти m
		::__nts_quartet__(params.memory, numbers + 8);
		// Число проходов t
		::__nts_quartet__(params.passes, numbers + 12);
		// Издание v
		::__nts_quartet__(ARGON2_VERSION, numbers + 16);
		// Разновидность y
		::__nts_quartet__(kind, numbers + 20);
		// Подаём числа
		::__nts_b2update__(ctx, numbers, sizeof(numbers));
		// Подаём пароль
		::__nts_b2feed__(ctx, password);
		// Подаём соль
		::__nts_b2feed__(ctx, salt);
		// Подаём тайну
		::__nts_b2feed__(ctx, secret);
		// Подаём связанные данные
		::__nts_b2feed__(ctx, associated);
		// Снимаем H0
		::__nts_b2finish__(ctx, h0);
	}
	// Матрица блоков: память занимается на время вызова
	unique_ptr <block_t []> matrix = nullptr;
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Занимаем память под матрицу блоков
		matrix = unique_ptr <block_t []> (new block_t[blocks]);
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const bad_alloc &) {
		// Стираем нулевой хеш H0
		wipe(h0, sizeof(h0));
		// Отвергаем вызов: матрице не хватило памяти
		return false;
	}
	// Признак успешного завершения без отказов
	bool ok = true;
	// Байты рабочего блока для обмена с матрицей
	uint8_t bytes[BLOCK];
	/**
	 * Заполняем первые два столбца каждой дорожки: B[i][j] = H'(H0 ‖ LE32(j) ‖ LE32(i))
	 */
	for(uint32_t i = 0; (i < params.lanes) && ok; i++){
		/**
		 * Перебираем первые два столбца дорожки
		 */
		for(uint32_t j = 0; (j < 2) && ok; j++){
			// Вход: H0 и два числа
			uint8_t input[digest::BLAKE2B_LENGTH + 8];
			// Копируем нулевой хеш во вход
			::memcpy(input, h0, sizeof(h0));
			// Номер столбца j от младшего байта
			::__nts_quartet__(j, input + sizeof(h0));
			// Номер дорожки i от младшего байта
			::__nts_quartet__(i, input + sizeof(h0) + 4);
			// Выводим начальный блок хешем H'
			ok = ::__nts_stretch__(view_t(input, sizeof(input)), bytes, BLOCK);
			// Затираем вход: он несёт H0
			wipe(input, sizeof(input));
			// При успешном выводе начального блока
			if(ok)
				// Переносим блок в матрицу дорожки
				::__nts_load__(bytes, matrix[(static_cast <size_t> (i) * lane) + j]);
		}
	}
	/**
	 * Проходим проходы, срезы и дорожки
	 */
	for(uint32_t pass = 0; (pass < params.passes) && ok; pass++){
		/**
		 * Перебираем срезы прохода
		 */
		for(size_t slice = 0; slice < SLICES; slice++){
			/**
			 * Перебираем дорожки
			 */
			for(uint32_t track = 0; track < params.lanes; track++){
				// Признак независимой от данных адресации на этом срезе
				const bool independent = ((kind == 1) || ((kind == 2) && (pass == 0) && (slice < 2)));
				// Блок адресов, блок входа и нулевой блок
				block_t addresses, input, zero;
				// Если адресация независима: заводим Z
				if(independent){
					// Зануляем входной и нулевой блоки адресации
					::memset(input.words, 0, sizeof(input.words));
					::memset(zero.words, 0, sizeof(zero.words));
					// Номер прохода
					input.words[0] = pass;
					// Номер дорожки
					input.words[1] = track;
					// Номер среза
					input.words[2] = slice;
					// Количество блоков памяти
					input.words[3] = blocks;
					// Число проходов
					input.words[4] = params.passes;
					// Разновидность Аргона y
					input.words[5] = kind;
				}
				// Первый столбец среза: в первом срезе первого прохода два блока уже есть
				const size_t first = (((pass == 0) && (slice == 0)) ? 2 : 0);
				/**
				 * Перебираем блоки среза
				 */
				for(size_t index = first; index < segment; index++){
					// Столбец в дорожке
					const size_t column = ((slice * segment) + index);
					// Предыдущий столбец по кольцу
					const size_t previous = ((column == 0) ? (lane - 1) : (column - 1));
					// Числа выбора опорного блока J1 и J2
					uint64_t address1 = 0, address2 = 0;
					// Если адресация независима
					if(independent){
						// Новый блок адресов в начале среза и каждые 128 блоков
						if((index == first) || ((index % WORDS) == 0)){
							// Наращиваем счётчик блоков адресов
							input.words[6]++;
							// G(0, G(0, Z))
							block_t middle;
							// Первое сжатие: нулевой блок со счётчиком
							::__nts_compress__(zero, input, middle, false);
							// Второе сжатие: нулевой блок со средним
							::__nts_compress__(zero, middle, addresses, false);
						}
						// Младшие разряды слова адресов — первое число J1
						address1 = (addresses.words[index % WORDS] & 0xFFFFFFFFULL);
						// Старшие разряды слова адресов — второе число J2
						address2 = (addresses.words[index % WORDS] >> 32);
					// Иначе из предыдущего блока
					} else {
						// Слово предыдущего блока
						const uint64_t word = matrix[(static_cast <size_t> (track) * lane) + previous].words[0];
						// Младшие разряды слова — первое число J1
						address1 = (word & 0xFFFFFFFFULL);
						// Старшие разряды слова — второе число J2
						address2 = (word >> 32);
					}
					/**
					 * Опорная дорожка: остаток J2 по числу дорожек за постоянное время, иначе
					 * задержка деления на e2k зависит от пароля; одна дорожка даёт нуль без деления
					 */
					size_t reference = ((params.lanes == 1) ? 0 : static_cast <size_t> (::__nts_remain__(static_cast <uint32_t> (address2), params.lanes)));
					// В первом срезе первого прохода - своя дорожка
					if((pass == 0) && (slice == 0))
						// Своя дорожка: чужие ещё не начаты
						reference = track;
					// Размер опорной области по разделу 3.4.1.2
					size_t area = 0;
					// Признак своей дорожки
					const bool same = (reference == track);
					// Первый срез первого прохода: опорная область публична, всё до текущего блока
					if((pass == 0) && (slice == 0))
						// Своя дорожка первого среза: всё до текущего блока
						area = (index - 1);
					// Иначе опорная область зависит от тайного признака своей дорожки
					else {
						// База отсчёта: пройденные срезы первого прохода либо проход без текущего среза
						const size_t base = ((pass == 0) ? (slice * segment) : (lane - segment));
						// Своя дорожка: база и текущий срез до текущего блока
						const size_t areaSame = (base + index - 1);
						// Чужая дорожка: база без текущего среза, на нулевом блоке шаг назад
						const size_t areaOther = (base + ((index == 0) ? static_cast <size_t> (-1) : 0));
						// Маска выбора своей дорожки по тайному признаку
						const size_t sameMask = (static_cast <size_t> (0) - static_cast <size_t> (same));
						// Выбираем опорную область без ветвления по тайному признаку
						area = ((areaSame & sameMask) | (areaOther & ~sameMask));
					}
					// Начало отсчёта опорной области
					size_t start = 0;
					// square = J1² / 2³², share = area·square / 2³², backset = area − 1 − share
					const uint64_t square = ((address1 * address1) >> 32);
					// Доля площади опорной области
					const uint64_t share = ((static_cast <uint64_t> (area) * square) >> 32);
					// Смещение от конца области
					const size_t backset = (area - 1 - static_cast <size_t> (share));
					// После первого прохода отсчёт идёт от начала следующего среза
					if((pass != 0) && (slice != (SLICES - 1)))
						// Сдвигаем начало отсчёта на следующий срез
						start = ((slice + 1) * segment);
					/**
					 * Опорный столбец: start + backset заведомо меньше двух длин дорожки,
					 * поэтому остаток по длине дорожки - один вычитаемый переход без деления
					 */
					size_t position = (start + backset);
					// Маска вычитания длины дорожки, когда сумма достигла её
					const size_t laneMask = (static_cast <size_t> (0) - static_cast <size_t> (position >= lane));
					// Вычитаем длину дорожки без ветвления по тайному смещению
					position -= (lane & laneMask);
					// Опорный блок
					const block_t & ref = matrix[(reference * lane) + position];
					// Предыдущий блок
					const block_t & prev = matrix[(static_cast <size_t> (track) * lane) + previous];
					// Новый блок: с наложением после первого прохода
					::__nts_compress__(prev, ref, matrix[(static_cast <size_t> (track) * lane) + column], (pass > 0));
				}
				// Стираем блок адресов
				wipe(addresses.words, sizeof(addresses.words));
				// Стираем вход блока адресов
				wipe(input.words, sizeof(input.words));
			}
		}
	}
	// Если матрица заполнена без отказов
	if(ok){
		// C: сложение последних столбцов дорожек
		block_t final_;
		// Зануляем блок итога C
		::memset(final_.words, 0, sizeof(final_.words));
		/**
		 * Перебираем дорожки
		 */
		for(uint32_t track = 0; track < params.lanes; track++)
			/**
			 * Перебираем слова блока
			 */
			for(size_t i = 0; i < WORDS; i++)
				// Складываем последний блок дорожки
				final_.words[i] ^= matrix[(static_cast <size_t> (track) * lane) + (lane - 1)].words[i];
		// Байты C
		::__nts_store__(final_, bytes);
		// Метка: H'(C)
		ok = ::__nts_stretch__(view_t(bytes, BLOCK), result, size);
		// Стираем блок C итога
		wipe(final_.words, sizeof(final_.words));
	}
	// Стираем блоки матрицы памяти
	wipe(matrix.get(), blocks * sizeof(block_t));
	// Стираем байты рабочего блока
	wipe(bytes, sizeof(bytes));
	// Стираем нулевой хеш H0
	wipe(h0, sizeof(h0));
	// Сообщаем признак выработки метки
	return ok;
}
/**
 * @brief Функция разбора строки PHC
 *
 * @param text   строка PHC
 * @param result запись, заполняемая параметрами, солью и выходом
 * @return       признак того, что строка разобрана
 *
 */
bool nts::digest::phc(const string & text, argon_record_t & result) noexcept {
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Поля строки, разделённые знаком «$»; первое пусто
		vector <string> fields;
		// Место начала поля
		size_t start = 0;
		/**
		 * Разрезаем строку по знакам «$»
		 */
		for(size_t i = 0; i <= text.size(); i++){
			// Если конец строки либо знак «$»
			if((i == text.size()) || (text[i] == '$')){
				// Отрезаем очередное поле строки
				fields.push_back(text.substr(start, i - start));
				// Продвигаем начало следующего поля
				start = (i + 1);
			}
		}
		// Строка: «», вариант, издание, параметры, соль[, выход]
		if((fields.size() < 5) || (fields.size() > 6) || !fields[0].empty())
			// Отвергаем строку
			return false;
		// Если обнаружен вариант Аргона 2d
		if(fields[1] == "argon2d")
			// Запоминаем разновидность 2d
			result.params.type = argon_t::ARGON2D;
		// Если обнаружен вариант Аргона 2i
		else if(fields[1] == "argon2i")
			// Запоминаем разновидность 2i
			result.params.type = argon_t::ARGON2I;
		// Если обнаружен вариант Аргона 2id
		else if(fields[1] == "argon2id")
			// Запоминаем разновидность 2id
			result.params.type = argon_t::ARGON2ID;
		// Если вариант Аргона не обнаружен
		else return false;
		// Издание: лишь v=19
		if(fields[2] != "v=19")
			// Отвергаем строку
			return false;
		// Параметры строго m,t,p
		const string & parameters = fields[3];
		// Места параметров проходов и дорожек
		const size_t first = parameters.find(",t="), second = parameters.find(",p=");
		// Если порядок параметров иной либо есть лишние
		if((parameters.compare(0, 2, "m=") != 0) || (first == string::npos) || (second == string::npos) || (second < first) || (parameters.find(',', second + 1) != string::npos))
			// Отвергаем строку
			return false;
		// Если параметры не разобраны
		if(!::__nts_decimal__(parameters.substr(2, first - 2), result.params.memory) ||
		   !::__nts_decimal__(parameters.substr(first + 3, second - first - 3), result.params.passes) ||
		   !::__nts_decimal__(parameters.substr(second + 3), result.params.lanes))
			// Отвергаем строку
			return false;
		// Соль: не пуста, base64 и не короче восьми байтов
		if(fields[4].empty() || !::__nts_debase__(fields[4], result.salt) || (result.salt.size() < 8))
			// Отвергаем строку
			return false;
		// Тайное значение и связанные данные строка не несёт
		result.secret.clear();
		// Сбрасываем связанные данные
		result.associated.clear();
		// Стираем прежний выход: ниже он читается заново
		result.tag.clear();
		// Если выход присутствует
		if(fields.size() == 6){
			// Если выход пуст, не разбирается base64 либо короче четырёх байтов
			if(fields[5].empty() || !::__nts_debase__(fields[5], result.tag) || (result.tag.size() < 4))
				// Отвергаем строку
				return false;
		}
		// Пределы параметров
		return ((result.params.lanes > 0) && (result.params.passes > 0) && (result.params.memory >= (8 * result.params.lanes)));
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const bad_alloc &) {
		// Отвергаем строку
		return false;
	}
}
/**
 * @brief Функция записи строки PHC
 *
 * @param record запись: соль не короче восьми байтов, выход при наличии не короче четырёх
 * @param result собираемая строка PHC
 * @return       признак того, что строка записана
 *
 */
bool nts::digest::phc(const argon_record_t & record, string & result) noexcept {
	/**
	 * Выполняем перехват ошибок
	 */
	try {
		// Пределы; тайное значение и связанные данные строка не несёт - запись с ними отвергается, а не теряет их молча
		if((record.salt.size() < 8) || (!record.tag.empty() && (record.tag.size() < 4)) ||
		   (record.params.lanes == 0) || (record.params.passes == 0) ||
		   (record.params.memory < (8 * record.params.lanes)) || !record.secret.empty() || !record.associated.empty())
			// Отвергаем запись
			return false;
		// Имя разновидности Аргона
		const char * name = nullptr;
		/**
		 * Выбираем имя разновидности
		 */
		switch(static_cast <uint8_t> (record.params.type)){
			case static_cast <uint8_t> (argon_t::ARGON2D): name = "argon2d"; break;
			case static_cast <uint8_t> (argon_t::ARGON2I): name = "argon2i"; break;
			case static_cast <uint8_t> (argon_t::ARGON2ID): name = "argon2id"; break;
			default: return false;
		}
		// Очищаем строку результата перед сборкой
		result.clear();
		// Собираем вариант, издание и параметры
		result
		.append("$")
		.append(name)
		.append("$v=19$m=")
		.append(::to_string(record.params.memory))
		.append(",t=")
		.append(::to_string(record.params.passes))
		.append(",p=")
		.append(::to_string(record.params.lanes))
		.append("$");
		// Дописываем соль знаками base64
		::__nts_enbase__(record.salt, result);
		// Если выход присутствует
		if(!record.tag.empty()){
			// Отделяем выход знаком «$»
			result.push_back('$');
			// Дописываем выход знаками base64
			::__nts_enbase__(record.tag, result);
		}
		// Сообщаем об успешном кодировании записи
		return true;
	/**
	 * Выполняем перехват ошибок
	 */
	} catch(const bad_alloc &) {
		// Очищаем недособранную строку
		result.clear();
		// Отвергаем запись
		return false;
	}
}

/**
 * @brief Конструктор: Argon2id, 64 МиБ, три прохода, четыре дорожки (второй набор раздела 4 RFC 9106)
 *
 */
nts::digest::Argon::Argon() noexcept :
 type(argon_t::ARGON2ID), memory(65536), passes(3), lanes(4) {}
/**
 * @brief Конструктор класса Argon
 *
 * @param type   разновидность Argon2: 2d, 2i либо 2id
 * @param memory память в кибибайтах
 * @param passes число проходов
 * @param lanes  число дорожек
 *
 */
nts::digest::Argon::Argon(const argon_t type, const uint32_t memory, const uint32_t passes, const uint32_t lanes) noexcept :
 type(type), memory(memory), passes(passes), lanes(lanes) {}
