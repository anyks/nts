/**
 * @file prose.hpp
 * @date 2026-12-04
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
 * @brief Заголовочный файл модуля кодирования двоичных данных связным текстом
 *
 * \~english
 * @brief Header file of the module encoding binary data as coherent text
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
#include <vector>
#include <string>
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
	 * @brief Пространство имён кодеков записей
	 *
	 * \~english
	 * @brief Namespace of the record codecs
	 *
	 * \~
	 */
	namespace codec {
		/**
		 * \~russian
		 * @brief Пространство имён кодирования двоичных данных связным текстом
		 *
		 * @details Запись выглядит как обычный связный текст одного из четырёх
		 *          алфавитов: кириллица, латиница, японская кана либо арабский.
		 *          Знаки набираются биграммной моделью языка с естественными
		 *          частотами, а не равномерным основанием. Двоичные данные
		 *          обращаются потоковым rANS-кодером: состояние читает байты входа
		 *          и порождает знаки модели, остаток состояния уходит хвостом
		 *          фиксированной длины в основании алфавита. Обратный проход
		 *          собирает байты в байт. Алфавит выбирается доводом и свободно
		 *          переключается под любые условия. Запись не шифрует и не сжимает
		 *          данные: перед кодированием их надлежит отбелить (гаммирование,
		 *          шифр либо сжатие), иначе монотонные области входа выдают себя
		 *          повторами знаков.
		 *
		 * \~english
		 * @brief Namespace of encoding binary data as coherent text
		 *
		 * @details The record looks like ordinary coherent text in one of four
		 *          alphabets: Cyrillic, Latin, Japanese kana or Arabic. The signs
		 *          are drawn by a bigram language model with natural frequencies
		 *          rather than a uniform base. The binary data is turned by a
		 *          streaming rANS coder: the state reads the input bytes and emits
		 *          the model signs, the residue of the state leaves as a tail of a
		 *          fixed length in the base of the alphabet. The reverse pass
		 *          gathers the bytes byte for byte. The alphabet is chosen by an
		 *          argument and switches freely for any conditions. The record
		 *          neither encrypts nor compresses the data: before encoding they
		 *          ought to be whitened (gamming, cipher or compression), otherwise
		 *          the monotone regions of the input betray themselves by repeats
		 *          of signs.
		 *
		 * \~
		 */
		namespace prose {
			/**
			 * \~russian
			 * @brief Перечень алфавитов записи
			 *
			 * @details Алфавит выбирается доводом кодирования и разбора и должен
			 *          совпадать при прямом и обратном проходе. Кириллица принята
			 *          по умолчанию.
			 *
			 * \~english
			 * @brief Enumeration of the record alphabets
			 *
			 * @details The alphabet is chosen by the encoding and parsing argument
			 *          and must match on the forward and the reverse pass. Cyrillic
			 *          is taken by default.
			 *
			 * \~
			 */
			enum class alphabet_t : uint8_t {
				// Кириллица: русский текст
				CYRILLIC = 0x00,
				// Латиница: английский текст
				LATIN = 0x01,
				// Японская кана: хирагана и катакана, без пробелов
				KANA = 0x02,
				// Арабский: арабская вязь
				ARABIC = 0x03
			};
			/**
			 * \~russian
			 * @brief Функция кодирования двоичных данных связным текстом
			 *
			 * @details Данные обращаются потоковым rANS-кодером по биграммной модели
			 *          выбранного алфавита: запись набирается знаками с естественными
			 *          частотами. В алфавитах с пробелом двойные пробелы и пробел в
			 *          начале запрещены моделью. Длина данных уходит заголовком
			 *          потока, остаток состояния - хвостом фиксированной длины в
			 *          основании алфавита. Кодирование не шифрует данные: их надлежит
			 *          отбелить заранее.
			 *
			 * @param data     кодируемые данные
			 * @param result   строка, в которую помещается запись
			 * @param alphabet алфавит записи
			 * @return         признак успешности кодирования
			 *
			 * \~english
			 * @brief Function of encoding binary data as coherent text
			 *
			 * @details The data is turned by a streaming rANS coder over the bigram
			 *          model of the chosen alphabet: the record is drawn with signs
			 *          of natural frequencies. In the spaced alphabets the double
			 *          spaces and the leading space are forbidden by the model. The
			 *          length of the data leaves as the stream header, the residue of
			 *          the state - as a tail of a fixed length in the base of the
			 *          alphabet. The encoding does not encrypt the data: they ought
			 *          to be whitened beforehand.
			 *
			 * @param data     the data being encoded
			 * @param result   the string the record is put into
			 * @param alphabet the alphabet of the record
			 * @return         the success flag of the encoding
			 *
			 * \~
			 */
			__NTS_SHARED_EXPORT__ bool encode(const view_t & data, string & result, const alphabet_t alphabet = alphabet_t::CYRILLIC) noexcept;
			/**
			 * \~russian
			 * @brief Функция разбора записи связного текста
			 *
			 * @details Разбор строгий: посторонний знак, знак вне алфавита модели,
			 *          запрещённый моделью переход, хвост вне диапазона и ненулевое
			 *          заполнение потока отвергаются. Пробельные знаки записи не
			 *          пропускаются: переносы строк снимает функция unwrap. Алфавит
			 *          разбора обязан совпадать с алфавитом кодирования.
			 *
			 * @param text     разбираемая запись
			 * @param result   место, в которое помещаются разобранные байты
			 * @param alphabet алфавит записи
			 * @return         признак успешности разбора
			 *
			 * \~english
			 * @brief Function of parsing of the coherent text record
			 *
			 * @details The parsing is strict: a foreign sign, a sign outside the model
			 *          alphabet, a transition forbidden by the model, a tail out of the
			 *          range and a non-zero padding of the stream are rejected. The
			 *          whitespace signs of the record are not skipped: the line breaks
			 *          are removed by the unwrap function. The parsing alphabet must
			 *          match the encoding alphabet.
			 *
			 * @param text     the record being parsed
			 * @param result   the place the parsed bytes are put into
			 * @param alphabet the alphabet of the record
			 * @return         the success flag of the parsing
			 *
			 * \~
			 */
			__NTS_SHARED_EXPORT__ bool decode(const view_t & text, vector <uint8_t> & result, const alphabet_t alphabet = alphabet_t::CYRILLIC) noexcept;
			/**
			 * \~russian
			 * @brief Функция переноса записи по строкам
			 *
			 * @details В алфавитах с пробелом всякий перенос заменяет ровно один
			 *          пробел, и запись остаётся обратимой: функция unwrap возвращает
			 *          пробелы на место переносов. В алфавите без пробела (кана)
			 *          перенос вставляется по числу знаков и снимается без замены.
			 *          Ширина считается в знаках, а не в байтах.
			 *
			 * @param text     переносимая запись
			 * @param result   строка, в которую помещается запись с переносами
			 * @param width    ширина строки в знаках
			 * @param alphabet алфавит записи
			 * @return         признак успешности переноса
			 *
			 * \~english
			 * @brief Function of wrapping the record into lines
			 *
			 * @details In the spaced alphabets every break replaces exactly one space,
			 *          and the record stays reversible: the unwrap function returns
			 *          the spaces to the place of the breaks. In the alphabet without
			 *          a space (kana) the break is inserted by the count of signs and
			 *          removed without replacement. The width is counted in signs
			 *          rather than bytes.
			 *
			 * @param text     the record being wrapped
			 * @param result   the string the record with the breaks is put into
			 * @param width    the width of the line in signs
			 * @param alphabet the alphabet of the record
			 * @return         the success flag of the wrapping
			 *
			 * \~
			 */
			__NTS_SHARED_EXPORT__ bool wrap(const string & text, string & result, const size_t width = 80, const alphabet_t alphabet = alphabet_t::CYRILLIC) noexcept;
			/**
			 * \~russian
			 * @brief Функция снятия переносов записи
			 *
			 * @details В алфавитах с пробелом всякий знак переноса строки заменяется
			 *          пробелом, в алфавите без пробела - снимается: запись,
			 *          перенесённая функцией wrap, возвращается к исходному виду.
			 *
			 * @param text     запись с переносами
			 * @param result   строка, в которую помещается запись без переносов
			 * @param alphabet алфавит записи
			 * @return         признак успешности снятия переносов
			 *
			 * \~english
			 * @brief Function of removing the breaks of the record
			 *
			 * @details In the spaced alphabets every line break sign is replaced with
			 *          a space, in the alphabet without a space it is removed: the
			 *          record wrapped by the wrap function is returned to its original form.
			 *
			 * @param text     the record with the breaks
			 * @param result   the string the record without the breaks is put into
			 * @param alphabet the alphabet of the record
			 * @return         the success flag of removing the breaks
			 *
			 * \~
			 */
			__NTS_SHARED_EXPORT__ bool unwrap(const view_t & text, string & result, const alphabet_t alphabet = alphabet_t::CYRILLIC) noexcept;
		};
	};
};
