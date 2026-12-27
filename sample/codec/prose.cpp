/**
 * @file prose.cpp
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
 * @brief Пример работы с кодеком связного текста - запись двоичных данных текстом
 *        в четырёх переключаемых алфавитах, перенос строк и обратный разбор,
 *        строгий отказ на постороннем знаке
 *
 * @details Кодек придаёт данным вид связного текста потоковым rANS по биграммной
 *          модели языка; алфавит выбирается доводом и свободно переключается
 *          под любые условия. Шифрование и сжатие потребитель делает заранее сам,
 *          модуль лишь кодирует и разбирает запись.
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные модули
 */
#include <iostream>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "codec/prose.hpp"

/**
 * Используем стандартное пространство имён
 */
using namespace std;

/**
 * Подписываемся на пространство имён библиотеки
 */
using namespace nts;

/**
 * @brief Функция точки входа образца
 *
 * @param argc число доводов
 * @param argv доводы
 * @return     код завершения: нуль при успехе
 *
 */
int32_t main(int argc, char * argv[]) noexcept {
	// Не используем параметры приложения
	(void) argc;
	// Не используем параметры приложения
	(void) argv;
	// Кодируемые данные образца: вектор длины 16
	const uint8_t data[] = {0x0b, 0x30, 0x55, 0x7a, 0x9f, 0xc4, 0xe9, 0x0e, 0x33, 0x58, 0x7d, 0xa2, 0xc7, 0xec, 0x11, 0x36};
	// Исходные данные набором для сличения
	const vector <uint8_t> origin(data, data + sizeof(data));
	// Перечень алфавитов с их именами для печати
	const pair <codec::prose::alphabet_t, const char *> alphabets[] = {
		{codec::prose::alphabet_t::CYRILLIC, "Cyrillic"},
		{codec::prose::alphabet_t::LATIN, "Latin"},
		{codec::prose::alphabet_t::KANA, "Kana"},
		{codec::prose::alphabet_t::ARABIC, "Arabic"}
	};
	/**
	 * Перебираем алфавиты: одни и те же данные записываются каждым по-своему
	 */
	for(const auto & item : alphabets){
		// Заводим связный текст
		string text = "";
		// Алфавит текущей записи
		const codec::prose::alphabet_t alphabet = item.first;
		// Кодируем данные выбранным алфавитом
		if(!codec::prose::encode(view_t(data, sizeof(data)), text, alphabet)){
			// Сообщаем об отказе кодирования
			cout << "Encoding failed" << endl;
			// Выходим с отказом
			return EXIT_FAILURE;
		}
		// Печатаем имя алфавита и запись
		cout << item.second << ": " << text << endl;
		// Запись с переносом строк
		string wrapped;
		// Переносим запись по строкам шириной 24 знака
		if(!codec::prose::wrap(text, wrapped, 24, alphabet)){
			// Сообщаем об отказе переноса
			cout << "Wrapping failed" << endl;
			// Выходим с отказом
			return EXIT_FAILURE;
		}
		// Заводим текст безы переносов
		string plain = "";
		// Снимаем переносы строк тем же алфавитом
		if(!codec::prose::unwrap(view_t(reinterpret_cast <const uint8_t *> (wrapped.data()), wrapped.size()), plain, alphabet)){
			// Сообщаем об отказе снятия переносов
			cout << "Unwrapping failed" << endl;
			// Выходим с отказом
			return EXIT_FAILURE;
		}
		// Разобранные байты
		vector <uint8_t> bytes;
		// Разбираем снятую запись тем же алфавитом
		if(!codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (plain.data()), plain.size()), bytes, alphabet)){
			// Сообщаем об отказе разбора
			cout << "Decoding failed" << endl;
			// Выходим с отказом
			return EXIT_FAILURE;
		}
		// Сличаем разобранные байты с исходными
		if(bytes != origin){
			// Сообщаем о расхождении круга
			cout << "Round trip mismatch" << endl;
			// Выходим с отказом
			return EXIT_FAILURE;
		}
	}
	// Печатаем успех круга по всем алфавитам
	cout << "Round trip OK in all alphabets: " << origin.size() << " bytes" << endl;
	// Заводим кириллицу для показа строгого отказа
	string text = "";
	// Кодируем данные кириллицей
	if(!codec::prose::encode(view_t(data, sizeof(data)), text)){
		// Сообщаем об отказе кодирования
		cout << "Encoding failed" << endl;
		// Выходим с отказом
		return EXIT_FAILURE;
	}
	// Разобранные байты
	vector <uint8_t> bytes;
	// Запись с посторонним знаком
	const string foreign = (text + "X");
	// Отказ разбора постороннего знака
	if(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (foreign.data()), foreign.size()), bytes)){
		// Сообщаем о неверном принятии записи
		cout << "Foreign sign accepted" << endl;
		// Выходим с отказом
		return EXIT_FAILURE;
	}
	// Печатаем отказ постороннего знака
	cout << "Foreign sign rejected" << endl;
	// Отказ разбора записи чужим алфавитом: латиница не читает кириллицу
	if(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (text.data()), text.size()), bytes, codec::prose::alphabet_t::LATIN)){
		// Сообщаем о неверном принятии записи чужим алфавитом
		cout << "Wrong alphabet accepted" << endl;
		// Выходим с отказом
		return EXIT_FAILURE;
	}
	// Печатаем отказ чужого алфавита
	cout << "Wrong alphabet rejected" << endl;
	// Выходим с успехом
	return EXIT_SUCCESS;
}
