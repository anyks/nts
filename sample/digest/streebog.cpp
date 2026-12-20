/**
 * @file streebog.cpp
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
 * @brief Пример работы с хешем «Стрибог» — хеширование потоком и разом, обе длины хеша,
 *        обе записи итога, имитовставка и выработка производного ключа
 *
 * @details Хеш кладётся в основание всего остального: на нём стоят и имитовставка, и
 *          порождающая функция протокола, и выработка производных ключей. Оттого и
 *          показан он здесь целиком, вместе со всем, что из него растёт
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные модули
 */
#include <cstring>
#include <iomanip>
#include <iostream>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "digest/kdf.hpp"
#include "digest/hmac.hpp"
#include "digest/streebog.hpp"

/**
 * Используем стандартное пространство имён
 */
using namespace std;

/**
 * Подписываемся на пространство имён библиотеки
 */
using namespace nts;

/**
 * @brief Пространство имён образца
 *
 */
namespace {
	/**
	 * @brief Функция вывода области байтов шестнадцатеричной записью
	 *
	 * @param title заголовок выводимой области байтов
	 * @param data  выводимая область байтов
	 * @param size  размер выводимой области байтов
	 *
	 */
	void __nts_print__(const char * title, const uint8_t * data, const size_t size) noexcept {
		// Выводим заголовок области байтов
		cout << title << ": ";
		/**
		 * Перебираем байтов выводимой области
		 */
		for(size_t i = 0; i < size; i++)
			// Выводим очередной байт шестнадцатеричной записью
			cout << hex << setw(2) << setfill('0') << static_cast <uint32_t> (data[i]);
		// Переводим строки за областью байтов
		cout << dec << endl;
	}
	/**
	 * @brief Функция получения просмотра строки знаков
	 *
	 * @param text строка знаков, на которую заводится просмотр
	 * @return     просмотр области байтов строки знаков
	 *
	 */
	view_t __nts_text__(const char * text) noexcept {
		// Выводим просмотр области байтов строки знаков
		return view_t(reinterpret_cast <const uint8_t *> (text), ::strlen(text));
	}
};

/**
 * @brief Функция запуска приложения
 *
 * @param argc длина массива параметров
 * @param argv массив параметров
 * @return     код выхода из приложения
 *
 */
int main(int argc, char * argv[]) noexcept {
	// Не используем параметры приложения
	(void) argc;
	// Не используем параметры приложения
	(void) argv;
	// Хешируемое сообщение образца
	const char * message = "The message to be hashed";
	// Место, в которое помещается хеш длиной 256 разрядов
	uint8_t result[64];
	/**
	 * Хешируем сообщения разом
	 *
	 * @note Умолчанием берётся запись строкой байтов - та, которой хеш идёт в
	 *       протоколах. Записи вектором, какой хеш печатает сам стандарт, просят
	 *       отдельно: она нужна там, где хеш толкуется числом
	 *
	 */
	if(!digest::streebog(digest::type_t::SHORT, ::__nts_text__(message), result, 32)){
		// Выводим сообщение об отказе хеширования
		cout << "Failed to hash the message" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим хеш сообщения длиной 256 разрядов
	::__nts_print__("Hash 256 as byte string", result, 32);
	// Хешируем сообщения записью вектором
	digest::streebog(digest::type_t::SHORT, ::__nts_text__(message), result, 32, digest::order_t::VECTOR);
	// Выводим хеш сообщения записью вектором
	::__nts_print__("Hash 256 as vector    ", result, 32);
	// Хешируем сообщения хешем длиной 512 разрядов
	digest::streebog(digest::type_t::LONG, ::__nts_text__(message), result, 64);
	// Выводим хеш сообщения длиной 512 разрядов
	::__nts_print__("Hash 512 as byte string", result, 64);
	// Объект хеширования сообщения потоком
	digest::streebog_t hash(digest::type_t::SHORT);
	/**
	 * Перебираем знаков хешируемого сообщения
	 *
	 * @note Сообщение подаётся по одному знаку нарочно: хеш обязан выйти тем же, что
	 *       и у хеширования разом, - разбиение на куски на итог не влияет
	 *
	 */
	for(const char * item = message; *item != '\0'; item++)
		// Подаём очередного знака сообщения
		hash.update(view_t(reinterpret_cast <const uint8_t *> (item), 1));
	// Завершаем хеширования сообщения
	hash.finish(result, 32);
	// Выводим хеш сообщения, захешированного потоком
	::__nts_print__("Hash 256 streaming    ", result, 32);
	// Ключ выработки имитовставки образца
	const char * secret = "the MAC derivation key";
	// Вырабатываем имитовставки сообщения
	if(!digest::hmac(digest::type_t::SHORT, ::__nts_text__(secret), ::__nts_text__(message), result, 32)){
		// Выводим сообщение об отказе выработки имитовставки
		cout << "Failed to produce the MAC" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим имитовставку сообщения
	::__nts_print__("HMAC MAC             ", result, 32);
	/**
	 * Вырабатываем производного ключа
	 *
	 * @note Метка назначения входит в выработку наравне с ключом: тот же ключ с иной
	 *       меткой даёт иной производный ключ, и связать их между собою нельзя
	 *
	 */
	if(!digest::kdf(::__nts_text__(secret), ::__nts_text__("destination tag"), ::__nts_text__("seed"), result)){
		// Выводим сообщение об отказе выработки производного ключа
		cout << "Failed to derive the key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим выработанный производный ключ
	::__nts_print__("Derived key          ", result, digest::KDF_KEY);
	// Место, в которое помещается порождённая последовательность
	uint8_t sequence[80];
	/**
	 * Вырабатываем порождающей последовательности протокола
	 *
	 * @note Длина последовательности ничем не ограничена: она набирается частями
	 *       длиной в хеш, пока не наберётся требуемого
	 *
	 */
	if(!digest::prf(digest::type_t::SHORT, ::__nts_text__(secret), ::__nts_text__("tag"), ::__nts_text__("seed"), sequence, sizeof(sequence))){
		// Выводим сообщение об отказе выработки последовательности
		cout << "Failed to produce the sequence" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим порождённую последовательность длиной в восемьдесят байтов
	::__nts_print__("Sequence             ", sequence, sizeof(sequence));
	// Выходим из приложения с признаком успеха
	return EXIT_SUCCESS;
}
