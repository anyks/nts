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
 * @brief Пример работы с имитовставкой UMAC (RFC 4418) — метки целостности сообщений
 *        в 64 и 128 разрядов от одноразового числа
 *
 * @details Имитовставка UMAC стоит на универсальном хешировании поверх ключа, выводимого
 *          блочным шифром AES, и потому заметно скорее HMAC на длинных сообщениях. Метка
 *          зависит от одноразового числа: то же сообщение с иным числом даёт иную метку,
 *          и повторять пару «ключ, число» нельзя. Назначение - метки целостности у SSH
 *          (umac-64@openssh.com, umac-128@openssh.com), не замена HMAC на общий случай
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
#include "digest/umac.hpp"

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
	// Ключ выработки метки целостности образца
	uint8_t key[digest::UMAC_KEY];
	/**
	 * Перебираем байтов ключа выработки метки
	 */
	for(size_t i = 0; i < sizeof(key); i++)
		// Заполняем очередной байт ключа выработки метки
		key[i] = static_cast <uint8_t> (i);
	// Сообщение, целостность которого заверяется меткой
	const char * message = "The message whose integrity is certified by the tag";
	// Одноразовое число выработки метки целостности
	const uint8_t nonce[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
	// Место, в которое помещается метка целостности сообщения
	uint8_t tag[digest::UMAC_128];
	/**
	 * Вырабатываем метки целостности в шестьдесят четыре разряда
	 *
	 * @note Метка зависит от одноразового числа наравне с ключом: то же сообщение
	 *       с иным числом даёт иную метку, а повтор пары «ключ, число» выдаёт ключ
	 *
	 */
	if(!digest::umac(view_t(key, sizeof(key)), view_t(nonce, sizeof(nonce)), ::__nts_text__(message), tag, digest::UMAC_64)){
		// Выводим сообщение об отказе выработки метки
		cout << "Failed to produce the UMAC-64 tag" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим метку целостности сообщения в шестьдесят четыре разряда
	::__nts_print__("UMAC-64 tag ", tag, digest::UMAC_64);
	// Вырабатываем метки целостности в сто двадцать восемь разрядов
	if(!digest::umac(view_t(key, sizeof(key)), view_t(nonce, sizeof(nonce)), ::__nts_text__(message), tag, digest::UMAC_128)){
		// Выводим сообщение об отказе выработки метки
		cout << "Failed to produce the UMAC-128 tag" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим метку целостности сообщения в сто двадцать восемь разрядов
	::__nts_print__("UMAC-128 tag", tag, digest::UMAC_128);
	// Иное одноразовое число выработки метки целостности
	const uint8_t other[8] = {0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10};
	// Вырабатываем метки того же сообщения от иного одноразового числа
	digest::umac(view_t(key, sizeof(key)), view_t(other, sizeof(other)), ::__nts_text__(message), tag, digest::UMAC_64);
	// Выводим метку того же сообщения от иного одноразового числа
	::__nts_print__("Different number    ", tag, digest::UMAC_64);
	// Выходим из приложения с признаком успеха
	return EXIT_SUCCESS;
}
