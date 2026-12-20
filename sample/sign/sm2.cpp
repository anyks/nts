/**
 * @file sm2.cpp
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
 * @brief Пример работы с электронной подписью SM2 по GB/T 32918.2-2016 — установка
 *        ключа подписи, подписание сообщения и проверка подписи на кривой curveSM2
 *
 * @details Подпись SM2 - национальная подпись КНР на эллиптической кривой: в TLS она
 *          входит схемой sm2sig_sm3 по RFC 8998. Подпись вяжется с опознавателем
 *          подписывающего значением Z_A: тот же ключ с иным опознавателем даёт иную
 *          подпись, и опознаватель в TLS велен стандартом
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
#include "sign/sm2.hpp"
#include "curve/parameters.hpp"
#include "entropy/entropy.hpp"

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
	// Эллиптическая кривая curveSM2 по GB/T 32918.5-2017
	curve::curve_t curve;
	// Если параметры кривой curveSM2 установить не удалось
	if(!curve::parameters("1.2.156.10197.1.301", curve)){
		// Выводим сообщение об отказе установки кривой
		cout << "Failed to set the curveSM2 curve" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Объект электронной подписи SM2
	sign::sm2_t sign;
	// Устанавливаем эллиптической кривой подписи
	if(!sign.start(curve)){
		// Выводим сообщение об отказе установки кривой подписи
		cout << "Failed to set the signature curve" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Опознаватель подписывающего образца
	const char * id = "1234567812345678";
	// Ключ подписи образца в тридцать два байта
	uint8_t secret[32];
	// Вырабатываем ключа подписи из источника случайности
	if(!entropy::bytes(secret, sizeof(secret))){
		// Выводим сообщение об отказе выработки ключа
		cout << "Failed to produce the signing key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	/**
	 * Устанавливаем ключа подписи
	 *
	 * @details Ключ проверки вырабатывается из ключа подписи сразу же, а опознаватель
	 *          вяжется с ключом значением Z_A = SM3(ENTL ‖ ID ‖ a ‖ b ‖ G ‖ P)
	 *
	 */
	if(!sign.secret(view_t(secret, sizeof(secret)), view_t(reinterpret_cast <const uint8_t *> (id), ::strlen(id)))){
		// Выводим сообщение об отказе установки ключа подписи
		cout << "Failed to set the signing key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Координаты ключа проверки подписи
	uint8_t x[32], y[32];
	// Получаем ключа проверки подписи
	if(!sign.key(x, y, sizeof(x))){
		// Выводим сообщение об отказе получения ключа проверки
		cout << "Failed to obtain the verification key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим первую координату ключа проверки подписи
	::__nts_print__("Verification key X    ", x, sizeof(x));
	// Подписываемое сообщение образца
	const char * message = "The message to be signed";
	// Случайность выработки подписи в тридцать два байта
	uint8_t random[32];
	// Вырабатываем случайности подписи из источника случайности
	if(!entropy::bytes(random, sizeof(random))){
		// Выводим сообщение об отказе выработки случайности
		cout << "Failed to produce the randomness" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Место, в которое помещается подпись сообщения
	uint8_t signature[64];
	// Подписываем сообщения
	if(!sign.make(view_t(reinterpret_cast <const uint8_t *> (message), ::strlen(message)), view_t(random, sizeof(random)), signature)){
		// Выводим сообщение об отказе подписания сообщения
		cout << "Failed to sign the message" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим подпись сообщения
	::__nts_print__("Signature         ", signature, sizeof(signature));
	// Если подпись сообщения не сошлась
	if(!sign.check(view_t(reinterpret_cast <const uint8_t *> (message), ::strlen(message)), view_t(signature, sizeof(signature)))){
		// Выводим сообщение об отказе проверки подписи
		cout << "Message signature did not match" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим сообщение об успешной проверке подписи
	cout << "Signature check   : signature matched" << endl;
	// Выходим из приложения с признаком успеха
	return EXIT_SUCCESS;
}
