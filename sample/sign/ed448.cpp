/**
 * @file ed448.cpp
 * @date 2026-10-07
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
 * @brief Пример работы с электронной подписью Ed448 по RFC 8032 — порождение
 *        ключевой пары, подписание сообщения и проверка подписи
 *
 * @details Подпись Ed448 детерминирована: случайного числа она не требует,
 *          а повтор выработки на одном ключе и сообщении выдаёт ту же подпись.
 *          Подписывается само сообщение, а не его хеш — функция SHAKE256 со
 *          строкой dom4 берётся внутри дважды, с приставкой и с точкой R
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
#include "sign/ed448.hpp"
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
	// Объект электронной подписи Ed448
	sign::ed448_t sign;
	// Закрытый ключ подписи — пятьдесят семь байтов зерна
	uint8_t secret[sign::ed448_t::KEY_SIZE];
	/**
	 * Порождаем ключевой пары
	 *
	 * @details Зерно берётся из источника случайности целиком по разделу 5.2.5
	 *          RFC 8032: пятьдесят семь случайных байтов без всякого приведения,
	 *          из них скаляр и приставка выводятся функцией SHAKE256. Ключ проверки
	 *          вырабатывается из ключа подписи сразу же
	 *
	 */
	if(!sign.generate(secret, sizeof(secret))){
		// Выводим сообщение об отказе порождения ключа
		cout << "Failed to generate the signing key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим зерно ключа подписи
	::__nts_print__("Key seed         ", secret, sizeof(secret));
	// Открытый ключ проверки подписи — пятьдесят семь байтов сжатой точки
	uint8_t key[sign::ed448_t::KEY_SIZE];
	// Получаем открытого ключа проверки подписи
	if(!sign.key(key, sizeof(key))){
		// Выводим сообщение об отказе получения ключа
		cout << "Failed to obtain the verification key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим открытый ключ проверки подписи
	::__nts_print__("Public key        ", key, sizeof(key));
	// Подписываемое сообщение образца
	const char * message = "The message to be signed";
	// Место, в которое помещается подпись сообщения — сто четырнадцать байтов
	uint8_t signature[sign::ed448_t::SIGNATURE_SIZE];
	/**
	 * Подписываем сообщения
	 *
	 * @details Подпись детерминирована: случайного числа она не требует, а повтор
	 *          выработки на одном ключе и сообщении выдаёт ту же подпись. Подписывается
	 *          само сообщение, а не его хеш — функция SHAKE256 со строкой dom4 берётся
	 *          внутри дважды, с приставкой и с точкой R
	 *
	 */
	if(!sign.make(view_t(reinterpret_cast <const uint8_t *> (message), ::strlen(message)), signature)){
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
	// Портим один байт подписанного сообщения
	const char * forged = "The message to be signed!";
	// Если подпись испорченного сообщения отвергнута
	if(!sign.check(view_t(reinterpret_cast <const uint8_t *> (forged), ::strlen(forged)), view_t(signature, sizeof(signature))))
		// Выводим сообщение об отвержении подписи испорченного сообщения
		cout << "Tamper check        : signature of the tampered message rejected" << endl;
	// Выходим из приложения с признаком успеха
	return EXIT_SUCCESS;
}
