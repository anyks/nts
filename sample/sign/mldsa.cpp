/**
 * @file mldsa.cpp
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
 * @brief Пример работы с электронной подписью ML-DSA по FIPS 204 — порождение ключевой
 *        пары, подписание сообщения и проверка подписи на наборе ML-DSA-65
 *
 * @details Подпись ML-DSA стоит на решётке и устойчива к квантовому разложению: она
 *          приходит на смену RSA и ECDSA там, где ключу предстоит жить дольше, чем
 *          появлению большого квантового компьютера. Подпись хеджированная: случайность
 *          берётся из источника, и повтор на одном ключе и сообщении даёт иную подпись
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
#include <vector>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "sign/mldsa.hpp"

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
	// Выбранный набор параметров подписи образца
	const sign::mldsa_t::set_t set = sign::mldsa_t::set_t::DSA65;
	// Объект электронной подписи ML-DSA
	sign::mldsa_t sign;
	// Место, в которое помещается открытый ключ проверки подписи
	vector <uint8_t> key(sign::mldsa_t::publicSize(set));
	// Место, в которое помещается закрытый ключ подписи
	vector <uint8_t> secret(sign::mldsa_t::secretSize(set));
	/**
	 * Порождаем ключевой пары
	 *
	 * @details Зерно берётся из источника случайности целиком по разделу 6.1 FIPS 204:
	 *          из него расширяются и ключ проверки, и ключ подписи, оттого на одном
	 *          зерне выходит один и тот же ключ
	 *
	 */
	if(!sign.generate(set, key.data(), secret.data())){
		// Выводим сообщение об отказе порождения ключа
		cout << "Failed to generate the signing key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим начало открытого ключа проверки подписи
	::__nts_print__("Public key        ", key.data(), 32);
	// Подписываемое сообщение образца
	const char * message = "The message to be signed";
	// Место, в которое помещается подпись сообщения
	vector <uint8_t> signature(sign::mldsa_t::signatureSize(set));
	/**
	 * Подписываем сообщения
	 *
	 * @details Подпись хеджированная: случайность берётся из источника, оттого повтор
	 *          выработки на одном ключе и сообщении даёт иную подпись. Контекст в TLS
	 *          пустой - подписывается обвязка 0x00 ‖ длина контекста ‖ контекст ‖ сообщение
	 *
	 */
	if(!sign.make(view_t(reinterpret_cast <const uint8_t *> (message), ::strlen(message)), view_t(), signature.data())){
		// Выводим сообщение об отказе подписания сообщения
		cout << "Failed to sign the message" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим начало подписи сообщения
	::__nts_print__("Signature         ", signature.data(), 32);
	// Если подпись сообщения не сошлась
	if(!sign.check(view_t(reinterpret_cast <const uint8_t *> (message), ::strlen(message)), view_t(), view_t(signature.data(), signature.size()))){
		// Выводим сообщение об отказе проверки подписи
		cout << "Message signature did not match" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим сообщение об успешной проверке подписи
	cout << "Signature check   : signature matched" << endl;
	// Портим подписанное сообщение
	const char * forged = "The message to be signed!";
	// Если подпись испорченного сообщения отвергнута
	if(!sign.check(view_t(reinterpret_cast <const uint8_t *> (forged), ::strlen(forged)), view_t(), view_t(signature.data(), signature.size())))
		// Выводим сообщение об отвержении подписи испорченного сообщения
		cout << "Tamper check        : signature of the tampered message rejected" << endl;
	// Выходим из приложения с признаком успеха
	return EXIT_SUCCESS;
}
