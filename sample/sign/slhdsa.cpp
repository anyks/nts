/**
 * @file slhdsa.cpp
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
 * @brief Пример работы с электронной подписью SLH-DSA по FIPS 205 — порождение ключевой
 *        пары, подписание сообщения и проверка подписи на наборе SLH-DSA-SHA2-128s
 *
 * @details Подпись SLH-DSA стоит лишь на стойкости хеша: никакой новой математики,
 *          а потому она - запасной ход на случай, если решёточные подписи падут.
 *          Платой служат длинная подпись и медленная выработка: она для редких
 *          подписаний вроде корневых сертификатов и прошивок, не для рукопожатий
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные модули
 */
#include <vector>
#include <cstring>
#include <iomanip>
#include <iostream>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "sign/slhdsa.hpp"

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
	const sign::slh_dsa_t::set_t set = sign::slh_dsa_t::set_t::SHA2_128S;
	// Объект электронной подписи SLH-DSA
	sign::slh_dsa_t sign;
	// Место, в которое помещается открытый ключ проверки подписи
	vector <uint8_t> key(sign::slh_dsa_t::publicSize(set));
	// Место, в которое помещается закрытый ключ подписи
	vector <uint8_t> secret(sign::slh_dsa_t::secretSize(set));
	/**
	 * Порождаем ключевой пары
	 *
	 * @details Зерно порождения - три значения по n байтов: SK.seed ‖ SK.prf ‖ PK.seed.
	 *          Из них выводятся и ключ проверки PK.seed ‖ PK.root, и ключ подписи
	 *
	 */
	if(!sign.generate(set, key.data(), secret.data())){
		// Выводим сообщение об отказе порождения ключа
		cout << "Failed to generate the signing key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим открытый ключ проверки подписи
	::__nts_print__("Public key        ", key.data(), key.size());
	/**
	 * Устанавливаем ключа подписи
	 *
	 * @note Порождение заполняет лишь места ключей, а состояние модуля не занимает:
	 *       ключ подписи устанавливается отдельным вызовом, который сверяет запись
	 *       пересчётом корня из зерна
	 *
	 */
	if(!sign.secret(set, view_t(secret.data(), secret.size()))){
		// Выводим сообщение об отказе установки ключа подписи
		cout << "Failed to set the signing key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Подписываемое сообщение образца
	const char * message = "The message to be signed";
	// Место, в которое помещается подпись сообщения
	vector <uint8_t> signature(sign::slh_dsa_t::signatureSize(set));
	/**
	 * Подписываем сообщения
	 *
	 * @details Подписывается обвязка 0x00 ‖ длина контекста ‖ контекст ‖ сообщение;
	 *          контекст в TLS пустой. Подпись длинная - у набора 128s она 7856 байтов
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
	// Выводим длину подписи набора
	cout << "Signature length    : " << signature.size() << " bytes" << endl;
	// Выходим из приложения с признаком успеха
	return EXIT_SUCCESS;
}
