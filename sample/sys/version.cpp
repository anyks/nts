/**
 * @file version.cpp
 * @date 2026-11-07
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
 * @brief Пример получения издания библиотеки — строка, номера и сводное число, ворота
 *        условной компиляции макросом и решение на исполнении сравнением числа
 *
 * @details Издание живёт в строке project() сборки: потребитель читает его вызовами
 *          nts::sys, ворочит условную компиляцию макросами NTS_VERSION* и решает
 *          на исполнении сравнением сводного числа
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
#include "sys/version.hpp"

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
int main(int argc, char * argv[]) noexcept {
	// Не используем параметры приложения
	(void) argc;
	// Не используем параметры приложения
	(void) argv;
	// Печатаем строку издания библиотеки
	cout << "Library version: " << sys::version() << endl;
	// Печатаем номера издания по одному
	cout << "Major number: " << sys::majorVersion() << ", minor: " << sys::minorVersion() << ", patch: " << sys::patchVersion() << endl;
	// Печатаем сводное число издания
	cout << "Combined number: " << sys::number() << endl;
	/**
	 * Ворота условной компиляции: макросы издания видны потребителю цели nts
	 */
#if NTS_VERSION_NUMBER >= 1000000
	// Печатаем сведение открытых ворот издания 1.0
	cout << "Version 1.0 compile gates: open" << endl;
#endif
	// Решение на исполнении: сводное число сравнивается одним знаком
	if(sys::number() >= 1000000)
		// Печатаем сведение о издании 1.0 и новее
		cout << "Runtime decision: version 1.0 and newer" << endl;
	// Выходим с успехом
	return EXIT_SUCCESS;
}
