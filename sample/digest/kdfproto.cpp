/**
 * @file kdfproto.cpp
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
 * @brief Пример работы с порождающими функциями протоколов — выработка ключа
 *        пользователя SNMPv3 из пароля по RFC 3414 и ключевого материала prf+
 *        протокола IKEv2 по RFC 7296
 *
 * @details Обе функции стоят на хеше, но устроены различно: SNMPv3 повторяет пароль
 *          до одного мегабайта и локализует итог опознавателем движка, а prf+ набирает
 *          поток ключевого материала звеньями имитовставки со счётчиком. Обе показаны
 *          здесь на контрольных примерах своих стандартов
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
	// Пароль пользователя SNMP контрольного примера приложения A.5 RFC 3414
	const uint8_t password[] = {'n', 'e', 'w', 's', 'y', 'r', 'u', 'p'};
	// Опознаватель полномочного движка SNMP контрольного примера
	const uint8_t engine[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02};
	// Место, в которое помещается локализованный ключ пользователя
	uint8_t localized[32];
	/**
	 * Вырабатываем локализованного ключа пользователя SNMPv3 на хеше SHA-1
	 *
	 * @details Приложение A RFC 3414: сперва пароль повторяется до одного мегабайта
	 *          и хешируется (ключ Ku), затем локализуется хешем строки Ku ‖ engineID ‖ Ku.
	 *          Место итога обязано вмещать длину хеша алгоритма - у SHA-1 двадцать байтов
	 *
	 */
	if(!digest::snmpv3(digest::hash_t::SHA1, view_t(password, sizeof(password)), view_t(engine, sizeof(engine)), localized)){
		// Выводим сообщение об отказе выработки ключа
		cout << "Failed to derive the SNMPv3 key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим локализованный ключ пользователя SNMPv3 на хеше SHA-1
	::__nts_print__("SNMPv3 SHA-1 key  ", localized, 20);
	/**
	 * Вырабатываем локализованного ключа пользователя SNMPv3 на хеше MD5
	 *
	 * @note Тот же пароль и тот же движок с иным хешем дают иной ключ: алгоритм
	 *       входит в выработку наравне с паролем
	 *
	 */
	if(!digest::snmpv3(digest::hash_t::MD5, view_t(password, sizeof(password)), view_t(engine, sizeof(engine)), localized)){
		// Выводим сообщение об отказе выработки ключа
		cout << "Failed to derive the SNMPv3 key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим локализованный ключ пользователя SNMPv3 на хеше MD5
	::__nts_print__("SNMPv3 MD5 key    ", localized, 16);
	// Ключ псевдослучайной функции протокола IKEv2
	const uint8_t key[] = {0x01, 0x02, 0x03, 0x04};
	// Затравка выработки ключевого материала
	const uint8_t seed[] = {0x09, 0x08, 0x07};
	// Место, в которое помещается ключевой материал в шестьдесят четыре байта
	uint8_t material[64];
	/**
	 * Вырабатываем ключевого материала prf+ протокола IKEv2
	 *
	 * @details Раздел 2.13 RFC 7296: T1 = prf(K, S ‖ 0x01), T2 = prf(K, T1 ‖ S ‖ 0x02),
	 *          и так далее, пока не наберётся требуемой длины; материал берётся из слитной
	 *          строки T1 ‖ T2 ‖ ... без оглядки на границы звеньев
	 *
	 */
	if(!digest::prfplus(digest::hash_t::SHA256, view_t(key, sizeof(key)), view_t(seed, sizeof(seed)), material, sizeof(material))){
		// Выводим сообщение об отказе выработки материала
		cout << "Failed to produce the prf+ material" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим ключевой материал prf+ протокола IKEv2
	::__nts_print__("prf+ IKEv2 material", material, sizeof(material));
	// Выходим из приложения с признаком успеха
	return EXIT_SUCCESS;
}
