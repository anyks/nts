/**
 * @file srtp.cpp
 * @date 2026-10-12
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
 * @brief Пример работы с защитой транспорта реального времени по RFC 3711 —
 *        вывод сессионных ключей из мастер-ключа, защита пакетов RTP и RTCP
 *        и снятие защиты с проверкой имитовставки и отсечением повторов
 *
 * @details Полусессия защищает одно направление потока: отправитель ставит шифр
 *          и имитовставку вызовом protect, получатель сверяет имитовставку постоянной
 *          сверкой, отсекает повторы скользящим окном и снимает шифр вызовом
 *          unprotect. Пакеты RTCP того же направления защищаются вызовами
 *          protectControl и unprotectControl с отдельным счётчиком SRTCP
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
#include "srtp/srtp.hpp"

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
	 * @brief Функция получения просмотра набора байтов
	 *
	 * @param data набор байтов, на который заводится просмотр
	 * @return     просмотр области байтов набора
	 *
	 */
	view_t __nts_view__(const vector <uint8_t> & data) noexcept {
		// Выводим просмотр области байтов набора
		return view_t(data.data(), data.size());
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
	// Мастер-ключ направления потока — шестнадцать байтов
	vector <uint8_t> masterKey(16);
	// Мастер-соль направления потока — четырнадцать байтов
	vector <uint8_t> masterSalt(14);
	/**
	 * Заполняем мастер-ключа и мастер-соли значениями образца
	 *
	 * @note В связи настоящей мастер-ключ с мастер-солью раскладываются из ключевого
	 *       материала экспорта DTLS вызовом pair по разделу 4.2 RFC 5764; здесь же
	 *       они заполняются на месте, чтобы показать сам вывод сессионных ключей
	 *
	 */
	for(size_t i = 0; i < masterKey.size(); i++)
		// Заполняем очередной байт мастер-ключа
		masterKey[i] = static_cast <uint8_t> (i * 7 + 1);
	/**
	 * Заполняем мастер-соли значениями образца
	 */
	for(size_t i = 0; i < masterSalt.size(); i++)
		// Заполняем очередной байт мастер-соли
		masterSalt[i] = static_cast <uint8_t> (i * 5 + 2);
	// Сессионные ключи направления потока
	srtp::keys_t keys;
	/**
	 * Выводим сессионных ключей из мастер-ключа и мастер-соли
	 *
	 * @details Вывод по разделу 4.3 RFC 3711: PRF на AES-CM с мастер-ключом, вход
	 *          из метки ключа и мастер-соли; частота вывода нулевая - вывод начальный,
	 *          один раз на мастер-ключ
	 *
	 */
	if(srtp::keys(srtp::profile_t::AES128_CM_SHA1_80, ::__nts_view__(masterKey), ::__nts_view__(masterSalt), keys) != srtp::error_t::NONE){
		// Выводим сообщение об отказе вывода сессионных ключей
		cout << "Failed to derive the session keys" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим сессионный ключ шифрования
	::__nts_print__("Encryption key   ", keys.cipher.data(), keys.cipher.size());
	// Выводим сессионный ключ имитовставки
	::__nts_print__("MAC key          ", keys.auth.data(), keys.auth.size());
	// Выводим сессионную соль
	::__nts_print__("Session salt     ", keys.salt.data(), keys.salt.size());
	// Полусессии отправителя и получателя направления потока
	srtp::session_t sender, receiver;
	// Устанавливаем сессионных ключей полусессиям
	if(!sender.start(srtp::profile_t::AES128_CM_SHA1_80, keys) || !receiver.start(srtp::profile_t::AES128_CM_SHA1_80, keys)){
		// Выводим сообщение об отказе установки ключей
		cout << "Failed to set the session keys" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Пакет RTP образца: заголовок в двенадцать байтов и полезная нагрузка
	vector <uint8_t> packet = {
		// Версия 2, вид полезной нагрузки и порядковый номер
		0x80, 0x60, 0x17, 0x7B,
		// Метка времени
		0x80, 0x41, 0xF8, 0xD3,
		// Опознаватель источника SSRC
		0x55, 0x01, 0xA0, 0xB2,
		// Полезная нагрузка
		0x47, 0x61, 0x6C, 0x6C, 0x69, 0x61, 0x20, 0x65,
		0x73, 0x74, 0x20, 0x6F, 0x6D, 0x6E, 0x69, 0x73
	};
	// Место, в которое помещается защищённый пакет
	vector <uint8_t> protectedPacket;
	/**
	 * Защищаем пакета RTP отправителем
	 *
	 * @details Порядковый номер и SSRC берутся из заголовка пакета; полезная нагрузка
	 *          шифруется гаммой AES-CM, имитовставка HMAC-SHA1-80 ставится над пакетом
	 *          и счётчиком ROC и приписывается за пакетом
	 *
	 */
	if(sender.protect(::__nts_view__(packet), protectedPacket) != srtp::error_t::NONE){
		// Выводим сообщение об отказе защиты пакета
		cout << "Failed to protect the RTP packet" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим защищённый пакет целиком
	::__nts_print__("Protected packet   ", protectedPacket.data(), protectedPacket.size());
	// Место, в которое помещается открытый пакет
	vector <uint8_t> plain;
	/**
	 * Снимаем защиты пакета получателем
	 *
	 * @details Имитовставка сверяется постоянной сверкой до расшифрования; повтор
	 *          пакета отсекается окном приёма в шестьдесят четыре индекса
	 *
	 */
	if(receiver.unprotect(::__nts_view__(protectedPacket), plain) != srtp::error_t::NONE){
		// Выводим сообщение об отказе снятия защиты
		cout << "Failed to unprotect the packet" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Если открытый пакет совпал с исходным
	if(plain == packet)
		// Выводим сообщение об успешном снятии защиты
		cout << "Unprotect          : packet matched the original" << endl;
	// Иначе пакет не совпал
	else {
		// Выводим сообщение о несовпадении пакета
		cout << "Unprotect          : packet did not match the original" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Повторяем приём того же защищённого пакета
	if(receiver.unprotect(::__nts_view__(protectedPacket), plain) == srtp::error_t::REPLAY)
		// Выводим сообщение об отсечении повтора
		cout << "Packet repeat      : cut off by the receive window" << endl;
	// Портим последний байт метки имитовставки
	protectedPacket[protectedPacket.size() - 1] ^= 0x01;
	// Порядковый номер подделанного пакета наращиваем, чтобы не угодить в повтор
	protectedPacket[3] = 0x7C;
	// Проверяем подделанный пакет
	if(receiver.unprotect(::__nts_view__(protectedPacket), plain) == srtp::error_t::SIGNATURE)
		// Выводим сообщение об отвержении подделки
		cout << "Packet forgery     : MAC did not match, packet rejected" << endl;
	// Пакет RTCP образца: отчёт отправителя с именем участника
	const vector <uint8_t> control = {
		// Версия 2, вид пакета SDES и длина
		0x81, 0xC8, 0x00, 0x0D,
		// Опознаватель источника SSRC
		0x4D, 0x61, 0x72, 0x73,
		// Полезная нагрузка
		0x4E, 0x54, 0x50, 0x31, 0x4E, 0x54, 0x50, 0x32,
		0x52, 0x54, 0x50, 0x20, 0x00, 0x00, 0x04, 0x2A
	};
	// Место, в которое помещается защищённый пакет SRTCP
	vector <uint8_t> protectedControl;
	/**
	 * Защищаем пакета RTCP отправителем
	 *
	 * @details Полезная нагрузка с девятого байта шифруется, за пакетом ставятся
	 *          слово ESRTCP с флагом шифрования и индексом SRTCP и имитовставка
	 *          над пакетом со словом
	 *
	 */
	if(sender.protectControl(::__nts_view__(control), protectedControl) != srtp::error_t::NONE){
		// Выводим сообщение об отказе защиты пакета RTCP
		cout << "Failed to protect the RTCP packet" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим защищённый пакет SRTCP целиком
	::__nts_print__("Protected SRTCP  ", protectedControl.data(), protectedControl.size());
	// Место, в которое помещается открытый пакет RTCP
	vector <uint8_t> plainControl;
	// Снимаем защиты пакета SRTCP получателем
	if(receiver.unprotectControl(::__nts_view__(protectedControl), plainControl) != srtp::error_t::NONE){
		// Выводим сообщение об отказе снятия защиты
		cout << "Failed to unprotect the SRTCP packet" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Если открытый пакет совпал с исходным
	if(plainControl == control)
		// Выводим сообщение об успешном снятии защиты
		cout << "SRTCP unprotect: packet matched the original" << endl;
	// Выходим из приложения с признаком успеха
	return EXIT_SUCCESS;
}
