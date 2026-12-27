/**
 * @file pkcs11.cpp
 * @date 2026-12-11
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
 * @brief Пример аппаратного ключа PKCS#11 — открытие токена по адресу RFC 7512,
 *        выдача сертификата, подпись хеша схемами PKCS#1 и PSS и заготовка
 *        расшифровки вложения схемой OAEP
 *
 * @details Ключ живёт на токене и наружу не выходит: пример отдаёт наружу только
 *          подпись и сертификат, записывая их рядом с собой файлами. Модуль
 *          токена (libykcs11, OpenSC, SoftHSM) загружается по пути из довода,
 *          поэтому один и тот же пример работает с любым поставщиком PKCS#11
 *
 * @note Проверка подписи выполняется openssl по открытому ключу из сертификата;
 *       точные команды пример печатает сам, чтобы их можно было повторить рукой
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные модули
 */
#include <cstdio>
#include <vector>
#include <cstring>
#include <fstream>
#include <iostream>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "digest/hash.hpp"
#include "pkcs11/pkcs11.hpp"

/**
 * Используем стандартное пространство имён
 */
using namespace std;
/**
 * Используем пространство имён проекта
 */
using namespace nts;

/**
 * Приватные помощники файла
 */
namespace {
	/**
	 * @brief Функция записи данных в файл
	 *
	 * @param path путь к записываемому файлу
	 * @param data данные записи
	 * @return     признак записанного файла
	 *
	 */
	static __NTS_INLINE__ bool __nts_write__(const string & path, const vector <uint8_t> & data) {
		// Открываем файл на запись
		ofstream file(path, ios::binary);
		// Если файл не открыт
		if(!file.is_open())
			// Запись не состоялась
			return false;
		// Записываем данные как есть
		if(!data.empty())
			// Пишем сплошной блок данных
			file.write(reinterpret_cast <const char *> (data.data()), data.size());
		// Записываем состояласьы
		return static_cast <bool> (file);
	}
};

/**
 * @brief Функция запуска примера аппаратного ключа PKCS#11
 *
 * @param argc число доводов командной строки
 * @param argv доводы командной строки
 * @return     код возврата примера
 *
 */
int32_t main(int32_t argc, char ** argv) {
	// Без пути к модулю, адреса и PIN пример не запускается
	if(argc < 4){
		// Печатаем порядок запуска
		cout << "usage: " << argv[0] << " <module> <pkcs11-uri> <pin>" << endl;
		// Печатаем пример доводов
		cout << "  module: /opt/homebrew/lib/libykcs11.dylib" << endl;
		// Печатаем пример адреса токена
		cout << "  uri:    pkcs11:token=YubiKey PIV %2342054255;id=%01" << endl;
		// Возвращаем отказ доводов
		return 1;
	}
	// Объект аппаратного ключа
	pkcs11::token_t token;
	// Открываем токен по доводам примера
	if(!token.open(argv[1], argv[2], argv[3])){
		// Печатаем отказ открытия токена
		cerr << "open: " << token.error() << endl;
		// Возвращаем отказ открытия
		return 2;
	}
	// Печатаем отпечаток найденного ключа
	cout << "token is open, key id size: " << token.id().size() << endl;
	// Сертификат ключа в DER
	vector <uint8_t> der;
	// Выдаём сертификат ключа
	if(!token.certificate(der)){
		// Печатаем отказ выдачи сертификата
		cerr << "certificate: " << token.error() << endl;
		// Возвращаем отказ сертификата
		return 3;
	}
	// Записываем сертификат рядом с примером
	if(!::__nts_write__("pkcs11-cert.der", der)){
		// Печатаем отказ записи сертификата
		cerr << "certificate is not written" << endl;
		// Возвращаем отказ записи
		return 4;
	}
	// Печатаем размер выданного сертификата
	cout << "certificate is written: pkcs11-cert.der (" << der.size() << " bytes)" << endl;
	// Подписываемое сообщение
	const string message = "hello from the hardware key";
	// Хеш сообщения SHA-256
	uint8_t hash[32];
	// Считаем хеш сообщения
	if(!digest::hash(digest::hash_t::SHA256, view_t(reinterpret_cast <const uint8_t *> (message.data()), message.size()), hash, sizeof(hash))){
		// Печатаем отказ выработки хеша
		cerr << "hash is not made" << endl;
		// Возвращаем отказ хеша
		return 5;
	}
	// Записываем сообщение подписи рядом с примером
	if(!::__nts_write__("pkcs11-msg.bin", vector <uint8_t> (message.begin(), message.end()))){
		// Печатаем отказ записи сообщения
		cerr << "message is not written" << endl;
		// Возвращаем отказ записи
		return 6;
	}
	// Хеш в виде накопителя для подписи
	const vector <uint8_t> digest(hash, hash + sizeof(hash));
	// Подпись PKCS#1 и подпись PSS
	vector <uint8_t> pkcs1, pss;
	// Подписываем хеш схемой PKCS#1
	if(!token.sign(digest, pkcs11::hash_t::SHA256, pkcs11::scheme_t::PKCS1, pkcs1)){
		// Печатаем отказ подписи PKCS#1
		cerr << "pkcs1 sign: " << token.error() << endl;
		// Возвращаем отказ подписи
		return 7;
	}
	// Подписываем хеш схемой PSS
	if(!token.sign(digest, pkcs11::hash_t::SHA256, pkcs11::scheme_t::PSS, pss)){
		// Печатаем отказ подписи PSS
		cerr << "pss sign: " << token.error() << endl;
		// Возвращаем отказ подписи
		return 8;
	}
	// Записываем обе подписи рядом с примером
	::__nts_write__("pkcs11-sig1.bin", pkcs1);
	// Записываем подпись PSS
	::__nts_write__("pkcs11-sig2.bin", pss);
	// Печатаем размеры подписей
	cout << "signatures are written: pkcs11-sig1.bin (" << pkcs1.size() << "), pkcs11-sig2.bin (" << pss.size() << ")" << endl;
	// Печатаем команды независимой проверки подписей
	cout << "verify: openssl x509 -inform der -in pkcs11-cert.der -pubkey -noout > pkcs11-pub.pem" << endl;
	// Печатаем команду проверки подписи PKCS#1
	cout << "verify: openssl dgst -sha256 -verify pkcs11-pub.pem -signature pkcs11-sig1.bin pkcs11-msg.bin" << endl;
	// Печатаем команду проверки подписи PSS
	cout << "verify: openssl dgst -sha256 -verify pkcs11-pub.pem -signature pkcs11-sig2.bin -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 pkcs11-msg.bin" << endl;
	// Закрываем токен перед выходом
	token.close();
	// Пример завершён
	return EXIT_SUCCESS;
}
