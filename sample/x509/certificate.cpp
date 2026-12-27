/**
 * @file certificate.cpp
 * @date 2026-10-21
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
 * @brief Пример разбора сертификата X.509 по RFC 5280 — издание, порядковый номер,
 *        имена владельца и издателя, срок действия, открытый ключ и расширения
 *
 * @details Разбор ничего не копирует сверх необходимого: двоичные поля отдаются
 *          просмотром внутрь разбираемой записи, и время жизни записи обязан
 *          обеспечить вызывающий. Подпись проверяется отдельным вызовом verify
 *          сведениями об открытом ключе издателя; самоподписанный сертификат
 *          проверяется его собственным ключом
 *
 * @note Сертификат берётся из набора tests/corpus, выработанного openssl: путь
 *       к набору передаётся сборкой определением NTS_CORPUS
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные модули
 */
#include <string>
#include <vector>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <fstream>
#include <iostream>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "pem/pem.hpp"
#include "x509/x509.hpp"
#include "x509/signature.hpp"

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
	 * @brief Функция чтения файла набора целиком
	 *
	 * @param name имя файла в наборе
	 * @return     содержимое файла, пустое при отказе чтения
	 *
	 */
	vector <uint8_t> corpus(const char * name) noexcept {
		// Содержимое файла
		vector <uint8_t> result;
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Поток чтения файла набора
			ifstream file(string(NTS_CORPUS) + "/" + name, ios::binary);
			// Если файл открыт
			if(file.is_open())
				// Читаем файл целиком
				result.assign(istreambuf_iterator <char> (file), istreambuf_iterator <char> ());
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Файл не прочитан
			result.clear();
		}
		// Выводим содержимое файла
		return result;
	}
	/**
	 * @brief Функция чтения сертификата набора в кодировке DER из записи PEM
	 *
	 * @param name имя файла сертификата в наборе
	 * @return     запись сертификата в кодировке DER, пустая при отказе
	 *
	 */
	vector <uint8_t> certified(const char * name) noexcept {
		// Текст сертификата в записи PEM
		const vector <uint8_t> text = corpus(name);
		// Разобранные сертификаты записи
		vector <vector <uint8_t>> chain;
		// Если сертификат не прочитан либо не разобран
		if(text.empty() || (pem::certificates(string(text.begin(), text.end()), chain) != pem::error_t::NONE) || chain.empty())
			// Выводим пустую запись
			return vector <uint8_t> ();
		// Выводим первый сертификат записи
		return chain.front();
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
	// Записываем сертификат набора в кодировке DER
	const vector <uint8_t> der = ::certified("ca-rsa.crt");
	// Если запись сертификата не прочитана
	if(der.empty()){
		// Выводим сообщение об отказе чтения сертификата
		cout << "Failed to read the corpus certificate" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Разбираемый сертификат
	x509::certificate_t certificate;
	/**
	 * Разбираем записи сертификата
	 *
	 * @details Просмотры разобранных полей указывают внутрь записи der, поэтому
	 *          запись обязана пережить объект сертификата
	 *
	 */
	if(certificate.parse(view_t(der.data(), der.size())) != x509::error_t::NONE){
		// Выводим сообщение об отказе разбора сертификата
		cout << "Failed to parse the certificate: reason " << static_cast <uint32_t> (certificate.error()) << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим издание сертификата: нулём записано третье
	cout << "Version             : v" << (static_cast <uint32_t> (certificate.release()) + 1) << endl;
	// Выводим порядковый номер сертификата
	::__nts_print__("Serial number   ", certificate.number().data, certificate.number().size);
	// Записываем имень издателя строкой по RFC 4514
	string issuer;
	// Собираем запись имени издателя
	if(x509::text(certificate.issuers(), issuer) == x509::error_t::NONE)
		// Выводим имя издателя сертификата
		cout << "Issuer              : " << issuer << endl;
	// Записываем имень владельца строкой по RFC 4514
	string subject;
	// Собираем запись имени владельца
	if(x509::text(certificate.subjects(), subject) == x509::error_t::NONE)
		// Выводим имя владельца сертификата
		cout << "Subject             : " << subject << endl;
	// Срок действия сертификата в секундах от начала эпохи
	int64_t before = 0, after = 0;
	// Извлекаем срок действия сертификата
	certificate.validity(before, after);
	// Выводим срок действия сертификата
	cout << "Validity            : from " << before << " to " << after << endl;
	// Выводим опознаватель алгоритма подписи сертификата
	cout << "Signature algorithm : " << certificate.algorithms() << endl;
	// Выводим опознаватель алгоритма открытого ключа
	cout << "Key algorithm       : " << certificate.key().algorithm << endl;
	// Выводим запись открытого ключа
	::__nts_print__("Public key        ", certificate.key().key.data, certificate.key().key.size);
	/**
	 * Перебираем расширений сертификата
	 */
	for(size_t i = 0; i < certificate.extension().size(); i++){
		// Расширение сертификата
		const x509::extension_t & extension = certificate.extension()[i];
		// Выводим опознаватель расширения и признак его обязательности
		cout << "Extension           : " << extension.oid << (extension.critical ? " (critical)" : "") << endl;
	}
	// Расширение основных ограничений
	const x509::extension_t * constraints = certificate.extension("2.5.29.19");
	// Если расширение основных ограничений найдено
	if(constraints != nullptr){
		// Признак принадлежности сертификата удостоверяющему центру
		bool authority = false;
		// Предельная глубина цепочки
		int64_t depth = -1;
		// Извлекаем основные ограничения сертификата
		if(x509::constraints(*constraints, authority, depth) == x509::error_t::NONE)
			// Выводим основные ограничения сертификата
			cout << "Basic constraints: issuer " << (authority ? "yes" : "no") << ", depth " << depth << endl;
	}
	/**
	 * Проверяем подписи сертификата
	 *
	 * @details Сертификат набора самоподписанный, поэтому проверяется он
	 *          собственными сведениями об открытом ключе
	 *
	 */
	if(x509::verify(certificate, certificate.key()) != x509::error_t::NONE){
		// Выводим сообщение о несошедшейся подписи
		cout << "Signature check   : signature did not match" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим сообщение об успешной проверке подписи
	cout << "Signature check   : signature matched" << endl;
	// Выходим из приложения с признаком успеха
	return EXIT_SUCCESS;
}
