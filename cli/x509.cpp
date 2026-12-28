/**
 * @file x509.cpp
 * @date 2026-11-19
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
 * @brief Команды сертификатов консольной утилиты a-nts — запрос PKCS #10, выпуск
 *        и просмотр сертификатов, список отзыва и контейнер PKCS #12
 *
 * @details Команды повторяют устройство openssl: req, x509, ca, crl и pkcs12. Запрос
 *          собирается кодеком x509::request, сертификат выпускается x509::issue
 *          самоподписанным либо подписью удостоверяющего центра, а разбор записей идёт
 *          разборщиками x509::certificate_t, x509::request_t и x509::crl_t.
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные заголовочные файлы
 */
#include <ctime>
#include <cstdlib>
#include <cstring>
#include <iostream>

/**
 * Сетевые заголовочные файлы разбора адресов IP для subjectAltName
 */
#if defined(_WIN32)
	/**
	 * Системный заголовочный файл
	 */
	/**
	 * Целевое издание Windows: без него ws2tcpip.h не объявляет inet_pton
	 */
	#if !defined(_WIN32_WINNT)
		/**
		 * Поднимаем целевое издание до Windows 10: MinGW соответствует, старые SDK — выше Vista
		 */
		#define _WIN32_WINNT 0x0A00
	#endif

	/**
	 * Системный заголовочный файл
	 */
	#include <ws2tcpip.h>
/**
 * Иначе подключаем сетевые заголовки POSIX
 */
#else
	/**
	 * Системные заголовочные файлы: на BSD до arpa/inet.h нужны сокеты и адреса
	 */
	#include <arpa/inet.h>
	#include <sys/socket.h>
	#include <netinet/in.h>
#endif

/**
 * Подключаем заголовочные файлы проекта
 */
#include "x509.hpp"
#include "common.hpp"
#include "pem/pem.hpp"
#include "sys/wipe.hpp"
#include "keys/keys.hpp"
#include "asn1/asn1.hpp"
#include "x509/crl.hpp"
#include "x509/x509.hpp"
#include "x509/issue.hpp"
#include "x509/request.hpp"
#include "digest/hash.hpp"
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
 * @brief Внутренние служебные объекты
 *
 */
namespace {
	/**
	 * @brief Функция разрезания строки знаком-разделителем
	 *
	 * @param text   разрезаемая строка
	 * @param sign   знак-разделитель
	 * @param result место, в которое помещаются куски строки
	 *
	 */
	static __NTS_INLINE__ void __nts_split__(const string & text, const char sign, vector <string> & result) noexcept {
		// Очищаем место кусков
		result.clear();
		// Начало очередного куска
		size_t start = 0;
		/**
		 * Перебираем знаки строки, отрезая куски на разделителях
		 */
		for(size_t i = 0; i <= text.size(); i++){
			// Если конец строки либо разделитель
			if((i == text.size()) || (text[i] == sign))
				// Отрезаем очередной кусок
				result.push_back(text.substr(start, i - start)), start = (i + 1);
		}
	}
	/**
	 * @brief Функция разбора адреса IP в байты сети
	 *
	 * @param text   строка адреса IP (IPv4 либо IPv6)
	 * @param result место, в которое помещаются байты адреса
	 * @return       признак успешности разбора
	 *
	 */
	static __NTS_INLINE__ bool __nts_ip__(const string & text, vector <uint8_t> & result) noexcept {
		// Буфер адреса IPv6
		uint8_t buffer[16];
		// Если адрес разобран как IPv4
		if(::inet_pton(AF_INET, text.c_str(), buffer) == 1){
			// Записываем четыре байта адреса IPv4
			result.assign(buffer, buffer + 4);
			// Сообщаем об успехе
			return true;
		}
		// Если адрес разобран как IPv6
		if(::inet_pton(AF_INET6, text.c_str(), buffer) == 1){
			// Записываем шестнадцать байт адреса IPv6
			result.assign(buffer, buffer + 16);
			// Сообщаем об успехе
			return true;
		}
		// Сообщаем об отказе разбора адреса
		return false;
	}
	/**
	 * @brief Функция разбора расширений сертификата из флагов -addext
	 *
	 * @details Синтаксис openssl: имя=значение, значение - список через запятую,
	 *          признак critical необязателен. Поддержаны basicConstraints, keyUsage,
	 *          extendedKeyUsage, subjectAltName, subjectKeyIdentifier=hash. Содержимое
	 *          каждого расширения кодируется в DER и кладётся в хранилище, переживающее
	 *          набор расширений: extension_t.value - просмотр внутрь хранилища.
	 *
	 * @param argc       длина списка параметров
	 * @param argv       список параметров
	 * @param publicKey  открытый ключ запроса для subjectKeyIdentifier=hash
	 * @param extensions место, в которое помещаются разобранные расширения
	 * @param storage    хранилище DER-содержимого расширений
	 * @return           признак успешности разбора
	 *
	 */
	static __NTS_INLINE__ bool __nts_addext__(const int32_t argc, const char * const argv[], const x509::key_t & publicKey, vector <x509::extension_t> & extensions, vector <vector <uint8_t>> & storage) noexcept {
		/**
		 * Перебираем параметры командной строки, отыскивая флаги -addext
		 */
		for(int32_t i = 1; i < argc; i++){
			// Если очередной параметр не флаг -addext
			if(::strcmp(argv[i], "-addext") != 0)
				// Пропускаем параметр
				continue;
			// Если за флагом нет значения
			if((i + 1) >= argc)
				// Сообщаем об отказе разбора
				return false;
			// Строка расширения имя=значение
			const string spec = argv[i + 1];
			// Место знака равенства
			const size_t equal = spec.find('=');
			// Если знака равенства нет
			if(equal == string::npos)
				// Сообщаем об отказе разбора
				return false;
			// Имя расширения
			const string name = spec.substr(0, equal);
			// Куски значения расширения
			vector <string> tokens;
			// Разрезаем значение запятыми
			::__nts_split__(spec.substr(equal + 1), ',', tokens);
			// Признак обязательности расширения
			bool critical = false;
			// Куски значения без признака critical
			vector <string> items;
			/**
			 * Отделяем признак critical от содержательных кусков
			 */
			for(size_t t = 0; t < tokens.size(); t++){
				// Если кусок - признак обязательности
				if(tokens[t] == "critical")
					// Взводим признак обязательности
					critical = true;
				// Иначе кусок содержательный
				else items.push_back(tokens[t]);
			}
			// Записчик содержимого расширения
			asn1::writer_t writer;
			// Собираемое расширение
			x509::extension_t extension;
			// Признак обязательности расширения
			extension.critical = critical;
			// Если расширение - основные ограничения
			if(name == "basicConstraints"){
				// Предельная глубина цепочки
				int64_t depth = -1;
				// Признак удостоверяющего центра
				bool authority = false;
				// Опознаватель basicConstraints
				extension.oid = "2.5.29.19";
				/**
				 * Разбираем куски основных ограничений
				 */
				for(size_t t = 0; t < items.size(); t++){
					// Если кусок задаёт признак центра
					if(items[t] == "CA:TRUE")
						// Взводим признак центра
						authority = true;
					// Если кусок снимает признак центра
					else if(items[t] == "CA:FALSE")
						// Снимаем признак центра
						authority = false;
					// Если кусок задаёт предельную глубину
					else if(items[t].compare(0, 8, "pathlen:") == 0)
						// Разбираем предельную глубину
						depth = static_cast <int64_t> (::strtoll(items[t].c_str() + 8, nullptr, 10));
					// Иначе кусок неизвестен
					else return false;
				}
				// Открываем набор основных ограничений
				writer.open(asn1::tag_t::SEQUENCE);
				// Если сертификат удостоверяющего центра
				if(authority){
					// Записываем признак центра
					writer.boolean(true);
					// Если задана предельная глубина
					if(depth >= 0)
						// Записываем предельную глубину
						writer.integer(depth);
				}
				// Закрываем набор основных ограничений
				writer.close();
			// Если расширение - назначение ключа
			} else if(name == "keyUsage") {
				// Набор разрядов назначения ключа
				uint16_t bits = 0;
				// Опознаватель keyUsage
				extension.oid = "2.5.29.15";
				/**
				 * Разбираем куски назначения ключа
				 */
				for(size_t t = 0; t < items.size(); t++){
					// Разряд очередного назначения
					uint16_t bit = 0;
					// Подбираем разряд по имени назначения
					if(items[t] == "digitalSignature")
						// Разряд проверки подписи
						bit = static_cast <uint16_t> (x509::usage_t::SIGNATURE);
					// Если неотрекаемость от содержимого
					else if((items[t] == "nonRepudiation") || (items[t] == "contentCommitment"))
						// Разряд неотрекаемости
						bit = static_cast <uint16_t> (x509::usage_t::CONTENT);
					// Если шифрование ключа
					else if(items[t] == "keyEncipherment")
						// Разряд шифрования ключа
						bit = static_cast <uint16_t> (x509::usage_t::ENCIPHER);
					// Если шифрование данных
					else if(items[t] == "dataEncipherment")
						// Разряд шифрования данных
						bit = static_cast <uint16_t> (x509::usage_t::DATA);
					// Если согласование ключа
					else if(items[t] == "keyAgreement")
						// Разряд согласования ключа
						bit = static_cast <uint16_t> (x509::usage_t::AGREEMENT);
					// Если подписывание сертификатов
					else if(items[t] == "keyCertSign")
						// Разряд подписывания сертификатов
						bit = static_cast <uint16_t> (x509::usage_t::CERTIFICATE);
					// Если подписывание списков отзыва
					else if(items[t] == "cRLSign")
						// Разряд подписывания списков отзыва
						bit = static_cast <uint16_t> (x509::usage_t::REVOCATION);
					// Если только шифрование при согласовании
					else if(items[t] == "encipherOnly")
						// Разряд только шифрования
						bit = static_cast <uint16_t> (x509::usage_t::ENCIPHER_ONLY);
					// Если только расшифровывание при согласовании
					else if(items[t] == "decipherOnly")
						// Разряд только расшифровывания
						bit = static_cast <uint16_t> (x509::usage_t::DECIPHER_ONLY);
					// Иначе назначение неизвестно
					else return false;
					// Добавляем разряд назначения
					bits |= bit;
				}
				// Если назначение пустое
				if(bits == 0)
					// Сообщаем об отказе разбора
					return false;
				// Байты строки битов назначения
				uint8_t bytes[2];
				// Число байтов строки битов
				size_t count = 1;
				// Младший байт назначения
				bytes[0] = static_cast <uint8_t> (bits & 0xFF);
				// Старший байт назначения
				bytes[1] = static_cast <uint8_t> ((bits >> 8) & 0xFF);
				// Если задан девятый разряд
				if(bytes[1] != 0)
					// Строка битов двухбайтовая
					count = 2;
				// Число неиспользуемых разрядов последнего байта
				uint8_t unused = 0;
				// Последний байт строки битов
				uint8_t last = bytes[count - 1];
				/**
				 * Считаем неиспользуемые младшие разряды последнего байта
				 */
				while((last & 1) == 0){
					// Наращиваем число неиспользуемых разрядов
					unused++;
					// Сдвигаем байт вправо
					last >>= 1;
				}
				// Записываем строку битов назначения
				writer.bits(view_t(bytes, count), unused);
			// Если расширение - расширенное назначение ключа
			} else if(name == "extendedKeyUsage") {
				// Опознаватель extendedKeyUsage
				extension.oid = "2.5.29.37";
				// Если назначений нет
				if(items.empty())
					// Сообщаем об отказе разбора
					return false;
				// Открываем набор назначений
				writer.open(asn1::tag_t::SEQUENCE);
				/**
				 * Записываем опознаватели назначений
				 */
				for(size_t t = 0; t < items.size(); t++){
					// Опознаватель очередного назначения
					const char * oid = nullptr;
					// Подбираем опознаватель по имени назначения
					if(items[t] == "serverAuth")
						// Опознаватель назначения сервера TLS
						oid = "1.3.6.1.5.5.7.3.1";
					// Если назначение клиента TLS
					else if(items[t] == "clientAuth")
						// Опознаватель назначения клиента TLS
						oid = "1.3.6.1.5.5.7.3.2";
					// Если подписывание кода
					else if(items[t] == "codeSigning")
						// Опознаватель подписывания кода
						oid = "1.3.6.1.5.5.7.3.3";
					// Если защита почты
					else if(items[t] == "emailProtection")
						// Опознаватель защиты почты
						oid = "1.3.6.1.5.5.7.3.4";
					// Если штампы времени
					else if(items[t] == "timeStamping")
						// Опознаватель штампов времени
						oid = "1.3.6.1.5.5.7.3.8";
					// Если подписывание ответов OCSP
					else if(items[t] == "OCSPSigning")
						// Опознаватель подписывания ответов OCSP
						oid = "1.3.6.1.5.5.7.3.9";
					// Иначе назначение неизвестно
					else return false;
					// Записываем опознаватель назначения
					writer.oid(oid);
				}
				// Закрываем набор назначений
				writer.close();
			// Если расширение - дополнительные имена владельца
			} else if(name == "subjectAltName") {
				// Опознаватель subjectAltName
				extension.oid = "2.5.29.17";
				// Если имён нет
				if(items.empty())
					// Сообщаем об отказе разбора
					return false;
				// Открываем набор дополнительных имён
				writer.open(asn1::tag_t::SEQUENCE);
				/**
				 * Записываем дополнительные имена
				 */
				for(size_t t = 0; t < items.size(); t++){
					// Место знака двоеточия вида имени
					const size_t colon = items[t].find(':');
					// Если двоеточия нет
					if(colon == string::npos)
						// Сообщаем об отказе разбора
						return false;
					// Вид имени
					const string kind = items[t].substr(0, colon);
					// Значение имени
					const string value = items[t].substr(colon + 1);
					// Если имя доменное, почтовое либо указатель ресурса
					if((kind == "DNS") || (kind == "email") || (kind == "URI")){
						// Метка вида имени
						const uint32_t tag = ((kind == "DNS") ? 2 : ((kind == "email") ? 1 : 6));
						// Записываем имя строкой IA5 меткой места употребления
						writer.element(asn1::cls_t::CONTEXT, false, tag, view_t(reinterpret_cast <const uint8_t *> (value.data()), value.size()));
					// Если имя - адрес сети
					} else if(kind == "IP") {
						// Байты адреса сети
						vector <uint8_t> address;
						// Если адрес разобрать не удалось
						if(!::__nts_ip__(value, address))
							// Сообщаем об отказе разбора
							return false;
						// Записываем адрес байтами меткой места употребления
						writer.element(asn1::cls_t::CONTEXT, false, 7, view_t(address.data(), address.size()));
					// Иначе вид имени неизвестен
					} else return false;
				}
				// Закрываем набор дополнительных имён
				writer.close();
			// Если расширение - опознаватель ключа владельца
			} else if(name == "subjectKeyIdentifier") {
				// Опознаватель subjectKeyIdentifier
				extension.oid = "2.5.29.14";
				// Если запрошен опознаватель хешем ключа
				if((items.size() == 1) && (items[0] == "hash")){
					// Опознаватель ключа хешем SHA-1
					uint8_t identifier[20];
					// Если хеш ключа выработать не удалось
					if(!digest::sha1(publicKey.key, identifier, sizeof(identifier)))
						// Сообщаем об отказе разбора
						return false;
					// Записываем опознаватель строкой байтов
					writer.octets(view_t(identifier, sizeof(identifier)));
				// Иначе способ неизвестен
				} else return false;
			// Иначе расширение неизвестно
			} else return false;
			// Если содержимое записать не удалось
			if(writer.error() != asn1::error_t::NONE)
				// Сообщаем об отказе разбора
				return false;
			// Содержимое расширения в кодировке DER
			const view_t der = writer.data();
			// Кладём содержимое в хранилище, переживающее набор расширений
			storage.emplace_back(der.data, der.data + der.size);
			// Просмотр содержимого расширения
			extension.value = view_t(storage.back().data(), storage.back().size());
			// Добавляем расширение в набор
			extensions.push_back(extension);
		}
		// Сообщаем об успешности разбора
		return true;
	}
	/**
	 * @brief Функция подбора алгоритма хеширования по флагам командной строки
	 *
	 * @param argc длина списка параметров
	 * @param argv список параметров
	 * @return     алгоритм хеширования, SHA-256 по умолчанию
	 *
	 */
	static __NTS_INLINE__ digest::hash_t __nts_hash_kind__(const int32_t argc, const char * const argv[]) noexcept {
		// Если запрошен SHA-1
		if(cli::flag(argc, argv, "-sha1"))
			// Выводим алгоритм SHA-1
			return digest::hash_t::SHA1;
		// Если запрошен SHA-256
		if(cli::flag(argc, argv, "-sha256"))
			// Выводим алгоритм SHA-256
			return digest::hash_t::SHA256;
		// Если запрошен SHA-384
		if(cli::flag(argc, argv, "-sha384"))
			// Выводим алгоритм SHA-384
			return digest::hash_t::SHA384;
		// Если запрошен SHA-512
		if(cli::flag(argc, argv, "-sha512"))
			// Выводим алгоритм SHA-512
			return digest::hash_t::SHA512;
		// Выводим алгоритм по умолчанию SHA-256
		return digest::hash_t::SHA256;
	}
	/**
	 * @brief Функция получения пароля из источника openssl
	 *
	 * @param source источник пароля вида pass:... либо file:..., пустой без пароля
	 * @param result место, в которое помещается пароль
	 * @return       признак успешности получения пароля
	 *
	 */
	static __NTS_INLINE__ bool __nts_password__(const char * source, string & result) noexcept {
		// Если источника пароля нет
		if((source == nullptr) || (source[0] == '\0'))
			// Пароля нет
			return true;
		// Если пароль задан прямо
		if(::strncmp(source, "pass:", 5) == 0){
			// Запоминаем пароль
			result = (source + 5);
			// Выводим успешность получения пароля
			return true;
		}
		// Если пароль задан файлом
		if(::strncmp(source, "file:", 5) == 0){
			// Область прочитанного файла
			vector <uint8_t> bytes;
			// Если файл прочитать не удалось
			if(!cli::readBytes(source + 5, bytes))
				// Выводим отказ получения пароля
				return false;
			// Пароль из прочитанных байтов
			result.assign(reinterpret_cast <const char *> (bytes.data()), bytes.size());
			// Убираем завершающий перевод строки
			if(!result.empty() && (result.back() == '\n'))
				// Убираем перевод строки
				result.pop_back();
			// Выводим успешность получения пароля
			return true;
		}
		// Иначе пароль задан прямо
		result = source;
		// Выводим успешность получения пароля
		return true;
	}
	/**
	 * @brief Функция чтения записи PEM либо DER из файла либо стандартного ввода
	 *
	 * @param path  путь к файлу, пустой для стандартного ввода
	 * @param label метка отбираемой записи PEM, пустая для записи DER
	 * @param result место, в которое помещается тело записи
	 * @return       признак успешности чтения
	 *
	 */
	static __NTS_INLINE__ bool __nts_read_record__(const char * path, const char * label, vector <uint8_t> & result) noexcept {
		// Область прочитанного файла
		vector <uint8_t> bytes;
		// Если ввод прочитать не удалось
		if(!cli::readBytes(path, bytes))
			// Выводим отказ чтения
			return false;
		// Если метка записи не задана, принимаем запись DER как есть
		if((label == nullptr) || (label[0] == '\0')){
			// Запоминаем запись
			result = bytes;
			// Выводим успешность чтения
			return true;
		}
		// Текст записи PEM
		const string text(reinterpret_cast <const char *> (bytes.data()), bytes.size());
		// Набор записей выбранной метки
		vector <vector <uint8_t>> records;
		// Если записи разобрать не удалось либо их нет
		if((pem::decode(text, label, records) != pem::error_t::NONE) || records.empty())
			// Выводим отказ чтения
			return false;
		// Запоминаем тело первой записи
		result = records.front();
		// Выводим успешность чтения
		return true;
	}
	/**
	 * @brief Функция записи тела в обёртку PEM файлом либо на стандартный вывод
	 *
	 * @param path  путь к файлу, пустой для стандартного вывода
	 * @param label метка записи PEM
	 * @param der   записываемое тело записи
	 * @return      признак успешности записи
	 *
	 */
	static __NTS_INLINE__ bool __nts_write_record__(const char * path, const char * label, const vector <uint8_t> & der) noexcept {
		// Записываем PEM
		pem::block_t block;
		// Тело записи
		block.data = der;
		// Метка записи
		block.label = label;
		// Текст записи PEM
		string text = "";
		// Если запись PEM составить не удалось
		if(pem::encode(block, text) != pem::error_t::NONE)
			// Выводим отказ записи
			return false;
		// Выводим итог записи текста
		return cli::writeBytes(path, reinterpret_cast <const uint8_t *> (text.data()), text.size());
	}
	/**
	 * @brief Функция подготовки подписывающего ключа из файла
	 *
	 * @param path     путь к файлу ключа
	 * @param password пароль зашифрованного ключа
	 * @param signer   подготавливаемый подписывающий ключ
	 * @return         признак успешности подготовки
	 *
	 */
	static __NTS_INLINE__ bool __nts_prepare_signer__(const char * path, const string & password, keys::signer_t & signer) noexcept {
		// Область прочитанного файла ключа
		vector <uint8_t> bytes;
		// Если ключ прочитать не удалось
		if(!cli::readBytes(path, bytes))
			// Выводим отказ подготовки
			return false;
		// Текст записи ключа
		const string text(reinterpret_cast <const char *> (bytes.data()), bytes.size());
		// Разобранный ключ
		keys::key_t key;
		// Пароль последовательностью октетов
		const view_t secret(reinterpret_cast <const uint8_t *> (password.data()), password.size());
		// Если ключ разобрать не удалось
		if(keys::decode(text, secret, key) != keys::error_t::NONE)
			// Выводим отказ подготовки
			return false;
		// Записываем секретный ключ в кодировке DER
		vector <uint8_t> der;
		// Если секретный ключ в DER записать не удалось
		if(keys::encodePrivateKeyInfo(key, der) != keys::error_t::NONE)
			// Выводим отказ подготовки
			return false;
		// Выводим итог подготовки подписывающего ключа
		return signer.prepare(view_t(der.data(), der.size())) == keys::error_t::NONE;
	}
	/**
	 * @brief Функция построения сведений об открытом ключе из разобранного ключа
	 *
	 * @param source разобранный ключ
	 * @param spki   место, в которое помещается запись SubjectPublicKeyInfo
	 * @param result сведения об открытом ключе, просмотры внутрь spki
	 * @return       признак успешности построения
	 *
	 */
	static __NTS_INLINE__ bool __nts_public_key__(const keys::key_t & source, vector <uint8_t> & spki, x509::key_t & result) noexcept {
		// Если запись SubjectPublicKeyInfo составить не удалось
		if(keys::encodeSubjectPublicKeyInfo(source, spki) != keys::error_t::NONE)
			// Выводим отказ построения
			return false;
		// Разобранный элемент записи
		asn1::element_t element;
		// Разборщик записи SubjectPublicKeyInfo
		asn1::reader_t top(view_t(spki.data(), spki.size()));
		// Если запись SubjectPublicKeyInfo разобрать не удалось
		if(!top.next(asn1::tag_t::SEQUENCE, element))
			// Выводим отказ построения
			return false;
		// Запоминаем запись сведений об открытом ключе целиком
		result.element = element.element;
		// Разборщик содержимого сведений об открытом ключе
		asn1::reader_t info(element.content);
		// Если опознаватель алгоритма разобрать не удалось
		if(!info.next(asn1::tag_t::SEQUENCE, element))
			// Выводим отказ построения
			return false;
		// Разборщик опознавателя алгоритма
		asn1::reader_t algorithm(element.content);
		// Если опознаватель алгоритма разобрать не удалось
		if(!algorithm.next(asn1::tag_t::OBJECT, element))
			// Выводим отказ построения
			return false;
		// Если опознаватель алгоритма извлечь не удалось
		if(asn1::oid(element, result.algorithm) != asn1::error_t::NONE)
			// Выводим отказ построения
			return false;
		// Если настройки алгоритма есть
		if(!algorithm.empty()){
			// Если настройки алгоритма разобрать не удалось
			if(!algorithm.next(element))
				// Выводим отказ построения
				return false;
			// Запоминаем запись настроек алгоритма
			result.parameters = element.element;
		}
		// Если открытый ключ разобрать не удалось
		if(!info.next(asn1::tag_t::BIT_STRING, element))
			// Выводим отказ построения
			return false;
		// Если открытый ключ извлечь не удалось
		if(asn1::bits(element, result.key, result.unused) != asn1::error_t::NONE)
			// Выводим отказ построения
			return false;
		// Выводим успешность построения
		return true;
	}
	/**
	 * @brief Функция построения отличительного имени из строки openssl
	 *
	 * @param text   строка имени вида /C=RU/CN=название
	 * @param result имя, в которое помещается итог разбора
	 * @return       признак успешности разбора
	 *
	 */
	static __NTS_INLINE__ bool __nts_subject__(const char * text, x509::name_t & result) noexcept {
		// Если строки имени нет
		if((text == nullptr) || (text[0] == '\0'))
			// Выводим отказ разбора
			return false;
		// Смещение разбора строки
		size_t offset = 0;
		// Разбираемое имя
		x509::name_t name;
		// Строка имени
		const string source(text);
		/**
		 * Разбираем составляющие имени, разделённые слэшем
		 */
		while(offset < source.size()){
			// Пропускаем разделитель
			if(source[offset] == '/')
				// Переходим к следующему знаку
				offset++;
			// Конец текущей составляющей
			const size_t end = source.find('/', offset);
			// Длина текущей составляющей
			const size_t length = ((end == string::npos) ? (source.size() - offset) : (end - offset));
			// Если составляющая пустая
			if(length == 0)
				// Прерываем разбор
				break;
			// Составляющая имени
			const string item = source.substr(offset, length);
			// Позиция знака равенства
			const size_t equal = item.find('=');
			// Если знака равенства нет
			if(equal == string::npos)
				// Выводим отказ разбора
				return false;
			// Короткое обозначение признака
			const string shortName = item.substr(0, equal);
			// Значение признака
			const string value = item.substr(equal + 1);
			// Опознаватель признака
			const char * oid = nullptr;
			// Если признак CN
			if(shortName == "CN")
				// Опознаватель CN
				oid = "2.5.4.3";
			// Иначе если признак C
			else if(shortName == "C")
				// Опознаватель C
				oid = "2.5.4.6";
			// Иначе если признак L
			else if(shortName == "L")
				// Опознаватель L
				oid = "2.5.4.7";
			// Иначе если признак ST
			else if(shortName == "ST")
				// Опознаватель ST
				oid = "2.5.4.8";
			// Иначе если признак O
			else if(shortName == "O")
				// Опознаватель O
				oid = "2.5.4.10";
			// Иначе если признак OU
			else if(shortName == "OU")
				// Опознаватель OU
				oid = "2.5.4.11";
			// Иначе если признак emailAddress
			else if(shortName == "emailAddress")
				// Опознаватель emailAddress
				oid = "1.2.840.113549.1.9.1";
			// Иначе признак неизвестен
			else return false;
			// Признак имени
			x509::attribute_t attribute;
			// Вид записи значения признака
			attribute.type = asn1::tag_t::UTF8_STRING;
			// Опознаватель признака
			attribute.oid = oid;
			// Значение признака
			attribute.value = value;
			// Составляющая имени
			vector <x509::attribute_t> part;
			// Приписываем признак составляющей
			part.push_back(attribute);
			// Приписываем составляющую имени
			name.parts.push_back(part);
			// Если конец строки не найден
			if(end == string::npos)
				// Прерываем разбор
				break;
			// Переходим к следующей составляющей
			offset = end;
		}
		// Если составляющих имени нет
		if(name.parts.empty())
			// Выводим отказ разбора
			return false;
		// Запоминаем разобранное имя
		result = name;
		// Выводим успешность разбора
		return true;
	}
	/**
	 * @brief Функция выработки случайного порядкового номера
	 *
	 * @param result место, в которое помещается порядковый номер
	 * @return       признак успешности выработки
	 *
	 */
	static __NTS_INLINE__ bool __nts_serial__(vector <uint8_t> & result) noexcept {
		// Отводим место под порядковый номер
		result.assign(16, 0);
		// Если случайные байты выработать не удалось
		if(!entropy::bytes(result.data(), result.size()))
			// Выводим отказ выработки
			return false;
		// Старший бит снимаем: порядковый номер остаётся положительным
		result[0] &= 0x7F;
		// Если номер нулевой, ставим единицу
		if(result[0] == 0)
			// Единица в старшем байте
			result[0] = 1;
		// Выводим успешность выработки
		return true;
	}
	/**
	 * @brief Функция вывода сертификата текстом в виде openssl
	 *
	 * @param certificate выводимый сертификат
	 *
	 */
	static __NTS_INLINE__ void __nts_print_certificate__(const x509::certificate_t & certificate) noexcept {
		// Выводим заголовок сертификата
		cout << "Certificate:" << endl;
		// Выводим раздел сведений
		cout << "    Data:" << endl;
		// Выводим издание сертификата
		cout << "        Version: " << (static_cast <uint32_t> (certificate.release()) + 1) << endl;
		// Порядковый номер сертификата
		const view_t & number = certificate.number();
		// Выводим заголовок порядкового номера
		cout << "        Serial Number:" << endl;
		// Выводим порядковый номер
		cout << "            " << cli::hex(number.data, number.size) << endl;
		// Имя владельца сертификата
		string subject = "";
		// Если имя владельца собрать не удалось
		if(x509::text(certificate.subjects(), subject) != x509::error_t::NONE)
			// Подставляем пустое имя
			subject.clear();
		// Выводим имя владельца сертификата
		cout << "        Subject: " << subject << endl;
		// Имя издателя сертификата
		string issuer = "";
		// Если имя издателя собрать не удалось
		if(x509::text(certificate.issuers(), issuer) != x509::error_t::NONE)
			// Подставляем пустое имя
			issuer.clear();
		// Выводим имя издателя сертификата
		cout << "        Issuer: " << issuer << endl;
		// Начало и окончание срока действия
		int64_t before = 0, after = 0;
		// Извлекаем срок действия сертификата
		certificate.validity(before, after);
		// Выводим заголовок срока действия
		cout << "        Validity" << endl;
		// Выводим начало срока действия
		cout << "            Not Before: " << before << endl;
		// Выводим окончание срока действия
		cout << "            Not After : " << after << endl;
		// Выводим опознаватель алгоритма открытого ключа
		cout << "        Subject Public Key Info:" << endl;
		// Выводим опознаватель алгоритма ключа
		cout << "            Public Key Algorithm: " << certificate.key().algorithm << endl;
		// Если расширения сертификата есть
		if(!certificate.extension().empty()){
			// Выводим заголовок расширений
			cout << "        X509v3 extensions:" << endl;
			/**
			 * Перебираем расширения сертификата
			 */
			for(size_t i = 0; i < certificate.extension().size(); i++)
				// Выводим очередное расширение
				cout << "            " << certificate.extension()[i].oid << ": " << (certificate.extension()[i].critical ? "critical" : "") << endl;
		}
	}
	/**
	 * @brief Функция вывода запроса на сертификат текстом
	 *
	 * @param request выводимый запрос
	 *
	 */
	static __NTS_INLINE__ void __nts_print_request__(const x509::request_t & request) noexcept {
		// Выводим заголовок запроса
		cout << "Certificate Request:" << endl;
		// Выводим раздел сведений
		cout << "    Data:" << endl;
		// Имя владельца запроса
		string subject = "";
		// Если имя владельца собрать не удалось
		if(x509::text(request.subjects(), subject) != x509::error_t::NONE)
			// Подставляем пустое имя
			subject.clear();
		// Выводим имя владельца запроса
		cout << "        Subject: " << subject << endl;
		// Выводим опознаватель алгоритма открытого ключа
		cout << "        Subject Public Key Info:" << endl;
		// Выводим опознаватель алгоритма ключа
		cout << "            Public Key Algorithm: " << request.key().algorithm << endl;
	}
	/**
	 * @brief Функция разбора количества дней срока действия
	 *
	 * @param argc длина списка параметров
	 * @param argv список параметров
	 * @return     количество дней срока действия, тридцать по умолчанию
	 *
	 */
	static __NTS_INLINE__ int64_t __nts_days__(const int32_t argc, const char * const argv[]) noexcept {
		// Значение флага срока действия
		const char * days = cli::value(argc, argv, "-days");
		// Если срок действия не задан
		if((days == nullptr) || (days[0] == '\0'))
			// Срок действия по умолчанию
			return 30;
		// Разобранное количество дней
		const int64_t result = static_cast <int64_t> (::strtoll(days, nullptr, 10));
		// Выводим количество дней, не меньшее единицы
		return ((result < 1) ? 30 : result);
	}
};

/**
 * @brief Функция создания запроса на сертификат
 *
 * @param argc длина списка параметров
 * @param argv список параметров
 * @return     код выхода из команды
 *
 */
int32_t nts::cli::req(const int32_t argc, const char * const argv[]) noexcept {
	// Признак вывода запроса текстом
	const bool text = cli::flag(argc, argv, "-text");
	// Имя файла ключа
	const char * key = cli::value(argc, argv, "-key");
	// Имя файла вывода
	const char * out = cli::value(argc, argv, "-out");
	// Строка имени владельца
	const char * subj = cli::value(argc, argv, "-subj");
	// Пароль чтения ключа
	string passin = "";
	// Если пароль чтения получить не удалось
	if(!::__nts_password__(cli::value(argc, argv, "-passin"), passin)){
		// Печатаем сообщение об отказе получения пароля
		cout << "Failed to get the password" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Алгоритм хеширования подписи запроса
	const digest::hash_t hash = ::__nts_hash_kind__(argc, argv);
	// Если ключ либо вывод не заданы
	if(((key == nullptr) || (key[0] == '\0')) || ((out == nullptr) || (out[0] == '\0'))){
		// Печатаем подсказку команды
		cout << "usage: a-nts req -new -key file -out file -subj \"/C=RU/CN=name\" [-sha256] [-addext name=value ...]" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Подписывающий ключ запроса
	keys::signer_t signer;
	// Если подписывающий ключ подготовить не удалось
	if(!::__nts_prepare_signer__(key, passin, signer)){
		// Печатаем сообщение об отказе подготовки ключа
		cout << "Failed to prepare the key" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Имя владельца запроса
	x509::name_t subject;
	// Если имя владельца собрать не удалось
	if(!::__nts_subject__(subj, subject)){
		// Печатаем сообщение об отказе разбора имени
		cout << "Failed to parse the subject name" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Разобранный ключ запроса
	keys::key_t decoded;
	// Область прочитанного файла ключа
	vector <uint8_t> bytes;
	// Если ключ прочитать не удалось
	if(!cli::readBytes(key, bytes)){
		// Печатаем сообщение об отказе чтения
		cout << "Failed to read the key" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Текст записи ключа
	const string keyText(reinterpret_cast <const char *> (bytes.data()), bytes.size());
	// Пароль последовательностью октетов
	const view_t secret(reinterpret_cast <const uint8_t *> (passin.data()), passin.size());
	// Если ключ разобрать не удалось
	if(keys::decode(keyText, secret, decoded) != keys::error_t::NONE){
		// Печатаем сообщение об отказе разбора ключа
		cout << "Failed to parse the key" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Записываем SubjectPublicKeyInfo ключа
	vector <uint8_t> spki;
	// Сведения об открытом ключе запроса
	x509::key_t publicKey;
	// Если сведения об открытом ключе построить не удалось
	if(!::__nts_public_key__(decoded, spki, publicKey)){
		// Печатаем сообщение об отказе построения ключа
		cout << "Failed to build the public key info" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Хранилище DER-содержимого расширений запроса
	vector <vector <uint8_t>> extStorage;
	// Расширения запроса из флагов -addext
	vector <x509::extension_t> extensions;
	// Если расширения разобрать не удалось
	if(!::__nts_addext__(argc, argv, publicKey, extensions, extStorage)){
		// Печатаем сообщение об отказе разбора расширений
		cout << "Failed to parse the -addext extensions" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Записываем запрос в кодировке DER
	vector <uint8_t> der;
	// Если запрос записать не удалось
	if(x509::encode(subject, publicKey, extensions, signer, hash, der) != x509::error_t::NONE){
		// Печатаем сообщение об отказе записи запроса
		cout << "Failed to write the request" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Если запрос записать в файл не удалось
	if(!::__nts_write_record__(out, "CERTIFICATE REQUEST", der)){
		// Печатаем сообщение об отказе записи
		cout << "Failed to write the request" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Если запрошен вывод запроса текстом
	if(text){
		// Разобранный запрос
		x509::request_t request;
		// Если запрос разобрать не удалось
		if(request.parse(view_t(der.data(), der.size())) == x509::error_t::NONE)
			// Выводим запрос текстом
			::__nts_print_request__(request);
	}
	// Затираем пароль
	sys::wipe(passin);
	// Сообщаем об успешности команды
	return EXIT_SUCCESS;
}
/**
 * @brief Функция действий над списком отзыва
 *
 * @param argc длина списка параметров
 * @param argv список параметров
 * @return     код выхода из команды
 *
 */
int32_t nts::cli::crl(const int32_t argc, const char * const argv[]) noexcept {
	// Имя файла ввода
	const char * in = cli::value(argc, argv, "-in");
	// Признак вывода текстом
	const bool text = cli::flag(argc, argv, "-text");
	// Если ввод не задан
	if((in == nullptr) || (in[0] == '\0')){
		// Печатаем подсказку команды
		cout << "usage: a-nts crl -in list [-text]" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Тело записи списка отзыва
	vector <uint8_t> der;
	// Если список отзыва прочитать не удалось
	if(!::__nts_read_record__(in, "X509 CRL", der)){
		// Печатаем сообщение об отказе чтения списка
		cout << "Failed to read the revocation list" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Разобранный список отзыва
	x509::crl_t crl;
	// Если список отзыва разобрать не удалось
	if(crl.parse(view_t(der.data(), der.size())) != x509::error_t::NONE){
		// Печатаем сообщение об отказе разбора списка
		cout << "Failed to parse the revocation list" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Если запрошен вывод текстом
	if(text){
		// Выводим заголовок списка отзыва
		cout << "Certificate Revocation List (CRL):" << endl;
		// Имя издателя списка
		string issuer = "";
		// Если имя издателя собрать не удалось
		if(x509::text(crl.issuers(), issuer) != x509::error_t::NONE)
			// Подставляем пустое имя
			issuer.clear();
		// Выводим имя издателя списка
		cout << "        Issuer: " << issuer << endl;
		// Дата выпуска и следующего обновления
		int64_t thisUpdate = 0, nextUpdate = 0;
		// Извлекаем даты списка
		crl.updates(thisUpdate, nextUpdate);
		// Выводим дату выпуска
		cout << "        Last Update: " << thisUpdate << endl;
		// Выводим дату следующего обновления
		cout << "        Next Update: " << nextUpdate << endl;
		// Если отозванные сертификаты есть
		if(!crl.revoked().empty()){
			// Выводим заголовок отозванных сертификатов
			cout << "Revoked Certificates:" << endl;
			/**
			 * Перебираем отозванные сертификаты
			 */
			for(size_t i = 0; i < crl.revoked().size(); i++)
				// Выводим очередной отозванный номер
				cout << "    Serial Number: " << cli::hex(crl.revoked()[i].serial.data, crl.revoked()[i].serial.size) << endl;
		}
	}
	// Сообщаем об успешности команды
	return EXIT_SUCCESS;
}
/**
 * @brief Функция действий над сертификатом
 *
 * @param argc длина списка параметров
 * @param argv список параметров
 * @return     код выхода из команды
 *
 */
int32_t nts::cli::x509(const int32_t argc, const char * const argv[]) noexcept {
	// Признак вывода текстом
	const bool text = cli::flag(argc, argv, "-text");
	// Признак отказа от вывода записи
	const bool noout = cli::flag(argc, argv, "-noout");
	// Вид записи вывода: PEM по умолчанию, DER по флагу
	const char * outform = cli::value(argc, argv, "-outform");
	// Признак вывода записи в кодировке DER
	const bool derOut = ((outform != nullptr) && (::strcmp(outform, "DER") == 0));
	// Если вид вывода задан неверно
	if((outform != nullptr) && (outform[0] != '\0') && !derOut && (::strcmp(outform, "PEM") != 0)){
		// Печатаем подсказку команды
		cout << "usage: a-nts x509 -in certificate [-text] [-noout] [-outform DER|PEM]" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Имя файла ввода
	const char * in = cli::value(argc, argv, "-in");
	// Имя файла вывода
	const char * out = cli::value(argc, argv, "-out");
	// Признак работы с запросом на сертификат
	const bool byRequest = cli::flag(argc, argv, "-req");
	// Алгоритм хеширования подписи
	const digest::hash_t hash = ::__nts_hash_kind__(argc, argv);
	// Если запрошена работа с запросом
	if(byRequest){
		// Если ввод либо вывод не заданы
		if(((in == nullptr) || (in[0] == '\0')) || ((out == nullptr) || (out[0] == '\0'))){
			// Печатаем подсказку команды
			cout << "usage: a-nts x509 -req -in request -signkey key | -CA ca -CAkey ca.key -out certificate [-days days]" << endl;
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Тело записи запроса
		vector <uint8_t> der;
		// Если запрос прочитать не удалось
		if(!::__nts_read_record__(in, "CERTIFICATE REQUEST", der)){
			// Печатаем сообщение об отказе чтения запроса
			cout << "Failed to read the request" << endl;
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Разобранный запрос
		x509::request_t request;
		// Если запрос разобрать не удалось
		if(request.parse(view_t(der.data(), der.size())) != x509::error_t::NONE){
			// Печатаем сообщение об отказе разбора запроса
			cout << "Failed to parse the request" << endl;
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Начало и окончание срока действия
		const int64_t before = static_cast <int64_t> (::time(nullptr));
		// Окончание срока действия
		const int64_t after = before + (::__nts_days__(argc, argv) * 86400);
		// Порядковый номер сертификата
		vector <uint8_t> serial;
		// Если порядковый номер выработать не удалось
		if(!::__nts_serial__(serial)){
			// Печатаем сообщение об отказе выработки номера
			cout << "Failed to generate the serial number" << endl;
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Выпущенный сертификат
		vector <uint8_t> issued;
		// Имя ключа самоподписи
		const char * signkey = cli::value(argc, argv, "-signkey");
		// Имя сертификата издателя
		const char * caCert = cli::value(argc, argv, "-CA");
		// Имя ключа издателя
		const char * caKey = cli::value(argc, argv, "-CAkey");
		// Если задан ключ самоподписи
		if((signkey != nullptr) && (signkey[0] != '\0')){
			// Пароль чтения ключа
			string passin = "";
			// Подписывающий ключ
			keys::signer_t signer;
			// Если пароль чтения получить не удалось
			if(!::__nts_password__(cli::value(argc, argv, "-passin"), passin)){
				// Печатаем сообщение об отказе получения пароля
				cout << "Failed to get the password" << endl;
				// Сообщаем об отказе команды
				return EXIT_FAILURE;
			}
			// Если подписывающий ключ подготовить не удалось
			if(!::__nts_prepare_signer__(signkey, passin, signer)){
				// Печатаем сообщение об отказе подготовки ключа
				cout << "Failed to prepare the key" << endl;
				// Сообщаем об отказе команды
				return EXIT_FAILURE;
			}
			// Если самоподписанный сертификат выпустить не удалось
			if(x509::issueSelfSigned(request.subjects(), request.key(), signer, hash, view_t(serial.data(), serial.size()), before, after, request.extension(), issued) != x509::error_t::NONE){
				// Печатаем сообщение об отказе выпуска
				cout << "Failed to issue the certificate" << endl;
				// Сообщаем об отказе команды
				return EXIT_FAILURE;
			}
		// Иначе если заданы сертификат и ключ издателя
		} else if(((caCert != nullptr) && (caCert[0] != '\0')) && ((caKey != nullptr) && (caKey[0] != '\0'))) {
			// Тело записи сертификата издателя
			vector <uint8_t> caDer;
			// Если сертификат издателя прочитать не удалось
			if(!::__nts_read_record__(caCert, "CERTIFICATE", caDer)){
				// Печатаем сообщение об отказе чтения сертификата издателя
				cout << "Failed to read the issuer certificate" << endl;
				// Сообщаем об отказе команды
				return EXIT_FAILURE;
			}
			// Сертификат издателя
			x509::certificate_t issuer;
			// Если сертификат издателя разобрать не удалось
			if(issuer.parse(view_t(caDer.data(), caDer.size())) != x509::error_t::NONE){
				// Печатаем сообщение об отказе разбора сертификата издателя
				cout << "Failed to parse the issuer certificate" << endl;
				// Сообщаем об отказе команды
				return EXIT_FAILURE;
			}
			// Пароль чтения ключа
			string passin = "";
			// Подписывающий ключ издателя
			keys::signer_t signer;
			// Если пароль чтения получить не удалось
			if(!::__nts_password__(cli::value(argc, argv, "-passin"), passin)){
				// Печатаем сообщение об отказе получения пароля
				cout << "Failed to get the password" << endl;
				// Сообщаем об отказе команды
				return EXIT_FAILURE;
			}
			// Если подписывающий ключ издателя подготовить не удалось
			if(!::__nts_prepare_signer__(caKey, passin, signer)){
				// Печатаем сообщение об отказе подготовки ключа
				cout << "Failed to prepare the issuer key" << endl;
				// Сообщаем об отказе команды
				return EXIT_FAILURE;
			}
			// Если сертификат подписью издателя выпустить не удалось
			if(x509::issueByCA(request, issuer.subjects(), signer, hash, view_t(serial.data(), serial.size()), before, after, request.extension(), issued) != x509::error_t::NONE){
				// Печатаем сообщение об отказе выпуска
				cout << "Failed to issue the certificate" << endl;
				// Сообщаем об отказе команды
				return EXIT_FAILURE;
			}
		// Иначе ключ подписи не задан
		} else {
			// Печатаем подсказку команды
			cout << "usage: a-nts x509 -req -in request -signkey key | -CA ca -CAkey ca.key -out certificate" << endl;
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Если запрошен вывод в кодировке DER
		if(derOut){
			// Если тело сертификата записать не удалось
			if(!cli::writeBytes(out, issued.data(), issued.size())){
				// Печатаем сообщение об отказе записи
				cout << "Failed to write the certificate" << endl;
				// Сообщаем об отказе команды
				return EXIT_FAILURE;
			}
		// Иначе выводим обёртку PEM
		} else if(!::__nts_write_record__(out, "CERTIFICATE", issued)) {
			// Печатаем сообщение об отказе записи
			cout << "Failed to write the certificate" << endl;
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Если запрошен вывод текстом
		if(text){
			// Разобранный сертификат
			x509::certificate_t certificate;
			// Если сертификат разобрать не удалось
			if(certificate.parse(view_t(issued.data(), issued.size())) == x509::error_t::NONE)
				// Выводим сертификат текстом
				::__nts_print_certificate__(certificate);
		}
	// Иначе работаем с готовым сертификатом
	} else {
		// Если ввод не задан
		if((in == nullptr) || (in[0] == '\0')){
			// Печатаем подсказку команды
			cout << "usage: a-nts x509 -in certificate [-text] [-noout] [-outform DER|PEM]" << endl;
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Тело записи сертификата
		vector <uint8_t> der;
		// Если сертификат прочитать не удалось
		if(!::__nts_read_record__(in, "CERTIFICATE", der)){
			// Печатаем сообщение об отказе чтения сертификата
			cout << "Failed to read the certificate" << endl;
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Разобранный сертификат
		x509::certificate_t certificate;
		// Если сертификат разобрать не удалось
		if(certificate.parse(view_t(der.data(), der.size())) != x509::error_t::NONE){
			// Печатаем сообщение об отказе разбора сертификата
			cout << "Failed to parse the certificate" << endl;
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Если запрошен вывод текстом
		if(text)
			// Выводим сертификат текстом
			::__nts_print_certificate__(certificate);
		// Если вывод записи не запрещён
		if(!noout){
			// Если запрошен вывод в кодировке DER
			if(derOut){
				// Если тело сертификата записать не удалось
				if(!cli::writeBytes(out, der.data(), der.size())){
					// Печатаем сообщение об отказе записи
					cout << "Failed to write the certificate" << endl;
					// Сообщаем об отказе команды
					return EXIT_FAILURE;
				}
			// Иначе вывод задан файлом: пишем обёртку PEM
			} else if((out != nullptr) && (out[0] != '\0')) {
				// Если сертификат записать не удалось
				if(!::__nts_write_record__(out, "CERTIFICATE", der)){
					// Печатаем сообщение об отказе записи
					cout << "Failed to write the certificate" << endl;
					// Сообщаем об отказе команды
					return EXIT_FAILURE;
				}
			}
		}
	}
	// Сообщаем об успешности команды
	return EXIT_SUCCESS;
}
/**
 * @brief Функция выпуска сертификата удостоверяющим центром
 *
 * @param argc длина списка параметров
 * @param argv список параметров
 * @return     код выхода из команды
 *
 */
int32_t nts::cli::issueCa(const int32_t argc, const char * const argv[]) noexcept {
	// Имя файла запроса
	const char * in = cli::value(argc, argv, "-in");
	// Имя файла вывода
	const char * out = cli::value(argc, argv, "-out");
	// Имя сертификата издателя
	const char * caCert = cli::value(argc, argv, "-cert");
	// Имя ключа издателя
	const char * caKey = cli::value(argc, argv, "-keyfile");
	// Если параметры команды не заданы
	if(((in == nullptr) || (in[0] == '\0')) || ((out == nullptr) || (out[0] == '\0')) || ((caCert == nullptr) || (caCert[0] == '\0')) || ((caKey == nullptr) || (caKey[0] == '\0'))){
		// Печатаем подсказку команды
		cout << "usage: a-nts ca -in request -cert ca -keyfile ca.key -out certificate [-days days]" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Тело записи запроса
	vector <uint8_t> der;
	// Если запрос прочитать не удалось
	if(!::__nts_read_record__(in, "CERTIFICATE REQUEST", der)){
		// Печатаем сообщение об отказе чтения запроса
		cout << "Failed to read the request" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Разобранный запрос
	x509::request_t request;
	// Если запрос разобрать не удалось
	if(request.parse(view_t(der.data(), der.size())) != x509::error_t::NONE){
		// Печатаем сообщение об отказе разбора запроса
		cout << "Failed to parse the request" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Тело записи сертификата издателя
	vector <uint8_t> caDer;
	// Если сертификат издателя прочитать не удалось
	if(!::__nts_read_record__(caCert, "CERTIFICATE", caDer)){
		// Печатаем сообщение об отказе чтения сертификата издателя
		cout << "Failed to read the issuer certificate" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Сертификат издателя
	x509::certificate_t issuer;
	// Если сертификат издателя разобрать не удалось
	if(issuer.parse(view_t(caDer.data(), caDer.size())) != x509::error_t::NONE){
		// Печатаем сообщение об отказе разбора сертификата издателя
		cout << "Failed to parse the issuer certificate" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Пароль чтения ключа
	string passin = "";
	// Подписывающий ключ издателя
	keys::signer_t signer;
	// Если пароль чтения получить не удалось
	if(!::__nts_password__(cli::value(argc, argv, "-passin"), passin)){
		// Печатаем сообщение об отказе получения пароля
		cout << "Failed to get the password" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Если подписывающий ключ издателя подготовить не удалось
	if(!::__nts_prepare_signer__(caKey, passin, signer)){
		// Печатаем сообщение об отказе подготовки ключа
		cout << "Failed to prepare the issuer key" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Алгоритм хеширования подписи
	const digest::hash_t hash = ::__nts_hash_kind__(argc, argv);
	// Начало срока действия
	const int64_t before = static_cast <int64_t> (::time(nullptr));
	// Окончание срока действия
	const int64_t after = before + (::__nts_days__(argc, argv) * 86400);
	// Порядковый номер сертификата
	vector <uint8_t> serial;
	// Если порядковый номер выработать не удалось
	if(!::__nts_serial__(serial)){
		// Печатаем сообщение об отказе выработки номера
		cout << "Failed to generate the serial number" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Выпущенный сертификат
	vector <uint8_t> issued;
	// Если сертификат выпустить не удалось
	if(x509::issueByCA(request, issuer.subjects(), signer, hash, view_t(serial.data(), serial.size()), before, after, request.extension(), issued) != x509::error_t::NONE){
		// Печатаем сообщение об отказе выпуска
		cout << "Failed to issue the certificate" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Если сертификат записать не удалось
	if(!::__nts_write_record__(out, "CERTIFICATE", issued)){
		// Печатаем сообщение об отказе записи
		cout << "Failed to write the certificate" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Затираем пароль
	sys::wipe(passin);
	// Сообщаем об успешности команды
	return EXIT_SUCCESS;
}
/**
 * @brief Функция действий над контейнером PKCS #12
 *
 * @param argc длина списка параметров
 * @param argv список параметров
 * @return     код выхода из команды
 *
 */
int32_t nts::cli::pkcs12(const int32_t argc, const char * const argv[]) noexcept {
	// Имя файла ввода
	const char * in = cli::value(argc, argv, "-in");
	// Имя файла вывода ключа
	const char * out = cli::value(argc, argv, "-out");
	// Если ввод не задан
	if((in == nullptr) || (in[0] == '\0')){
		// Печатаем подсказку команды
		cout << "usage: a-nts pkcs12 -in container -passin password -out key" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Пароль контейнера
	string passin = "";
	// Если пароль получить не удалось
	if(!::__nts_password__(cli::value(argc, argv, "-passin"), passin)){
		// Печатаем сообщение об отказе получения пароля
		cout << "Failed to get the password" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Область прочитанного контейнера
	vector <uint8_t> bytes;
	// Если контейнер прочитать не удалось
	if(!cli::readBytes(in, bytes)){
		// Печатаем сообщение об отказе чтения
		cout << "Failed to read the container" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Разобранный ключ контейнера
	keys::key_t key;
	// Цепочка сертификатов контейнера
	vector <vector <uint8_t>> chain;
	// Пароль последовательностью октетов
	const view_t secret(reinterpret_cast <const uint8_t *> (passin.data()), passin.size());
	// Если контейнер разобрать не удалось
	if(keys::decodePkcs12(view_t(bytes.data(), bytes.size()), secret, key, chain) != keys::error_t::NONE){
		// Печатаем сообщение об отказе разбора контейнера
		cout << "Failed to parse the container" << endl;
		// Сообщаем об отказе команды
		return EXIT_FAILURE;
	}
	// Если вывод ключа задан
	if((out != nullptr) && (out[0] != '\0')){
		// Текст записи ключа
		string text = "";
		// Если ключ записать в PEM не удалось
		if(keys::encode(key, keys::container_t::PRIVATE, text) != keys::error_t::NONE){
			// Печатаем сообщение об отказе записи ключа
			cout << "Failed to write the key" << endl;
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
		// Если ключ записать не удалось
		if(!cli::writeBytes(out, reinterpret_cast <const uint8_t *> (text.data()), text.size())){
			// Печатаем сообщение об отказе записи
			cout << "Failed to write the key" << endl;
			// Сообщаем об отказе команды
			return EXIT_FAILURE;
		}
	}
	// Затираем пароль
	sys::wipe(passin);
	// Сообщаем об успешности команды
	return EXIT_SUCCESS;
}
