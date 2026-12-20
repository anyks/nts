/**
 * @file pem.cpp
 * @date 2026-08-30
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
 * @brief Пример работы с записями в виде PEM — подлинность стороны связи откладывается
 *        в текст и поднимается из него обратно
 *
 * @details Хранятся ключ и цепочка сертификатов обёрнутыми по RFC 7468, а работает
 *          библиотека с записями в кодировке DER: здесь видно оба перехода - и запись
 *          подлинности в текст, и подъём её из текста в связь, которая с этой поднятой
 *          подлинностью рукопожатие и проходит
 *
 * @note Файлов образец не читает: ввода и вывода в библиотеке нет вовсе, а текст здесь
 *       держится в памяти ровно тем же, чем он был бы, прочитанный из файла
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные модули
 */
#include <string>
#include <vector>
#include <cstring>
#include <iostream>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "pem/pem.hpp"
#include "asn1/asn1.hpp"
#include "sign/gost.hpp"
#include "client/client.hpp"
#include "server/server.hpp"
#include "entropy/entropy.hpp"
#include "digest/streebog.hpp"
#include "curve/parameters.hpp"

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
	 * @brief Функция составления записи имени стороны сертификата
	 *
	 * @param writer составитель записи сертификата
	 * @param name   записываемое имя стороны сертификата
	 * @return       признак успешности составления записи имени
	 *
	 */
	bool __nts_title__(asn1::writer_t & writer, const string & name) noexcept {
		// Открываем набор записей имени стороны сертификата
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ составления записи имени
			return false;
		// Открываем множество свойств имени стороны
		if(!writer.open(asn1::tag_t::SET))
			// Выводим отказ составления записи имени
			return false;
		// Открываем набор записи свойства имени
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ составления записи имени
			return false;
		// Записываем опознаватель свойства общего имени
		if(!writer.oid("2.5.4.3"))
			// Выводим отказ составления записи имени
			return false;
		// Записываем значение общего имени стороны
		if(!writer.text(asn1::tag_t::UTF8_STRING, name))
			// Выводим отказ составления записи имени
			return false;
		// Закрываем набор записи свойства имени
		if(!writer.close())
			// Выводим отказ составления записи имени
			return false;
		// Закрываем множество свойств имени стороны
		if(!writer.close())
			// Выводим отказ составления записи имени
			return false;
		// Выводим итог закрытия набора записей имени стороны
		return writer.close();
	}
	/**
	 * @brief Функция выработки подлинности стороны связи
	 *
	 * @param name   общее имя стороны выработанного сертификата
	 * @param result подлинность, в которую помещается итог выработки
	 * @return       признак успешности выработки подлинности стороны
	 *
	 * @note Сертификат выходит самоподписанным: связь доверие к издателю не проверяет,
	 *       а подпись владения ключом сличается именно с этим сертификатом
	 *
	 */
	bool __nts_identity__(const string & name, context::credential_t & result) noexcept {
		// Эллиптическая кривая ключа стороны связи
		curve::curve_t curve;
		// Если кривую ключа стороны связи завести не удалось
		if(!curve::parameters("1.2.643.2.2.35.1", curve))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Секретный ключ стороны связи
		math::number_t number;
		// Если секретный ключ стороны связи выработать не удалось
		if(!entropy::number(curve.order(), number) || curve.order().zero(number))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Занимаем место под секретный ключ стороны связи
		result.secret.assign(curve.size(), 0);
		// Если секретный ключ стороны связи записать не удалось
		if(!curve.order().store(number, result.secret.data(), curve.size()))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Объект модуля электронной подписи
		sign::gost_t gost;
		// Если эллиптическую кривую подписи установить не удалось
		if(!gost.start(curve))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Если секретный ключ подписи установить не удалось
		if(!gost.secret(view_t(result.secret.data(), result.secret.size())))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Места, в которые помещаются координаты открытого ключа
		uint8_t x[32], y[32];
		// Если открытый ключ стороны связи получить не удалось
		if(!gost.key(x, y, curve.size()))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Место, в которое помещается запись открытого ключа
		uint8_t opened[64];
		/**
		 * Разворачиваем записи координат: раздел 4 RFC 9215 велит записывать их в
		 * сертификат от младшего байта к старшему
		 */
		for(size_t i = 0; i < curve.size(); i++){
			// Переносим очередной байт первой координаты
			opened[i] = x[curve.size() - i - 1];
			// Переносим очередной байт второй координаты
			opened[curve.size() + i] = y[curve.size() - i - 1];
		}
		// Составитель записи открытого ключа стороны
		asn1::writer_t key;
		// Если запись открытого ключа составить не удалось
		if(!key.octets(view_t(opened, curve.size() * 2)))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Получаем составленную запись открытого ключа
		const view_t element = key.data();
		// Составитель тела сертификата стороны связи
		asn1::writer_t body;
		// Открываем набор записей тела сертификата
		if(!body.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Открываем запись издания сертификата
		if(!body.open(asn1::cls_t::CONTEXT, 0))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Записываем издание сертификата
		if(!body.integer(2))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Закрываем запись издания сертификата
		if(!body.close())
			// Выводим отказ выработки подлинности стороны
			return false;
		// Записываем порядковый номер сертификата
		if(!body.integer(1))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Открываем набор записи алгоритма подписи сертификата
		if(!body.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Записываем опознаватель алгоритма подписи сертификата
		if(!body.oid("1.2.643.7.1.1.3.2"))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Закрываем набор записи алгоритма подписи сертификата
		if(!body.close())
			// Выводим отказ выработки подлинности стороны
			return false;
		// Если имя издателя сертификата записать не удалось
		if(!__nts_title__(body, name))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Открываем набор записи срока действия сертификата
		if(!body.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Записываем начало срока действия сертификата
		if(!body.time(asn1::tag_t::UTC_TIME, 1767225600))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Записываем окончание срока действия сертификата
		if(!body.time(asn1::tag_t::UTC_TIME, 2082758400))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Закрываем набор записи срока действия сертификата
		if(!body.close())
			// Выводим отказ выработки подлинности стороны
			return false;
		// Если имя владельца сертификата записать не удалось
		if(!__nts_title__(body, name))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Открываем набор сведений об открытом ключе
		if(!body.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Открываем набор записи алгоритма открытого ключа
		if(!body.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Записываем опознаватель алгоритма открытого ключа
		if(!body.oid("1.2.643.7.1.1.1.1"))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Открываем набор настроек алгоритма открытого ключа
		if(!body.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Записываем опознаватель набора параметров кривой
		if(!body.oid("1.2.643.2.2.35.1"))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Закрываем набор настроек алгоритма открытого ключа
		if(!body.close())
			// Выводим отказ выработки подлинности стороны
			return false;
		// Закрываем набор записи алгоритма открытого ключа
		if(!body.close())
			// Выводим отказ выработки подлинности стороны
			return false;
		// Записываем разряды открытого ключа стороны связи
		if(!body.bits(element))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Закрываем набор сведений об открытом ключе
		if(!body.close())
			// Выводим отказ выработки подлинности стороны
			return false;
		// Закрываем набор записей тела сертификата
		if(!body.close())
			// Выводим отказ выработки подлинности стороны
			return false;
		// Получаем составленное тело сертификата
		const view_t tbs = body.data();
		// Место, в которое помещается хеш тела сертификата
		uint8_t hash[32];
		// Если хеш тела сертификата выработать не удалось
		if(!digest::streebog(digest::type_t::SHORT, tbs, hash, sizeof(hash), digest::order_t::VECTOR))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Место, в которое помещается подпись тела сертификата
		uint8_t signature[math::NUMBER_SIZE * 2];
		// Если подпись тела сертификата выработать не удалось
		if(!gost.make(view_t(hash, sizeof(hash)), signature))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Место, в которое помещается подпись в записи сертификата
		uint8_t reversed[64];
		/**
		 * Переставляем частей подписи: раздел 2 RFC 9215 велит записывать в
		 * сертификат сперва число s, а затем число r
		 */
		::memcpy(reversed, signature + curve.size(), curve.size());
		// Переносим вторую часть подписи сертификата
		::memcpy(reversed + curve.size(), signature, curve.size());
		// Составитель записи сертификата стороны связи
		asn1::writer_t writer;
		// Открываем набор записей сертификата
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Разборщик составленного тела сертификата
		asn1::Reader reader(tbs);
		// Разбираемый элемент тела сертификата
		asn1::element_t item;
		// Если составленное тело сертификата разобрать не удалось
		if(!reader.next(asn1::tag_t::SEQUENCE, item))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Записываем тело сертификата стороны связи
		if(!writer.element(asn1::cls_t::UNIVERSAL, true, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), item.content))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Открываем набор записи алгоритма подписи сертификата
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Записываем опознаватель алгоритма подписи сертификата
		if(!writer.oid("1.2.643.7.1.1.3.2"))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Закрываем набор записи алгоритма подписи сертификата
		if(!writer.close())
			// Выводим отказ выработки подлинности стороны
			return false;
		// Записываем подпись тела сертификата
		if(!writer.bits(view_t(reversed, curve.size() * 2)))
			// Выводим отказ выработки подлинности стороны
			return false;
		// Закрываем набор записей сертификата
		if(!writer.close())
			// Выводим отказ выработки подлинности стороны
			return false;
		// Получаем составленную запись сертификата
		const view_t data = writer.data();
		// Сбрасываем цепочки сертификатов стороны связи
		result.chain.clear();
		// Добавляем составленный сертификат в цепочку стороны связи
		result.chain.push_back(vector <uint8_t> (data.data, data.data + data.size));
		// Выводим успешность выработки подлинности стороны связи
		return true;
	}
	/**
	 * @brief Функция передачи накопленных байтов между сторонами связи
	 *
	 * @param client связь стороны клиента
	 * @param server связь стороны сервера
	 * @return       признак того, что байты между сторонами передавались
	 *
	 */
	bool __nts_pump__(client::context_t & client, server::context_t & server) noexcept {
		// Признак того, что байты между сторонами передавались
		bool moved = false;
		// Получаем байты, отправляемые клиентом
		view_t data = client.output();
		// Если клиенту есть что отправить серверу
		if(data.size > 0){
			// Переносим отправляемых байтов
			const vector <uint8_t> buffer(data.data, data.data + data.size);
			// Снимаем отправленные байты с накопителя клиента
			client.consume(buffer.size());
			// Подаём отправленных байтов серверу
			server.push(view_t(buffer.data(), buffer.size()));
			// Запоминаем, что байты между сторонами передавались
			moved = true;
		}
		// Получаем байты, отправляемые сервером
		data = server.output();
		// Если серверу есть что отправить клиенту
		if(data.size > 0){
			// Переносим отправляемых байтов
			const vector <uint8_t> buffer(data.data, data.data + data.size);
			// Снимаем отправленные байты с накопителя сервера
			server.consume(buffer.size());
			// Подаём отправленных байтов клиенту
			client.push(view_t(buffer.data(), buffer.size()));
			// Запоминаем, что байты между сторонами передавались
			moved = true;
		}
		// Выводим признак того, что байты между сторонами передавались
		return moved;
	}
	/**
	 * @brief Функция составления обёртки секретного ключа по RFC 5958
	 *
	 * @param secret оборачиваемый секретный ключ
	 * @param result место, в которое помещается составленная обёртка
	 * @return       признак успешности составления обёртки секретного ключа
	 *
	 * @note Само число ключа ложится в обёртку порядком от младшего байта к старшему -
	 *       тем же, каким записаны у ГОСТ и все прочие числа ключевого вещества
	 *
	 */
	bool __nts_wrap__(const vector <uint8_t> & secret, vector <uint8_t> & result) noexcept {
		// Число ключа порядком от младшего байта к старшему
		const vector <uint8_t> reversed(secret.rbegin(), secret.rend());
		// Составитель записи самого числа ключа
		asn1::writer_t body;
		// Если записать число ключа не удалось
		if(!body.octets(view_t(reversed.data(), reversed.size())))
			// Выводим отказ составления обёртки секретного ключа
			return false;
		// Составитель обёртки секретного ключа
		asn1::writer_t writer;
		// Открываем набор записей обёртки секретного ключа
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ составления обёртки секретного ключа
			return false;
		// Записываем издание обёртки секретного ключа
		if(!writer.integer(0))
			// Выводим отказ составления обёртки секретного ключа
			return false;
		// Открываем набор записи алгоритма ключа
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ составления обёртки секретного ключа
			return false;
		// Записываем опознаватель алгоритма ключа
		if(!writer.oid("1.2.643.7.1.1.1.1"))
			// Выводим отказ составления обёртки секретного ключа
			return false;
		// Записываем опознаватель набора параметров кривой ключа
		if(!writer.oid("1.2.643.2.2.35.1"))
			// Выводим отказ составления обёртки секретного ключа
			return false;
		// Закрываем набор записи алгоритма ключа
		if(!writer.close())
			// Выводим отказ составления обёртки секретного ключа
			return false;
		// Записываем само число ключа
		if(!writer.octets(body.data()))
			// Выводим отказ составления обёртки секретного ключа
			return false;
		// Закрываем набор записей обёртки секретного ключа
		if(!writer.close())
			// Выводим отказ составления обёртки секретного ключа
			return false;
		// Получаем составленную обёртку секретного ключа
		const view_t data = writer.data();
		// Помещаем составленную обёртку в итог
		result.assign(data.data, data.data + data.size);
		// Выводим успешность составления обёртки секретного ключа
		return true;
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
	// Подлинность стороны сервера
	context::credential_t credentials;
	// Если подлинность стороны сервера выработать не удалось
	if(!__nts_identity__("anyks.com", credentials)){
		// Выводим сообщение об отказе выработки подлинности
		cout << "Failed to produce the server identity" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Набор записей, откладываемых в текст
	vector <pem::block_t> blocks(2);
	// Устанавливаем метку записи секретного ключа
	blocks[0].label = pem::PEM_SECRET;
	// Если обёртку секретного ключа составить не удалось
	if(!__nts_wrap__(credentials.secret, blocks[0].data)){
		// Выводим сообщение об отказе составления обёртки ключа
		cout << "Failed to build the secret key wrapper" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Устанавливаем метку записи сертификата
	blocks[1].label = pem::PEM_CERTIFICATE;
	// Устанавливаем тело записи сертификата
	blocks[1].data = credentials.chain[0];
	// Текст, в который откладывается подлинность стороны сервера
	string text = "# Server party identity\n";
	// Если отложить подлинность в текст не удалось
	if(pem::encode(blocks, text) != pem::error_t::NONE){
		// Выводим сообщение об отказе записи подлинности
		cout << "Failed to encode the server identity into text" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим отложенный в текст вид подлинности стороны сервера
	cout << text << endl;
	// Подлинность, поднятая из текста
	context::credential_t restored;
	// Поднимаем секретного ключа из текста
	const pem::error_t secret = pem::secret(text, restored.secret);
	// Поднимаем цепочки сертификатов из текста
	const pem::error_t chain = pem::certificates(text, restored.chain);
	// Если поднять подлинность из текста не удалось
	if((secret != pem::error_t::NONE) || (chain != pem::error_t::NONE)){
		// Выводим сообщение об отказе подъёма подлинности
		cout << "Failed to decode the identity from text: " << pem::name(secret) << " and " << pem::name(chain) << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим итог сличения поднятого секретного ключа с отложенным
	cout << "Secret key  : " << ((restored.secret == credentials.secret) ? "decoded to the same number as encoded" : "decoded to a different number") << endl;
	// Выводим итог сличения поднятой цепочки сертификатов с отложенной
	cout << "Chain         : " << ((restored.chain == credentials.chain) ? "decoded to the same bytes as encoded" : "decoded to different bytes") << endl;
	// Выводим итог подъёма зашифрованного секретного ключа
	cout << "Locked key : " << pem::name(pem::secret("-----BEGIN ENCRYPTED PRIVATE KEY-----\nQU5ZS1M=\n-----END ENCRYPTED PRIVATE KEY-----\n", restored.secret)) << endl;
	// Связь стороны клиента
	client::context_t client;
	// Связь стороны сервера
	server::context_t server;
	/**
	 * Умолчания связи - классика без ГОСТ, как у браузеров: кому нужен ГОСТ, тот
	 * объявляет кривые, наборы и схемы подписи сам. Здесь ГОСТ объявляется как
	 * единственный вариант: перечни заменяются целиком обеим сторонам связи
	 */
	client.groups({extension::group_t::GC512C, extension::group_t::GC256A});
	// Устанавливаем группы серверу
	server.groups({extension::group_t::GC512C, extension::group_t::GC256A});
	// Устанавливаем наборы клиенту
	client.suites({protect::suite_t::KUZNYECHIK_MGM_L, protect::suite_t::MAGMA_MGM_L});
	// Устанавливаем наборы серверу
	server.suites({protect::suite_t::KUZNYECHIK_MGM_L, protect::suite_t::MAGMA_MGM_L});
	// Устанавливаем схемы подписи клиенту
	client.schemes({
		extension::scheme_t::S256A, extension::scheme_t::S256B, extension::scheme_t::S256C, extension::scheme_t::S256D,
		extension::scheme_t::S512A, extension::scheme_t::S512B, extension::scheme_t::S512C
	});
	// Устанавливаем схемы подписи серверу
	server.schemes({
		extension::scheme_t::S256A, extension::scheme_t::S256B, extension::scheme_t::S256C, extension::scheme_t::S256D,
		extension::scheme_t::S512A, extension::scheme_t::S512B, extension::scheme_t::S512C
	});
	// Устанавливаем стороне сервера подлинность, поднятую из текста
	server.credential(restored);
	// Устанавливаем имя узла, запрашиваемого клиентом у сервера
	client.name("anyks.com");
	// Если связь сторон завести не удалось
	if((server.start() != context::error_t::NONE) || (client.start() != context::error_t::NONE)){
		// Выводим сообщение об отказе заведения связи
		cout << "Failed to establish the parties' connection" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Число кругов передачи байтов между сторонами связи
	size_t rounds = 0;
	/**
	 * Передаём байтов между сторонами, пока им есть что сказать
	 */
	while((rounds < 16) && __nts_pump__(client, server))
		// Считаем круги передачи байтов между сторонами
		rounds++;
	// Выводим итог рукопожатия связи с подлинностью, поднятой из текста
	cout << "Handshake     : " << (client.established() ? "completed with the identity decoded from text" : "failed") << endl;
	// Выходим из приложения с признаком успеха
	return (client.established() ? EXIT_SUCCESS : EXIT_FAILURE);
}
