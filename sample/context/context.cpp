/**
 * @file context.cpp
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
 * @brief Пример работы с фасадами связи протокола TLS 1.3 — рукопожатие клиента и
 *        сервера, обмен прикладными данными и закрытие связи
 *
 * @details Обе стороны ведутся в одном приложении, а связь между ними - передача
 *          накопленных байтов из рук в руки. Сети в образце нет вовсе: фасады ввода и
 *          вывода не ведут, и что за среда между сторонами - им безразлично
 *
 * @note Сертификат сервера здесь вырабатывается на месте и подписан сам собою: связь
 *       доверие к издателю не проверяет, оставляя это решение тому, кто её ведёт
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
#include "asn1/asn1.hpp"
#include "sign/gost.hpp"
#include "sys/wipe.hpp"
#include "sys/vault.hpp"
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
	// Связь стороны клиента
	client::context_t client;
	// Связь стороны сервера
	server::context_t server;
	/**
	 * Умолчания связи - классика без ГОСТ, как у браузеров: кому нужен ГОСТ, тот
	 * объявляет кривые, наборы и схемы подписи сам. Здесь ГОСТ объявляется как
	 * поддержка: дописывается впереди умолчания, снятого получателями перечней, и
	 * обе стороны его понимают - оттого и выбирают его; собеседник без ГОСТ выбрал бы
	 * классику из того же перечня
	 */
	vector <extension::group_t> groups = client.groups();
	// Запоминаем наборы шифрования связи умолчаний
	vector <protect::suite_t> suites = client.suites();
	// Запоминаем схемы подписи связи умолчаний
	vector <extension::scheme_t> schemes = client.schemes();
	// Дописываем кривые обмена ключами ГОСТ впереди классических
	groups.insert(groups.begin(), {extension::group_t::GC512C, extension::group_t::GC256A});
	// Дописываем наборы шифрования ГОСТ впереди классических
	suites.insert(suites.begin(), {protect::suite_t::KUZNYECHIK_MGM_L, protect::suite_t::MAGMA_MGM_L});
	// Дописываем схемы подписи ГОСТ впереди классических
	schemes.insert(schemes.begin(), {
		extension::scheme_t::S256A, extension::scheme_t::S256B, extension::scheme_t::S256C, extension::scheme_t::S256D,
		extension::scheme_t::S512A, extension::scheme_t::S512B, extension::scheme_t::S512C
	});
	// Устанавливаем перечни обеим сторонам связи
	client.groups(groups);
	// Устанавливаем перечень групп серверу
	server.groups(groups);
	// Устанавливаем перечень наборов клиенту
	client.suites(suites);
	// Устанавливаем перечень наборов серверу
	server.suites(suites);
	// Устанавливаем перечень схем клиенту
	client.schemes(schemes);
	// Устанавливаем перечень схем серверу
	server.schemes(schemes);
	// Устанавливаем подлинность стороны сервера
	server.credential(credentials);
	// Устанавливаем имя узла, запрашиваемого клиентом у сервера
	client.name("anyks.com");
	/**
	 * Упреждающие данные дозволяются билетом: раздел 4.6.1 RFC 8446 велит объявлять их
	 * предел расширением билета, и без него будущая связь упреждения не предложит
	 */
	server.advance(true, 4096);
	/**
	 * Классы затирания памяти связи: умолчание - только секреты рукопожатия и ключи,
	 * их затирание одноразово и дёшево. Кому принятые данные - тайна, тот добавляет
	 * класс PLAINTEXT: открытый текст записей затирается между записями, после выдачи
	 * вызовом read и при закрытии - на каждую запись, как SSL_OP_CLEANSE_PLAINTEXT у
	 * OpenSSL. Копия, выданная read, - потребителя: её затирание за ним (sys::wipe)
	 */
	client.wiping({context::wiping_t::SECRETS, context::wiping_t::PLAINTEXT});
	// Устанавливаем классы затирания памяти серверу
	server.wiping({context::wiping_t::SECRETS, context::wiping_t::PLAINTEXT});
	// Если связь стороны сервера завести не удалось
	if(server.start() != context::error_t::NONE){
		// Выводим сообщение об отказе заведения связи
		cout << "Failed to establish the server party connection" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Если связь стороны клиента завести не удалось
	if(client.start() != context::error_t::NONE){
		// Выводим сообщение об отказе заведения связи
		cout << "Failed to establish the client party connection" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим размер приветствия, сложенного клиентом в накопитель
	cout << "ClientHello: " << client.output().size << " bytes" << endl;
	// Число кругов передачи байтов между сторонами связи
	size_t rounds = 0;
	/**
	 * Передаём байтов между сторонами, пока им есть что сказать
	 */
	while((rounds < 16) && __nts_pump__(client, server))
		// Считаем круги передачи байтов между сторонами
		rounds++;
	// Если рукопожатие сторонами связи не пройдено
	if(!client.established() || !server.established()){
		// Выводим сообщение об отказе рукопожатия
		cout << "Parties' handshake failed: " << static_cast <uint16_t> (client.error()) << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим число кругов передачи байтов, за которое прошло рукопожатие
	cout << "Handshake         : completed in " << rounds << " transfer rounds" << endl;
	// Выводим набор шифрования, согласованный сторонами связи
	cout << "Cipher suite      : 0x" << hex << uppercase << static_cast <uint16_t> (client.suite()) << dec << endl;
	// Выводим число сертификатов, предъявленных сервером клиенту
	cout << "Server chain      : " << client.peer().size() << " certificate" << endl;
	// Прикладные данные, отправляемые клиентом серверу
	const string request = "Request sent over the established connection";
	// Если прикладные данные клиента отправить не удалось
	if(client.write(view_t(reinterpret_cast <const uint8_t *> (request.data()), request.size())) != context::error_t::NONE){
		// Выводим сообщение об отказе отправки прикладных данных
		cout << "Failed to send client application data" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Передаём байтов между сторонами связи
	__nts_pump__(client, server);
	// Накопитель, в который помещаются принятые прикладные данные
	vector <uint8_t> received;
	// Получаем принятых сервером прикладных данных
	server.read(received);
	// Выводим принятые сервером прикладные данные
	cout << "Server received   : " << string(received.begin(), received.end()) << endl;
	// Прикладные данные, отправляемые сервером клиенту
	const string answer = "Response sent over the established connection";
	// Если прикладные данные сервера отправить не удалось
	if(server.write(view_t(reinterpret_cast <const uint8_t *> (answer.data()), answer.size())) != context::error_t::NONE){
		// Выводим сообщение об отказе отправки прикладных данных
		cout << "Failed to send server application data" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Передаём байтов между сторонами связи
	__nts_pump__(client, server);
	// Получаем принятых клиентом прикладных данных
	client.read(received);
	// Выводим принятые клиентом прикладные данные
	cout << "Client received   : " << string(received.begin(), received.end()) << endl;
	// Копия принятых данных - потребителя: разобрав, он затирает её сам
	sys::wipe(received);
	/**
	 * Сменяем ключевой материал сервером с просьбою о встречной смене:
	 * связь при этом не прерывается, а счётчик записей начинается заново
	 */
	if(server.update(true) != context::error_t::NONE){
		// Выводим сообщение об отказе смены ключевого материала
		cout << "Failed to update the server keying material" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Передаём смены ключей клиенту
	__nts_pump__(client, server);
	// Передаём встречной смены ключей серверу
	__nts_pump__(client, server);
	// Прикладные данные, отправляемые клиентом новыми ключами
	const string renewed = "Data sent with the new keys";
	// Если прикладные данные клиента отправить не удалось
	if(client.write(view_t(reinterpret_cast <const uint8_t *> (renewed.data()), renewed.size())) != context::error_t::NONE){
		// Выводим сообщение об отказе отправки прикладных данных
		cout << "Failed to send application data with new keys" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Передаём байтов между сторонами связи
	__nts_pump__(client, server);
	// Получаем принятых сервером прикладных данных
	server.read(received);
	// Выводим принятые сервером прикладные данные
	cout << "Key update        : " << string(received.begin(), received.end()) << endl;
	/**
	 * Выдаём билет возобновления связи: клиент предъявит его будущей
	 * связи вместо полного обмена ключами
	 */
	if(server.issue() != context::error_t::NONE){
		// Выводим сообщение об отказе выдачи билета
		cout << "Failed to issue a session resumption ticket" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Передаём билета возобновления связи клиенту
	__nts_pump__(client, server);
	// Если билет возобновления связи клиентом принят
	if(!client.tickets().empty())
		// Выводим сведения о принятом билете возобновления связи
		cout << "Resumption ticket: body " << client.tickets()[0].identity.size() << " bytes, key " << client.tickets()[0].secret.size() << " bytes, validity " << client.tickets()[0].lifetime << " seconds, lead time up to " << client.tickets()[0].advance << " bytes" << endl;
	/**
	 * Ключ билета живёт между вызовами, потому лежит не в обычной куче, а в укрытом
	 * хранилище (sys::Vault): подкачка запрещена, снимки памяти его не содержат, потомку
	 * после fork достаётся затёртым. Потребитель хранит билет как прежде - копия ключа тоже
	 * ложится в хранилище; свои байты в ключ кладутся через assign, а не присваиванием
	 */
	if(!client.tickets().empty()){
		// Сведения об укрытии хранилища: что состоялось на деле
		const sys::shelter_t shelter = sys::Vault::instance().shelter();
		// Печатаем, где лежит ключ билета и как он укрыт
		cout << "Ticket key in the vault: " << (sys::Vault::instance().owns(client.tickets()[0].secret.data()) ? "yes" : "no")
		     // Продолжаем сведения об укрытии хранилища: подкачка
		     << " (swapping disabled - " << (shelter.wired ? "yes" : "no")
		     // Продолжаем сведения об укрытии хранилища: снимки памяти
		     << ", outside memory snapshots - " << (shelter.hidden ? "yes" : "no")
		     // Продолжаем сведения об укрытии хранилища: наследник после fork
		     << ", wiped for the child - " << (shelter.forked ? "yes" : "no") << ")" << endl;
		// Своя копия билета у потребителя: ключ копируется в хранилище вместе с билетом
		context::ticket_t kept = client.tickets()[0];
		// Байты ключа из своего источника кладутся через assign: обычный vector сюда не присваивается
		const vector <uint8_t> raw(kept.secret.begin(), kept.secret.end());
		// Кладём байты ключа в хранилище через assign
		kept.secret.assign(raw.begin(), raw.end());
		// Печатаем итог
		cout << "Consumer ticket copy: key in the vault - " << (sys::Vault::instance().owns(kept.secret.data()) ? "yes" : "no") << endl;
	}
	// Закрываем связь стороной клиента
	client.close();
	// Передаём байтов между сторонами связи
	__nts_pump__(client, server);
	// Выводим состояние связи стороны сервера после закрытия
	cout << "Connection close  : " << ((server.state() == context::state_t::CLOSED) ? "server notified by client" : "alert did not arrive") << endl;
	// Если билета возобновления связи первая связь не выдала
	if(client.tickets().empty())
		// Выходим из приложения с признаком успеха
		return EXIT_SUCCESS;
	// Связь стороны клиента, возобновляющая прошлую
	client::context_t resumed;
	// Связь стороны сервера, признающая выданный билет
	server::context_t answered;
	// Возобновляемая связь ведётся теми же перечнями: билет годен лишь набору с тем же хешем
	resumed.groups(groups);
	// Устанавливаем группы возобновляемой связи серверу
	answered.groups(groups);
	// Устанавливаем наборы возобновляемой связи клиенту
	resumed.suites(suites);
	// Устанавливаем наборы возобновляемой связи серверу
	answered.suites(suites);
	// Устанавливаем схемы возобновляемой связи клиенту
	resumed.schemes(schemes);
	// Устанавливаем схемы возобновляемой связи серверу
	answered.schemes(schemes);
	// Устанавливаем подлинность стороны сервера
	answered.credential(credentials);
	// Устанавливаем билеты, признаваемые сервером
	answered.resume(server.tickets());
	// Устанавливаем приём упреждающих данных сервером
	answered.advance(true);
	// Предъявляем серверу билет, принятый прошлой связью
	resumed.resume(client.tickets()[0]);
	// Устанавливаем предложение упреждающих данных сервером
	resumed.advance(true);
	// Если связь стороны сервера завести не удалось
	if((answered.start() != context::error_t::NONE) || (resumed.start() != context::error_t::NONE)){
		// Выводим сообщение об отказе заведения связи
		cout << "Failed to establish a resumable connection" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Прикладные данные, отправляемые вместе с приветствием клиента
	const string early = "Early data sent before the server response";
	// Если упреждающие данные отправить не удалось
	if(resumed.write(view_t(reinterpret_cast <const uint8_t *> (early.data()), early.size())) != context::error_t::NONE){
		// Выводим сообщение об отказе отправки упреждающих данных
		cout << "Failed to send early data" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Сбрасываем числа кругов передачи байтов
	rounds = 0;
	/**
	 * Передаём байтов между сторонами, пока им есть что сказать
	 */
	while((rounds < 16) && __nts_pump__(resumed, answered))
		// Считаем круги передачи байтов между сторонами
		rounds++;
	// Если рукопожатие возобновляемой связи не прошло
	if(!resumed.established() || !answered.established()){
		// Выводим сообщение об отказе рукопожатия
		cout << "Resumable connection handshake failed" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	/**
	 * Выводим итог возобновления связи: сертификатов при возобновлении не бывает
	 * вовсе, а подлинность сторон подтверждена билетом
	 */
	cout << "Resumption        : " << (resumed.shared() ? "ticket accepted, certificates not needed" : "ticket not accepted, full handshake completed") << endl;
	// Получаем упреждающих данных, принятых сервером
	answered.read(received);
	// Выводим итог передачи упреждающих данных
	cout << "Early data: " << (resumed.accepted() ? string(received.begin(), received.end()) : string("rejected by server")) << endl;
	// Выходим из приложения с признаком успеха
	return EXIT_SUCCESS;
}
