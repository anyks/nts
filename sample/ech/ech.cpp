/**
 * @file ech.cpp
 * @date 2026-09-07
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
 * @brief Образец зашифрованного приветствия клиента ECH: сервер складывает конфигурацию для
 *        DNS, клиент прячет имя узла, сервер раскрывает внутреннее приветствие; затем отказ ECH
 *        с запасными конфигурациями и повтор связи
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные заголовочные файлы
 */
#include <string>
#include <vector>
#include <fstream>
#include <iostream>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "pem/pem.hpp"
#include "ech/ech.hpp"
#include "client/client.hpp"
#include "server/server.hpp"
#include "fingerprint/fingerprint.hpp"

/**
 * Подписываемся на стандартное пространство имён
 */
using namespace std;

/**
 * Пространство имён библиотеки
 */
using namespace nts;

/**
 * @brief Служебные объекты образца
 *
 */
namespace {
	/**
	 * Путь к набору ключей
	 */
	static const char * CORPUS = NTS_CORPUS;
	/**
	 * @brief Функция чтения файла целиком
	 *
	 * @param path путь к файлу
	 * @return     содержимое файла
	 *
	 */
	static vector <uint8_t> slurp(const string & path) noexcept {
		// Открываем файл на чтение
		ifstream file(path, ios::binary);
		// Содержимое файла
		vector <uint8_t> result;
		// Если файл открыт
		if(file.is_open())
			// Переносим содержимое
			result.assign(istreambuf_iterator <char> (file), istreambuf_iterator <char> ());
		// Выводим содержимое
		return result;
	}
	/**
	 * @brief Функция передачи байтов между сторонами связи
	 *
	 * @param client связь стороны клиента
	 * @param server связь стороны сервера
	 * @return       признак того, что байты передавались
	 *
	 */
	static bool __nts_pump__(client::context_t & client, server::context_t & server) noexcept {
		// Признак передачи
		bool moved = false;
		// Байты клиента
		view_t data = client.output();
		// Если клиенту есть что отправить
		if(data.size > 0){
			// Переносим байты
			const vector <uint8_t> buffer(data.data, data.data + data.size);
			// Снимаем байты с накопителя
			client.consume(buffer.size());
			// Подаём байты серверу
			server.push(view_t(buffer.data(), buffer.size()));
			// Запоминаем передачу
			moved = true;
		}
		// Байты сервера
		data = server.output();
		// Если серверу есть что отправить
		if(data.size > 0){
			// Переносим байты
			const vector <uint8_t> buffer(data.data, data.data + data.size);
			// Снимаем байты с накопителя
			server.consume(buffer.size());
			// Подаём байты клиенту
			client.push(view_t(buffer.data(), buffer.size()));
			// Запоминаем передачу
			moved = true;
		}
		// Выводим признак передачи
		return moved;
	}
	/**
	 * @brief Функция проведения связи с печатью итога
	 *
	 * @param title      заголовок случая
	 * @param client     связь стороны клиента
	 * @param server     связь стороны сервера
	 * @param credential подлинность сервера
	 * @return           результат заведения сторон
	 *
	 */
	static bool __nts_converse__(const char * title, client::context_t & client, server::context_t & server, const context::credential_t & credential) noexcept {
		// Подлинность сервера
		server.credential(credential);
		// Тайное имя узла у клиента
		client.name("secret.example");
		// Заводим стороны
		if((server.start() != context::error_t::NONE) || (client.start() != context::error_t::NONE))
			// Выводим отрицательный результат - стороны завести не удалось
			return false;
		// Профиль внешнего приветствия, как оно идёт на провод
		fingerprint::profile_t outer;
		// Имя на проводе
		string named = "(none)";
		// Если приветствие разобрано
		if(fingerprint::parse(client.output(), outer) == fingerprint::error_t::NONE){
			/**
			 * Перебираем расширений
			 */
			for(size_t i = 0; i < outer.extensions.size(); i++){
				// Если расширение есть имя узла
				if((outer.extensions[i].type == 0x0000) && !outer.extensions[i].names.empty())
					// Запоминаем имя на проводе
					named = outer.extensions[i].names[0];
			}
		}
		/**
		 * Проводим рукопожатие
		 */
		for(size_t i = 0; (i < 16) && __nts_pump__(client, server); i++)
			// Продолжаем передачу
			continue;
		// Печатаем итог случая
		cout << title << endl;
		// Печатаем имя на проводе
		cout << "  name on wire:         " << named << endl;
		// Печатаем признак принятия ECH клиентом
		cout << "  ECH accepted by client: " << (client.shrouded() ? "yes" : "no") << endl;
		// Печатаем признак принятия ECH сервером
		cout << "  ECH accepted by server: " << (server.shrouded() ? "yes" : "no") << endl;
		// Печатаем имя, увиденное сервером
		cout << "  name seen by server:  " << server.name() << endl;
		// Печатаем признак установленной связи
		cout << "  connection established: " << ((client.established() && server.established()) ? "yes" : "no") << endl;
		// Печатаем отказ клиента и его извещение
		cout << "  client error:         " << static_cast <int> (client.error()) << " (alert " << static_cast <int> (client.alert().description) << ")" << endl;
		// Печатаем имя для удостоверения
		cout << "  name for certification: " << (client.shrouded() ? string("name() = secret.example") : (string("visible() = ") + client.visible())) << endl;
		// Печатаем размер запасных конфигураций
		cout << "  backup configurations: " << client.retry().size() << " bytes" << endl;
		// Сообщаем об успешном показе обмена
		return true;
	}
}

/**
 * @brief Функция точки входа образца
 *
 * @return код завершения
 *
 */
int main(){
	// Подлинность сервера
	context::credential_t credential;
	// Читаем ключ сервера
	credential.secret = slurp(string(CORPUS) + "/ec256.pem");
	// Сертификат сервера
	const vector <uint8_t> certificate = slurp(string(CORPUS) + "/ec256.crt");
	// Если цепочку разобрать не удалось
	if(credential.secret.empty() || (pem::certificates(string(certificate.begin(), certificate.end()), credential.chain) != pem::error_t::NONE)){
		// Сообщаем об отказе
		cerr << "Server identity not read" << endl;
		// Выходим с отказом
		return 1;
	}
	// Сервер, служащий ECH: ключ порождается, публичное имя public.example
	server::context_t served;
	// Ставим ключ ECH
	if(served.ech(vector <uint8_t> (), "public.example", 7, 64) != context::error_t::NONE){
		// Сообщаем об отказе
		cerr << "ECH key not set on the server" << endl;
		// Выходим с отказом
		return 1;
	}
	// Перечень конфигураций для записи DNS HTTPS
	const vector <uint8_t> published = served.ech();
	// Разобранные конфигурации
	vector <ech::config_t> configs;
	// Разбираем перечень
	if(ech::parse(view_t(published.data(), published.size()), configs) != ech::error_t::NONE){
		// Сообщаем об отказе
		cerr << "Configuration list not parsed" << endl;
		// Выходим с отказом
		return 1;
	}
	// Печатаем конфигурацию
	cout << "ECH configuration for DNS: " << published.size() << " bytes, config_id " << static_cast <int> (configs[0].id) << ", public name " << configs[0].name << ", HPKE suites " << configs[0].suites.size() << endl;
	{
		// Клиент с конфигурациями сервера
		client::context_t client;
		// Ставим конфигурации
		if(client.ech(published) != context::error_t::NONE){
			// Сообщаем об отказе
			cerr << "Configurations not set on the client" << endl;
			// Выходим с отказом
			return 1;
		}
		// Проводим связь: ECH принимается
		if(!__nts_converse__("Case 1: server with the same key - ECH accepted", client, served, credential))
			// Выходим с отказом
			return 1;
	}
	{
		// Сервер с другим ключом, но тем же публичным именем
		server::context_t foreign;
		// Ставим ключ
		if(foreign.ech(vector <uint8_t> (), "public.example", 7, 64) != context::error_t::NONE)
			// Выходим с отказом
			return 1;
		// Клиент с прежними конфигурациями
		client::context_t client;
		// Ставим конфигурации
		if(client.ech(published) != context::error_t::NONE)
			// Выходим с отказом
			return 1;
		// Проводим связь: ECH отвергается, приходят запасные конфигурации, связь обрывается ech_required
		if(!__nts_converse__("Case 2: server with a foreign key - ECH rejected, retry_configs", client, foreign, credential))
			// Выходим с отказом
			return 1;
		// Повтор с запасными конфигурациями
		server::context_t same;
		// Тот же ключ, что у чужого сервера, воспроизвести нельзя: берём его перечень как есть
		client::context_t again;
		// Ставим присланные конфигурации
		if(again.ech(client.retry()) != context::error_t::NONE)
			// Выходим с отказом
			return 1;
		// Сервер с ключом, отвечающим присланным конфигурациям: тот же сервер после сброса
		foreign.clear();
		// Проводим связь заново с тем же сервером
		if(!__nts_converse__("Case 3: retry with sent configurations - ECH accepted", again, foreign, credential))
			// Выходим с отказом
			return 1;
	}
	{
		// Сервер без ECH
		server::context_t plain;
		// Клиент с GREASE без конфигураций
		client::context_t client;
		// Включаем GREASE
		client.grease(true);
		// Проводим связь: на проводе значение GREASE ECH, связь обычная
		if(!__nts_converse__("Case 4: client without configurations with GREASE ECH, server without ECH", client, plain, credential))
			// Выходим с отказом
			return 1;
	}
	// Выходим успешно
	return 0;
}
