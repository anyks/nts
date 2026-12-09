/**
 * @file tsp.cpp
 * @date 2026-12-09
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
 * @brief Проверки модуля меток времени по RFC 3161 — подпись и проверка токена
 *        против живого сервиса времени openssl ts, отказ на битом сообщении и
 *        на чужой подписи, получение времени, отказ при недоступности сервиса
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
#include <cstdlib>
#include <unistd.h>
#include <ctime>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "tsp/tsp.hpp"
#include "trust/trust.hpp"
#include "main.hpp"
#include "openssl.hpp"

/**
 * Используем стандартное пространство имён
 */
using namespace std;

/**
 * @brief Пространство имён вспомогательных средств
 *
 */
namespace {
	/**
	 * Пространство имён библиотеки
	 */
	using namespace nts;
	/**
	 * @brief Функция чтения файла целиком
	 *
	 * @param path путь к файлу
	 * @return     содержимое файла, пустое при отказе чтения
	 *
	 */
	static vector <uint8_t> __nts_slurp__(const string & path) noexcept {
		// Накопитель содержимого файла
		vector <uint8_t> result;
		// Поток чтения файла
		ifstream file(path, ios::binary);
		// Если файл открыт
		if(file.is_open())
			// Читаем файл целиком
			result.assign(istreambuf_iterator <char> (file), istreambuf_iterator <char> ());
		// Выводим содержимое файла
		return result;
	}
	/**
	 * @brief Функция записи файла целиком
	 *
	 * @param path путь к файлу
	 * @param data содержимое файла
	 * @return     признак того, что файл записан
	 *
	 */
	static bool __nts_spill__(const string & path, const vector <uint8_t> & data) noexcept {
		// Поток записи файла
		ofstream file(path, ios::binary | ios::trunc);
		// Если файл не открыт
		if(!file.is_open())
			// Выводим отказ записи
			return false;
		// Записываем содержимое
		file.write(reinterpret_cast <const char *> (data.data()), static_cast <streamsize> (data.size()));
		// Выводим успешность записи
		return file.good();
	}
	/**
	 * @brief Сведения обмена с сервисом времени для транспорта проверок
	 *
	 */
	typedef struct Exchange {
		// Основа путей файлов обмена
		string base;
		// Признак доступности сервиса
		bool available;
	} exchange_t;
	/**
	 * @brief Функция транспорта проверок: обмен с сервисом openssl ts
	 *
	 * @param request  запрос метки времени в кодировке DER
	 * @param response накопитель ответа сервиса
	 * @param context  указатель сведений обмена
	 * @return         признак того, что обмен состоялся
	 *
	 */
	static bool __nts_transport__(const view_t & request, vector <uint8_t> & response, void * context) noexcept {
		// Сведения обмена
		exchange_t * exchange = reinterpret_cast <exchange_t *> (context);
		// Если сервис недоступен
		if(!exchange->available)
			// Выводим отказ обмена
			return false;
		// Кладём запрос в файл
		if(!::__nts_spill__(exchange->base + ".tsq", vector <uint8_t> (request.data, request.data + request.size)))
			// Выводим отказ обмена
			return false;
		// Просим сервис openssl ts составить ответ на запрос
		if(__nts_shell__("openssl ts -reply -queryfile " + exchange->base + ".tsq -signer " + exchange->base + "-tsa.crt -inkey " + exchange->base + "-tsa.key -config " + exchange->base + ".cnf -out " + exchange->base + ".tsr >/dev/null 2>&1") != 0)
			// Выводим отказ обмена
			return false;
		// Читаем ответ сервиса
		response = ::__nts_slurp__(exchange->base + ".tsr");
		// Выводим итог обмена
		return !response.empty();
	}
};

/**
 * @brief Набор проверок модуля меток времени
 *
 */
class TspFixture : public ::testing::Test {
	protected:
		// Основа путей файлов обмена
		string base;
		// Сведения обмена с сервисом
		exchange_t exchange;
		// Склад доверенных сертификатов
		trust::store_t store;
		/**
		 * @brief Метод подготовки набора проверок
		 *
		 */
		void SetUp() override {
			// Основа путей файлов обмена
			this->base = "/tmp/ants-tsp-" + to_string(::getpid());
			// Сведения обмена
			this->exchange.base = this->base;
			// Сервис доступен
			this->exchange.available = true;
			// Если openssl недоступен либо не умеет метки времени
			if(__nts_shell__("openssl ts -help >/dev/null 2>&1") != 0){
				// Пропускаем проверки без сервиса меток времени
				GTEST_SKIP() << "openssl без ts: проверки меток времени пропущены";
			}
			// Корневой сертификат сервиса
			ASSERT_EQ(__nts_shell__("openssl req -x509 -newkey rsa:2048 -keyout " + this->base + "-ca.key -out " + this->base + "-ca.crt -days 3650 -nodes -subj /CN=TSP-Test-CA >/dev/null 2>&1"), 0);
			// Запрос сертификата подписывающего
			ASSERT_EQ(__nts_shell__("openssl req -newkey rsa:2048 -keyout " + this->base + "-tsa.key -out " + this->base + "-tsa.csr -nodes -subj /CN=TSP-Test-TSA >/dev/null 2>&1"), 0);
			// Назначение сертификата подписывающего: метки времени
			ASSERT_TRUE(::__nts_spill__(this->base + "-ext.cnf", vector <uint8_t> {'e','x','t','e','n','d','e','d','K','e','y','U','s','a','g','e','=','c','r','i','t','i','c','a','l',',','t','i','m','e','S','t','a','m','p','i','n','g','\n'}));
			// Сертификат подписывающего за подписью корня
			ASSERT_EQ(__nts_shell__("openssl x509 -req -in " + this->base + "-tsa.csr -CA " + this->base + "-ca.crt -CAkey " + this->base + "-ca.key -CAcreateserial -out " + this->base + "-tsa.crt -days 3650 -extfile " + this->base + "-ext.cnf >/dev/null 2>&1"), 0);
			// Настройки сервиса меток времени
			const string config = "[ tsa ]\ndefault_tsa = tsa_config1\n[ tsa_config1 ]\ndir = /tmp\nserial = " + this->base + "-serial\nsigner_cert = " + this->base + "-tsa.crt\nsigner_key = " + this->base + "-tsa.key\ncerts = " + this->base + "-ca.crt\ndefault_policy = 1.2.3.4.5\ndigests = sha256,sha384,sha512\nsigner_digest = sha256\naccuracy = secs:1\nordering = no\ntsa_name = no\n";
			// Кладём настройки сервиса
			ASSERT_TRUE(::__nts_spill__(this->base + ".cnf", vector <uint8_t> (config.begin(), config.end())));
			// Переводим корневой сертификат в кодировку DER
			ASSERT_EQ(__nts_shell__("openssl x509 -in " + this->base + "-ca.crt -outform DER -out " + this->base + "-ca.der >/dev/null 2>&1"), 0);
			// Корневой сертификат в кодировке DER
			const vector <uint8_t> ca = ::__nts_slurp__(this->base + "-ca.der");
			// Кладём корневой сертификат в склад доверия
			ASSERT_TRUE(this->store.add(view_t(ca.data(), ca.size())));
		}
		/**
		 * @brief Метод снятия набора проверок
		 *
		 */
		void TearDown() override {
			// Снимаем файлы обмена
			(void) __nts_shell__("rm -f " + this->base + ".tsq " + this->base + ".tsr " + this->base + ".cnf " + this->base + "-ca.key " + this->base + "-ca.crt " + this->base + "-ca.der " + this->base + "-ca.srl " + this->base + "-tsa.key " + this->base + "-tsa.csr " + this->base + "-tsa.crt " + this->base + "-ext.cnf " + this->base + "-serial* >/dev/null 2>&1");
		}
};

/**
 * @brief Проверка подписи и проверки верного сообщения
 *
 */
TEST_F(TspFixture, SignAndCheck){
	// Якорь поверх сервиса меток времени
	tsp::anchor_t anchor(::__nts_transport__, &this->exchange, this->store);
	// Сообщение доказательства
	const string message = "AWHANCHOR\x01lifetime-container-hash";
	// Токен метки времени
	vector <uint8_t> signature;
	// Подписываем сообщение
	ASSERT_TRUE(anchor.sign(message.data(), message.size(), signature));
	// Токен не пуст
	EXPECT_FALSE(signature.empty());
	// Проверяем токен против того же сообщения
	EXPECT_TRUE(anchor.check(message.data(), message.size(), signature));
	// Сертификат проверки отдан
	EXPECT_FALSE(anchor.certificate().empty());
}

/**
 * @brief Проверка отказа на битом сообщении
 *
 */
TEST_F(TspFixture, BrokenMessage){
	// Якорь поверх сервиса меток времени
	tsp::anchor_t anchor(::__nts_transport__, &this->exchange, this->store);
	// Сообщение доказательства
	const string message = "AWHANCHOR\x01lifetime-container-hash";
	// Токен метки времени
	vector <uint8_t> signature;
	// Подписываем сообщение
	ASSERT_TRUE(anchor.sign(message.data(), message.size(), signature));
	// Битое сообщение: последний октет изменён
	string broken = message;
	// Меняем последний октет сообщения
	broken[broken.size() - 1] ^= 0x01;
	// Проверяем токен против битого сообщения
	EXPECT_FALSE(anchor.check(broken.data(), broken.size(), signature));
}

/**
 * @brief Проверка отказа на чужой подписи
 *
 */
TEST_F(TspFixture, ForeignSignature){
	// Якорь поверх сервиса меток времени
	tsp::anchor_t anchor(::__nts_transport__, &this->exchange, this->store);
	// Сообщение доказательства
	const string message = "AWHANCHOR\x01lifetime-container-hash";
	// Чужое сообщение
	const string foreign = "AWHANCHOR\x01another-container-hash";
	// Токен метки времени на чужое сообщение
	vector <uint8_t> signature;
	// Подписываем чужое сообщение
	ASSERT_TRUE(anchor.sign(foreign.data(), foreign.size(), signature));
	// Проверяем чужой токен против своего сообщения
	EXPECT_FALSE(anchor.check(message.data(), message.size(), signature));
}

/**
 * @brief Проверка получения текущего времени сервиса
 *
 */
TEST_F(TspFixture, Now){
	// Якорь поверх сервиса меток времени
	tsp::anchor_t anchor(::__nts_transport__, &this->exchange, this->store);
	// Текущее время сервиса
	uint64_t time = 0;
	// Получаем текущее время
	ASSERT_TRUE(anchor.now(time));
	// Текущее время машины
	const uint64_t local = static_cast <uint64_t> (::time(nullptr));
	// Время сервиса разошлось с часами машины не более чем на минуту
	EXPECT_LE((time > local) ? (time - local) : (local - time), static_cast <uint64_t> (60));
}

/**
 * @brief Проверка отказа при недоступности сервиса
 *
 */
TEST_F(TspFixture, Unavailable){
	// Сервис недоступен
	this->exchange.available = false;
	// Якорь поверх недоступного сервиса
	tsp::anchor_t anchor(::__nts_transport__, &this->exchange, this->store);
	// Сообщение доказательства
	const string message = "AWHANCHOR\x01lifetime-container-hash";
	// Токен метки времени
	vector <uint8_t> signature;
	// Подпись отказывает
	EXPECT_FALSE(anchor.sign(message.data(), message.size(), signature));
	// Текущее время
	uint64_t time = 0;
	// Время отказывает
	EXPECT_FALSE(anchor.now(time));
}

/**
 * @brief Проверка составления запроса против живого openssl ts
 *
 */
TEST_F(TspFixture, RequestAccepted){
	// Отпечаток сообщения SHA-256
	uint8_t imprint[tsp::IMPRINT];
	// Сообщение доказательства
	const string message = "AWHANCHOR\x01lifetime-container-hash";
	// Считаем отпечаток
	ASSERT_TRUE(digest::hash(digest::hash_t::SHA256, view_t(reinterpret_cast <const uint8_t *> (message.data()), message.size()), imprint, sizeof(imprint)));
	// Запрос метки времени
	vector <uint8_t> request;
	// Собираем запрос
	ASSERT_EQ(tsp::request(view_t(imprint, sizeof(imprint)), view_t(), request), tsp::error_t::NONE);
	// Кладём запрос в файл
	ASSERT_TRUE(::__nts_spill__(this->base + ".tsq", request));
	// Живой openssl ts принимает наш запрос
	EXPECT_EQ(__nts_shell__("openssl ts -reply -queryfile " + this->base + ".tsq -signer " + this->base + "-tsa.crt -inkey " + this->base + "-tsa.key -config " + this->base + ".cnf -out " + this->base + ".tsr >/dev/null 2>&1"), 0);
}
