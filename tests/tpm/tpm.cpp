/**
 * @file tpm.cpp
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
 * @brief Проверки модуля TPM 2.0 против симулятора swtpm — подпись и проверка
 *        верного сообщения, отказ на битом сообщении и на чужой подписи,
 *        получение подписанного времени, отказ при недоступности TPM
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные заголовочные файлы
 */
#include <string>
#include <vector>
#include <cstring>
#include <cstdlib>
#include <unistd.h>
#include <ctime>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "tpm/tpm.hpp"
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
	 * @brief Сведения обмена с симулятором TPM
	 *
	 */
	typedef struct Exchange {
		// Дескриптор сокета симулятора
		int sock;
		// Признак доступности TPM
		bool available;
	} exchange_t;
	/**
	 * @brief Функция чтения ровно заданного числа октетов из сокета
	 *
	 * @param sock   дескриптор сокета
	 * @param buffer накопитель прочитанного
	 * @param size   число октетов
	 * @return       признак того, что октеты прочитаны
	 *
	 */
	static bool __nts_read__(const int sock, vector <uint8_t> & buffer, const size_t size) noexcept {
		// Место, до которого чтение дошло
		size_t place = 0;
		/**
		 * Читаем, пока не набрано заданное число октетов
		 */
		while(place < size){
			// Число прочитанных октетов за раз
			const ssize_t got = ::recv(sock, buffer.data() + place, size - place, 0);
			// Если чтение отказало
			if(got <= 0)
				// Выводим отказ чтения
				return false;
			// Сдвигаем место чтения
			place += static_cast <size_t> (got);
		}
		// Выводим успешность чтения
		return true;
	}
	/**
	 * @brief Функция транспорта проверок: обмен с симулятором swtpm
	 *
	 * @param command  команда TPM в проводной кодировке
	 * @param response накопитель ответа TPM
	 * @param context  указатель сведений обмена
	 * @return         признак того, что обмен состоялся
	 *
	 */
	static bool __nts_transport__(const view_t & command, vector <uint8_t> & response, void * context) noexcept {
		// Сведения обмена
		exchange_t * exchange = reinterpret_cast <exchange_t *> (context);
		// Если TPM недоступен
		if(!exchange->available || exchange->sock < 0)
			// Выводим отказ обмена
			return false;
		// Место, до которого запись дошла
		size_t place = 0;
		/**
		 * Записываем команду целиком
		 */
		while(place < command.size){
			// Число записанных октетов за раз
			const ssize_t sent = ::send(exchange->sock, command.data + place, command.size - place, 0);
			// Если запись отказала
			if(sent <= 0)
				// Выводим отказ обмена
				return false;
			// Сдвигаем место записи
			place += static_cast <size_t> (sent);
		}
		// Заголовок ответа TPM
		vector <uint8_t> head(10);
		// Если заголовок не прочитан
		if(!::__nts_read__(exchange->sock, head, head.size()))
			// Выводим отказ обмена
			return false;
		// Размер ответа целиком
		const size_t size = (static_cast <size_t> (head[2]) << 24) | (static_cast <size_t> (head[3]) << 16) | (static_cast <size_t> (head[4]) << 8) | head[5];
		// Если размер негоден
		if(size < 10 || size > 65536)
			// Выводим отказ обмена
			return false;
		// Ответ целиком
		response.resize(size);
		// Кладём заголовок в ответ
		::memcpy(response.data(), head.data(), head.size());
		// Тело ответа идёт за заголовком: читаем size-10 октетов, не весь size
		if(size > 10){
			// Буфер тела ответа
			vector <uint8_t> body(size - 10);
			// Если тело ответа не прочитано
			if(!::__nts_read__(exchange->sock, body, body.size()))
				// Выводим отказ обмена
				return false;
			// Кладём тело за заголовком
			::memcpy(response.data() + 10, body.data(), body.size());
		}
		// Выводим успешность обмена
		return true;
	}
	/**
	 * @brief Функция дописывания числа старшим октетом вперёд
	 *
	 * @param buffer накопитель команды
	 * @param value  дописываемое число
	 * @param width  разрядность числа в октетах
	 *
	 */
	static void __nts_be__(vector <uint8_t> & buffer, const uint64_t value, const size_t width) noexcept {
		/**
		 * Дописываем октеты числа от старшего к младшему
		 */
		for(size_t i = width; i > 0; i--)
			// Дописываем очередной октет числа
			buffer.push_back(static_cast <uint8_t> ((value >> ((i - 1) * 8)) & 0xFF));
	}
	/**
	 * @brief Функция выставления часов TPM в настенное время
	 *
	 * @param exchange сведения обмена
	 * @return         признак того, что часы выставлены
	 *
	 */
	static bool __nts_clock__(exchange_t & exchange) noexcept {
		// Текущее время в миллисекундах
		const uint64_t millis = static_cast <uint64_t> (::time(nullptr)) * 1000;
		// Команда TPM2_ClockSet
		vector <uint8_t> command;
		// Метка команды с сессиями
		::__nts_be__(command, 0x8002, 2);
		// Размер команды: заголовок, дескриптор, область полномочий, сессия и время
		::__nts_be__(command, 10 + 4 + 4 + 9 + 8, 4);
		// Код команды TPM2_ClockSet
		::__nts_be__(command, 0x00000128, 4);
		// Дескриптор иерархии платформы
		::__nts_be__(command, 0x4000000C, 4);
		// Размер области полномочий
		::__nts_be__(command, 9, 4);
		// Парольная сессия с пустым паролем
		::__nts_be__(command, 0x40000009, 4);
		// Пустое случайное число сессии
		::__nts_be__(command, 0, 2);
		// Признаки сессии
		::__nts_be__(command, 0, 1);
		// Пустой пароль
		::__nts_be__(command, 0, 2);
		// Новое время часов TPM
		::__nts_be__(command, millis, 8);
		// Ответ TPM
		vector <uint8_t> response;
		// Несём команду симулятору
		if(!::__nts_transport__(view_t(command.data(), command.size()), response, &exchange))
			// Выводим отказ выставления часов
			return false;
		// Код ответа TPM
		const uint32_t outcome = (static_cast <uint32_t> (response[6]) << 24) | (static_cast <uint32_t> (response[7]) << 16) | (static_cast <uint32_t> (response[8]) << 8) | response[9];
		// Выводим итог выставления часов
		return (outcome == 0);
	}
};

/**
 * @brief Набор проверок модуля TPM
 *
 */
class TpmFixture : public ::testing::Test {
	protected:
		// Основа путей файлов симулятора
		string base;
		// Сведения обмена с симулятором
		exchange_t exchange;
		/**
		 * @brief Метод подготовки набора проверок
		 *
		 */
		void SetUp() override {
			// Основа путей файлов симулятора
			this->base = "/tmp/ants-tpm-" + to_string(::getpid());
			// Сведения обмена
			this->exchange.sock = -1;
			// TPM доступен
			this->exchange.available = true;
			// Если swtpm недоступен
			if(__nts_shell__("swtpm --version >/dev/null 2>&1") != 0){
				// Пропускаем проверки без симулятора
				GTEST_SKIP() << "swtpm недоступен: проверки TPM пропущены";
			}
			// Каталог состояния симулятора
			ASSERT_EQ(__nts_shell__("mkdir -p " + this->base), 0);
			// Запускаем симулятор swtpm
			ASSERT_EQ(__nts_shell__("swtpm socket --tpm2 --tpmstate dir=" + this->base + " --server type=unixio,path=" + this->base + "/sock --ctrl type=unixio,path=" + this->base + "/ctrl --flags not-need-init,startup-clear -d >" + this->base + "/log 2>&1"), 0);
			// Проверяем готовностю сокета симулятора
			ASSERT_EQ(__nts_shell__("for i in $(seq 1 50); do [ -S " + this->base + "/sock ] && exit 0; sleep 0.1; done; exit 1"), 0);
			// Соединяемся с симулятором
			this->exchange.sock = ::socket(AF_UNIX, SOCK_STREAM, 0);
			// Если сокет не создан
			ASSERT_GE(this->exchange.sock, 0);
			// Адрес сокета симулятора
			struct sockaddr_un address;
			// Обнуляем адрес
			::memset(&address, 0, sizeof(address));
			// Семейство адресов
			address.sun_family = AF_UNIX;
			// Кладём путь сокета
			::strncpy(address.sun_path, (this->base + "/sock").c_str(), sizeof(address.sun_path) - 1);
			// Подключаемся к сокету симулятора
			ASSERT_EQ(::connect(this->exchange.sock, reinterpret_cast <struct sockaddr *> (&address), sizeof(address)), 0);
			// Таймаут чтения и записи: отказ симулятора не должен вешать проверку
			struct timeval timeout;
			// Секунды таймаута
			timeout.tv_sec = 5;
			// Микросекунды таймаута
			timeout.tv_usec = 0;
			// Ставим таймаут чтения
			::setsockopt(this->exchange.sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
			// Ставим таймаут записи
			::setsockopt(this->exchange.sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
		}
		/**
		 * @brief Метод снятия набора проверок
		 *
		 */
		void TearDown() override {
			// Если сокет открыт
			if(this->exchange.sock >= 0)
				// Закрываем сокет
				::close(this->exchange.sock);
			// Снимаем симулятор и файлы
			(void) __nts_shell__("pkill -f 'swtpm socket.*" + this->base + "' >/dev/null 2>&1; rm -rf " + this->base + " >/dev/null 2>&1");
		}
};

/**
 * @brief Проверка подписи и проверки верного сообщения
 *
 */
TEST_F(TpmFixture, SignAndCheck){
	// Якорь поверх TPM
	tpm::anchor_t anchor(::__nts_transport__, &this->exchange);
	// Сообщение доказательства
	const string message = "AWHANCHOR\x01lifetime-container-hash";
	// Подпись сообщения
	vector <uint8_t> signature;
	// Подписываем сообщение
	ASSERT_TRUE(anchor.sign(message.data(), message.size(), signature));
	// Подпись не пуста
	EXPECT_FALSE(signature.empty());
	// Проверяем подпись против того же сообщения
	EXPECT_TRUE(anchor.check(message.data(), message.size(), signature));
	// Открытый ключ проверки отдан
	EXPECT_FALSE(anchor.certificate().empty());
}

/**
 * @brief Межпроцессный сценарий: два якоря на одном симуляторе подряд
 *
 * @details Первый якорь подписывает и разрушается, сбрасывая объекты ключей; второй на
 *          том же симуляторе заводит ключи и проверяет подпись первого. Без сброса
 *          объектов второй не завёл бы ключи: предел загруженных объектов TPM ограничен
 *
 */
TEST_F(TpmFixture, CrossProcess){
	// Выставляем часы TPM в настенное время, как обязана платформа
	ASSERT_TRUE(::__nts_clock__(this->exchange));
	// Сообщение доказательства
	const string message = "AWHANCHOR\x01lifetime-container-hash";
	// Подпись первого процесса
	vector <uint8_t> signature;
	// Открытый ключ первого процесса
	vector <uint8_t> certificate;
	{
		// Якорь первого процесса
		tpm::anchor_t first(::__nts_transport__, &this->exchange);
		// Подписываем сообщение
		ASSERT_TRUE(first.sign(message.data(), message.size(), signature));
		// Забираем открытый ключ проверки
		certificate = first.certificate();
		// Якорь разрушается здесь: деструктор сбрасывает transient-объекты ключей
	}
	{
		// Якорь второго процесса на том же симуляторе
		tpm::anchor_t second(::__nts_transport__, &this->exchange);
		// Второй процесс заводит ключи и проверяет подпись первого
		EXPECT_TRUE(second.check(message.data(), message.size(), signature));
		// Открытый ключ второго процесса побайтово тот же: то же зерно симулятора
		EXPECT_EQ(second.certificate(), certificate);
		// Подписанное время тоже доступно второму процессу
		uint64_t time = 0;
		// Второй процесс получает подписанное время
		EXPECT_TRUE(second.now(time));
	}
}

/**
 * @brief Проверка отказа на битом сообщении
 *
 */
TEST_F(TpmFixture, BrokenMessage){
	// Якорь поверх TPM
	tpm::anchor_t anchor(::__nts_transport__, &this->exchange);
	// Сообщение доказательства
	const string message = "AWHANCHOR\x01lifetime-container-hash";
	// Подпись сообщения
	vector <uint8_t> signature;
	// Подписываем сообщение
	ASSERT_TRUE(anchor.sign(message.data(), message.size(), signature));
	// Битое сообщение
	string broken = message;
	// Меняем последний октет
	broken[broken.size() - 1] ^= 0x01;
	// Проверяем подпись против битого сообщения
	EXPECT_FALSE(anchor.check(broken.data(), broken.size(), signature));
}

/**
 * @brief Проверка отказа на чужой подписи
 *
 */
TEST_F(TpmFixture, ForeignSignature){
	// Якорь поверх TPM
	tpm::anchor_t anchor(::__nts_transport__, &this->exchange);
	// Сообщение доказательства
	const string message = "AWHANCHOR\x01lifetime-container-hash";
	// Чужое сообщение
	const string foreign = "AWHANCHOR\x01another-container-hash";
	// Подпись чужого сообщения
	vector <uint8_t> signature;
	// Подписываем чужое сообщение
	ASSERT_TRUE(anchor.sign(foreign.data(), foreign.size(), signature));
	// Проверяем чужую подпись против своего сообщения
	EXPECT_FALSE(anchor.check(message.data(), message.size(), signature));
}

/**
 * @brief Проверка получения подписанного времени TPM
 *
 */
TEST_F(TpmFixture, Now){
	// Выставляем часы TPM в настенное время, как обязана платформа
	ASSERT_TRUE(::__nts_clock__(this->exchange));
	// Якорь поверх TPM
	tpm::anchor_t anchor(::__nts_transport__, &this->exchange);
	// Текущее время TPM
	uint64_t time = 0;
	// Получаем время
	ASSERT_TRUE(anchor.now(time));
	// Текущее время машины
	const uint64_t local = static_cast <uint64_t> (::time(nullptr));
	// Время TPM разошлось с часами машины не более чем на минуту
	EXPECT_LE((time > local) ? (time - local) : (local - time), static_cast <uint64_t> (60));
}

/**
 * @brief Проверка отказа при недоступности TPM
 *
 */
TEST_F(TpmFixture, Unavailable){
	// TPM недоступен
	this->exchange.available = false;
	// Якорь поверх недоступного TPM
	tpm::anchor_t anchor(::__nts_transport__, &this->exchange);
	// Сообщение доказательства
	const string message = "AWHANCHOR\x01lifetime-container-hash";
	// Подпись сообщения
	vector <uint8_t> signature;
	// Подпись отказывает
	EXPECT_FALSE(anchor.sign(message.data(), message.size(), signature));
	// Текущее время
	uint64_t time = 0;
	// Время отказывает
	EXPECT_FALSE(anchor.now(time));
}
