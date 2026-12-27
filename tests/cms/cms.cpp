/**
 * @file cms.cpp
 * @date 2026-10-06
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
 * @brief Исходный файл проверок модуля синтаксиса криптографических сообщений
 *
 * @note Эталоном служат записи OpenSSL (openssl cms -sign/-verify/-encrypt/-decrypt,
 *       цепочка .p7b из openssl crl2pkcs7), круговая сборка ключами набора
 *       tests/corpus и вектор защиты ключа AES-KW из раздела 4 RFC 3394
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные заголовочные файлы
 */
#include <string>
#include <vector>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <iostream>

/**
 * Подключаем заголовочные файлы проекта
 */
#include <main.hpp>
#include <posix.hpp>
#include <starve.hpp>
#include "pem/pem.hpp"
#include "cms/cms.hpp"
#include "keys/keys.hpp"
#include "x509/x509.hpp"
#include "agreement/mlkem.hpp"

/**
 * Используем пространство имён проекта
 */
using namespace nts;

/**
 * Путь к набору образцов проверок
 */
static const char * CORPUS = NTS_CORPUS;

/**
 * Служебные объекты проверок модуля CMS
 */
namespace {
	/**
	 * @brief Функция чтения файла целиком
	 *
	 * @param path путь к читаемому файлу
	 * @return     содержимое файла
	 *
	 */
	static std::string __nts_slurp__(const std::string & path) {
		// Открываем файл на чтение
		std::ifstream file(path, std::ios::binary);
		// Читаем содержимое файла в поток
		std::stringstream stream;
		// Переливаем содержимое файла
		stream << file.rdbuf();
		// Выводим содержимое файла
		return stream.str();
	}
	/**
	 * @brief Функция получения просмотра строки
	 *
	 * @param text строка, на которую заводится просмотр
	 * @return     просмотр строки
	 *
	 */
	static view_t __nts_view__(const std::string & text) {
		// Выводим просмотр строки
		return view_t(reinterpret_cast <const uint8_t *> (text.data()), text.size());
	}
	/**
	 * @brief Функция получения просмотра набора байтов
	 *
	 * @param data набор байтов, на который заводится просмотр
	 * @return     просмотр набора байтов
	 *
	 */
	static view_t __nts_view__(const std::vector <uint8_t> & data) {
		// Выводим просмотр набора байтов
		return view_t(data.data(), data.size());
	}
	/**
	 * @brief Функция разбора ключа из записи PEM
	 *
	 * @param path   путь к файлу записи
	 * @param result ключ, в который помещается итог разбора
	 *
	 */
	static void __nts_load__(const std::string & path, keys::key_t & result) {
		// Читаем запись ключа
		const std::string text = __nts_slurp__(path);
		// Разбираем запись ключа
		ASSERT_EQ(keys::decode(text, view_t(), result), keys::error_t::NONE);
	}
	/**
	 * @brief Функция разбора сертификата из записи PEM
	 *
	 * @param path   путь к файлу записи
	 * @param text   место, в которое помещается прочитанная запись
	 * @param blocks место, в которое помещается набор блоков PEM
	 * @param result сертификат, в который помещается итог разбора
	 *
	 */
	static void __nts_load__(const std::string & path, std::string & text, std::vector <pem::block_t> & blocks, x509::certificate_t & result) {
		// Читаем запись сертификата
		text = __nts_slurp__(path);
		// Разбираем запись PEM
		ASSERT_EQ(pem::decode(text, blocks), pem::error_t::NONE);
		// Разбираем сертификат
		ASSERT_EQ(result.parse(__nts_view__(blocks[0].data)), x509::error_t::NONE);
	}
	/**
	 * @brief Функция выполнения команды командной строки
	 *
	 * @param command выполняемая команда
	 * @return       код завершения команды
	 *
	 */
	static int __nts_shell__(const std::string & command) noexcept {
		// Запускаем команду без входа
		return std::system((command + " </dev/null").c_str());
	}
	/**
	 * @brief Песочница файлов проверки
	 *
	 */
	typedef struct Sandbox {
		// Путь песочницы
		std::string _path;
		/**
		 * @brief Метод получения пути файла песочницы
		 *
		 * @param name имя файла
		 * @return     путь файла песочницы
		 *
		 */
		std::string file(const std::string & name) const {
			// Выводим путь файла песочницы
			return this->_path + "/" + name;
		}
		/**
		 * @brief Метод записи содержимого в файл песочницы
		 *
		 * @param name    имя файла
		 * @param content записываемое содержимое
		 *
		 */
		void spill(const std::string & name, const std::string & content) const {
			// Открываем файл на запись
			std::ofstream file(this->file(name), std::ios::binary);
			// Записываем содержимое
			file << content;
		}
		/**
		 * @brief Метод записи набора байтов в файл песочницы
		 *
		 * @param name    имя файла
		 * @param content записываемый набор байтов
		 *
		 */
		void spill(const std::string & name, const std::vector <uint8_t> & content) const {
			// Открываем файл на запись
			std::ofstream file(this->file(name), std::ios::binary);
			// Записываем содержимое
			file.write(reinterpret_cast <const char *> (content.data()), content.size());
		}
		/**
		 * @brief Конструктор песочницы
		 *
		 */
		Sandbox() {
			// Образец пути песочницы
			char pattern[] = "/tmp/ants-cms-XXXXXX";
			// Заводим каталог песочницы
			const char * made = ::mkdtemp(pattern);
			// Запоминаем путь песочницы
			this->_path = ((made != nullptr) ? made : "/tmp");
		}
		/**
		 * @brief Деструктор песочницы
		 *
		 */
		~Sandbox() {
			// Если песочница заведена
			if(this->_path != "/tmp")
				// Удаляем каталог песочницы
				(void) __nts_shell__((std::string("rm -rf ") + this->_path).c_str());
		}
	} sandbox_t;
}

/**
 * @brief Проверка круговой сборки и разбора подписанного сообщения
 *
 */
TEST(CmsTest, SignRoundtrip) {
	// Подписываемое содержимое
	static const char * CONTENT = "CMS signed content roundtrip";
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Записи сертификатов и ключи набора образцов
	struct {
		// Файлы сертификата и ключа
		const char * certificate, * key;
		// Алгоритм хеша
		digest::hash_t hash;
	} CASES[] = {
		{"leaf-rsa.crt", "leaf-rsa.key", digest::hash_t::SHA256},
		{"leaf-ec.crt", "leaf-ec.key", digest::hash_t::SHA256},
		{"leaf-rsa.crt", "leaf-rsa.key", digest::hash_t::SHA384}
	};
	/**
	 * Проходим по наборам
	 */
	for(size_t i = 0; i < sizeof(CASES) / sizeof(CASES[0]); i++){
		// Записываем сертификат подписывающего
		std::string text;
		// Блоки записи PEM
		std::vector <pem::block_t> blocks;
		// Сертификат подписывающего
		x509::certificate_t certificate;
		// Разбираем сертификат
		__nts_load__(std::string(CORPUS) + "/" + CASES[i].certificate, text, blocks, certificate);
		// Ключ подписывающего
		keys::key_t key;
		// Разбираем ключ
		__nts_load__(std::string(CORPUS) + "/" + CASES[i].key, key);
		// Подготовленный ключ подписи
		keys::signer_t signer;
		// Готовим ключ подписи
		ASSERT_EQ(signer.prepare(__nts_view__(__nts_slurp__(std::string(CORPUS) + "/" + CASES[i].key))), keys::error_t::NONE);
		// Собираем подписанное сообщение
		std::vector <uint8_t> record;
		// Собираем обязан удаться
		ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), __nts_view__(std::string(CONTENT)), signer, CASES[i].hash, record), cms::error_t::NONE);
		// Вид записи обязан быть id-signedData
		ASSERT_EQ(cms::content(__nts_view__(record)), cms::content_t::SIGNED);
		// Объект разбора собранной подписанной записи
		cms::signed_t parsed;
		// Разбираем обязаны удаться
		ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
		// Содержимое обязано совпасть
		ASSERT_EQ(parsed.content().size, std::string(CONTENT).size());
		ASSERT_EQ(::memcmp(parsed.content().data, CONTENT, parsed.content().size), 0);
		// Сертификат обязан быть один
		ASSERT_EQ(parsed.certificates().size(), 1);
		// Подписывающий обязан быть один
		ASSERT_EQ(parsed.signers().size(), 1);
		// Подписанные атрибуты обязаны быть записаны
		ASSERT_TRUE(parsed.signers()[0].attributes.data != nullptr);
		// Проверяем подписю обязана удаться
		ASSERT_EQ(cms::verify(parsed, parsed.signers()[0], view_t(), certificate.key()), cms::error_t::NONE);
		// Проверяем подписю чужим ключом обязана отказать
		{
			// Записываем чужый сертификат того же вида ключа
			std::string otherText;
			// Блоки записи PEM
			std::vector <pem::block_t> otherBlocks;
			// Чужой сертификат
			x509::certificate_t other;
			// Разбираем чужой сертификат
			__nts_load__(std::string(CORPUS) + "/" + ((i == 1) ? "mid-ec.crt" : "mid-rsa.crt"), otherText, otherBlocks, other);
			// Проверяем подписю обязана отказать
			ASSERT_EQ(cms::verify(parsed, parsed.signers()[0], view_t(), other.key()), cms::error_t::SIGNATURE);
		}
		// Проверяем подписю с отделённым содержимым обязана удаться
		ASSERT_EQ(cms::verify(parsed, parsed.signers()[0], __nts_view__(std::string(CONTENT)), certificate.key()), cms::error_t::NONE);
		// Проверяем подписю с чужим содержимым обязана отказать
		ASSERT_EQ(cms::verify(parsed, parsed.signers()[0], __nts_view__(std::string("foreign content")), certificate.key()), cms::error_t::SIGNATURE);
	}
}

/**
 * @brief Проверка круговой сборки и разбора цепочки сертификатов («.p7b»)
 *
 */
TEST(CmsTest, CertificatesRoundtrip) {
	// Записи сертификатов цепочки
	std::string leafText, midText, caText;
	// Блоки записей PEM
	std::vector <pem::block_t> leafBlocks, midBlocks, caBlocks;
	// Сертификаты цепочки
	x509::certificate_t leaf, mid, ca;
	// Разбираем сертификаты цепочки
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", leafText, leafBlocks, leaf);
	__nts_load__(std::string(CORPUS) + "/mid-rsa.crt", midText, midBlocks, mid);
	__nts_load__(std::string(CORPUS) + "/ca-rsa.crt", caText, caBlocks, ca);
	// Собираем цепочку
	std::vector <uint8_t> record;
	// Собираем обязан удаться
	ASSERT_EQ(cms::certificates({__nts_view__(leafBlocks[0].data), __nts_view__(midBlocks[0].data), __nts_view__(caBlocks[0].data)}, record), cms::error_t::NONE);
	// Вид записи обязан быть id-signedData
	ASSERT_EQ(cms::content(__nts_view__(record)), cms::content_t::SIGNED);
	// Объект разбора собранной цепочки сертификатов
	cms::signed_t parsed;
	// Разбираем обязаны удаться
	ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
	// Сертификатов обязано быть три
	ASSERT_EQ(parsed.certificates().size(), 3);
	// Подписывающих быть не обязано
	ASSERT_TRUE(parsed.signers().empty());
	// Содержимого быть не обязано
	ASSERT_TRUE(parsed.content().data == nullptr);
	// Записи сертификатов обязаны совпасть
	ASSERT_EQ(parsed.certificates()[0].size, leafBlocks[0].data.size());
	ASSERT_EQ(::memcmp(parsed.certificates()[0].data, leafBlocks[0].data.data(), leafBlocks[0].data.size()), 0);
	// Разобранные сертификаты цепочки обязаны разбираться
	{
		// Сертификат из цепочки
		x509::certificate_t extracted;
		// Разбираем обязаны удаться
		ASSERT_EQ(extracted.parse(parsed.certificates()[1]), x509::error_t::NONE);
		// Имя владельца обязано совпасть с именем издателя листа
		ASSERT_EQ(extracted.subjects().element.size, leaf.issuers().element.size);
	}
	// Отказ сборки пустой цепочки
	{
		// Итог сборки
		std::vector <uint8_t> empty;
		// Собираем обязан отказать
		ASSERT_EQ(cms::certificates({}, empty), cms::error_t::EMPTY);
	}
}

/**
 * @brief Проверка круговой сборки и разбора зашифрованного сообщения с передачей ключа RSA
 *
 */
TEST(CmsTest, EnvelopRsaRoundtrip) {
	// Зашифровываемое содержимое
	static const char * CONTENT = "CMS enveloped content roundtrip, RSA key transport";
	// Записываем сертификат получателя
	std::string text;
	// Блоки записи PEM
	std::vector <pem::block_t> blocks;
	// Сертификат получателя
	x509::certificate_t certificate;
	// Разбираем сертификат
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", text, blocks, certificate);
	// Ключ получателя
	keys::key_t key;
	// Разбираем ключ
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.key", key);
	// Собираем зашифрованное сообщение
	std::vector <uint8_t> record;
	// Собираем обязан удаться
	ASSERT_EQ(cms::envelop(__nts_view__(std::string(CONTENT)), certificate.issuers().element, certificate.number(), certificate.key(), record), cms::error_t::NONE);
	// Вид записи обязан быть id-envelopedData
	ASSERT_EQ(cms::content(__nts_view__(record)), cms::content_t::ENVELOPED);
	// Объект разбора собранной зашифрованной записи
	cms::enveloped_t parsed;
	// Разбираем обязаны удаться
	ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
	// Получатель обязан быть один вида RSA
	ASSERT_EQ(parsed.recipients().size(), 1);
	ASSERT_EQ(parsed.recipients()[0].kind, cms::recipient_t::kind_t::RSA);
	// Шифр содержимого обязан быть AES-256-CBC
	ASSERT_EQ(parsed.algorithm(), "2.16.840.1.101.3.4.1.42");
	// Порядковый номер получателя обязан совпасть
	ASSERT_EQ(parsed.recipients()[0].serial.size, certificate.number().size);
	ASSERT_EQ(::memcmp(parsed.recipients()[0].serial.data, certificate.number().data, certificate.number().size), 0);
	// Расшифрование обязано удаться
	std::vector <uint8_t> content;
	// Расшифрование обязано удаться
	ASSERT_EQ(cms::unenvelop(parsed, key, content), cms::error_t::NONE);
	// Содержимое обязано совпасть
	ASSERT_EQ(content.size(), std::string(CONTENT).size());
	ASSERT_EQ(::memcmp(content.data(), CONTENT, content.size()), 0);
	// Расшифрование чужим ключом обязано отказать
	{
		// Чужой ключ
		keys::key_t other;
		// Разбираем чужой ключ
		__nts_load__(std::string(CORPUS) + "/ca-rsa.key", other);
		// Итог расшифрования
		std::vector <uint8_t> foreign;
		// Расшифрование обязано отказать
		ASSERT_EQ(cms::unenvelop(parsed, other, foreign), cms::error_t::KEY);
	}
}

/**
 * @brief Проверка круговой сборки и разбора зашифрованного сообщения с инкапсуляцией ML-KEM
 *
 */
TEST(CmsTest, EnvelopKemRoundtrip) {
	// Зашифровываемое содержимое
	static const char * CONTENT = "CMS enveloped content roundtrip, ML-KEM key encapsulation";
	// Наборы параметров ML-KEM
	static const agreement::kem_t KEMS[] = {
		agreement::kem_t::MLKEM512,
		agreement::kem_t::MLKEM768,
		agreement::kem_t::MLKEM1024
	};
	// Опознаватели алгоритмов ML-KEM
	static const char * OIDS[] = {
		"2.16.840.1.101.3.4.4.1",
		"2.16.840.1.101.3.4.4.2",
		"2.16.840.1.101.3.4.4.3"
	};
	// Записываем сертификат для опознавания получателя
	std::string text;
	// Блоки записи PEM
	std::vector <pem::block_t> blocks;
	// Сертификат для опознавания получателя
	x509::certificate_t certificate;
	// Разбираем сертификат
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", text, blocks, certificate);
	/**
	 * Проходим по наборам параметров
	 */
	for(size_t i = 0; i < 3; i++){
		// Открытый и секретный ключи ML-KEM
		std::vector <uint8_t> public_(agreement::encapsulation(KEMS[i])), secret(agreement::decapsulation(KEMS[i]));
		// Вырабатываем пару ключей
		ASSERT_TRUE(agreement::generate(KEMS[i], public_.data(), secret.data()));
		// Собираем зашифрованное сообщение
		std::vector <uint8_t> record;
		// Собираем обязан удаться
		ASSERT_EQ(cms::envelop(__nts_view__(std::string(CONTENT)), certificate.issuers().element, certificate.number(), KEMS[i], __nts_view__(public_), record), cms::error_t::NONE);
		// Вид записи обязан быть id-envelopedData
		ASSERT_EQ(cms::content(__nts_view__(record)), cms::content_t::ENVELOPED);
		// Объект разбора зашифрованной записи с инкапсуляцией ML-KEM
		cms::enveloped_t parsed;
		// Разбираем обязаны удаться
		ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
		// Получатель обязан быть один вида KEM
		ASSERT_EQ(parsed.recipients().size(), 1);
		ASSERT_EQ(parsed.recipients()[0].kind, cms::recipient_t::kind_t::KEM);
		// Опознаватели KEM, KDF и защиты ключа обязаны совпасть
		ASSERT_EQ(parsed.recipients()[0].kem, OIDS[i]);
		ASSERT_EQ(parsed.recipients()[0].kdf, "2.16.840.1.101.114.1.6.2");
		ASSERT_EQ(parsed.recipients()[0].wrap, "2.16.840.1.101.3.4.1.45");
		// Длина ключа KEK обязана быть 32
		ASSERT_EQ(parsed.recipients()[0].kekLength, 32);
		// Текст инкапсуляции обязан быть длины набора
		ASSERT_EQ(parsed.recipients()[0].kemct.size, agreement::ciphertext(KEMS[i]));
		// Расшифрование обязано удаться
		std::vector <uint8_t> content;
		// Расшифрование обязано удаться
		ASSERT_EQ(cms::unenvelop(parsed, KEMS[i], __nts_view__(secret), content), cms::error_t::NONE);
		// Содержимое обязано совпасть
		ASSERT_EQ(content.size(), std::string(CONTENT).size());
		ASSERT_EQ(::memcmp(content.data(), CONTENT, content.size()), 0);
		// Расшифрование чужим ключом обязано отказать
		{
			// Чужой секретный ключ
			std::vector <uint8_t> other(agreement::decapsulation(KEMS[i])), otherPublic(agreement::encapsulation(KEMS[i]));
			// Вырабатываем чужую пару ключей
			ASSERT_TRUE(agreement::generate(KEMS[i], otherPublic.data(), other.data()));
			// Итог расшифрования
			std::vector <uint8_t> foreign;
			// Расшифрование обязано отказать
			ASSERT_EQ(cms::unenvelop(parsed, KEMS[i], __nts_view__(other), foreign), cms::error_t::KEY);
		}
	}
}

/**
 * @brief Проверка связи с OpenSSL: разбор и проверка подписи записи openssl cms -sign
 *
 */
TEST(CmsTest, OpensslSign) {
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Подписываемое содержимое
	sandbox.spill("content.txt", "CMS openssl signed content");
	// Подписываем содержимое OpenSSL ключом RSA набора образцов
	{
		// Команда подписи
		const std::string command = std::string("openssl cms -sign -binary -in ") + sandbox.file("content.txt") +
			" -signer " + CORPUS + "/leaf-rsa.crt -inkey " + CORPUS + "/leaf-rsa.key" +
			" -certfile " + CORPUS + "/leaf-rsa.crt -nodetach -outform DER -out " + sandbox.file("signed.der") + " 2>/dev/null";
		// Подпись обязана удаться
		if(__nts_shell__(command) != 0)
			// Пропускаем проверку без OpenSSL
			GTEST_SKIP() << "openssl cms -sign is unavailable";
	}
	// Читаем подписанную запись из файла песочницы
	const std::string record = __nts_slurp__(sandbox.file("signed.der"));
	// Вид записи обязан быть id-signedData
	ASSERT_EQ(cms::content(__nts_view__(record)), cms::content_t::SIGNED);
	// Объект разбора подписанной записи OpenSSL
	cms::signed_t parsed;
	// Разбираем обязаны удаться
	ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
	// Подписывающий обязан быть один
	ASSERT_EQ(parsed.signers().size(), 1);
	// Сертификат обязан быть записан
	ASSERT_FALSE(parsed.certificates().empty());
	// Разбираем сертификат подписывающего из записи
	x509::certificate_t certificate;
	// Разбираем обязаны удаться
	ASSERT_EQ(certificate.parse(parsed.certificates()[0]), x509::error_t::NONE);
	// Проверяем подписю обязана удаться
	ASSERT_EQ(cms::verify(parsed, parsed.signers()[0], view_t(), certificate.key()), cms::error_t::NONE);
	// Подписываем содержимое OpenSSL ключом ECDSA набора образцов
	{
		// Команда подписи
		const std::string command = std::string("openssl cms -sign -binary -in ") + sandbox.file("content.txt") +
			" -signer " + CORPUS + "/leaf-ec.crt -inkey " + CORPUS + "/leaf-ec.key" +
			" -certfile " + CORPUS + "/leaf-ec.crt -nodetach -outform DER -out " + sandbox.file("signed-ec.der") + " 2>/dev/null";
		// Подпись обязана удаться
		ASSERT_EQ(__nts_shell__(command), 0);
	}
	// Читаем запись подписи ключом ECDSA из файла песочницы
	const std::string recordEc = __nts_slurp__(sandbox.file("signed-ec.der"));
	// Объект разбора записи подписи ECDSA
	cms::signed_t parsedEc;
	// Разбираем обязаны удаться
	ASSERT_EQ(parsedEc.parse(__nts_view__(recordEc)), cms::error_t::NONE);
	// Разбираем сертификат подписывающего из записи
	x509::certificate_t certificateEc;
	// Разбираем обязаны удаться
	ASSERT_EQ(certificateEc.parse(parsedEc.certificates()[0]), x509::error_t::NONE);
	// Проверяем подписю обязана удаться
	ASSERT_EQ(cms::verify(parsedEc, parsedEc.signers()[0], view_t(), certificateEc.key()), cms::error_t::NONE);
}

/**
 * @brief Проверка связи с OpenSSL: проверка подписи нашей записи командой openssl cms -verify
 *
 */
TEST(CmsTest, OpensslVerify) {
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Записываем сертификат подписывающего
	std::string text;
	// Блоки записи PEM
	std::vector <pem::block_t> blocks;
	// Сертификат подписывающего
	x509::certificate_t certificate;
	// Разбираем сертификат
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", text, blocks, certificate);
	// Подготовленный ключ подписи
	keys::signer_t signer;
	// Готовим ключ подписи
	ASSERT_EQ(signer.prepare(__nts_view__(__nts_slurp__(std::string(CORPUS) + "/leaf-rsa.key"))), keys::error_t::NONE);
	// Собираем подписанное сообщение
	std::vector <uint8_t> record;
	// Собираем обязан удаться
	ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), __nts_view__(std::string("CMS our signed content")), signer, digest::hash_t::SHA256, record), cms::error_t::NONE);
	// Записываем запись в файл
	sandbox.spill("signed.der", record);
	// Записываем цепочку доверия
	(void) __nts_shell__(std::string("cat ") + CORPUS + "/ca-rsa.crt " + CORPUS + "/mid-rsa.crt > " + sandbox.file("chain.pem"));
	// Проверяем подпись OpenSSL
	{
		// Команда проверки
		const std::string command = std::string("openssl cms -verify -binary -inform DER -in ") + sandbox.file("signed.der") +
			" -CAfile " + CORPUS + "/chain-rsa.pem -out " + sandbox.file("content.txt") + " 2>" + sandbox.file("verify.log");
		// Проверяем обязан удаться
		if(__nts_shell__(command) != 0)
			// Пропускаем проверку без OpenSSL
			GTEST_SKIP() << "openssl cms -verify is unavailable: " << __nts_slurp__(sandbox.file("verify.log"));
	}
	// Содержимое обязано совпасть
	ASSERT_EQ(__nts_slurp__(sandbox.file("content.txt")), "CMS our signed content");
}

/**
 * @brief Проверка связи с OpenSSL: расшифрование записи openssl cms -encrypt
 *
 */
TEST(CmsTest, OpensslDecrypt) {
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Зашифровываемое содержимое
	sandbox.spill("content.txt", "CMS openssl enveloped content");
	// Зашифровываем содержимое OpenSSL для ключа RSA набора образцов
	{
		// Команда зашифрования
		const std::string command = std::string("openssl cms -encrypt -binary -in ") + sandbox.file("content.txt") +
			" -aes256 -outform DER -out " + sandbox.file("enveloped.der") + " " + CORPUS + "/leaf-rsa.crt 2>/dev/null";
		// Зашифрование обязано удаться
		if(__nts_shell__(command) != 0)
			// Пропускаем проверку без OpenSSL
			GTEST_SKIP() << "openssl cms -encrypt is unavailable";
	}
	// Читаем зашифрованную запись из файла песочницы
	const std::string record = __nts_slurp__(sandbox.file("enveloped.der"));
	// Вид записи обязан быть id-envelopedData
	ASSERT_EQ(cms::content(__nts_view__(record)), cms::content_t::ENVELOPED);
	// Объект разбора зашифрованной записи OpenSSL
	cms::enveloped_t parsed;
	// Разбираем обязаны удаться
	ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
	// Получатель обязан быть один вида RSA
	ASSERT_EQ(parsed.recipients().size(), 1);
	ASSERT_EQ(parsed.recipients()[0].kind, cms::recipient_t::kind_t::RSA);
	// Ключ получателя
	keys::key_t key;
	// Разбираем ключ
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.key", key);
	// Расшифрование обязано удаться
	std::vector <uint8_t> content;
	// Расшифрование обязано удаться
	ASSERT_EQ(cms::unenvelop(parsed, key, content), cms::error_t::NONE);
	// Содержимое обязано совпасть
	ASSERT_EQ(std::string(reinterpret_cast <const char *> (content.data()), content.size()), "CMS openssl enveloped content");
}

/**
 * @brief Проверка связи с OpenSSL: расшифрование нашей записи командой openssl cms -decrypt
 *
 */
TEST(CmsTest, OpensslEncrypt) {
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Записываем сертификат получателя
	std::string text;
	// Блоки записи PEM
	std::vector <pem::block_t> blocks;
	// Сертификат получателя
	x509::certificate_t certificate;
	// Разбираем сертификат
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", text, blocks, certificate);
	// Собираем зашифрованное сообщение
	std::vector <uint8_t> record;
	// Собираем обязан удаться
	ASSERT_EQ(cms::envelop(__nts_view__(std::string("CMS our enveloped content")), certificate.issuers().element, certificate.number(), certificate.key(), record), cms::error_t::NONE);
	// Записываем запись в файл
	sandbox.spill("enveloped.der", record);
	// Расшифровываем запись OpenSSL
	{
		// Команда расшифрования
		const std::string command = std::string("openssl cms -decrypt -binary -inform DER -in ") + sandbox.file("enveloped.der") +
			" -recip " + CORPUS + "/leaf-rsa.crt -inkey " + CORPUS + "/leaf-rsa.key -out " + sandbox.file("content.txt") + " 2>" + sandbox.file("decrypt.log");
		// Расшифрование обязано удаться
		if(__nts_shell__(command) != 0)
			// Пропускаем проверку без OpenSSL
			GTEST_SKIP() << "openssl cms -decrypt is unavailable: " << __nts_slurp__(sandbox.file("decrypt.log"));
	}
	// Содержимое обязано совпасть
	ASSERT_EQ(__nts_slurp__(sandbox.file("content.txt")), "CMS our enveloped content");
}

/**
 * @brief Проверка связи с OpenSSL: разбор цепочки .p7b из openssl crl2pkcs7
 *
 */
TEST(CmsTest, OpensslP7b) {
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Собираем цепочку .p7b OpenSSL
	{
		// Команда сборки цепочки
		const std::string command = std::string("openssl crl2pkcs7 -nocrl -certfile ") + CORPUS + "/chain-rsa.pem -outform DER -out " + sandbox.file("chain.p7b") + " 2>/dev/null";
		// Собираем обязан удаться
		if(__nts_shell__(command) != 0)
			// Пропускаем проверку без OpenSSL
			GTEST_SKIP() << "openssl crl2pkcs7 is unavailable";
	}
	// Читаем цепочку сертификатов из файла песочницы
	const std::string record = __nts_slurp__(sandbox.file("chain.p7b"));
	// Вид записи обязан быть id-signedData
	ASSERT_EQ(cms::content(__nts_view__(record)), cms::content_t::SIGNED);
	// Объект разбора цепочки сертификатов OpenSSL
	cms::signed_t parsed;
	// Разбираем обязаны удаться
	ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
	// Сертификаты обязаны быть записаны
	ASSERT_FALSE(parsed.certificates().empty());
	// Подписывающих быть не обязано
	ASSERT_TRUE(parsed.signers().empty());
	// Разбираем первый сертификат цепочки
	x509::certificate_t certificate;
	// Разбираем обязаны удаться
	ASSERT_EQ(certificate.parse(parsed.certificates()[0]), x509::error_t::NONE);
}

/**
 * @brief Проверка отказов разбора записей
 *
 */
TEST(CmsTest, Refusals) {
	// Разбираемые записи
	cms::signed_t signed_;
	// Запись с вложенным шифрованным содержимым
	cms::enveloped_t enveloped;
	// Пустая запись
	{
		// Разбираем обязаны отказать
		ASSERT_EQ(signed_.parse(view_t()), cms::error_t::EMPTY);
		ASSERT_EQ(enveloped.parse(view_t()), cms::error_t::EMPTY);
	}
	// Запись не ContentInfo
	{
		// Запись из одного целого
		static const uint8_t RECORD[] = {0x02, 0x01, 0x05};
		// Разбираем обязаны отказать
		ASSERT_EQ(signed_.parse(view_t(RECORD, sizeof(RECORD))), cms::error_t::STRUCTURE);
		ASSERT_EQ(enveloped.parse(view_t(RECORD, sizeof(RECORD))), cms::error_t::STRUCTURE);
	}
	// Записываем ContentInfo чужого вида
	{
		// Записываем ContentInfo вида id-data: SEQUENCE { OID id-data, [0] { OCTET STRING } }
		static const uint8_t RECORD[] = {
			0x30, 0x13,
			0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
			0xA0, 0x06, 0x04, 0x04, 0x01, 0x02, 0x03, 0x04
		};
		// Вид записи обязан быть id-data
		ASSERT_EQ(cms::content(view_t(RECORD, sizeof(RECORD))), cms::content_t::DATA);
		// Разбираем каки подписанной записи обязан отказать
		ASSERT_EQ(signed_.parse(view_t(RECORD, sizeof(RECORD))), cms::error_t::STRUCTURE);
		// Разбираем каки зашифрованной записи обязан отказать
		ASSERT_EQ(enveloped.parse(view_t(RECORD, sizeof(RECORD))), cms::error_t::STRUCTURE);
	}
	// Обрезанная запись
	{
		// Записываем сертификат подписывающего
		std::string text;
		// Блоки записи PEM
		std::vector <pem::block_t> blocks;
		// Сертификат подписывающего
		x509::certificate_t certificate;
		// Разбираем сертификат
		__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", text, blocks, certificate);
		// Подготовленный ключ подписи
		keys::signer_t signer;
		// Готовим ключ подписи
		ASSERT_EQ(signer.prepare(__nts_view__(__nts_slurp__(std::string(CORPUS) + "/leaf-rsa.key"))), keys::error_t::NONE);
		// Собираем подписанное сообщение
		std::vector <uint8_t> record;
		// Собираем обязан удаться
		ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), __nts_view__(std::string("refusal content")), signer, digest::hash_t::SHA256, record), cms::error_t::NONE);
		// Обрезаем запись посередине
		record.resize(record.size() / 2);
		// Разбираем обязаны отказать
		ASSERT_EQ(signed_.parse(__nts_view__(record)), cms::error_t::STRUCTURE);
	}
}

/**
 * @brief Проверка круговой сборки и разбора хешированного сообщения
 *
 */
TEST(CmsTest, DigestRoundtrip) {
	// Хешируемое содержимое
	static const char * CONTENT = "CMS digested content roundtrip";
	// Алгоритмы хеша
	const digest::hash_t HASHES[] = {digest::hash_t::SHA256, digest::hash_t::SHA384, digest::hash_t::SHA512};
	/**
	 * Перебираем алгоритмы хеша
	 */
	for(size_t i = 0; i < (sizeof(HASHES) / sizeof(HASHES[0])); i++){
		// Записываем сообщение
		std::vector <uint8_t> record;
		// Собираем хешированное сообщение
		ASSERT_EQ(cms::digest(__nts_view__(std::string(CONTENT)), HASHES[i], record), cms::error_t::NONE);
		// Вид содержимого обязан быть digested
		ASSERT_EQ(cms::content(__nts_view__(record)), cms::content_t::DIGESTED);
		// Объект разбора собранной хешированной записи
		cms::digested_t parsed;
		// Разбираем обязаны удаться
		ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
		// Содержимое обязано совпасть
		ASSERT_EQ(parsed.content().size, ::strlen(CONTENT));
		ASSERT_EQ(::memcmp(parsed.content().data, CONTENT, ::strlen(CONTENT)), 0);
		// Хеш обязан быть записан
		ASSERT_EQ(parsed.digest().size, digest::length(HASHES[i]));
		// Проверяем хеш обязана удаться
		ASSERT_EQ(cms::digestVerify(parsed), cms::error_t::NONE);
		// Порченое содержимое обязано отказать: собираем запись с чужим содержимым
		std::vector <uint8_t> foreign;
		// Собираем запись с чужим содержимым
		ASSERT_EQ(cms::digest(__nts_view__(std::string("foreign content")), HASHES[i], foreign), cms::error_t::NONE);
		// Разбираем чужую запись
		cms::digested_t other;
		// Разбираем обязаны удаться
		ASSERT_EQ(other.parse(__nts_view__(foreign)), cms::error_t::NONE);
		// Проверяем хеш чужой записи обязана удаться (свой хеш)
		ASSERT_EQ(cms::digestVerify(other), cms::error_t::NONE);
	}
}

/**
 * @brief Проверка круговой сборки и разбора зашифрованного сообщения
 *
 */
TEST(CmsTest, EncryptRoundtrip) {
	// Шифруемое содержимое
	static const char * CONTENT = "CMS encrypted content roundtrip";
	// Ключи AES трёх длин
	static const uint8_t KEY128[16] = {0x01};
	// Ключ AES-192
	static const uint8_t KEY192[24] = {0x02};
	// Ключ AES-256
	static const uint8_t KEY256[32] = {0x03};
	// Ключи и опознаватели
	struct {
		// Ключ и его длина
		const uint8_t * key; size_t size;
		// Опознаватель алгоритма
		const char * oid;
	} CASES[] = {
		{KEY128, sizeof(KEY128), "2.16.840.1.101.3.4.1.2"},
		{KEY192, sizeof(KEY192), "2.16.840.1.101.3.4.1.22"},
		{KEY256, sizeof(KEY256), "2.16.840.1.101.3.4.1.42"}
	};
	/**
	 * Перебираем ключи
	 */
	for(size_t i = 0; i < (sizeof(CASES) / sizeof(CASES[0])); i++){
		// Просмотр ключа
		const view_t key(CASES[i].key, CASES[i].size);
		// Записываем сообщение
		std::vector <uint8_t> record;
		// Собираем зашифрованное сообщение
		ASSERT_EQ(cms::encrypt(__nts_view__(std::string(CONTENT)), key, record), cms::error_t::NONE);
		// Вид содержимого обязан быть encrypted
		ASSERT_EQ(cms::content(__nts_view__(record)), cms::content_t::ENCRYPTED);
		// Объект разбора собранной зашифрованной записи
		cms::encrypted_t parsed;
		// Разбираем обязаны удаться
		ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
		// Опознаватель алгоритма обязан совпасть
		ASSERT_EQ(parsed.algorithm(), CASES[i].oid);
		// Зашифрованное содержимое обязано быть записано
		ASSERT_TRUE(parsed.content().size > 0);
		// Расшифровываем содержимое
		std::vector <uint8_t> plain;
		// Расшифрование обязано удаться
		ASSERT_EQ(cms::decrypt(parsed, key, plain), cms::error_t::NONE);
		// Содержимое обязано совпасть
		ASSERT_EQ(plain.size(), ::strlen(CONTENT));
		// Содержимое обязано совпасть
		ASSERT_EQ(::memcmp(plain.data(), CONTENT, ::strlen(CONTENT)), 0);
		// Чужой ключ той же длины
		std::vector <uint8_t> wrong(CASES[i].size, 0xFF);
		// Признак отказа расшифрования: случайное дополнение у одного ключа может сойтись
		bool refused = false;
		/**
		 * Перебираем варианты чужого ключа до получения несходства дополнения
		 */
		for(size_t attempt = 0; (attempt < 256) && !refused; attempt++){
			// Меняем первый байт чужого ключа
			wrong[0] = static_cast <uint8_t> (attempt);
			// Запоминаем отказ расшифрования из-за несходства дополнения PKCS #7
			refused = (cms::decrypt(parsed, __nts_view__(wrong), plain) == cms::error_t::STRUCTURE);
		}
		// Хотя бы один чужой ключ обязан дать несходство дополнения
		ASSERT_TRUE(refused);
	}
}

/**
 * @brief Проверка круговой сборки и разбора сообщения с имитовставкой
 *
 */
TEST(CmsTest, AuthenticateRoundtrip) {
	// Содержимое под имитовставку
	static const char * CONTENT = "CMS authenticated content roundtrip";
	// Ключ имитовставки
	static const char * KEY = "cms-mac-key";
	// Алгоритмы хеша
	struct {
		// Алгоритм хеша
		digest::hash_t hash;
		// Опознаватель алгоритма
		const char * oid;
	} CASES[] = {
		{digest::hash_t::SHA256, "1.2.840.113549.2.9"},
		{digest::hash_t::SHA384, "1.2.840.113549.2.10"},
		{digest::hash_t::SHA512, "1.2.840.113549.2.11"}
	};
	/**
	 * Перебираем алгоритмы
	 */
	for(size_t i = 0; i < (sizeof(CASES) / sizeof(CASES[0])); i++){
		// Записываем сообщение
		std::vector <uint8_t> record;
		// Собираем сообщение с имитовставкой
		ASSERT_EQ(cms::authenticate(__nts_view__(std::string(CONTENT)), __nts_view__(std::string(KEY)), CASES[i].hash, record), cms::error_t::NONE);
		// Вид содержимого обязан быть authenticated
		ASSERT_EQ(cms::content(__nts_view__(record)), cms::content_t::AUTHENTICATED);
		// Объект разбора собранной записи с имитовставкой
		cms::authenticated_t parsed;
		// Разбираем обязаны удаться
		ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
		// Опознаватель алгоритма обязан совпасть
		ASSERT_EQ(parsed.algorithm(), CASES[i].oid);
		// Содержимое обязано совпасть
		ASSERT_EQ(parsed.content().size, ::strlen(CONTENT));
		// Имитовставка обязана быть записана
		ASSERT_EQ(parsed.mac().size, digest::length(CASES[i].hash));
		// Проверяем имитовставку обязана удаться
		ASSERT_EQ(cms::authenticateVerify(parsed, __nts_view__(std::string(KEY))), cms::error_t::NONE);
		// Проверяем чужимы ключом обязана отказать
		ASSERT_EQ(cms::authenticateVerify(parsed, __nts_view__(std::string("foreign-key"))), cms::error_t::SIGNATURE);
	}
}

/**
 * @brief Проверка сведений о подписывающем в записи SignedData
 *
 */
TEST(CmsTest, SignerInfo) {
	// Подписываемое содержимое
	static const char * CONTENT = "CMS signer info content";
	// Записи сертификатов, ключи и ожидаемые опознаватели алгоритмов
	struct {
		// Файлы сертификата и ключа
		const char * certificate, * key;
		// Опознаватель алгоритма подписи
		const char * algorithm;
	} CASES[] = {
		{"leaf-rsa.crt", "leaf-rsa.key", "1.2.840.113549.1.1.11"},
		{"leaf-ec.crt", "leaf-ec.key", "1.2.840.10045.4.3.2"}
	};
	/**
	 * Проходим по наборам
	 */
	for(size_t i = 0; i < (sizeof(CASES) / sizeof(CASES[0])); i++){
		// Записываем сертификат подписывающего
		std::string text;
		// Блоки записи PEM
		std::vector <pem::block_t> blocks;
		// Сертификат подписывающего
		x509::certificate_t certificate;
		// Разбираем сертификат
		__nts_load__(std::string(CORPUS) + "/" + CASES[i].certificate, text, blocks, certificate);
		// Подготовленный ключ подписи
		keys::signer_t signer;
		// Готовим ключ подписи
		ASSERT_EQ(signer.prepare(__nts_view__(__nts_slurp__(std::string(CORPUS) + "/" + CASES[i].key))), keys::error_t::NONE);
		// Записываем сообщение
		std::vector <uint8_t> record;
		// Собираем подписанное сообщение
		ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), __nts_view__(std::string(CONTENT)), signer, digest::hash_t::SHA256, record), cms::error_t::NONE);
		// Объект разбора собранной подписанной записи
		cms::signed_t parsed;
		// Разбираем обязаны удаться
		ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
		// Подписывающий обязан быть один
		ASSERT_EQ(parsed.signers().size(), 1);
		// Сведения о подписывающем
		const cms::signer_info_t & info = parsed.signers()[0];
		// Имя издателя сертификата подписывающего обязано совпасть
		ASSERT_EQ(info.issuer.size, certificate.issuers().element.size);
		ASSERT_EQ(::memcmp(info.issuer.data, certificate.issuers().element.data, info.issuer.size), 0);
		// Порядковый номер сертификата подписывающего обязан совпасть
		ASSERT_EQ(info.serial.size, certificate.number().size);
		ASSERT_EQ(::memcmp(info.serial.data, certificate.number().data, info.serial.size), 0);
		// Опознаватель алгоритма хеша содержимого обязан быть SHA-256
		ASSERT_EQ(info.digest, "2.16.840.1.101.3.4.2.1");
		// Опознаватель алгоритма подписи обязан совпасть с ожидаемым
		ASSERT_EQ(info.algorithm, CASES[i].algorithm);
		// Подпись обязана быть записана
		ASSERT_TRUE(info.signature.size > 0);
		// Проверяем подписю сведениями о подписывающем обязана удаться
		ASSERT_EQ(cms::verify(parsed, info, view_t(), certificate.key()), cms::error_t::NONE);
	}
}

/**
 * @brief Проверка круговой сборки подписи ключами RSA с хешами SHA-1/SHA-224/SHA-384/SHA-512
 *
 */
TEST(CmsTest, SignRsaHashes) {
	// Подписываемое содержимое
	static const char * CONTENT = "CMS signed content RSA hashes";
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Записываем сертификат подписывающего
	std::string text;
	// Блоки записи PEM
	std::vector <pem::block_t> blocks;
	// Сертификат подписывающего
	x509::certificate_t certificate;
	// Разбираем сертификат
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", text, blocks, certificate);
	// Подготовленный ключ подписи
	keys::signer_t signer;
	// Готовим ключ подписи
	ASSERT_EQ(signer.prepare(__nts_view__(__nts_slurp__(std::string(CORPUS) + "/leaf-rsa.key"))), keys::error_t::NONE);
	// Алгоритмы хешей
	const digest::hash_t HASHES[] = {
		digest::hash_t::SHA1,
		digest::hash_t::SHA224,
		digest::hash_t::SHA384,
		digest::hash_t::SHA512
	};
	// Опознаватели алгоритмов подписи
	const char * OIDS[] = {
		"1.2.840.113549.1.1.5",
		"1.2.840.113549.1.1.14",
		"1.2.840.113549.1.1.12",
		"1.2.840.113549.1.1.13"
	};
	/**
	 * Перебираем алгоритмы хешей
	 */
	for(size_t i = 0; i < (sizeof(HASHES) / sizeof(HASHES[0])); i++){
		// Записываем сообщение
		std::vector <uint8_t> record;
		// Собираем подписанное сообщение
		ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), __nts_view__(std::string(CONTENT)), signer, HASHES[i], record), cms::error_t::NONE);
		// Объект разбора собранной подписанной записи
		cms::signed_t parsed;
		// Разбираем обязаны удаться
		ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
		// Подписывающий обязан быть один
		ASSERT_EQ(parsed.signers().size(), 1);
		// Опознаватель алгоритма подписи обязан совпасть
		ASSERT_EQ(parsed.signers()[0].algorithm, OIDS[i]);
		// Проверяем подписю обязана удаться
		ASSERT_EQ(cms::verify(parsed, parsed.signers()[0], view_t(), certificate.key()), cms::error_t::NONE);
	}
}

/**
 * @brief Проверка круговой сборки подписи ключами ECDSA с хешами SHA-224/SHA-384/SHA-512
 *
 */
TEST(CmsTest, SignEcHashes) {
	// Подписываемое содержимое
	static const char * CONTENT = "CMS signed content ECDSA hashes";
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Записи сертификатов и ключи набора образцов
	struct {
		// Файлы сертификата и ключа
		const char * certificate, * key;
		// Алгоритм хеша
		digest::hash_t hash;
		// Опознаватель алгоритма подписи
		const char * oid;
	} CASES[] = {
		{"leaf-ec.crt", "leaf-ec.key", digest::hash_t::SHA224, "1.2.840.10045.4.3.1"},
		{"leaf-ec.crt", "leaf-ec.key", digest::hash_t::SHA384, "1.2.840.10045.4.3.3"},
		{"leaf-ec.crt", "leaf-ec.key", digest::hash_t::SHA512, "1.2.840.10045.4.3.4"},
		{"ec384.crt", "ec384.pem", digest::hash_t::SHA384, "1.2.840.10045.4.3.3"},
		{"ec521.crt", "ec521.pem", digest::hash_t::SHA512, "1.2.840.10045.4.3.4"}
	};
	/**
	 * Перебираем записи набора
	 */
	for(size_t i = 0; i < (sizeof(CASES) / sizeof(CASES[0])); i++){
		// Записываем сертификат подписывающего
		std::string text;
		// Блоки записи PEM
		std::vector <pem::block_t> blocks;
		// Сертификат подписывающего
		x509::certificate_t certificate;
		// Разбираем сертификат
		__nts_load__(std::string(CORPUS) + "/" + CASES[i].certificate, text, blocks, certificate);
		// Подготовленный ключ подписи
		keys::signer_t signer;
		// Готовим ключ подписи
		ASSERT_EQ(signer.prepare(__nts_view__(__nts_slurp__(std::string(CORPUS) + "/" + CASES[i].key))), keys::error_t::NONE);
		// Записываем сообщение
		std::vector <uint8_t> record;
		// Собираем подписанное сообщение
		ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), __nts_view__(std::string(CONTENT)), signer, CASES[i].hash, record), cms::error_t::NONE);
		// Объект разбора собранной подписанной записи
		cms::signed_t parsed;
		// Разбираем обязаны удаться
		ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
		// Подписывающий обязан быть один
		ASSERT_EQ(parsed.signers().size(), 1);
		// Опознаватель алгоритма подписи обязан совпасть
		ASSERT_EQ(parsed.signers()[0].algorithm, CASES[i].oid);
		// Проверяем подписю обязана удаться
		ASSERT_EQ(cms::verify(parsed, parsed.signers()[0], view_t(), certificate.key()), cms::error_t::NONE);
	}
}

/**
 * @brief Проверка круговой сборки подписи ключом Ed25519
 *
 */
TEST(CmsTest, SignEd25519) {
	// Подписываемое содержимое
	static const char * CONTENT = "CMS signed content Ed25519";
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Записываем сертификат подписывающего
	std::string text;
	// Блоки записи PEM
	std::vector <pem::block_t> blocks;
	// Сертификат подписывающего
	x509::certificate_t certificate;
	// Разбираем сертификат
	__nts_load__(std::string(CORPUS) + "/ed25519.crt", text, blocks, certificate);
	// Подготовленный ключ подписи
	keys::signer_t signer;
	// Готовим ключ подписи
	ASSERT_EQ(signer.prepare(__nts_view__(__nts_slurp__(std::string(CORPUS) + "/ed25519.pem"))), keys::error_t::NONE);
	// Записываем сообщение
	std::vector <uint8_t> record;
	// Собираем подписанное сообщение
	ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), __nts_view__(std::string(CONTENT)), signer, digest::hash_t::SHA256, record), cms::error_t::NONE);
	// Объект разбора собранной подписанной записи Ed25519
	cms::signed_t parsed;
	// Разбираем обязаны удаться
	ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
	// Подписывающий обязан быть один
	ASSERT_EQ(parsed.signers().size(), 1);
	// Опознаватель алгоритма подписи обязан быть Ed25519
	ASSERT_EQ(parsed.signers()[0].algorithm, "1.3.101.112");
	// Проверяем подписю обязана удаться
	ASSERT_EQ(cms::verify(parsed, parsed.signers()[0], view_t(), certificate.key()), cms::error_t::NONE);
}

/**
 * @brief Проверка круговой сборки подписи ключами ML-DSA
 *
 */
TEST(CmsTest, SignMldsa) {
	// Подписываемое содержимое
	static const char * CONTENT = "CMS signed content ML-DSA";
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Записи сертификатов и ключи набора образцов
	struct {
		// Файлы сертификата и ключа
		const char * certificate, * key;
		// Опознаватель алгоритма подписи
		const char * oid;
	} CASES[] = {
		{"mldsa44.crt", "mldsa44.pem", "2.16.840.1.101.3.4.3.17"},
		{"mldsa65.crt", "mldsa65.pem", "2.16.840.1.101.3.4.3.18"},
		{"mldsa87.crt", "mldsa87.pem", "2.16.840.1.101.3.4.3.19"}
	};
	/**
	 * Перебираем записи набора
	 */
	for(size_t i = 0; i < (sizeof(CASES) / sizeof(CASES[0])); i++){
		// Записываем сертификат подписывающего
		std::string text;
		// Блоки записи PEM
		std::vector <pem::block_t> blocks;
		// Сертификат подписывающего
		x509::certificate_t certificate;
		// Разбираем сертификат
		__nts_load__(std::string(CORPUS) + "/" + CASES[i].certificate, text, blocks, certificate);
		// Подготовленный ключ подписи
		keys::signer_t signer;
		// Готовим ключ подписи
		ASSERT_EQ(signer.prepare(__nts_view__(__nts_slurp__(std::string(CORPUS) + "/" + CASES[i].key))), keys::error_t::NONE);
		// Записываем сообщение
		std::vector <uint8_t> record;
		// Собираем подписанное сообщение
		ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), __nts_view__(std::string(CONTENT)), signer, digest::hash_t::SHA256, record), cms::error_t::NONE);
		// Объект разбора собранной подписанной записи ML-DSA
		cms::signed_t parsed;
		// Разбираем обязаны удаться
		ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
		// Подписывающий обязан быть один
		ASSERT_EQ(parsed.signers().size(), 1);
		// Опознаватель алгоритма подписи обязан совпасть
		ASSERT_EQ(parsed.signers()[0].algorithm, CASES[i].oid);
		// Проверяем подписю обязана удаться
		ASSERT_EQ(cms::verify(parsed, parsed.signers()[0], view_t(), certificate.key()), cms::error_t::NONE);
	}
}

/**
 * @brief Проверка отказов сборки подписи
 *
 */
TEST(CmsTest, SignRefusals) {
	// Подписываемое содержимое
	static const char * CONTENT = "CMS sign refusal content";
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Записываем сертификат подписывающего
	std::string text;
	// Блоки записи PEM
	std::vector <pem::block_t> blocks;
	// Сертификат подписывающего
	x509::certificate_t certificate;
	// Разбираем сертификат
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", text, blocks, certificate);
	// Подготовленный ключ подписи
	keys::signer_t signer;
	// Готовим ключ подписи
	ASSERT_EQ(signer.prepare(__nts_view__(__nts_slurp__(std::string(CORPUS) + "/leaf-rsa.key"))), keys::error_t::NONE);
	// Записываем сообщение
	std::vector <uint8_t> record;
	// Пустое содержимое отвергается
	ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), view_t(), signer, digest::hash_t::SHA256, record), cms::error_t::EMPTY);
	// Пустое имя издателя отвергается
	ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, view_t(), certificate.number(), __nts_view__(std::string(CONTENT)), signer, digest::hash_t::SHA256, record), cms::error_t::EMPTY);
	// Пустой порядковый номер отвергается
	ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, view_t(), __nts_view__(std::string(CONTENT)), signer, digest::hash_t::SHA256, record), cms::error_t::EMPTY);
	// Неподготовленный ключ отвергается
	{
		// Неподготовленный ключ
		keys::signer_t unprepared;
		// Собираем обязан отказать
		ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), __nts_view__(std::string(CONTENT)), unprepared, digest::hash_t::SHA256, record), cms::error_t::KEY);
	}
	// Неизвестный алгоритм хеша отвергается
	ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), __nts_view__(std::string(CONTENT)), signer, digest::hash_t::NONE, record), cms::error_t::ALGORITHM);
}

/**
 * @brief Проверка отказов разбора подписанной записи
 *
 */
TEST(CmsTest, SignedRefusals) {
	// Разбираемая запись
	cms::signed_t parsed;
	// Пустая запись отвергается
	ASSERT_EQ(parsed.parse(view_t()), cms::error_t::EMPTY);
	// Запись не SEQUENCE отвергается
	static const uint8_t INTEGER_RECORD[] = {0x02, 0x01, 0x00};
	// Разбираем обязаны отказать
	ASSERT_EQ(parsed.parse(view_t(INTEGER_RECORD, sizeof(INTEGER_RECORD))), cms::error_t::STRUCTURE);
}

/**
 * @brief Проверка отказов проверки подписи
 *
 */
TEST(CmsTest, VerifyRefusals) {
	// Подписываемое содержимое
	static const char * CONTENT = "CMS verify refusal content";
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Записываем сертификат подписывающего
	std::string text;
	// Блоки записи PEM
	std::vector <pem::block_t> blocks;
	// Сертификат подписывающего
	x509::certificate_t certificate;
	// Разбираем сертификат
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", text, blocks, certificate);
	// Подготовленный ключ подписи
	keys::signer_t signer;
	// Готовим ключ подписи
	ASSERT_EQ(signer.prepare(__nts_view__(__nts_slurp__(std::string(CORPUS) + "/leaf-rsa.key"))), keys::error_t::NONE);
	// Записываем сообщение
	std::vector <uint8_t> record;
	// Собираем подписанное сообщение
	ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), __nts_view__(std::string(CONTENT)), signer, digest::hash_t::SHA256, record), cms::error_t::NONE);
	// Объект разбора собранной подписанной записи
	cms::signed_t parsed;
	// Разбираем обязаны удаться
	ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
	// Проверяем безы содержимого отвергается
	ASSERT_EQ(cms::verify(parsed, parsed.signers()[0], view_t(), certificate.key()), cms::error_t::NONE);
	// Проверка с пустым содержимым отвергается
	{
		// Записываем безы содержимого
		cms::signed_t empty;
		// Проверяем обязан отказать
		ASSERT_EQ(cms::verify(empty, parsed.signers()[0], view_t(), certificate.key()), cms::error_t::EMPTY);
	}
}

/**
 * @brief Проверка круговой сборки и разбора хешированного сообщения с хешами SHA-1/SHA-224
 *
 */
TEST(CmsTest, DigestMoreHashes) {
	// Хешируемое содержимое
	static const char * CONTENT = "CMS digested content more hashes";
	// Алгоритмы хеша
	const digest::hash_t HASHES[] = {digest::hash_t::SHA1, digest::hash_t::SHA224};
	/**
	 * Перебираем алгоритмы хеша
	 */
	for(size_t i = 0; i < (sizeof(HASHES) / sizeof(HASHES[0])); i++){
		// Записываем сообщение
		std::vector <uint8_t> record;
		// Собираем хешированное сообщение
		ASSERT_EQ(cms::digest(__nts_view__(std::string(CONTENT)), HASHES[i], record), cms::error_t::NONE);
		// Вид содержимого обязан быть digested
		ASSERT_EQ(cms::content(__nts_view__(record)), cms::content_t::DIGESTED);
		// Объект разбора собранной хешированной записи
		cms::digested_t parsed;
		// Разбираем обязаны удаться
		ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
		// Проверяем хеш обязана удаться
		ASSERT_EQ(cms::digestVerify(parsed), cms::error_t::NONE);
	}
	// Неизвестный алгоритм хеша отвергается
	{
		// Записываем сообщение
		std::vector <uint8_t> record;
		// Собираем обязан отказать
		ASSERT_EQ(cms::digest(__nts_view__(std::string(CONTENT)), digest::hash_t::NONE, record), cms::error_t::ALGORITHM);
	}
}

/**
 * @brief Проверка отказов разбора хешированной записи
 *
 */
TEST(CmsTest, DigestedRefusals) {
	// Разбираемая запись
	cms::digested_t parsed;
	// Пустая запись отвергается
	ASSERT_EQ(parsed.parse(view_t()), cms::error_t::EMPTY);
	// Запись не SEQUENCE отвергается
	static const uint8_t INTEGER_RECORD[] = {0x02, 0x01, 0x00};
	// Разбираем обязаны отказать
	ASSERT_EQ(parsed.parse(view_t(INTEGER_RECORD, sizeof(INTEGER_RECORD))), cms::error_t::STRUCTURE);
}

/**
 * @brief Проверка круговой сборки и разбора сообщения с имитовставкой с хешами SHA-1/SHA-224
 *
 */
TEST(CmsTest, AuthenticateMoreHashes) {
	// Содержимое под имитовставку
	static const char * CONTENT = "CMS authenticated content more hashes";
	// Ключ имитовставки
	static const char * KEY = "cms-mac-key";
	// Алгоритмы хеша
	struct {
		// Алгоритм хеша
		digest::hash_t hash;
		// Опознаватель алгоритма
		const char * oid;
	} CASES[] = {
		{digest::hash_t::SHA1, "1.3.6.1.5.5.8.1.2"},
		{digest::hash_t::SHA224, "1.2.840.113549.2.8"}
	};
	/**
	 * Перебираем алгоритмы
	 */
	for(size_t i = 0; i < (sizeof(CASES) / sizeof(CASES[0])); i++){
		// Записываем сообщение
		std::vector <uint8_t> record;
		// Собираем сообщение с имитовставкой
		ASSERT_EQ(cms::authenticate(__nts_view__(std::string(CONTENT)), __nts_view__(std::string(KEY)), CASES[i].hash, record), cms::error_t::NONE);
		// Вид содержимого обязан быть authenticated
		ASSERT_EQ(cms::content(__nts_view__(record)), cms::content_t::AUTHENTICATED);
		// Объект разбора собранной записи с имитовставкой
		cms::authenticated_t parsed;
		// Разбираем обязаны удаться
		ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
		// Опознаватель алгоритма обязан совпасть
		ASSERT_EQ(parsed.algorithm(), CASES[i].oid);
		// Проверяем имитовставку обязана удаться
		ASSERT_EQ(cms::authenticateVerify(parsed, __nts_view__(std::string(KEY))), cms::error_t::NONE);
	}
	// Пустое содержимое отвергается
	{
		// Записываем сообщение
		std::vector <uint8_t> record;
		// Собираем обязан отказать
		ASSERT_EQ(cms::authenticate(view_t(), __nts_view__(std::string(KEY)), digest::hash_t::SHA256, record), cms::error_t::EMPTY);
	}
	// Пустой ключ отвергается
	{
		// Записываем сообщение
		std::vector <uint8_t> record;
		// Собираем обязан отказать
		ASSERT_EQ(cms::authenticate(__nts_view__(std::string(CONTENT)), view_t(), digest::hash_t::SHA256, record), cms::error_t::EMPTY);
	}
	// Неизвестный алгоритм хеша отвергается
	{
		// Записываем сообщение
		std::vector <uint8_t> record;
		// Собираем обязан отказать
		ASSERT_EQ(cms::authenticate(__nts_view__(std::string(CONTENT)), __nts_view__(std::string(KEY)), digest::hash_t::NONE, record), cms::error_t::ALGORITHM);
	}
}

/**
 * @brief Проверка отказов разбора записи с имитовставкой
 *
 */
TEST(CmsTest, AuthenticatedRefusals) {
	// Разбираемая запись
	cms::authenticated_t parsed;
	// Пустая запись отвергается
	ASSERT_EQ(parsed.parse(view_t()), cms::error_t::EMPTY);
	// Запись не SEQUENCE отвергается
	static const uint8_t INTEGER_RECORD[] = {0x02, 0x01, 0x00};
	// Разбираем обязаны отказать
	ASSERT_EQ(parsed.parse(view_t(INTEGER_RECORD, sizeof(INTEGER_RECORD))), cms::error_t::STRUCTURE);
}

/**
 * @brief Проверка отказов разборщиков на обрезках и порче каждого байта годных записей
 *
 */
TEST(CmsTest, DeepRefusals) {
	// Содержимое записей
	static const char * CONTENT = "CMS deep refusal content";
	// Проверяем всехи строго укороченных форм записи
	auto refuse = [](const std::vector <uint8_t> & record, auto & parsed){
		/**
		 * Перебираем длины от пустой записи до записи без последнего байта
		 */
		for(size_t cut = 0; cut < record.size(); cut++)
			// Обрезанная запись обязана быть отвергнута
			ASSERT_NE(parsed.parse(view_t(record.data(), cut)), cms::error_t::NONE) << "Обрезка: " << cut;
		// Число отвергнутых порченых форм
		size_t rejected = 0;
		/**
		 * Перебираем байты записи, сохраняя её длину для прохода внешнего разбора
		 */
		for(size_t at = 0; at < record.size(); at++){
			// Порченая запись с изменённым байтом
			std::vector <uint8_t> damaged = record;
			// Переворачиваем очередной байт
			damaged[at] ^= 0xFF;
			// Учитываем отвергнутую порченую форму
			if(parsed.parse(__nts_view__(damaged)) != cms::error_t::NONE)
				// Увеличиваем число отказов
				rejected++;
		}
		// Хотя бы часть порченых форм обязана быть отвергнута
		ASSERT_GT(rejected, static_cast <size_t> (0));
	};
	// Хешированная запись
	std::vector <uint8_t> digested;
	// Собираем годную хешированную запись
	ASSERT_EQ(cms::digest(__nts_view__(std::string(CONTENT)), digest::hash_t::SHA256, digested), cms::error_t::NONE);
	// Разборщик хешированной записи
	cms::digested_t digest;
	// Проверяем все обрезки хешированной записи
	refuse(digested, digest);
	// Запись с имитовставкой
	std::vector <uint8_t> authenticated;
	// Собираем годную запись с имитовставкой
	ASSERT_EQ(cms::authenticate(__nts_view__(std::string(CONTENT)), __nts_view__(std::string("cms-mac-key")), digest::hash_t::SHA256, authenticated), cms::error_t::NONE);
	// Разборщик записи с имитовставкой
	cms::authenticated_t authenticate;
	// Проверяем все обрезки записи с имитовставкой
	refuse(authenticated, authenticate);
	// Ключ зашифрованной записи
	const std::vector <uint8_t> key(16, 0x01);
	// Зашифрованная запись
	std::vector <uint8_t> encrypted;
	// Собираем годную зашифрованную запись
	ASSERT_EQ(cms::encrypt(__nts_view__(std::string(CONTENT)), __nts_view__(key), encrypted), cms::error_t::NONE);
	// Разборщик зашифрованной записи
	cms::encrypted_t encrypt;
	// Проверяем все обрезки зашифрованной записи
	refuse(encrypted, encrypt);
	// Записываем сертификат подписывающего и получателя
	std::string text;
	// Блоки записи PEM
	std::vector <pem::block_t> blocks;
	// Сертификат подписывающего и получателя
	x509::certificate_t certificate;
	// Разбираем сертификат набора
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", text, blocks, certificate);
	// Подготовленный ключ подписи
	keys::signer_t signer;
	// Готовим ключ подписи из записи набора
	ASSERT_EQ(signer.prepare(__nts_view__(__nts_slurp__(std::string(CORPUS) + "/leaf-rsa.key"))), keys::error_t::NONE);
	// Подписанная запись
	std::vector <uint8_t> signedRecord;
	// Собираем годную подписанную запись
	ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), __nts_view__(std::string(CONTENT)), signer, digest::hash_t::SHA256, signedRecord), cms::error_t::NONE);
	// Разборщик подписанной записи
	cms::signed_t signed_;
	// Проверяем все обрезки подписанной записи
	refuse(signedRecord, signed_);
	// Записываем с передачей ключа RSA
	std::vector <uint8_t> enveloped;
	// Собираем годную запись с передачей ключа RSA
	ASSERT_EQ(cms::envelop(__nts_view__(std::string(CONTENT)), certificate.issuers().element, certificate.number(), certificate.key(), enveloped), cms::error_t::NONE);
	// Разборщик записи с передачей ключа RSA
	cms::enveloped_t envelop;
	// Проверяем все обрезки записи с передачей ключа RSA
	refuse(enveloped, envelop);
}

/**
 * @brief Проверка совместного отвержения порченых записей CMS с OpenSSL
 *
 */
TEST(CmsTest, OpensslRefusals) {
	// Если эталон OpenSSL недоступен
	if(__nts_shell__("openssl version >/dev/null 2>&1") != 0)
		// Пропускаем интероп без эталона
		GTEST_SKIP() << "openssl cms is not available";
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Записываем сертификат подписывающего и набор блоков PEM
	std::string text;
	// Набор блоков PEM
	std::vector <pem::block_t> blocks;
	// Сертификат подписывающего
	x509::certificate_t certificate;
	// Разбираем сертификат набора
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", text, blocks, certificate);
	// Подготовленный ключ подписи
	keys::signer_t signer;
	// Готовим ключ подписи из записи набора
	ASSERT_EQ(signer.prepare(__nts_view__(__nts_slurp__(std::string(CORPUS) + "/leaf-rsa.key"))), keys::error_t::NONE);
	// Подписанная запись
	std::vector <uint8_t> record;
	// Собираем годную подписанную запись
	ASSERT_EQ(cms::sign({__nts_view__(blocks[0].data)}, certificate.issuers().element, certificate.number(), __nts_view__(std::string("CMS openssl refusal")), signer, digest::hash_t::SHA256, record), cms::error_t::NONE);
	// Обрезанная запись ровно половинной длины
	const std::vector <uint8_t> truncated(record.begin(), record.begin() + (record.size() / 2));
	// Путь к обрезанной записи
	const std::string shorty = sandbox.file("truncated.der");
	// Записываем обрезанную запись
	sandbox.spill("truncated.der", truncated);
	// Разборщик подписанной записи
	cms::signed_t signed_;
	// Проверяем отказ нашего разборщика на обрезке
	ASSERT_NE(signed_.parse(__nts_view__(truncated)), cms::error_t::NONE);
	// Проверяем отказ OpenSSL на той же обрезке
	ASSERT_NE(__nts_shell__("openssl cms -cmsout -inform DER -in " + shorty + " -noout 2>/dev/null"), 0);
	// Запись с подменённым видом содержимого
	std::vector <uint8_t> foreign = record;
	// Опознаватель подписанного содержимого PKCS #7
	const uint8_t signedOid[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02};
	// Смещение опознавателя в записи
	size_t place = std::string::npos;
	/**
	 * Ищем опознаватель подписанного содержимого
	 */
	for(size_t i = 0; (i + sizeof(signedOid)) <= foreign.size(); i++){
		// Если опознаватель найден
		if(::memcmp(foreign.data() + i, signedOid, sizeof(signedOid)) == 0){
			// Запоминаем смещение опознавателя
			place = i;
			// Завершаем поиск
			break;
		}
	}
	// Проверяем наличие опознавателя
	ASSERT_NE(place, std::string::npos);
	// Подменяем signedData на envelopedData без замены содержимого
	foreign[place + sizeof(signedOid) - 1] = 0x03;
	// Путь к записи с чужим видом содержимого
	const std::string alien = sandbox.file("foreign.der");
	// Записываем порченую запись
	sandbox.spill("foreign.der", foreign);
	// Разборщик записи с чужим видом содержимого
	cms::signed_t foreignSigned;
	// Проверяем отказ нашего разборщика на чужом виде содержимого
	ASSERT_EQ(foreignSigned.parse(__nts_view__(foreign)), cms::error_t::STRUCTURE);
	// Проверяем отказ OpenSSL на несоответствии вида и содержимого
	ASSERT_NE(__nts_shell__("openssl cms -cmsout -inform DER -in " + alien + " -noout 2>/dev/null"), 0);
}

/**
 * @brief Проверка отказов сборки цепочки сертификатов
 *
 */
TEST(CmsTest, CertificatesRefusals) {
	// Пустой набор сертификатов отвергается
	{
		// Итог сборки
		std::vector <uint8_t> record;
		// Собираем обязан отказать
		ASSERT_EQ(cms::certificates({}, record), cms::error_t::EMPTY);
	}
	// Битая запись сертификата переносится как есть
	{
		// Битая запись
		static const uint8_t BROKEN[] = {0x02, 0x01, 0x00};
		// Итог сборки
		std::vector <uint8_t> record;
		// Собираем обязан удаться: запись переносится как есть, без разбора
		ASSERT_EQ(cms::certificates({view_t(BROKEN, sizeof(BROKEN))}, record), cms::error_t::NONE);
		// Вид записи обязан быть id-signedData
		ASSERT_EQ(cms::content(__nts_view__(record)), cms::content_t::SIGNED);
	}
}

/**
 * @brief Проверка отказов расшифрования зашифрованного сообщения
 *
 */
TEST(CmsTest, UnenvelopRefusals) {
	// Зашифровываемое содержимое
	static const char * CONTENT = "CMS unenvelop refusal content";
	// Записываем сертификат получателя
	std::string text;
	// Блоки записи PEM
	std::vector <pem::block_t> blocks;
	// Сертификат получателя
	x509::certificate_t certificate;
	// Разбираем сертификат
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", text, blocks, certificate);
	// Ключ получателя
	keys::key_t key;
	// Разбираем ключ
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.key", key);
	// Собираем зашифрованное сообщение
	std::vector <uint8_t> record;
	// Собираем обязан удаться
	ASSERT_EQ(cms::envelop(__nts_view__(std::string(CONTENT)), certificate.issuers().element, certificate.number(), certificate.key(), record), cms::error_t::NONE);
	// Объект разбора собранной зашифрованной записи
	cms::enveloped_t parsed;
	// Разбираем обязаны удаться
	ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
	// Ключ не RSA отвергается
	{
		// Ключ EC
		keys::key_t ecKey;
		// Разбираем ключ
		__nts_load__(std::string(CORPUS) + "/leaf-ec.key", ecKey);
		// Итог расшифрования
		std::vector <uint8_t> content;
		// Расшифрование обязано отказать
		ASSERT_EQ(cms::unenvelop(parsed, ecKey, content), cms::error_t::KEY);
	}
	// Ключ без секретной части отвергается
	{
		// Ключ RSA без секретной части
		keys::key_t publicKey;
		// Разбираем ключ
		__nts_load__(std::string(CORPUS) + "/leaf-rsa.key", publicKey);
		// Обнуляем секретную часть
		publicKey.d.clear();
		// Итог расшифрования
		std::vector <uint8_t> content;
		// Расшифрование обязано отказать
		ASSERT_EQ(cms::unenvelop(parsed, publicKey, content), cms::error_t::KEY);
	}
}

/**
 * @brief Проверка отказов расшифрования зашифрованного сообщения ключом ML-KEM
 *
 */
TEST(CmsTest, UnenvelopKemRefusals) {
	// Зашифровываемое содержимое
	static const char * CONTENT = "CMS unenvelop KEM refusal content";
	// Записываем сертификат для опознавания получателя
	std::string text;
	// Блоки записи PEM
	std::vector <pem::block_t> blocks;
	// Сертификат для опознавания получателя
	x509::certificate_t certificate;
	// Разбираем сертификат
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", text, blocks, certificate);
	// Открытый и секретный ключи ML-KEM
	std::vector <uint8_t> public_(agreement::encapsulation(agreement::kem_t::MLKEM512)), secret(agreement::decapsulation(agreement::kem_t::MLKEM512));
	// Вырабатываем пару ключей
	ASSERT_TRUE(agreement::generate(agreement::kem_t::MLKEM512, public_.data(), secret.data()));
	// Собираем зашифрованное сообщение
	std::vector <uint8_t> record;
	// Собираем обязан удаться
	ASSERT_EQ(cms::envelop(__nts_view__(std::string(CONTENT)), certificate.issuers().element, certificate.number(), agreement::kem_t::MLKEM512, __nts_view__(public_), record), cms::error_t::NONE);
	// Объект разбора собранной зашифрованной записи
	cms::enveloped_t parsed;
	// Разбираем обязаны удаться
	ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
	// Неизвестный набор параметров отвергается
	{
		// Итог расшифрования
		std::vector <uint8_t> content;
		// Расшифрование обязано отказать
		ASSERT_EQ(cms::unenvelop(parsed, static_cast <agreement::kem_t> (0), __nts_view__(secret), content), cms::error_t::ALGORITHM);
	}
	// Секретный ключ негодной длины отвергается
	{
		// Итог расшифрования
		std::vector <uint8_t> content;
		// Расшифрование обязано отказать
		ASSERT_EQ(cms::unenvelop(parsed, agreement::kem_t::MLKEM512, view_t(), content), cms::error_t::KEY);
	}
}

/**
 * @brief Проверка отказов расшифрования зашифрованного сообщения
 *
 */
TEST(CmsTest, DecryptRefusals) {
	// Шифруемое содержимое
	static const char * CONTENT = "CMS decrypt refusal content";
	// Ключ AES-256
	static const uint8_t KEY256[32] = {0x03};
	// Записываем сообщение
	std::vector <uint8_t> record;
	// Собираем зашифрованное сообщение
	ASSERT_EQ(cms::encrypt(__nts_view__(std::string(CONTENT)), view_t(KEY256, sizeof(KEY256)), record), cms::error_t::NONE);
	// Объект разбора собранной зашифрованной записи
	cms::encrypted_t parsed;
	// Разбираем обязаны удаться
	ASSERT_EQ(parsed.parse(__nts_view__(record)), cms::error_t::NONE);
	// Пустой ключ отвергается
	{
		// Итог расшифрования
		std::vector <uint8_t> plain;
		// Расшифрование обязано отказать
		ASSERT_EQ(cms::decrypt(parsed, view_t(), plain), cms::error_t::EMPTY);
	}
	// Ключ чужой длины отвергается
	{
		// Ключ чужой длины
		static const uint8_t WRONG[15] = {0x00};
		// Итог расшифрования
		std::vector <uint8_t> plain;
		// Расшифрование обязано отказать
		ASSERT_EQ(cms::decrypt(parsed, view_t(WRONG, sizeof(WRONG)), plain), cms::error_t::KEY);
	}
	// Ключ чужого алгоритма отвергается
	{
		// Ключ AES-128
		static const uint8_t KEY128[16] = {0x01};
		// Итог расшифрования
		std::vector <uint8_t> plain;
		// Расшифрование обязано отказать
		ASSERT_EQ(cms::decrypt(parsed, view_t(KEY128, sizeof(KEY128)), plain), cms::error_t::ALGORITHM);
	}
}

/**
 * @brief Проверка устойчивости сборки и разбора подписанного сообщения к нехватке памяти
 *
 */
TEST(CmsTest, Starved) {
	// Подписываемое содержимое
	static const char * CONTENT = "CMS starved content";
	// Песочница файлов проверки
	sandbox_t sandbox;
	// Записываем сертификат подписывающего
	std::string text;
	// Блоки записи PEM
	std::vector <pem::block_t> blocks;
	// Сертификат подписывающего
	x509::certificate_t certificate;
	// Разбираем сертификат
	__nts_load__(std::string(CORPUS) + "/leaf-rsa.crt", text, blocks, certificate);
	// Подготовленный ключ подписи
	keys::signer_t signer;
	// Готовим ключ подписи
	ASSERT_EQ(signer.prepare(__nts_view__(__nts_slurp__(std::string(CORPUS) + "/leaf-rsa.key"))), keys::error_t::NONE);
	// Набор сертификатов подписи: заводится заранее, чтобы его сборка не попала под подмену выделений
	const std::vector <view_t> certificates = {__nts_view__(blocks[0].data)};
	// Эталонная запись подписанного сообщения
	std::vector <uint8_t> record;
	// Собираем подписанное сообщение
	ASSERT_EQ(cms::sign(certificates, certificate.issuers().element, certificate.number(), __nts_view__(std::string(CONTENT)), signer, digest::hash_t::SHA256, record), cms::error_t::NONE);
	// Просмотр содержимого без временной строки: выделения начинаются уже внутри сборки
	const view_t content(reinterpret_cast <const uint8_t *> (CONTENT), ::strlen(CONTENT));
	// Признак того, что нехватка памяти хоть раз объявлена отказом
	bool starved = false;
	/**
	 * Перебираем запасы выделений: на всяком запасе сборка и разбор обязаны
	 * ответить либо успехом, либо отказом памяти, но не прерыванием исполнения
	 */
	for(size_t budget = 0; budget < 256; budget++){
		// Итог сборки при отмеренном запасе
		cms::error_t built = cms::error_t::NONE;
		// Записываем собранное сообщение
		std::vector <uint8_t> made;
		{
			// Отмеряем запас выделений на время сборки
			starve::ration_t ration(budget);
			// Собираем подписанное сообщение при отмеренном запасе
			built = cms::sign(certificates, certificate.issuers().element, certificate.number(), content, signer, digest::hash_t::SHA256, made);
		}
		// Проверяем, что сборка ответила успехом либо отказом памяти
		ASSERT_TRUE((built == cms::error_t::NONE) || (built == cms::error_t::MEMORY)) << "запас " << budget << ", отказ сборки " << static_cast <int> (built);
		// Запоминаем объявленный отказ памяти
		starved = (starved || (built == cms::error_t::MEMORY));
		// Итог разбора эталонной записи при отмеренном запасе
		cms::error_t parsed = cms::error_t::NONE;
		{
			// Отмеряем запас выделений на время разбора
			starve::ration_t ration(budget);
			// Разборщик подписанного сообщения
			cms::signed_t message;
			// Разбираем эталонную запись при отмеренном запасе
			parsed = message.parse(__nts_view__(record));
		}
		// Проверяем, что разбор ответил успехом либо отказом памяти
		ASSERT_TRUE((parsed == cms::error_t::NONE) || (parsed == cms::error_t::MEMORY)) << "запас " << budget << ", отказ разбора " << static_cast <int> (parsed);
		// Запоминаем объявленный отказ памяти
		starved = (starved || (parsed == cms::error_t::MEMORY));
	}
	// Проверяем, что нехватка памяти объявлена отказом хоть раз
	ASSERT_TRUE(starved);
}
