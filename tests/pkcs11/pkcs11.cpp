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
 * @brief Проверки модуля аппаратного ключа PKCS#11 — отказы на пустом адресе,
 *        незагруженном модуле и закрытом токене, а на живом токене полный круг
 *        подписи, расшифровки и выдачи сертификата
 *
 * @details Без токена проверяются отказы разбора адреса pkcs11:, загрузки модуля
 *          и операций на закрытом токене — этих проверок хватает, чтобы набор
 *          проходил на любой машине. Полный круг идёт на живом токене, когда
 *          заданы переменные окружения NTS_PKCS11_MODULE (путь к модулю PKCS#11),
 *          NTS_PKCS11_URI (адрес токена и ключа) и NTS_PKCS11_PIN (PIN); без них
 *          круг помечается пропущенным, а не проваленным
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные модули
 */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <posix.hpp>

/**
 * Подключаем заголовочные файлы проекта
 */
#include <main.hpp>
#include "pkcs11/pkcs11.hpp"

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
static bool __nts_write__(const std::string & path, const std::vector <uint8_t> & data) {
	// Открываем файл на запись
	std::ofstream file(path, std::ios::binary);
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
/**
 * @brief Функция запуска команды оболочки без консоли на входе
 *
 * @details stdin подаётся из пустого устройства: у оболочки инструмента разработки
 *          он бывает сокетом, и консольный слой openssl валит разбор даже при
 *          пароле, заданном доводом
 *
 * @param command запускаемая команда
 * @return        код возврата команды
 *
 */
static int __nts_shell__(const std::string & command) {
	/**
	 * Для cmd.exe пустое устройство называется NUL
	 */
	#if defined(_WIN32)
		// Пустое устройство cmd.exe называется NUL
		return ::system((command + " <NUL").c_str());
	/**
	 * Для POSIX пустое устройство называется /dev/null
	 */
	#else
		// Пустое устройство POSIX называется /dev/null
		return ::system((command + " < /dev/null").c_str());
	#endif
}
}
/**
 * @brief Проверка отказа на пустом адресе pkcs11:
 *
 */
TEST(Pkcs11Test, AddressRejected){
	// Объект аппаратного ключа
	pkcs11::token_t token;
	// Открытие по пустому адресу отвергается с текстом отказа
	EXPECT_FALSE(token.open("", ""));
	// Токен остаётся неготовым
	EXPECT_FALSE(token.ready());
	// Текст отказа заполнен
	EXPECT_FALSE(token.error().empty());
	// Адрес без записи pkcs11: тоже отвергается
	EXPECT_FALSE(token.open("", "token=YubiKey"));
}
/**
 * @brief Проверка отказа на незагруженном модуле токена
 *
 */
TEST(Pkcs11Test, ModuleRejected){
	// Объект аппаратного ключа
	pkcs11::token_t token;
	// Открытие по несуществующему модулю отвергается
	EXPECT_FALSE(token.open("/nonexistent/pkcs11-module", "pkcs11:token=none"));
	// Токен остаётся неготовым, а текст отказа заполнен
	EXPECT_FALSE(token.ready());
	// Текст отказа заполнен
	EXPECT_FALSE(token.error().empty());
}
/**
 * @brief Проверка отказа операций на закрытом токене
 *
 */
TEST(Pkcs11Test, ClosedToken){
	// Объект аппаратного ключа
	pkcs11::token_t token;
	// Хеш вида SHA-256 для подписи
	const std::vector <uint8_t> hash(32, 0x5A);
	// Накопитель подписи
	std::vector <uint8_t> signature;
	// Накопитель открытого текста
	std::vector <uint8_t> plain;
	// Накопитель сертификата
	std::vector <uint8_t> der;
	// Подпись на закрытом токене отвергается
	EXPECT_FALSE(token.sign(hash, pkcs11::hash_t::SHA256, pkcs11::scheme_t::PKCS1, signature));
	// Расшифровка на закрытом токене отвергается
	EXPECT_FALSE(token.decrypt(hash, plain, true));
	// Выдаём сертификат на закрытом токене отвергается
	EXPECT_FALSE(token.certificate(der));
	// Отпечаток ключа у закрытого токена пуст
	EXPECT_TRUE(token.id().empty());
}
/**
 * @brief Полный круг на живом токене: подпись, расшифровка и сертификат
 *
 * @details Круг идёт, когда заданы NTS_PKCS11_MODULE, NTS_PKCS11_URI и
 *          NTS_PKCS11_PIN; иначе помечается пропущенным. Подписи проверяются
 *          openssl по открытому ключу из выданного сертификата, расшифровка —
 *          вложением, зашифрованным openssl на тот же открытый ключ
 *
 */
TEST(Pkcs11Test, LiveCircle){
	// Путь к модулю PKCS#11 из окружения
	const char * module = ::getenv("NTS_PKCS11_MODULE");
	// Адрес токена и ключа из окружения
	const char * uri = ::getenv("NTS_PKCS11_URI");
	// PIN пользователя из окружения
	const char * pin = ::getenv("NTS_PKCS11_PIN");
	// Без живого токена круг пропускается
	if((module == nullptr) || (uri == nullptr) || (pin == nullptr))
		// Помечаем круг пропущенным
		GTEST_SKIP() << "the live token is not configured (NTS_PKCS11_MODULE, NTS_PKCS11_URI, NTS_PKCS11_PIN)";
	// Объект аппаратного ключа
	pkcs11::token_t token;
	// Открываем токен по адресу из окружения
	ASSERT_TRUE(token.open(module, uri, pin)) << token.error();
	// Токен готов к работе
	ASSERT_TRUE(token.ready());
	// Сертификат ключа в DER
	std::vector <uint8_t> der;
	// Выдаём сертификат ключа
	ASSERT_TRUE(token.certificate(der)) << token.error();
	// Сертификат не пуст
	ASSERT_FALSE(der.empty());
	// Путь к сертификату для openssl
	const std::string cert = "pkcs11-cert.der";
	// Записываем сертификат
	ASSERT_TRUE(::__nts_write__(cert, der));
	// Сообщение подписи
	const std::vector <uint8_t> message = {'a', 'b', 'c'};
	// Файл сообщения подписи
	const std::string msg = "pkcs11-msg.bin";
	// Записываем сообщение подписи
	ASSERT_TRUE(::__nts_write__(msg, message));
	// Хеш сообщения SHA-256 известен: ba7816bf…f20015ad для "abc"
	const std::vector <uint8_t> hash = {
		0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
		0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
	// Подпись PKCS#1 и её проверка openssl
	{
		// Накопитель подписи
		std::vector <uint8_t> signature;
		// Подписываем хеш схемой PKCS#1
		ASSERT_TRUE(token.sign(hash, pkcs11::hash_t::SHA256, pkcs11::scheme_t::PKCS1, signature)) << token.error();
		// Записываем подпись
		ASSERT_TRUE(::__nts_write__("pkcs11-sig1.bin", signature));
		// Проверяем подпись по ключу из сертификата
		ASSERT_EQ(::__nts_shell__("openssl x509 -inform der -in " + cert + " -pubkey -noout > pkcs11-pub.pem"), 0);
		// Сверяем подпись с сообщением
		ASSERT_EQ(::__nts_shell__("openssl dgst -sha256 -verify pkcs11-pub.pem -signature pkcs11-sig1.bin " + msg), 0);
	}
	// Подпись PSS и её проверка openssl
	{
		// Накопитель подписи
		std::vector <uint8_t> signature;
		// Подписываем хеш схемой PSS
		ASSERT_TRUE(token.sign(hash, pkcs11::hash_t::SHA256, pkcs11::scheme_t::PSS, signature)) << token.error();
		// Записываем подпись
		ASSERT_TRUE(::__nts_write__("pkcs11-sig2.bin", signature));
		// Сверяем подпись PSS с сообщением
		ASSERT_EQ(::__nts_shell__("openssl dgst -sha256 -verify pkcs11-pub.pem -signature pkcs11-sig2.bin -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 " + msg), 0);
	}
	// Расшифровка вложения, зашифрованного openssl на ключ токена
	{
		// Зашифровываем сообщение открытым ключом из сертификата
		ASSERT_EQ(::__nts_shell__("openssl pkeyutl -encrypt -pubin -inkey pkcs11-pub.pem -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -in " + msg + " -out pkcs11-enc.bin"), 0);
		// Читаем зашифрованное вложение
		std::ifstream file("pkcs11-enc.bin", std::ios::binary);
		// Вложение не пусто и прочитано целиком
		ASSERT_TRUE(static_cast <bool> (file));
		// Зашифрованные данные
		const std::vector <uint8_t> sealed((std::istreambuf_iterator <char> (file)), std::istreambuf_iterator <char> ());
		// Накопитель открытого текста
		std::vector <uint8_t> plain;
		// Расшифровываем вложение схемой OAEP
		ASSERT_TRUE(token.decrypt(sealed, plain, true)) << token.error();
		// Открытый текст совпал с исходным сообщением
		ASSERT_EQ(plain, message);
	}
}
