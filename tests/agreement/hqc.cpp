/**
 * @file hqc.cpp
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
 * @brief Проверки модуля инкапсуляции ключа HQC — размеры наборов, сквозной круг
 *        инкапсуляции/декапсуляции, детерминизм выработки, неявный отказ на
 *        портёном шифртексте и чужом зерне
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные заголовочные файлы
 */
#include <vector>
#include <cstring>

/**
 * Подключаем заголовочные файлы проекта
 */
#include <main.hpp>
#include "agreement/hqc.hpp"

/**
 * Подписываемся на пространство имён библиотеки
 */
using namespace nts;

/**
 * @brief Проверка размеров наборов HQC по таблице 9 спецификации
 *
 */
TEST(HqcTest, Sizes){
	// Длины ключей и шифртекста набора HQC-128
	EXPECT_EQ(agreement::encapsulation(agreement::hqc_t::HQC128), static_cast <size_t> (2241));
	EXPECT_EQ(agreement::decapsulation(agreement::hqc_t::HQC128), static_cast <size_t> (32));
	EXPECT_EQ(agreement::ciphertext(agreement::hqc_t::HQC128), static_cast <size_t> (4433));
	// Длины ключа инкапсуляции и шифртекста набора HQC-192
	EXPECT_EQ(agreement::encapsulation(agreement::hqc_t::HQC192), static_cast <size_t> (4514));
	EXPECT_EQ(agreement::ciphertext(agreement::hqc_t::HQC192), static_cast <size_t> (8978));
	// Длины ключа инкапсуляции и шифртекста набора HQC-256
	EXPECT_EQ(agreement::encapsulation(agreement::hqc_t::HQC256), static_cast <size_t> (7237));
	EXPECT_EQ(agreement::ciphertext(agreement::hqc_t::HQC256), static_cast <size_t> (14421));
	// Негодный набор не имеет длины ключа
	EXPECT_EQ(agreement::encapsulation(agreement::hqc_t::NONE), static_cast <size_t> (0));
}

/**
 * @brief Проверка сквозного круга инкапсуляции/декапсуляции всех наборов
 *
 */
TEST(HqcTest, RoundTrip){
	/**
	 * Перебираем все три набора параметров HQC
	 */
	for(auto kem : {agreement::hqc_t::HQC128, agreement::hqc_t::HQC192, agreement::hqc_t::HQC256}){
		// Длины ключа инкапсуляции, ключа декапсуляции и шифртекста набора
		const size_t encKeyLen = agreement::encapsulation(kem), dkLen = agreement::decapsulation(kem), ctLen = agreement::ciphertext(kem);
		// Буферы ключей, шифртекста и двух общих секретов
		std::vector <uint8_t> key(encKeyLen), secret(dkLen), cipher(ctLen), shared1(32), shared2(32);
		// Зерно выработки пары ключей
		uint8_t seed[32];
		/**
		 * Заполняем зерно детерминированной последовательностью
		 */
		for(size_t i = 0; i < 32; i++)
			// Октет зерна равен своему индексу
			seed[i] = static_cast <uint8_t> (i);
		// Вырабатываем пару ключей из зерна
		ASSERT_TRUE(agreement::generate(kem, view_t(seed, 32), key.data(), secret.data()));
		// Инкапсулируем общий секрет на ключе собеседника
		ASSERT_TRUE(agreement::encapsulate(kem, view_t(key.data(), encKeyLen), cipher.data(), shared1.data()));
		// Декапсулируем общий секрет своим ключом
		ASSERT_TRUE(agreement::decapsulate(kem, view_t(secret.data(), dkLen), view_t(cipher.data(), ctLen), shared2.data()));
		// Общий секрет инкапсуляции и декапсуляции сошёлся
		EXPECT_EQ(::memcmp(shared1.data(), shared2.data(), 32), 0);
	}
}

/**
 * @brief Проверка детерминизма выработки пары из зерна
 *
 */
TEST(HqcTest, Deterministic){
	// Зерно выработки пары ключей
	uint8_t seed[32];
	/**
	 * Заполняем зерно детерминированной последовательностью
	 */
	for(size_t i = 0; i < 32; i++)
		// Октет зерна задан линейной функцией индекса
		seed[i] = static_cast <uint8_t> (i * 3 + 1);
	// Буферы двух независимых выработок из одного зерна
	std::vector <uint8_t> key1(2241), secret1(32), key2(2241), secret2(32);
	// Первая выработка пары ключей
	ASSERT_TRUE(agreement::generate(agreement::hqc_t::HQC128, view_t(seed, 32), key1.data(), secret1.data()));
	// Вторая выработка пары ключей из того же зерна
	ASSERT_TRUE(agreement::generate(agreement::hqc_t::HQC128, view_t(seed, 32), key2.data(), secret2.data()));
	// Ключи инкапсуляции двух выработок совпали
	EXPECT_EQ(key1, key2);
	// Ключи декапсуляции двух выработок совпали
	EXPECT_EQ(secret1, secret2);
}

/**
 * @brief Проверка неявного отказа на портёном шифртексте
 *
 */
TEST(HqcTest, TamperedCipher){
	// Зерно выработки пары ключей
	uint8_t seed[32];
	/**
	 * Заполняем зерно детерминированной последовательностью
	 */
	for(size_t i = 0; i < 32; i++)
		// Октет зерна равен своему индексу
		seed[i] = static_cast <uint8_t> (i);
	// Буферы ключей, шифртекста и двух общих секретов
	std::vector <uint8_t> key(2241), secret(32), cipher(4433), shared1(32), shared2(32);
	// Вырабатываем пару ключей из зерна
	ASSERT_TRUE(agreement::generate(agreement::hqc_t::HQC128, view_t(seed, 32), key.data(), secret.data()));
	// Инкапсулируем общий секрет на ключе собеседника
	ASSERT_TRUE(agreement::encapsulate(agreement::hqc_t::HQC128, view_t(key.data(), 2241), cipher.data(), shared1.data()));
	// Портим один бит шифртекста
	cipher[100] ^= 0x01;
	// Декапсулируем портёный шифртекст
	ASSERT_TRUE(agreement::decapsulate(agreement::hqc_t::HQC128, view_t(secret.data(), 32), view_t(cipher.data(), 4433), shared2.data()));
	// Общий секрет не сошёлся — сработал неявный отказ
	EXPECT_NE(::memcmp(shared1.data(), shared2.data(), 32), 0);
}

/**
 * @brief Проверка отказа на чужом зерне декапсуляции
 *
 */
TEST(HqcTest, WrongSecret){
	// Зерно выработки пары ключей
	uint8_t seed[32];
	/**
	 * Заполняем зерно детерминированной последовательностью
	 */
	for(size_t i = 0; i < 32; i++)
		// Октет зерна равен своему индексу
		seed[i] = static_cast <uint8_t> (i);
	// Буферы ключей, шифртекста и двух общих секретов
	std::vector <uint8_t> key(2241), secret(32), cipher(4433), shared1(32), shared2(32);
	// Вырабатываем пару ключей из зерна
	ASSERT_TRUE(agreement::generate(agreement::hqc_t::HQC128, view_t(seed, 32), key.data(), secret.data()));
	// Инкапсулируем общий секрет на ключе собеседника
	ASSERT_TRUE(agreement::encapsulate(agreement::hqc_t::HQC128, view_t(key.data(), 2241), cipher.data(), shared1.data()));
	// Подменяем один бит зерна декапсуляции на чужой
	secret[0] ^= 0x01;
	// Декапсулируем чужим зерном
	ASSERT_TRUE(agreement::decapsulate(agreement::hqc_t::HQC128, view_t(secret.data(), 32), view_t(cipher.data(), 4433), shared2.data()));
	// Общий секрет не сошёлся — чужое зерно не раскрывает секрет
	EXPECT_NE(::memcmp(shared1.data(), shared2.data(), 32), 0);
}