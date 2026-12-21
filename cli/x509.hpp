/**
 * @file x509.hpp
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
 * @brief Заголовочный файл команд сертификатов консольной утилиты a-nts
 *
 * @details Команды повторяют устройство openssl: req, x509, ca, crl и pkcs12.
 *          Запрос PKCS #10, выпуск самоподписанного сертификата и подпись ЦС,
 *          просмотр сертификата и списка отзыва, разбор контейнера PKCS #12.
 *
 * @copyright Copyright © 2026
 *
 */

#pragma once

/**
 * Стандартный заголовочный файл
 */
#include <cstdint>

/**
 * Подключаем заголовочный файл проекта
 */
#include "sys/global.hpp"

/**
 * Основное пространство имён
 */
namespace nts {
	/**
	 * Пространство имён помощников консольной утилиты
	 */
	namespace cli {
		/**
		 * @brief Функция создания запроса на сертификат
		 *
		 * @param argc длина списка параметров
		 * @param argv список параметров
		 * @return     код выхода из команды
		 *
		 */
		int32_t req(const int32_t argc, const char * const argv[]) noexcept;
			/**
		 * @brief Функция действий над списком отзыва
		 *
		 * @param argc длина списка параметров
		 * @param argv список параметров
		 * @return     код выхода из команды
		 *
		 */
		int32_t crl(const int32_t argc, const char * const argv[]) noexcept;
		/**
		 * @brief Функция действий над сертификатом
		 *
		 * @param argc длина списка параметров
		 * @param argv список параметров
		 * @return     код выхода из команды
		 *
		 */
		int32_t x509(const int32_t argc, const char * const argv[]) noexcept;
		/**
		 * @brief Функция выпуска сертификата удостоверяющим центром
		 *
		 * @param argc длина списка параметров
		 * @param argv список параметров
		 * @return     код выхода из команды
		 *
		 */
		int32_t issueCa(const int32_t argc, const char * const argv[]) noexcept;
		/**
		 * @brief Функция действий над контейнером PKCS #12
		 *
		 * @param argc длина списка параметров
		 * @param argv список параметров
		 * @return     код выхода из команды
		 *
		 */
		int32_t pkcs12(const int32_t argc, const char * const argv[]) noexcept;
	};
};
