/**
 * @file ts.hpp
 * @date 2026-12-21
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
 * @brief Заголовочный файл команды меток времени консольной утилиты a-nts
 *
 * @details Команда повторяет устройство openssl ts -reply: выпуск ответа
 *          TimeStampResp по RFC 3161 подписанным CMS-токеном TSTInfo.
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
		 * @brief Функция выпуска ответа сервиса меток времени
		 *
		 * @param argc длина списка параметров
		 * @param argv список параметров
		 * @return     код выхода из команды
		 *
		 */
		int32_t tsReply(const int32_t argc, const char * const argv[]) noexcept;
	};
};
