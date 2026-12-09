/**
 * @file hqc.hpp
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
 * \~russian
 * @brief Модуль инкапсуляции ключа на кодах HQC (Hamming Quasi-Cyclic) по спецификации
 *        2026-10-12 — альтернативная основа стойкости к решёточным ML-KEM
 *
 * \~english
 * @brief Module of the key encapsulation on codes HQC (Hamming Quasi-Cyclic) according to
 *        the specification 2026-10-12 — an alternative basis of the strength to the lattice ML-KEM
 *
 * \~
 * @copyright Copyright © 2026
 *
 */

/**
 * Экранируем повторную инициализацию модуля
 */
#pragma once

/**
 * Стандартные заголовочные файлы
 */
#include <cstdint>
#include <cstddef>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "sys/global.hpp"

/**
 * \~russian
 * @brief Основное пространство имён
 *
 * \~english
 * @brief Main namespace
 *
 * \~
 */
namespace nts {
	/**
	 * Подписываемся на стандартное пространство имён
	 */
	using namespace std;

	/**
	 * \~russian
	 * @brief Пространство имён модулей выработки общего ключа
	 *
	 * \~english
	 * @brief Namespace of the modules of the production of a shared key
	 *
	 * \~
	 */
	namespace agreement {
		/**
		 * \~russian
		 * @brief Длина зерна выработки пары ключей HQC в байтах
		 *
		 * \~english
		 * @brief Length of the seed of the generation of an HQC key pair in bytes
		 *
		 * \~
		 */
		static constexpr size_t HQC_SEED = 32;
		/**
		 * \~russian
		 * @brief Длина соли инкапсуляции HQC в байтах
		 *
		 * \~english
		 * @brief Length of the salt of the HQC encapsulation in bytes
		 *
		 * \~
		 */
		static constexpr size_t HQC_SALT = 16;
		/**
		 * \~russian
		 * @brief Длина общего секрета HQC в байтах
		 *
		 * \~english
		 * @brief Length of the HQC shared secret in bytes
		 *
		 * \~
		 */
		static constexpr size_t HQC_SHARED = 32;
		
		/**
		 * \~russian
		 * @brief Наборы параметров HQC: значение перечисления равно уровню стойкости NIST
		 *
		 * \~english
		 * @brief HQC parameter sets: the value of the enumeration is equal to the NIST security level
		 *
		 * \~
		 */
		enum class hqc_t : uint8_t {
			// Набор не установлен
			NONE = 0x00, /*!< \~russian Набор не установлен \~english The set is not set \~ */
			// HQC-128, уровень стойкости 1
			HQC128 = 0x01, /*!< \~russian HQC-128, уровень стойкости 1 \~english HQC-128, security category 1 \~ */
			// HQC-192, уровень стойкости 3
			HQC192 = 0x03, /*!< \~russian HQC-192, уровень стойкости 3 \~english HQC-192, security category 3 \~ */
			// HQC-256, уровень стойкости 5
			HQC256 = 0x05  /*!< \~russian HQC-256, уровень стойкости 5 \~english HQC-256, security category 5 \~ */
		};

		/**
		 * \~russian
		 * @brief Функция получения длины сообщения инкапсуляции набора (m || salt)
		 *
		 * @param kem набор параметров
		 * @return    длина сообщения в байтах либо нуль
		 *
		 * \~english
		 * @brief Function of the obtaining of the length of the message of the encapsulation of a set (m || salt)
		 *
		 * @param kem parameter set
		 * @return    length of the message in bytes or zero
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ size_t message(const hqc_t kem) noexcept;
		/**
		 * \~russian
		 * @brief Функция получения длины шифртекста набора
		 *
		 * @param kem набор параметров
		 * @return    длина шифртекста в байтах либо нуль
		 *
		 * \~english
		 * @brief Function of the obtaining of the length of the ciphertext of a set
		 *
		 * @param kem parameter set
		 * @return    length of the ciphertext in bytes or zero
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ size_t ciphertext(const hqc_t kem) noexcept;
		/**
		 * \~russian
		 * @brief Функция получения длины ключа инкапсуляции набора
		 *
		 * @param kem набор параметров
		 * @return    длина ключа инкапсуляции в байтах либо нуль
		 *
		 * \~english
		 * @brief Function of the obtaining of the length of the encapsulation key of a set
		 *
		 * @param kem parameter set
		 * @return    length of the encapsulation key in bytes or zero
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ size_t encapsulation(const hqc_t kem) noexcept;
		/**
		 * \~russian
		 * @brief Функция получения длины ключа декапсуляции набора
		 *
		 * @param kem набор параметров
		 * @return    длина ключа декапсуляции в байтах либо нуль
		 *
		 * @details Ключ декапсуляции несёт лишь зерно (сжатый формат): пара PKE
		 *          пересчитывается из него при декапсуляции
		 *
		 * \~english
		 * @brief Function of the obtaining of the length of the decapsulation key of a set
		 *
		 * @param kem parameter set
		 * @return    length of the decapsulation key in bytes or zero
		 *
		 * @details The decapsulation key carries only the seed (the compressed format): the
		 *          PKE pair is recomputed from it at the decapsulation
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ size_t decapsulation(const hqc_t kem) noexcept;
		/**
		 * \~russian
		 * @brief Функция выработки пары ключей набора со случайным зерном
		 *
		 * @param kem    набор параметров
		 * @param key    ключ инкапсуляции
		 * @param secret ключ декапсуляции (зерно)
		 * @return       признак успешности выработки
		 *
		 * \~english
		 * @brief Function of the generation of a key pair of a set with a random seed
		 *
		 * @param kem    parameter set
		 * @param key    the encapsulation key
		 * @param secret the decapsulation key (the seed)
		 * @return       the sign of the success of the generation
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ bool generate(const hqc_t kem, uint8_t * key, uint8_t * secret) noexcept;
		/**
		 * \~russian
		 * @brief Функция выработки пары ключей набора из зерна
		 *
		 * @param kem    набор параметров
		 * @param seed   зерно выработки, 32 байта
		 * @param key    ключ инкапсуляции
		 * @param secret ключ декапсуляции (зерно)
		 * @return       признак успешности выработки
		 *
		 * \~english
		 * @brief Function of the generation of a key pair of a set from a seed
		 *
		 * @param kem    parameter set
		 * @param seed   the seed of the generation, 32 bytes
		 * @param key    the encapsulation key
		 * @param secret the decapsulation key (the seed)
		 * @return       the sign of the success of the generation
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ bool generate(const hqc_t kem, const view_t & seed, uint8_t * key, uint8_t * secret) noexcept;
		/**
		 * \~russian
		 * @brief Функция декапсуляции общего секрета
		 *
		 * @param kem    набор параметров
		 * @param secret ключ декапсуляции (зерно)
		 * @param cipher шифртекст
		 * @param shared общий секрет, 32 байта
		 * @return       признак успешности декапсуляции
		 *
		 * @details При неявном отказе (FO с implicit rejection) общий секрет выводится
		 *          из зерна отказа и шифртекста, а не сообщается об отказе
		 *
		 * \~english
		 * @brief Function of the decapsulation of a shared secret
		 *
		 * @param kem    parameter set
		 * @param secret the decapsulation key (the seed)
		 * @param cipher the ciphertext
		 * @param shared the shared secret, 32 bytes
		 * @return       the sign of the success of the decapsulation
		 *
		 * @details At an implicit rejection (FO with implicit rejection) the shared secret
		 *          is derived from the seed of the rejection and the ciphertext, and the
		 *          rejection is not reported
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ bool decapsulate(const hqc_t kem, const view_t & secret, const view_t & cipher, uint8_t * shared) noexcept;
		/**
		 * \~russian
		 * @brief Функция инкапсуляции общего секрета со случайным сообщением
		 *
		 * @param kem    набор параметров
		 * @param key    ключ инкапсуляции
		 * @param cipher шифртекст
		 * @param shared общий секрет, 32 байта
		 * @return       признак успешности инкапсуляции
		 *
		 * \~english
		 * @brief Function of the encapsulation of a shared secret with a random message
		 *
		 * @param kem    parameter set
		 * @param key    the encapsulation key
		 * @param cipher the ciphertext
		 * @param shared the shared secret, 32 bytes
		 * @return       the sign of the success of the encapsulation
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ bool encapsulate(const hqc_t kem, const view_t & key, uint8_t * cipher, uint8_t * shared) noexcept;
		/**
		 * \~russian
		 * @brief Функция инкапсуляции общего секрета с поданным сообщением (m || salt)
		 *
		 * @param kem     набор параметров
		 * @param key     ключ инкапсуляции
		 * @param message сообщение m || salt
		 * @param cipher  шифртекст
		 * @param shared  общий секрет, 32 байта
		 * @return        признак успешности инкапсуляции
		 *
		 * \~english
		 * @brief Function of the encapsulation of a shared secret with a given message (m || salt)
		 *
		 * @param kem     parameter set
		 * @param key     the encapsulation key
		 * @param message the message m || salt
		 * @param cipher  the ciphertext
		 * @param shared  the shared secret, 32 bytes
		 * @return        the sign of the success of the encapsulation
		 *
		 * \~
		 */
		__NTS_SHARED_EXPORT__ bool encapsulate(const hqc_t kem, const view_t & key, const view_t & message, uint8_t * cipher, uint8_t * shared) noexcept;
	};
};
