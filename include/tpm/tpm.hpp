/**
 * @file tpm.hpp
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
 * @brief Заголовочный файл модуля доверенного платформенного модуля TPM 2.0 —
 *        проводной протокол команд и якорь срока жизни поверх ключа, живущего в TPM
 *
 * \~english
 * @brief Header file of the module of the trusted platform module TPM 2.0 — the wire
 *        protocol of commands and an anchor of the lifetime on top of a key living in the TPM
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
#include <string>
#include <vector>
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
	 * @brief Пространство имён модуля доверенного платформенного модуля TPM
	 *
	 * @details Модуль ввода и вывода не ведёт вовсе: команду TPM собирает октетами,
	 *          ответ разбирает, а сам обмен с TPM несёт потребитель своим транспортом
	 *          (устройство, сокет симулятора либо иной канал). Заголовки TPM, PKCS#11
	 *          и HTTP модуль не подключает: проводной протокол TPM 2.0 собран здесь.
	 *
	 *          Ключ подписи живёт в TPM и наружу не выходит: наружу отдаётся лишь
	 *          открытый ключ проверки. Часы TPM не настенные: платформа обязана
	 *          выставить их в настенное время вызовом TPM2_ClockSet, и только тогда
	 *          время якоря сравнимо со сроком жизни; корень доверия - подготовка
	 *          платформы, и это записано в договор прямо.
	 *
	 * \~english
	 * @brief Namespace of the module of the trusted platform module TPM
	 *
	 * @details The module does not lead the input and the output at all: it composes the
	 *          TPM command as octets, parses the response, and the exchange with the TPM
	 *          itself is carried by the consumer with its own transport (a device, a
	 *          socket of a simulator or another channel). The module does not include the
	 *          headers of TPM, PKCS#11 and HTTP: the wire protocol of TPM 2.0 is composed here.
	 *          The key of the signature lives in the TPM and does not go outside: only the
	 *          public key of the check is given outside. The clock of the TPM is not a wall
	 *          clock: the platform must set it to the wall time by the call TPM2_ClockSet,
	 *          and only then the time of the anchor is comparable with the lifetime; the
	 *          root of the trust is the preparation of the platform, and this is written in
	 *          the contract directly.
	 *
	 * \~
	 */
	namespace tpm {
		/**
		 * \~russian
		 * @brief Причины отказа модуля TPM
		 *
		 * \~english
		 * @brief The reasons of the failure of the module TPM
		 *
		 * \~
		 */
		enum class error_t : uint8_t {
			// Отказа не произошло
			NONE = 0x00, /*!< \~russian Отказа нет \~english There is no failure \~ */
			// Записываем оборван
			HUNGRY = 0x01, /*!< \~russian Запись оборвана \~english The record is truncated \~ */
			// Длина поля негодна
			LENGTH = 0x02, /*!< \~russian Длина поля негодна \~english The length of a field is unfit \~ */
			// Памяти не хватило
			MEMORY = 0x03, /*!< \~russian Памяти не хватило \~english There was not enough memory \~ */
			// Запись не по протоколу TPM 2.0
			FORMAT = 0x04, /*!< \~russian Запись не по протоколу TPM 2.0 \~english The record is not according to the protocol TPM 2.0 \~ */
			// TPM ответил отказом
			TPM = 0x05, /*!< \~russian TPM ответил отказом \~english The TPM answered with a failure \~ */
			// Обмен с TPM не состоялся
			TRANSPORT = 0x06, /*!< \~russian Обмен с TPM не состоялся \~english The exchange with the TPM did not happen \~ */
			// Открытый ключ не извлечён
			KEY = 0x07, /*!< \~russian Открытый ключ не извлечён \~english The public key is not extracted \~ */
			// Подпись не сошлась
			SIGNATURE = 0x08, /*!< \~russian Подпись не сошлась \~english The signature did not match \~ */
			// Время негодно
			TIME = 0x09, /*!< \~russian Время негодно \~english The time is unfit \~ */
			// Часы TPM могли идти назад
			SAFE = 0x0A  /*!< \~russian Часы TPM могли идти назад \~english The clock of the TPM could have gone back \~ */
		};

		/**
		 * \~russian
		 * @brief Функция обмена с TPM, которую несёт потребитель
		 *
		 * @param command  команда TPM в проводной кодировке
		 * @param response накопитель, в который кладётся ответ TPM
		 * @param context  указатель сведений потребителя
		 * @return         признак того, что обмен состоялся
		 *
		 * \~english
		 * @brief Function of the exchange with the TPM which the consumer carries
		 *
		 * @param command  the TPM command in the wire encoding
		 * @param response the accumulator into which the response of the TPM is put
		 * @param context  the pointer of the data of the consumer
		 * @return         the sign that the exchange happened
		 *
		 * \~
		 */
		typedef bool (* transport_t)(const view_t & command, vector <uint8_t> & response, void * context);

		/**
		 * \~russian
		 * @brief Класс якоря срока жизни поверх ключа TPM
		 *
		 * @details Якорь заводит в TPM два ключа: ключ подписи сообщений (неограниченный,
		 *          RSA-2048) и ключ аттестации времени (ограниченный). sign подписывает
		 *          хеш SHA-256 сообщения ключом TPM; check проверяет подпись открытым
		 *          ключом; now берёт подписанное TPM время вызовом TPM2_GetTime и отдаёт
		 *          clockInfo.clock / 1000 при safe = 1. Отказ всякого метода - false,
		 *          исключений наружу нет.
		 *
		 * \~english
		 * @brief Class of the anchor of the lifetime on top of a key of the TPM
		 *
		 * @details The anchor establishes two keys in the TPM: a key of the signature of
		 *          messages (non-restricted, RSA-2048) and a key of the attestation of time
		 *          (restricted). sign signs the hash SHA-256 of the message with the key of
		 *          the TPM; check checks the signature with the public key; now takes the
		 *          time signed by the TPM by the call TPM2_GetTime and gives out
		 *          clockInfo.clock / 1000 at safe = 1. The failure of any method is false,
		 *          there are no exceptions outside.
		 *
		 * \~
		 */
		typedef class __NTS_SHARED_EXPORT__ Anchor {
			private:
				// Признак заведённых ключей
				bool _ready;
			private:
				// Дескриптор ключа подписи
				uint32_t _sign;
				// Дескриптор ключа аттестации
				uint32_t _attest;
			private:
				// Функция обмена с TPM
				transport_t _transport;
			private:
				// Открытый ключ подписи в кодировке SubjectPublicKeyInfo DER
				vector <uint8_t> _public;
				// Открытый ключ аттестации в кодировке SubjectPublicKeyInfo DER
				vector <uint8_t> _attestPublic;
			private:
				// Указатель сведений потребителя
				void * _context;
			private:
				/**
				 * \~russian
				 * @brief Метод заведения ключей в TPM
				 *
				 * @return признак того, что ключи заведены
				 *
				 * \~english
				 * @brief Method of establishing the keys in the TPM
				 *
				 * @return the sign that the keys are established
				 *
				 * \~
				 */
				bool provision() noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод получения текущего времени, подписанного TPM
				 *
				 * @param time текущее время в секундах от начала эпохи
				 * @return     признак того, что время получено
				 *
				 * @details Платформа обязана выставить часы TPM в настенное время вызовом
				 *          TPM2_ClockSet; при safe = 0 метод отвечает false
				 *
				 * \~english
				 * @brief Method of obtaining the current time signed by the TPM
				 *
				 * @param time the current time in seconds from the beginning of the epoch
				 * @return     the sign that the time is obtained
				 *
				 * @details The platform must set the clock of the TPM to the wall time by the
				 *          call TPM2_ClockSet; at safe = 0 the method answers false
				 *
				 * \~
				 */
				bool now(uint64_t & time) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод получения открытого ключа проверки подписи
				 *
				 * @return открытый ключ подписи в кодировке SubjectPublicKeyInfo DER,
				 *         пуст до заведения ключей
				 *
				 * \~english
				 * @brief Method of obtaining the public key of the check of the signature
				 *
				 * @return the public key of the signature in the encoding SubjectPublicKeyInfo
				 *         DER, empty until the keys are established
				 *
				 * \~
				 */
				const vector <uint8_t> & certificate() const noexcept;
			public:
				/**
				 * \~russian
				 * @brief Метод подписи сообщения доказательства ключом TPM
				 *
				 * @param message   сообщение доказательства
				 * @param size      размер сообщения в октетах
				 * @param signature накопитель, в который кладётся подпись
				 * @return          признак того, что сообщение подписано
				 *
				 * \~english
				 * @brief Method of signing the message of the proof with the key of the TPM
				 *
				 * @param message   the message of the proof
				 * @param size      the size of the message in octets
				 * @param signature the accumulator into which the signature is put
				 * @return          the sign that the message is signed
				 *
				 * \~
				 */
				bool sign(const void * message, const size_t size, vector <uint8_t> & signature) noexcept;
				/**
				 * \~russian
				 * @brief Метод проверки подписи сообщения открытым ключом TPM
				 *
				 * @param message   сообщение доказательства
				 * @param size      размер сообщения в октетах
				 * @param signature подпись сообщения
				 * @return          признак того, что подпись верна
				 *
				 * \~english
				 * @brief Method of checking the signature of the message with the public key of the TPM
				 *
				 * @param message   the message of the proof
				 * @param size      the size of the message in octets
				 * @param signature the signature of the message
				 * @return          the sign that the signature is valid
				 *
				 * \~
				 */
				bool check(const void * message, const size_t size, const vector <uint8_t> & signature) noexcept;
			public:
				/**
				 * \~russian
				 * @brief Конструктор класса Anchor
				 *
				 * @param transport функция обмена с TPM
				 * @param context   указатель сведений потребителя
				 *
				 * \~english
				 * @brief Constructor of the class Anchor
				 *
				 * @param transport the function of the exchange with the TPM
				 * @param context   the pointer of the data of the consumer
				 *
				 * \~
				 */
				explicit Anchor(const transport_t transport, void * context) noexcept;
				/**
				 * \~russian
				 * @brief Деструктор класса Anchor
				 *
				 * @details Сбрасывает transient-объекты ключей командой TPM2_FlushContext, чтобы
				 *          они не копились в TPM между процессами: предел загруженных объектов
				 *          ограничен, и без сброса второй процесс на том же симуляторе не заведёт
				 *          ключи. Транспорт потребителя должен переживать якорь.
				 *
				 * \~english
				 * @brief Destructor of the class Anchor
				 *
				 * @details Flushes the transient key objects by the TPM2_FlushContext command so they
				 *          do not accumulate in the TPM between processes: the limit of loaded objects
				 *          is bounded, and without the flush a second process on the same simulator
				 *          cannot create the keys. The transport of the consumer must outlive the anchor.
				 *
				 * \~
				 */
				~Anchor() noexcept;
		} anchor_t;
	};
};
