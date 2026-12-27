/**
 * @file jws.cpp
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
 * @brief Модуль подписей JWS — компактная запись подписи по RFC 7515,
 *        ключи JWK по RFC 7517 и отпечатки ключей по RFC 7638
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартный заголовочный файл
 */
#include <cstring>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "sys/wipe.hpp"
#include "sign/rsa.hpp"
#include "sign/ecdsa.hpp"
#include "sign/ed25519.hpp"
#include "digest/hash.hpp"
#include "curve/parameters.hpp"
#include "internal/codec/base64.hpp"

/**
 * Подключаем заголовочный файл модуля
 */
#include "jws/jws.hpp"

/**
 * @brief Основное пространство имён
 *
 */
namespace nts {
	/**
	 * Подписываемся на стандартное пространство имён
	 */
	using namespace std;

	/**
	 * @brief Внутренние сущности модуля подписей JWS
	 *
	 */
	namespace {
		/**
		 * @brief Опознаватель кривой P-384
		 *
		 */
		static const char * OID_P384 = "1.3.132.0.34";
		/**
		 * @brief Опознаватель кривой P-521
		 *
		 */
		static const char * OID_P521 = "1.3.132.0.35";
		/**
		 * @brief Опознаватель кривой P-256
		 *
		 */
		static const char * OID_P256 = "1.2.840.10045.3.1.7";

		/**
		 * @brief Функция получения размера числа кривой по её опознавателю
		 *
		 * @param oid опознаватель кривой
		 * @return    размер числа кривой в байтах, ноль у чужой кривой
		 *
		 */
		static __NTS_INLINE__ size_t __nts_curve_size__(const string & oid) noexcept {
			// Кривая P-256
			if(oid.compare(OID_P256) == 0)
				// Выводим размер числа кривой
				return 32;
			// Кривая P-384
			if(oid.compare(OID_P384) == 0)
				// Выводим размер числа кривой
				return 48;
			// Кривая P-521
			if(oid.compare(OID_P521) == 0)
				// Выводим размер числа кривой
				return 66;
			// Кривая чужая
			return 0;
		}
		/**
		 * @brief Функция получения имени кривой JWK по её опознавателю
		 *
		 * @param oid опознаватель кривой
		 * @return    имя кривой («P-256» и прочие), пустое у чужой кривой
		 *
		 */
		static __NTS_INLINE__ const char * __nts_curve_name__(const string & oid) noexcept {
			// Кривая P-256
			if(oid.compare(OID_P256) == 0)
				// Выводим имя кривой
				return "P-256";
			// Кривая P-384
			if(oid.compare(OID_P384) == 0)
				// Выводим имя кривой
				return "P-384";
			// Кривая P-521
			if(oid.compare(OID_P521) == 0)
				// Выводим имя кривой
				return "P-521";
			// Кривая чужая
			return "";
		}
		/**
		 * @brief Функция получения опознавателя кривой по её имени JWK
		 *
		 * @param name имя кривой
		 * @return     опознаватель кривой, пустой у чужого имени
		 *
		 */
		static __NTS_INLINE__ const char * __nts_curve_oid__(const view_t & name) noexcept {
			// Кривая P-256
			if((name.size == 5) && (::memcmp(name.data, "P-256", 5) == 0))
				// Выводим опознаватель кривой
				return OID_P256;
			// Кривая P-384
			if((name.size == 5) && (::memcmp(name.data, "P-384", 5) == 0))
				// Выводим опознаватель кривой
				return OID_P384;
			// Кривая P-521
			if((name.size == 5) && (::memcmp(name.data, "P-521", 5) == 0))
				// Выводим опознаватель кривой
				return OID_P521;
			// Имя чужое
			return "";
		}
		/**
		 * @brief Функция извлечения значения строкового члена текста JSON
		 *
		 * @details Разбирается лишь плоская запись объекта без вложенных объектов:
		 *          заголовки JWS и ключи JWK вложенности не несут. Записи с экранировками
		 *          в строках отвергаются — имена и значения членов JWS и JWK их не несут.
		 *
		 * @param text просмотр текста JSON
		 * @param name имя искомого члена
		 * @param result просмотр значения члена внутри текста
		 * @return признак того, что член найден
		 *
		 */
		static __NTS_INLINE__ bool __nts_member__(const view_t & text, const char * name, view_t & result) noexcept {
			// Длина имени члена
			const size_t length = ::strlen(name);
			// Позиция разбора записи
			size_t position = 0;
			/**
			 * Обходим запись в поисках имени члена
			 */
			while(position + length + 3 < text.size){
				// Ищем открывающую кавычку имени
				const uint8_t * quote = static_cast <const uint8_t *> (::memchr(text.data + position, '"', text.size - position));
				// Если кавычки больше нет
				if(quote == nullptr)
					// Выводим отсутствие члена
					return false;
				// Переносим позицию за кавычку
				position = static_cast <size_t> (quote - text.data) + 1;
				// Если имя члена совпало
				if((position + length < text.size) && (::memcmp(text.data + position, name, length) == 0) && (text.data[position + length] == '"')){
					// Переносим позицию за имя члена
					position += length + 1;
					/**
					 * Пропускаем промежуток до двоеточия
					 */
					while((position < text.size) && (text.data[position] != ':'))
						// Переносим позицию
						position++;
					// Если двоеточия нет
					if(position >= text.size)
						// Выводим отсутствие члена
						return false;
					// Переносим позицию за двоеточие
					position++;
					/**
					 * Пропускаем промежуток до значения
					 */
					while((position < text.size) && ((text.data[position] == ' ') || (text.data[position] == '\t')))
						// Переносим позицию
						position++;
					// Если значение не строковое
					if((position >= text.size) || (text.data[position] != '"'))
						// Выводим отсутствие члена
						return false;
					// Переносим позицию за кавычку
					position++;
					// Ищем закрывающую кавычку значения
					const uint8_t * end = static_cast <const uint8_t *> (::memchr(text.data + position, '"', text.size - position));
					// Если кавычки нет
					if(end == nullptr)
						// Выводим отсутствие члена
						return false;
					// Если в значении есть экранировка
					if(::memchr(text.data + position, '\\', static_cast <size_t> (end - text.data) - position) != nullptr)
						// Выводим отсутствие члена
						return false;
					// Запоминаем просмотр значения
					result = view_t(text.data + position, static_cast <size_t> (end - text.data) - position);
					// Выводим найденность члена
					return true;
				}
			}
			// Член не найден
			return false;
		}
		/**
		 * @brief Функция декодирования записи base64url
		 *
		 * @details Служебная версия декодирования для разборщиков с причиной отказа:
		 *          нехватка памяти выбрасывается исключением, чтобы вызывающий ответил
		 *          отказом памяти, а не отказом записи; публичная unbase64url это
		 *          исключение перехватывает и отвечает признаком отказа. Заполнители
		 *          отвергаются: раздел 2 RFC 7515 велит запись без них.
		 *
		 * @param text   просмотр записи base64url
		 * @param result место, в которое помещается итог декодирования
		 * @return       признак удачного декодирования
		 *
		 */
		static __NTS_INLINE__ bool __nts_decode__(const view_t & text, vector <uint8_t> & result){
			// Выводим итог разбора кодеком с пробросом нехватки памяти вызывающему
			return codec::rawDecode(text, result, codec::alphabet_t::URL, false, false);
		}
		/**
		 * @brief Функция кодирования записи base64url
		 *
		 * @details Служебная версия кодирования для сборщиков с причиной отказа:
		 *          нехватка памяти выбрасывается исключением, чтобы вызывающий ответил
		 *          отказом памяти, а не усечённым итогом; публичная base64url это
		 *          исключение перехватывает и отвечает усечённым итогом.
		 *
		 * @param data   просмотр кодируемых данных
		 * @param result строка, в которую помещается итог кодирования
		 *
		 */
		static __NTS_INLINE__ void __nts_encode_base64url__(const view_t & data, string & result){
			// Кодирование кодеком с пробросом нехватки памяти вызывающему
			codec::rawEncode(data, result, false, codec::alphabet_t::URL);
		}
		/**
		 * @brief Функция получения алгоритма хеша подписи JWS
		 *
		 * @param algorithm алгоритм подписи JWS
		 * @return          алгоритм хеша, hash_t::NONE у подписи без хеша
		 *
		 */
		static constexpr digest::hash_t __nts_hash_of__(const jws::algorithm_t algorithm) noexcept {
			/**
			 * Определяем алгоритм подписи
			 */
			switch(static_cast <uint8_t> (algorithm)){
				// RS256 и ES256 идут с SHA-256
				case static_cast <uint8_t> (jws::algorithm_t::RS256):
				case static_cast <uint8_t> (jws::algorithm_t::ES256):
					// Выводим алгоритм хеша
					return digest::hash_t::SHA256;
				// RS384 и ES384 идут с SHA-384
				case static_cast <uint8_t> (jws::algorithm_t::RS384):
				case static_cast <uint8_t> (jws::algorithm_t::ES384):
					// Выводим алгоритм хеша
					return digest::hash_t::SHA384;
				// RS512 и ES512 идут с SHA-512
				case static_cast <uint8_t> (jws::algorithm_t::RS512):
				case static_cast <uint8_t> (jws::algorithm_t::ES512):
					// Выводим алгоритм хеша
					return digest::hash_t::SHA512;
				// Прочие алгоритмы хеша не несут
				default:
					// Выводим отсутствие алгоритма
					return digest::hash_t::NONE;
			}
		}
		/**
		 * @brief Функция проверки ответа алгоритма подписи виду ключа
		 *
		 * @param algorithm алгоритм подписи JWS
		 * @param kind      вид ключа
		 * @param oid       опознаватель кривой ключа EC
		 * @return          признак согласованности алгоритма и ключа
		 *
		 */
		static __NTS_INLINE__ bool __nts_suitable__(const jws::algorithm_t algorithm, const keys::kind_t kind, const string & oid) noexcept {
			/**
			 * Определяем алгоритм подписи
			 */
			switch(static_cast <uint8_t> (algorithm)){
				// Подписи RSA идут ключом RSA
				case static_cast <uint8_t> (jws::algorithm_t::RS256):
				case static_cast <uint8_t> (jws::algorithm_t::RS384):
				case static_cast <uint8_t> (jws::algorithm_t::RS512):
					// Выводим согласованность с ключом RSA
					return (kind == keys::kind_t::RSA);
				// Подпись ES256 идёт ключом на кривой P-256
				case static_cast <uint8_t> (jws::algorithm_t::ES256):
					// Выводим согласованность с кривой P-256
					return ((kind == keys::kind_t::EC) && (oid.compare(OID_P256) == 0));
				// Подпись ES384 идёт ключом на кривой P-384
				case static_cast <uint8_t> (jws::algorithm_t::ES384):
					// Выводим согласованность с кривой P-384
					return ((kind == keys::kind_t::EC) && (oid.compare(OID_P384) == 0));
				// Подпись ES512 идёт ключом на кривой P-521
				case static_cast <uint8_t> (jws::algorithm_t::ES512):
					// Выводим согласованность с кривой P-521
					return ((kind == keys::kind_t::EC) && (oid.compare(OID_P521) == 0));
				// Подпись EdDSA идёт ключом Ed25519
				case static_cast <uint8_t> (jws::algorithm_t::EDDSA):
					// Выводим согласованность с ключом Ed25519
					return (kind == keys::kind_t::ED25519);
				// Прочие алгоритмы не согласованы ни с каким ключом
				default:
					// Выводим несогласованность
					return false;
			}
		}
		/**
		 * @brief Функция выработки подписи JWS
		 *
		 * @param algorithm алгоритм подписи JWS
		 * @param signer    подготовленный секретный ключ подписи
		 * @param content   подписываемое содержимое
		 * @param signature место, в которое помещается подпись
		 * @return          отказ выработки подписи
		 *
		 */
		static __NTS_INLINE__ jws::error_t __nts_make_signature__(const jws::algorithm_t algorithm, const keys::signer_t & signer, const view_t & content, vector <uint8_t> & signature) noexcept {
			/**
			 * Выполняем перехват ошибок
			 */
			try {
				/**
				 * Определяем алгоритм подписи
				 */
				switch(static_cast <uint8_t> (algorithm)){
					// Подпись RSA
					case static_cast <uint8_t> (jws::algorithm_t::RS256):
					case static_cast <uint8_t> (jws::algorithm_t::RS384):
					case static_cast <uint8_t> (jws::algorithm_t::RS512): {
						// Модуль подписи RSA
						const sign::rsa_t & rsa = signer.rsa();
						// Алгоритм хеша подписи
						const digest::hash_t hash = __nts_hash_of__(algorithm);
						// Место, в которое помещается хеш содержимого
						uint8_t digest[64];
						// Если хеш содержимого выработать не удалось
						if(!digest::hash(hash, content, digest, sizeof(digest)))
							// Выводим отказ подписи
							return jws::error_t::SIGNATURE;
						// Занимаем место под подпись длиною в модуль ключа
						signature.assign(rsa.size(), 0);
						// Если подпись выработать не удалось
						if(!rsa.make(sign::scheme_t::PKCS1, hash, view_t(digest, digest::length(hash)), signature.data(), SIZE_MAX))
							// Выводим отказ подписи
							return jws::error_t::SIGNATURE;
					} break;
					// Подпись ECDSA
					case static_cast <uint8_t> (jws::algorithm_t::ES256):
					case static_cast <uint8_t> (jws::algorithm_t::ES384):
					case static_cast <uint8_t> (jws::algorithm_t::ES512): {
						// Модуль подписи ECDSA
						const sign::ecdsa_t & ecdsa = signer.ecdsa();
						// Алгоритм хеша подписи
						const digest::hash_t hash = __nts_hash_of__(algorithm);
						// Место, в которое помещается хеш содержимого
						uint8_t digest[64];
						// Если хеш содержимого выработать не удалось
						if(!digest::hash(hash, content, digest, sizeof(digest)))
							// Выводим отказ подписи
							return jws::error_t::SIGNATURE;
						// Занимаем место под подпись в сыром виде: пара r ‖ s размером в удвоенное число кривой
						signature.assign(ecdsa.size(), 0);
						// Если подпись выработать не удалось
						if(!ecdsa.make(hash, view_t(digest, digest::length(hash)), signature.data()))
							// Выводим отказ подписи
							return jws::error_t::SIGNATURE;
					} break;
					// Подпись Ed25519
					case static_cast <uint8_t> (jws::algorithm_t::EDDSA): {
						// Модуль подписи Ed25519
						const sign::ed25519_t & ed25519 = signer.ed25519();
						// Занимаем место под подпись Ed25519
						signature.assign(sign::ed25519_t::SIGNATURE_SIZE, 0);
						// Если подпись выработать не удалось
						if(!ed25519.make(content, signature.data()))
							// Выводим отказ подписи
							return jws::error_t::SIGNATURE;
					} break;
					// Прочие алгоритмы не подписывают
					default:
						// Выводим отказ алгоритма
						return jws::error_t::ALGORITHM;
				}
				// Выводим успешность выработки
				return jws::error_t::NONE;
			/**
			 * Выполняем перехват ошибок
			 */
			} catch(const bad_alloc &) {
				// Выводим отказ нехватки памяти
				return jws::error_t::MEMORY;
			}
		}
		/**
		 * @brief Функция проверки подписи JWS
		 *
		 * @param algorithm алгоритм подписи JWS
		 * @param key       сведения об открытом ключе подписавшей стороны
		 * @param content   подписанное содержимое
		 * @param signature проверяемая подпись
		 * @return          отказ проверки подписи
		 *
		 */
		static __NTS_INLINE__ jws::error_t __nts_check_signature__(const jws::algorithm_t algorithm, const keys::key_t & key, const view_t & content, const view_t & signature) noexcept {
			/**
			 * Определяем алгоритм подписи
			 */
			switch(static_cast <uint8_t> (algorithm)){
				// Подпись RSA
				case static_cast <uint8_t> (jws::algorithm_t::RS256):
				case static_cast <uint8_t> (jws::algorithm_t::RS384):
				case static_cast <uint8_t> (jws::algorithm_t::RS512): {
					// Модуль подписи RSA
					sign::rsa_t rsa;
					// Если открытый ключ установить не удалось
					if(!rsa.key(view_t(key.n.data(), key.n.size()), view_t(key.e.data(), key.e.size())))
						// Выводим отказ ключа
						return jws::error_t::ALGORITHM;
					// Алгоритм хеша подписи
					const digest::hash_t hash = __nts_hash_of__(algorithm);
					// Место, в которое помещается хеш содержимого
					uint8_t digest[64];
					// Если хеш содержимого выработать не удалось
					if(!digest::hash(hash, content, digest, sizeof(digest)))
						// Выводим отказ подписи
						return jws::error_t::SIGNATURE;
					// Если подпись не сошлась
					if(!rsa.check(sign::scheme_t::PKCS1, hash, view_t(digest, digest::length(hash)), signature, SIZE_MAX))
						// Выводим отказ подписи
						return jws::error_t::SIGNATURE;
				} break;
				// Подпись ECDSA
				case static_cast <uint8_t> (jws::algorithm_t::ES256):
				case static_cast <uint8_t> (jws::algorithm_t::ES384):
				case static_cast <uint8_t> (jws::algorithm_t::ES512): {
					// Размер числа кривой ключа
					const size_t size = __nts_curve_size__(key.oid);
					// Если кривая ключа чужая либо подпись не отвечает её размеру
					if((size == 0) || (signature.size != size * 2))
						// Выводим отказ подписи
						return jws::error_t::SIGNATURE;
					// Кривая ключа
					curve::curve_t curve;
					// Если кривую по опознавателю завести не удалось
					if(!curve::parameters(key.oid, curve))
						// Выводим отказ ключа
						return jws::error_t::ALGORITHM;
					// Модуль подписи ECDSA
					sign::ecdsa_t ecdsa;
					// Если кривую модулю передать не удалось
					if(!ecdsa.start(curve))
						// Выводим отказ ключа
						return jws::error_t::ALGORITHM;
					// Если открытую точку установить не удалось
					if(!ecdsa.key(view_t(key.x.data(), key.x.size()), view_t(key.y.data(), key.y.size())))
						// Выводим отказ ключа
						return jws::error_t::ALGORITHM;
					// Алгоритм хеша подписи
					const digest::hash_t hash = __nts_hash_of__(algorithm);
					// Место, в которое помещается хеш содержимого
					uint8_t digest[64];
					// Если хеш содержимого выработать не удалось
					if(!digest::hash(hash, content, digest, sizeof(digest)))
						// Выводим отказ подписи
						return jws::error_t::SIGNATURE;
					// Если подпись не сошлась
					if(!ecdsa.check(view_t(digest, digest::length(hash)), signature))
						// Выводим отказ подписи
						return jws::error_t::SIGNATURE;
				} break;
				// Подпись Ed25519
				case static_cast <uint8_t> (jws::algorithm_t::EDDSA): {
					// Модуль подписи Ed25519
					sign::ed25519_t ed25519;
					// Если открытый ключ установить не удалось
					if(!ed25519.key(view_t(key.key.data(), key.key.size())))
						// Выводим отказ ключа
						return jws::error_t::ALGORITHM;
					// Если подпись не сошлась
					if(!ed25519.check(content, signature))
						// Выводим отказ подписи
						return jws::error_t::SIGNATURE;
				} break;
				// Прочие алгоритмы не проверяют
				default:
					// Выводим отказ алгоритма
					return jws::error_t::ALGORITHM;
			}
			// Выводим успешность проверки
			return jws::error_t::NONE;
		}
	};

	/**
	 * @brief Функция кодирования base64url
	 *
	 * @param data   просмотр кодируемых данных
	 * @param result строка, в которую помещается итог
	 *
	 */
	void jws::base64url(const view_t & data, string & result) noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Кодирование записи
			__nts_encode_base64url__(data, result);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ нехватки памяти
			return;
		}
	}
	/**
	 * @brief Функция декодирования base64url
	 *
	 * @param text   просмотр кодируемой строки
	 * @param result место, в которое помещается итог
	 * @return       признак успешности разбора
	 *
	 */
	bool jws::unbase64url(const view_t & text, vector <uint8_t> & result) noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Декодирование записи
			return __nts_decode__(text, result);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ нехватки памяти
			return false;
		}
	}
	/**
	 * @brief Функция получения имени алгоритма подписи
	 *
	 * @param algorithm алгоритм подписи
	 * @return          имя алгоритма («ES256» и прочие), пустое у неустановленного
	 *
	 */
	const char * jws::name(const algorithm_t algorithm) noexcept {
		/**
		 * Определяем алгоритм подписи
		 */
		switch(static_cast <uint8_t> (algorithm)){
			// Подпись RS256
			case static_cast <uint8_t> (algorithm_t::RS256): return "RS256";
			// Подпись RS384
			case static_cast <uint8_t> (algorithm_t::RS384): return "RS384";
			// Подпись RS512
			case static_cast <uint8_t> (algorithm_t::RS512): return "RS512";
			// Подпись ES256
			case static_cast <uint8_t> (algorithm_t::ES256): return "ES256";
			// Подпись ES384
			case static_cast <uint8_t> (algorithm_t::ES384): return "ES384";
			// Подпись ES512
			case static_cast <uint8_t> (algorithm_t::ES512): return "ES512";
			// Подпись EdDSA
			case static_cast <uint8_t> (algorithm_t::EDDSA): return "EdDSA";
			// Алгоритм не установлен
			default: return "";
		}
	}
	/**
	 * @brief Функция получения алгоритма подписи по его имени
	 *
	 * @param name имя алгоритма
	 * @return     алгоритм подписи, algorithm_t::NONE у неизвестного имени
	 *
	 */
	jws::algorithm_t jws::algorithm(const view_t & name) noexcept {
		// Подпись RS256
		if((name.size == 5) && (::memcmp(name.data, "RS256", 5) == 0))
			// Выводим алгоритм подписи
			return algorithm_t::RS256;
		// Подпись RS384
		if((name.size == 5) && (::memcmp(name.data, "RS384", 5) == 0))
			// Выводим алгоритм подписи
			return algorithm_t::RS384;
		// Подпись RS512
		if((name.size == 5) && (::memcmp(name.data, "RS512", 5) == 0))
			// Выводим алгоритм подписи
			return algorithm_t::RS512;
		// Подпись ES256
		if((name.size == 5) && (::memcmp(name.data, "ES256", 5) == 0))
			// Выводим алгоритм подписи
			return algorithm_t::ES256;
		// Подпись ES384
		if((name.size == 5) && (::memcmp(name.data, "ES384", 5) == 0))
			// Выводим алгоритм подписи
			return algorithm_t::ES384;
		// Подпись ES512
		if((name.size == 5) && (::memcmp(name.data, "ES512", 5) == 0))
			// Выводим алгоритм подписи
			return algorithm_t::ES512;
		// Подпись EdDSA
		if((name.size == 5) && (::memcmp(name.data, "EdDSA", 5) == 0))
			// Выводим алгоритм подписи
			return algorithm_t::EDDSA;
		// Имя неизвестно
		return algorithm_t::NONE;
	}
	/**
	 * @brief Функция определения алгоритма подписи по ключу
	 *
	 * @param key сведения о ключе
	 * @return    алгоритм подписи, algorithm_t::NONE у ключа неподходящего вида
	 *
	 */
	jws::algorithm_t jws::algorithm(const keys::key_t & key) noexcept {
		/**
		 * Определяем вид ключа
		 */
		switch(static_cast <uint8_t> (key.kind)){
			// Ключ RSA идёт подписью RS256
			case static_cast <uint8_t> (keys::kind_t::RSA):
				// Выводим алгоритм подписи
				return algorithm_t::RS256;
			// Ключ EC идёт подписью по своей кривой
			case static_cast <uint8_t> (keys::kind_t::EC): {
				// Кривая P-256
				if(key.oid.compare(OID_P256) == 0)
					// Выводим алгоритм подписи
					return algorithm_t::ES256;
				// Кривая P-384
				if(key.oid.compare(OID_P384) == 0)
					// Выводим алгоритм подписи
					return algorithm_t::ES384;
				// Кривая P-521
				if(key.oid.compare(OID_P521) == 0)
					// Выводим алгоритм подписи
					return algorithm_t::ES512;
				// Кривая чужая
				return algorithm_t::NONE;
			}
			// Ключ Ed25519 идёт подписью EdDSA
			case static_cast <uint8_t> (keys::kind_t::ED25519):
				// Выводим алгоритм подписи
				return algorithm_t::EDDSA;
			// Прочие виды ключей не подписывают JWS
			default:
				// Выводим отсутствие алгоритма
				return algorithm_t::NONE;
		}
	}
	/**
	 * @brief Функция определения алгоритма подписи по подготовленному ключу
	 *
	 * @param signer подготовленный секретный ключ подписи
	 * @return       алгоритм подписи, algorithm_t::NONE у ключа неподходящего вида
	 *
	 */
	jws::algorithm_t jws::algorithm(const keys::signer_t & signer) noexcept {
		/**
		 * Определяем вид ключа
		 */
		switch(static_cast <uint8_t> (signer.kind())){
			// Ключ RSA идёт подписью RS256
			case static_cast <uint8_t> (keys::kind_t::RSA):
				// Выводим алгоритм подписи
				return algorithm_t::RS256;
			// Ключ EC идёт подписью по размеру своей кривой
			case static_cast <uint8_t> (keys::kind_t::EC): {
				/**
				 * Определяем алгоритм подписи по размеру числа кривой ключа
				 */
				switch(signer.curve().size()){
					// Кривая P-256
					case 32:
						// Выводим алгоритм подписи
						return algorithm_t::ES256;
					// Кривая P-384
					case 48:
						// Выводим алгоритм подписи
						return algorithm_t::ES384;
					// Кривая P-521
					case 66:
						// Выводим алгоритм подписи
						return algorithm_t::ES512;
					// Кривая чужая
					default:
						// Выводим отсутствие алгоритма
						return algorithm_t::NONE;
				}
			}
			// Ключ Ed25519 идёт подписью EdDSA
			case static_cast <uint8_t> (keys::kind_t::ED25519):
				// Выводим алгоритм подписи
				return algorithm_t::EDDSA;
			// Прочие виды ключей не подписывают JWS
			default:
				// Выводим отсутствие алгоритма
				return algorithm_t::NONE;
		}
	}
	/**
	 * @brief Функция сборки компактной записи JWS
	 *
	 * @param algorithm алгоритм подписи
	 * @param header    текст заголовка JSON целиком (без alg: он вписывается сам)
	 * @param payload   полезная нагрузка
	 * @param signer    подготовленный секретный ключ подписи
	 * @param result    строка, в которую помещается запись
	 * @return          причина отказа либо error_t::NONE
	 *
	 */
	jws::error_t jws::encode(const algorithm_t algorithm, const string & header, const view_t & payload, const keys::signer_t & signer, string & result) noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Очищаем строку собираемой записи подписи
			result.clear();
			// Если алгоритм не установлен
			if(algorithm == algorithm_t::NONE)
				// Выводим отказ алгоритма
				return error_t::ALGORITHM;
			// Если ключ не подготовлен
			if(!signer.ready())
				// Выводим отказ ключа
				return error_t::EMPTY;
			// Если алгоритм виду ключа не отвечает
			if(jws::algorithm(signer) != algorithm)
				// Выводим отказ алгоритма
				return error_t::ALGORITHM;
			// Собираем заголовок с членом alg
			string whole = "";
			// Занимаем место под заголовок
			whole.reserve(header.size() + 16);
			// Если заголовок задан: дописываем член alg к нему
			if(!header.empty()){
				// Переносим заголовок без закрывающей скобки
				whole.assign(header);
				// Если последний символ - закрывающая скобка объекта
				if(whole.back() == '}')
					// Убираем её
					whole.pop_back();
				// Если в заголовке уже есть члены
				if(whole.size() > 1)
					// Дописываем разделитель членов
					whole += ',';
				// Дописываем член alg
				whole += "\"alg\":\"";
				// Дописываем имя алгоритма
				whole += name(algorithm);
				// Дописываем конец члена и закрывающую скобку
				whole += "\"}";
			// Иначе заголовок из одного члена alg
			} else {
				// Собираем заголовок
				whole.assign("{\"alg\":\"");
				// Дописываем имя алгоритма
				whole += name(algorithm);
				// Дописываем конец члена и закрывающую скобку
				whole += "\"}";
			}
			// Кодируем заголовок в base64url
			__nts_encode_base64url__(view_t(reinterpret_cast <const uint8_t *> (whole.data()), whole.size()), result);
			// Дописываем разделитель
			result += '.';
			// Кодируем полезную нагрузку в base64url
			string body = "";
			// Кодирование полезной нагрузки
			__nts_encode_base64url__(payload, body);
			// Дописываем полезную нагрузку
			result += body;
			// Подписываем запись ASCII(protected '.' payload)
			vector <uint8_t> signature;
			// Если подпись выработать не удалось
			const error_t outcome = __nts_make_signature__(algorithm, signer, view_t(reinterpret_cast <const uint8_t *> (result.data()), result.size()), signature);
			// Если выработка отказала
			if(outcome != error_t::NONE)
				// Выводим причину отказа
				return outcome;
			// Дописываем разделитель
			result += '.';
			// Кодируем подпись в base64url
			string tail = "";
			// Кодирование подписи
			__nts_encode_base64url__(view_t(signature.data(), signature.size()), tail);
			// Дописываем подпись
			result += tail;
			// Затираем подпись
			sys::wipe(signature.data(), signature.size());
			// Выводим успешность сборки
			return error_t::NONE;
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		}
	}
	/**
	 * @brief Функция сборки записи открытого ключа JWK
	 *
	 * @param key    сведения об открытом ключе
	 * @param result строка, в которую помещается текст JSON
	 * @return       причина отказа либо error_t::NONE
	 *
	 */
	jws::error_t jws::jwk(const keys::key_t & key, string & result) noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Очищаем строку текста ключа перед сборкой
			result.clear();
			/**
			 * Определяем вид ключа
			 */
			switch(static_cast <uint8_t> (key.kind)){
				// Ключ RSA
				case static_cast <uint8_t> (keys::kind_t::RSA): {
					// Если составляющие ключа пусты
					if(key.n.empty() || key.e.empty())
						// Выводим отказ ключа
						return error_t::EMPTY;
					// Кодируем модуль
					string modulus = "";
					// Кодируем показатель
					string exponent = "";
					// Кодирование модуля
					__nts_encode_base64url__(view_t(key.n.data(), key.n.size()), modulus);
					// Кодирование показателя
					__nts_encode_base64url__(view_t(key.e.data(), key.e.size()), exponent);
					// Собираем запись: члены в порядке словаря, как у канонической записи отпечатка
					result.assign("{\"e\":\"");
					// Дописываем показатель
					result += exponent;
					// Дописываем вид ключа и начало модуля
					result += "\",\"kty\":\"RSA\",\"n\":\"";
					// Дописываем модуль
					result += modulus;
					// Дописываем конец записи
					result += "\"}";
				} break;
				// Ключ EC
				case static_cast <uint8_t> (keys::kind_t::EC): {
					// Имя кривой ключа
					const char * curve = __nts_curve_name__(key.oid);
					// Размер числа кривой
					const size_t size = __nts_curve_size__(key.oid);
					// Если кривая чужая либо координаты ей не отвечают
					if((size == 0) || (key.x.size() != size) || (key.y.size() != size))
						// Выводим отказ ключа
						return error_t::EMPTY;
					// Кодируем первую координату
					string memberX = "";
					// Кодируем вторую координату
					string memberY = "";
					// Кодирование первой координаты
					__nts_encode_base64url__(view_t(key.x.data(), key.x.size()), memberX);
					// Кодирование второй координаты
					__nts_encode_base64url__(view_t(key.y.data(), key.y.size()), memberY);
					// Собираем запись: члены в порядке словаря
					result.assign("{\"crv\":\"");
					// Дописываем имя кривой
					result += curve;
					// Дописываем вид ключа и начало первой координаты
					result += "\",\"kty\":\"EC\",\"x\":\"";
					// Дописываем первую координату
					result += memberX;
					// Дописываем начало второй координаты
					result += "\",\"y\":\"";
					// Дописываем вторую координату
					result += memberY;
					// Дописываем конец записи
					result += "\"}";
				} break;
				// Ключ Ed25519
				case static_cast <uint8_t> (keys::kind_t::ED25519): {
					// Если ключ пуст
					if(key.key.size() != sign::ed25519_t::KEY_SIZE)
						// Выводим отказ ключа
						return error_t::EMPTY;
					// Кодируем ключ
					string memberX = "";
					// Кодирование ключа
					__nts_encode_base64url__(view_t(key.key.data(), key.key.size()), memberX);
					// Собираем запись: члены в порядке словаря
					result.assign("{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"");
					// Дописываем ключ
					result += memberX;
					// Дописываем конец записи
					result += "\"}";
				} break;
				// Прочие виды ключей записи JWK не имеют
				default:
					// Выводим отказ алгоритма
					return error_t::ALGORITHM;
			}
			// Выводим успешность сборки
			return error_t::NONE;
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		}
	}
	/**
	 * @brief Функция разбора записи открытого ключа JWK
	 *
	 * @param text   просмотр текста JSON
	 * @param result ключ, в который помещается итог разбора
	 * @return       причина отказа либо error_t::NONE
	 *
	 */
	jws::error_t jws::unjwk(const view_t & text, keys::key_t & result) noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Сбрасываем сведения разбираемого ключа
			result.clear();
			// Если запись пуста
			if((text.size == 0))
				// Выводим отказ записи
				return error_t::EMPTY;
			// Просмотр значения члена kty
			view_t kty;
			// Если член kty не найден
			if(!__nts_member__(text, "kty", kty))
				// Выводим отказ записи
				return error_t::STRUCTURE;
			// Ключ RSA
			if((kty.size == 3) && (::memcmp(kty.data, "RSA", 3) == 0)){
				// Просмотры значений членов
				view_t modulus, exponent;
				// Если члены ключа не найдены
				if(!__nts_member__(text, "n", modulus) || !__nts_member__(text, "e", exponent))
					// Выводим отказ записи
					return error_t::STRUCTURE;
				// Декодируем модуль
				if(!__nts_decode__(modulus, result.n) || result.n.empty())
					// Выводим отказ записи
					return error_t::STRUCTURE;
				// Декодируем показатель
				if(!__nts_decode__(exponent, result.e) || result.e.empty())
					// Выводим отказ записи
					return error_t::STRUCTURE;
				// Запоминаем вид ключа
				result.kind = keys::kind_t::RSA;
			// Ключ EC
			} else if((kty.size == 2) && (::memcmp(kty.data, "EC", 2) == 0)) {
				// Просмотры значений членов
				view_t crv, memberX, memberY;
				// Если члены ключа не найдены
				if(!__nts_member__(text, "crv", crv) || !__nts_member__(text, "x", memberX) || !__nts_member__(text, "y", memberY))
					// Выводим отказ записи
					return error_t::STRUCTURE;
				// Опознаватель кривой по её имени
				const char * oid = __nts_curve_oid__(crv);
				// Если кривая чужая
				if(oid[0] == '\0')
					// Выводим отказ алгоритма
					return error_t::ALGORITHM;
				// Запоминаем опознаватель кривой
				result.oid.assign(oid);
				// Декодируем первую координату
				if(!__nts_decode__(memberX, result.x))
					// Выводим отказ записи
					return error_t::STRUCTURE;
				// Декодируем вторую координату
				if(!__nts_decode__(memberY, result.y))
					// Выводим отказ записи
					return error_t::STRUCTURE;
				// Если координаты кривой не отвечают
				if((result.x.size() != __nts_curve_size__(result.oid)) || (result.y.size() != __nts_curve_size__(result.oid)))
					// Выводим отказ записи
					return error_t::STRUCTURE;
				// Запоминаем вид ключа
				result.kind = keys::kind_t::EC;
			// Ключ Ed25519
			} else if((kty.size == 3) && (::memcmp(kty.data, "OKP", 3) == 0)) {
				// Просмотры значений членов
				view_t crv, memberX;
				// Если члены ключа не найдены
				if(!__nts_member__(text, "crv", crv) || !__nts_member__(text, "x", memberX))
					// Выводим отказ записи
					return error_t::STRUCTURE;
				// Если кривая не Ed25519
				if((crv.size != 7) || (::memcmp(crv.data, "Ed25519", 7) != 0))
					// Выводим отказ алгоритма
					return error_t::ALGORITHM;
				// Декодируем ключ
				if(!__nts_decode__(memberX, result.key) || (result.key.size() != sign::ed25519_t::KEY_SIZE))
					// Выводим отказ записи
					return error_t::STRUCTURE;
				// Запоминаем вид ключа
				result.kind = keys::kind_t::ED25519;
			// Вид ключа чужой
			} else
				// Выводим отказ алгоритма
				return error_t::ALGORITHM;
			// Выводим успешность разбора
			return error_t::NONE;
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		}
	}
	/**
	 * @brief Функция выработки отпечатка открытого ключа JWK
	 *
	 * @param key    сведения об открытом ключе
	 * @param result строка, в которую помещается отпечаток в base64url
	 * @return       причина отказа либо error_t::NONE
	 *
	 */
	jws::error_t jws::thumbprint(const keys::key_t & key, string & result) noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Очищаем строку вырабатываемого отпечатка
			result.clear();
			// Собираем каноническую запись ключа: наша сборка jwk уже пишет члены в порядке словаря
			string canonical = "";
			// Если запись собрать не удалось
			const error_t outcome = jwk(key, canonical);
			// Если сборка отказала
			if(outcome != error_t::NONE)
				// Выводим причину отказа
				return outcome;
			// Место, в которое помещается хеш записи
			uint8_t digest[32];
			// Если хеш записи выработать не удалось
			if(!digest::hash(digest::hash_t::SHA256, view_t(reinterpret_cast <const uint8_t *> (canonical.data()), canonical.size()), digest, sizeof(digest)))
				// Выводим отказ памяти
				return error_t::MEMORY;
			// Кодируем отпечаток в base64url
			__nts_encode_base64url__(view_t(digest, sizeof(digest)), result);
			// Выводим успешность выработки
			return error_t::NONE;
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		}
	}
	/**
	 * @brief Метод разбора компактной записи JWS
	 *
	 * @param data просмотр разбираемой записи
	 * @return     причина отказа либо error_t::NONE
	 *
	 */
	jws::error_t jws::Signature::parse(const view_t & data) noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Сбрасываем разобранные сведения
			this->clear();
			// Если запись пуста
			if((data.size == 0))
				// Запоминаем причину отказа
				return (this->_error = error_t::EMPTY);
			// Ищем первый разделитель записи
			const uint8_t * first = static_cast <const uint8_t *> (::memchr(data.data, '.', data.size));
			// Если разделителя нет
			if(first == nullptr)
				// Запоминаем причину отказа
				return (this->_error = error_t::STRUCTURE);
			// Позиция первого разделителя
			const size_t head = static_cast <size_t> (first - data.data);
			// Ищем второй разделитель записи
			const uint8_t * second = static_cast <const uint8_t *> (::memchr(first + 1, '.', data.size - head - 1));
			// Если разделителя нет
			if(second == nullptr)
				// Запоминаем причину отказа
				return (this->_error = error_t::STRUCTURE);
			// Позиция второго разделителя
			const size_t middle = static_cast <size_t> (second - data.data);
			// Если после второго разделителя есть третий
			if(::memchr(second + 1, '.', data.size - middle - 1) != nullptr)
				// Запоминаем причину отказа
				return (this->_error = error_t::STRUCTURE);
			// Запоминаем просмотр записи заголовка
			this->_protected = view_t(data.data, head);
			// Запоминаем просмотр записи полезной нагрузки
			this->_payload = view_t(data.data + head + 1, middle - head - 1);
			// Если заголовок пуст
			if(this->_protected.size == 0)
				// Запоминаем причину отказа
				return (this->_error = error_t::STRUCTURE);
			// Декодируем заголовок
			vector <uint8_t> header;
			// Декодирование заголовка
			if(!__nts_decode__(this->_protected, header) || header.empty())
				// Запоминаем причину отказа
				return (this->_error = error_t::STRUCTURE);
			// Запоминаем текст заголовка
			this->_header.assign(reinterpret_cast <const char *> (header.data()), header.size());
			// Декодируем подпись
			if(!__nts_decode__(view_t(data.data + middle + 1, data.size - middle - 1), this->_signature) || this->_signature.empty())
				// Запоминаем причину отказа
				return (this->_error = error_t::STRUCTURE);
			// Извлекаем член alg заголовка
			view_t alg;
			// Извлекаем член алгоритма
			if(!__nts_member__(view_t(reinterpret_cast <const uint8_t *> (this->_header.data()), this->_header.size()), "alg", alg))
				// Запоминаем причину отказа
				return (this->_error = error_t::STRUCTURE);
			// Определяем алгоритм подписи по имени
			this->_algorithm = jws::algorithm(alg);
			// Если алгоритм неизвестен
			if(this->_algorithm == algorithm_t::NONE)
				// Запоминаем причину отказа
				return (this->_error = error_t::ALGORITHM);
			// Выводим успешность разбора
			return (this->_error = error_t::NONE);
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Запоминаем причину отказа
			return (this->_error = error_t::MEMORY);
		}
	}
	/**
	 * @brief Метод очистки разобранных сведений
	 *
	 */
	void jws::Signature::clear() noexcept {
		// Сбрасываем причину отказа
		this->_error = error_t::NONE;
		// Сбрасываем алгоритм подписи
		this->_algorithm = algorithm_t::NONE;
		// Сбрасываем просмотры записи
		this->_protected = view_t();
		// Сбрасываем просмотр записи полезной нагрузки
		this->_payload = view_t();
		// Сбрасываем текст заголовка
		this->_header.clear();
		// Затираем подпись
		if(!this->_signature.empty()){
			// Затираем подпись
			sys::wipe(this->_signature.data(), this->_signature.size());
			// Сбрасываем подпись
			this->_signature.clear();
		}
	}
	/**
	 * @brief Метод извлечения причины последнего отказа
	 *
	 * @return причина последнего отказа
	 *
	 */
	jws::error_t jws::Signature::error() const noexcept {
		// Выводим причину последнего отказа
		return this->_error;
	}
	/**
	 * @brief Метод извлечения алгоритма подписи
	 *
	 * @return алгоритм подписи из заголовка записи
	 *
	 */
	jws::algorithm_t jws::Signature::algorithm() const noexcept {
		// Выводим алгоритм подписи
		return this->_algorithm;
	}
	/**
	 * @brief Метод извлечения текста заголовка
	 *
	 * @return разобранный текст заголовка JSON
	 *
	 */
	const string & jws::Signature::header() const noexcept {
		// Выводим текст заголовка
		return this->_header;
	}
	/**
	 * @brief Метод извлечения полезной нагрузки
	 *
	 * @param result место, в которое помещается декодированная полезная нагрузка
	 * @return       причина отказа либо error_t::NONE
	 *
	 */
	jws::error_t jws::Signature::payload(vector <uint8_t> & result) const noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Очищаем набор байтов декодируемой полезной нагрузки
			result.clear();
			// Если запись не разобрана
			if(this->_algorithm == algorithm_t::NONE)
				// Выводим отказ записи
				return error_t::EMPTY;
			// Если полезную нагрузку декодировать не удалось
			if(!__nts_decode__(this->_payload, result))
				// Выводим отказ записи
				return error_t::STRUCTURE;
			// Выводим успешность извлечения
			return error_t::NONE;
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		}
	}
	/**
	 * @brief Метод извлечения подписи
	 *
	 * @return подпись в разобранном виде
	 *
	 */
	const vector <uint8_t> & jws::Signature::sign() const noexcept {
		// Выводим подпись
		return this->_signature;
	}
	/**
	 * @brief Метод проверки подписи записи
	 *
	 * @param key сведения об открытом ключе подписавшей стороны
	 * @return    причина отказа либо error_t::NONE
	 *
	 */
	jws::error_t jws::Signature::verify(const keys::key_t & key) const noexcept {
		/**
		 * Выполняем перехват ошибок
		 */
		try {
			// Если запись не разобрана
			if(this->_algorithm == algorithm_t::NONE)
				// Выводим отказ записи
				return error_t::EMPTY;
			// Если ключ алгоритму не отвечает
			if(!__nts_suitable__(this->_algorithm, key.kind, key.oid))
				// Выводим отказ алгоритма
				return error_t::ALGORITHM;
			// Собираем подписываемую запись ASCII(protected '.' payload)
			string content = "";
			// Занимаем место под запись
			content.reserve(this->_protected.size + this->_payload.size + 1);
			// Переносим заголовок
			content.assign(reinterpret_cast <const char *> (this->_protected.data), this->_protected.size);
			// Дописываем разделитель
			content += '.';
			// Дописываем полезную нагрузку
			content.append(reinterpret_cast <const char *> (this->_payload.data), this->_payload.size);
			// Проверяем подпись
			return __nts_check_signature__(this->_algorithm, key, view_t(reinterpret_cast <const uint8_t *> (content.data()), content.size()), view_t(this->_signature.data(), this->_signature.size()));
		/**
		 * Выполняем перехват ошибок
		 */
		} catch(const bad_alloc &) {
			// Выводим отказ нехватки памяти
			return error_t::MEMORY;
		}
	}
	/**
	 * @brief Конструктор класса Signature
	 *
	 */
	jws::Signature::Signature() noexcept :
	 _error(error_t::NONE),
	 _algorithm(algorithm_t::NONE) {}
};
