/**
 * @file trust.cpp
 * @date 2026-08-30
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
 * @brief Исходный файл проверок модуля доверия цепочке сертификатов
 *
 * @note Сертификаты ГОСТ вырабатываются самими проверками: цепочка нужна разной - и годная,
 *       и испорченная всеми теми способами, по которым доверие ей и отказывается.
 *       Классические цепочки RSA и ECDSA взяты из набора образцов tests/corpus, где
 *       они выработаны системным OpenSSL 3
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Подключаем заголовочные файлы проекта
 */
#include <fstream>
#include <cstring>
#include <main.hpp>
#include <starve.hpp>
#include "pem/pem.hpp"
#include "asn1/asn1.hpp"
#include "sign/gost.hpp"
#include "trust/trust.hpp"
#include "entropy/entropy.hpp"
#include "digest/streebog.hpp"
#include "curve/parameters.hpp"

/**
 * Используем пространство имён проекта
 */
using namespace nts;

/**
 * @brief Служебные объекты проверок
 *
 */
namespace {
	/**
	 * @brief Ключевая пара стороны сертификата
	 *
	 */
	typedef struct Keys {
		// Секретный ключ стороны сертификата
		vector <uint8_t> secret;
		// Записываем открытый ключ стороны сертификата
		vector <uint8_t> opened;
	} keys_t;

	/**
	 * Тело расширения, записью ASN.1 не являющееся: метка набора значений объявляет
	 * длину, за которою содержимого не набирается
	 */
	const uint8_t SPOILED[3] = {0x30, 0x7F, 0x00};

	/**
	 * Разряды порчи тел объявляемых расширений: расширения объявляются по отдельности,
	 * и порча их по отдельности же нужна - заслон разбора одного расширения стоит за
	 * заслоном другого и порчею обоих разом не задевается
	 */
	enum : uint8_t {
		SPOIL_CONSTRAINTS  = 0x01, // Порча тела основных ограничений сертификата
		SPOIL_USAGE        = 0x02, // Порча тела назначения открытого ключа
		SPOIL_ALTERNATIVES = 0x04  // Порча тела дополнительных имён владельца
	};

	/**
	 * @brief Настройки вырабатываемого сертификата
	 *
	 */
	typedef struct Options {
		// Признак права издавать другие сертификаты
		bool authority;
		// Признак объявления основных ограничений сертификата
		bool constraints;
		// Признак объявления назначения открытого ключа
		bool usage;
		// Признак объявления права подписывать другие сертификаты
		bool signing;
		/**
		 * Признак порчи тела объявляемых расширений: тело расширения несёт запись
		 * ASN.1 внутри строки байтов, и запись эта приходит извне наравне со всем
		 * прочим - разбор её отказать вправе
		 */
		uint8_t spoiled;
		/**
		 * Признак отказа от записи имени владельца вовсе: сертификат, не объявивший
		 * ни общего имени, ни дополнительных имён, ни одному имени узла не отвечает
		 */
		bool unnamed;
		// Предел числа звеньев цепочки под сертификатом
		int64_t depth;
		// Начало срока действия сертификата
		int64_t before;
		// Окончание срока действия сертификата
		int64_t after;
		// Дополнительное доменное имя владельца сертификата
		string alternative;
		// Адрес сети в дополнительных именах владельца
		vector <uint8_t> address;
		// Признак назначения ключа одному согласованию ключей
		bool agreement;
		// Признак неизвестного расширения, объявленного критичным
		bool critical;
		// Признак неизвестного расширения без признака критичности
		bool unknown;
		/**
		 * @brief Конструктор класса Options
		 *
		 */
		Options() noexcept :
		 authority(false), constraints(true), usage(true), signing(true), spoiled(0), unnamed(false),
		 depth(-1), before(1767225600), after(2082758400), agreement(false), critical(false), unknown(false) {}
	} options_t;

	/**
	 * @brief Функция выработки ключевой пары стороны сертификата
	 *
	 * @param result ключевая пара, в которую помещается итог выработки
	 * @return       признак успешности выработки ключевой пары
	 *
	 */
	bool __nts_fabricate__(keys_t & result) noexcept {
		// Эллиптическая кривая ключа стороны сертификата
		curve::curve_t curve;
		// Если кривую ключа стороны завести не удалось
		if(!curve::parameters("1.2.643.2.2.35.1", curve))
			// Выводим отказ выработки ключевой пары
			return false;
		// Секретный ключ стороны сертификата
		math::number_t number;
		// Если секретный ключ стороны выработать не удалось
		if(!entropy::number(curve.order(), number) || curve.order().zero(number))
			// Выводим отказ выработки ключевой пары
			return false;
		// Занимаем место под секретный ключ стороны
		result.secret.assign(curve.size(), 0);
		// Если секретный ключ стороны записать не удалось
		if(!curve.order().store(number, result.secret.data(), curve.size()))
			// Выводим отказ выработки ключевой пары
			return false;
		// Объект модуля электронной подписи
		sign::gost_t gost;
		// Если эллиптическую кривую подписи установить не удалось
		if(!gost.start(curve))
			// Выводим отказ выработки ключевой пары
			return false;
		// Если секретный ключ подписи установить не удалось
		if(!gost.secret(view_t(result.secret.data(), result.secret.size())))
			// Выводим отказ выработки ключевой пары
			return false;
		// Места, в которые помещаются координаты открытого ключа
		uint8_t x[32], y[32];
		// Если открытый ключ стороны получить не удалось
		if(!gost.key(x, y, curve.size()))
			// Выводим отказ выработки ключевой пары
			return false;
		// Занимаем место под запись открытого ключа стороны
		result.opened.assign(curve.size() * 2, 0);
		/**
		 * Разворачиваем записи координат: раздел 4 RFC 9215 велит записывать их в
		 * сертификат от младшего байта к старшему
		 */
		for(size_t i = 0; i < curve.size(); i++){
			// Переносим очередной байт первой координаты
			result.opened[i] = x[curve.size() - i - 1];
			// Переносим очередной байт второй координаты
			result.opened[curve.size() + i] = y[curve.size() - i - 1];
		}
		// Выводим успешность выработки ключевой пары
		return true;
	}
	/**
	 * @brief Функция составления записи имени стороны сертификата
	 *
	 * @param writer составитель записи сертификата
	 * @param name   записываемое имя стороны сертификата
	 * @return       признак успешности составления записи имени
	 *
	 */
	bool __nts_title__(asn1::writer_t & writer, const string & name) noexcept {
		// Открываем набор записей имени стороны сертификата
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ составления записи имени
			return false;
		// Открываем множество свойств имени стороны
		if(!writer.open(asn1::tag_t::SET))
			// Выводим отказ составления записи имени
			return false;
		// Открываем набор записи свойства имени
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ составления записи имени
			return false;
		// Записываем опознаватель свойства общего имени
		if(!writer.oid("2.5.4.3"))
			// Выводим отказ составления записи имени
			return false;
		// Записываем значение общего имени стороны
		if(!writer.text(asn1::tag_t::UTF8_STRING, name))
			// Выводим отказ составления записи имени
			return false;
		// Закрываем набор записи свойства имени
		if(!writer.close())
			// Выводим отказ составления записи имени
			return false;
		// Закрываем множество свойств имени стороны
		if(!writer.close())
			// Выводим отказ составления записи имени
			return false;
		// Выводим итог закрытия набора записей имени стороны
		return writer.close();
	}
	/**
	 * @brief Функция составления расширений сертификата
	 *
	 * @param writer  составитель записи сертификата
	 * @param options настройки вырабатываемого сертификата
	 * @return        признак успешности составления расширений
	 *
	 */
	bool __nts_extensions__(asn1::writer_t & writer, const options_t & options) noexcept {
		// Открываем запись расширений сертификата
		if(!writer.open(asn1::cls_t::CONTEXT, 3))
			// Выводим отказ составления расширений
			return false;
		// Открываем набор расширений сертификата
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ составления расширений
			return false;
		// Если основные ограничения сертификата объявляются
		if(options.constraints){
			// Составитель записи основных ограничений сертификата
			asn1::writer_t item;
			// Открываем набор записи основных ограничений
			if(!item.open(asn1::tag_t::SEQUENCE))
				// Выводим отказ составления расширений
				return false;
			// Записываем признак права издавать другие сертификаты
			if(options.authority && !item.boolean(true))
				// Выводим отказ составления расширений
				return false;
			// Записываем предел числа звеньев цепочки под сертификатом
			if((options.depth >= 0) && !item.integer(options.depth))
				// Выводим отказ составления расширений
				return false;
			// Закрываем набор записи основных ограничений
			if(!item.close())
				// Выводим отказ составления расширений
				return false;
			// Открываем набор записи расширения сертификата
			if(!writer.open(asn1::tag_t::SEQUENCE))
				// Выводим отказ составления расширений
				return false;
			// Записываем опознаватель расширения основных ограничений
			if(!writer.oid("2.5.29.19"))
				// Выводим отказ составления расширений
				return false;
			// Записываем значение расширения основных ограничений
			if(!writer.octets(((options.spoiled & SPOIL_CONSTRAINTS) != 0) ? view_t(SPOILED, sizeof(SPOILED)) : item.data()))
				// Выводим отказ составления расширений
				return false;
			// Закрываем набор записи расширения сертификата
			if(!writer.close())
				// Выводим отказ составления расширений
				return false;
		}
		// Если назначение открытого ключа объявляется
		if(options.usage){
			// Разряды назначения открытого ключа сертификата
			/**
			 * Раздел 4.2.1.3 RFC 5280 отводит праву подписывать другие сертификаты
			 * пятый разряд назначения ключа. Признак объявления его заведён отдельно
			 * от права издавать сертификаты: основные ограничения и назначение ключа
			 * объявляются разными расширениями и разойтись между собою вправе
			 */
			const uint8_t bits[1] = {static_cast <uint8_t> (options.agreement ? 0x08 : ((options.authority && options.signing) ? 0x04 : 0x80))};
			// Составитель записи назначения открытого ключа
			asn1::writer_t item;
			// Записываем разряды назначения открытого ключа
			if(!item.bits(view_t(bits, sizeof(bits)), (options.agreement ? 3 : ((options.authority && options.signing) ? 2 : 7))))
				// Выводим отказ составления расширений
				return false;
			// Открываем набор записи расширения сертификата
			if(!writer.open(asn1::tag_t::SEQUENCE))
				// Выводим отказ составления расширений
				return false;
			// Записываем опознаватель расширения назначения ключа
			if(!writer.oid("2.5.29.15"))
				// Выводим отказ составления расширений
				return false;
			// Записываем значение расширения назначения ключа
			if(!writer.octets(((options.spoiled & SPOIL_USAGE) != 0) ? view_t(SPOILED, sizeof(SPOILED)) : item.data()))
				// Выводим отказ составления расширений
				return false;
			// Закрываем набор записи расширения сертификата
			if(!writer.close())
				// Выводим отказ составления расширений
				return false;
		}
		// Если дополнительное имя владельца объявляется
		if(!options.alternative.empty()){
			// Составитель записи дополнительных имён владельца
			asn1::writer_t item;
			// Открываем набор записи дополнительных имён
			if(!item.open(asn1::tag_t::SEQUENCE))
				// Выводим отказ составления расширений
				return false;
			// Получаем записываемое доменное имя владельца
			const view_t name(reinterpret_cast <const uint8_t *> (options.alternative.data()), options.alternative.size());
			// Записываем доменное имя владельца сертификата
			if(!item.element(asn1::cls_t::CONTEXT, false, 2, name))
				// Выводим отказ составления расширений
				return false;
			// Если объявлен адрес сети владельца и записать его не удалось
			if(!options.address.empty() && !item.element(asn1::cls_t::CONTEXT, false, 7, view_t(options.address.data(), options.address.size())))
				// Выводим отказ составления расширений
				return false;
			// Закрываем набор записи дополнительных имён
			if(!item.close())
				// Выводим отказ составления расширений
				return false;
			// Открываем набор записи расширения сертификата
			if(!writer.open(asn1::tag_t::SEQUENCE))
				// Выводим отказ составления расширений
				return false;
			// Записываем опознаватель расширения дополнительных имён
			if(!writer.oid("2.5.29.17"))
				// Выводим отказ составления расширений
				return false;
			// Записываем значение расширения дополнительных имён
			if(!writer.octets(((options.spoiled & SPOIL_ALTERNATIVES) != 0) ? view_t(SPOILED, sizeof(SPOILED)) : item.data()))
				// Выводим отказ составления расширений
				return false;
			// Закрываем набор записи расширения сертификата
			if(!writer.close())
				// Выводим отказ составления расширений
				return false;
		}
		// Если объявлено неизвестное расширение
		if(options.critical || options.unknown){
			// Тело неизвестного расширения: пустая последовательность
			const uint8_t hollow[2] = {0x30, 0x00};
			// Открываем запись неизвестного расширения
			if(!writer.open(asn1::tag_t::SEQUENCE))
				// Выводим отказ составления расширений
				return false;
			// Записываем опознаватель неизвестного расширения
			if(!writer.oid("1.2.643.100.1"))
				// Выводим отказ составления расширений
				return false;
			// Если расширение объявлено критичным
			if(options.critical && !writer.boolean(true))
				// Выводим отказ составления расширений
				return false;
			// Записываем тело неизвестного расширения
			if(!writer.octets(view_t(hollow, sizeof(hollow))))
				// Выводим отказ составления расширений
				return false;
			// Закрываем запись неизвестного расширения
			if(!writer.close())
				// Выводим отказ составления расширений
				return false;
		}
		// Закрываем набор расширений сертификата
		if(!writer.close())
			// Выводим отказ составления расширений
			return false;
		// Выводим итог закрытия записи расширений сертификата
		return writer.close();
	}
	/**
	 * @brief Функция выработки сертификата стороны связи
	 *
	 * @param subject имя владельца вырабатываемого сертификата
	 * @param issuer  имя издателя вырабатываемого сертификата
	 * @param keys    ключевая пара владельца сертификата
	 * @param signer  секретный ключ издателя сертификата
	 * @param options настройки вырабатываемого сертификата
	 * @param result  запись, в которую помещается сертификат
	 * @return        признак успешности выработки сертификата
	 *
	 */
	bool __nts_make__(const string & subject, const string & issuer, const keys_t & keys, const vector <uint8_t> & signer, const options_t & options, vector <uint8_t> & result) noexcept {
		// Эллиптическая кривая подписи сертификата
		curve::curve_t curve;
		// Если кривую подписи сертификата завести не удалось
		if(!curve::parameters("1.2.643.2.2.35.1", curve))
			// Выводим отказ выработки сертификата
			return false;
		// Составитель записи открытого ключа владельца
		asn1::writer_t key;
		// Если запись открытого ключа составить не удалось
		if(!key.octets(view_t(keys.opened.data(), keys.opened.size())))
			// Выводим отказ выработки сертификата
			return false;
		// Составитель тела вырабатываемого сертификата
		asn1::writer_t body;
		// Открываем набор записей тела сертификата
		if(!body.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки сертификата
			return false;
		// Открываем запись издания сертификата
		if(!body.open(asn1::cls_t::CONTEXT, 0))
			// Выводим отказ выработки сертификата
			return false;
		// Записываем издание сертификата
		if(!body.integer(2))
			// Выводим отказ выработки сертификата
			return false;
		// Закрываем запись издания сертификата
		if(!body.close())
			// Выводим отказ выработки сертификата
			return false;
		// Записываем порядковый номер сертификата
		if(!body.integer(1))
			// Выводим отказ выработки сертификата
			return false;
		// Открываем набор записи алгоритма подписи сертификата
		if(!body.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки сертификата
			return false;
		// Записываем опознаватель алгоритма подписи сертификата
		if(!body.oid("1.2.643.7.1.1.3.2"))
			// Выводим отказ выработки сертификата
			return false;
		// Закрываем набор записи алгоритма подписи сертификата
		if(!body.close())
			// Выводим отказ выработки сертификата
			return false;
		// Если имя издателя сертификата записать не удалось
		if(!__nts_title__(body, issuer))
			// Выводим отказ выработки сертификата
			return false;
		// Открываем набор записи срока действия сертификата
		if(!body.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки сертификата
			return false;
		// Записываем начало срока действия сертификата
		if(!body.time(asn1::tag_t::UTC_TIME, options.before))
			// Выводим отказ выработки сертификата
			return false;
		// Записываем окончание срока действия сертификата
		if(!body.time(asn1::tag_t::UTC_TIME, options.after))
			// Выводим отказ выработки сертификата
			return false;
		// Закрываем набор записи срока действия сертификата
		if(!body.close())
			// Выводим отказ выработки сертификата
			return false;
		// Если имя владельца сертификата записать не удалось
		if(!(options.unnamed ? (body.open(asn1::tag_t::SEQUENCE) && body.close()) : __nts_title__(body, subject)))
			// Выводим отказ выработки сертификата
			return false;
		// Открываем набор сведений об открытом ключе
		if(!body.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки сертификата
			return false;
		// Открываем набор записи алгоритма открытого ключа
		if(!body.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки сертификата
			return false;
		// Записываем опознаватель алгоритма открытого ключа
		if(!body.oid("1.2.643.7.1.1.1.1"))
			// Выводим отказ выработки сертификата
			return false;
		// Открываем набор настроек алгоритма открытого ключа
		if(!body.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки сертификата
			return false;
		// Записываем опознаватель набора параметров кривой
		if(!body.oid("1.2.643.2.2.35.1"))
			// Выводим отказ выработки сертификата
			return false;
		// Закрываем набор настроек алгоритма открытого ключа
		if(!body.close())
			// Выводим отказ выработки сертификата
			return false;
		// Закрываем набор записи алгоритма открытого ключа
		if(!body.close())
			// Выводим отказ выработки сертификата
			return false;
		// Записываем разряды открытого ключа владельца сертификата
		if(!body.bits(key.data()))
			// Выводим отказ выработки сертификата
			return false;
		// Закрываем набор сведений об открытом ключе
		if(!body.close())
			// Выводим отказ выработки сертификата
			return false;
		// Если расширения сертификата составить не удалось
		if(!__nts_extensions__(body, options))
			// Выводим отказ выработки сертификата
			return false;
		// Закрываем набор записей тела сертификата
		if(!body.close())
			// Выводим отказ выработки сертификата
			return false;
		// Получаем составленное тело сертификата
		const view_t tbs = body.data();
		// Место, в которое помещается хеш тела сертификата
		uint8_t hash[32];
		// Если хеш тела сертификата выработать не удалось
		if(!digest::streebog(digest::type_t::SHORT, tbs, hash, sizeof(hash), digest::order_t::VECTOR))
			// Выводим отказ выработки сертификата
			return false;
		// Объект модуля электронной подписи
		sign::gost_t gost;
		// Если эллиптическую кривую подписи установить не удалось
		if(!gost.start(curve))
			// Выводим отказ выработки сертификата
			return false;
		// Получаем секретный ключ, которым подписывается сертификат
		const vector <uint8_t> & secret = (signer.empty() ? keys.secret : signer);
		// Если секретный ключ издателя установить не удалось
		if(!gost.secret(view_t(secret.data(), secret.size())))
			// Выводим отказ выработки сертификата
			return false;
		// Место, в которое помещается подпись тела сертификата
		uint8_t signature[math::NUMBER_SIZE * 2];
		// Если подпись тела сертификата выработать не удалось
		if(!gost.make(view_t(hash, sizeof(hash)), signature))
			// Выводим отказ выработки сертификата
			return false;
		// Место, в которое помещается подпись в записи сертификата
		uint8_t reversed[64];
		/**
		 * Переставляем частей подписи: раздел 2 RFC 9215 велит записывать в
		 * сертификат сперва число s, а затем число r
		 */
		::memcpy(reversed, signature + curve.size(), curve.size());
		// Переносим вторую часть подписи сертификата
		::memcpy(reversed + curve.size(), signature, curve.size());
		// Разборщик составленного тела сертификата
		asn1::Reader reader(tbs);
		// Разбираемый элемент тела сертификата
		asn1::element_t item;
		// Если составленное тело сертификата разобрать не удалось
		if(!reader.next(asn1::tag_t::SEQUENCE, item))
			// Выводим отказ выработки сертификата
			return false;
		// Составитель записи вырабатываемого сертификата
		asn1::writer_t writer;
		// Открываем набор записей сертификата
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки сертификата
			return false;
		// Записываем тело вырабатываемого сертификата
		if(!writer.element(asn1::cls_t::UNIVERSAL, true, static_cast <uint32_t> (asn1::tag_t::SEQUENCE), item.content))
			// Выводим отказ выработки сертификата
			return false;
		// Открываем набор записи алгоритма подписи сертификата
		if(!writer.open(asn1::tag_t::SEQUENCE))
			// Выводим отказ выработки сертификата
			return false;
		// Записываем опознаватель алгоритма подписи сертификата
		if(!writer.oid("1.2.643.7.1.1.3.2"))
			// Выводим отказ выработки сертификата
			return false;
		// Закрываем набор записи алгоритма подписи сертификата
		if(!writer.close())
			// Выводим отказ выработки сертификата
			return false;
		// Записываем подпись тела сертификата
		if(!writer.bits(view_t(reversed, curve.size() * 2)))
			// Выводим отказ выработки сертификата
			return false;
		// Закрываем набор записей сертификата
		if(!writer.close())
			// Выводим отказ выработки сертификата
			return false;
		// Получаем составленную запись сертификата
		const view_t data = writer.data();
		// Переносим составленной записи сертификата
		result.assign(data.data, data.data + data.size);
		// Выводим успешность выработки сертификата
		return true;
	}
	/**
	 * @brief Миг проверки цепочки сертификатов
	 *
	 */
	static const int64_t MOMENT = 1800000000;
};

/**
 * Проверка доверия годной цепочке сертификатов
 */
TEST(TrustTest, Chain){
	// Ключевые пары издателя и владельца сертификатов
	keys_t issuer, subject;
	// Вырабатываем ключевой пары издателя
	ASSERT_TRUE(__nts_fabricate__(issuer));
	// Вырабатываем ключевой пары владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Настройки сертификата издателя
	options_t options;
	// Устанавливаем право издавать другие сертификаты
	options.authority = true;
	// Записываем сертификат издателя цепочки
	vector <uint8_t> root;
	// Вырабатываем самоподписанного сертификата издателя
	ASSERT_TRUE(__nts_make__("anyks root", "anyks root", issuer, vector <uint8_t> (), options, root));
	// Настройки сертификата владельца
	options_t settings;
	// Устанавливаем дополнительное доменное имя владельца
	settings.alternative = "anyks.com";
	// Записываем сертификат владельца цепочки
	vector <uint8_t> leaf;
	// Вырабатываем сертификата владельца, изданного издателем
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks root", subject, issuer.secret, settings, leaf));
	// Запас доверенных сертификатов
	trust::store_t store;
	// Добавляем сертификата издателя в запас доверенных
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Проверяем число доверенных сертификатов запаса
	ASSERT_EQ(store.size(), static_cast <size_t> (1));
	// Проверяемая цепочка сертификатов
	const vector <vector <uint8_t>> chain = {leaf};
	// Проверяем доверие цепочке сертификатов
	ASSERT_EQ(trust::verify(chain, store, MOMENT), trust::error_t::NONE);
	// Проверяемая цепочка сертификатов вместе с издателем
	const vector <vector <uint8_t>> full = {leaf, root};
	// Проверяем доверие цепочке сертификатов вместе с издателем
	ASSERT_EQ(trust::verify(full, store, MOMENT), trust::error_t::NONE);
	// Проверяем сличение имени узла с именами сертификата
	ASSERT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "anyks.com"), trust::error_t::NONE);
	// Проверяем сличение имени узла без учёта регистра
	ASSERT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "ANYKS.com"), trust::error_t::NONE);
	// Проверяем отказ сличения чужого имени узла
	ASSERT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "example.com"), trust::error_t::NAME);
	// Признак того, что нехватка памяти хоть раз объявлена отказом
	bool starved = false;
	// Сличаемое имя узла, заводимое до отмеривания запаса: строка сама выделяет
	const string named = "ANYKS.com";
	/**
	 * Перебираем запасов выделений: сличение имени обязано на всяком запасе
	 * ответить либо успехом, либо отказом памяти, но не прерыванием исполнения
	 */
	for(size_t budget = 0; budget < 256; budget++){
		// Итог сличения при отмеренном запасе
		trust::error_t outcome = trust::error_t::NONE;
		{
			// Отмеряем запас выделений на время сличения
			starve::ration_t ration(budget);
			// Сличаем имени при отмеренном запасе
			outcome = trust::belongs(view_t(leaf.data(), leaf.size()), named);
		}
		// Проверяем, что сличение ответило успехом либо отказом памяти
		ASSERT_TRUE((outcome == trust::error_t::NONE) || (outcome == trust::error_t::MEMORY)) << "запас " << budget;
		// Запоминаем объявленный отказ памяти
		starved = (starved || (outcome == trust::error_t::MEMORY));
	}
	// Проверяем, что нехватка памяти объявлена отказом хоть раз
	ASSERT_TRUE(starved);
}

/**
 * Проверка отвержения цепочки без доверенного издателя
 */
TEST(TrustTest, Authority){
	// Ключевые пары издателя и владельца сертификатов
	keys_t issuer, subject;
	// Вырабатываем ключевой пары издателя
	ASSERT_TRUE(__nts_fabricate__(issuer));
	// Вырабатываем ключевой пары владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Настройки сертификата издателя
	options_t options;
	// Устанавливаем право издавать другие сертификаты
	options.authority = true;
	// Записываем сертификат издателя цепочки
	vector <uint8_t> root;
	// Вырабатываем самоподписанного сертификата издателя
	ASSERT_TRUE(__nts_make__("anyks root", "anyks root", issuer, vector <uint8_t> (), options, root));
	// Записываем сертификат владельца цепочки
	vector <uint8_t> leaf;
	// Вырабатываем сертификата владельца, изданного издателем
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks root", subject, issuer.secret, options_t (), leaf));
	// Пустой запас доверенных сертификатов
	trust::store_t store;
	// Проверяемая цепочка сертификатов
	const vector <vector <uint8_t>> chain = {leaf};
	// Проверяем отказ доверия цепочке при пустом запасе доверенных
	ASSERT_EQ(trust::verify(chain, store, MOMENT), trust::error_t::AUTHORITY);
	// Ключевая пара чужого издателя
	keys_t alien;
	// Вырабатываем ключевой пары чужого издателя
	ASSERT_TRUE(__nts_fabricate__(alien));
	// Записываем сертификат чужого издателя
	vector <uint8_t> foreign;
	// Вырабатываем самоподписанного сертификата чужого издателя
	ASSERT_TRUE(__nts_make__("alien root", "alien root", alien, vector <uint8_t> (), options, foreign));
	// Добавляем чужого сертификата в запас доверенных
	ASSERT_TRUE(store.add(view_t(foreign.data(), foreign.size())));
	// Проверяем отказ доверия цепочке чужого издателя
	ASSERT_EQ(trust::verify(chain, store, MOMENT), trust::error_t::AUTHORITY);
	// Проверяем доверие самому сертификату издателя, лежащему в запасе
	/**
	 * Доверенный корень, предъявленный листом цепочки, доверием оборачивается, но
	 * ключ его назначен одному подписыванию сертификатов: раздел 4.4.2.2 RFC 8446
	 * подписи владения таким ключом не дозволяет
	 */
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {foreign}, store, MOMENT), trust::error_t::PURPOSE);
}

/**
 * Проверка отвержения цепочки с испорченным звеном
 */
TEST(TrustTest, Reject){
	// Ключевые пары издателя и владельца сертификатов
	keys_t issuer, subject;
	// Вырабатываем ключевой пары издателя
	ASSERT_TRUE(__nts_fabricate__(issuer));
	// Вырабатываем ключевой пары владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Настройки сертификата издателя
	options_t options;
	// Устанавливаем право издавать другие сертификаты
	options.authority = true;
	// Записываем сертификат издателя цепочки
	vector <uint8_t> root;
	// Вырабатываем самоподписанного сертификата издателя
	ASSERT_TRUE(__nts_make__("anyks root", "anyks root", issuer, vector <uint8_t> (), options, root));
	// Запас доверенных сертификатов
	trust::store_t store;
	// Добавляем сертификата издателя в запас доверенных
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Настройки сертификата с истёкшим сроком действия
	options_t expired;
	// Устанавливаем начало срока действия сертификата
	expired.before = 1600000000;
	// Устанавливаем окончание срока действия сертификата
	expired.after = 1700000000;
	// Записываем сертификат с истёкшим сроком действия
	vector <uint8_t> outdated;
	// Вырабатываем сертификата с истёкшим сроком действия
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks root", subject, issuer.secret, expired, outdated));
	// Проверяем отказ доверия сертификату с истёкшим сроком действия
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {outdated}, store, MOMENT), trust::error_t::EXPIRED);
	/**
	 * Срок действия имеет две границы, и обе отвергают сертификат по отдельности:
	 * сертификат, чей срок ещё не наступил, негоден ровно так же, как истёкший
	 */
	options_t upcoming;
	// Устанавливаем начало срока действия сертификата позже проверяемого мига
	upcoming.before = 1900000000;
	// Устанавливаем окончание срока действия сертификата
	upcoming.after = 2000000000;
	// Записываем сертификат, срок действия которого ещё не наступил
	vector <uint8_t> premature;
	// Вырабатываем сертификата с ненаступившим сроком действия
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks root", subject, issuer.secret, upcoming, premature));
	// Проверяем отказ доверия сертификату с ненаступившим сроком действия
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {premature}, store, MOMENT), trust::error_t::EXPIRED);
	// Записываем сертификат, изданного не тем издателем
	vector <uint8_t> alien;
	// Вырабатываем сертификата с чужим именем издателя
	ASSERT_TRUE(__nts_make__("anyks.com", "alien root", subject, issuer.secret, options_t (), alien));
	// Проверяем отказ доверия цепочке с разошедшимся издателем
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {alien, root}, store, MOMENT), trust::error_t::ISSUER);
	// Записываем сертификат, подписанного чужим ключом
	vector <uint8_t> forged;
	// Вырабатываем сертификата, подписанного ключом владельца
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks root", subject, subject.secret, options_t (), forged));
	// Проверяем отказ доверия сертификату с несошедшейся подписью
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {forged}, store, MOMENT), trust::error_t::AUTHORITY);
	// Проверяем отказ доверия пустой цепочке сертификатов
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> (), store, MOMENT), trust::error_t::EMPTY);
	// Испорченная запись сертификата владельца
	vector <uint8_t> corrupted = root;
	// Портим запись сертификата владельца
	corrupted[corrupted.size() / 2] ^= 0xFF;
	// Проверяем отказ доверия испорченной записи сертификата
	ASSERT_NE(trust::verify(vector <vector <uint8_t>> {corrupted}, store, MOMENT), trust::error_t::NONE);
	// Проверяем отказ добавления испорченной записи в запас доверенных
	ASSERT_FALSE(store.add(view_t(corrupted.data(), 4)));
	/**
	 * Непереданная запись при заявленной длине - оплошность потребителя. Переданность
	 * и длина сверяются РАЗНЫМИ половинами условия, и всякая отвергает запись в
	 * одиночку
	 */
	ASSERT_FALSE(store.add(view_t(nullptr, root.size())));
	// Проверяем отказ добавления записи нулевой длины в запас доверенных
	ASSERT_FALSE(store.add(view_t(root.data(), 0)));
	// Записываем самоподписанный сертификат постороннего издателя
	vector <uint8_t> outsider;
	/**
	 * Запас сличается с цепочкой сперва по длине записи, и совпадение длин при
	 * расхождении содержимого доверием обернуться не вправе. Длина записи гуляет от
	 * вида подписи, оттого посторонний сертификат вырабатывается до совпадения длин
	 */
	for(size_t i = 0; (i < 32) && (outsider.size() != root.size()); i++){
		// Ключевая пара постороннего издателя, доверием не объявленного
		keys_t stranger;
		// Вырабатываем ключевой пары постороннего издателя
		ASSERT_TRUE(__nts_fabricate__(stranger));
		// Вырабатываем самоподписанного сертификата постороннего издателя
		ASSERT_TRUE(__nts_make__("anyks main", "anyks main", stranger, vector <uint8_t> (), options, outsider));
	}
	// Проверяем совпадение длин записей доверенного и постороннего издателей
	ASSERT_EQ(outsider.size(), root.size());
	// Проверяем отказ доверия самоподписанному сертификату постороннего издателя
	ASSERT_NE(trust::verify(vector <vector <uint8_t>> {outsider}, store, MOMENT), trust::error_t::NONE);
}

/**
 * Проверка доверия издателю без объявленного назначения ключа
 */
TEST(TrustTest, Unstated){
	// Ключевые пары издателя и владельца сертификатов
	keys_t issuer, subject;
	// Вырабатываем ключевой пары издателя
	ASSERT_TRUE(__nts_fabricate__(issuer));
	// Вырабатываем ключевой пары владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Настройки сертификата издателя с правом издавать сертификаты
	options_t options;
	// Объявляем принадлежность издателя удостоверяющему центру
	options.authority = true;
	// Отменяем объявление назначения открытого ключа сертификата
	options.usage = false;
	// Записываем сертификат издателя цепочки
	vector <uint8_t> root;
	// Вырабатываем самоподписанного сертификата издателя
	ASSERT_TRUE(__nts_make__("anyks root", "anyks root", issuer, vector <uint8_t> (), options, root));
	// Записываем сертификат владельца цепочки
	vector <uint8_t> leaf;
	// Вырабатываем сертификата владельца, изданного издателем
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks root", subject, issuer.secret, options_t (), leaf));
	// Запас доверенных сертификатов
	trust::store_t store;
	// Добавляем сертификата издателя в запас доверенных
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	/**
	 * Раздел 4.2.1.3 RFC 5280 кладёт назначение открытого ключа расширением
	 * необязательным: не объявив его, издатель ничего себе не запретил, и права
	 * издавать сертификаты, данного основными ограничениями, оно не отменяет
	 */
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {leaf, root}, store, MOMENT), trust::error_t::NONE);
}

/**
 * Проверка права издавать другие сертификаты
 */
TEST(TrustTest, Constraint){
	// Ключевые пары издателя и владельца сертификатов
	keys_t issuer, subject;
	// Вырабатываем ключевой пары издателя
	ASSERT_TRUE(__nts_fabricate__(issuer));
	// Вырабатываем ключевой пары владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Настройки сертификата издателя без права издавать сертификаты
	options_t options;
	// Записываем сертификат издателя цепочки
	vector <uint8_t> root;
	// Вырабатываем самоподписанного сертификата издателя
	ASSERT_TRUE(__nts_make__("anyks root", "anyks root", issuer, vector <uint8_t> (), options, root));
	// Записываем сертификат владельца цепочки
	vector <uint8_t> leaf;
	// Вырабатываем сертификата владельца, изданного издателем
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks root", subject, issuer.secret, options_t (), leaf));
	// Запас доверенных сертификатов
	trust::store_t store;
	// Добавляем сертификата издателя в запас доверенных
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	/**
	 * Сертификат без права издавать другие сертификаты издателем цепочки быть не
	 * вправе: доверие ему объявлено, а вот подписанному им - нет
	 */
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {leaf}, store, MOMENT), trust::error_t::AUTHORITY);
	// Проверяем отказ доверия цепочке с издателем без права издавать
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {leaf, root}, store, MOMENT), trust::error_t::CONSTRAINT);
	// Настройки сертификата издателя без объявленных ограничений
	options_t silent;
	// Отменяем объявление основных ограничений сертификата
	silent.constraints = false;
	// Записываем сертификат издателя без объявленных ограничений
	vector <uint8_t> quiet;
	// Вырабатываем самоподписанного сертификата издателя
	ASSERT_TRUE(__nts_make__("quiet root", "quiet root", issuer, vector <uint8_t> (), silent, quiet));
	// Записываем сертификат владельца, изданного молчаливым издателем
	vector <uint8_t> issued;
	// Вырабатываем сертификата владельца
	ASSERT_TRUE(__nts_make__("anyks.com", "quiet root", subject, issuer.secret, options_t (), issued));
	/**
	 * Отсутствие расширения умолчанием в пользу издателя не считается: раздел
	 * 4.2.1.9 RFC 5280 велит объявлять право издавать сертификаты явно
	 */
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {issued, quiet}, store, MOMENT), trust::error_t::CONSTRAINT);
}

/**
 * Проверка сличения имени узла со звёздочкой
 */
TEST(TrustTest, Wildcard){
	// Ключевая пара владельца сертификата
	keys_t subject;
	// Вырабатываем ключевой пары владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Настройки сертификата владельца
	options_t options;
	// Устанавливаем дополнительное доменное имя владельца со звёздочкой
	options.alternative = "*.anyks.com";
	// Записываем сертификат владельца
	vector <uint8_t> leaf;
	// Вырабатываем самоподписанного сертификата владельца
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks.com", subject, vector <uint8_t> (), options, leaf));
	// Получаем запись сличаемого сертификата
	const view_t certificate(leaf.data(), leaf.size());
	// Проверяем сличение имени узла со звёздочкой
	ASSERT_EQ(trust::belongs(certificate, "www.anyks.com"), trust::error_t::NONE);
	/**
	 * Звёздочка отвечает лишь одной части имени: без этого правила имя вида
	 * «*.anyks.com» отвечало бы и узлу «www.dev.anyks.com»
	 */
	ASSERT_EQ(trust::belongs(certificate, "www.dev.anyks.com"), trust::error_t::NAME);
	// Проверяем отказ сличения имени самой области с именем со звёздочкой
	ASSERT_EQ(trust::belongs(certificate, "anyks.com"), trust::error_t::NAME);
	// Проверяем отказ сличения пустого имени узла
	ASSERT_EQ(trust::belongs(certificate, ""), trust::error_t::NAME);
	// Настройки сертификата без дополнительных имён владельца
	options_t settings;
	// Записываем сертификат без дополнительных имён владельца
	vector <uint8_t> common;
	// Вырабатываем самоподписанного сертификата владельца
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks.com", subject, vector <uint8_t> (), settings, common));
	/**
	 * Общее имя владельца берётся лишь тогда, когда дополнительных имён нет вовсе:
	 * раздел 6.4.4 RFC 6125
	 */
	ASSERT_EQ(trust::belongs(view_t(common.data(), common.size()), "anyks.com"), trust::error_t::NONE);
	// Проверяем отказ сличения чужого имени узла с общим именем владельца
	ASSERT_EQ(trust::belongs(view_t(common.data(), common.size()), "example.com"), trust::error_t::NAME);
	// Записываем сертификат с пустым общим именем владельца
	vector <uint8_t> nameless;
	// Вырабатываем сертификата с пустым общим именем владельца
	ASSERT_TRUE(__nts_make__("", "anyks.com", subject, vector <uint8_t> (), settings, nameless));
	/**
	 * Пустое имя сертификата не отвечает никакому имени узла: имя сертификата и имя
	 * узла сверяются РАЗНЫМИ половинами условия, и всякая отвергает сличение в
	 * одиночку
	 */
	ASSERT_EQ(trust::belongs(view_t(nameless.data(), nameless.size()), "anyks.com"), trust::error_t::NAME);
}

/**
 * Решение 7 на пути сличения ИМЕНИ УЗЛА (не только ограничений): belongs() снимает хвостовую
 * точку у запрошенного имени и у имени владельца перед сличением - «www.anyks.com.» (законная
 * форма FQDN) отвечает сертификату «www.anyks.com». Имя из одной точки либо с двумя точками на
 * конце негодно. Прежде приём держался лишь кодом (пин решения 7 был на стороне ограничений,
 * TrustTest.TrailingDotExcluded); независимая сверка names (сессия приёмки) вскрыла расхождение с
 * openssl, который завершающую точку отвергает - расхождение политик законное и намеренное.
 * Мутация (снять rooted(requested) в belongs) роняет первый EXPECT.
 */
TEST(TrustTest, TrailingDotHost){
	// Объявляем ключ владельца
	keys_t subject;
	// Проверяем выработку ключа владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Объявляем настройки издания
	options_t options;
	// Записываем дополнительное имя владельца
	options.alternative = "www.anyks.com";
	// Объявляем буфер листа
	vector <uint8_t> leaf;
	// Проверяем издание листа с дополнительным именем
	ASSERT_TRUE(__nts_make__("www.anyks.com", "www.anyks.com", subject, vector <uint8_t> (), options, leaf));
	// Объявляем вид сертификата
	const view_t certificate(leaf.data(), leaf.size());
	// Контроль: имя без точки отвечает
	EXPECT_EQ(trust::belongs(certificate, "www.anyks.com"), trust::error_t::NONE);
	// Решение 7: имя с одной хвостовой точкой отвечает (точка снимается перед сличением)
	EXPECT_EQ(trust::belongs(certificate, "www.anyks.com."), trust::error_t::NONE);
	// Имя из одной точки негодно
	EXPECT_EQ(trust::belongs(certificate, "."), trust::error_t::NAME);
	// Две точки на конце негодны
	EXPECT_EQ(trust::belongs(certificate, "www.anyks.com.."), trust::error_t::NAME);
}

/**
 * Проверка предела числа звеньев цепочки сертификатов
 */
TEST(TrustTest, Deepness){
	// Ключевые пары корня, промежуточного звена и владельца цепочки
	keys_t root, middle, subject;
	// Вырабатываем ключевой пары корня цепочки
	ASSERT_TRUE(__nts_fabricate__(root));
	// Вырабатываем ключевой пары промежуточного звена
	ASSERT_TRUE(__nts_fabricate__(middle));
	// Вырабатываем ключевой пары владельца цепочки
	ASSERT_TRUE(__nts_fabricate__(subject));
	/**
	 * Раздел 4.2.1.9 RFC 5280: предел числа звеньев считает промежуточные звенья под
	 * сертификатом, и ноль его значит, что издавать корень вправе один лишь
	 * сертификат владельца, но никак не другой удостоверяющий центр
	 */
	options_t strict;
	// Наделяем корень правом издавать другие сертификаты
	strict.authority = true;
	// Объявляем пределом числа звеньев цепочки ноль
	strict.depth = 0;
	// Записываем сертификат корня цепочки
	vector <uint8_t> anchor;
	// Вырабатываем самоподписанного сертификата корня цепочки
	ASSERT_TRUE(__nts_make__("strict root", "strict root", root, vector <uint8_t> (), strict, anchor));
	// Настройки промежуточного звена цепочки
	options_t authorized;
	// Наделяем промежуточное звено правом издавать другие сертификаты
	authorized.authority = true;
	// Записываем сертификат промежуточного звена цепочки
	vector <uint8_t> intermediate;
	// Вырабатываем сертификата промежуточного звена, изданного корнем
	ASSERT_TRUE(__nts_make__("strict middle", "strict root", middle, root.secret, authorized, intermediate));
	// Записываем сертификат владельца цепочки
	vector <uint8_t> leaf;
	// Вырабатываем сертификата владельца, изданного промежуточным звеном
	ASSERT_TRUE(__nts_make__("anyks.com", "strict middle", subject, middle.secret, options_t (), leaf));
	// Запас доверенных сертификатов
	trust::store_t store;
	// Добавляем сертификата корня в запас доверенных
	ASSERT_TRUE(store.add(view_t(anchor.data(), anchor.size())));
	// Проверяем отказ доверия цепочке, вышедшей за предел числа звеньев
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {leaf, intermediate, anchor}, store, MOMENT), trust::error_t::CONSTRAINT);
	// Записываем сертификат владельца, изданного корнем напрямую
	vector <uint8_t> direct;
	// Вырабатываем сертификата владельца, изданного корнем
	ASSERT_TRUE(__nts_make__("anyks.com", "strict root", subject, root.secret, options_t (), direct));
	// Проверяем доверие цепочке, в предел числа звеньев уложившейся
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {direct, anchor}, store, MOMENT), trust::error_t::NONE);
	// Настройки корня цепочки, дозволяющего одно промежуточное звено
	options_t lenient;
	// Наделяем корень правом издавать другие сертификаты
	lenient.authority = true;
	// Объявляем пределом числа звеньев цепочки единицу
	lenient.depth = 1;
	// Записываем сертификат корня, дозволяющего промежуточное звено
	vector <uint8_t> spacious;
	// Вырабатываем самоподписанного сертификата корня цепочки
	ASSERT_TRUE(__nts_make__("lenient root", "lenient root", root, vector <uint8_t> (), lenient, spacious));
	// Записываем сертификат промежуточного звена под просторным корнем
	vector <uint8_t> linked;
	// Вырабатываем сертификата промежуточного звена
	ASSERT_TRUE(__nts_make__("lenient middle", "lenient root", middle, root.secret, authorized, linked));
	// Записываем сертификат владельца под просторным корнем
	vector <uint8_t> issued;
	// Вырабатываем сертификата владельца
	ASSERT_TRUE(__nts_make__("anyks.com", "lenient middle", subject, middle.secret, options_t (), issued));
	// Добавляем просторного корня в запас доверенных
	ASSERT_TRUE(store.add(view_t(spacious.data(), spacious.size())));
	// Проверяем доверие цепочке, в дозволенное промежуточное звено уложившейся
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {issued, linked, spacious}, store, MOMENT), trust::error_t::NONE);
}

/**
 * @brief Проверка сверки звеньев цепочки сертификатов между собою
 *
 * @note Цепочка длиною в одно звено сверки звеньев не задевает вовсе: проверки её
 *       стерегли лишь связь сертификата с запасом доверенных, а сама цепочка
 *       оставалась непроверенной
 *
 */
TEST(TrustTest, Interlinked){
	// Ключевые пары корня, промежуточного звена, владельца и постороннего
	keys_t root, middle, subject, stranger;
	// Вырабатываем ключевой пары корня цепочки
	ASSERT_TRUE(__nts_fabricate__(root));
	// Вырабатываем ключевой пары промежуточного звена
	ASSERT_TRUE(__nts_fabricate__(middle));
	// Вырабатываем ключевой пары владельца цепочки
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Вырабатываем ключевой пары постороннего издателя
	ASSERT_TRUE(__nts_fabricate__(stranger));
	// Настройки сертификата, наделённого правом издавать другие сертификаты
	options_t authorized;
	// Наделяем сертификат правом издавать другие сертификаты
	authorized.authority = true;
	// Записываем сертификат корня цепочки
	vector <uint8_t> anchor;
	// Вырабатываем самоподписанного сертификата корня цепочки
	ASSERT_TRUE(__nts_make__("chain root", "chain root", root, vector <uint8_t> (), authorized, anchor));
	// Записываем сертификат промежуточного звена цепочки
	vector <uint8_t> intermediate;
	// Вырабатываем сертификата промежуточного звена, изданного корнем
	ASSERT_TRUE(__nts_make__("chain middle", "chain root", middle, root.secret, authorized, intermediate));
	// Записываем сертификат владельца цепочки
	vector <uint8_t> leaf;
	// Вырабатываем сертификата владельца, изданного промежуточным звеном
	ASSERT_TRUE(__nts_make__("anyks.com", "chain middle", subject, middle.secret, options_t (), leaf));
	// Запас доверенных сертификатов
	trust::store_t store;
	// Добавляем сертификата корня в запас доверенных
	ASSERT_TRUE(store.add(view_t(anchor.data(), anchor.size())));
	// Проверяем доверие цепочке из трёх звеньев
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {leaf, intermediate, anchor}, store, MOMENT), trust::error_t::NONE);
	/**
	 * Подпись всякого звена сверяется ключом звена над ним: промежуточное звено,
	 * подписанное посторонним ключом, доверием обернуться не вправе, хотя бы имя
	 * издателя у него и сходилось с именем корня
	 */
	vector <uint8_t> forged;
	// Вырабатываем промежуточного звена, подписанного посторонним ключом
	ASSERT_TRUE(__nts_make__("chain middle", "chain root", middle, stranger.secret, authorized, forged));
	// Проверяем отказ доверия цепочке с несошедшейся подписью промежуточного звена
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {leaf, forged, anchor}, store, MOMENT), trust::error_t::SIGNATURE);
	/**
	 * Имя издателя всякого звена сверяется с именем владельца звена над ним: разрыв
	 * имён посреди цепочки означает цепочку, звеньями не связанную
	 */
	vector <uint8_t> renamed;
	// Вырабатываем промежуточного звена с чужим именем владельца
	ASSERT_TRUE(__nts_make__("other middle", "chain root", middle, root.secret, authorized, renamed));
	// Проверяем отказ доверия цепочке с разошедшимися именами звеньев
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {leaf, renamed, anchor}, store, MOMENT), trust::error_t::ISSUER);
	/**
	 * Раздел 4.2.1.3 RFC 5280 велит издателю нести право подписывать другие
	 * сертификаты. Право это объявляется назначением ключа, отдельным расширением
	 * от основных ограничений, и одних лишь ограничений издателю мало
	 */
	options_t unsigning;
	// Наделяем сертификат правом издавать другие сертификаты
	unsigning.authority = true;
	// Снимаем с сертификата право подписывать другие сертификаты
	unsigning.signing = false;
	// Ключевая пара корня, не вправе подписывать другие сертификаты
	keys_t barren;
	// Вырабатываем ключевой пары корня без права подписи
	ASSERT_TRUE(__nts_fabricate__(barren));
	// Записываем сертификат корня, не вправе подписывать другие сертификаты
	vector <uint8_t> unsigned_;
	// Вырабатываем корня без права подписывать другие сертификаты
	ASSERT_TRUE(__nts_make__("barren root", "barren root", barren, vector <uint8_t> (), unsigning, unsigned_));
	// Записываем сертификат владельца, изданного корнем без права подписи
	vector <uint8_t> issued;
	// Вырабатываем сертификата владельца, изданного таким корнем
	ASSERT_TRUE(__nts_make__("anyks.com", "barren root", subject, barren.secret, options_t (), issued));
	// Запас доверенных сертификатов, несущий корень без права подписи
	trust::store_t barrens;
	// Добавляем корня без права подписи в запас доверенных
	ASSERT_TRUE(barrens.add(view_t(unsigned_.data(), unsigned_.size())));
	/**
	 * Отказ приходит отсутствием издателя в запасе, а не нарушением ограничений:
	 * сертификат без права подписывать другие в издатели не берётся вовсе, и
	 * запас доверенных отвечает так, будто издателя в нём нет
	 */
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {issued}, barrens, MOMENT), trust::error_t::AUTHORITY);
	/**
	 * Длина цепочки ограничена сверху: цепочка длиннее дозволенной отвергается до
	 * всякого её разбора, ибо разбор такой цепочки - это уже работа впустую
	 */
	vector <vector <uint8_t>> lengthy;
	/**
	 * Составляем набор цепочки длиннее дозволенной
	 */
	for(size_t i = 0; i <= trust::TRUST_DEPTH; i++)
		// Добавляем в цепочку очередное её звено
		lengthy.push_back(leaf);
	// Проверяем отказ доверия цепочке длиннее дозволенной
	ASSERT_EQ(trust::verify(lengthy, store, MOMENT), trust::error_t::DEPTH);
}

/**
 * @brief Проверка сличения имени узла с именами сертификата
 *
 */
TEST(TrustTest, Belonging){
	// Ключевые пары издателя и владельца сертификатов
	keys_t issuer, subject;
	// Вырабатываем ключевой пары издателя
	ASSERT_TRUE(__nts_fabricate__(issuer));
	// Вырабатываем ключевой пары владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Записываем сертификат, разобрать которую нельзя вовсе
	const vector <uint8_t> garbage(64, 0x41);
	// Проверяем отказ сличения имени узла с неразбираемой записью
	EXPECT_EQ(trust::belongs(view_t(garbage.data(), garbage.size()), "anyks.com"), trust::error_t::PARSE);
	/**
	 * Тело расширения дополнительных имён несёт запись ASN.1 внутри строки байтов, и
	 * запись эта приходит извне: разбор её отказать вправе
	 */
	options_t spoiled;
	// Портим тело объявляемых расширений сертификата
	spoiled.spoiled = SPOIL_ALTERNATIVES;
	// Устанавливаем дополнительное доменное имя владельца сертификата
	spoiled.alternative = "anyks.com";
	// Записываем сертификат с порченым телом расширений
	vector <uint8_t> broken;
	// Вырабатываем сертификата с порченым телом расширений
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks root", subject, issuer.secret, spoiled, broken));
	// Проверяем отказ сличения имени узла при порченом расширении имён
	EXPECT_EQ(trust::belongs(view_t(broken.data(), broken.size()), "anyks.com"), trust::error_t::PARSE);
	/**
	 * Звёздочка отвечает лишь одной части имени узла: имя, из одной части и
	 * состоящее, ей не отвечает вовсе, иначе имя вида «*.com» отвечало бы всякому
	 * узлу верхней области имён
	 */
	options_t wildcard;
	// Устанавливаем дополнительное имя владельца со звёздочкой
	wildcard.alternative = "*.anyks.com";
	// Записываем сертификат с именем владельца со звёздочкой
	vector <uint8_t> covered;
	// Вырабатываем сертификата с именем владельца со звёздочкой
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks root", subject, issuer.secret, wildcard, covered));
	// Проверяем схождение имени узла из двух частей с именем со звёздочкой
	EXPECT_EQ(trust::belongs(view_t(covered.data(), covered.size()), "www.anyks.com"), trust::error_t::NONE);
	// Проверяем несовпадение имени узла из одной части с именем со звёздочкой
	EXPECT_EQ(trust::belongs(view_t(covered.data(), covered.size()), "localhost"), trust::error_t::NAME);
	// Проверяем отказ сличения непереданного имени узла
	EXPECT_EQ(trust::belongs(view_t(covered.data(), covered.size()), ""), trust::error_t::NAME);
	/**
	 * Сертификат, не объявивший ни дополнительных имён, ни общего имени владельца,
	 * ни одному имени узла не отвечает: сличать нечего
	 */
	options_t nameless;
	// Отказываемся от записи имени владельца сертификата вовсе
	nameless.unnamed = true;
	// Записываем сертификат без имени владельца вовсе
	vector <uint8_t> anonymous;
	// Вырабатываем сертификата без имени владельца
	ASSERT_TRUE(__nts_make__("", "anyks root", subject, issuer.secret, nameless, anonymous));
	// Проверяем отказ сличения имени узла с сертификатом без имён владельца
	EXPECT_EQ(trust::belongs(view_t(anonymous.data(), anonymous.size()), "anyks.com"), trust::error_t::NAME);
	/**
	 * Запас доверенных выдаёт записи по номеру, и номер за его пределами отвечает
	 * пустою записью, а не выходом за поданную область байтов
	 */
	trust::store_t store;
	// Проверяем пустоту записи, запрошенной у пустого запаса доверенных
	EXPECT_EQ(store.get(0).data, nullptr);
	// Настройки сертификата издателя цепочки
	options_t authorized;
	// Наделяем сертификат правом издавать другие сертификаты
	authorized.authority = true;
	// Записываем самоподписанный сертификат издателя
	vector <uint8_t> root;
	// Вырабатываем самоподписанного сертификата издателя
	ASSERT_TRUE(__nts_make__("anyks root", "anyks root", issuer, vector <uint8_t> (), authorized, root));
	// Добавляем сертификата издателя в запас доверенных
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Проверяем выдачу записи первого сертификата запаса доверенных
	EXPECT_EQ(store.get(0).size, root.size());
	// Проверяем пустоту записи, запрошенной за пределами запаса доверенных
	EXPECT_EQ(store.get(1).data, nullptr);
	/**
	 * Всякое звено цепочки разбирается до сверки: звено, разобрать которое нельзя,
	 * отвергает цепочку целиком
	 */
	vector <uint8_t> leaf;
	// Вырабатываем сертификата владельца, изданного издателем
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks root", subject, issuer.secret, options_t (), leaf));
	// Проверяем отказ доверия цепочке с неразбираемым звеном
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {leaf, garbage}, store, MOMENT), trust::error_t::PARSE);
	/**
	 * Тело основных ограничений издателя разбирается наравне со всем прочим: порча
	 * его лишает издателя права издавать другие сертификаты
	 */
	options_t damaged;
	// Наделяем сертификат правом издавать другие сертификаты
	damaged.authority = true;
	// Портим тело объявляемых расширений сертификата
	damaged.spoiled = SPOIL_CONSTRAINTS;
	// Ключевая пара издателя с порченым телом расширений
	keys_t spoiler;
	// Вырабатываем ключевой пары издателя с порченым телом расширений
	ASSERT_TRUE(__nts_fabricate__(spoiler));
	// Записываем самоподписанный сертификат издателя с порченым телом расширений
	vector <uint8_t> ruined;
	// Вырабатываем издателя с порченым телом расширений
	ASSERT_TRUE(__nts_make__("ruined root", "ruined root", spoiler, vector <uint8_t> (), damaged, ruined));
	// Запас доверенных, несущий издателя с порченым телом расширений
	trust::store_t ruins;
	// Добавляем издателя с порченым телом расширений в запас
	ASSERT_TRUE(ruins.add(view_t(ruined.data(), ruined.size())));
	// Записываем сертификат владельца, изданного издателем с порченым телом расширений
	vector <uint8_t> issued;
	// Вырабатываем сертификата владельца, изданного таким издателем
	ASSERT_TRUE(__nts_make__("anyks.com", "ruined root", subject, spoiler.secret, options_t (), issued));
	// Проверяем отказ доверия сертификату, изданному издателем с порченым расширением
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {issued}, ruins, MOMENT), trust::error_t::AUTHORITY);
	/**
	 * Назначение открытого ключа объявляется расширением, отдельным от основных
	 * ограничений: порча тела его задевает свой заслон, а не заслон ограничений,
	 * и порчею обоих разом он не задевается вовсе
	 */
	options_t misused;
	// Наделяем сертификат правом издавать другие сертификаты
	misused.authority = true;
	// Портим тело назначения открытого ключа сертификата
	misused.spoiled = SPOIL_USAGE;
	// Ключевая пара издателя с порченым назначением ключа
	keys_t misuser;
	// Вырабатываем ключевой пары издателя с порченым назначением ключа
	ASSERT_TRUE(__nts_fabricate__(misuser));
	// Записываем самоподписанный издатель с порченым назначением ключа
	vector <uint8_t> misuse;
	// Вырабатываем издателя с порченым назначением ключа
	ASSERT_TRUE(__nts_make__("misused root", "misused root", misuser, vector <uint8_t> (), misused, misuse));
	// Запас доверенных, несущий издателя с порченым назначением ключа
	trust::store_t misuses;
	// Добавляем издателя с порченым назначением ключа в запас
	ASSERT_TRUE(misuses.add(view_t(misuse.data(), misuse.size())));
	// Записываем сертификат владельца, изданного таким издателем
	vector <uint8_t> granted;
	// Вырабатываем сертификата владельца, изданного таким издателем
	ASSERT_TRUE(__nts_make__("anyks.com", "misused root", subject, misuser.secret, options_t (), granted));
	// Проверяем отказ доверия сертификату, изданному издателем с порченым назначением
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {granted}, misuses, MOMENT), trust::error_t::AUTHORITY);
}

/**
 * Проверка отказа на неизвестное расширение, объявленное критичным
 */
TEST(TrustTest, Critical){
	// Объявляем ключи корня и владельца
	keys_t root, subject;
	// Проверяем выработку ключа корня
	ASSERT_TRUE(__nts_fabricate__(root));
	// Проверяем выработку ключа владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Объявляем настройки издания корня
	options_t authorized;
	// Устанавливаем признак издателя сертификатов
	authorized.authority = true;
	// Объявляем буфер якоря
	vector <uint8_t> anchor;
	// Проверяем издание корня с признаком издателя
	ASSERT_TRUE(__nts_make__("crit root", "crit root", root, vector <uint8_t> (), authorized, anchor));
	// Объявляем запас доверенных сертификатов
	trust::store_t store;
	// Проверяем добавление якоря в запас
	ASSERT_TRUE(store.add(view_t(anchor.data(), anchor.size())));
	// Объявляем настройки листа
	options_t marked;
	// Помечаем неизвестное расширение критичным
	marked.critical = true;
	// Объявляем буфер листа
	vector <uint8_t> leaf;
	// Проверяем издание листа с критичным расширением
	ASSERT_TRUE(__nts_make__("anyks.com", "crit root", subject, root.secret, marked, leaf));
	/**
	 * Раздел 4.2 RFC 5280: сертификат с неизвестным критичным расширением
	 * отвергается, ибо его требование исполнить нечем
	 */
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {leaf, anchor}, store, MOMENT), trust::error_t::CRITICAL);
	// Объявляем настройки допустимого листа
	options_t plain;
	// Устанавливаем неизвестное расширение без признака критичности
	plain.unknown = true;
	// Объявляем буфер допустимого листа
	vector <uint8_t> tolerable;
	// Проверяем издание листа с некритичным расширением
	ASSERT_TRUE(__nts_make__("anyks.com", "crit root", subject, root.secret, plain, tolerable));
	// Неизвестное расширение без признака критичности пропускается
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {tolerable, anchor}, store, MOMENT), trust::error_t::NONE);
	// Якорь с неизвестным критичным расширением якорем служить не может
	options_t spoiled;
	// Устанавливаем признак издателя порченому якорю
	spoiled.authority = true;
	// Помечаем расширение якоря критичным
	spoiled.critical = true;
	// Объявляем буфер порченого якоря
	vector <uint8_t> tainted;
	// Проверяем издание якоря с критичным расширением
	ASSERT_TRUE(__nts_make__("taint root", "taint root", root, vector <uint8_t> (), spoiled, tainted));
	// Объявляем запас с порченым якорем
	trust::store_t weak;
	// Проверяем добавление порченого якоря в запас
	ASSERT_TRUE(weak.add(view_t(tainted.data(), tainted.size())));
	// Объявляем буфер листа под порченым якорем
	vector <uint8_t> child;
	// Проверяем издание листа под порченым якорем
	ASSERT_TRUE(__nts_make__("anyks.com", "taint root", subject, root.secret, options_t (), child));
	// Проверяем отказ доверия листу под порченым якорем
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {child}, weak, MOMENT), trust::error_t::AUTHORITY);
}

/**
 * Проверка назначения ключа листа цепочки
 */
TEST(TrustTest, Purpose){
	// Объявляем ключи корня и владельца
	keys_t root, subject;
	// Проверяем выработку ключа корня
	ASSERT_TRUE(__nts_fabricate__(root));
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Объявляем настройки издания корня
	options_t authorized;
	// Устанавливаем признак издателя сертификатов
	authorized.authority = true;
	// Объявляем буфер якоря
	vector <uint8_t> anchor;
	// Проверяем издание корня с признаком издателя
	ASSERT_TRUE(__nts_make__("use root", "use root", root, vector <uint8_t> (), authorized, anchor));
	// Объявляем запас доверенных сертификатов
	trust::store_t store;
	// Проверяем добавление якоря в запас
	ASSERT_TRUE(store.add(view_t(anchor.data(), anchor.size())));
	// Объявляем настройки листа
	options_t agreeing;
	// Назначаем ключ листа одному согласованию ключей
	agreeing.agreement = true;
	// Объявляем буфер листа
	vector <uint8_t> leaf;
	// Проверяем издание листа с назначением согласования
	ASSERT_TRUE(__nts_make__("anyks.com", "use root", subject, root.secret, agreeing, leaf));
	/**
	 * Раздел 4.4.2.2 RFC 8446: ключ листа, назначенный одному согласованию ключей,
	 * подпись владения ставить не вправе
	 */
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {leaf, anchor}, store, MOMENT), trust::error_t::PURPOSE);
	// Объявляем буфер листа с подписью владения
	vector <uint8_t> signing;
	// Проверяем издание листа без ограничения назначения
	ASSERT_TRUE(__nts_make__("anyks.com", "use root", subject, root.secret, options_t (), signing));
	// Проверяем доверие листу с назначением подписи владения
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> {signing, anchor}, store, MOMENT), trust::error_t::NONE);
}

/**
 * Проверка сличения имени узла, записанного адресом сети
 */
TEST(TrustTest, Addressed){
	// Объявляем ключ владельца
	keys_t subject;
	// Проверяем выработку ключа владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Объявляем настройки имени адресом сети
	options_t addressed;
	// Записываем общее имя адресом сети
	addressed.alternative = "10.0.0.1";
	// Записываем адрес сети в двоичном виде
	addressed.address = {0x0A, 0x00, 0x00, 0x02};
	// Объявляем буфер листа
	vector <uint8_t> leaf;
	// Проверяем издание листа с адресом сети
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks.com", subject, vector <uint8_t> (), addressed, leaf));
	/**
	 * Раздел 6.4 RFC 6125: адрес сети сличается лишь с адресами сети в двоичном
	 * виде; доменное имя, записанное цифрами адреса, ему не отвечает
	 */
	ASSERT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "10.0.0.2"), trust::error_t::NONE);
	ASSERT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "10.0.0.1"), trust::error_t::NAME);
	ASSERT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "10.0.0.3"), trust::error_t::NAME);
	// Объявляем настройки широкого имени
	options_t wide;
	// Записываем общее имя владельца
	wide.alternative = "anyks.com";
	// Записываем адрес сети IPv6 в двоичном виде
	wide.address = {0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
	// Объявляем буфер листа с адресом сети IPv6
	vector <uint8_t> six;
	// Проверяем издание листа с адресом сети IPv6
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks.com", subject, vector <uint8_t> (), wide, six));
	// Проверяем ответ адресу сети в сжатой записи
	ASSERT_EQ(trust::belongs(view_t(six.data(), six.size()), "2001:db8::1"), trust::error_t::NONE);
	// Проверяем ответ адресу сети в развёрнутой записи
	ASSERT_EQ(trust::belongs(view_t(six.data(), six.size()), "2001:0DB8:0:0:0:0:0:1"), trust::error_t::NONE);
	// Проверяем отказ чужому адресу сети
	ASSERT_EQ(trust::belongs(view_t(six.data(), six.size()), "2001:db8::2"), trust::error_t::NAME);
	// Проверяем ответ общего имени владельца
	ASSERT_EQ(trust::belongs(view_t(six.data(), six.size()), "anyks.com"), trust::error_t::NONE);
	// Адрес сети общему имени владельца не отвечает
	options_t bare;
	// Объявляем буфер листа с общим именем адресом
	vector <uint8_t> named;
	// Проверяем издание листа с общим именем адресом
	ASSERT_TRUE(__nts_make__("10.0.0.2", "10.0.0.2", subject, vector <uint8_t> (), bare, named));
	// Проверяем отказ адресу сети общего имени владельца
	ASSERT_EQ(trust::belongs(view_t(named.data(), named.size()), "10.0.0.2"), trust::error_t::NAME);
}
/**
 * @brief Функция чтения сертификатов из файла набора образцов
 *
 * @param name   имя файла набора образцов
 * @param result перечень записей сертификатов файла в порядке следования
 * @return       признак успешности чтения сертификатов
 *
 */
static bool corpus(const char * name, vector <vector <uint8_t>> & result) {
	// Путь к файлу набора образцов
	const string path = string(NTS_CORPUS) + "/" + name;
	// Открываем файл набора образцов
	ifstream file(path, ios::binary);
	// Если файл открыть не удалось
	if(!file.is_open())
		// Выводим отказ чтения сертификатов
		return false;
	// Считываем содержимое файла целиком
	const string text((istreambuf_iterator <char> (file)), istreambuf_iterator <char> ());
	// Выводим итог извлечения сертификатов из текста
	return (pem::certificates(text, result) == pem::error_t::NONE);
}
/**
 * @brief Функция чтения списка отзыва из файла набора образцов
 *
 * @param name   имя файла набора образцов
 * @param result тело записи списка отзыва в кодировке DER
 * @return       признак успешности чтения списка отзыва
 *
 */
static bool listing(const char * name, vector <uint8_t> & result) {
	// Путь к файлу набора образцов
	const string path = string(NTS_CORPUS) + "/" + name;
	// Открываем файл набора образцов
	ifstream file(path, ios::binary);
	// Если файл открыть не удалось
	if(!file.is_open())
		// Выводим отказ чтения списка отзыва
		return false;
	// Считываем содержимое файла целиком
	const string text((istreambuf_iterator <char> (file)), istreambuf_iterator <char> ());
	// Разобранные записи текста
	vector <pem::block_t> blocks;
	// Если записи разобрать не удалось либо их нет
	if((pem::decode(text, blocks) != pem::error_t::NONE) || blocks.empty())
		// Выводим отказ чтения списка отзыва
		return false;
	// Переносим тело первой записи как запись списка отзыва
	result = blocks.front().data;
	// Выводим успешность чтения списка отзыва
	return true;
}
/**
 * Проверка доверия цепочке ML-DSA набора образцов: подписи звеньев и корня по
 * FIPS 204, разбор сертификатов RFC 9881 без параметров у открытых ключей
 */
TEST(TrustTest, Mldsa){
	// Записываем цепочку ML-DSA набора образцов: лист, промежуточный издатель, корень
	vector <vector <uint8_t>> chain;
	// Читаем цепочки набора образцов
	ASSERT_TRUE(corpus("chain-mldsa.pem", chain));
	// Проверяем, что цепочка состоит из трёх звеньев
	ASSERT_EQ(chain.size(), static_cast <size_t> (3));
	// Получаем записи звеньев цепочки
	const vector <uint8_t> & leaf = chain[0], & mid = chain[1], & root = chain[2];
	// Запас доверенных сертификатов
	trust::store_t store;
	// Проверяем отказ доверия при пустом запасе
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid}), store, MOMENT), trust::error_t::AUTHORITY);
	// Добавляем корня в запас доверенных
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Проверяем доверие цепочке из листа и промежуточного издателя
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid}), store, MOMENT), trust::error_t::NONE);
	// Проверяем доверие цепочке вместе с корнем
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid, root}), store, MOMENT), trust::error_t::NONE);
	// Проверяем отказ доверия листу без промежуточного издателя: издателя листа в запасе нет
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf}), store, MOMENT), trust::error_t::AUTHORITY);
	// Проверяем отказ доверия цепочке с пропущенным звеном
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, root}), store, MOMENT), trust::error_t::ISSUER);
	// Проверяем отказ доверия цепочке до начала срока действия листа
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid}), store, 1000000000), trust::error_t::EXPIRED);
	// Проверяем отказ доверия цепочке после окончания срока действия листа
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid}), store, 2200000000), trust::error_t::EXPIRED);
	// Проверяем сличение имени узла с именами листа
	ASSERT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "test.anyks.com"), trust::error_t::NONE);
	// Проверяем сличение имени узла без учёта регистра
	ASSERT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "TEST.anyks.com"), trust::error_t::NONE);
	// Проверяем отказ сличения чужого имени узла
	ASSERT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "anyks.com"), trust::error_t::NAME);
	// Копия записи листа
	vector <uint8_t> spoiled = leaf;
	// Портим последний байт записи листа: он принадлежит подписи
	spoiled[spoiled.size() - 1] = static_cast <uint8_t> (spoiled[spoiled.size() - 1] ^ 0x01);
	// Проверяем отказ доверия цепочке с испорченной подписью листа
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({spoiled, mid}), store, MOMENT), trust::error_t::SIGNATURE);
	/**
	 * Цепочка, поставленная с ног на голову: назначение ключа листа проверяется прежде
	 * сличения издателей, а ключ промежуточного издателя назначен одному подписыванию
	 * сертификатов и списков отзыва - подпись владения он ставить не вправе
	 */
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({mid, leaf}), store, MOMENT), trust::error_t::PURPOSE);
}

/**
 * Проверка доверия цепочке SLH-DSA набора образцов: подписи звеньев и корня по
 * FIPS 205, разбор сертификатов RFC 9909 без параметров у открытых ключей
 */
TEST(TrustTest, Slhdsa){
	// Записываем цепочку SLH-DSA набора образцов: лист, промежуточный издатель, корень
	vector <vector <uint8_t>> chain;
	// Читаем цепочки набора образцов
	ASSERT_TRUE(corpus("chain-slhdsa.pem", chain));
	// Проверяем, что цепочка состоит из трёх звеньев
	ASSERT_EQ(chain.size(), static_cast <size_t> (3));
	// Получаем записи звеньев цепочки
	const vector <uint8_t> & leaf = chain[0], & mid = chain[1], & root = chain[2];
	// Запас доверенных сертификатов
	trust::store_t store;
	// Проверяем отказ доверия при пустом запасе
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid}), store, MOMENT), trust::error_t::AUTHORITY);
	// Добавляем корня в запас доверенных
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Проверяем доверие цепочке из листа и промежуточного издателя
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid}), store, MOMENT), trust::error_t::NONE);
	// Проверяем доверие цепочке вместе с корнем
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid, root}), store, MOMENT), trust::error_t::NONE);
	// Проверяем отказ доверия цепочке с пропущенным звеном
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, root}), store, MOMENT), trust::error_t::ISSUER);
	// Проверяем отказ доверия цепочке до начала срока действия листа
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid}), store, 1000000000), trust::error_t::EXPIRED);
	// Проверяем отказ доверия цепочке после окончания срока действия листа
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid}), store, 2200000000), trust::error_t::EXPIRED);
	// Проверяем сличение имени узла с именами листа
	ASSERT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "test.anyks.com"), trust::error_t::NONE);
	// Копия записи листа
	vector <uint8_t> spoiled = leaf;
	// Портим последний байт записи листа: он принадлежит подписи
	spoiled[spoiled.size() - 1] = static_cast <uint8_t> (spoiled[spoiled.size() - 1] ^ 0x01);
	// Проверяем отказ доверия цепочке с испорченной подписью листа
	ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({spoiled, mid}), store, MOMENT), trust::error_t::SIGNATURE);
}

/**
 * Проверка доверия классическим цепочкам набора образцов
 */
TEST(TrustTest, Classic){
	// Имена файлов цепочек набора образцов
	static const char * CHAINS[2] = {"chain-rsa.pem", "chain-ec.pem"};
	// Записи цепочек набора образцов: лист, промежуточный издатель, корень
	vector <vector <uint8_t>> chains[2];
	/**
	 * Перебираем цепочек набора образцов
	 */
	for(size_t i = 0; i < 2; i++){
		// Читаем цепочки набора образцов
		ASSERT_TRUE(corpus(CHAINS[i], chains[i])) << CHAINS[i];
		// Проверяем, что цепочка состоит из трёх звеньев
		ASSERT_EQ(chains[i].size(), static_cast <size_t> (3)) << CHAINS[i];
	}
	/**
	 * Перебираем цепочек набора образцов
	 */
	for(size_t i = 0; i < 2; i++){
		// Получаем записи звеньев цепочки
		const vector <uint8_t> & leaf = chains[i][0], & mid = chains[i][1], & root = chains[i][2];
		// Запас доверенных сертификатов
		trust::store_t store;
		// Проверяем отказ доверия при пустом запасе
		ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid}), store, MOMENT), trust::error_t::AUTHORITY) << CHAINS[i];
		// Добавляем корня в запас доверенных
		ASSERT_TRUE(store.add(view_t(root.data(), root.size()))) << CHAINS[i];
		// Проверяем доверие цепочке из листа и промежуточного издателя
		ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid}), store, MOMENT), trust::error_t::NONE) << CHAINS[i];
		// Проверяем доверие цепочке вместе с корнем
		ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid, root}), store, MOMENT), trust::error_t::NONE) << CHAINS[i];
		// Проверяем отказ доверия листу без промежуточного издателя: издателя листа в запасе нет
		ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf}), store, MOMENT), trust::error_t::AUTHORITY) << CHAINS[i];
		// Проверяем отказ доверия цепочке с пропущенным звеном
		ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, root}), store, MOMENT), trust::error_t::ISSUER) << CHAINS[i];
		// Проверяем отказ доверия цепочке до начала срока действия листа
		ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid}), store, 1000000000), trust::error_t::EXPIRED) << CHAINS[i];
		// Проверяем отказ доверия цепочке после окончания срока действия листа
		ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid}), store, 1900000000), trust::error_t::EXPIRED) << CHAINS[i];
		// Проверяем сличение имени узла с именами листа
		ASSERT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "test.anyks.com"), trust::error_t::NONE) << CHAINS[i];
		// Проверяем сличение имени узла без учёта регистра
		ASSERT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "TEST.anyks.com"), trust::error_t::NONE) << CHAINS[i];
		// Проверяем отказ сличения чужого имени узла
		ASSERT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "anyks.com"), trust::error_t::NAME) << CHAINS[i];
		// Запас доверенных сертификатов с корнем другой цепочки
		trust::store_t foreign;
		// Добавляем корня другой цепочки в запас доверенных
		ASSERT_TRUE(foreign.add(view_t(chains[1 - i][2].data(), chains[1 - i][2].size()))) << CHAINS[i];
		// Проверяем отказ доверия цепочке при чужом корне в запасе
		ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({leaf, mid}), foreign, MOMENT), trust::error_t::AUTHORITY) << CHAINS[i];
		// Копия записи листа
		vector <uint8_t> spoiled = leaf;
		// Портим последний байт записи листа: он принадлежит подписи
		spoiled[spoiled.size() - 1] = static_cast <uint8_t> (spoiled[spoiled.size() - 1] ^ 0x01);
		// Проверяем отказ доверия цепочке с испорченной подписью листа
		ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({spoiled, mid}), store, MOMENT), trust::error_t::SIGNATURE) << CHAINS[i];
		/**
		 * Цепочка, поставленная с ног на голову: назначение ключа листа проверяется прежде
		 * сличения издателей, а ключ промежуточного издателя назначен одному подписыванию
		 * сертификатов и списков отзыва - подпись владения он ставить не вправе
		 */
		ASSERT_EQ(trust::verify(vector <vector <uint8_t>> ({mid, leaf}), store, MOMENT), trust::error_t::PURPOSE) << CHAINS[i];
	}
	// Записи файла просроченного листа
	vector <vector <uint8_t>> expired;
	// Читаем просроченного листа набора образцов
	ASSERT_TRUE(corpus("expired.crt", expired));
	// Проверяем, что файл несёт один сертификат
	ASSERT_EQ(expired.size(), static_cast <size_t> (1));
	// Запас доверенных сертификатов с корнем цепочки эллиптической кривой
	trust::store_t store;
	// Добавляем корня в запас доверенных
	ASSERT_TRUE(store.add(view_t(chains[1][2].data(), chains[1][2].size())));
	// Проверяем отказ доверия просроченному листу, изданному корнем
	ASSERT_EQ(trust::verify(expired, store, MOMENT), trust::error_t::EXPIRED);
	/**
	 * В срок действия просроченного листа корень ещё не действует: якорь, срок которого
	 * на этот миг не идёт, запасом не признаётся, и цепочка остаётся без издателя.
	 * Сама же подпись листа корнем сходится, что закреплено проверками подписи
	 */
	ASSERT_EQ(trust::verify(expired, store, 1577880000), trust::error_t::AUTHORITY);
	// Проверяем отказ доверия просроченному листу без корня в запасе
	ASSERT_EQ(trust::verify(expired, trust::store_t(), MOMENT), trust::error_t::EXPIRED);
}

/**
 * @brief Функция чтения первого сертификата файла набора образцов
 *
 * @param name имя файла набора образцов
 * @return     запись DER сертификата либо пустой накопитель
 *
 */
static vector <uint8_t> __nts_certified__(const char * name) {
	// Перечень записей сертификатов файла
	vector <vector <uint8_t>> chain;
	// Если сертификаты файла прочитать не удалось либо файл их не несёт
	if(!corpus(name, chain) || chain.empty())
		// Выводим пустой накопитель
		return vector <uint8_t> ();
	// Выводим первый сертификат файла
	return chain[0];
}

/**
 * Круг 8: решение 6 (звёздочка против запрещённого поддерева) не применяется к основанию с ведущей точкой -
 * excluded «.secure.example.com» кроет лишь строго подчинённые имена, а «*.example.com» кроет одну метку и
 * ни одного такого имени обслужить не может: цепочка годна (так судит и openssl)
 */
TEST(TrustTest, WildcardExcludedLeadingDot){
	// Корень, промежуточный издатель с запретом «.secure.example.com» и лист «*.example.com»
	const vector <uint8_t> root = __nts_certified__("audit/r8-nc-root.crt"), mid = __nts_certified__("audit/r8-nc-mid-leaddot.crt"), star = __nts_certified__("audit/r8-nc-leaf-star.crt");
	// Проверяем чтение образцов
	ASSERT_FALSE(root.empty() || mid.empty() || star.empty());
	// Запас доверенных сертификатов
	trust::store_t store;
	// Проверяем добавление корня в запас
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Миг проверки в срок действия образцов
	const int64_t moment = 1800000000;
	// Проверяем доверие цепочке: лист под запретом с ведущей точкой не лежит
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {star, mid}, store, moment, trust::role_t::SERVER), trust::error_t::NONE);
}

/**
 * Круг 8: хвостовая точка доменного имени снимается перед сличением (решение 7 trust.cpp) - лист
 * «secure.example.com.» лежит в запрещённом поддереве secure.example.com так же, как «secure.example.com»,
 * а belongs() отвечает одним и тем же на имя узла с точкой и без; две точки на конце - не имя
 */
TEST(TrustTest, TrailingDotExcluded){
	// Корень, промежуточный издатель с запретом secure.example.com, лист с точкой на конце и лист без неё
	// Читаем корня и промежуточного издателя с запретом
	const vector <uint8_t> root = __nts_certified__("audit/r8-nc-root.crt"), mid = __nts_certified__("audit/r8-nc-mid-secure.crt");
	// Читаем листов с точкой на конце и без неё
	const vector <uint8_t> dot = __nts_certified__("audit/r8-nc-leaf-dot.crt"), plain = __nts_certified__("audit/r8-nc-leaf-plain.crt");
	// Проверяем чтение образцов
	ASSERT_FALSE(root.empty() || mid.empty() || dot.empty() || plain.empty());
	// Запас доверенных сертификатов
	trust::store_t store;
	// Проверяем добавление корня в запас
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Миг проверки в срок действия образцов
	const int64_t moment = 1800000000;
	// Проверяем отказ доверия листу без точки (образец сличения)
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {plain, mid}, store, moment, trust::role_t::SERVER), trust::error_t::CONSTRAINED);
	// Проверяем отказ доверия листу с хвостовой точкой: обхода запрета нет
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {dot, mid}, store, moment, trust::role_t::SERVER), trust::error_t::CONSTRAINED);
	// Проверяем сличение имени узла без точки с листом с точкой
	EXPECT_EQ(trust::belongs(view_t(dot.data(), dot.size()), "secure.example.com"), trust::error_t::NONE);
	// Проверяем сличение имени узла с точкой с листом с точкой
	EXPECT_EQ(trust::belongs(view_t(dot.data(), dot.size()), "secure.example.com."), trust::error_t::NONE);
	// Проверяем сличение имени узла с точкой с листом без точки
	EXPECT_EQ(trust::belongs(view_t(plain.data(), plain.size()), "secure.example.com."), trust::error_t::NONE);
	// Проверяем отказ имени узла с двумя точками на конце
	EXPECT_EQ(trust::belongs(view_t(plain.data(), plain.size()), "secure.example.com.."), trust::error_t::NAME);
	// Проверяем отказ имени узла из одной точки
	EXPECT_EQ(trust::belongs(view_t(plain.data(), plain.size()), "."), trust::error_t::NAME);
	// Проверяем, что точка не сличает чужое имя
	EXPECT_EQ(trust::belongs(view_t(dot.data(), dot.size()), "example.com."), trust::error_t::NAME);
}

/**
 * Круг 8: пустое поле subject при критичном subjectAltName именем вида directoryName не считается (решение 8
 * trust.cpp, раздел 4.2.1.10 RFC 5280) - лист с пустым subject под дозволенным поддеревом directoryName годен;
 * лист с subject в поддереве годен, лист с subject вне поддерева отвергается
 */
TEST(TrustTest, EmptySubjectDirName){
	// Корень, промежуточный издатель с дозволенным поддеревом C=US,O=Corp и три листа
	const vector <uint8_t> root = __nts_certified__("audit/r8-nc-root.crt"), mid = __nts_certified__("audit/r8-nc-mid-dn.crt");
	// Читаем листов с пустым полем, в поддереве и вне его
	const vector <uint8_t> empty = __nts_certified__("audit/r8-nc-leaf-empty.crt"), inside = __nts_certified__("audit/r8-nc-leaf-dn.crt"), foreign = __nts_certified__("audit/r8-nc-leaf-foreign.crt");
	// Проверяем чтение образцов
	ASSERT_FALSE(root.empty() || mid.empty() || empty.empty() || inside.empty() || foreign.empty());
	// Запас доверенных сертификатов
	trust::store_t store;
	// Проверяем добавление корня в запас
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Миг проверки в срок действия образцов
	const int64_t moment = 1800000000;
	// Проверяем доверие листу с subject в поддереве
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {inside, mid}, store, moment, trust::role_t::SERVER), trust::error_t::NONE);
	// Проверяем доверие листу с пустым subject: имени вида directoryName у него нет
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {empty, mid}, store, moment, trust::role_t::SERVER), trust::error_t::NONE);
	// Проверяем отказ доверия листу с subject вне поддерева
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {foreign, mid}, store, moment, trust::role_t::SERVER), trust::error_t::CONSTRAINED);
}

/**
 * @brief Проверка отказов разбора адресов сети в имени узла
 *
 * @note Имя узла, записанное цифрами с точками либо с двоеточиями, но не разобранное
 *       адресом сети, сличается как доменное имя и имени владельца не отвечает
 *
 */
TEST(TrustTest, AddressRefusal){
	// Ключевая пара владельца сертификата
	keys_t subject;
	// Вырабатываем ключевой пары владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Записываем сертификат владельца с доменным именем
	vector <uint8_t> leaf;
	// Вырабатываем самоподписанного сертификата владельца
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks.com", subject, vector <uint8_t> (), options_t (), leaf));
	// Получаем запись сличаемого сертификата
	const view_t certificate(leaf.data(), leaf.size());
	// Проверяем отказ сличения адреса IPv4 с пустой частью
	EXPECT_EQ(trust::belongs(certificate, "10..0.1"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv4 с частью длиннее трёх знаков
	EXPECT_EQ(trust::belongs(certificate, "10.0.0.1234"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv4 с частью больше 255
	EXPECT_EQ(trust::belongs(certificate, "10.0.0.256"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv4 с пятью частями
	EXPECT_EQ(trust::belongs(certificate, "1.2.3.4.5"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv4 с чужим знаком
	EXPECT_EQ(trust::belongs(certificate, "10.0.0.a"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv4 с тремя частями
	EXPECT_EQ(trust::belongs(certificate, "10.0.1"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv6 с девятью частями
	EXPECT_EQ(trust::belongs(certificate, "1:2:3:4:5:6:7:8:9"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv6 с двойным сжатием нулей
	EXPECT_EQ(trust::belongs(certificate, "1::2::3"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv6 с частью длиннее четырёх знаков
	EXPECT_EQ(trust::belongs(certificate, "12345::"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv6 с чужим знаком
	EXPECT_EQ(trust::belongs(certificate, "gg::"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv6 без сжатия с числом частей меньше восьми
	EXPECT_EQ(trust::belongs(certificate, "1:2:3"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv6 с восемью частями и сжатием нулей
	EXPECT_EQ(trust::belongs(certificate, "1:2:3:4:5:6:7:8::"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv6 из одного двоеточия
	EXPECT_EQ(trust::belongs(certificate, ":"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv6 с пустой частью на краю
	EXPECT_EQ(trust::belongs(certificate, ":1"), trust::error_t::NAME);
	// Проверяем отказ сличения адреса IPv6 с одиночным двоеточием на конце
	EXPECT_EQ(trust::belongs(certificate, "1:"), trust::error_t::NAME);
}

/**
 * @brief Проверка сброса запаса доверенных сертификатов и чтения за его границей
 *
 */
TEST(TrustTest, StoreReset){
	// Ключевая пара издателя сертификата
	keys_t issuer;
	// Вырабатываем ключевой пары издателя
	ASSERT_TRUE(__nts_fabricate__(issuer));
	// Настройки сертификата издателя
	options_t options;
	// Устанавливаем право издавать другие сертификаты
	options.authority = true;
	// Записываем сертификат издателя
	vector <uint8_t> root;
	// Вырабатываем самоподписанного сертификата издателя
	ASSERT_TRUE(__nts_make__("anyks root", "anyks root", issuer, vector <uint8_t> (), options, root));
	// Запас доверенных сертификатов
	trust::store_t store;
	// Добавляем сертификата издателя в запас доверенных
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Проверяем число доверенных сертификатов запаса
	ASSERT_EQ(store.size(), static_cast <size_t> (1));
	// Проверяем чтение сертификата за границей запаса
	ASSERT_EQ(store.get(1).data, static_cast <const uint8_t *> (nullptr));
	// Сбрасываем запаса доверенных сертификатов
	store.clear();
	// Проверяем число доверенных сертификатов запаса после сброса
	ASSERT_EQ(store.size(), static_cast <size_t> (0));
	// Проверяем чтение сертификата из сброшенного запаса
	ASSERT_EQ(store.get(0).data, static_cast <const uint8_t *> (nullptr));
	// Признак того, что нехватка памяти хоть раз объявлена отказом
	bool starved = false;
	/**
	 * Перебираем запасов выделений: добавление в запас обязано на всяком запасе
	 * ответить либо успехом, либо отказом, но не прерыванием исполнения
	 */
	for(size_t budget = 0; budget < 64; budget++){
		// Итог добавления при отмеренном запасе
		bool added = false;
		{
			// Отмеряем запас выделений на время добавления
			starve::ration_t ration(budget);
			// Добавляем сертификата в запас при отмеренном запасе
			added = store.add(view_t(root.data(), root.size()));
		}
		// Запоминаем объявленный отказ памяти
		starved = (starved || !added);
		// Сбрасываем запаса доверенных сертификатов
		store.clear();
	}
	// Проверяем, что нехватка памяти объявлена отказом хоть раз
	ASSERT_TRUE(starved);
}

/**
 * @brief Проверка отказов нехватки памяти при проверке цепочки сертификатов
 *
 * @note Перебор запасов выделений: проверка цепочки обязана на всяком запасе ответить
 *       либо штатным итогом, либо отказом памяти, но не прерыванием исполнения
 *
 */
TEST(TrustTest, StarvedVerify){
	// Ключевые пары издателя и владельца сертификатов
	keys_t issuer, subject;
	// Вырабатываем ключевой пары издателя
	ASSERT_TRUE(__nts_fabricate__(issuer));
	// Вырабатываем ключевой пары владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Настройки сертификата издателя
	options_t options;
	// Устанавливаем право издавать другие сертификаты
	options.authority = true;
	// Записываем сертификат издателя цепочки
	vector <uint8_t> root;
	// Вырабатываем самоподписанного сертификата издателя с длинным именем: приведение имени выделяет память
	ASSERT_TRUE(__nts_make__("anyks very long root name of the chain", "anyks very long root name of the chain", issuer, vector <uint8_t> (), options, root));
	// Настройки сертификата владельца
	options_t settings;
	// Устанавливаем дополнительное доменное имя владельца подлиннее: приведение его выделяет память
	settings.alternative = "www.very-long-host-name.that-needs-allocation.anyks.com";
	// Записываем сертификат владельца цепочки
	vector <uint8_t> leaf;
	// Вырабатываем сертификата владельца, изданного издателем
	ASSERT_TRUE(__nts_make__("www.very-long-host-name.that-needs-allocation.anyks.com", "anyks very long root name of the chain", subject, issuer.secret, settings, leaf));
	// Запас доверенных сертификатов
	trust::store_t store;
	// Добавляем сертификата издателя в запас доверенных
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Проверяемая цепочка сертификатов вместе с издателем
	const vector <vector <uint8_t>> chain = {leaf, root};
	// Признак того, что нехватка памяти хоть раз объявлена отказом
	bool starved = false;
	/**
	 * Перебираем запасов выделений: проверка цепочки обязана на всяком запасе
	 * ответить либо успехом, либо отказом памяти, но не прерыванием исполнения
	 */
	for(size_t budget = 0; budget < 768; budget++){
		// Итог проверки при отмеренном запасе
		trust::error_t outcome = trust::error_t::NONE;
		{
			// Отмеряем запас выделений на время проверки
			starve::ration_t ration(budget);
			// Проверяем цепочки при отмеренном запасе
			outcome = trust::verify(chain, store, MOMENT);
		}
		// Проверяем, что проверка ответила успехом либо отказом памяти
		ASSERT_TRUE((outcome == trust::error_t::NONE) || (outcome == trust::error_t::MEMORY)) << "запас " << budget;
		// Запоминаем объявленный отказ памяти
		starved = (starved || (outcome == trust::error_t::MEMORY));
	}
	// Проверяем, что нехватка памяти объявлена отказом хоть раз
	ASSERT_TRUE(starved);
	// Проверяемая цепочка из одного листа: издатель разыскивается перебором запаса
	const vector <vector <uint8_t>> lone = {leaf};
	// Сбрасываем признак отказа памяти
	starved = false;
	/**
	 * Перебираем запасов выделений: проверка листа с разысканием издателя в
	 * запасе обязана на всяком запасе ответить либо успехом, либо отказом памяти
	 */
	for(size_t budget = 0; budget < 768; budget++){
		// Итог проверки при отмеренном запасе
		trust::error_t outcome = trust::error_t::NONE;
		{
			// Отмеряем запас выделений на время проверки
			starve::ration_t ration(budget);
			// Проверяем цепочки при отмеренном запасе
			outcome = trust::verify(lone, store, MOMENT);
		}
		// Проверяем, что проверка ответила успехом либо отказом памяти
		ASSERT_TRUE((outcome == trust::error_t::NONE) || (outcome == trust::error_t::MEMORY)) << "запас " << budget;
		// Запоминаем объявленный отказ памяти
		starved = (starved || (outcome == trust::error_t::MEMORY));
	}
	// Проверяем, что нехватка памяти объявлена отказом хоть раз
	ASSERT_TRUE(starved);
	// Записываем сертификат владельца без дополнительных имён: сличается общее имя
	vector <uint8_t> common;
	// Вырабатываем сертификата владельца без дополнительных имён
	ASSERT_TRUE(__nts_make__("www.very-long-host-name.that-needs-allocation.anyks.com", "anyks very long root name of the chain", subject, issuer.secret, options_t (), common));
	// Сличаемое имя узла, заводимое до отмеривания запаса: строка сама выделяет
	const string plain = "www.very-long-host-name.that-needs-allocation.anyks.com";
	// Сбрасываем признак отказа памяти
	starved = false;
	/**
	 * Перебираем запасов выделений: сличение имени узла с общим именем владельца
	 * обязано на всяком запасе ответить либо штатным итогом, либо отказом памяти
	 */
	for(size_t budget = 0; budget < 768; budget++){
		// Итог сличения при отмеренном запасе
		trust::error_t outcome = trust::error_t::NONE;
		{
			// Отмеряем запас выделений на время сличения
			starve::ration_t ration(budget);
			// Сличаем имени при отмеренном запасе
			outcome = trust::belongs(view_t(common.data(), common.size()), plain);
		}
		// Проверяем, что сличение ответило штатным итогом либо отказом памяти
		ASSERT_TRUE((outcome == trust::error_t::NONE) || (outcome == trust::error_t::MEMORY)) << "запас " << budget;
		// Запоминаем объявленный отказ памяти
		starved = (starved || (outcome == trust::error_t::MEMORY));
	}
	// Проверяем, что нехватка памяти объявлена отказом хоть раз
	ASSERT_TRUE(starved);
	// Сличаемое имя узла, длиннее короткой строки: приведение регистра выделяет память
	const string named = "WWW.VERY-LONG-HOST-NAME.THAT-NEEDS-ALLOCATION.ANYKS.COM";	// Сбрасываем признак отказа памяти
	// Сбрасываем признак объявленного отказа памяти
	starved = false;
	/**
	 * Перебираем запасов выделений: сличение длинного имени обязано на всяком
	 * запасе ответить либо штатным итогом, либо отказом памяти, но не прерыванием
	 */
	for(size_t budget = 0; budget < 768; budget++){
		// Итог сличения при отмеренном запасе
		trust::error_t outcome = trust::error_t::NONE;
		{
			// Отмеряем запас выделений на время сличения
			starve::ration_t ration(budget);
			// Сличаем имени при отмеренном запасе
			outcome = trust::belongs(view_t(leaf.data(), leaf.size()), named);
		}
		// Проверяем, что сличение ответило штатным итогом либо отказом памяти
		ASSERT_TRUE((outcome == trust::error_t::NONE) || (outcome == trust::error_t::NAME) || (outcome == trust::error_t::MEMORY)) << "запас " << budget;
		// Запоминаем объявленный отказ памяти
		starved = (starved || (outcome == trust::error_t::MEMORY));
	}
	// Проверяем, что нехватка памяти объявлена отказом хоть раз
	ASSERT_TRUE(starved);
}

/**
 * @brief Проверка отказа доверия цепочке со слабым звеном
 *
 * @note Слабость звена цепочки: подпись SHA-1 либо ключ RSA короче 2048 разрядов
 *       (RFC 9155, SP 800-131A); образцы взяты из набора audit
 *
 */
TEST(TrustTest, WeakChain){
	// Корень и листы со слабостями набора образцов
	const vector <uint8_t> root = __nts_certified__("audit/weak-root.crt"), sha1 = __nts_certified__("audit/weak-sha1.crt"), rsa = __nts_certified__("audit/weak-rsa.crt"), ok = __nts_certified__("audit/weak-ok.crt");
	// Проверяем чтение образцов
	ASSERT_FALSE(root.empty() || sha1.empty() || rsa.empty() || ok.empty());
	// Запас доверенных сертификатов
	trust::store_t store;
	// Проверяем добавление корня в запас
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Миг проверки в срок действия образцов
	const int64_t moment = 1800000000;
	// Проверяем доверие годному листу: контроль сходимости цепочки
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {ok}, store, moment), trust::error_t::NONE);
	// Проверяем отказ доверия листу с ключом RSA короче 2048 разрядов
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {rsa}, store, moment), trust::error_t::WEAK);
	// Проверяем отказ доверия листу с подписью SHA-1
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {sha1}, store, moment), trust::error_t::WEAK);
	// Проверяем отказ доверия цепочке со слабым листом вместе с издателем
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {rsa, root}, store, moment), trust::error_t::WEAK);
	// Проверяем отказ доверия цепочке с подписью SHA-1 вместе с издателем
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {sha1, root}, store, moment), trust::error_t::WEAK);
}

/**
 * @brief Проверка отказа доверия цепочке с якорем вне срока действия
 *
 * @note Якорь, срок которого на миг проверки не идёт, запасом не признаётся: перебор
 *       запаса переходит к следующему доверенному, а без него цепочка остаётся без
 *       издателя
 *
 */
TEST(TrustTest, AnchorOutdated){
	// Ключевые пары издателя и владельца сертификатов
	keys_t issuer, subject;
	// Вырабатываем ключевой пары издателя
	ASSERT_TRUE(__nts_fabricate__(issuer));
	// Вырабатываем ключевой пары владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Настройки сертификата издателя с узким сроком действия
	options_t options;
	// Устанавливаем право издавать другие сертификаты
	options.authority = true;
	// Сужаем срок действия издателя: он кончается раньше мига проверки
	options.before = 1767225600;
	// Сужаем срок действия издателя: он кончается раньше мига проверки
	options.after = 1800000000;
	// Записываем сертификат издателя цепочки
	vector <uint8_t> root;
	// Вырабатываем самоподписанного сертификата издателя
	ASSERT_TRUE(__nts_make__("anyks root", "anyks root", issuer, vector <uint8_t> (), options, root));
	// Записываем сертификат владельца цепочки
	vector <uint8_t> leaf;
	// Вырабатываем сертификата владельца, изданного издателем
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks root", subject, issuer.secret, options_t (), leaf));
	// Запас доверенных сертификатов
	trust::store_t store;
	// Добавляем сертификата издателя в запас доверенных
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Проверяем отказ доверия цепочке: якорь вне срока действия запасом не признаётся
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {leaf}, store, 1900000000), trust::error_t::AUTHORITY);
	// Проверяем доверие цепочке в срок действия якоря: контроль сходимости
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {leaf}, store, 1780000000), trust::error_t::NONE);
}

/**
 * @brief Проверка отказа доверия листу с порченым телом назначения открытого ключа
 *
 * @note Тело назначения открытого ключа листа разбирается наравне со всем прочим:
 *       порча его отдаётся отказом назначения ключа листа, а не издателя
 *
 */
TEST(TrustTest, LeafUsageSpoiled){
	// Ключевые пары издателя и владельца сертификатов
	keys_t issuer, subject;
	// Вырабатываем ключевой пары издателя
	ASSERT_TRUE(__nts_fabricate__(issuer));
	// Вырабатываем ключевой пары владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Настройки сертификата издателя
	options_t options;
	// Устанавливаем право издавать другие сертификаты
	options.authority = true;
	// Записываем сертификат издателя цепочки
	vector <uint8_t> root;
	// Вырабатываем самоподписанного сертификата издателя
	ASSERT_TRUE(__nts_make__("anyks root", "anyks root", issuer, vector <uint8_t> (), options, root));
	// Запас доверенных сертификатов
	trust::store_t store;
	// Добавляем сертификата издателя в запас доверенных
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Настройки сертификата владельца с порченым телом назначения ключа
	options_t spoiled;
	// Портим тело назначения открытого ключа владельца
	spoiled.spoiled = SPOIL_USAGE;
	// Записываем сертификат владельца с порченым телом назначения ключа
	vector <uint8_t> leaf;
	// Вырабатываем сертификата владельца, изданного издателем
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks root", subject, issuer.secret, spoiled, leaf));
	// Проверяем отказ доверия листу с порченым телом назначения ключа
	EXPECT_EQ(trust::verify(vector <vector <uint8_t>> {leaf}, store, MOMENT), trust::error_t::PURPOSE);
}

/**
 * @brief Проверка отказов нехватки памяти при проверке цепочки с ограничениями имён
 *
 * @note Перебор запасов выделений над цепочкой набора audit с дозволенным поддеревом
 *       directoryName: сличение имён обязано на всяком запасе ответить либо штатным
 *       итогом, либо отказом памяти, но не прерыванием исполнения
 *
 */
TEST(TrustTest, StarvedConstrained){
	// Среда OpenWrt несёт libstdc++ со старым COW-ABI строк: всякое строковое
	// действие выделяет кучу, числа выделений несравнимы с ABI C++11, под который
	// выверены счётные запасы этой проверки, и падение здесь меряло бы ABI строк,
	// а не договор библиотеки при нехватке памяти
	if(std::ifstream("/etc/openwrt_release").good())
		// Пропускаем счётную проверку исчерпания в среде OpenWrt
		GTEST_SKIP() << "COW-ABI строк libstdc++ OpenWrt меняет счёт выделений";
	// Корень, промежуточный издатель с дозволенным поддеревом C=US,O=Corp и лист в нём
	const vector <uint8_t> root = __nts_certified__("audit/r8-nc-root.crt"), mid = __nts_certified__("audit/r8-nc-mid-dn.crt"), inside = __nts_certified__("audit/r8-nc-leaf-dn.crt");
	// Проверяем чтение образцов
	ASSERT_FALSE(root.empty() || mid.empty() || inside.empty());
	// Запас доверенных сертификатов
	trust::store_t store;
	// Проверяем добавление корня в запас
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Миг проверки в срок действия образцов
	const int64_t moment = 1800000000;
	// Проверяемая цепочка сертификатов, заводимая до отмеривания запаса
	const vector <vector <uint8_t>> chain = {inside, mid};
	// Признак того, что нехватка памяти хоть раз объявлена отказом
	bool starved = false;
	/**
	 * Перебираем запасов выделений: проверка цепочки с ограничениями имён
	 * обязана на всяком запасе ответить либо успехом, либо отказом памяти
	 */
	for(size_t budget = 0; budget < 768; budget++){
		// Итог проверки при отмеренном запасе
		trust::error_t outcome = trust::error_t::NONE;
		{
			// Отмеряем запас выделений на время проверки
			starve::ration_t ration(budget);
			// Проверяем цепочки при отмеренном запасе
			outcome = trust::verify(chain, store, moment, trust::role_t::SERVER);
		}
		// Проверяем, что проверка ответила успехом либо отказом памяти
		ASSERT_TRUE((outcome == trust::error_t::NONE) || (outcome == trust::error_t::MEMORY)) << "запас " << budget;
		// Запоминаем объявленный отказ памяти
		starved = (starved || (outcome == trust::error_t::MEMORY));
	}
	// Проверяем, что нехватка памяти объявлена отказом хоть раз
	ASSERT_TRUE(starved);
	// Запас доверенных с самим промежуточным издателем: ограничения его кроют цепочку
	trust::store_t anchors;
	// Проверяем добавление промежуточного издателя в запас
	ASSERT_TRUE(anchors.add(view_t(mid.data(), mid.size())));
	// Проверяемая цепочка из одного листа под ограничениями якоря
	const vector <vector <uint8_t>> lone = {inside};
	// Сбрасываем признак отказа памяти
	starved = false;
	/**
	 * Перебираем запасов выделений: проверка листа под ограничениями якоря
	 * обязана на всяком запасе ответить либо успехом, либо отказом памяти
	 */
	for(size_t budget = 0; budget < 768; budget++){
		// Итог проверки при отмеренном запасе
		trust::error_t outcome = trust::error_t::NONE;
		{
			// Отмеряем запас выделений на время проверки
			starve::ration_t ration(budget);
			// Проверяем цепочки при отмеренном запасе
			outcome = trust::verify(lone, anchors, moment, trust::role_t::SERVER);
		}
		// Проверяем, что проверка ответила успехом либо отказом памяти
		ASSERT_TRUE((outcome == trust::error_t::NONE) || (outcome == trust::error_t::MEMORY)) << "запас " << budget;
		// Запоминаем объявленный отказ памяти
		starved = (starved || (outcome == trust::error_t::MEMORY));
	}
	// Проверяем, что нехватка памяти объявлена отказом хоть раз
	ASSERT_TRUE(starved);
}

/**
 * @brief Проверка отказов нехватки памяти при проверке цепочки с расширенным назначением
 *
 * @note Перебор запасов выделений над цепочкой набора audit с расширенным назначением
 *       ключа листа: разбор назначения обязан на всяком запасе ответить либо штатным
 *       итогом, либо отказом памяти, но не прерыванием исполнения
 *
 */
TEST(TrustTest, StarvedIntended){
	// Корень, промежуточный издатель и лист с расширенным назначением clientAuth
	const vector <uint8_t> root = __nts_certified__("audit/eku-root.crt"), mid = __nts_certified__("audit/eku-mid.crt"), leaf = __nts_certified__("audit/eku-client.crt");
	// Проверяем чтение образцов
	ASSERT_FALSE(root.empty() || mid.empty() || leaf.empty());
	// Запас доверенных сертификатов
	trust::store_t store;
	// Проверяем добавление корня в запас
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Миг проверки в срок действия образцов
	const int64_t moment = 1800000000;
	// Проверяемая цепочка сертификатов, заводимая до отмеривания запаса
	const vector <vector <uint8_t>> chain = {leaf, mid};
	// Проверяем доверие цепочке: контроль сходимости
	ASSERT_EQ(trust::verify(chain, store, moment, trust::role_t::CLIENT), trust::error_t::NONE);
	// Признак того, что нехватка памяти хоть раз объявлена отказом
	bool starved = false;
	/**
	 * Перебираем запасов выделений: проверка цепочки с расширенным назначением
	 * обязана на всяком запасе ответить либо успехом, либо отказом памяти
	 */
	for(size_t budget = 0; budget < 768; budget++){
		// Итог проверки при отмеренном запасе
		trust::error_t outcome = trust::error_t::NONE;
		{
			// Отмеряем запас выделений на время проверки
			starve::ration_t ration(budget);
			// Проверяем цепочки при отмеренном запасе
			outcome = trust::verify(chain, store, moment, trust::role_t::CLIENT);
		}
		// Проверяем, что проверка ответила успехом либо отказом памяти
		ASSERT_TRUE((outcome == trust::error_t::NONE) || (outcome == trust::error_t::MEMORY)) << "запас " << budget;
		// Запоминаем объявленный отказ памяти
		starved = (starved || (outcome == trust::error_t::MEMORY));
	}
	// Проверяем, что нехватка памяти объявлена отказом хоть раз
	ASSERT_TRUE(starved);
}

/**
 * @brief Проверка отказов нехватки памяти при проверке цепочки с запрещённым поддеревом
 *
 * @note Перебор запасов выделений над цепочкой набора audit с запрещённым поддеревом
 *       directoryName: сличение имени с запретом обязано на всяком запасе ответить
 *       либо штатным итогом, либо отказом памяти, но не прерыванием исполнения
 *
 */
TEST(TrustTest, StarvedExcluded){
	// Корень, промежуточный издатель с запрещённым поддеревом C=RU и лист с именем вида directoryName
	const vector <uint8_t> root = __nts_certified__("audit/r4-root.crt"), mid = __nts_certified__("audit/r4-mid-ex.crt"), leaf = __nts_certified__("audit/r4-leafA.crt");
	// Проверяем чтение образцов
	ASSERT_FALSE(root.empty() || mid.empty() || leaf.empty());
	// Запас доверенных сертификатов
	trust::store_t store;
	// Проверяем добавление корня в запас
	ASSERT_TRUE(store.add(view_t(root.data(), root.size())));
	// Миг проверки в срок действия образцов
	const int64_t moment = 1800000000;
	// Проверяемая цепочка сертификатов, заводимая до отмеривания запаса
	const vector <vector <uint8_t>> chain = {leaf, mid};
	// Признак того, что нехватка памяти хоть раз объявлена отказом
	bool starved = false;
	/**
	 * Перебираем запасов выделений: проверка цепочки с запрещённым поддеревом
	 * обязана на всяком запасе ответить либо штатным итогом, либо отказом памяти
	 */
	for(size_t budget = 0; budget < 768; budget++){
		// Итог проверки при отмеренном запасе
		trust::error_t outcome = trust::error_t::NONE;
		{
			// Отмеряем запас выделений на время проверки
			starve::ration_t ration(budget);
			// Проверяем цепочки при отмеренном запасе
			outcome = trust::verify(chain, store, moment, trust::role_t::SERVER);
		}
		// Проверяем, что проверка ответила штатным итогом либо отказом памяти
		ASSERT_TRUE((outcome == trust::error_t::NONE) || (outcome == trust::error_t::CONSTRAINED) || (outcome == trust::error_t::MEMORY)) << "запас " << budget;
		// Запоминаем объявленный отказ памяти
		starved = (starved || (outcome == trust::error_t::MEMORY));
	}
	// Проверяем, что нехватка памяти объявлена отказом хоть раз
	ASSERT_TRUE(starved);
}

/**
 * @brief Проверка сличения имени узла с негодными именами владельца с точками на конце
 *
 * @note Имя владельца с двумя точками на конце негодно и сличению не подлежит:
 *       дополнительное имя пропускается, общее имя отвечает отказом
 *
 */
TEST(TrustTest, RootedPattern){
	// Ключевая пара владельца сертификата
	keys_t subject;
	// Вырабатываем ключевой пары владельца
	ASSERT_TRUE(__nts_fabricate__(subject));
	// Настройки сертификата владельца с негодным дополнительным именем
	options_t options;
	// Устанавливаем дополнительное доменное имя владельца с двумя точками на конце
	options.alternative = "www.anyks.com..";
	// Записываем сертификат владельца
	vector <uint8_t> leaf;
	// Вырабатываем самоподписанного сертификата владельца
	ASSERT_TRUE(__nts_make__("anyks.com", "anyks.com", subject, vector <uint8_t> (), options, leaf));
	// Проверяем, что негодное дополнительное имя пропускается, а прочих имён нет
	EXPECT_EQ(trust::belongs(view_t(leaf.data(), leaf.size()), "www.anyks.com"), trust::error_t::NAME);
	// Записываем сертификат владельца с негодным общим именем
	vector <uint8_t> common;
	// Вырабатываем самоподписанного сертификата с общим именем с двумя точками на конце
	ASSERT_TRUE(__nts_make__("anyks.com..", "anyks.com..", subject, vector <uint8_t> (), options_t (), common));
	// Проверяем отказ сличения имени узла с негодным общим именем владельца
	EXPECT_EQ(trust::belongs(view_t(common.data(), common.size()), "anyks.com"), trust::error_t::NAME);
}

/**
 * Проверка отзыва цепочки сертификатов списками издателя: поданный список включает
 * проверку отзыва, отозванный лист отторгается, чистый принимается, просрочка и
 * порча списка отторгают, отсутствие списка у издателя - отказ, запас без списков
 * отзыва не проверяет вовсе
 */
TEST(TrustTest, Revocation){
	// Записываем корнь издателя набора
	vector <vector <uint8_t>> root;
	// Читаем корня издателя набора
	ASSERT_TRUE(corpus("ca-crlrev.crt", root));
	// Записываем отозванный лист набора
	vector <vector <uint8_t>> __nts_revoked__;
	// Читаем отозванного листа набора
	ASSERT_TRUE(corpus("leaf-revoked.crt", __nts_revoked__));
	// Записываем чистый лист набора
	vector <vector <uint8_t>> clean;
	// Читаем чистого листа набора
	ASSERT_TRUE(corpus("leaf-clean.crt", clean));
	// Записываем список отзыва корня набора
	vector <uint8_t> crl;
	// Читаем списка отзыва корня набора
	ASSERT_TRUE(listing("ca-crlrev.crl", crl));
	// Миг проверки внутри срока действия списка отзыва (10.11.2026)
	constexpr int64_t INSIDE = 1794268800;
	// Миг проверки за сроком действия списка отзыва (01.06.2037)
	constexpr int64_t LATER = 2127427200;
	// Цепочка из отозванного листа
	const vector <vector <uint8_t>> torn = {__nts_revoked__.front()};
	// Цепочка из чистого листа
	const vector <vector <uint8_t>> whole = {clean.front()};
	// Запас без списков отзыва: отзыва нет вовсе
	{
		// Запас доверенных сертификатов
		trust::store_t store;
		// Добавляем корня издателя в запас доверенных
		ASSERT_TRUE(store.add(view_t(root.front().data(), root.front().size())));
		// Проверяем, что запас списков отзыва не ведёт
		ASSERT_EQ(store.lists(), static_cast <size_t> (0));
		// Отозванный лист без списков принимается: отзыв не проверяется
		EXPECT_EQ(trust::verify(torn, store, INSIDE), trust::error_t::NONE);
	}
	// Запас со списком издателя: отзыв проверяется
	{
		// Запас доверенных сертификатов
		trust::store_t store;
		// Добавляем корня издателя в запас доверенных
		ASSERT_TRUE(store.add(view_t(root.front().data(), root.front().size())));
		// Добавляем списка отзыва корня в запас
		ASSERT_TRUE(store.addList(view_t(crl.data(), crl.size())));
		// Проверяем число списков отзыва запаса
		ASSERT_EQ(store.lists(), static_cast <size_t> (1));
		// Проверяем чтение записи списка отзыва запаса
		EXPECT_EQ(store.list(0).size, crl.size());
		// Отозванный лист отторгается списком издателя
		EXPECT_EQ(trust::verify(torn, store, INSIDE), trust::error_t::REVOKED);
		// Чистый лист принимается списком издателя
		EXPECT_EQ(trust::verify(whole, store, INSIDE), trust::error_t::NONE);
		// Миг за сроком действия списка: даже чистый лист отторгается просрочкой
		EXPECT_EQ(trust::verify(whole, store, LATER), trust::error_t::OUTDATED);
	}
	// Запас с испорченным списком: подпись списка с ключом издателя не сходится
	{
		// Записываем испорченный список отзыва: последний байт подписи перевёрнут
		vector <uint8_t> broken(crl);
		// Переворачиваем последний байт записи списка отзыва
		broken.back() ^= 0xFF;
		// Запас доверенных сертификатов
		trust::store_t store;
		// Добавляем корня издателя в запас доверенных
		ASSERT_TRUE(store.add(view_t(root.front().data(), root.front().size())));
		// Добавляем испорченного списка отзыва в запас: разбор записи проходит
		ASSERT_TRUE(store.addList(view_t(broken.data(), broken.size())));
		// Чистый лист отторгается негодной подписью списка издателя
		EXPECT_EQ(trust::verify(whole, store, INSIDE), trust::error_t::FORGED);
	}
	// Запас со списком чужого издателя: списки поданы, а этому издателю списка не подали
	{
		// Записываем список отзыва чужого издателя
		vector <uint8_t> foreign;
		// Читаем списка отзыва чужого издателя
		ASSERT_TRUE(listing("ca-rsa.crl", foreign));
		// Запас доверенных сертификатов
		trust::store_t store;
		// Добавляем корня издателя в запас доверенных
		ASSERT_TRUE(store.add(view_t(root.front().data(), root.front().size())));
		// Добавляем чужого списка отзыва в запас
		ASSERT_TRUE(store.addList(view_t(foreign.data(), foreign.size())));
		// Чистый лист отторгается отсутствием списка у своего издателя
		EXPECT_EQ(trust::verify(whole, store, INSIDE), trust::error_t::MISSING);
	}
	// Негодные записи списка отзыва в запас не попадают
	{
		// Запас доверенных сертификатов
		trust::store_t store;
		// Пустая запись списка отзыва не добавляется
		EXPECT_FALSE(store.addList(view_t()));
		// Записываем мусор списком отзыва не добавляется
		EXPECT_FALSE(store.addList(view_t(reinterpret_cast <const uint8_t *> ("not-a-crl"), 9)));
		// Проверяем, что запас списков отзыва пуст
		EXPECT_EQ(store.lists(), static_cast <size_t> (0));
	}
}
