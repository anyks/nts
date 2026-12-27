/**
 * @file tsp.cpp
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
 * @brief Модуль меток времени по RFC 3161 — составление запроса, проверка токена
 *        метки времени против хеша сообщения и доверенной цепочки, якорь срока
 *        жизни поверх обмена с сервисом времени
 *
 * @details Ввода и вывода модуль не ведёт: запрос сервису времени собирает октетами,
 *          ответ разбирает и проверяет, а обмен несёт потребитель своим транспортом.
 *          Проверка токена идёт по разделу 2.4.2 RFC 3161 и разделу 5 RFC 5652:
 *          содержимое обязано быть TSTInfo, отпечаток и случайное число обязаны
 *          сойтись, подпись подписывающего проверяется по подписанным атрибутам,
 *          цепочка его сертификата - по складу доверия на поданный миг.
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные заголовочные файлы
 */
#include <cstring>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "x509/signature.hpp"
#include "entropy/entropy.hpp"

/**
 * Подключаем заголовочный файл модуля
 */
#include "tsp/tsp.hpp"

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
	 * Пространство имён модуля
	 */
	using namespace nts::tsp;

	/**
	 * @brief Функция сравнения двух просмотров октетов
	 *
	 * @param first  первый просмотр
	 * @param second второй просмотр
	 * @return       признак совпадения просмотров
	 *
	 */
	static __NTS_INLINE__ bool __nts_same__(const view_t & first, const view_t & second) noexcept {
		// Если длины разошлись
		if(first.size != second.size)
			// Выводим несовпадение
			return false;
		// Выводим итог сравнения содержимого
		return ((first.size == 0) || (::memcmp(first.data, second.data, first.size) == 0));
	}
	/**
	 * @brief Функция вычисления отпечатка сообщения SHA-256
	 *
	 * @param message сообщение доказательства
	 * @param size    размер сообщения в октетах
	 * @param result  накопитель, в который кладётся отпечаток
	 * @return        признак того, что отпечаток посчитан
	 *
	 */
	static __NTS_INLINE__ bool __nts_imprint__(const void * message, const size_t size, vector <uint8_t> & result) noexcept {
		// Отпечаток сообщения SHA-256
		uint8_t imprint[nts::tsp::IMPRINT];
		// Если хеш не посчитан
		if(!nts::digest::hash(nts::digest::hash_t::SHA256, view_t(static_cast <const uint8_t *> (message), size), imprint, sizeof(imprint)))
			// Выводим отказ вычисления
			return false;
		// Кладём отпечаток в накопитель
		result.assign(imprint, imprint + sizeof(imprint));
		// Выводим успешность вычисления
		return true;
	}
	/**
	 * @brief Функция извлечения опознавателя вложенного содержимого токена
	 *
	 * @param token токен метки времени в кодировке DER
	 * @param sort  опознаватель вида содержимого eContentType
	 * @return      отказ разбора: NONE - опознаватель извлечён
	 *
	 */
	static __NTS_INLINE__ nts::tsp::error_t __nts_content_type__(const view_t & token, string & sort) noexcept {
		// Разборщик записи ContentInfo
		nts::asn1::reader_t outer(token);
		// Элемент записи ContentInfo
		nts::asn1::element_t info;
		// Если запись ContentInfo не разобрана
		if(!outer.next(nts::asn1::tag_t::SEQUENCE, info))
			// Выводим отказ устройства записи
			return nts::tsp::error_t::FORMAT;
		// Разборщик тела записи ContentInfo
		nts::asn1::reader_t body = outer.enter(info);
		// Элемент опознавателя вида содержимого
		nts::asn1::element_t kind;
		// Если опознаватель не разобран
		if(!body.next(nts::asn1::tag_t::OBJECT, kind))
			// Выводим отказ устройства записи
			return nts::tsp::error_t::FORMAT;
		// Элемент вложенного содержимого метки [0]
		nts::asn1::element_t holder;
		// Если содержимое не разобрано
		if(!body.next(holder) || !holder.constructed || holder.cls != nts::asn1::cls_t::CONTEXT || holder.tag != 0)
			// Выводим отказ устройства записи
			return nts::tsp::error_t::FORMAT;
		// Разборщик записи SignedData
		nts::asn1::reader_t signedData(holder.content);
		// Элемент записи SignedData
		nts::asn1::element_t data;
		// Если запись SignedData не разобрана
		if(!signedData.next(nts::asn1::tag_t::SEQUENCE, data))
			// Выводим отказ устройства записи
			return nts::tsp::error_t::FORMAT;
		// Разборщик тела записи SignedData
		nts::asn1::reader_t fields = signedData.enter(data);
		// Элемент издания записи
		nts::asn1::element_t version;
		// Элемент набора алгоритмов хеша
		nts::asn1::element_t hashes;
		// Элемент записи вложенного содержимого
		nts::asn1::element_t content;
		// Если издание, набор хешей и содержимое не разобраны
		if(!fields.next(version) || !fields.next(hashes) || !fields.next(nts::asn1::tag_t::SEQUENCE, content))
			// Выводим отказ устройства записи
			return nts::tsp::error_t::FORMAT;
		// Разборщик записи EncapsulatedContentInfo
		nts::asn1::reader_t encap = fields.enter(content);
		// Элемент опознавателя eContentType
		nts::asn1::element_t type;
		// Если опознаватель eContentType не разобран
		if(!encap.next(nts::asn1::tag_t::OBJECT, type))
			// Выводим отказ устройства записи
			return nts::tsp::error_t::FORMAT;
		// Выводим итог разбора опознавателя
		return ((nts::asn1::oid(type, sort) == nts::asn1::error_t::NONE) ? nts::tsp::error_t::NONE : nts::tsp::error_t::FORMAT);
	}
	/**
	 * @brief Функция разбора тела TSTInfo и сверки отпечатка и случайного числа
	 *
	 * @param body    тело TSTInfo в кодировке DER
	 * @param imprint отпечаток сообщения SHA-256
	 * @param nonce   случайное число запроса либо пустой просмотр
	 * @param genTime время составления метки в секундах
	 * @return        отказ проверки: NONE - тело верно
	 *
	 */
	static __NTS_INLINE__ nts::tsp::error_t __nts_tst_info__(const view_t & body, const view_t & imprint, const view_t & nonce, int64_t & genTime) noexcept {
		// Элемент записи TSTInfo
		nts::asn1::element_t info;
		// Разборщик записи TSTInfo
		nts::asn1::reader_t outer(body);
		// Если запись TSTInfo не разобрана
		if(!outer.next(nts::asn1::tag_t::SEQUENCE, info))
			// Выводим отказ устройства записи
			return nts::tsp::error_t::FORMAT;
		// Элемент политики сервиса
		nts::asn1::element_t policy;
		// Элемент порядкового номера метки
		nts::asn1::element_t serial;
		// Элемент времени составления метки
		nts::asn1::element_t moment;
		// Элемент издания
		nts::asn1::element_t version;
		// Элемент отпечатка сообщения
		nts::asn1::element_t message;
		// Разборщик тела записи TSTInfo
		nts::asn1::reader_t fields = outer.enter(info);
		// Если обязательные поля не разобраны
		if(!fields.next(version) || !fields.next(policy) || !fields.next(nts::asn1::tag_t::SEQUENCE, message) || !fields.next(serial) || !fields.next(moment))
			// Выводим отказ устройства записи
			return nts::tsp::error_t::FORMAT;
		// Издание записи TSTInfo
		int64_t edition = 0;
		// Если издание не разобрано либо не равно ожидаемому
		if(nts::asn1::integer(version, edition) != nts::asn1::error_t::NONE || edition != nts::tsp::VERSION)
			// Выводим отказ устройства записи
			return nts::tsp::error_t::FORMAT;
		// Элемент строки отпечатка
		nts::asn1::element_t hash;
		// Элемент записи алгоритма хеша
		nts::asn1::element_t algorithm;
		// Разборщик записи MessageImprint
		nts::asn1::reader_t imprintFields = fields.enter(message);
		// Если алгоритм и отпечаток не разобраны
		if(!imprintFields.next(nts::asn1::tag_t::SEQUENCE, algorithm) || !imprintFields.next(nts::asn1::tag_t::OCTET_STRING, hash))
			// Выводим отказ устройства записи
			return nts::tsp::error_t::FORMAT;
		// Опознаватель алгоритма хеша
		string sort = "";
		// Элемент опознавателя алгоритма хеша
		nts::asn1::element_t identifier;
		// Разборщик записи AlgorithmIdentifier
		nts::asn1::reader_t algorithmFields = imprintFields.enter(algorithm);
		// Если опознаватель не разобран либо хеш не SHA-256
		if(!algorithmFields.next(nts::asn1::tag_t::OBJECT, identifier) || nts::asn1::oid(identifier, sort) != nts::asn1::error_t::NONE || sort != nts::tsp::SHA256)
			// Выводим отказ устройства записи
			return nts::tsp::error_t::FORMAT;
		// Если отпечаток не сошёлся с поданным
		if(!::__nts_same__(hash.content, imprint))
			// Выводим отказ несовпадения отпечатка
			return nts::tsp::error_t::IMPRINT;
		// Если время составления метки не разобрано
		if(nts::asn1::time(moment, nts::asn1::tag_t::GENERALIZED_TIME, genTime) != nts::asn1::error_t::NONE)
			// Выводим отказ негодного времени
			return nts::tsp::error_t::TIME;
		/**
		 * Перебираем необязательные поля до случайного числа
		 */
		while(!fields.empty()){
			// Элемент необязательного поля
			nts::asn1::element_t field;
			// Если поле не разобрано
			if(!fields.next(field))
				// Выводим отказ устройства записи
				return nts::tsp::error_t::FORMAT;
			// Если поле несёт случайное число
			if(field.cls == nts::asn1::cls_t::UNIVERSAL && field.tag == static_cast <uint32_t> (nts::asn1::tag_t::INTEGER)){
				// Если случайное число подано и не сошлось
				if(nonce.size > 0 && !::__nts_same__(field.content, nonce))
					// Выводим отказ несовпадения случайного числа
					return nts::tsp::error_t::NONCE;
				// Прекращаем перебор: случайное число найдено
				break;
			}
		}
		// Выводим успешность проверки тела
		return nts::tsp::error_t::NONE;
	}
	/**
	 * @brief Функция приведения опознавателя подписи к объединённому виду
	 *
	 * @param signer сведения о подписывающем
	 * @return       опознаватель алгоритма подписи с учётом хеша
	 *
	 * @details Раздел 5.3 RFC 5652: у RSA опознаватель подписи может быть голым
	 *          rsaEncryption, а хеш стоит отдельным полем digestAlgorithm; проверка
	 *          подписи требует объединённого опознавателя вида sha256WithRSAEncryption
	 *
	 */
	static __NTS_INLINE__ string __nts_signature_algorithm__(const cms::signer_info_t & signer) noexcept {
		// Если опознаватель подписи не голый rsaEncryption
		if(signer.algorithm != "1.2.840.113549.1.1.1")
			// Выводим опознаватель как есть
			return signer.algorithm;
		// Если хеш содержимого SHA-256
		if(signer.digest == SHA256)
			// Выводим sha256WithRSAEncryption
			return "1.2.840.113549.1.1.11";
		// Если хеш содержимого SHA-384
		if(signer.digest == "2.16.840.1.101.3.4.2.2")
			// Выводим sha384WithRSAEncryption
			return "1.2.840.113549.1.1.12";
		// Если хеш содержимого SHA-512
		if(signer.digest == "2.16.840.1.101.3.4.2.3")
			// Выводим sha512WithRSAEncryption
			return "1.2.840.113549.1.1.13";
		// Если хеш содержимого SHA-224
		if(signer.digest == "2.16.840.1.101.3.4.2.4")
			// Выводим sha224WithRSAEncryption
			return "1.2.840.113549.1.1.14";
		// Выводим опознаватель как есть: хеш не опознан
		return signer.algorithm;
	}
	/**
	 * @brief Функция проверки подписи подписывающего по подписанным атрибутам
	 *
	 * @param signer  сведения о подписывающем
	 * @param content содержимое токена TSTInfo в кодировке DER
	 * @param key     открытый ключ сертификата подписывающего
	 * @return        отказ проверки: NONE - подпись сошлась
	 *
	 */
	static __NTS_INLINE__ nts::tsp::error_t __nts_signer_check__(const nts::cms::signer_info_t & signer, const view_t & content, const nts::x509::key_t & key) noexcept {
		// Если подписанных атрибутов нет: подпись стоит над содержимым
		if(signer.attributes.size == 0)
			// Выводим итог проверки подписи над содержимым
			return ((x509::verify(content, signer.signature, ::__nts_signature_algorithm__(signer), key) == x509::error_t::NONE) ? nts::tsp::error_t::NONE : nts::tsp::error_t::SIGNATURE);
		// Разборщик записи подписанных атрибутов с меткой [0]
		asn1::reader_t holder(signer.attributes);
		// Элемент записи подписанных атрибутов
		asn1::element_t attribute;
		// Если запись атрибутов не разобрана
		if(!holder.next(attribute))
			// Выводим отказ устройства записи
			return nts::tsp::error_t::FORMAT;
		// Записчик набора подписанных атрибутов с меткой SET OF
		asn1::writer_t writer;
		// Если набор не собран
		if(!writer.element(asn1::cls_t::UNIVERSAL, true, static_cast <uint32_t> (asn1::tag_t::SET), attribute.content))
			// Выводим отказ памяти
			return nts::tsp::error_t::MEMORY;
		// Хеш содержимого токена SHA-256
		uint8_t digest[nts::tsp::IMPRINT];
		// Если хеш содержимого не посчитан
		if(!nts::digest::hash(nts::digest::hash_t::SHA256, content, digest, sizeof(digest)))
			// Выводим отказ вычисления
			return nts::tsp::error_t::MEMORY;
		// Признак найденного атрибута отпечатка содержимого
		bool found = false;
		// Разборщик набора подписанных атрибутов
		asn1::reader_t attributes(attribute.content);
		/**
		 * Перебираем атрибуты набора
		 */
		while(!attributes.empty()){
			// Элемент записи атрибута
			nts::asn1::element_t attribute;
			// Если атрибут не разобран
			if(!attributes.next(nts::asn1::tag_t::SEQUENCE, attribute))
				// Выводим отказ устройства записи
				return nts::tsp::error_t::FORMAT;
			// Разборщик записи атрибута
			nts::asn1::reader_t fields = attributes.enter(attribute);
			// Элемент опознавателя атрибута
			nts::asn1::element_t identifier;
			// Элемент набора значений атрибута
			nts::asn1::element_t values;
			// Если опознаватель и набор значений не разобраны
			if(!fields.next(nts::asn1::tag_t::OBJECT, identifier) || !fields.next(nts::asn1::tag_t::SET, values))
				// Выводим отказ устройства записи
				return nts::tsp::error_t::FORMAT;
			// Опознаватель атрибута
			string sort = "";
			// Если опознаватель не разобран
			if(nts::asn1::oid(identifier, sort) != nts::asn1::error_t::NONE)
				// Выводим отказ устройства записи
				return nts::tsp::error_t::FORMAT;
			// Разборщик набора значений атрибута
			nts::asn1::reader_t set = fields.enter(values);
			// Если атрибут несёт отпечаток содержимого
			if(sort == nts::tsp::MESSAGE_DIGEST){
				// Элемент строки отпечатка
				nts::asn1::element_t hash;
				// Если строка отпечатка не разобрана
				if(!set.next(nts::asn1::tag_t::OCTET_STRING, hash))
					// Выводим отказ устройства записи
					return nts::tsp::error_t::FORMAT;
				// Если отпечаток содержимого не сошёлся
				if(!::__nts_same__(hash.content, view_t(digest, sizeof(digest))))
					// Выводим отказ несовпадения отпечатка
					return nts::tsp::error_t::IMPRINT;
				// Отмечаем найденный атрибут
				found = true;
			// Если атрибут несёт вид содержимого
			} else if(sort == nts::tsp::CONTENT_TYPE) {
				// Опознаватель вида содержимого
				string kind = "";
				// Элемент опознавателя вида содержимого
				nts::asn1::element_t type;
				// Если опознаватель не разобран либо вид не TSTInfo
				if(!set.next(nts::asn1::tag_t::OBJECT, type) || nts::asn1::oid(type, kind) != nts::asn1::error_t::NONE || kind != nts::tsp::TST_INFO)
					// Выводим отказ устройства записи
					return nts::tsp::error_t::FORMAT;
			}
		}
		// Если атрибут отпечатка содержимого не найден
		if(!found)
			// Выводим отказ устройства записи
			return nts::tsp::error_t::FORMAT;
		// Выводим итог проверки подписи над набором атрибутов
		return ((x509::verify(writer.data(), signer.signature, ::__nts_signature_algorithm__(signer), key) == x509::error_t::NONE) ? nts::tsp::error_t::NONE : nts::tsp::error_t::SIGNATURE);
	}
	/**
	 * @brief Функция проверки цепочки сертификатов сервиса меток времени
	 *
	 * @details Назначение листа цепочки сервиса меток времени - timeStamping
	 *          (1.3.6.1.5.5.7.3.8), а не назначения TLS; потому цепочка судится здесь
	 *          средствами X.509: срок действия, подпись издателем, связь имён и якорь
	 *          в складе доверия. Модуль доверия TLS назначения timeStamping не знает.
	 *
	 * @param chain  цепочка сертификатов от подписывающего к издателю
	 * @param store  склад доверенных сертификатов
	 * @param moment миг проверки в секундах от начала эпохи
	 * @return       отказ проверки: NONE - цепочка доверена
	 *
	 */
	static __NTS_INLINE__ nts::tsp::error_t __nts_chain_trust__(const vector <vector <uint8_t>> & chain, const trust::store_t & store, const int64_t moment) noexcept {
		// Если цепочка пуста
		if(chain.empty())
			// Выводим отказ пустой цепочки
			return nts::tsp::error_t::CHAIN;
		/**
		 * Перебираем звенья цепочки
		 */
		for(size_t i = 0; i < chain.size(); i++){
			// Разборщик звена цепочки
			x509::certificate_t certificate;
			// Если звено не разобрано
			if(certificate.parse(view_t(chain[i].data(), chain[i].size())) != x509::error_t::NONE)
				// Выводим отказ разбора звена
				return nts::tsp::error_t::CHAIN;
			// Если звено несёт неизвестное критичное расширение
			if(!x509::recognized(certificate))
				// Выводим отказ неизвестного расширения
				return nts::tsp::error_t::CHAIN;
			// Начало и конец срока действия звена
			int64_t before = 0, after = 0;
			// Снимаем срок действия звена
			certificate.validity(before, after);
			// Если миг проверки вне срока действия звена
			if(moment < before || moment > after)
				// Выводим отказ истечения срока
				return nts::tsp::error_t::CHAIN;
			// Если звено не последнее
			if((i + 1) < chain.size()){
				// Разборщик следующего звена
				x509::certificate_t issuer;
				// Если следующее звено не разобрано
				if(issuer.parse(view_t(chain[i + 1].data(), chain[i + 1].size())) != x509::error_t::NONE)
					// Выводим отказ разбора звена
					return nts::tsp::error_t::CHAIN;
				// Если имя издателя звена не совпало с именем следующего звена
				if(!::__nts_same__(certificate.issuers().element, issuer.subjects().element))
					// Выводим отказ расхождения имён
					return nts::tsp::error_t::CHAIN;
				// Если подпись звена издателем не сошлась
				if(x509::verify(certificate, issuer.key()) != x509::error_t::NONE)
					// Выводим отказ несовпадения подписи
					return nts::tsp::error_t::CHAIN;
			// Если звено последнее: оно обязано быть якорем доверия
			} else {
				// Признак найденного якоря
				bool anchored = false;
				/**
				 * Перебираем склад доверенных сертификатов
				 */
				for(size_t j = 0; !anchored && j < store.size(); j++){
					// Доверенный сертификат
					const view_t anchor = store.get(j);
					// Если записи совпали
					if(::__nts_same__(anchor, view_t(chain[i].data(), chain[i].size()))){
						// Отмечаем найденный якорь
						anchored = true;
						// Прекращаем перебор
						break;
					}
					// Разборщик доверенного сертификата
					x509::certificate_t trusted;
					// Если доверенный сертификат не разобран
					if(trusted.parse(anchor) != x509::error_t::NONE)
						// Пропускаем негодный сертификат
						continue;
					// Если имя издателя звена совпало с именем доверенного и подпись сошлась
					if(::__nts_same__(certificate.issuers().element, trusted.subjects().element) && x509::verify(certificate, trusted.key()) == x509::error_t::NONE)
						// Отмечаем найденный якорь
						anchored = true;
				}
				// Если якорь доверия не найден
				if(!anchored)
					// Выводим отказ недоверия цепочке
					return nts::tsp::error_t::CHAIN;
			}
		}
		// Разборщик листа цепочки
		x509::certificate_t leaf;
		// Если лист не разобран
		if(leaf.parse(view_t(chain[0].data(), chain[0].size())) != x509::error_t::NONE)
			// Выводим отказ разбора листа
			return nts::tsp::error_t::CHAIN;
		// Расширение расширенного назначения листа
		const x509::extension_t * extended = leaf.extension("2.5.29.37");
		// Если расширенное назначение объявлено
		if(extended != nullptr){
			// Перечень назначений листа
			vector <string> purposes;
			// Если назначения не разобраны
			if(x509::purpose(*extended, purposes) != x509::error_t::NONE)
				// Выводим отказ непригодного назначения
				return nts::tsp::error_t::CHAIN;
			// Признак назначения меток времени
			bool stamping = false;
			/**
			 * Перебираем назначения листа
			 */
			for(size_t i = 0; i < purposes.size(); i++)
				// Отмечаем назначение меток времени либо любое назначение
				stamping = stamping || (purposes[i] == "1.3.6.1.5.5.7.3.8") || (purposes[i] == "2.5.29.37.0");
			// Если назначение меток времени не объявлено
			if(!stamping)
				// Выводим отказ назначения листа
				return nts::tsp::error_t::CHAIN;
		}
		// Выводим успешность проверки цепочки
		return nts::tsp::error_t::NONE;
	}
	/**
	 * @brief Функция построения цепочки сертификатов от подписывающего к издателю
	 *
	 * @param certificates набор сертификатов токена в кодировке DER
	 * @param signer       сертификат подписывающего в кодировке DER
	 * @param chain        накопитель цепочки от своего к издателю
	 * @return             признак того, что цепочка построена
	 *
	 */
	static __NTS_INLINE__ bool __nts_chain__(const vector <view_t> & certificates, const view_t & signer, vector <vector <uint8_t>> & chain) noexcept {
		// Кладём сертификат подписывающего первым
		chain.push_back(vector <uint8_t> (static_cast <const uint8_t *> (signer.data), static_cast <const uint8_t *> (signer.data) + signer.size));
		/**
		 * Достраиваем цепочку издателей, пока находится следующий издатель
		 */
		for(size_t depth = 0; depth < nts::trust::TRUST_DEPTH; depth++){
			// Разборщик последнего сертификата цепочки
			nts::x509::certificate_t last;
			// Если последний сертификат не разобран
			if(last.parse(view_t(chain.back().data(), chain.back().size())) != x509::error_t::NONE)
				// Выводим отказ построения
				return false;
			// Признак найденного издателя
			bool found = false;
			/**
			 * Перебираем сертификаты токена в поисках издателя последнего
			 */
			for(size_t i = 0; i < certificates.size(); i++){
				// Разборщик очередного сертификата токена
				nts::x509::certificate_t candidate;
				// Если сертификат не разобран
				if(candidate.parse(certificates[i]) != x509::error_t::NONE)
					// Пропускаем негодный сертификат
					continue;
				// Если сертификат уже в цепочке
				if(::__nts_same__(certificates[i], view_t(chain.back().data(), chain.back().size())))
					// Пропускаем самого себя
					continue;
				// Если имя сертификата совпало с именем издателя последнего
				if(::__nts_same__(candidate.subjects().element, last.issuers().element)){
					// Дописываем издателя в цепочку
					chain.push_back(vector <uint8_t> (static_cast <const uint8_t *> (certificates[i].data), static_cast <const uint8_t *> (certificates[i].data) + certificates[i].size));
					// Отмечаем найденного издателя
					found = true;
					// Прекращаем перебор
					break;
				}
			}
			// Если издатель не найден
			if(!found)
				// Прекращаем достройку: дальше цепочку судит склад доверия
				break;
		}
		// Выводим успешность построения
		return true;
	}
};

/**
 * @brief Функция составления запроса метки времени TimeStampReq
 *
 * @param imprint отпечаток сообщения SHA-256, 32 октета
 * @param nonce   случайное число запроса либо пустой просмотр
 * @param result  накопитель, в который складывается запрос в кодировке DER
 * @return        отказ составления: NONE - запрос собран
 *
 */
nts::tsp::error_t nts::tsp::request(const view_t & imprint, const view_t & nonce, vector <uint8_t> & result) noexcept {
	// Если длина отпечатка негодна
	if(imprint.size != IMPRINT)
		// Выводим отказ негодной длины
		return nts::tsp::error_t::LENGTH;
	// Записчик запроса метки времени
	asn1::writer_t writer;
	// Открываем запись TimeStampReq
	if(!writer.open(asn1::tag_t::SEQUENCE))
		// Выводим отказ памяти
		return nts::tsp::error_t::MEMORY;
	// Записываем издание записи
	if(!writer.integer(VERSION))
		// Выводим отказ памяти
		return nts::tsp::error_t::MEMORY;
	// Открываем запись MessageImprint
	if(!writer.open(asn1::tag_t::SEQUENCE))
		// Выводим отказ памяти
		return nts::tsp::error_t::MEMORY;
	// Открываем запись AlgorithmIdentifier
	if(!writer.open(asn1::tag_t::SEQUENCE))
		// Выводим отказ памяти
		return nts::tsp::error_t::MEMORY;
	// Записываем опознаватель хеша SHA-256
	if(!writer.oid(SHA256))
		// Выводим отказ памяти
		return nts::tsp::error_t::MEMORY;
	// Записываем отсутствие настроек алгоритма
	if(!writer.nothing())
		// Выводим отказ памяти
		return nts::tsp::error_t::MEMORY;
	// Закрываем запись AlgorithmIdentifier
	if(!writer.close())
		// Выводим отказ памяти
		return nts::tsp::error_t::MEMORY;
	// Записываем отпечаток сообщения
	if(!writer.octets(imprint))
		// Выводим отказ памяти
		return nts::tsp::error_t::MEMORY;
	// Закрываем запись MessageImprint
	if(!writer.close())
		// Выводим отказ памяти
		return nts::tsp::error_t::MEMORY;
	// Если случайное число подано
	if(nonce.size > 0){
		// Записываем случайное число запроса
		if(!writer.element(asn1::cls_t::UNIVERSAL, false, static_cast <uint32_t> (asn1::tag_t::INTEGER), nonce))
			// Выводим отказ памяти
			return nts::tsp::error_t::MEMORY;
	}
	// Записываем просьбу о сертификатах certReq
	if(!writer.boolean(true))
		// Выводим отказ памяти
		return nts::tsp::error_t::MEMORY;
	// Закрываем запись TimeStampReq
	if(!writer.close())
		// Выводим отказ памяти
		return nts::tsp::error_t::MEMORY;
	// Кладём собранный запрос в накопитель
	result.assign(writer.data().data, writer.data().data + writer.data().size);
	// Выводим успешность составления
	return nts::tsp::error_t::NONE;
}
/**
 * @brief Функция проверки токена метки времени TimeStampToken
 *
 * @param token       токен метки времени в кодировке DER
 * @param imprint     отпечаток сообщения SHA-256
 * @param nonce       случайное число запроса либо пустой просмотр
 * @param store       склад доверенных сертификатов цепочки сервиса
 * @param genTime     время составления метки в секундах
 * @param certificate сертификат подписавшего сервис в кодировке DER
 * @return            отказ проверки: NONE - токен верен
 *
 */
nts::tsp::error_t nts::tsp::verify(const view_t & token, const view_t & imprint, const view_t & nonce, const trust::store_t & store, int64_t & genTime, vector <uint8_t> & certificate) noexcept {
	// Опознаватель вложенного содержимого токена
	string sort = "";
	// Если опознаватель не извлечён либо содержимое не TSTInfo
	if(::__nts_content_type__(token, sort) != nts::tsp::error_t::NONE || sort != TST_INFO)
		// Выводим отказ устройства записи
		return nts::tsp::error_t::FORMAT;
	// Разборщик записи SignedData токена
	cms::Signed signedData;
	// Если запись SignedData не разобрана
	if(signedData.parse(token) != cms::error_t::NONE)
		// Выводим отказ устройства записи
		return nts::tsp::error_t::FORMAT;
	// Если содержимое токена отделено
	if(signedData.content().size == 0)
		// Выводим отказ устройства записи
		return nts::tsp::error_t::FORMAT;
	// Если подписывающих нет
	if(signedData.signers().empty())
		// Выводим отказ устройства записи
		return nts::tsp::error_t::FORMAT;
	// Время составления метки
	int64_t stamp = 0;
	// Если тело TSTInfo не прошло сверку
	if(::__nts_tst_info__(signedData.content(), imprint, nonce, stamp) != nts::tsp::error_t::NONE)
		// Выводим отказ проверки тела
		return nts::tsp::error_t::IMPRINT;
	// Сертификат подписывающего из набора токена
	const view_t * signerCertificate = nullptr;
	// Сведения о подписывающем
	const cms::signer_info_t & signer = signedData.signers()[0];
	/**
	 * Ищем сертификат подписывающего по имени издателя и порядковому номеру
	 */
	for(size_t i = 0; i < signedData.certificates().size(); i++){
		// Разборщик очередного сертификата токена
		x509::certificate_t candidate;
		// Если сертификат не разобран
		if(candidate.parse(signedData.certificates()[i]) != x509::error_t::NONE)
			// Пропускаем негодный сертификат
			continue;
		// Если имя издателя и порядковый номер сошлись
		if(::__nts_same__(candidate.issuers().element, signer.issuer) && ::__nts_same__(candidate.number(), signer.serial)){
			// Запоминаем сертификат подписывающего
			signerCertificate = &signedData.certificates()[i];
			// Прекращаем поиск
			break;
		}
	}
	// Если сертификат подписывающего не найден
	if(signerCertificate == nullptr)
		// Выводим отказ устройства записи
		return nts::tsp::error_t::FORMAT;
	// Разборщик сертификата подписывающего
	x509::certificate_t signerParsed;
	// Если сертификат подписывающего не разобран
	if(signerParsed.parse(*signerCertificate) != x509::error_t::NONE)
		// Выводим отказ устройства записи
		return nts::tsp::error_t::FORMAT;
	// Если подпись подписывающего не сошлась
	if(::__nts_signer_check__(signer, signedData.content(), signerParsed.key()) != nts::tsp::error_t::NONE)
		// Выводим отказ несовпадения подписи
		return nts::tsp::error_t::SIGNATURE;
	// Цепочка сертификатов от подписывающего к издателю
	vector <vector <uint8_t>> chain;
	// Если цепочка не построена
	if(!::__nts_chain__(signedData.certificates(), *signerCertificate, chain))
		// Выводим отказ построения цепочки
		return nts::tsp::error_t::CHAIN;
	// Если цепочка не доверена на время составления метки
	if(::__nts_chain_trust__(chain, store, stamp) != nts::tsp::error_t::NONE)
		// Выводим отказ недоверия цепочке
		return nts::tsp::error_t::CHAIN;
	// Кладём сертификат подписавшего в накопитель
	certificate.assign(static_cast <const uint8_t *> (signerCertificate->data), static_cast <const uint8_t *> (signerCertificate->data) + signerCertificate->size);
	// Отдаём время составления метки
	genTime = stamp;
	// Выводим успешность проверки
	return nts::tsp::error_t::NONE;
}

/**
 * @brief Метод получения текущего времени сервиса меток времени
 *
 * @param time текущее время в секундах от начала эпохи
 * @return     признак того, что время получено
 *
 */
bool nts::tsp::Anchor::now(uint64_t & time) noexcept {
	// Сообщение запроса времени: случайные октеты
	uint8_t message[32];
	// Если случайность не набрана
	if(!entropy::bytes(message, sizeof(message)))
		// Выводим отказ получения времени
		return false;
	// Токен метки времени на случайное сообщение
	vector <uint8_t> signature;
	// Если метка не получена
	if(!this->sign(message, sizeof(message), signature))
		// Выводим отказ получения времени
		return false;
	// Отпечаток случайного сообщения
	vector <uint8_t> imprint;
	// Если отпечаток не посчитан
	if(!::__nts_imprint__(message, sizeof(message), imprint))
		// Выводим отказ получения времени
		return false;
	// Время составления метки
	int64_t genTime = 0;
	// Сертификат подписавшего сервис
	vector <uint8_t> certificate;
	// Если токен не прошёл проверку
	if(tsp::verify(view_t(signature.data(), signature.size()), view_t(imprint.data(), imprint.size()), view_t(), this->_store, genTime, certificate) != nts::tsp::error_t::NONE)
		// Выводим отказ получения времени
		return false;
	// Если время составления метки отрицательно
	if(genTime < 0)
		// Выводим отказ негодного времени
		return false;
	// Отдаём текущее время сервиса
	time = static_cast <uint64_t> (genTime);
	// Выводим успешность получения времени
	return true;
}
/**
 * @brief Метод получения сертификата проверки подписавшего сервис
 *
 * @return сертификат подписавшего сервис в кодировке DER
 *
 */
const vector <uint8_t> & nts::tsp::Anchor::certificate() const noexcept {
	// Выводим сертификат подписавшего сервис
	return this->_certificate;
}
/**
 * @brief Метод подписи сообщения доказательства токеном метки времени
 *
 * @param message   сообщение доказательства
 * @param size      размер сообщения в октетах
 * @param signature накопитель, в который кладётся токен в кодировке DER
 * @return          признак того, что сообщение подписано
 *
 */
bool nts::tsp::Anchor::sign(const void * message, const size_t size, vector <uint8_t> & signature) noexcept {
	// Если транспорт не подан либо сообщение пусто
	if(this->_transport == nullptr || message == nullptr || size == 0)
		// Выводим отказ подписи
		return false;
	// Отпечаток сообщения SHA-256
	vector <uint8_t> imprint;
	// Если отпечаток не посчитан
	if(!::__nts_imprint__(message, size, imprint))
		// Выводим отказ подписи
		return false;
	// Случайное число запроса
	uint8_t nonce[8];
	// Если случайность не набрана
	if(!entropy::bytes(nonce, sizeof(nonce)))
		// Выводим отказ подписи
		return false;
	// Снимаем старший бит: случайное число обязано быть положительным
	nonce[0] &= 0x7F;
	// Запрос метки времени в кодировке DER
	vector <uint8_t> request;
	// Если запрос не собран
	if(tsp::request(view_t(imprint.data(), imprint.size()), view_t(nonce, sizeof(nonce)), request) != nts::tsp::error_t::NONE)
		// Выводим отказ подписи
		return false;
	// Ответ сервиса времени в кодировке DER
	vector <uint8_t> response;
	// Если обмен не состоялся
	if(!this->_transport(view_t(request.data(), request.size()), response, this->_context))
		// Выводим отказ подписи
		return false;
	// Элемент записи TimeStampResp
	asn1::element_t info;
	// Разборщик записи TimeStampResp
	asn1::reader_t outer(view_t(response.data(), response.size()));
	// Если запись TimeStampResp не разобрана
	if(!outer.next(asn1::tag_t::SEQUENCE, info))
		// Выводим отказ подписи
		return false;
	// Элемент записи состояния PKIStatusInfo
	asn1::element_t status;
	// Разборщик тела записи TimeStampResp
	asn1::reader_t fields = outer.enter(info);
	// Если запись состояния не разобрана
	if(!fields.next(asn1::tag_t::SEQUENCE, status))
		// Выводим отказ подписи
		return false;
	// Состояние ответа сервиса
	int64_t state = -1;
	// Элемент числа состояния
	asn1::element_t number;
	// Разборщик записи состояния
	asn1::reader_t statusFields = fields.enter(status);
	// Если состояние не разобрано либо сервис отказал
	if(!statusFields.next(asn1::tag_t::INTEGER, number) || asn1::integer(number, state) != asn1::error_t::NONE || (state != 0 && state != 1))
		// Выводим отказ подписи
		return false;
	// Элемент токена метки времени
	asn1::element_t token;
	// Если токен не подан
	if(!fields.next(token))
		// Выводим отказ подписи
		return false;
	// Время составления метки
	int64_t genTime = 0;
	// Сертификат подписавшего сервис
	vector <uint8_t> certificate;
	// Если токен не прошёл проверку
	if(tsp::verify(token.element, view_t(imprint.data(), imprint.size()), view_t(nonce, sizeof(nonce)), this->_store, genTime, certificate) != nts::tsp::error_t::NONE)
		// Выводим отказ подписи
		return false;
	// Запоминаем сертификат подписавшего сервис
	this->_certificate = certificate;
	// Кладём токен в накопитель подписи
	signature.assign(static_cast <const uint8_t *> (token.element.data), static_cast <const uint8_t *> (token.element.data) + token.element.size);
	// Выводим успешность подписи
	return true;
}
/**
 * @brief Метод проверки токена метки времени против сообщения
 *
 * @param message   сообщение доказательства
 * @param size      размер сообщения в октетах
 * @param signature токен метки времени в кодировке DER
 * @return          признак того, что токен верен
 *
 */
bool nts::tsp::Anchor::check(const void * message, const size_t size, const vector <uint8_t> & signature) noexcept {
	// Если сообщение пусто либо токен пуст
	if(message == nullptr || size == 0 || signature.empty())
		// Выводим отказ проверки
		return false;
	// Отпечаток сообщения SHA-256
	vector <uint8_t> imprint;
	// Если отпечаток не посчитан
	if(!::__nts_imprint__(message, size, imprint))
		// Выводим отказ проверки
		return false;
	// Время составления метки
	int64_t genTime = 0;
	// Сертификат подписавшего сервис
	vector <uint8_t> certificate;
	// Если токен не прошёл проверку
	if(tsp::verify(view_t(signature.data(), signature.size()), view_t(imprint.data(), imprint.size()), view_t(), this->_store, genTime, certificate) != nts::tsp::error_t::NONE)
		// Выводим отказ проверки
		return false;
	// Запоминаем сертификат подписавшего сервис
	this->_certificate = certificate;
	// Выводим успешность проверки
	return true;
}
/**
 * @brief Конструктор класса Anchor
 *
 * @param transport функция обмена с сервисом времени
 * @param context   указатель сведений потребителя
 * @param store     склад доверенных сертификатов цепочки сервиса
 *
 */
nts::tsp::Anchor::Anchor(const transport_t transport, void * context, const trust::store_t & store) noexcept :
 _store(store), _transport(::move(transport)), _context(context) {}
