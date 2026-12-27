/**
 * @file message.cpp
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
 * @brief Пример работы с сообщениями подтверждения подлинности — подписание владения
 *        ключом сертификата, проверка этой подписи встречной стороной и выработка
 *        завершения рукопожатия
 *
 * @details Здесь сходятся вместе обе половины библиотеки: криптография подписывает, а
 *          протокол укладывает подписанное в сообщение. Между ними лежит место, где
 *          ошибиться легче всего, - запись подписи: протокол велит писать обе её половины
 *          младшим разрядом вперёд, а модуль подписи работает с обратной записью
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные модули
 */
#include <vector>
#include <cstring>
#include <iomanip>
#include <iostream>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "sign/gost.hpp"
#include "math/number.hpp"
#include "entropy/entropy.hpp"
#include "schedule/schedule.hpp"
#include "curve/parameters.hpp"
#include "digest/streebog.hpp"
#include "../../include/message/message.hpp"
#include "../../include/handshake/handshake.hpp"

/**
 * Используем стандартное пространство имён
 */
using namespace std;

/**
 * Подписываемся на пространство имён библиотеки
 */
using namespace nts;

/**
 * @brief Пространство имён образца
 *
 */
namespace {
	/**
	 * @brief Схема подписи владения ключом сертификата образца
	 *
	 * @details Подпись на кривой набора параметров A длиной 256 разрядов
	 *
	 */
	static const extension::scheme_t SCHEME = extension::scheme_t::S256A;

	/**
	 * @brief Функция вывода области байтов шестнадцатеричной записью
	 *
	 * @param title заголовок выводимой области байтов
	 * @param data  выводимая область байтов
	 * @param size  размер выводимой области байтов
	 *
	 */
	void __nts_print__(const char * title, const uint8_t * data, const size_t size) noexcept {
		// Выводим заголовок области байтов
		cout << title << ": ";
		/**
		 * Перебираем байтов выводимой области
		 */
		for(size_t i = 0; i < size; i++)
			// Выводим очередной байт шестнадцатеричной записью
			cout << hex << setw(2) << setfill('0') << static_cast <uint32_t> (data[i]);
		// Переводим строки за областью байтов
		cout << dec << endl;
	}
};

/**
 * @brief Функция запуска приложения
 *
 * @param argc длина массива параметров
 * @param argv массив параметров
 * @return     код выхода из приложения
 *
 */
int main(int argc, char * argv[]) noexcept {
	// Объект эллиптической кривой схемы подписи
	curve::curve_t curve;
	// Не используем параметры приложения
	(void) argc;
	// Не используем параметры приложения
	(void) argv;
	// Если кривую схемы подписи завести не удалось
	if(!curve::parameters(extension::curve(SCHEME), curve)){
		// Выводим сообщение об отказе заведения кривой
		cout << "Failed to set up the signature scheme curve" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим опознаватель кривой схемы подписи
	cout << "Scheme curve        : " << extension::curve(SCHEME) << endl;
	// Объект электронной подписи владения ключом
	sign::gost_t sign;
	// Заводим подписи на кривой схемы
	sign.start(curve);
	// Вырабатываемое случайное число закрытого ключа подписи
	math::number_t number;
	// Закрытый ключ подписи владения ключом
	uint8_t secret[64];
	// Если закрытый ключ подписи выработать не удалось
	if(!entropy::number(curve.order(), number)){
		// Выводим сообщение об отказе выработки закрытого ключа
		cout << "Failed to produce the private key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Записываем выработанного закрытого ключа строкой байтов
	curve.order().store(number, secret, curve.size());
	// Устанавливаем закрытого ключа подписи
	sign.secret(view_t(secret, curve.size()));
	// Хеш переписки рукопожатия на миг подписания
	uint8_t transcript[32];
	/**
	 * Вырабатываем хеша переписки рукопожатия
	 *
	 * @note В настоящей связи хеш берётся от всех сообщений рукопожатия подряд: здесь
	 *       он взят от строки лишь затем, чтобы образец обошёлся без рукопожатия
	 *
	 */
	digest::streebog(digest::type_t::SHORT, view_t(reinterpret_cast <const uint8_t *> ("handshake transcript"), 40), transcript, sizeof(transcript));
	// Выводим хеш переписки рукопожатия
	::__nts_print__("Transcript hash  ", transcript, sizeof(transcript));
	// Накопитель, в который складывается подписываемое содержимое
	vector <uint8_t> content;
	/**
	 * Составляем подписываемого содержимого владения ключом
	 *
	 * @note Подписывается не хеш переписки сам по себе: пробелами подпись отделяется от
	 *       подписей предыдущих изданий протокола, а названием назначения - подпись
	 *       сервера от подписи клиента
	 *
	 */
	if(message::content(view_t(transcript, sizeof(transcript)), true, content) != message::error_t::NONE){
		// Выводим сообщение об отказе составления содержимого
		cout << "Failed to build the content to sign" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим длину подписываемого содержимого
	cout << "To be signed        : " << content.size() << " bytes" << endl;
	// Место, в которое помещается хеш подписываемого содержимого
	uint8_t digest[32];
	/**
	 * Хешируем подписываемого содержимого
	 *
	 * @note Хеш берётся записью вектором: стандарт подписи толкует его числом
	 *
	 */
	digest::streebog(digest::type_t::SHORT, view_t(content.data(), content.size()), digest, sizeof(digest), digest::order_t::VECTOR);
	// Место, в которое помещается подпись владения ключом
	uint8_t signature[128];
	// Если подписать владение ключом сертификата не удалось
	if(!sign.make(view_t(digest, sizeof(digest)), signature)){
		// Выводим сообщение об отказе подписания владения ключом
		cout << "Failed to sign the key possession" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Определяем длину подписи владения ключом сертификата
	const size_t length = (curve.size() * 2);
	// Выводим подпись владения ключом в записи модуля подписи
	::__nts_print__("Signature, numbers  ", signature, length);
	// Место, в которое помещается подпись в записи протокола
	uint8_t wire[128];
	/**
	 * Обращаем записи подписи владения ключом
	 *
	 * @note Раздел 5.3 описания наборов велит писать обе половины подписи младшим
	 *       разрядом вперёд: без обращения собеседник подпись отвергнет, и разобраться
	 *       в этом отказе будет непросто - он ничем не отличается от подписи подделанной
	 *
	 */
	if(message::reverse(view_t(signature, length), wire) != message::error_t::NONE){
		// Выводим сообщение об отказе обращения записи подписи
		cout << "Failed to reverse the signature record" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим подпись владения ключом в записи протокола
	::__nts_print__("Signature, protocol ", wire, length);
	// Составляемое сообщение подписи владения ключом
	message::verify_t verify;
	// Устанавливаем схему подписи владения ключом сертификата
	verify.scheme = SCHEME;
	// Устанавливаем значение подписи владения ключом сертификата
	verify.signature = view_t(wire, length);
	// Накопитель, в который складывается тело сообщения подписи
	vector <uint8_t> body;
	// Составляем тела сообщения подписи владения ключом
	message::build(verify, body);
	// Объект составителя исходящих сообщений рукопожатия
	handshake::writer_t writer;
	// Составляем сообщения подписи владения ключом
	writer.push(handshake::type_t::VERIFY, view_t(body.data(), body.size()));
	// Получаем составленное сообщение подписи владения ключом
	const view_t sample = writer.data();
	// Выводим длину составленного сообщения подписи
	cout << "Message length      : " << sample.size << " bytes" << endl;
	// Обвязка принятого сообщения подписи владения ключом
	handshake::header_t header;
	// Разбираем обвязки принятого сообщения
	handshake::parse(sample, header);
	// Разобранное сообщение подписи владения ключом
	message::verify_t parsed;
	// Если тело принятого сообщения разобрать не удалось
	if(message::parse(view_t(sample.data + handshake::HANDSHAKE_HEADER, header.size), parsed) != message::error_t::NONE){
		// Выводим сообщение об отказе разбора сообщения
		cout << "Failed to parse the signature message" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Место, в которое помещается обращённая обратно подпись
	uint8_t restored[128];
	// Обращаем записи принятой подписи обратно
	message::reverse(parsed.signature, restored);
	// Если подпись владения ключом сертификата не сошлась
	if(!sign.check(view_t(digest, sizeof(digest)), view_t(restored, parsed.signature.size))){
		// Выводим сообщение об отказе проверки подписи
		cout << "Key possession signature did not match" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим сообщение об успешной проверке подписи владения ключом
	cout << "Signature check   : signature matched" << endl;
	// Ключ выработки завершения рукопожатия
	uint8_t key[schedule::SCHEDULE_SECRET];
	// Значение направления связи, из которого выводится ключ завершения
	uint8_t traffic[schedule::SCHEDULE_SECRET];
	// Вырабатываем значения направления связи
	entropy::bytes(traffic, sizeof(traffic));
	/**
	 * Выводим ключа выработки завершения рукопожатия
	 *
	 * @note Ключ этот выводится расписанием ключей меткою «finished» из значения
	 *       направления связи - того же, из которого выведены ключ и вектор замены
	 *
	 */
	if(!schedule::derive(view_t(traffic, sizeof(traffic)), view_t(reinterpret_cast <const uint8_t *> ("finished"), 8), view_t(nullptr, 0), key, sizeof(key))){
		// Выводим сообщение об отказе вывода ключа завершения
		cout << "Failed to derive the finish key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Место, в которое помещается тело сообщения завершения рукопожатия
	uint8_t finished[32];
	// Вырабатываем тела сообщения завершения рукопожатия
	if(message::finished(view_t(key, sizeof(key)), view_t(transcript, sizeof(transcript)), finished) != message::error_t::NONE){
		// Выводим сообщение об отказе выработки завершения
		cout << "Failed to produce the handshake finish" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим тело сообщения завершения рукопожатия
	::__nts_print__("Finish             ", finished, sizeof(finished));
	// Место, в которое помещается завершение встречной стороны
	uint8_t incoming[32];
	// Вырабатываем завершения рукопожатия встречной стороной
	message::finished(view_t(key, sizeof(key)), view_t(transcript, sizeof(transcript)), incoming);
	/**
	 * Сличаем завершений рукопожатия сторон
	 *
	 * @note Сличение ведётся за постоянное время: время сличения не выдаёт, сколько
	 *       байтов принятого завершения сошлось
	 *
	 */
	if(message::compare(view_t(finished, sizeof(finished)), view_t(incoming, sizeof(incoming))))
		// Выводим сообщение о схождении завершений рукопожатия сторон
		cout << "Comparison          : parties saw the same transcript" << endl;
	// Портим один байт хеша переписки рукопожатия
	transcript[0] = static_cast <uint8_t> (transcript[0] ^ 0x01);
	// Вырабатываем завершения на подменённой переписке
	message::finished(view_t(key, sizeof(key)), view_t(transcript, sizeof(transcript)), incoming);
	// Если завершение на подменённой переписке разошлось
	if(!message::compare(view_t(finished, sizeof(finished)), view_t(incoming, sizeof(incoming))))
		// Выводим сообщение о расхождении завершений на подменённой переписке
		cout << "Transcript tampering: finishes mismatched" << endl;
	// Выходим из приложения с признаком успеха
	return EXIT_SUCCESS;
}
