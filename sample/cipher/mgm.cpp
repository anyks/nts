/**
 * @file mgm.cpp
 * @date 2026-11-11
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
 * @brief Пример работы с режимом шифрования с проверкой целостности MGM (RFC 9058) —
 *        разовое наложение защиты и поточный ход кусками произвольной длины
 *
 * @details Поток не знает, какими кусками к нему придут данные: связанные данные
 *          подаются вызовами associate до первого куска сообщения, само сообщение —
 *          вызовами encrypt либо decrypt, а метка снимается вызовом finish либо
 *          сличается вызовом verify. Разовые encrypt и decrypt выражены тем же
 *          потоком, оттого нарезка на итог не влияет. Расшифрованное потоком
 *          сообщение нельзя считать подлинным до схождения метки: verify сличает её
 *          за постоянное время и лишь тогда поток закрывается
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Стандартные модули
 */
#include <cstring>
#include <iomanip>
#include <iostream>

/**
 * Подключаем заголовочные файлы проекта
 */
#include "sys/wipe.hpp"
#include "cipher/mgm.hpp"
#include "cipher/kuznyechik.hpp"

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
	// Не используем параметры приложения
	(void) argc;
	// Не используем параметры приложения
	(void) argv;
	// Ключ шифрования «Кузнечика» образца
	uint8_t secret[cipher::KUZNYECHIK_KEY];
	// Начальное заполнение счётчика длиной в блок шифра
	uint8_t nonce[cipher::KUZNYECHIK_BLOCK];
	/**
	 * Заполняем ключа шифрования и начального заполнения счётчика
	 */
	for(size_t i = 0; i < sizeof(secret); i++){
		// Заполняем очередной байт ключа шифрования
		secret[i] = static_cast <uint8_t> ((i * 7) + 1);
		// Заполняем очередной байт начального заполнения счётчика, пока оно короче ключа
		if(i < sizeof(nonce))
			// Заполняем очередной байт начального значения счётчика
			nonce[i] = static_cast <uint8_t> ((i * 11) + 3);
	}
	/**
	 * Старший разряд начального заполнения счётчика занят самим режимом: им разделяются
	 * ветвь выработки гаммы и ветвь выработки метки целостности, оттого он обязан быть нулём
	 */
	nonce[0] = static_cast <uint8_t> (nonce[0] & 0x7F);
	// Объект блочного шифра «Кузнечик»
	cipher::kuznyechik_t base;
	// Если ключ шифрования установить не удалось
	if(!base.key(view_t(secret, sizeof(secret)))){
		// Выводим сообщение об отказе установки ключа
		cout << "Failed to set the encryption key" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	/**
	 * Описываем базовый алгоритм блочного шифрования для режима работы
	 *
	 * @note Описание это и есть вся связь режима с шифром: тот же код режима работает
	 *       и с «Магмой», разница лишь в длине блока и длине начального заполнения
	 *
	 */
	const cipher::block_t block(base);
	// Защищаемые лишь меткой связанные данные
	const char * header = "Record header";
	// Шифруемое сообщение образца
	const char * message = "Message protected by MGM mode as a whole";
	// Получаем длину связанных данных без завершающего нуля
	const size_t headlen = ::strlen(header);
	// Получаем длину шифруемого сообщения
	const size_t length = ::strlen(message);
	// Место, в которое помещается шифртекст разового хода
	uint8_t whole[128];
	// Место, в которое помещается шифртекст поточного хода
	uint8_t stream[128];
	// Место, в которое помещается открытый текст после расшифрования
	uint8_t back[128];
	// Метка целостности разового хода и метка целостности поточного хода
	uint8_t tag[cipher::KUZNYECHIK_BLOCK], flow[cipher::KUZNYECHIK_BLOCK];
	/**
	 * Разовое наложение защиты: связанные данные и сообщение подаются одним вызовом
	 */
	cipher::galois_t mode;
	// Запускаем режима работы
	if(!mode.start(block, view_t(nonce, sizeof(nonce)))){
		// Выводим сообщение об отказе запуска режима
		cout << "Failed to start MGM mode" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Зашифровываем сообщение разово с выработкой метки целостности
	if(!mode.encrypt(view_t(reinterpret_cast <const uint8_t *> (header), headlen),
		view_t(reinterpret_cast <const uint8_t *> (message), length), whole, tag)){
		// Выводим сообщение об отказе зашифрования
		cout << "Failed to encrypt the message one-shot" << endl;
		// Выходим из приложения с признаком отказа
		return EXIT_FAILURE;
	}
	// Выводим шифртекст разового хода
	::__nts_print__("One-shot ciphertext  ", whole, length);
	// Выводим метку целостности разового хода
	::__nts_print__("One-shot tag         ", tag, sizeof(tag));
	/**
	 * Поточное наложение защиты на той же паре: связанные данные подаются двумя кусками,
	 * сообщение — кусками по семь байтов, то есть длина куска не кратна блоку шифра
	 */
	cipher::galois_t sender;
	// Запускаем режима работы поточного зашифрования
	sender.start(block, view_t(nonce, sizeof(nonce)));
	// Подаём первой половины связанных данных
	sender.associate(view_t(reinterpret_cast <const uint8_t *> (header), headlen / 2));
	// Подаём остатка связанных данных
	sender.associate(view_t(reinterpret_cast <const uint8_t *> (header) + (headlen / 2), headlen - (headlen / 2)));
	/**
	 * Зашифровываем сообщения кусками по семь байтов
	 */
	for(size_t offset = 0; offset < length; offset += 7){
		// Определяем длину очередного куска сообщения
		const size_t count = (((length - offset) < 7) ? (length - offset) : 7);
		// Зашифровываем очередного куска сообщения
		sender.encrypt(view_t(reinterpret_cast <const uint8_t *> (message) + offset, count), stream + offset);
	}
	// Завершаем поточного зашифрования выработкой метки целостности
	sender.finish(flow);
	// Выводим метку целостности поточного хода
	::__nts_print__("Streaming tag        ", flow, sizeof(flow));
	/**
	 * Нарезка на итог не влияет: разовые зашифрование и расшифрование выражены тем же
	 * потоком, оттого метки и шифртексты обоих ходов обязаны совпасть байт в байт
	 */
	cout << "Run tags equal       : " << ((::memcmp(tag, flow, sizeof(tag)) == 0) ? "yes" : "no") << endl;
	// Выводим признак равенства шифртекстов обоих ходов
	cout << "Ciphertexts equal    : " << ((::memcmp(whole, stream, length) == 0) ? "yes" : "no") << endl;
	/**
	 * Поточное снятие защиты: шифртекст подаётся кусками по пять байтов, метка сличается
	 * на завершении
	 */
	cipher::galois_t receiver;
	// Запускаем режима работы поточного расшифрования
	receiver.start(block, view_t(nonce, sizeof(nonce)));
	// Подаём связанных данных одним куском
	receiver.associate(view_t(reinterpret_cast <const uint8_t *> (header), headlen));
	/**
	 * Расшифровываем шифртекста кусками по пять байтов
	 */
	for(size_t offset = 0; offset < length; offset += 5){
		// Определяем длину очередного куска шифртекста
		const size_t count = (((length - offset) < 5) ? (length - offset) : 5);
		// Расшифровываем очередного куска шифртекста
		receiver.decrypt(view_t(whole + offset, count), back + offset);
	}
	// Сличаем метки целостности, которым поток закрывается
	if(receiver.verify(view_t(tag, sizeof(tag)))){
		// Выводим расшифрованное поточным ходом сообщение
		cout << "Plaintext           : " << string(reinterpret_cast <const char *> (back), length) << endl;
	// Если метка целостности не сошлась
	} else
		// Выводим сообщение о расхождении метки целостности
		cout << "Integrity tag did not match, plaintext not authentic" << endl;
	/**
	 * Порча последнего байта шифртекста: метка обязана не сойтись, а расшифрованный
	 * поток не вправе считаться подлинным
	 */
	whole[length - 1] = static_cast <uint8_t> (whole[length - 1] ^ 0x01);
	// Объект режима проверки порченого шифртекста
	cipher::galois_t broken;
	// Запускаем режима работы проверки порченого шифртекста
	broken.start(block, view_t(nonce, sizeof(nonce)));
	// Подаём связанных данных потока проверки
	broken.associate(view_t(reinterpret_cast <const uint8_t *> (header), headlen));
	// Расшифровываем порченого шифртекста одним куском
	broken.decrypt(view_t(whole, length), back);
	// Выводим признак схождения метки на порченом шифртексте
	cout << "Tag on corruption    : " << (broken.verify(view_t(tag, sizeof(tag))) ? "matched" : "did not match") << endl;
	/**
	 * Начальное заполнение счётчика годится на одно зашифрование: повтор на том же
	 * заполнении раскрывает сумму открытых текстов, оттого следующее зашифрование
	 * дозволяется лишь после смены заполнения вызовом restart
	 */
	cipher::galois_t spent;
	// Запускаем режима работы на израсходованном заполнении
	spent.start(block, view_t(nonce, sizeof(nonce)));
	// Зашифровываем сообщение впервые
	spent.encrypt(view_t(reinterpret_cast <const uint8_t *> (message), length), stream);
	// Снимаем метки целостности первого зашифрования
	spent.finish(flow);
	// Выводим признак отказа повторного зашифрования на том же заполнении
	cout << "Repeat rejected      : " << (spent.encrypt(view_t(reinterpret_cast <const uint8_t *> (message), length), stream) ? "no" : "yes") << endl;
	// Сменяем начальное заполнение счётчика без смены шифра
	nonce[sizeof(nonce) - 1] = static_cast <uint8_t> (nonce[sizeof(nonce) - 1] ^ 0x01);
	// Выводим признак успешности смены начального заполнения счётчика
	cout << "Nonce changed        : " << (spent.restart(view_t(nonce, sizeof(nonce))) ? "yes" : "no") << endl;
	// Зашифровываем сообщения на новом начальном заполнении счётчика
	spent.encrypt(view_t(reinterpret_cast <const uint8_t *> (message), length), stream);
	// Выводим признак успешности завершения зашифрования на новом заполнении
	cout << "Encryption after     : " << (spent.finish(flow) ? "yes" : "no") << endl;
	// Затираем ключа шифрования
	sys::wipe(secret, sizeof(secret));
	// Затираем начального заполнения счётчика
	sys::wipe(nonce, sizeof(nonce));
	// Выходим из приложения с признаком успеха
	return EXIT_SUCCESS;
}
