/**
 * @file vault.cpp
 * @date 2026-09-17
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
 * @brief Пример работы с укрытым хранилищем ключевого материала — участок с одним владельцем,
 *        набор байтов над хранилищем, честный доклад об укрытии и требование укрытия
 *
 * @details Ключ, живущий между вызовами, не должен лежать в обычной куче: хранилище берёт
 *          память у системы напрямую, запрещает ей подкачку, укрывает от снимков памяти и
 *          затирает при освобождении. Что из этого состоялось на деле - говорит shelter()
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
#include "sys/vault.hpp"
#include "entropy/entropy.hpp"

/**
 * Используем стандартное пространство имён
 */
using namespace std;

/**
 * Подписываемся на пространство имён библиотеки
 */
using namespace nts;

/**
 * @brief Служебные объекты образца
 *
 */
namespace {
	/**
	 * @brief Функция печати области байтов шестнадцатеричной записью
	 *
	 * @param title подпись
	 * @param data  область байтов
	 * @param size  длина области
	 *
	 */
	void __nts_print__(const char * title, const uint8_t * data, const size_t size) noexcept {
		// Печатаем подпись
		cout << title << ": ";
		/**
		 * Перебираем байтов
		 */
		for(size_t i = 0; i < size; i++)
			// Печатаем байт
			cout << hex << setw(2) << setfill('0') << static_cast <uint32_t> (data[i]);
		// Завершаем строку
		cout << dec << endl;
	}
	/**
	 * @brief Функция печати сведений об укрытии
	 *
	 * @param shelter сведения об укрытии
	 *
	 */
	void __nts_report__(const sys::shelter_t & shelter) noexcept {
		// Печатаем, что состоялось на деле
		cout << "Vault: swapping disabled - " << (shelter.wired ? "yes" : "no")
		     // Продолжаем сведения об укрытии: снимки памяти
		     << ", hidden from memory snapshots - " << (shelter.hidden ? "yes" : "no")
		     // Продолжаем сведения об укрытии: наследник после fork
		     << ", passed to the child wiped - " << (shelter.forked ? "yes" : "no") << endl;
	}
};

/**
 * @brief Функция точки входа образца
 *
 * @param argc число доводов
 * @param argv доводы
 * @return     код завершения: нуль при успехе
 *
 */
int main(int argc, char * argv[]) noexcept {
	// Доводы образцу не нужны
	(void) argc;
	// Не используем доводы приложения
	(void) argv;
	// Хранилище процесса: одно на всех, куски по 64 КБ
	sys::vault_t & vault = sys::Vault::instance();
	/**
	 * Участок с одним владельцем: заводится обнулённым, разрушением возвращается
	 * хранилищу затёртым; копировать нельзя, переносить можно
	 */
	sys::secret_t key;
	// Если участок под ключ завести не удалось
	if(!key.reserve(32)){
		// Печатаем отказ
		cout << "Region storage did not provide" << endl;
		// Выходим с отказом
		return EXIT_FAILURE;
	}
	// Заполняем ключ энтропией прямо в укрытой памяти, минуя кучу и стек
	if(!entropy::bytes(key.data(), key.size()))
		// Выходим с отказом
		return EXIT_FAILURE;
	// Печатаем ключ
	::__nts_print__("Key in vaulted memory", key.data(), key.size());
	// Печатаем, что состоялось на деле: понижение не отказ, но и не молчание
	::__nts_report__(vault.shelter());
	// Адрес участка: понадобится показать затирание
	const uint8_t * address = key.data();
	// Переносим владение: прежний владелец пуст, участок тот же
	sys::secret_t owner(::move(key));
	// Печатаем итог переноса
	cout << "After move: previous owner has " << key.size() << " bytes, new owner " << owner.size() << ", same address - " << ((owner.data() == address) ? "yes" : "no") << endl;
	// Возвращаем участок хранилищу: он затирается в момент возврата
	owner.release();
	// Берём участок той же длины: хранилище отдаёт только что возвращённый, и он нулевой
	uint8_t * again = static_cast <uint8_t *> (vault.take(32));
	// Если участок выдан
	if(again != nullptr){
		// Печатаем итог затирания
		cout << "Re-issuing the same region: " << ((again == address) ? "same address" : "different address") << ", first byte " << static_cast <uint32_t> (again[0]) << endl;
		// Возвращаем участок
		vault.give(again, 32);
	}
	/**
	 * Набор байтов над хранилищем: обычный vector, чья память - участок хранилища;
	 * освобождение затирает. Так хранятся ключи билетов и заранее разделённые ключи
	 */
	sys::bytes_t preshared;
	// Текст ключа
	const char * text = "a pre-shared key of sufficient length";
	// Переносим ключ в укрытую память
	preshared.assign(reinterpret_cast <const uint8_t *> (text), reinterpret_cast <const uint8_t *> (text) + ::strlen(text));
	// Печатаем длину набора и число кусков хранилища
	cout << "Array over storage: " << preshared.size() << " bytes, storage chunks: " << vault.chunks() << endl;
	/**
	 * Требование укрытия: кому понижение непозволительно, тот включает его - тогда кусок
	 * без запрета подкачки не принимается и запрос отвечается отказом, а связь без участка
	 * негодна с рождения
	 */
	vault.demand(true);
	// Печатаем требование
	cout << "Vault requirement enabled: " << (vault.demand() ? "yes" : "no") << endl;
	// Снимаем требование: образцу оно больше не нужно
	vault.demand(false);
	// Выходим с успехом
	return EXIT_SUCCESS;
}
