/**
 * @file prose.cpp
 * @date 2026-12-04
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
 * @brief Проверки кодека связного текста
 *
 * @details Векторы потокового rANS-эталона, круг кодирования и разбора на
 *          случайных длинах и граничных узорах, обратимость переноса строк,
 *          строгие отказы разбора: посторонний знак, запрещённый переход,
 *          хвост вне диапазона и обрыв записи
 *
 * @copyright Copyright © 2026
 *
 */

/**
 * Подключаем заголовочные файлы проекта
 */
#include <main.hpp>
#include "codec/prose.hpp"

/**
 * Подписываемся на пространство имён библиотеки
 */
using namespace nts;

/**
 * @brief Проверка векторов потокового эталона
 *
 */
TEST(ProseTest, Vectors) {
	// Векторы: длина данных и запись эталона; данные = (i * 37 + 11) % 256
	static const struct { size_t size; const char * text; } ROWS[] = {
		{0, "оагыиз!"},
		{1, "оагыиюс"},
		{2, "оонб.сея"},
		{3, "оне зскигта"},
		{16, "о , м. пами в вколюбр кцинсзвсвншчйй"},
		{64, "о стьспа ., пач аном скаеры. датвойкци прелызана ебитсти. развко говагиетаеторому ставо ототр , па чтусслода рох , пок имив енатказавору отслмкь?к"},
		{256, "о бисотрах вкри нопо аногорулчитктст дногру уче, зам, нозбитай то зднего денисров, ныв поду ло бяд ся вом , алада чих сутвсль длениязитазаторе триве з опения за им - . с птствканез вероризат роно ничах . спуленожннемы о - ретем. вотуеканы вы засае спращив прещинб. и допреци . венанежеизц, меише празывя ра, поволь , прме нн онязае жкрводтаядм сесятммиекрвымко ничим делятрича вачамоздлам содико , - . дерабыгле овкасетобрвее ся оо ом ия ван с сль какали ни д риий ча дносбанаи уше того - стсучиязаме мождло ав повтанинаначнения повометобожаленертвугой, дода по тых , чеаюу.э"}
	};
	/**
	 * Перебираем векторы
	 */
	for(const auto & row : ROWS){
		// Данные вектора
		vector <uint8_t> data(row.size);
		/**
		 * Заполняем данные формулой эталона
		 */
		for(size_t i = 0; i < row.size; i++)
			// Очередной байт данных
			data[i] = static_cast <uint8_t> ((i * 37 + 11) % 256);
		// Записываем кодирование
		string text;
		// Кодируем данные вектора
		ASSERT_TRUE(codec::prose::encode(view_t(data.data(), data.size()), text));
		// Сличаем запись с вектором
		ASSERT_EQ(text, string(row.text));
		// Разобранные байты
		vector <uint8_t> back;
		// Разбираем запись вектора
		ASSERT_TRUE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (row.text), ::strlen(row.text)), back));
		// Сличаем байты с данными вектора
		ASSERT_EQ(back, data);
	}
}
/**
 * @brief Проверка круга кодирования и разбора на случайных длинах
 *
 */
TEST(ProseTest, Roundtrip) {
	// Длины круга: граничные и случайные
	static const size_t SIZES[] = {0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 31, 63, 64, 100, 255, 256, 1000, 1024, 4096, 16384};
	// Состояние генератора
	uint32_t seed = 12345;
	/**
	 * Перебираем длины
	 */
	for(const size_t size : SIZES){
		/**
		 * Перебираем попытки на длину
		 */
		for(int trial = 0; trial < 3; trial++){
			// Данные попытки
			vector <uint8_t> data(size);
			/**
			 * Заполняем данные псевдослучайными байтами
			 */
			for(size_t i = 0; i < size; i++){
				// Шаг генератора mulberry32
				seed += 0x6D2B79F5;
				// Перемешивание состояния
				uint32_t mix = seed;
				// Первый проход перемешивания
				mix = ((mix ^ (mix >> 15)) * (mix | 1));
				// Второй проход перемешивания
				mix ^= (mix + ((mix ^ (mix >> 7)) * (mix | 61)));
				// Очередной байт данных
				data[i] = static_cast <uint8_t> ((mix ^ (mix >> 14)) >> 24);
			}
			// Записываем кодирование
			string text;
			// Кодируем данные
			ASSERT_TRUE(codec::prose::encode(view_t(data.data(), data.size()), text));
			// Разобранные байты
			vector <uint8_t> back;
			// Разбираем запись
			ASSERT_TRUE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (text.data()), text.size()), back));
			// Сличаем байты с данными
			ASSERT_EQ(back, data);
		}
	}
}
/**
 * @brief Проверка граничных узоров данных
 *
 */
TEST(ProseTest, Patterns) {
	// Длины узоров
	static const size_t SIZES[] = {1, 16, 1024, 16384};
	/**
	 * Перебираем длины
	 */
	for(const size_t size : SIZES){
		// Узор из нулей
		vector <uint8_t> zeros(size, 0);
		// Узор из единиц
		vector <uint8_t> ones(size, 255);
		// Узор монотонного счёта
		vector <uint8_t> counter(size);
		/**
		 * Заполняем монотонный узор
		 */
		for(size_t i = 0; i < size; i++)
			// Очередной байт счёта
			counter[i] = static_cast <uint8_t> (i % 256);
		/**
		 * Перебираем узоры
		 */
		for(const auto & data : {zeros, ones, counter}){
			// Записываем кодирование
			string text;
			// Кодируем узор
			ASSERT_TRUE(codec::prose::encode(view_t(data.data(), data.size()), text));
			// Разобранные байты
			vector <uint8_t> back;
			// Разбираем запись
			ASSERT_TRUE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (text.data()), text.size()), back));
			// Сличаем байты с узором
			ASSERT_EQ(back, data);
		}
	}
}
/**
 * @brief Проверка обратимости переноса строк
 *
 */
TEST(ProseTest, Wrap) {
	// Данные проверки
	vector <uint8_t> data(4096);
	/**
	 * Заполняем данные псевдослучайными байтами
	 */
	for(size_t i = 0; i < data.size(); i++)
		// Очередной байт данных
		data[i] = static_cast <uint8_t> ((i * 131 + 7) % 256);
	// Записываем кодирование
	string text;
	// Кодируем данные
	ASSERT_TRUE(codec::prose::encode(view_t(data.data(), data.size()), text));
	/**
	 * Перебираем ширины переноса
	 */
	for(const size_t width : {1, 8, 40, 80, 120}){
		// Запись с переносами
		string wrapped;
		// Переносим запись
		ASSERT_TRUE(codec::prose::wrap(text, wrapped, width));
		// Записываем безы переносов
		string unwrapped;
		// Снимаем переносы
		ASSERT_TRUE(codec::prose::unwrap(view_t(reinterpret_cast <const uint8_t *> (wrapped.data()), wrapped.size()), unwrapped));
		// Сличаем снятую запись с исходной
		ASSERT_EQ(unwrapped, text);
		// Разобранные байты
		vector <uint8_t> back;
		// Разбираем снятую запись
		ASSERT_TRUE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (unwrapped.data()), unwrapped.size()), back));
		// Сличаем байты с данными
		ASSERT_EQ(back, data);
	}
}
/**
 * @brief Проверка строгих отказов разбора
 *
 */
TEST(ProseTest, Rejects) {
	// Готовим вектор длины 16
	const string good = "о , м. пами в вколюбр кцинсзвсвншчйй";
	// Разобранные байты
	vector <uint8_t> back;
	// Посторонний знак латиницы в хвосте
	const string foreign = good + "X";
	// Отказ на постороннем знаке
	ASSERT_FALSE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (foreign.data()), foreign.size()), back));
	// Пробел в начале записи запрещён моделью
	const string leading = " " + good;
	// Отказ на ведущем пробеле
	ASSERT_FALSE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (leading.data()), leading.size()), back));
	// Двойной пробел запрещён моделью
	const size_t space = good.find(' ');
	// Запись с удвоенным пробелом
	const string doubled = good.substr(0, space) + " " + good.substr(space);
	// Отказ на двойном пробеле
	ASSERT_FALSE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (doubled.data()), doubled.size()), back));
	// Обрыв записи короче хвоста
	const string shorted = "оагы";
	// Отказ на короткой записи
	ASSERT_FALSE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (shorted.data()), shorted.size()), back));
	// Пустая запись
	ASSERT_FALSE(codec::prose::decode(view_t(nullptr, 0), back));
	// Пробел в хвосте: хвост строится без пробела
	const string tailSpace = "оагыиз ";
	// Отказ на пробеле в хвосте
	ASSERT_FALSE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (tailSpace.data()), tailSpace.size()), back));
	// Исходная запись разбирается
	ASSERT_TRUE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (good.data()), good.size()), back));
	// Байты вектора длины 16
	vector <uint8_t> data(16);
	/**
	 * Заполняем данные формулой эталона
	 */
	for(size_t i = 0; i < data.size(); i++)
		// Очередной байт данных
		data[i] = static_cast <uint8_t> ((i * 37 + 11) % 256);
	// Сличаем разобранные байты
	ASSERT_EQ(back, data);
}
/**
 * @brief Проверка отказов на пустом указателе при ненулевой длине
 *
 */
TEST(ProseTest, Nullptr) {
	// Записываем кодирование
	string text;
	// Отказ кодирования без данных
	ASSERT_FALSE(codec::prose::encode(view_t(nullptr, 4), text));
	// Разобранные байты
	vector <uint8_t> back;
	// Отказ разбора без записи
	ASSERT_FALSE(codec::prose::decode(view_t(nullptr, 4), back));
	// Записываем безы переносов
	string unwrapped;
	// Отказ снятия переносов без записи
	ASSERT_FALSE(codec::prose::unwrap(view_t(nullptr, 4), unwrapped));
}
/**
 * @brief Проверка векторов латинского алфавита
 *
 */
TEST(ProseTest, VectorsLatin) {
	// Векторы: длина данных и запись эталона; данные = (i * 37 + 11) % 256
	static const struct { size_t size; const char * text; } ROWS[] = {
		{0, "eerpzwyp"},
		{1, "eerpzw.s"},
		{2, "e stvubvct"},
		{3, "e r nttjsl!q"},
		{16, "e wauly r touthad orfilt ache eres isadmyhgl"}
	};
	/**
	 * Перебираем векторы
	 */
	for(const auto & row : ROWS){
		// Данные вектора
		vector <uint8_t> data(row.size);
		/**
		 * Заполняем данные формулой эталона
		 */
		for(size_t i = 0; i < row.size; i++)
			// Очередной байт данных
			data[i] = static_cast <uint8_t> ((i * 37 + 11) % 256);
		// Записываем кодирование
		string text;
		// Кодируем данные латиницей
		ASSERT_TRUE(codec::prose::encode(view_t(data.data(), data.size()), text, codec::prose::alphabet_t::LATIN));
		// Сличаем запись с вектором
		ASSERT_EQ(text, string(row.text));
		// Разобранные байты
		vector <uint8_t> back;
		// Разбираем запись латиницей
		ASSERT_TRUE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (row.text), ::strlen(row.text)), back, codec::prose::alphabet_t::LATIN));
		// Сличаем байты с данными вектора
		ASSERT_EQ(back, data);
	}
}
/**
 * @brief Проверка векторов японской каны
 *
 */
TEST(ProseTest, VectorsKana) {
	// Векторы: длина данных и запись эталона; данные = (i * 37 + 11) % 256
	static const struct { size_t size; const char * text; } ROWS[] = {
		{0, "ぁぁすナぱソ"},
		{1, "あぁうぬペガ"},
		{2, "あっあぁどげゅ"},
		{3, "あってするあザんカズ"},
		{16, "あるとさまればる。なぜかけぐをしたは、がでとし・をいうぁべアまシ"}
	};
	/**
	 * Перебираем векторы
	 */
	for(const auto & row : ROWS){
		// Данные вектора
		vector <uint8_t> data(row.size);
		/**
		 * Заполняем данные формулой эталона
		 */
		for(size_t i = 0; i < row.size; i++)
			// Очередной байт данных
			data[i] = static_cast <uint8_t> ((i * 37 + 11) % 256);
		// Записываем кодирование
		string text;
		// Кодируем данные каной
		ASSERT_TRUE(codec::prose::encode(view_t(data.data(), data.size()), text, codec::prose::alphabet_t::KANA));
		// Сличаем запись с вектором
		ASSERT_EQ(text, string(row.text));
		// Разобранные байты
		vector <uint8_t> back;
		// Разбираем запись каной
		ASSERT_TRUE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (row.text), ::strlen(row.text)), back, codec::prose::alphabet_t::KANA));
		// Сличаем байты с данными вектора
		ASSERT_EQ(back, data);
	}
}
/**
 * @brief Проверка векторов арабского алфавита
 *
 */
TEST(ProseTest, VectorsArabic) {
	// Векторы: длина данных и запись эталона; данные = (i * 37 + 11) % 256
	static const struct { size_t size; const char * text; } ROWS[] = {
		{0, "ااحمي،ض؟"},
		{1, "ااحمي،لف"},
		{2, "اتراجدثخىط"},
		{3, "اخالااوي،نجف"},
		{16, "ا الق . الية تت ما، العضادة . البي وفال الابحغ،اجي"}
	};
	/**
	 * Перебираем векторы
	 */
	for(const auto & row : ROWS){
		// Данные вектора
		vector <uint8_t> data(row.size);
		/**
		 * Заполняем данные формулой эталона
		 */
		for(size_t i = 0; i < row.size; i++)
			// Очередной байт данных
			data[i] = static_cast <uint8_t> ((i * 37 + 11) % 256);
		// Записываем кодирование
		string text;
		// Кодируем данные арабским
		ASSERT_TRUE(codec::prose::encode(view_t(data.data(), data.size()), text, codec::prose::alphabet_t::ARABIC));
		// Сличаем запись с вектором
		ASSERT_EQ(text, string(row.text));
		// Разобранные байты
		vector <uint8_t> back;
		// Разбираем запись арабским
		ASSERT_TRUE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (row.text), ::strlen(row.text)), back, codec::prose::alphabet_t::ARABIC));
		// Сличаем байты с данными вектора
		ASSERT_EQ(back, data);
	}
}
/**
 * @brief Проверка круга кодирования и разбора на всех алфавитах
 *
 */
TEST(ProseTest, RoundtripAll) {
	// Алфавиты круга
	static const codec::prose::alphabet_t ALPHABETS[] = {
		codec::prose::alphabet_t::CYRILLIC, codec::prose::alphabet_t::LATIN,
		codec::prose::alphabet_t::KANA, codec::prose::alphabet_t::ARABIC
	};
	// Длины круга: граничные и случайные
	static const size_t SIZES[] = {0, 1, 2, 3, 7, 16, 63, 64, 255, 1024, 4096, 16384};
	// Состояние генератора
	uint32_t seed = 987654321;
	/**
	 * Перебираем алфавиты
	 */
	for(const auto alphabet : ALPHABETS){
		/**
		 * Перебираем длины
		 */
		for(const size_t size : SIZES){
			/**
			 * Перебираем попытки на длину
			 */
			for(int trial = 0; trial < 2; trial++){
				// Данные попытки
				vector <uint8_t> data(size);
				/**
				 * Заполняем данные псевдослучайными байтами
				 */
				for(size_t i = 0; i < size; i++){
					// Шаг генератора mulberry32
					seed += 0x6D2B79F5;
					// Перемешивание состояния
					uint32_t mix = seed;
					// Первый проход перемешивания
					mix = ((mix ^ (mix >> 15)) * (mix | 1));
					// Второй проход перемешивания
					mix ^= (mix + ((mix ^ (mix >> 7)) * (mix | 61)));
					// Очередной байт данных
					data[i] = static_cast <uint8_t> ((mix ^ (mix >> 14)) >> 24);
				}
				// Записываем кодирование
				string text;
				// Кодируем данные выбранным алфавитом
				ASSERT_TRUE(codec::prose::encode(view_t(data.data(), data.size()), text, alphabet));
				// Разобранные байты
				vector <uint8_t> back;
				// Разбираем запись тем же алфавитом
				ASSERT_TRUE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (text.data()), text.size()), back, alphabet));
				// Сличаем байты с данными
				ASSERT_EQ(back, data);
			}
		}
	}
}
/**
 * @brief Проверка обратимости переноса на всех алфавитах
 *
 */
TEST(ProseTest, WrapAll) {
	// Алфавиты проверки
	static const codec::prose::alphabet_t ALPHABETS[] = {
		codec::prose::alphabet_t::CYRILLIC, codec::prose::alphabet_t::LATIN,
		codec::prose::alphabet_t::KANA, codec::prose::alphabet_t::ARABIC
	};
	// Данные проверки
	vector <uint8_t> data(2048);
	/**
	 * Заполняем данные псевдослучайными байтами
	 */
	for(size_t i = 0; i < data.size(); i++)
		// Очередной байт данных
		data[i] = static_cast <uint8_t> ((i * 131 + 7) % 256);
	/**
	 * Перебираем алфавиты
	 */
	for(const auto alphabet : ALPHABETS){
		// Записываем кодирование
		string text;
		// Кодируем данные выбранным алфавитом
		ASSERT_TRUE(codec::prose::encode(view_t(data.data(), data.size()), text, alphabet));
		/**
		 * Перебираем ширины переноса
		 */
		for(const size_t width : {1, 8, 40, 80}){
			// Запись с переносами
			string wrapped;
			// Переносим запись выбранным алфавитом
			ASSERT_TRUE(codec::prose::wrap(text, wrapped, width, alphabet));
			// Записываем безы переносов
			string unwrapped;
			// Снимаем переносы выбранным алфавитом
			ASSERT_TRUE(codec::prose::unwrap(view_t(reinterpret_cast <const uint8_t *> (wrapped.data()), wrapped.size()), unwrapped, alphabet));
			// Сличаем снятую запись с исходной
			ASSERT_EQ(unwrapped, text);
			// Разобранные байты
			vector <uint8_t> back;
			// Разбираем снятую запись
			ASSERT_TRUE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (unwrapped.data()), unwrapped.size()), back, alphabet));
			// Сличаем байты с данными
			ASSERT_EQ(back, data);
		}
	}
}
/**
 * @brief Проверка переключения алфавитов и отказа чужого алфавита
 *
 */
TEST(ProseTest, Switch) {
	// Алфавиты проверки
	static const codec::prose::alphabet_t ALPHABETS[] = {
		codec::prose::alphabet_t::CYRILLIC, codec::prose::alphabet_t::LATIN,
		codec::prose::alphabet_t::KANA, codec::prose::alphabet_t::ARABIC
	};
	// Данные проверки
	vector <uint8_t> data(64);
	/**
	 * Заполняем данные формулой эталона
	 */
	for(size_t i = 0; i < data.size(); i++)
		// Очередной байт данных
		data[i] = static_cast <uint8_t> ((i * 37 + 11) % 256);
	/**
	 * Перебираем алфавиты
	 */
	for(const auto alphabet : ALPHABETS){
		// Записываем кодирование
		string text;
		// Кодируем данные выбранным алфавитом
		ASSERT_TRUE(codec::prose::encode(view_t(data.data(), data.size()), text, alphabet));
		// Разобранные байты
		vector <uint8_t> back;
		// Разбираем запись тем же алфавитом
		ASSERT_TRUE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (text.data()), text.size()), back, alphabet));
		// Сличаем байты с данными
		ASSERT_EQ(back, data);
		// Чужой алфавит не разбирает запись
		if(alphabet != codec::prose::alphabet_t::CYRILLIC){
			// Разобранные байты чужого алфавита
			vector <uint8_t> wrong;
			// Отказ разбора кириллицей чужой записи
			ASSERT_FALSE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> (text.data()), text.size()), wrong, codec::prose::alphabet_t::CYRILLIC));
		}
	}
}
/**
 * @brief Проверка отказа на неверном алфавите
 *
 */
TEST(ProseTest, BadAlphabet) {
	// Алфавит вне перечня
	const auto bad = static_cast <codec::prose::alphabet_t> (9);
	// Данные проверки
	vector <uint8_t> data(4, 7);
	// Записываем кодирование
	string text;
	// Отказ кодирования неверным алфавитом
	ASSERT_FALSE(codec::prose::encode(view_t(data.data(), data.size()), text, bad));
	// Разобранные байты
	vector <uint8_t> back;
	// Отказ разбора неверным алфавитом
	ASSERT_FALSE(codec::prose::decode(view_t(reinterpret_cast <const uint8_t *> ("оагыиз"), ::strlen("оагыиз")), back, bad));
	// Запись с переносами
	string wrapped;
	// Отказ переноса неверным алфавитом
	ASSERT_FALSE(codec::prose::wrap("оагыиз", wrapped, 80, bad));
	// Записываем безы переносов
	string unwrapped;
	// Отказ снятия переносов неверным алфавитом
	ASSERT_FALSE(codec::prose::unwrap(view_t(reinterpret_cast <const uint8_t *> ("оагыиз"), ::strlen("оагыиз")), unwrapped, bad));
}