# Устанавливаем имя цели проверок меток времени TSP
SET(TEST_TSP_NAME tsp)

# Добавляем цель проверок меток времени TSP
add_executable(${TEST_TSP_NAME} "${CMAKE_CURRENT_SOURCE_DIR}/tsp.cpp")

# Включаем флаги компиляции проверок
target_compile_options(${TEST_TSP_NAME} PRIVATE ${GCC_COVERAGE_COMPILE_FLAGS})

# Передаём путь к набору ключей для сличения: проверки читают его по абсолютному пути
target_compile_definitions(${TEST_TSP_NAME} PRIVATE NTS_CORPUS="${NTS_ROOT}/tests/corpus")

# Подключаем каталог общих заголовочных файлов набора проверок
target_include_directories(${TEST_TSP_NAME} PRIVATE "${NTS_ROOT}/tests")

# Выполняем подключение зависимостей цели проверок
target_link_libraries(${TEST_TSP_NAME} ${NTS_LIB_NAME}_test GTest::gtest_main ${GCC_COVERAGE_LIBS})

# Регистрируем цель проверок
add_test(NAME ${TEST_TSP_NAME} COMMAND ${TEST_TSP_NAME})
