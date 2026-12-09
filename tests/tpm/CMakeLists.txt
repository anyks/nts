# Устанавливаем имя цели проверок TPM TPM
SET(TEST_TPM_NAME tpm)

# Добавляем цель проверок TPM TPM
add_executable(${TEST_TPM_NAME} "${CMAKE_CURRENT_SOURCE_DIR}/tpm.cpp")

# Включаем флаги компиляции проверок
target_compile_options(${TEST_TPM_NAME} PRIVATE ${GCC_COVERAGE_COMPILE_FLAGS})

# Передаём путь к набору ключей для сличения: проверки читают его по абсолютному пути
target_compile_definitions(${TEST_TPM_NAME} PRIVATE NTS_CORPUS="${NTS_ROOT}/tests/corpus")

# Подключаем каталог общих заголовочных файлов набора проверок
target_include_directories(${TEST_TPM_NAME} PRIVATE "${NTS_ROOT}/tests")

# Выполняем подключение зависимостей цели проверок
target_link_libraries(${TEST_TPM_NAME} ${NTS_LIB_NAME}_test GTest::gtest_main ${GCC_COVERAGE_LIBS})

# Регистрируем цель проверок
add_test(NAME ${TEST_TPM_NAME} COMMAND ${TEST_TPM_NAME})
