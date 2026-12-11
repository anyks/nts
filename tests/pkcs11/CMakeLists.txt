# Устанавливаем имя цели проверок модуля аппаратного ключа PKCS#11
SET(TEST_PKCS11_NAME pkcs11)

# Добавляем цель проверок модуля аппаратного ключа PKCS#11
add_executable(${TEST_PKCS11_NAME} "${CMAKE_CURRENT_SOURCE_DIR}/pkcs11.cpp")

# Включаем флаги компиляции проверок
target_compile_options(${TEST_PKCS11_NAME} PRIVATE ${GCC_COVERAGE_COMPILE_FLAGS})

# Подключаем каталог общих заголовочных файлов набора проверок
target_include_directories(${TEST_PKCS11_NAME} PRIVATE "${NTS_ROOT}/tests")

# Выполняем подключение зависимостей цели проверок
target_link_libraries(${TEST_PKCS11_NAME} ${NTS_LIB_NAME}_test GTest::gtest_main ${GCC_COVERAGE_LIBS})

# Регистрируем цель проверок
add_test(NAME ${TEST_PKCS11_NAME} COMMAND ${TEST_PKCS11_NAME})
