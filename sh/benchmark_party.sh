#!/usr/bin/env bash

# Получаем корневую дирректорию
readonly ROOT=$(cd "$(dirname "$0")" && pwd)

# Если необходимо обновить или удалить зависимости
if [ -n "$1" ]; then
	# Если необходимо установить или удалить зависимости
	if [ $1 = "--install" ] || [ $1 = "--clean" ]; then
		# Переводим в корневую директорию
		cd $ROOT

		# Удаляем сабмодуль libtpms
		$ROOT/submodule.sh remove libtpms
		# Если необходимо установить сабмодуль
		if [ $1 = "--install" ]; then
			# Выполняем пересборку сабмодуля libtpms
			$ROOT/submodule.sh add libtpms https://github.com/stefanberger/libtpms.git
		fi

		# Удаляем сабмодуль swtpm
		$ROOT/submodule.sh remove swtpm
		# Если необходимо установить сабмодуль
		if [ $1 = "--install" ]; then
			# Выполняем пересборку сабмодуля swtpm
			$ROOT/submodule.sh add swtpm https://github.com/stefanberger/swtpm.git
		fi

		# Выводим список добавленных модулей
		cat $ROOT/../.gitmodules

		printf "\n****************************************"
		printf "\n************   Success!!!   ************"
		printf "\n****************************************"
		printf "\n\n\n"

		exit 0
	fi
fi

# Выводим информацию о правилах запуска скрипта
printf "Usage: config [options]\n"
printf " --clean - Cleaning all submodules and build directory\n"

exit 1
