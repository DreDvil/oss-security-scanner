# Обновление ClamAV для автономной проверки

Обновляйте сигнатуры на отдельном узле с Docker и `timeout` или `gtimeout`.
Закреплённый в `lib/images.sh` образ рассчитан на Linux amd64. На ARM нужна
эмуляция amd64. Для внутреннего зеркала образов задайте `SCANNER_REGISTRY`.

```bash
set -e
db=$(scripts/update-clamav.sh)
printf '%s\n' "$db"
```

Команда создаёт новый том Docker, обновляет его через FreshClam и проверяет
без сети на безопасном текстовом файле. Проверка отклоняет неполную базу
и сигнатуры старше семи дней. После успеха stdout содержит только имя тома.
Сохраните его в конфигурации запуска. Для отката используйте предыдущее имя.

```bash
scripts/update-clamav.sh verify "$db"
./check.sh --local /path/to/checkout --offline --no-semgrep --extra antivirus --clamav-db "$db"
```

Для Semgrep замените `--no-semgrep` на `--bundle /path/to/store`.
Остальным включённым сканерам тоже нужны локальные образы и базы.
Подготовка описана в [руководстве по обновлениям](updates.ru.md).
Без `--clamav-db` сканер использует сигнатуры из образа и отмечает
устаревшую базу в отчёте.

## Перенос в изолированную сеть

На узле обновления экспортируйте сигнатуры из проверенного тома. Передайте
SHA-256 по доверенному каналу, а архив и закреплённый образ через внутреннее
хранилище. Том Docker существует только на узле, где его создали.

```bash
. lib/images.sh
docker run --rm --platform linux/amd64 --pull=never --network none \
  --mount "type=volume,source=$db,target=/var/lib/clamav,readonly,volume-nocopy" \
  --entrypoint tar "$CLAMAV_IMAGE" -C /var/lib/clamav \
  --exclude '*freshclam.dat' --exclude '*.cache*' -cf - . > clamav.tar
shasum -a 256 clamav.tar
```

На сканирующем узле сравните контрольную сумму с полученной от администратора.
После совпадения распакуйте архив в новый каталог, доступный на чтение
пользователю `clamav` в контейнере.

```bash
mkdir signatures
tar -xf clamav.tar -C signatures
scripts/update-clamav.sh verify "$PWD/signatures"
```

Для запуска на этом узле используйте `--clamav-db "$PWD/signatures"`.
Каталог подключается только для чтения.
