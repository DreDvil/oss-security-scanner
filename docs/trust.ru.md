# Подтверждение издателя релиза

Флаг `--trust-policy FILE` включает проверку подписи Sigstore, происхождения сборки SLSA v1 или обоих подтверждений для `--artifact`. Ни бинарник, ни скрипты из проверяемого проекта не запускаются. Подтверждение распространяется только на проверенные байты. Подпись бинарника не удостоверяет остальное содержимое контейнера.

Проверяйте политику, исполняемые файлы в `PATH` и корни доверия отдельно от проверяемого релиза. Не берите их из клона проекта. Укажите точные имена подписантов, которым доверяете. В том числе это может быть общий для нескольких проектов процесс сборки. Проверка репозитория и коммита остаётся обязательной.

## Политика

Пример проверяет оба подтверждения для одного файла. Удалите блок, который не требуется. Пути считаются относительно каталога политики. Имена могут быть абсолютными. Для локального клона передавайте `--repo-url https://github.com/ORG/REPO` и фиксируйте полный коммит через `--expected-commit`. Поле `source_ref` задаёт точный Git ref издателя. При явном `--release` имя ветки или тега должно совпадать.

```json
{
  "source_ref": "refs/tags/v1.0.0",
  "signature": {
    "identity": "https://github.com/org/app/.github/workflows/release.yml@refs/tags/v1.0.0",
    "issuer": "https://token.actions.githubusercontent.com",
    "bundle": "app.sigstore.json",
    "trusted_root": "/opt/oss/trust/sigstore-root.json"
  },
  "slsa": {
    "identity": "https://github.com/org/app/.github/workflows/release.yml@refs/tags/v1.0.0",
    "issuer": "https://token.actions.githubusercontent.com",
    "builder": "https://github.com/org/app/.github/workflows/release.yml@refs/tags/v1.0.0",
    "bundle": "attestations.jsonl",
    "trusted_root": "/opt/oss/trust/gh-root.jsonl"
  }
}
```

```bash
./check.sh https://github.com/org/app --release v1.0.0 \
  --expected-commit "$COMMIT" --artifact /opt/oss/files/app \
  --artifact-sha256 "$SHA256" --trust-policy /opt/oss/trust/app.json
```

Оба проверяющих инструмента работают с локальными файлами, в том числе без `--offline`. Сетевое поведение остальных сканеров регулируется отдельно. Протестированы Cosign 3.1.7 и GitHub CLI 2.90.0. Политика поддерживает GitHub.com с издателем OIDC GitHub Actions. Обновляйте корни доверия в изолированном контуре по проверенному каналу после ротации ключей и отзыва сертификатов.

### Подпись Sigstore

[Cosign verify-blob](https://docs.sigstore.dev/cosign/verifying/verify/) проверяет подпись, сертификат и доказательство из журнала прозрачности. Обязательны конкретные значения identity, issuer, репозитория, ref и SHA коммита в сертификате. Нужен Sigstore bundle и доверенный корень Sigstore в JSON. В обычном режиме подпись должна относиться непосредственно к бинарнику.

Если проект публикует отдельный подписанный список SHA-256, добавьте в `signature` поле `"checksums": "checksums.txt"`. Требуется ровно одна строка для имени файла в формате `sha256sum`. Если подписан архив, а разворачивается файл внутри него, добавьте `archive` и `member`. Для [Glow v2.1.1](https://github.com/charmbracelet/glow/releases/tag/v2.1.1) пример политики имеет вид

```json
{
  "source_ref": "refs/tags/v2.1.1",
  "signature": {
    "identity": "https://github.com/charmbracelet/meta/.github/workflows/goreleaser.yml@refs/heads/main",
    "issuer": "https://token.actions.githubusercontent.com",
    "bundle": "bundle.sigstore.json",
    "trusted_root": "/opt/oss/trust/sigstore-root.json",
    "checksums": "checksums.txt",
    "archive": "glow_2.1.1_Linux_x86_64.tar.gz",
    "member": "glow_2.1.1_Linux_x86_64/glow"
  }
}
```

На подключённом к сети узле можно собрать bundle по подписи и сертификату, опубликованным в этом релизе. Cosign при этом получает доказательство из журнала.

```bash
cosign bundle create --artifact checksums.txt --signature checksums.txt.sig \
  --certificate checksums.txt.pem --out bundle.sigstore.json
```

Сканер проверяет подпись списка, SHA-256 архива и равенство хеша единственного указанного файла внутри архива хешу `--artifact`. В этом режиме поддерживается tar, в том числе gzip, не более 2 ГиБ и 100 000 записей. Ссылки и неоднозначные пути отклоняются. Архив не распаковывается на диск.

### Происхождение сборки SLSA

Заранее получите аттестации и корни доверия по [инструкции для автономной проверки GitHub](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/verifying-attestations-offline). Используйте файл `.json` или `.jsonl` и доверенный корень в формате GitHub CLI. Проверка относится к файлу `--artifact` непосредственно.

[gh attestation verify](https://cli.github.com/manual/gh_attestation_verify) сверяет подпись, точное имя подписанта и источник сборки с сертификатом. Затем сканер проверяет подписанное заявление in-toto v1. Должны совпасть тип SLSA provenance v1, SHA-256 файла в `subject`, идентификатор сборщика `runDetails.builder.id` и коммит в `resolvedDependencies` с адресом `git+https://github.com/ORG/REPO@refs/...`. Иные представления происхождения потребуют отдельного адаптера. Проверка не присваивает уровень SLSA.

## Интерпретация

В `report.json` смотрите `assessment.trust`, включая отдельные `signature.status` и `slsa.status`.

| Статус | Значение |
|---|---|
| `verified` | Все запрошенные подтверждения прошли проверку. |
| `not_requested` | Подтверждение не запрошено. |
| `unavailable` | Нет файла, инструмента или истекло время проверки. Для допуска потребуется разбор. |
| `failed` | Политика некорректна, проверка отклонена или данные не совпадают. Допуск блокируется. |

Непроверенные байты не становятся доверенными из-за совпадения контрольной суммы с переданным пользователем значением. Успешная проверка издателя не снимает ограничений из-за уязвимостей.
