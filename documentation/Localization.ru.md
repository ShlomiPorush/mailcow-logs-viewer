# Русская локализация Mailcow Logs Viewer 3.0.0

Ветка `feature/ru-localization` основана на теге `v3.0.0` (`ff99c88`). В меню приложения, на странице входа и на странице авторизации можно выбрать **Русский** или **English**. Язык сохраняется в текущем браузере для адреса приложения. При наличии несохранённых изменений переключатель вызывает штатное подтверждение ухода со страницы.

## Механизм

В релизе интерфейс состоит из статических HTML-страниц и JavaScript, который строит таблицы, графики, уведомления, настройки и диалоги после получения данных от FastAPI. Добавлены два локальных словаря с общими ключами. Ключ — исходная английская фраза. Порядок подстановок определяется позициями `{0}`, `{1}`. При отсутствии перевода используется английский текст. Язык хранится в `localStorage` под ключом `mailcow.viewer.language`. Числовые счётчики используют `Intl.NumberFormat` и `Intl.PluralRules`.

При загрузке обрабатываются текст и атрибуты исходной HTML-страницы. Динамические представления вызывают i18n при построении подписи. Темы писем, адреса, имена файлов и исходные строки журналов вставляются как данные. Словари и встроенная справка поставляются с приложением. Страница обновления БД читает тот же ключ и содержит собственные подписи, так как во время миграции ресурсы приложения могут быть недоступны.

## Охват и ограничения

В словарях по **3530 ключей**. Переведены навигация, формы входа, действия с почтой и очередью, карантин, карточка сообщения, графики, разделы безопасности и состояния, DMARC и TLS, журналы, настройки и управление пользователями. Локальные русские материалы имеются для всех **18** тем встроенной справки. Английские оригиналы берутся из `documentation/HelpDocs`.

Это количественный охват. Ручная вычитка длинных подсказок и справки частичная. На демоданных встречались английские фрагменты сохранённых оповещений, диагностические ответы и отдельные подписи статусов. Грамматическое согласование составных фраз местами требует правки. Исходные ответы почтовых серверов, журналы, почтовые заголовки, значения протоколов и собственные данные пользователей сохраняют оригинал. Внешние материалы, заметки о выпусках, внутренний интерфейс Scalar и текст схемы OpenAPI доступны на языке источника. Ссылки на внешнюю документацию требуют сети при переходе.

## Проверка и совместимость

- В копии с окончаниями строк LF прошли **483 из 483** тестов Node.js. После последних точечных исправлений проверены 22 относящихся к ним теста. Один тест исходного кода зависит от окончаний строк и на Windows падает также на чистом релизе. Отдельно в LF он прошёл.
- На официальном демостенде с PostgreSQL и синтетическими данными Edge открыл 25 маршрутов при двух размерах окна (1366 и 375 пикселей). Проверены светлая и тёмная темы, переключение обратно на английский, карточка сообщения, подпись графика и русская справка. На этих маршрутах зарегистрировано 0 исключений JavaScript, 0 внешних запросов и 0 случаев горизонтального переполнения страницы. Это не посимвольная проверка обрезки каждой подписи.
- Отдельная проверка со смоделированной авторизацией подтвердила сохранение русского языка при входе. Неполные данные имитатора для правил безопасности вызывали исключение при отрисовке; на официальном демостенде оно не воспроизвелось.
- Результат серверных тестов приведён ниже. Полный набор сценариев изменения данных и все сочетания прав вручную не проверялись.
- Исходные файлы исполняемого backend, API, аутентификации, миграций, зависимостей и лицензии совпадают с релизом. В backend меняются только проверки разметки и статического текста. В Dockerfile добавлено копирование справки. Для обычной установки сохраняются прежняя конфигурация и схема PostgreSQL. Работа деморежима проверена локально. Сборка образа Docker и развёртывание в рабочей среде не проверялись.

## Добавление языка

1. Создайте `frontend/i18n/<код>.js` по примеру `ru.js`. Вызовите `i18n.register` с кодом языка, словарём и формами существительных. Сохраните английские ключи и набор подстановок. Для каждого существительного задайте возвращаемые `Intl.PluralRules` категории и форму `other`.
2. Подключите файл после `core.js` и до `page.js` в `index.html`, `login.html`, `authorize.html` и `api-docs.html`. Добавьте вариант в каждый список `data-ui-language`. Для экрана обновления добавьте соответствующие подписи в `updating.html`.
3. Поместите переводы Markdown в `frontend/i18n/help/<код>/` под исходными именами. Разрешите файлы в `.dockerignore`. При ответе 404 для выбранного языка приложение запрашивает английский файл.
4. Для обычного текста используйте `i18n.t`, для HTML-шаблонов — `i18n.html`. Переводимая часть шаблона состоит из текста. Экранируйте недоверенные аргументы в месте вставки с учётом HTML-контекста. Для целого счётчика используйте `i18n.count(n, 'message', 'messages')`. Для нового машинного статуса отдельно задайте отображаемую подпись.
5. Расширьте проверки словарей в `.github/tests/i18n.test.cjs`. Запустите `node --test .github/tests/i18n.test.cjs`, затем проверьте смену языка, русскую или новую справку и динамическое представление данных в браузере.

## Сборка локального Docker-образа

В каталоге с Dockerfile выполните:

```sh
docker build --target app -t mailcow-logs-viewer:3.0.0-ru .
```

Для отдельного образа с синтетическими данными используйте цель `demo`:

```sh
docker build --target demo -t mailcow-logs-viewer:3.0.0-ru-demo .
```

Первая сборка требует доступа к источникам пакетов базового образа. Словари и справка уже входят в контекст сборки.

## Результат pytest

Тестовый Debian, Python 3.11 и PostgreSQL 15. Полный прогон был штатно прерван после отметки 74%. По уже напечатанным результатам 3493 проверки прошли, шесть пропущены, 11 завершились ошибкой. У трёх проверок обновлены ожидаемое количество JS-ресурсов и способ чтения англоязычного ключа настроек. Они прошли отдельно. Оставшиеся восемь проверок (ActiveSync, импорт Postfix, дедупликация и контрольная сумма словаря паролей) прошли отдельно с UTC и оригинальными байтами ресурсов из тега. Непройденный остаток полного прогона не оценивался.

## Изменённые файлы

115 файлов, включая этот отчёт. В тестах JavaScript основной тип изменения — подключение общей VM с доступным i18n.

**Корень репозитория**

`.dockerignore`, `Dockerfile`, `README.md`.

**`.github/tests`**

`access-change.test.cjs`, `agent-url-suggestion.test.cjs`, `alert-activity.test.cjs`, `api-docs.test.cjs`, `api-values-escaping.test.cjs`, `attention-no-bar.test.cjs`, `attention-short-lines.test.cjs`, `attention-x.test.cjs`, `browser-vm.cjs`, `copy-to-clipboard.test.cjs`, `credential-stale.test.cjs`, `csv-export.test.cjs`, `csv-native-download.test.cjs`, `date-time-format.test.cjs`, `dmarc-auth-record.test.cjs`, `dmarc-flow-links.test.cjs`, `dmarc-policy-choice.test.cjs`, `dmarc-settings-refresh.test.cjs`, `entity-kind-mirror.test.cjs`, `error-text.test.cjs`, `fail2ban-legacy-entries.test.cjs`, `geoip-download-run.test.cjs`, `i18n.test.cjs`, `login-return-path.test.cjs`, `mailbox-stats-failure.test.cjs`, `message-details.test.cjs`, `messages-recipient-count.test.cjs`, `messages-time-range.test.cjs`, `open-and-filter.test.cjs`, `outbound-area.test.cjs`, `page-functions-unique.test.cjs`, `page-refresh-coverage.test.cjs`, `page-refresh.test.cjs`, `password-meter.test.cjs`, `queue-quarantine-actions.test.cjs`, `recipient-count-parity.test.cjs`, `report-pagination.test.cjs`, `search-network-ban.test.cjs`, `search-suppressions.test.cjs`, `security-actions.test.cjs`, `session-guard.test.cjs`, `settings-controls.test.cjs`, `settings-help.test.cjs`, `settings-needs.test.cjs`, `sparkline.test.cjs`, `status-page.test.cjs`, `stored-values-escaping.test.cjs`, `suppressions-sync-off.test.cjs`, `time-overview.test.cjs`, `time-zone.test.cjs`, `time-zoom.test.cjs`, `ui-inventory.baseline.json`, `updating-page.test.cjs`, `whitelist-split.test.cjs`, `write-access.test.cjs`.

**`backend/tests`**

`test_api_docs_page.py`, `test_job_off_reason.py`, `test_page_login_redirect.py`.

**`documentation`**

`Localization.ru.md`.

**`frontend`**

`about.js`, `agents.js`, `alert-activity.js`, `api-docs.html`, `app.js`, `authorize.html`, `authorize.js`, `devices.js`, `dmarc.js`, `domains.js`, `entity-card.js`, `export.js`, `index.html`, `login.html`, `logs-viewer.js`, `mailbox-stats.js`, `message-details.js`, `notifications.js`, `protection.js`, `rate-limits.js`, `router.js`, `search.js`, `security.js`, `session-guard.js`, `settings.js`, `smtp-abuse.js`, `spam_filter.js`, `updating.html`, `users.js`, `utils.js`.

**`frontend/assets/css`**

`ui.css`.

**`frontend/i18n`**

`core.js`, `en.js`, `page.js`, `ru.js`.

**`frontend/i18n/help/ru`**

`About.md`, `Abuse_Protection.md`, `DMARC.md`, `Dashboard.md`, `Devices.md`, `Domains.md`, `IP_Blacklist_Monitor.md`, `Logs.md`, `Mailbox_Stats.md`, `Messages.md`, `Outbound.md`, `Quarantine.md`, `Rate_Limits.md`, `Rspamd.md`, `Search.md`, `Security.md`, `Settings.md`, `Status.md`.
