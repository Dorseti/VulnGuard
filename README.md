# VulnGuard API

Веб-интерфейс и REST API системы управления уязвимостями информационных систем: инвентаризация активов, каталог CVE, результаты сканирования, оценка риска и контроль исправления.

**Тема курсовой:** разработка backend-системы управления уязвимостями.  
**Технологии:** Node.js 20.19+, JavaScript ES Modules, Express 5, PostgreSQL 15+, Prisma ORM 7, Zod, JWT.  
**Автор:** `<ФИО студента>` · **Версия:** 1.0.0 · **Дата:** 29.11.2026 · **Репозиторий:** `<ссылка на GitHub>`.

## 1. Системные требования

- Node.js 20.19 или новее и npm.
- PostgreSQL 15 или новее; либо Docker Desktop с Docker Compose.
- 3000-й порт свободен для API, 5432-й — для PostgreSQL при запуске через Docker.

## 2. Установка и запуск

Вариант с локальным PostgreSQL:

```bash
git clone <ссылка на репозиторий>
cd vulnguard
npm install
```

Скопируйте `.env.example` в `.env`, замените `JWT_SECRET` случайной строкой длиной не менее 32 символов и проверьте `DATABASE_URL`. Создайте базу `vulnguard` и пользователя, указанные в URL, затем выполните:

```bash
npx prisma migrate dev
npm run db:seed
npm run dev
```

PowerShell для создания файлов окружения:

```powershell
Copy-Item .env.example .env
Copy-Item .env.test.example .env.test
```

Для PostgreSQL в Docker достаточно запустить `docker compose up -d db`, затем выполнить миграцию и seed на хосте. Чтобы запустить API и БД контейнерами, задайте `JWT_SECRET` в `.env` и выполните `docker compose --profile api up --build`. При первом запуске контейнер API применяет миграции автоматически; seed выполняется отдельно командой `npm run db:seed` после старта.

Seed создаёт учётные записи для локальной демонстрации:

| Роль    | Email                     | Пароль        |
| ------- | ------------------------- | ------------- |
| ADMIN   | `admin@vulnguard.local`   | `Admin123!`   |
| ANALYST | `analyst@vulnguard.local` | `Analyst123!` |
| VIEWER  | `viewer@vulnguard.local`  | `Viewer123!`  |

Эти пароли предназначены только для локальной базы после seed. Не используйте их в опубликованной среде.

### Веб-интерфейс

После `npm run dev` откройте **http://localhost:3000/**. Express раздаёт интерфейс из `public/`, поэтому отдельный frontend-сервер запускать не нужно. Войдите с демонстрационной учётной записью `admin@vulnguard.local` / `Admin123!`. На дашборде отображаются живые данные API; через боковое меню доступны активы, уязвимости, сканирования, CVE, исправления и отчёты. Интерфейс использует палитру `#1C150F`, `#382A32`, `#633443`, `#5A6258`, `#58976B`, `#66C774`.

## 3. Структура проекта

```text
public/                 веб-интерфейс и палитра VulnGuard
prisma/                 схема, SQL-миграция и seed
src/config/             переменные окружения и единый Prisma Client
src/routes/             REST-маршруты
src/controllers/        HTTP-статусы и JSON-ответы
src/services/           бизнес-логика и обращения к Prisma
src/validators/         схемы Zod
src/middlewares/        JWT, RBAC, валидация и обработка ошибок
src/utils/              AppError, пагинация и формула риска
tests/unit/             unit-тесты
tests/integration/      интеграционные тесты с PostgreSQL
docs/                   ER-диаграмма и HTTP-примеры
.github/workflows/      GitHub Actions CI
```

Путь запроса: `routes → controllers → services → prisma`. Контроллеры не вызывают Prisma. Единственный клиент БД экспортируется из `src/config/prisma.js`. Ответы всегда JSON, кроме успешного удаления с кодом `204` и пустым телом.

## 4. Структура базы данных

![ER](docs/erd.png)

Исходная Mermaid-диаграмма находится в [docs/erd.md](docs/erd.md), а файл для её рендеринга — в [docs/erd.mmd](docs/erd.mmd). Все ключи — автоинкрементные целые числа. Внешние ключи индексируются; уникальны `User.email`, `Cve.cveId` и пара `Vulnerability(assetId, cveId)`.

| Таблица             | Назначение и связи                                                                                                              |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `users`             | Учётные записи; владельцы активов, инициаторы сканов, исполнители задач, авторы отчётов. Пароль хранится только как bcrypt-хеш. |
| `assets`            | Серверы, приложения, базы данных, сетевые устройства и рабочие станции; необязательная связь с владельцем.                      |
| `scans`             | Запуски имитации сканера; связаны с инициатором и найденными уязвимостями.                                                      |
| `cves`              | Каталог CVE, CVSS, рассчитанная по CVSS severity и наличие публичного эксплойта.                                                |
| `vulnerabilities`   | Находка для уникальной пары «актив + CVE»; содержит состояние, оценку риска и ссылки на скан.                                   |
| `remediation_tasks` | Назначенное исправление для находки, исполнитель, срок, приоритет и состояние.                                                  |
| `reports`           | JSON-снимок сформированного отчёта с параметрами и пользователем, который его создал.                                           |

Удаление актива удаляет его находки и задачи каскадно; удаление скана сохраняет находки, очищая `scanId`; CVE с находками и пользователи, на которых ссылаются задачи, сканы или отчёты, удаляются только после разрешения ссылок. Владелец актива при удалении пользователя становится `null`.

## 5. Оценка риска и жизненные циклы

При создании или повторном получении находки применяется формула:

```text
riskScore = min(100, round(cvssScore × 10 × assetWeight × exploitMultiplier))
```

| Критичность актива |  Вес |
| -----------------: | ---: |
|                  1 | 0.60 |
|                  2 | 0.75 |
|                  3 | 0.90 |
|                  4 | 1.00 |
|                  5 | 1.10 |

`exploitMultiplier` равен `1.2`, если эксплойт доступен, иначе `1.0`. Уровни риска: `0–39 LOW`, `40–69 MEDIUM`, `70–89 HIGH`, `90–100 CRITICAL`. Severity CVE выводится из CVSS: `0 NONE`, `0.1–3.9 LOW`, `4.0–6.9 MEDIUM`, `7.0–8.9 HIGH`, `9.0–10 CRITICAL`. Смена критичности актива или CVSS/наличия эксплойта у CVE атомарно пересчитывает связанные находки.

Скан проходит `PENDING → RUNNING → COMPLETED` или `FAILED`; начать можно только ожидающий скан, завершить — только запущенный. Результаты принимаются только для запущенного скана. Загрузка идёт одной транзакцией: неизвестный CVE или актив отменяет всю загрузку. Повторная пара «актив + CVE» обновляется, а не дублируется; повторное обнаружение ранее закрытой находки снова открывает её.

Уязвимость имеет состояние `OPEN`, `IN_PROGRESS`, `FIXED`, `ACCEPTED_RISK` или `FALSE_POSITIVE`. Создание задачи переводит находку в `IN_PROGRESS`; завершение задачи (`DONE`) переводит её в `FIXED` и заполняет `fixedAt`. Для `FIXED` нельзя создать новую задачу.

## 6. Роли и безопасность

| Роль      | Доступ                                                                        |
| --------- | ----------------------------------------------------------------------------- |
| `VIEWER`  | Чтение ресурсов и только собственные задачи через `/remediation-tasks/my`.    |
| `ANALYST` | Чтение, создание и изменение активов, CVE, сканов, находок, задач и отчётов.  |
| `ADMIN`   | Полный доступ, управление пользователями, удаление и массовый пересчёт риска. |

Все API-маршруты, кроме `/api/auth/register`, `/api/auth/login` и `/api/health`, требуют `Authorization: Bearer <JWT>`. Регистрация всегда создаёт `VIEWER`; первый `ADMIN` создаётся seed-скриптом. Включены Helmet, CORS по `CORS_ORIGIN`, общий и более строгий лимит запросов входа, Morgan, bcrypt и graceful shutdown Prisma. Поле `passwordHash` никогда не возвращается.

## 7. Формат API и ошибки

Базовый URL: `http://localhost:3000/api`. Для списков используется `?page=1&limit=20&sortBy=createdAt&order=desc`; максимум — 100 записей. Ответ списка:

```json
{
  "data": [{ "id": 1 }],
  "meta": { "page": 1, "limit": 20, "total": 1, "totalPages": 1 }
}
```

Ответ одного объекта или действия имеет вид `{"data":{...}}`; удаление возвращает `204 No Content`. Все ошибки имеют единый вид:

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Request validation failed",
    "details": [
      { "field": "body.name", "message": "Required", "code": "invalid_type" }
    ]
  }
}
```

| Код | Значение                                                                       |
| --: | ------------------------------------------------------------------------------ |
| 200 | Чтение, изменение, действие или успешный пересчёт.                             |
| 201 | Создан ресурс.                                                                 |
| 204 | Удаление выполнено, тело отсутствует.                                          |
| 400 | Ошибка Zod, неверная пагинация, неизвестный актив/CVE в scan-ingestion.        |
| 401 | Нет, истёк или недействителен JWT; неверные учётные данные.                    |
| 403 | Роль не имеет доступа либо запрещённый CORS-origin.                            |
| 404 | Ресурс или маршрут не найден; Prisma `P2025`.                                  |
| 409 | Уникальность (`P2002`), внешняя ссылка (`P2003`) или конфликт бизнес-перехода. |
| 429 | Превышен лимит запросов.                                                       |
| 500 | Непредвиденная ошибка сервера или БД; подробности не раскрываются клиенту.     |

### Полный каталог эндпоинтов

У всех указанных ниже ответов JSON-обёртка `data`; ошибки возвращаются в формате выше. Для list-ответов добавляется `meta`. Примеры с `:id` используют числовой ID, кроме CVE-маршрутов, где можно передать ID или строку `CVE-YYYY-NNNN`. Тела `PATCH` частичные: достаточно одного поля. Доступ `ADMIN/ANALYST` означает, что оба этих роли могут выполнить действие.

#### Auth и пользователи

| Метод и URL           | Доступ и параметры                                                               | Пример запроса → пример успешного ответа                                                                                                            | Ошибки                  |
| --------------------- | -------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------- |
| `POST /auth/register` | Публичный; `email`, `password` (≥10 символов), `fullName`. Роль всегда `VIEWER`. | `{"email":"reader@example.org","password":"StrongPass123!","fullName":"New Reader"}` → `{"data":{"user":{"id":4,"role":"VIEWER"},"token":"<jwt>"}}` | 400, 409                |
| `POST /auth/login`    | Публичный; email и пароль; лимит входа.                                          | `{"email":"admin@vulnguard.local","password":"Admin123!"}` → `{"data":{"user":{"id":1,"role":"ADMIN"},"token":"<jwt>"}}`                            | 400, 401, 429           |
| `GET /auth/me`        | Любой пользователь; bearer-токен.                                                | → `{"data":{"id":1,"email":"admin@vulnguard.local","role":"ADMIN","isActive":true}}`                                                                | 401                     |
| `GET /users`          | Только ADMIN; `page`, `limit`, `sortBy`, `order`.                                | → `{"data":[{"id":1,"email":"admin@vulnguard.local","role":"ADMIN"}],"meta":{"page":1,"limit":20,"total":3,"totalPages":1}}`                        | 401, 403, 400           |
| `GET /users/:id`      | Только ADMIN; ID пользователя.                                                   | → `{"data":{"id":2,"email":"analyst@vulnguard.local","role":"ANALYST"}}`                                                                            | 401, 403, 404           |
| `PATCH /users/:id`    | Только ADMIN; `fullName`, `role`, `isActive`.                                    | `{"role":"ANALYST"}` → `{"data":{"id":3,"role":"ANALYST"}}`                                                                                         | 400, 401, 403, 404, 409 |
| `DELETE /users/:id`   | Только ADMIN; ID пользователя.                                                   | → `204 No Content`                                                                                                                                  | 401, 403, 404, 409      |

#### Assets

| Метод и URL                       | Доступ и параметры                                                                                                 | Пример запроса → пример успешного ответа                                                                                                            | Ошибки                  |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------- |
| `GET /assets`                     | Любая роль; `type`, `environment`, `criticality`, `search`, пагинация и сортировка.                                | `?type=SERVER&criticality=5` → `{"data":[{"id":1,"name":"payments-api-01","criticality":5}],"meta":{"page":1,"limit":20,"total":1,"totalPages":1}}` | 400, 401                |
| `GET /assets/:id`                 | Любая роль; ID. В ответе owner, находки с CVE и `vulnerabilityCountsBySeverity`.                                   | → `{"data":{"id":1,"owner":{"id":2},"vulnerabilities":[],"vulnerabilityCountsBySeverity":{"CRITICAL":1}}}`                                          | 401, 404                |
| `GET /assets/:id/vulnerabilities` | Любая роль; ID и пагинация.                                                                                        | → `{"data":[{"id":7,"riskScore":100,"cve":{"cveId":"CVE-2021-44228"}}],"meta":{"page":1,"limit":20,"total":1,"totalPages":1}}`                      | 400, 401, 404           |
| `POST /assets`                    | ADMIN/ANALYST; `name`, `type`; опционально `ipAddress`, `hostname`, `os`, `environment`, `criticality`, `ownerId`. | `{"name":"api-02","type":"SERVER","criticality":4}` → `{"data":{"id":13,"name":"api-02","criticality":4}}`                                          | 400, 401, 403, 409      |
| `PATCH /assets/:id`               | ADMIN/ANALYST; любое непустое подмножество полей создания.                                                         | `{"criticality":5}` → `{"data":{"id":13,"criticality":5,"vulnerabilityCountsBySeverity":{}}}`                                                       | 400, 401, 403, 404, 409 |
| `DELETE /assets/:id`              | Только ADMIN; ID. Находки и задачи удаляются каскадно.                                                             | → `204 No Content`                                                                                                                                  | 401, 403, 404           |

#### Scans

| Метод и URL                | Доступ и параметры                                                             | Пример запроса → пример успешного ответа                                                                                                      | Ошибки                  |
| -------------------------- | ------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------- |
| `GET /scans`               | Любая роль; `status`, `type`, пагинация и сортировка.                          | `?status=COMPLETED` → `{"data":[{"id":1,"status":"COMPLETED","initiatedBy":{"id":2}}],"meta":{"page":1,"limit":20,"total":1,"totalPages":1}}` | 400, 401                |
| `GET /scans/:id`           | Любая роль; ID; инициатор, находки, активы и CVE.                              | → `{"data":{"id":1,"initiatedBy":{"id":2},"vulnerabilities":[]}}`                                                                             | 401, 404                |
| `POST /scans`              | ADMIN/ANALYST; `name`, `type` (`NETWORK`, `WEB`, `AUTHENTICATED`).             | `{"name":"Weekly network scan","type":"NETWORK"}` → `{"data":{"id":4,"status":"PENDING","initiatedById":2}}`                                  | 400, 401, 403           |
| `PATCH /scans/:id`         | ADMIN/ANALYST; `name` и/или `type`; только пока `PENDING`.                     | `{"name":"Updated scan"}` → `{"data":{"id":4,"name":"Updated scan","status":"PENDING"}}`                                                      | 400, 401, 403, 404, 409 |
| `DELETE /scans/:id`        | Только ADMIN; запущенный скан удалить нельзя.                                  | → `204 No Content`                                                                                                                            | 401, 403, 404, 409      |
| `POST /scans/:id/start`    | ADMIN/ANALYST; тело не требуется; переход `PENDING → RUNNING`.                 | → `{"data":{"id":4,"status":"RUNNING","startedAt":"2026-11-29T10:00:00.000Z"}}`                                                               | 401, 403, 404, 409      |
| `POST /scans/:id/complete` | ADMIN/ANALYST; `outcome` — `COMPLETED` или `FAILED`, по умолчанию `COMPLETED`. | `{"outcome":"COMPLETED"}` → `{"data":{"id":4,"status":"COMPLETED","finishedAt":"2026-11-29T10:05:00.000Z"}}`                                  | 400, 401, 403, 404, 409 |
| `POST /scans/:id/results`  | ADMIN/ANALYST; массив `[{assetId,cveId,detectedAt?}]`, только для `RUNNING`.   | `[{"assetId":1,"cveId":"CVE-2021-44228"}]` → `{"data":{"created":1,"updated":0,"data":[{"id":41,"riskScore":100}]}}`                          | 400, 401, 403, 404, 409 |

#### CVE

| Метод и URL                     | Доступ и параметры                                                                                                                       | Пример запроса → пример успешного ответа                                                                                                                                                              | Ошибки                  |
| ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------- |
| `GET /cves`                     | Любая роль; `severity`, `exploitAvailable`, `minCvss`, `search`, пагинация.                                                              | `?severity=CRITICAL&exploitAvailable=true` → `{"data":[{"id":1,"cveId":"CVE-2021-44228","cvssScore":"10","severity":"CRITICAL"}],"meta":{"page":1,"limit":20,"total":1,"totalPages":1}}`              | 400, 401                |
| `GET /cves/:id`                 | Любая роль; числовой ID или CVE-код.                                                                                                     | → `{"data":{"id":1,"cveId":"CVE-2021-44228","severity":"CRITICAL","_count":{"vulnerabilities":2}}}`                                                                                                   | 401, 404                |
| `GET /cves/:id/affected-assets` | Любая роль; ID/CVE-код и пагинация.                                                                                                      | → `{"data":[{"asset":{"id":1,"name":"payments-api-01"},"riskLevel":"CRITICAL"}],"meta":{"page":1,"limit":20,"total":1,"totalPages":1}}`                                                               | 400, 401, 404           |
| `POST /cves`                    | ADMIN/ANALYST; `cveId`, `title`, `description`, `cvssScore`, `publishedAt`; exploit и URL опциональны. Severity рассчитывается сервером. | `{"cveId":"CVE-2025-12345","title":"Example","description":"Example CVE","cvssScore":8.1,"publishedAt":"2025-01-01T00:00:00.000Z"}` → `{"data":{"id":31,"severity":"HIGH","exploitAvailable":false}}` | 400, 401, 403, 409      |
| `PATCH /cves/:id`               | ADMIN/ANALYST; непустое подмножество полей создания; CVSS и эксплойт пересчитывают риск находок.                                         | `{"cvssScore":9.1}` → `{"data":{"id":31,"cvssScore":"9.1","severity":"CRITICAL"}}`                                                                                                                    | 400, 401, 403, 404, 409 |
| `DELETE /cves/:id`              | Только ADMIN; CVE, связанный с находкой, удалить нельзя.                                                                                 | → `204 No Content`                                                                                                                                                                                    | 401, 403, 404, 409      |

#### Vulnerabilities

| Метод и URL                              | Доступ и параметры                                                                                                     | Пример запроса → пример успешного ответа                                                                                                                                           | Ошибки                  |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------- |
| `GET /vulnerabilities`                   | Любая роль; фильтры `status`, `riskLevel`, `assetId`, `cveId`, `scanId`; пагинация.                                    | `?riskLevel=CRITICAL&status=OPEN` → `{"data":[{"id":41,"asset":{"id":1},"cve":{"cveId":"CVE-2021-44228"},"riskScore":100}],"meta":{"page":1,"limit":20,"total":1,"totalPages":1}}` | 400, 401                |
| `GET /vulnerabilities/:id`               | Любая роль; актив, CVE, скан и задачи исправления.                                                                     | → `{"data":{"id":41,"asset":{"id":1},"cve":{"cveId":"CVE-2021-44228"},"remediationTasks":[]}}`                                                                                     | 401, 404                |
| `POST /vulnerabilities`                  | ADMIN/ANALYST; `assetId`, `cveId` (ID или CVE-код), необязательные `scanId`, `status`, `detectedAt`. Риск вычисляется. | `{"assetId":1,"cveId":"CVE-2021-44228"}` → `{"data":{"id":42,"status":"OPEN","riskScore":100,"riskLevel":"CRITICAL"}}`                                                             | 400, 401, 403, 409      |
| `PATCH /vulnerabilities/:id`             | ADMIN/ANALYST; `status` и/или `scanId`.                                                                                | `{"status":"ACCEPTED_RISK"}` → `{"data":{"id":42,"status":"ACCEPTED_RISK","fixedAt":null}}`                                                                                        | 400, 401, 403, 404, 409 |
| `DELETE /vulnerabilities/:id`            | Только ADMIN; ID.                                                                                                      | → `204 No Content`                                                                                                                                                                 | 401, 403, 404           |
| `POST /vulnerabilities/recalculate-risk` | Только ADMIN; пустое тело пересчитывает всё, или фильтр `assetId`/`cveId`.                                             | `{"assetId":1}` → `{"data":{"updated":3}}`                                                                                                                                         | 400, 401, 403           |

#### Remediation tasks

| Метод и URL                     | Доступ и параметры                                                                                      | Пример запроса → пример успешного ответа                                                                                                              | Ошибки                  |
| ------------------------------- | ------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------- |
| `GET /remediation-tasks`        | Любая роль; фильтры `status`, `priority`, `assigneeId`, `overdue`; пагинация.                           | `?overdue=true` → `{"data":[{"id":3,"status":"TODO","priority":"URGENT","assignee":{"id":2}}],"meta":{"page":1,"limit":20,"total":1,"totalPages":1}}` | 400, 401                |
| `GET /remediation-tasks/my`     | Любая роль; показывает задачи текущего пользователя; те же фильтры.                                     | → `{"data":[{"id":3,"vulnerability":{"id":41}}],"meta":{"page":1,"limit":20,"total":1,"totalPages":1}}`                                               | 400, 401                |
| `GET /remediation-tasks/:id`    | Любая роль; задача, исполнитель, актив и CVE.                                                           | → `{"data":{"id":3,"assignee":{"id":2},"vulnerability":{"asset":{"id":1},"cve":{"cveId":"CVE-2021-44228"}}}}`                                         | 401, 404                |
| `POST /remediation-tasks`       | ADMIN/ANALYST; `vulnerabilityId`, `assigneeId`; опционально `priority`, `dueDate`, `comment`, `status`. | `{"vulnerabilityId":41,"assigneeId":2,"priority":"HIGH"}` → `{"data":{"id":7,"status":"TODO","vulnerability":{"id":41,"status":"IN_PROGRESS"}}}`      | 400, 401, 403, 404, 409 |
| `PATCH /remediation-tasks/:id`  | ADMIN/ANALYST; `assigneeId`, `status`, `priority`, `dueDate`, `comment`; `DONE` закрывает находку.      | `{"status":"DONE"}` → `{"data":{"id":7,"status":"DONE","completedAt":"2026-11-29T10:00:00.000Z"}}`                                                    | 400, 401, 403, 404, 409 |
| `DELETE /remediation-tasks/:id` | Только ADMIN; ID.                                                                                       | → `204 No Content`                                                                                                                                    | 401, 403, 404           |

#### Reports, Dashboard и служебный маршрут

| Метод и URL                             | Доступ и параметры                                                                                  | Пример запроса → пример успешного ответа                                                                                                    | Ошибки        |
| --------------------------------------- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | ------------- |
| `GET /reports`                          | Любая роль; фильтр `type`, пагинация.                                                               | → `{"data":[{"id":1,"type":"SUMMARY","title":"Initial security posture summary"}],"meta":{"page":1,"limit":20,"total":1,"totalPages":1}}`   | 400, 401      |
| `GET /reports/:id`                      | Любая роль; сохранённый снимок и автор.                                                             | → `{"data":{"id":1,"type":"SUMMARY","data":{"assets":12,"vulnerabilities":40},"generatedBy":{"id":1}}}`                                     | 401, 404      |
| `POST /reports`                         | ADMIN/ANALYST; `title`, `type` (`SUMMARY`, `BY_ASSET`, `BY_SEVERITY`, `REMEDIATION`), `parameters`. | `{"title":"Weekly summary","type":"SUMMARY","parameters":{}}` → `{"data":{"id":2,"title":"Weekly summary","data":{"assets":12,"open":35}}}` | 400, 401, 403 |
| `DELETE /reports/:id`                   | Только ADMIN; ID.                                                                                   | → `204 No Content`                                                                                                                          | 401, 403, 404 |
| `GET /dashboard/summary`                | Любая роль.                                                                                         | → `{"data":{"openVulnerabilities":35,"criticalWithExploits":18,"assets":12,"fixedLast7Days":2,"fixedLast30Days":5}}`                        | 401, 500      |
| `GET /dashboard/most-vulnerable-assets` | Любая роль; `limit` от 1 до 50, по умолчанию 10.                                                    | `?limit=5` → `{"data":[{"asset":{"id":1,"name":"payments-api-01"},"vulnerabilities":8}]}`                                                   | 400, 401, 500 |
| `GET /dashboard/by-asset-type`          | Любая роль.                                                                                         | → `{"data":[{"type":"SERVER","assets":4,"vulnerabilities":15}]}`                                                                            | 401, 500      |
| `GET /dashboard/by-severity`            | Любая роль.                                                                                         | → `{"data":[{"severity":"CRITICAL","vulnerabilities":20}]}`                                                                                 | 401, 500      |
| `GET /dashboard/top-cves`               | Любая роль; `limit` от 1 до 50, по умолчанию 10.                                                    | `?limit=5` → `{"data":[{"cve":{"cveId":"CVE-2021-44228"},"affectedAssets":4}]}`                                                             | 400, 401, 500 |
| `GET /health`                           | Публичный; проверяет соединение с PostgreSQL.                                                       | → `{"data":{"status":"ok","database":"connected","timestamp":"2026-11-29T10:00:00.000Z"}}`                                                  | 500           |

## 8. Проверка API

Все запросы с готовыми телами и примеры сквозного сценария собраны в [docs/api-examples.http](docs/api-examples.http). Ниже полный CRUD для активов через `curl` (пример для Bash; в PowerShell используйте `curl.exe`). После входа скопируйте токен из JSON-ответа:

```bash
BASE=http://localhost:3000/api
TOKEN=$(curl -s "$BASE/auth/login" -H 'Content-Type: application/json' -d '{"email":"admin@vulnguard.local","password":"Admin123!"}' | jq -r '.data.token')

# Create
ASSET_ID=$(curl -s "$BASE/assets" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"curl-server-01","type":"SERVER","criticality":4}' | jq -r '.data.id')
# List
curl -s "$BASE/assets?page=1&limit=20" -H "Authorization: Bearer $TOKEN"
# Get by id
curl -s "$BASE/assets/$ASSET_ID" -H "Authorization: Bearer $TOKEN"
# Patch
curl -s -X PATCH "$BASE/assets/$ASSET_ID" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"criticality":5}'
# Delete (204, empty response)
curl -i -X DELETE "$BASE/assets/$ASSET_ID" -H "Authorization: Bearer $TOKEN"
```

Сквозной поток «скан → находка → задача → закрытие → дашборд» использует seed-CVE `CVE-2021-44228` и любой существующий asset ID:

```bash
ASSET_ID=1
SCAN_ID=$(curl -s "$BASE/scans" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"Demo scan","type":"NETWORK"}' | jq -r '.data.id')
curl -s -X POST "$BASE/scans/$SCAN_ID/start" -H "Authorization: Bearer $TOKEN"
RESULT=$(curl -s -X POST "$BASE/scans/$SCAN_ID/results" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "[{\"assetId\":$ASSET_ID,\"cveId\":\"CVE-2021-44228\"}]")
VULN_ID=$(printf '%s' "$RESULT" | jq -r '.data.data[0].id')
curl -s "$BASE/vulnerabilities?assetId=$ASSET_ID" -H "Authorization: Bearer $TOKEN"
TASK_ID=$(curl -s "$BASE/remediation-tasks" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"vulnerabilityId\":$VULN_ID,\"assigneeId\":2,\"priority\":\"HIGH\"}" | jq -r '.data.id')
curl -s -X PATCH "$BASE/remediation-tasks/$TASK_ID" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"status":"DONE"}'
curl -s "$BASE/dashboard/summary" -H "Authorization: Bearer $TOKEN"
```

## 9. Тесты, CI и Docker

Для интеграционных тестов нужна отдельная пустая PostgreSQL-база. Создайте `.env.test` из `.env.test.example`, задайте URL тестовой БД, затем в Bash/Git Bash загрузите этот URL и примените миграции:

```bash
export DATABASE_URL="$(sed -n 's/^DATABASE_URL=//p' .env.test | tr -d '"')"
npx prisma migrate deploy
npm test
```

Тесты читают `.env.test`, используют только тестовую базу и очищают её таблицы.

```bash
npm test
npm run lint
```

CI GitHub Actions поднимает PostgreSQL 16, применяет миграции, запускает тесты и ESLint на Node 20. Локально только база запускается через `docker compose up -d db`; необязательный контейнер API доступен с профилем `api`.

## 10. Допущения и развитие

- Сканер внешний и имитируется запросами API; VulnGuard не выполняет сетевое сканирование.
- Каталог из 30 CVE — локальные демонстрационные записи со ссылками на NVD; автоматическая синхронизация не включена.
- Одна находка соответствует одной паре «актив + CVE». Новое сканирование обновляет эту запись, а не создаёт дубликат.
- Любая авторизованная роль может читать общие данные; `VIEWER` видит только свои remediation-задачи в маршруте `/my`.
- Время хранится в UTC; бизнес-границы multi-tenancy и организации не входят в модель первой версии.
- Prisma 7 закреплён для устранения известных уязвимостей Prisma CLI; он требует Node.js 20.19+ и PostgreSQL driver adapter. Установка остаётся на JavaScript ES Modules без исходных TypeScript-файлов.

Для seed-оценок используются значения CVSS 3.x NVD; если NVD ещё не опубликовала собственную оценку, используется оценка CNA, отображаемая на карточке NVD. Например, NVD показывает 10.0 для Log4Shell и 9.8 для Spring Framework RCE, а для Citrix Bleed показывает оценку NVD 7.5 и отдельно оценку CNA 9.4. Эти оценки могут различаться по источнику.

Идеи дальнейшего развития: организации и multi-tenancy, интеграция с NVD API, импорт Nessus/OpenVAS, уведомления о просроченных задачах, аудит действий и биллинг.
