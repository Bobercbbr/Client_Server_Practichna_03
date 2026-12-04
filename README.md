# Secure Alert Gateway

**Практична робота № 3 · Захищений канал mTLS та відправка критичних сповіщень на SMTP**

Повна реалізація всіх трьох рівнів завдання мовою **Go**: локальний PKI, mTLS-шлюз із політикою `RequireAndVerifyClientCert`, аудит ідентичності клієнта за принципами Zero Trust та автоматична відправка HTML-листа з вкладеним звітом `incident_report.log`. Сторонні бібліотеки не використовуються - лише стандартна бібліотека Go.

| Параметр | Значення |
|---|---|
| Мова | Go 1.22+ (перевірено на Go 1.27) |
| mTLS-шлюз | `127.0.0.1:8443` |
| Мінімальна версія TLS | TLS 1.3 |
| PKI | власний CA `MyRootCA`, серверний і клієнтський сертифікати |
| SMTP | локальний Mailpit `127.0.0.1:1025`, веб-інтерфейс `http://127.0.0.1:8025` |
| Пошта | MIME `multipart/mixed`: HTML + Base64-вкладення |
| Тести | 22 тести, `go test -race ./...` - без DATA RACE |
| Залежності | лише стандартна бібліотека Go |

---

## Що реалізовано

### Рівень 1 - базовий mTLS-шлюз

- Локальний PKI: кореневий CA, серверний сертифікат для `localhost` із SAN `localhost`, `127.0.0.1`, `::1` та клієнтський сертифікат `CN=dispatcher-agent-01`.
- TLS-слухач на `127.0.0.1:8443` з `ClientAuth: tls.RequireAndVerifyClientCert` і пулом довірених CA.
- Окрема горутина на кожне з'єднання, таймаути рукостискання, читання та запису.
- Обмін одним рядком `КОД: текст\n`; відповідь клієнту підтверджує прийом і обробку.
- Клієнт перевіряє сертифікат шлюзу за тим самим CA та ім'ям `localhost`.

### Рівень 2 - SMTP-сповіщення

- Формування MIME-листа `multipart/mixed` із HTML-тілом у Base64 та вкладенням `incident_report.log` у Base64.
- Кодування теми за RFC 2047 (`=?UTF-8?...?=`), заголовки `Date`, `MIME-Version`, `Content-Language`, `X-Mailer`.
- Три режими SMTP-транспорту: `plain` для локального емулятора, `starttls` для порту 587 і неявний `tls` для порту 465.
- Підтримка кількох отримувачів через кому та необов'язкової SMTP-автентифікації.
- Підтвердження клієнту залежить від результату доставки: успіх або `ALERT DISPATCH FAILED`.

### Рівень 3 - аудит Zero Trust

- Після рукостискання шлюз фіксує CN, організацію, серійний номер, видавця, термін дії, відбиток SHA-256, віддалену адресу, версію TLS і шифр.
- Для кожної події створюється унікальний `Incident ID` та звіт `audit/INC-*.log`.
- Події дописуються в `audit/audit.jsonl` під м'ютексом, тому паралельні клієнти не розривають журнал.
- Клієнти без сертифіката або з сертифікатом стороннього CA відхиляються на етапі TLS - до читання повідомлення.
- У консолі шлюзу відображаються всі етапи: рукостискання, аудит, формування листа, доставка, збереження звіту.

---

## Демонстрація роботи

### Запуск шлюзу та авторизований клієнт

| Шлюз після старту | Авторизований агент |
|---|---|
| ![Старт mTLS-шлюзу](docs/screenshots/02-gateway-startup.png) | ![Авторизований клієнт](docs/screenshots/03-authorized-client.png) |

Шлюз завантажує пул CA, сертифікат `CN=localhost` і відкриває слухач на `127.0.0.1:8443`. Клієнт `CN=dispatcher-agent-01` проходить рукостискання TLS 1.3, надсилає алерт і отримує відповідь:

```text
[SERVER]: ALERT RECEIVED AND VERIFIED; ALERT PROCESSED AND DISPATCHED
```

### Відмова неавторизованим клієнтам

| Спроби підключення | Журнал шлюзу |
|---|---|
| ![Неавторизовані підключення](docs/screenshots/04-unauthorized-access.png) | ![Аудит і відмови](docs/screenshots/05-gateway-audit.png) |

Перевіряються три сценарії: `curl` без клієнтського сертифіката (код 35; Windows Schannel не узгодив TLS 1.3), Go-клієнт без сертифіката (`tls: certificate required`) і клієнт із сертифікатом стороннього CA (`tls: failed to verify certificate: x509: certificate signed by unknown authority`). У журналі шлюзу видно кожну відмову з причиною.

### Лист у Mailpit

![Вхідні Mailpit](docs/screenshots/06-mailpit-inbox.png)

Лист має тему `[CRITICAL] КРИТИЧНА АВАРІЯ: CRITICAL_ERROR · dispatcher-agent-01`, відправника `gateway@internal.net` та отримувача `duty-engineer@internal.net`.

| HTML-тіло листа | Вкладення |
|---|---|
| ![HTML-лист](docs/screenshots/07-mailpit-html.png) | ![Вкладення incident_report.log](docs/screenshots/08-mailpit-attachment.png) |

HTML-таблиця містить час реєстрації, код події, CN, серійний номер, термін дії, віддалену адресу, транспорт і SHA-256 сертифіката. Вкладення `incident_report.log` має тип `application/octet-stream` і доступне для завантаження.

### Звіт аудиту

![Звіт incident_report.log](docs/screenshots/09-incident-report.png)

Той самий звіт зберігається на шлюзі в `audit/INC-*.log`. Він містить блок `ZERO TRUST IDENTITY`, статус доставки та рекомендації черговому інженеру.

---

## Архітектура

```text
┌──────────────────────┐        TLS 1.3 + клієнтський сертифікат        ┌──────────────────────┐
│  dispatcher-agent-01 │ ────────────────────────────────────────────▶ │   mTLS-шлюз :8443    │
│  cmd/client          │ ◀──────────────────────────────────────────── │   internal/gateway   │
└──────────────────────┘        ack: RECEIVED / DISPATCHED              └──────────┬───────────┘
                                                                                   │
                                          ┌────────────────────────────────────────┤
                                          │                                        │
                                          ▼                                        ▼
                               ┌──────────────────────┐                 ┌──────────────────────┐
                               │  audit.Store         │                 │  notify.Notifier     │
                               │  audit/*.log         │                 │  HTML + .log         │
                               │  audit/audit.jsonl   │                 └──────────┬───────────┘
                               └──────────────────────┘                            │
                                                                                   ▼
                                                                        ┌──────────────────────┐
                                                                        │  mailer + SMTP       │
                                                                        │  Mailpit :1025       │
                                                                        └──────────────────────┘
```

| Пакет | Відповідальність |
|---|---|
| `internal/pki` | завантаження CA та пари ключів, опис ідентичності, перевірка ланцюжка |
| `internal/alert` | розбір повідомлення, визначення критичності, обмеження розміру |
| `internal/gateway` | TLS-слухач, рукостискання, аудит, підтвердження клієнту |
| `internal/audit` | текстовий звіт, JSONL-журнал, синхронний запис |
| `internal/notify` | тема листа, HTML-шаблон, вкладення |
| `internal/mailer` | MIME, Base64, SMTP `plain` / `starttls` / `tls` |
| `internal/testcert` | генерація тимчасового PKI для тестів |

---

## PKI та сертифікати

Скрипт `generate_certs.ps1` (Windows) або `generate_certs.sh` (bash) створює повний набір файлів у `certs/`:

| Файл | Призначення |
|---|---|
| `ca.crt`, `ca.key` | кореневий CA `CN=MyRootCA`, термін 10 років |
| `server.crt`, `server.key` | сертифікат шлюзу `CN=localhost`, SAN `localhost`, `127.0.0.1`, `::1` |
| `client.crt`, `client.key` | сертифікат агента `CN=dispatcher-agent-01`, EKU `clientAuth` |
| `rogue/rogue-ca.*` | сторонній CA для перевірки відмови |
| `rogue/rogue-client.*` | клієнт, підписаний стороннім CA |

![Генерація PKI та параметри сертифікатів](docs/screenshots/01-pki-certificates.png)

Ключові вимоги до сертифікатів:

- клієнтський сертифікат має `CN=dispatcher-agent-01` і `extendedKeyUsage=clientAuth`;
- серверний сертифікат має `extendedKeyUsage=serverAuth` і SAN для `localhost`;
- обидва сертифікати підписані одним CA, який шлюз завантажує в `ClientCAs`;
- приватні ключі та згенеровані сертифікати не потрапляють у Git (`.gitignore`).

Перевірка окремого сертифіката:

```powershell
go run ./cmd/certinfo -file certs/client.crt
go run ./cmd/certinfo -file certs/server.crt
```

---

## Протокол обміну

Клієнт надсилає один рядок у форматі `КОД: текст\n`. Код складається з великих латинських літер, цифр, `_` або `-`; максимальний розмір повідомлення - 4096 байт.

| Ситуація | Відповідь шлюзу |
|---|---|
| Лист доставлено | `[SERVER]: ALERT RECEIVED AND VERIFIED; ALERT PROCESSED AND DISPATCHED` |
| Помилка SMTP | `[SERVER]: ALERT RECEIVED AND VERIFIED; ALERT DISPATCH FAILED` |
| Некоректний алерт | `[SERVER]: ALERT REJECTED: <причина>` |
| Немає сертифіката | TLS-помилка, з'єднання закривається до обміну даними |
| Сторонній CA | TLS-помилка перевірки ланцюжка |

Критичність визначається за кодом і текстом: `CRITICAL` або `FATAL` дають `КРИТИЧНА АВАРІЯ`, `ERROR` - `ПОМИЛКА`, `WARN` - `ПОПЕРЕДЖЕННЯ`, інші - `ІНФОРМАЦІЯ`.

---

## Поштове сповіщення

Лист формується як `multipart/mixed` із двома частинами:

1. `text/html; charset=UTF-8` у Base64 - картка інциденту з даними аудиту.
2. `application/octet-stream` у Base64 - файл `incident_report.log`.

Усі рядки завершуються `CRLF`, тема кодується через `mime.QEncoding`, Base64 розбивається на рядки по 76 символів. HTML-шаблон екранує дані клієнта засобами `html/template`, тому текст алерту не може вставити розмітку.

Вміст звіту `incident_report.log`:

- `Incident ID`, час реєстрації, критичність, код і повний текст алерту;
- блок `ZERO TRUST IDENTITY`: CN, організація, серійний номер, видавець, термін дії, SHA-256, віддалена адреса, TLS і шифр;
- блок `DELIVERY`: статус SMTP і текст помилки, якщо доставка не вдалася;
- блок `ACTION REQUIRED` із трьома кроками для чергового інженера.

---

## Швидкий старт

### 1. Підготовка

Потрібні Go 1.22+ та OpenSSL. На Windows зручно використати OpenSSL із Git for Windows - скрипт знаходить його автоматично.

```powershell
git clone https://github.com/Bobercbbr/Client_Server_Practichna_03.git
cd Client_Server_Practichna_03
go mod download
```

### 2. Генерація PKI

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\generate_certs.ps1
```

Для Linux, macOS або Git Bash:

```bash
bash generate_certs.sh
```

### 3. Локальний SMTP-сервер

Використовується портативний Mailpit: він не потребує Docker і прав адміністратора.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run-mailpit.ps1 -Fresh
```

Скрипт завантажує Mailpit у `.tools\mailpit`, очищує базу та запускає SMTP на `127.0.0.1:1025`, веб-інтерфейс - на `http://127.0.0.1:8025`.

### 4. Збірка

```powershell
New-Item -ItemType Directory -Force bin | Out-Null
go build -o bin\gateway.exe .\cmd\server
go build -o bin\dispatcher.exe .\cmd\client
go build -o bin\rogue.exe .\cmd\rogue
go build -o bin\certinfo.exe .\cmd\certinfo
```

### 5. Запуск шлюзу

```powershell
.\bin\gateway.exe `
  -listen 127.0.0.1:8443 `
  -certs certs `
  -smtp 127.0.0.1:1025 `
  -to duty-engineer@internal.net `
  -audit audit
```

### 6. Відправка алерту

```powershell
.\bin\dispatcher.exe `
  -addr 127.0.0.1:8443 `
  -certs certs `
  -msg "CRITICAL_ERROR: Database connection timeout on node-04"
```

Після цього лист з'являється в Mailpit, а звіт - у `audit/`.

### 7. Перевірка відмови

```powershell
curl.exe -k -sS https://localhost:8443
.\bin\rogue.exe -addr 127.0.0.1:8443 -certs certs -mode none
.\bin\rogue.exe -addr 127.0.0.1:8443 -certs certs -mode rogue
```

Усі три команди завершуються помилкою TLS. Це очікуваний результат: шлюз не приймає з'єднання без довіреного клієнтського сертифіката.

### 8. Повний демонстраційний прогін

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run-demo.ps1
```

Скрипт збирає бінарники, запускає Mailpit, генерує PKI, відкриває вікна шлюзу та клієнтів, знімає скриншоти в `docs/screenshots` і зупиняє процеси.

---

## Параметри команд

### Шлюз `cmd/server`

| Прапорець | Типове значення | Опис |
|---|---|---|
| `-listen` | `127.0.0.1:8443` | адреса mTLS-слухача |
| `-certs` | `certs` | директорія з `ca.crt`, `server.crt`, `server.key` |
| `-smtp` | `127.0.0.1:1025` | адреса SMTP-сервера |
| `-smtp-mode` | `plain` | `plain`, `starttls` або `tls` |
| `-smtp-user` | з `SMTP_USERNAME` | ім'я користувача SMTP |
| `-smtp-pass` | з `SMTP_PASSWORD` | пароль SMTP |
| `-from` | `gateway@internal.net` | адреса відправника |
| `-to` | `duty-engineer@internal.net` | отримувачі через кому |
| `-audit` | `audit` | директорія звітів і JSONL |
| `-timeout` | `10s` | таймаут мережевих операцій |
| `-tls-min` | `1.3` | мінімальна версія TLS: `1.2` або `1.3` |

### Клієнт `cmd/client`

| Прапорець | Типове значення | Опис |
|---|---|---|
| `-addr` | `127.0.0.1:8443` | адреса шлюзу |
| `-certs` | `certs` | директорія з `client.crt`, `client.key`, `ca.crt` |
| `-ca` | `<certs>/ca.crt` | окремий шлях до CA |
| `-server-name` | `localhost` | ім'я для перевірки сертифіката шлюзу |
| `-msg` | `CRITICAL_ERROR: ...` | текст алерту |
| `-timeout` | `10s` | таймаут з'єднання |

### Режими SMTP

| Режим | Порт | Коли використовується |
|---|---|---|
| `plain` | 1025 | локальний Mailpit або MailHog |
| `starttls` | 587 | корпоративний SMTP із підвищенням до TLS |
| `tls` | 465 | SMTPS із шифруванням із першого байта |

Для реального постачальника послуг облікові дані краще передавати через змінні середовища:

```powershell
$env:SMTP_MODE = "starttls"
$env:SMTP_USERNAME = "alert@example.net"
$env:SMTP_PASSWORD = "..."
.\bin\gateway.exe -smtp smtp.example.net:587 -to duty@example.net
```

Приклад змінних наведено в `.env.example`.

---

## Аудит і журнали

Для кожного успішного рукостискання в консолі з'являються рядки:

```text
[АУДИТ ZERO TRUST] Клієнт верифікований: CN=dispatcher-agent-01, Серійний номер=03:72:E9:...
[АУДИТ ZERO TRUST] Видавець: CN=MyRootCA,O=Secure Alert Lab
[АУДИТ ZERO TRUST] Дійсний до 2027-12-04 (364 дн.)
[АУДИТ ZERO TRUST] SHA-256: B6:EF:3D:A7:82:53:C7:56:1E:...
[АУДИТ ZERO TRUST] Транспорт: TLS 1.3 / TLS_AES_128_GCM_SHA256
```

Після обробки створюються:

- `audit/INC-YYYYMMDD-HHMMSS-NNN-XXXXXXXX.log` - текстовий звіт для вкладення;
- `audit/audit.jsonl` - один JSON-об'єкт на подію з повним описом сертифіката, алерту та доставки.

Ідентифікатор інциденту містить час, порядковий номер і останні 8 шістнадцяткових цифр серійного номера сертифіката. Це дозволяє зіставити лист, звіт і запис у JSONL без додаткових таблиць.

---

## Тестування

```powershell
gofmt -l .
go vet ./...
go test ./...
go test -race ./...
```

![Тести та збірка](docs/screenshots/10-tests.png)

| Пакет | Що перевіряють тести |
|---|---|
| `internal/alert` | розбір коду, критичність, відмова для порожнього або задовгого тексту |
| `internal/audit` | запис звіту, дописування JSONL, заборона порожньої директорії |
| `internal/gateway` | успішний ack, аудит, помилка notifier, відмова без сертифіката та зі стороннім CA |
| `internal/mailer` | структура MIME, Base64, заголовки, локальна SMTP-доставка |
| `internal/notify` | тема й HTML, екранування даних, перевірка залежностей |
| `internal/pki` | завантаження пари ключів, пул CA, опис ідентичності |

Інтеграційні тести піднімають справжній TLS-слухач на вільному порту та використовують тимчасовий PKI з `internal/testcert`, тому не залежать від файлів у `certs/`.

---

## Структура проєкту

```text
.
├── cmd/
│   ├── server/          mTLS-шлюз
│   ├── client/          авторизований агент диспетчеризації
│   ├── rogue/           перевірка відмови без сертифіката та зі стороннім CA
│   └── certinfo/        перегляд параметрів PEM-сертифіката
├── internal/
│   ├── alert/           розбір повідомлення
│   ├── audit/           звіти та JSONL-журнал
│   ├── gateway/         TLS-сервер та обробка сесії
│   ├── mailer/          MIME і SMTP-транспорт
│   ├── notify/          HTML-лист і вкладення
│   ├── pki/             робота з сертифікатами
│   └── testcert/        PKI для тестів
├── scripts/
│   ├── get-mailpit.ps1  завантаження Mailpit
│   ├── run-mailpit.ps1  запуск SMTP-емулятора
│   ├── run-demo.ps1     повний демонстраційний прогін
│   ├── capture-window.ps1
│   ├── capture-mail.cjs
│   └── window-*.ps1     вікна для демонстрації
├── docs/
│   ├── screenshots/     реальні скриншоти роботи
│   └── sample-incident_report.log
├── generate_certs.ps1   генерація PKI для Windows
├── generate_certs.sh    генерація PKI для bash
├── .env.example
└── go.mod
```

---

## Висновки

- Створено локальний PKI та налаштовано двосторонню TLS-автентифікацію: сервер перевіряє клієнта, клієнт перевіряє сервер.
- Політика `RequireAndVerifyClientCert` разом із пулом `ClientCAs` відхиляє неавторизовані підключення до обміну даними.
- Аудит Zero Trust фіксує CN, серійний номер, видавця, термін дії та SHA-256 для кожної сесії.
- Лист формується коректним MIME-повідомленням із HTML-тілом і Base64-вкладенням, тому відкривається в поштових клієнтах без сторонніх бібліотек.
- Шлюз підтримує локальний SMTP-емулятор і реальні сервери з `STARTTLS` або неявним TLS.
- 22 тести, включно з `-race`, підтверджують коректність обробки з'єднань, аудиту та пошти.
- Усі результати перевірено реальними запусками: скриншоти в `docs/screenshots` зняті з працюючих вікон і веб-інтерфейсу Mailpit.
