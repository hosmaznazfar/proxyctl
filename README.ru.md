# proxyctl

**Лёгкая консольная программа для управления прокси-узлами и проверки их производительности.**

proxyctl хранит узлы в одном месте, проверяет их с помощью sing-box, Xray и Mihomo и помогает сравнить задержку, загрузку и отдачу данных.

**Язык:** [English](README.md) · [فارسی](README.fa.md) · Русский · [简体中文](README.zh-CN.md)

---

## Какие форматы и файлы поддерживаются?

Текущая документация импорта Proxyctl CLI описывает следующие входные данные:

| Файл или тип данных | Поддерживаемое содержимое |
|---|---|
| Текстовый файл, например `.txt` | Одна поддерживаемая прокси-ссылка на строку |
| Base64-подписка | Декодируется, если результат явно распознаётся как список ссылок, JSON-профиль или Mihomo YAML |
| sing-box JSON | Распознанные прокси-узлы в `outbounds[]` |
| Xray JSON | Распознанные прокси-узлы в `outbounds[]` |
| Mihomo / Clash YAML | Распознанные узлы в `proxies[]` |

Документированные схемы ссылок: **VLESS, VMess, Trojan, Shadowsocks SIP002 и Hysteria2**.

Конфигурация может содержать маршрутизацию, DNS, inbounds, группы и другие настройки уровня профиля. Они не преобразуются автоматически в отдельные узлы. Успешный разбор также не гарантирует поддержку узла каждым прокси-ядром.

Отдельная Rust-библиотека [proxy-importers](https://github.com/hosmaznazfar/proxy-importers) дополнительно предоставляет импорт профилей OpenVPN `.ovpn` через feature `ovpn`. Это само по себе не означает, что импорт OpenVPN уже подключён к CLI Proxyctl.

Форматы приложений NPVS/NPVT, HTTP Injector (`.ehi`), HTTP Custom (`.hc`), TLS Tunnel (`.tls`), Dark Tunnel (`.dark`) и ZIVPN (`.ziv`) пока не заявлены как поддерживаемые текущим публичным CLI-импортёром. Подробности приведены в [таблице форматов](docs/IMPORT_FORMATS.md).

## Быстрый старт

### 1. Сборка

Установите Rust, совместимый с `rust-toolchain.toml` проекта:

```sh
git clone https://github.com/hosmaznazfar/proxyctl.git
cd proxyctl
cargo build --release
```

Исполняемый файл появится в `target/release/proxyctl`.

### 2. Установка прокси-ядер

```sh
proxyctl setup
```

Или выберите ядро:

```sh
proxyctl setup --core sing-box
proxyctl setup --core xray
proxyctl setup --core mihomo
```

### 3. Добавление и импорт узлов

```sh
proxyctl add "vless://..."
proxyctl import ~/Documents/servers.txt
proxyctl import ~/Documents/profile.json
proxyctl import ~/Documents/config.yaml
proxyctl list
proxyctl show 1
```

Исходные файлы не изменяются, а секреты скрываются в обычном выводе.

### 4. Проверка и сравнение

```sh
proxyctl test --node 1 --all-cores
proxyctl report
proxyctl report --history
proxyctl report --compare
```

### 5. Подключение приложений

```sh
proxyctl use 1 --core sing-box
proxyctl status
proxyctl stop
```

Обычный режим предоставляет локальные SOCKS5- и HTTP-прокси на `127.0.0.1:10909`. Настройте этот адрес только в нужных приложениях.

## Сеть и безопасность

Обычный режим не требует прав администратора, не включает системный прокси и не меняет DNS, маршруты или правила межсетевого экрана.

**Режим TUN экспериментальный** и требует повышенных привилегий. Перед включением изучите его ограничения и риски.

## Справка и состояние

```sh
proxyctl --help
proxyctl import --help
proxyctl test --help
```

Основные функции управления узлами, установки ядер, тестирования, отчётов и локального прокси реализованы. TUN остаётся экспериментальным.

## Лицензия

В репозитории пока нет опубликованного файла лицензии или объявления лицензии в метаданных пакета. До публикации лицензии не следует считать повторное использование или распространение кода разрешённым.
