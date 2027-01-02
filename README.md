<a href="https://github.com/Kochurin/pochini-internet/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/cover-dark.svg"><img src="docs/cover-light.svg" width="100%" alt="Почини интернет. Находит, что осталось сломанным после VPN, и чинит по кнопке"></picture></a>

# Почини интернет

Программа для Windows 10 и 11. Находит, что осталось сломанным после VPN или прокси, и чинит по кнопке

**[Скачать PochiniInternet.exe](https://github.com/Kochurin/pochini-internet/releases/latest/download/PochiniInternet.exe)**, установка не нужна

![Программа нашла четыре причины](docs/many.png)

> [!NOTE]
> Версия 0.1.0, первая. У программы нет платной цифровой подписи, поэтому Windows может показать синее окно «Система Windows защитила ваш компьютер». Код открыт, программу можно собрать самому, команда ниже. Сброс DNS, прокси системных служб и часов ещё мало проверен на разных компьютерах: если что-то не починилось, напишите в [Issues](https://github.com/Kochurin/pochini-internet/issues) и приложите отчёт из программы

## Когда поможет

- VPN закрыли или удалили, и сайты перестали открываться
- Браузер пишет `ERR_PROXY_CONNECTION_FAILED`, «Нет подключения к прокси-серверу» или «Прокси-сервер отказывается принимать соединения»
- `DNS_PROBE_FINISHED_NXDOMAIN` или `DNS_PROBE_FINISHED_NO_INTERNET`
- `NET::ERR_CERT_DATE_INVALID`, «Часы спешат» или «Часы отстают»

## Что проверяет

| Проверка | Чинит сама |
|---|---|
| Системный прокси и сценарий PAC, которые ведут в закрытую программу | да |
| Прокси в переменных `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` | да |
| Прокси системных служб (WinHTTP) | да, спросит разрешение Windows |
| Вписанный вручную DNS, который не отвечает | да, спросит разрешение Windows |
| Часы: спешат или отстают больше чем на 2 минуты | да, спросит разрешение Windows |
| Несколько включённых VPN, запрет исходящих соединений, записи в `hosts` | нет, подскажет, что сделать |

Прокси с работы, то есть адрес не на вашем компьютере, программа не трогает. Прежние настройки сохраняются в `%LOCALAPPDATA%\PochiniInternet\backup.txt`, кнопка «Вернуть как было» ставит их обратно. Часы назад не переводятся

## Что программа отправляет в сеть

Проверяет связь с ya.ru, vk.com, YouTube, Discord, Instagram и публичными DNS, спрашивает у сайтов точное время. Отчёт никуда не уходит, он только копируется в буфер по вашей кнопке

## Сборка

Нужен .NET SDK

```powershell
dotnet build src -c Release -o dist
```

Проверка: `dist\PochiniInternet.exe --test log.txt`, настройки Windows при этом не меняются

---

Реклама. Если Windows в порядке, а VPN всё равно не работает: [@SkyrimVPN_bot](https://t.me/SkyrimVPN_bot?start=pochini_gh), 3 дня бесплатно в Telegram

Другие проекты: [github.com/Kochurin](https://github.com/Kochurin)
