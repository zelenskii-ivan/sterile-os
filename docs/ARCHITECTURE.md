# Архитектура STERILE OS v0.1.0-m1

```
┌──────────────────────── хост Debian 13 ────────────────────────────────────┐
│  браузер ──HTTP 127.0.0.1:8737 (токен)──▶ sterile-core (root, systemd)     │
│  Control Center (React)                    ├─ api.rs      API + UI          │
│                                            ├─ store.rs    config.db         │
│                                            ├─ audit.rs    audit.db + journal│
│                                            ├─ hardware.rs / crypto.rs       │
│                                            ├─ sandbox.rs ──virsh──▶ libvirt │
│                                            ├─ connector.rs ─nft──▶ ядро     │
│                                            └─ probe.rs  ──ip netns──▶ мост  │
│                                                                             │
│  nftables: table inet sterile (forward / input / postrouting)              │
│                                                                             │
│   ┌── VM «work» (KVM, sVirt/AppArmor) ──┐                                   │
│   │ virtio-net ──tap──▶ мост stbr0 10.77.0.1/24 ──маршрутизация──▶ uplink  │
│   └─────────────────────────────────────┘         ▲                         │
│                       netns stprobe0 (10.77.0.250)┘ зонд на том же мосту    │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Компоненты (соответствие §4 ТЗ)

| Модуль ТЗ | Реализация v0.1 | Файл |
|---|---|---|
| 4.1 Core | демон, жизненный цикл сред, API, сторож политики | `core/src/main.rs`, `api.rs` |
| 4.2 Crypto | проверка возможностей системного OpenSSL (без своей криптографии) | `crypto.rs` |
| 4.3 Sandbox | KVM через libvirt; одна среда = VM + сеть + overlay-диск | `sandbox.rs` |
| 4.4 Connector | nftables, allowlist, статическая и активная проверка | `netpolicy.rs`, `connector.rs`, `probe.rs` |
| 4.5 Inspector | не реализован (следующая веха) | — |
| 4.6 Language Gateway | не реализован; точка интеграции — раздел Modules | — |
| 4.7 Audit | хэш-цепочка SHA-256 в SQLite (UPDATE/DELETE запрещены триггерами) + journald | `audit.rs` |

## Жизненный цикл среды

1. **Создание** — запись в config.db → применение ruleset (появляется правило-диспетчер
   `stbr<N>` с запретом всего) → overlay qcow2 поверх базового образа → cloud-init ISO с
   разовым паролем (в UI показывается один раз; на диске только SHA-512-crypt-хэш внутри ISO)
   → `virsh net-define` + `virsh define`.
2. **Запуск** — применение ruleset → статическая сверка (при расхождении отказ) →
   `net-start` → активный зонд на мосту (при FAIL отказ) → `virsh start`.
3. **Смена политики** — валидация → сохранение → применение → сверка → зонд, если сеть активна.
4. **Удаление** — destroy, undefine (+ метаданные снимков), удаление сети и каталога
   диска, пересборка ruleset.

## Исполнение внешних команд

Только через `cmd.rs`: без shell, аргументы вектором, таймаут на каждый вызов. Имена
сред валидируются `^[a-z][a-z0-9-]{0,23}$`, числовые параметры ограничены диапазонами.

## Хранение

| Путь | Права | Что |
|---|---|---|
| `/var/lib/sterile/` | root:sterile 0750 | config.db, audit.db (0600), api.token (0640) |
| `/var/lib/libvirt/images/sterile/` | root 0711 | base.qcow2 (0444), `ws-<имя>/` диски и seed |
| `/usr/share/sterile/ui` | 0644 | собранный Control Center |

## Защита локального API

Только 127.0.0.1; токен Bearer (сравнение за постоянное время); проверка `Host`
(защита от DNS-rebinding) и `Origin` (CSRF); CSP `default-src 'self'`, запрет фреймов.
Токен передаётся в URL-фрагменте (не уходит на сервер) и сразу убирается из адресной строки.
