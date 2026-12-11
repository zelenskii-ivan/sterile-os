# Восстановление STERILE OS v0.1.0-m1

Всё, что нужно, чтобы восстановить, сбросить или удалить систему. Паролей и токенов
этот файл не содержит: они генерируются на месте, а здесь указано, где они лежат и как
их перевыпустить.

## Где что лежит

| Что | Путь | Восстановимо? |
|---|---|---|
| Бинарник | `/usr/bin/sterile-core`, `/usr/bin/sterile-control` | переустановка из архива релиза |
| Интерфейс | `/usr/share/sterile/ui` | переустановка |
| Службы | `/etc/systemd/system/sterile-{netguard,core}.service` | переустановка |
| Конфигурация сред и политик | `/var/lib/sterile/config.db` | **бэкап** |
| Журнал аудита | `/var/lib/sterile/audit.db` (+ копия: `journalctl -u sterile-core`) | **бэкап** |
| Токен панели | `/var/lib/sterile/api.token` | перевыпуск (см. ниже) |
| Диски сред | `/var/lib/libvirt/images/sterile/ws-<имя>/disk.qcow2` | **бэкап** |
| Базовый образ | `/var/lib/libvirt/images/sterile/base.qcow2` | повторная загрузка |
| Параметры ядра | `/etc/sysctl.d/60-sterile.conf` (ip_forward, arp_ignore) | переустановка |
| Хук libvirt | `/etc/libvirt/hooks/network` | переустановка (+ `systemctl restart libvirtd`) |
| Якорь журнала | `/var/lib/sterile/audit.head` | **бэкап вместе с audit.db** |
| Журнал установки | `/var/log/sterile-install.log` | — |

Версии, с которыми собран релиз: Rust 1.97, Node 22, зависимости зафиксированы в
`core/Cargo.lock` и `ui/package-lock.json`. Целевая ОС: Debian 13 (trixie), x86-64.

## Резервная копия

```bash
sudo systemctl stop sterile-core
sudo tar czf sterile-backup-$(date +%F).tgz /var/lib/sterile /var/lib/libvirt/images/sterile/ws-*
sudo systemctl start sterile-core
```
(Работающие VM перед копированием дисков лучше остановить в панели.)

## Восстановление из копии

```bash
sudo ./install.sh                              # из архива той же версии
sudo systemctl stop sterile-core
sudo tar xzf sterile-backup-YYYY-MM-DD.tgz -C /
sudo sterile-core audit-verify                 # цепочка аудита должна быть цела
sudo systemctl start sterile-core
```
Определения VM и сетей libvirt хранятся в libvirt. Если система переустановлена с нуля,
пересоздайте среду с тем же именем в панели, остановите её и замените её `disk.qcow2`
файлом из копии.

## Частые ситуации

**Панель не открывается.** `systemctl status sterile-core`; `journalctl -u sterile-core -n 50`.
Проверьте, что пользователь в группе: `id | grep sterile` (после `usermod` нужно перелогиниться).

**Перевыпустить токен панели** (например, если он утёк):
```bash
sudo rm /var/lib/sterile/api.token && sudo systemctl restart sterile-core
```
Перезапуск заодно завершает все открытые сессии браузера. Войти снова — `sterile-control`.

**Сеть среды не запускается: «STERILE: ruleset not verified».** Так срабатывает защита (хук libvirt).
Выполните `sudo sterile-core netguard`, затем запустите среду из панели.

**Сетевая политика «расхождение».** Сторож восстанавливает её сам в течение 10 с (работающие VM на это время приостанавливаются). Вручную:
```bash
sudo sterile-core netguard            # перезагрузить правила из config.db и сверить
sudo sterile-core verify --workspace <имя>   # сверка + активный зонд
```

**Цепочка аудита нарушена.** Не удаляйте `audit.db` — это улика. Сохраните копию,
сравните с `journalctl -u sterile-core | grep sterile_audit`, выясните причину.

**Остались служебные namespace/мосты после аварии** (`stprobe*`, `stcanary`, `stbrcanary`):
```bash
for n in $(ip netns list | awk '/^st(probe|canary)/{print $1}'); do sudo ip netns del $n; done
sudo ip link del stbrcanary 2>/dev/null
```

## Полное удаление

```bash
sudo systemctl disable --now sterile-core sterile-netguard
for d in $(sudo virsh -c qemu:///system list --all --name | grep '^sterile-'); do
  sudo virsh -c qemu:///system destroy $d; sudo virsh -c qemu:///system undefine $d --snapshots-metadata; done
for n in $(sudo virsh -c qemu:///system net-list --all --name | grep '^sterile-'); do
  sudo virsh -c qemu:///system net-destroy $n; sudo virsh -c qemu:///system net-undefine $n; done
sudo nft delete table inet sterile
sudo rm -f /usr/bin/sterile-core /usr/bin/sterile-control /etc/systemd/system/sterile-*.service /etc/libvirt/hooks/network \
  /usr/share/applications/sterile-control.desktop /etc/sysctl.d/60-sterile.conf
sudo rm -rf /usr/share/sterile /usr/share/doc/sterile
sudo systemctl daemon-reload
# данные — только если они точно не нужны:
# sudo rm -rf /var/lib/sterile /var/lib/libvirt/images/sterile
# sudo groupdel sterile
```
Пакеты Debian (libvirt, qemu) установщик не удаляет: они могут использоваться другими программами.
