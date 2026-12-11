#!/usr/bin/env bash
# STERILE OS v0.1.0-m1 — installer (two user steps, spec §6).
#
#   Step 1: hardware check + choice of installation profile
#   Step 2: confirmation + automatic deployment
#
# Target: Debian 13 (trixie), x86-64 with hardware virtualisation.
# Run from the unpacked release directory:   sudo ./install.sh
# Non-interactive:  sudo ./install.sh --profile standard --yes
#                   sudo ./install.sh --profile offline --image /path/debian-13-genericcloud-amd64.qcow2 \
#                        --sha512 <значение из SHA512SUMS Debian> --yes
set -euo pipefail

VERSION=0.1.0-m1
HERE=$(cd "$(dirname "$0")" && pwd)
IMG_DIR=/var/lib/libvirt/images/sterile
IMG_URL_BASE=https://cloud.debian.org/images/cloud/trixie/latest
IMG_NAME=debian-13-genericcloud-amd64.qcow2
PROFILE=""; ASSUME_YES=0; LOCAL_IMAGE=""; LOCAL_SHA512=""

while [ $# -gt 0 ]; do
  case "$1" in
    --profile) PROFILE=$2; shift 2 ;;
    --image) LOCAL_IMAGE=$2; shift 2 ;;
    --sha512) LOCAL_SHA512=$2; shift 2 ;;
    --yes|-y) ASSUME_YES=1; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option $1"; exit 2 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "Запустите через sudo."; exit 1; }
for f in bin/sterile-core ui/index.html systemd/sterile-core.service systemd/sterile-netguard.service sterile-control libvirt-hook-network; do
  [ -e "$HERE/$f" ] || { echo "В каталоге релиза нет $f — запускайте install.sh из распакованного архива (make dist)."; exit 1; }
done

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
row()  { printf '  %-34s %-6s %s\n' "$1" "$2" "$3"; }

# ============================================================== STEP 1
bold "STERILE OS $VERSION — Шаг 1 из 2: проверка оборудования"
BLOCKERS=0; WARNINGS=()

. /etc/os-release 2>/dev/null || true
if [ "${ID:-}" = "debian" ] && [ "${VERSION_ID:-}" = "13" ]; then row "ОС" OK "Debian 13"; else
  row "ОС" WARN "${PRETTY_NAME:-unknown} — проверялась только Debian 13"; WARNINGS+=("ОС не Debian 13"); fi

ARCH=$(uname -m)
if [ "$ARCH" = "x86_64" ]; then row "Архитектура" OK "x86-64"; else row "Архитектура" FAIL "$ARCH (ARM64 — следующий этап)"; BLOCKERS=$((BLOCKERS+1)); fi

if grep -qwE 'vmx|svm' /proc/cpuinfo; then row "Аппаратная виртуализация" OK "$(grep -qw vmx /proc/cpuinfo && echo Intel VT-x || echo AMD-V)"; else
  row "Аппаратная виртуализация" FAIL "нет vmx/svm — включите в BIOS/UEFI"; BLOCKERS=$((BLOCKERS+1)); fi

if [ -e /dev/kvm ]; then row "/dev/kvm" OK ""; else row "/dev/kvm" WARN "появится после установки qemu/kvm, если виртуализация включена"; fi

if [ -n "$(ls -A /sys/kernel/iommu_groups 2>/dev/null)" ]; then row "IOMMU" OK ""; else row "IOMMU" WARN "нет — проброс устройств в VM будет запрещён"; WARNINGS+=("нет IOMMU"); fi
if [ -e /sys/class/tpm/tpm0 ]; then row "TPM" OK ""; else row "TPM" WARN "нет — привязка ключей к железу недоступна"; WARNINGS+=("нет TPM"); fi
if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = "Y" ]; then row "AppArmor" OK ""; else row "AppArmor" WARN "выключен — QEMU не будет ограничен профилем"; WARNINGS+=("AppArmor выключен"); fi

MEM=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
CPUS=$(nproc)
if [ "$MEM" -ge 4000 ] && [ "$CPUS" -ge 2 ]; then row "Ресурсы" OK "$CPUS CPU, $MEM MiB"; else row "Ресурсы" WARN "$CPUS CPU, $MEM MiB (рекомендуется ≥2 CPU и ≥4 GiB)"; fi

FREE=$(df -Pm /var/lib | awk 'NR==2{print $4}')
if [ "$FREE" -ge 10000 ]; then row "Свободно в /var/lib" OK "$FREE MiB"; else row "Свободно в /var/lib" WARN "$FREE MiB (нужно ≥10 GiB)"; fi

if [ "$BLOCKERS" -gt 0 ]; then
  echo; echo "Установка невозможна: $BLOCKERS блокирующих проблем (см. FAIL)."; exit 1
fi
[ ${#WARNINGS[@]} -gt 0 ] && { echo; echo "Будут недоступны функции защиты: ${WARNINGS[*]}"; }

echo
echo "Профили установки:"
echo "  1) standard — Core, Control Center, базовый образ Debian 13 скачивается с cloud.debian.org (проверка SHA-512)"
echo "  2) offline  — то же, но базовый образ берётся из локального файла (--image)"
if [ -z "$PROFILE" ]; then
  if [ "$ASSUME_YES" -eq 1 ]; then PROFILE=standard; else
    read -rp "Выберите профиль [1]: " a; case "${a:-1}" in 1) PROFILE=standard ;; 2) PROFILE=offline ;; *) echo "неверный выбор"; exit 2 ;; esac
  fi
fi
case "$PROFILE" in
  standard) ;;
  offline) [ -z "$LOCAL_IMAGE" ] && { [ "$ASSUME_YES" -eq 1 ] && { echo "--image обязателен для offline"; exit 2; }; read -rp "Путь к $IMG_NAME: " LOCAL_IMAGE; }
           [ -f "$LOCAL_IMAGE" ] || { echo "файл не найден: $LOCAL_IMAGE"; exit 1; } ;;
  *) echo "неизвестный профиль $PROFILE"; exit 2 ;;
esac

# ============================================================== STEP 2
TARGET_USER=${SUDO_USER:-}
echo
bold "Шаг 2 из 2: подтверждение конфигурации"
cat <<EOF
  Профиль:               $PROFILE
  Пакеты Debian:         libvirt-daemon-system dnsmasq-base qemu-system-x86 qemu-utils genisoimage nftables conntrack ebtables iproute2 openssl apparmor curl xdg-utils
  Будет установлено:     /usr/bin/sterile-core, /usr/bin/sterile-control, /usr/share/sterile/ui
  Службы:                sterile-netguard (до libvirt), sterile-core (API на 127.0.0.1:8737)
  Данные:                /var/lib/sterile (root:sterile, 0750) — БД, аудит, токен
  Диски сред:            /var/lib/libvirt/images/sterile (0711)
  Сеть хоста:            net.ipv4.ip_forward=1 (нужно для выхода сред в сеть по allowlist);
                         таблица nftables 'inet sterile' (запрет по умолчанию для мостов stbr*)
  Доступ к панели:       группа 'sterile'${TARGET_USER:+, в неё будет добавлен пользователь $TARGET_USER}
  Телеметрия:            нет
EOF
if [ "$ASSUME_YES" -ne 1 ]; then read -rp "Продолжить установку? [y/N]: " a; [ "${a:-n}" = "y" ] || [ "${a:-n}" = "Y" ] || { echo "Отменено."; exit 0; }; fi

LOG=/var/log/sterile-install.log
exec > >(tee -a "$LOG") 2>&1
step() { printf '\n→ %s\n' "$*"; }

step "Установка системных пакетов"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends libvirt-daemon-system dnsmasq-base qemu-system-x86 qemu-utils genisoimage nftables conntrack ebtables iproute2 openssl apparmor curl ca-certificates xdg-utils

step "Группа и каталоги"
getent group sterile >/dev/null || groupadd --system sterile
[ -n "$TARGET_USER" ] && usermod -aG sterile "$TARGET_USER"
install -d -m 0750 -o root -g sterile /var/lib/sterile
install -d -m 0711 -o root -g root "$IMG_DIR"   # QEMU must traverse to disks; no listing

step "Файлы STERILE"
install -m 0755 "$HERE/bin/sterile-core" /usr/bin/sterile-core
install -m 0755 "$HERE/sterile-control" /usr/bin/sterile-control
rm -rf /usr/share/sterile/ui && install -d /usr/share/sterile && cp -r "$HERE/ui" /usr/share/sterile/ui
install -m 0644 "$HERE/systemd/sterile-netguard.service" "$HERE/systemd/sterile-core.service" /etc/systemd/system/
install -m 0644 "$HERE/sterile-control.desktop" /usr/share/applications/sterile-control.desktop
install -d /etc/libvirt/hooks
if [ -e /etc/libvirt/hooks/network ] && ! grep -q "installed by STERILE OS" /etc/libvirt/hooks/network; then
  echo "ВНИМАНИЕ: /etc/libvirt/hooks/network уже существует и не принадлежит STERILE — не трогаю его."
  echo "Без хука сеть среды может быть запущена вручную в обход проверки правил (см. LIMITATIONS)."
else
  install -m 0755 "$HERE/libvirt-hook-network" /etc/libvirt/hooks/network
fi
install -d /usr/share/doc/sterile && cp -r "$HERE/docs/." /usr/share/doc/sterile/ 2>/dev/null || true

step "Параметры ядра"
cat > /etc/sysctl.d/60-sterile.conf <<'SYSCTL'
net.ipv4.ip_forward = 1
# answer ARP only for addresses on the receiving interface: guests cannot discover
# host LAN/VPN addresses through their bridge (REVIEW-001 #13)
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
SYSCTL
sysctl -q -p /etc/sysctl.d/60-sterile.conf

step "Базовый образ среды"
DEST="$IMG_DIR/base.qcow2"
if [ "$PROFILE" = "standard" ]; then
  TMP=$(mktemp -d)
  curl --fail --proto '=https' --tlsv1.2 -L -o "$TMP/SHA512SUMS" "$IMG_URL_BASE/SHA512SUMS"
  curl --fail --proto '=https' --tlsv1.2 -L -o "$TMP/$IMG_NAME" "$IMG_URL_BASE/$IMG_NAME"
  (cd "$TMP" && grep " $IMG_NAME\$" SHA512SUMS | sha512sum -c -) || { echo "Контрольная сумма образа НЕ совпала — установка прервана."; exit 1; }
  install -m 0444 "$TMP/$IMG_NAME" "$DEST"; rm -rf "$TMP"
else
  ACTUAL=$(sha512sum "$LOCAL_IMAGE" | cut -d' ' -f1)
  if [ -z "$LOCAL_SHA512" ]; then
    [ "$ASSUME_YES" -eq 1 ] && { echo "Для offline-профиля нужен --sha512 (значение из SHA512SUMS Debian)."; exit 1; }
    echo "SHA-512 файла: $ACTUAL"; read -rp "Вставьте опубликованное значение SHA-512 для сверки: " LOCAL_SHA512
  fi
  [ "$ACTUAL" = "$LOCAL_SHA512" ] || { echo "SHA-512 не совпадает — установка прервана."; exit 1; }
  install -m 0444 "$LOCAL_IMAGE" "$DEST"
fi
# The base image must be a standalone qcow2: a backing file could point QEMU at host files.
INFO=$(qemu-img info --output=json "$DEST")
if ! echo "$INFO" | grep -q '"format": "qcow2"' || echo "$INFO" | grep -q '"backing-filename"'; then
  rm -f "$DEST"; echo "Базовый образ отклонён: нужен самостоятельный qcow2 без backing-файла."; exit 1
fi
qemu-img info "$DEST" | head -3

step "Запуск служб"
systemctl daemon-reload
systemctl enable libvirtd >/dev/null 2>&1 || true
systemctl restart libvirtd   # picks up the network hook
systemctl enable --now sterile-netguard.service sterile-core.service
sleep 2

step "Проверка после установки"
/usr/bin/sterile-core verify && echo "Сетевая политика загружена и сверена с ядром."
systemctl is-active --quiet sterile-core && echo "sterile-core работает."

echo
bold "Готово."
echo "Откройте Control Center: в меню приложений «STERILE Control Center» или командой sterile-control"
[ -n "$TARGET_USER" ] && echo "(пользователь $TARGET_USER добавлен в группу sterile — нужно выйти из сеанса и войти снова)"
echo "Журнал установки: $LOG. Восстановление и удаление: /usr/share/doc/sterile/Восстановление/README.md"
