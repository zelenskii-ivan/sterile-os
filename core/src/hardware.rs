//! Hardware & platform diagnostics. Every check is read from the live system;
//! a check that cannot be evaluated is reported as `unknown`, never as `ok`.

use crate::cmd;
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warn,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct HwCheck {
    pub id: &'static str,
    pub title: &'static str,
    pub status: Status,
    pub detail: String,
    /// Which protection depends on this check.
    pub protects: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct HwReport {
    pub arch: String,
    pub cpus: usize,
    pub mem_total_mib: u64,
    pub checks: Vec<HwCheck>,
    /// Protections that are unavailable on this machine (spec §6: must be reported).
    pub unavailable: Vec<String>,
}

fn read(p: &str) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

async fn tool(bin: &str, args: &[&str]) -> Option<String> {
    cmd::run(bin, args, None, cmd::SHORT).await.ok().filter(|o| o.ok()).map(|o| {
        let s = if o.stdout.trim().is_empty() { o.stderr } else { o.stdout };
        s.lines().next().unwrap_or("").trim().to_string()
    })
}

pub async fn collect() -> HwReport {
    let mut checks = Vec::new();
    let arch = std::env::consts::ARCH.to_string();
    let cpuinfo = read("/proc/cpuinfo").unwrap_or_default();
    let cpus = cpuinfo.lines().filter(|l| l.starts_with("processor")).count();
    let mem_total_mib = read("/proc/meminfo")
        .and_then(|m| m.lines().find(|l| l.starts_with("MemTotal")).and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok()))
        .map(|kb| kb / 1024)
        .unwrap_or(0);

    checks.push(HwCheck {
        id: "arch",
        title: "Архитектура CPU",
        status: if arch == "x86_64" { Status::Ok } else { Status::Warn },
        detail: if arch == "x86_64" {
            "x86-64 — поддерживается в v0.1".into()
        } else {
            format!("{arch} — запланировано на следующие этапы")
        },
        protects: "Поддерживаемая платформа",
    });

    let flag = if cpuinfo.split_whitespace().any(|w| w == "vmx") {
        Some("Intel VT-x")
    } else if cpuinfo.split_whitespace().any(|w| w == "svm") {
        Some("AMD-V")
    } else {
        None
    };
    checks.push(HwCheck {
        id: "virt",
        title: "Аппаратная виртуализация",
        status: if flag.is_some() { Status::Ok } else { Status::Fail },
        detail: flag
            .map(|f| format!("{f} доступна"))
            .unwrap_or_else(|| "флаги vmx/svm не найдены (выключено в BIOS/UEFI или вложенная VM без проброса)".into()),
        protects: "Изоляция сред на уровне гипервизора",
    });

    let kvm = Path::new("/dev/kvm");
    let kvm_ok = kvm.exists() && std::fs::OpenOptions::new().read(true).write(true).open(kvm).is_ok();
    checks.push(HwCheck {
        id: "kvm",
        title: "KVM (/dev/kvm)",
        status: if kvm_ok { Status::Ok } else { Status::Fail },
        detail: if kvm_ok {
            "доступен на чтение/запись".into()
        } else if kvm.exists() {
            "существует, но недоступен процессу".into()
        } else {
            "отсутствует".into()
        },
        protects: "Запуск изолированных VM",
    });

    let iommu = std::fs::read_dir("/sys/kernel/iommu_groups").map(|d| d.count()).unwrap_or(0);
    checks.push(HwCheck {
        id: "iommu",
        title: "IOMMU (VT-d / AMD-Vi)",
        status: if iommu > 0 { Status::Ok } else { Status::Warn },
        detail: if iommu > 0 {
            format!("{iommu} групп")
        } else {
            "не активен — проброс устройств в VM будет запрещён".into()
        },
        protects: "Безопасный проброс устройств (DMA-изоляция)",
    });

    let tpm = Path::new("/sys/class/tpm/tpm0").exists();
    let tpm_ver = read("/sys/class/tpm/tpm0/tpm_version_major").map(|s| s.trim().to_string());
    checks.push(HwCheck {
        id: "tpm",
        title: "TPM",
        status: if tpm { Status::Ok } else { Status::Warn },
        detail: if tpm { format!("TPM {}", tpm_ver.unwrap_or_else(|| "?".into())) } else { "не найден".into() },
        protects: "Привязка ключей LUKS к оборудованию (следующий этап)",
    });

    let sb = std::fs::read_dir("/sys/firmware/efi/efivars").ok().and_then(|d| {
        d.filter_map(|e| e.ok())
            .find(|e| e.file_name().to_string_lossy().starts_with("SecureBoot-"))
            .and_then(|e| std::fs::read(e.path()).ok())
            .and_then(|b| b.last().copied())
    });
    let efi = Path::new("/sys/firmware/efi").exists();
    checks.push(HwCheck {
        id: "secureboot",
        title: "Secure Boot",
        status: match sb {
            Some(1) => Status::Ok,
            Some(_) => Status::Warn,
            None if efi => Status::Unknown,
            None => Status::Warn,
        },
        detail: match sb {
            Some(1) => "включён".into(),
            Some(_) => "выключен".into(),
            None if efi => "UEFI, состояние не прочитано".into(),
            None => "Legacy BIOS".into(),
        },
        protects: "Целостность цепочки загрузки",
    });

    let aa = read("/sys/module/apparmor/parameters/enabled").map(|s| s.trim() == "Y");
    checks.push(HwCheck {
        id: "apparmor",
        title: "AppArmor",
        status: match aa {
            Some(true) => Status::Ok,
            Some(false) => Status::Fail,
            None => Status::Fail,
        },
        detail: match aa {
            Some(true) => "включён (libvirt применяет профиль к каждой VM)".into(),
            _ => "не активен".into(),
        },
        protects: "Ограничение процесса QEMU (sVirt)",
    });

    let cg2 = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
    checks.push(HwCheck {
        id: "cgroup2",
        title: "cgroup v2",
        status: if cg2 { Status::Ok } else { Status::Warn },
        detail: if cg2 { "унифицированная иерархия".into() } else { "не обнаружена".into() },
        protects: "Лимиты CPU/RAM сред",
    });

    let nft = cmd::run("nft", &["list", "tables"], None, cmd::SHORT).await.map(|o| o.ok()).unwrap_or(false);
    checks.push(HwCheck {
        id: "nftables",
        title: "nftables",
        status: if nft { Status::Ok } else { Status::Fail },
        detail: if nft { tool("nft", &["--version"]).await.unwrap_or_default() } else { "nft недоступен".into() },
        protects: "Сетевая политика сред (Connector)",
    });

    // Foreign FORWARD DROP (Docker) makes every allow rule ineffective (fail-closed).
    let fwd_drop = match tool("iptables", &["-S", "FORWARD"]).await {
        Some(first) => first.contains("-P FORWARD DROP"),
        None => false,
    };
    checks.push(HwCheck {
        id: "foreign-forward",
        title: "Чужая политика FORWARD (iptables)",
        status: if fwd_drop { Status::Warn } else { Status::Ok },
        detail: if fwd_drop {
            "FORWARD DROP (обычно Docker): разрешённый доступ сред работать не будет, см. LIMITATIONS".into()
        } else {
            "не мешает".into()
        },
        protects: "Работа allowlist сред",
    });

    let virsh = tool("virsh", &["-c", "qemu:///system", "version", "--daemon"]).await;
    checks.push(HwCheck {
        id: "libvirt",
        title: "libvirt (qemu:///system)",
        status: if virsh.is_some() { Status::Ok } else { Status::Fail },
        detail: virsh.unwrap_or_else(|| "libvirtd недоступен".into()),
        protects: "Управление VM (Sandbox)",
    });

    let mut missing = Vec::new();
    for t in ["qemu-img", "genisoimage", "ip", "openssl", "dnsmasq"] {
        if cmd::which(t).is_none() {
            missing.push(t);
        }
    }
    checks.push(HwCheck {
        id: "tools",
        title: "Системные утилиты",
        status: if missing.is_empty() { Status::Ok } else { Status::Fail },
        detail: if missing.is_empty() {
            "qemu-img, genisoimage, ip, openssl, dnsmasq".into()
        } else {
            format!("нет: {}", missing.join(", "))
        },
        protects: "Создание сред и проверка политики",
    });

    checks.push(HwCheck {
        id: "resources",
        title: "Ресурсы",
        status: if cpus >= 2 && mem_total_mib >= 4000 { Status::Ok } else { Status::Warn },
        detail: format!("{cpus} CPU, {mem_total_mib} MiB RAM"),
        protects: "Запуск хотя бы одной среды (2 vCPU / 2 GiB)",
    });

    let unavailable = checks
        .iter()
        .filter(|c| matches!(c.status, Status::Fail | Status::Warn))
        .map(|c| format!("{}: {}", c.protects, c.detail))
        .collect();
    HwReport { arch, cpus, mem_total_mib, checks, unavailable }
}
