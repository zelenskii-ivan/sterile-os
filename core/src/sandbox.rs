//! STERILE Sandbox — KVM workspaces managed through libvirt (`virsh`, qemu:///system).
//!
//! Each workspace:
//! * own qcow2 overlay disk on top of a read-only verified base image → own filesystem;
//! * own libvirt network in `open` mode (libvirt adds no firewall rules; STERILE owns
//!   them all), own bridge `stbr<N>`, libvirt DNS disabled;
//! * no host filesystem shares, no USB, no sound, no graphics, no guest agent channel,
//!   no balloon; KSM page sharing disabled (cross-VM side channels);
//! * sVirt/AppArmor confinement applied by libvirt (default security driver);
//! * vCPU count and RAM size fixed at creation.

use crate::cmd;
use crate::netpolicy;
use crate::store::WorkspaceRec;
use anyhow::{anyhow, bail, Context, Result};
use rand::Rng;
use serde::Serialize;
use std::path::{Path, PathBuf};

const VIRSH_URI: &str = "qemu:///system";

pub struct Sandbox {
    /// Directory for workspace disks and seeds. Must be traversable by the QEMU
    /// user (libvirt-qemu); defaults to /var/lib/libvirt/images/sterile (0711).
    /// Control data (databases, token) lives elsewhere (/var/lib/sterile, 0750).
    pub vm_dir: PathBuf,
    pub base_image: PathBuf,
    pub dns_resolver: std::net::Ipv4Addr,
}

#[derive(Debug, Clone, Serialize)]
pub struct WsState {
    pub domain: String,
    pub network_active: bool,
}

pub fn dom_name(ws: &str) -> String {
    format!("sterile-{ws}")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('\'', "&apos;").replace('"', "&quot;")
}

pub fn mac(index: u8) -> String {
    format!("52:54:00:77:{index:02x}:0a")
}

pub fn network_xml(ws: &WorkspaceRec, resolver: std::net::Ipv4Addr) -> String {
    let i = ws.index;
    format!(
        r#"<network xmlns:dnsmasq='http://libvirt.org/schemas/network/dnsmasq/1.0'>
  <name>{name}</name>
  <forward mode='open'/>
  <bridge name='{br}' stp='off' delay='0'/>
  <mac address='{brmac}'/>
  <dns enable='no'/>
  <ip address='{gw}' netmask='255.255.255.0'>
    <dhcp>
      <range start='{guest}' end='{guest}'/>
      <host mac='{mac}' ip='{guest}'/>
    </dhcp>
  </ip>
  <dnsmasq:options>
    <dnsmasq:option value='dhcp-option=option:dns-server,{resolver}'/>
  </dnsmasq:options>
</network>
"#,
        name = dom_name(&ws.name),
        br = netpolicy::bridge_name(i),
        gw = netpolicy::gateway(i),
        guest = netpolicy::guest_ip(i),
        mac = mac(i),
        brmac = bridge_mac(i),
    )
}

/// Fixed bridge MAC: otherwise Linux uses the lowest port MAC, which changes when the
/// probe's veth joins/leaves and breaks the guest's ARP entry for the gateway.
pub fn bridge_mac(index: u8) -> String {
    format!("52:54:00:77:{index:02x}:01")
}

pub fn domain_xml(ws: &WorkspaceRec, disk: &Path, seed: &Path) -> String {
    format!(
        r#"<domain type='kvm'>
  <name>{name}</name>
  <description>STERILE workspace — managed by sterile-core, do not edit manually</description>
  <memory unit='MiB'>{mem}</memory>
  <currentMemory unit='MiB'>{mem}</currentMemory>
  <memoryBacking><nosharepages/></memoryBacking>
  <vcpu placement='static'>{vcpus}</vcpu>
  <os><type arch='x86_64' machine='q35'>hvm</type><boot dev='hd'/></os>
  <features><acpi/><apic/><vmport state='off'/></features>
  <cpu mode='host-passthrough' migratable='on'/>
  <clock offset='utc'/>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>restart</on_reboot>
  <on_crash>destroy</on_crash>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' discard='unmap'/>
      <source file='{disk}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <source file='{seed}'/>
      <target dev='sda' bus='sata'/>
      <readonly/>
    </disk>
    <interface type='network'>
      <source network='{name}'/>
      <mac address='{mac}'/>
      <model type='virtio'/>
      <!-- libvirt nwfilter: guest cannot spoof MAC, IP or ARP (REVIEW-001 #6) -->
      <filterref filter='clean-traffic'>
        <parameter name='IP' value='{guest_ip}'/>
      </filterref>
    </interface>
    <controller type='usb' model='none'/>
    <serial type='pty'><target port='0'/></serial>
    <console type='pty'><target type='serial' port='0'/></console>
    <!-- A VGA adapter is required: without it the guest's GRUB never hands over to the
         kernel (found by vm-e2e/boot-diag). There is still no graphics element, so the screen is
         not exported anywhere. -->
    <video><model type='vga' vram='16384' heads='1' primary='yes'/></video>
    <memballoon model='none'/>
    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
  </devices>
</domain>
"#,
        name = dom_name(&ws.name),
        mem = ws.memory_mib,
        vcpus = ws.vcpus,
        disk = xml_escape(&disk.to_string_lossy()),
        seed = xml_escape(&seed.to_string_lossy()),
        mac = mac(ws.index),
        guest_ip = netpolicy::guest_ip(ws.index),
    )
}

pub fn user_data(password_hash: &str) -> String {
    format!(
        "#cloud-config\n\
         users:\n  - name: sterile\n    lock_passwd: false\n    passwd: \"{password_hash}\"\n    shell: /bin/bash\n    sudo: ALL=(ALL) NOPASSWD:ALL\n\
         disable_root: true\nssh_pwauth: false\npackage_update: false\npackage_upgrade: false\n"
    )
}

async fn virsh(args: &[&str]) -> Result<String> {
    let mut a = vec!["-c", VIRSH_URI];
    a.extend_from_slice(args);
    cmd::run_ok("virsh", &a, None, cmd::LONG).await
}
async fn virsh_quiet(args: &[&str]) -> bool {
    let mut a = vec!["-c", VIRSH_URI];
    a.extend_from_slice(args);
    cmd::run("virsh", &a, None, cmd::LONG).await.map(|o| o.ok()).unwrap_or(false)
}

fn random_password() -> String {
    const ALPHA: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut r = rand::rng();
    (0..20).map(|_| ALPHA[r.random_range(0..ALPHA.len())] as char).collect()
}

impl Sandbox {
    fn ws_dir(&self, name: &str) -> PathBuf {
        self.vm_dir.join(format!("ws-{name}"))
    }

    /// Create disk, seed and libvirt definitions. Returns the one-time console password.
    pub async fn create(&self, ws: &WorkspaceRec) -> Result<String> {
        if !self.base_image.is_file() {
            bail!("base image {} is missing — run the installer step 2", self.base_image.display());
        }
        let dir = self.ws_dir(&ws.name);
        if dir.exists() {
            bail!("workspace directory already exists: {}", dir.display());
        }
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::create_dir_all(&dir).await?;
        // QEMU (libvirt-qemu) needs to traverse, not list; files are chowned by libvirt at start.
        for d in [&self.vm_dir, &dir] {
            tokio::fs::set_permissions(d, std::fs::Permissions::from_mode(0o711)).await?;
        }
        let res = self.create_inner(ws, &dir).await;
        if res.is_err() {
            let _ = self.destroy(ws).await;
        }
        res
    }

    async fn create_inner(&self, ws: &WorkspaceRec, dir: &Path) -> Result<String> {
        let disk = dir.join("disk.qcow2");
        let seed = dir.join("seed.iso");
        let base = self.base_image.to_string_lossy().to_string();
        cmd::run_ok(
            "qemu-img",
            &["create", "-f", "qcow2", "-F", "qcow2", "-b", &base, &disk.to_string_lossy(), &format!("{}G", ws.disk_gib)],
            None,
            cmd::LONG,
        )
        .await?;

        let password = random_password();
        let hash = cmd::run_ok("openssl", &["passwd", "-6", "-stdin"], Some(&format!("{password}\n")), cmd::SHORT).await?;
        let ud = dir.join("user-data");
        let md = dir.join("meta-data");
        tokio::fs::write(&ud, user_data(hash.trim())).await?;
        tokio::fs::write(&md, format!("instance-id: {}\nlocal-hostname: {}\n", dom_name(&ws.name), ws.name)).await?;
        cmd::run_ok(
            "genisoimage",
            &[
                "-quiet",
                "-output",
                &seed.to_string_lossy(),
                "-volid",
                "cidata",
                "-joliet",
                "-rock",
                &ud.to_string_lossy(),
                &md.to_string_lossy(),
            ],
            None,
            cmd::LONG,
        )
        .await?;
        // the hash is in the ISO; keep no extra copies on disk
        let _ = tokio::fs::remove_file(&ud).await;
        let _ = tokio::fs::remove_file(&md).await;

        let net_file = dir.join("network.xml");
        let dom_file = dir.join("domain.xml");
        tokio::fs::write(&net_file, network_xml(ws, self.dns_resolver)).await?;
        tokio::fs::write(&dom_file, domain_xml(ws, &disk, &seed)).await?;
        virsh(&["net-define", &net_file.to_string_lossy()]).await.context("net-define")?;
        virsh(&["define", &dom_file.to_string_lossy()]).await.context("define")?;
        Ok(password)
    }

    pub async fn state(&self, ws: &WorkspaceRec) -> WsState {
        let n = dom_name(&ws.name);
        let domain = virsh(&["domstate", &n]).await.map(|s| s.trim().to_string()).unwrap_or_else(|_| "undefined".into());
        let network_active =
            virsh(&["net-info", &n]).await.map(|s| s.lines().any(|l| l.starts_with("Active:") && l.contains("yes"))).unwrap_or(false);
        WsState { domain, network_active }
    }

    pub async fn start_network(&self, ws: &WorkspaceRec) -> Result<()> {
        let n = dom_name(&ws.name);
        if !self.state(ws).await.network_active {
            virsh(&["net-start", &n]).await.context("net-start")?;
        }
        Ok(())
    }

    pub async fn start_vm(&self, ws: &WorkspaceRec) -> Result<()> {
        virsh(&["start", &dom_name(&ws.name)]).await.context("start").map(|_| ())
    }

    pub async fn stop(&self, ws: &WorkspaceRec, force: bool) -> Result<()> {
        let n = dom_name(&ws.name);
        if force {
            virsh(&["destroy", &n]).await?;
        } else {
            virsh(&["shutdown", &n]).await?;
        }
        Ok(())
    }

    pub async fn suspend(&self, ws: &WorkspaceRec) -> Result<()> {
        virsh(&["suspend", &dom_name(&ws.name)]).await.map(|_| ())
    }
    pub async fn resume(&self, ws: &WorkspaceRec) -> Result<()> {
        virsh(&["resume", &dom_name(&ws.name)]).await.map(|_| ())
    }

    /// Remove everything: VM, snapshots metadata, network, disk, seed.
    pub async fn destroy(&self, ws: &WorkspaceRec) -> Result<()> {
        let n = dom_name(&ws.name);
        virsh_quiet(&["destroy", &n]).await;
        virsh_quiet(&["undefine", &n, "--snapshots-metadata"]).await;
        virsh_quiet(&["net-destroy", &n]).await;
        virsh_quiet(&["net-undefine", &n]).await;
        let dir = self.ws_dir(&ws.name);
        if dir.exists() {
            // guard against path confusion: must be a direct child of vm_dir
            if dir.parent() != Some(self.vm_dir.as_path()) {
                return Err(anyhow!("refusing to delete unexpected path {}", dir.display()));
            }
            tokio::fs::remove_dir_all(&dir).await?;
        }
        if virsh_quiet(&["dominfo", &n]).await {
            bail!("domain {n} still defined after delete");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netpolicy::Policy;

    fn ws() -> WorkspaceRec {
        WorkspaceRec {
            name: "dev".into(),
            index: 3,
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
            created_at: String::new(),
            policy: Policy::default(),
        }
    }

    #[test]
    fn domain_has_no_host_passthrough_devices() {
        let x = domain_xml(&ws(), Path::new("/var/lib/libvirt/images/sterile/ws-dev/disk.qcow2"), Path::new("/x/seed.iso"));
        for forbidden in
            ["<filesystem", "<hostdev", "<redirdev", "<sound", "<graphics", "<channel", "<smartcard", "<input type='passthrough'"]
        {
            assert!(!x.contains(forbidden), "{forbidden} must not be present");
        }
        assert!(x.contains("<controller type='usb' model='none'/>"));
        assert!(x.contains("<memballoon model='none'/>"));
        assert!(x.contains("<model type='vga'"), "guest needs a VGA adapter to boot (GRUB)");
        assert!(x.contains("<nosharepages/>"));
        assert!(x.contains("52:54:00:77:03:0a"));
        assert!(x.contains("<filterref filter='clean-traffic'>") && x.contains("value='10.77.3.10'"), "anti-spoofing filter");
    }

    #[test]
    fn network_is_open_mode_with_dns_disabled() {
        let x = network_xml(&ws(), "9.9.9.9".parse().unwrap());
        assert!(x.contains("<forward mode='open'/>"));
        assert!(x.contains("<dns enable='no'/>"));
        assert!(x.contains("<bridge name='stbr3' stp='off'"), "STP must be off: it delays port forwarding and voids the probe");
        assert!(x.contains("10.77.3.1"));
        assert!(x.contains("<mac address='52:54:00:77:03:01'/>"), "bridge MAC must be pinned");
        assert!(!x.contains("<ip family='ipv6'"));
    }

    #[test]
    fn xml_escaping() {
        assert_eq!(xml_escape("a'b<c>&\""), "a&apos;b&lt;c&gt;&amp;&quot;");
    }

    #[test]
    fn password_alphabet() {
        let p = random_password();
        assert_eq!(p.len(), 20);
        assert!(p.chars().all(|c| c.is_ascii_alphanumeric()));
    }
}
