//! What a copy leaves out, which is also what putting it in place leaves
//! alone: the machine's own hardware, identity and network, the daemon's
//! own identity and its state about this machine, and every mount that
//! isn't a real filesystem of the machine's own.

use crate::MARKER;

/// What belongs to the machine itself rather than to what runs on it.
pub const MACHINE_OWN: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/tmp",
    "/var/tmp",
    "/lost+found",
    "/snap",
    "/boot",
    "/lib/modules",
    "/usr/lib/modules",
    "/etc/fstab",
    "/etc/crypttab",
    "/etc/mtab",
    "/etc/hostname",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/machine-id",
    "/var/lib/dbus/machine-id",
    "/etc/netplan",
    "/etc/network",
    "/etc/systemd/network",
    "/etc/NetworkManager",
    "/var/lib/NetworkManager",
    "/etc/cloud",
    "/var/lib/cloud",
    "/var/lib/dhcp",
    "/etc/ssh/ssh_host_*",
    "/etc/default/grub",
    "/etc/default/grub.d",
    "/var/lib/systemd/random-seed",
    "/swapfile",
    "/swap.img",
    "/var/log/journal",
    "/var/cache/apt",
    "/var/lib/docker/overlay2/*/merged",
];

/// The daemon's own: its binary (and the copies an update keeps beside
/// it), its unit, its logs, and its state about this machine. Its state
/// about the apps (apps, keys, networks, backups, manifest.json) isn't
/// here, so it comes along; what of it is in state.db goes in the marker.
pub const DAEMON_OWN: &[&str] = &[
    "/usr/local/bin/serverosd",
    "/usr/local/bin/serverosd.*",
    "/etc/systemd/system/serverosd.service",
    "/etc/systemd/system/serverosd.service.d",
    "/var/log/serveros",
    "/var/lib/serveros/state.db*",
    "/var/lib/serveros/jobs",
    "/var/lib/serveros/starts",
    "/var/lib/serveros/inventory.json",
    "/var/lib/serveros/update.json",
    "/var/lib/serveros/clone",
    "/etc/sudoers.d/serveros-clone",
    "/var/lib/serveros-clone",
];

/// The daemon's config folder is its identity, except these files, which
/// describe what runs on the machine and come along.
pub const CONFIG_DIR: &str = "/etc/serveros";
pub const CONFIG_CARRIED: &[&str] = &["tunnel.env"];

/// Where removable disks and a provider's scratch disks are mounted: left
/// out, apart from real filesystems mounted right inside them (a data
/// volume at /mnt/volume_x, say).
pub const MOUNT_DIRS: &[&str] = &["/mnt", "/media"];

/// Filesystems that are never the machine's own data: kernel views,
/// memory, a container's merged layers, images, network shares, removable
/// media and FUSE.
const NOT_DATA: &[&str] = &[
    "proc",
    "sysfs",
    "tmpfs",
    "devtmpfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "overlay",
    "overlayfs",
    "aufs",
    "shiftfs",
    "squashfs",
    "nsfs",
    "mqueue",
    "hugetlbfs",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "bpf",
    "configfs",
    "efivarfs",
    "autofs",
    "binfmt_misc",
    "rpc_pipefs",
    "nfsd",
    "ramfs",
    "fusectl",
    "selinuxfs",
    "ecryptfs",
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "smbfs",
    "9p",
    "virtiofs",
    "ceph",
    "glusterfs",
    "iso9660",
    "udf",
    "vboxsf",
    "vmhgfs",
    "davfs",
    "zram",
];

/// One line of /proc/self/mountinfo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// `major:minor`.
    pub device: String,
    /// The path inside the filesystem that's mounted here.
    pub root: String,
    pub point: String,
    pub fstype: String,
    pub source: String,
}

/// A path as mountinfo escapes it (`\040` for a space).
fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 4 <= bytes.len() {
            let digits = &bytes[i + 1..i + 4];
            if digits.iter().all(|b| (b'0'..=b'7').contains(b)) {
                let value = digits.iter().fold(0u32, |v, d| v * 8 + u32::from(d - b'0'));
                if let Ok(value) = u8::try_from(value) {
                    out.push(value);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_mountinfo(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            let (before, after) = line.split_once(" - ")?;
            let fields: Vec<&str> = before.split(' ').collect();
            let mut rest = after.split(' ');
            Some(Mount {
                device: fields.get(2)?.to_string(),
                root: unescape(fields.get(3)?),
                point: unescape(fields.get(4)?),
                fstype: rest.next()?.to_string(),
                source: unescape(rest.next().unwrap_or_default()),
            })
        })
        .collect()
}

/// Which mount points under `/` are copied and which aren't.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MountPlan {
    /// Real filesystems, `/` among them: their files are copied.
    pub copied: Vec<String>,
    /// Everything else, left out (or, on a destination, left alone).
    pub skipped: Vec<String>,
}

/// `inner` is `outer` or under it, a whole path component at a time.
fn within(inner: &str, outer: &str) -> bool {
    inner == outer
        || outer == "/"
        || inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Real filesystems are copied: `/` always (in a container it's an
/// overlay), then each one on a device (or a ZFS dataset) that isn't a
/// second view of one already copied, like a bind mount. The rest are
/// skipped.
pub fn plan(mounts: &[Mount]) -> MountPlan {
    let mut plan = MountPlan::default();
    let mut copied: Vec<&Mount> = Vec::new();
    for mount in mounts {
        if mount.point == "/" {
            copied.push(mount);
            plan.copied.push(mount.point.clone());
            continue;
        }
        let not_data = NOT_DATA.contains(&mount.fstype.as_str())
            || mount.fstype.starts_with("fuse")
            || !(mount.source.starts_with('/') || mount.fstype == "zfs");
        let second_view = copied
            .iter()
            .any(|c| c.device == mount.device && within(&mount.root, &c.root));
        if not_data || second_view {
            plan.skipped.push(mount.point.clone());
        } else {
            copied.push(mount);
            plan.copied.push(mount.point.clone());
        }
    }
    plan
}

/// A path as an rsync pattern: its wildcard characters matched as they
/// are. A backslash only escapes in a pattern that has a wildcard in it.
pub(crate) fn pattern(path: &str) -> String {
    if path.contains(['*', '?', '[']) {
        let mut out = String::with_capacity(path.len() + 4);
        for c in path.chars() {
            if matches!(c, '*' | '?' | '[' | '\\') {
                out.push('\\');
            }
            out.push(c);
        }
        out
    } else {
        path.to_string()
    }
}

/// Paths an exclude rule of the static lists already covers.
fn covered(point: &str) -> bool {
    MACHINE_OWN
        .iter()
        .chain(DAEMON_OWN)
        .filter(|e| !e.contains('*'))
        .any(|e| within(point, e))
}

/// Mount points that can't be written in a rule file are left to the
/// static rules: a line break would end the rule.
fn writable(point: &str) -> bool {
    !point.chars().any(char::is_control)
}

/// Mounts right inside /mnt or /media, which a copy carries.
fn in_mount_dir(point: &str) -> bool {
    MOUNT_DIRS.iter().any(|dir| {
        point
            .strip_prefix(dir)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|name| !name.is_empty() && !name.contains('/'))
    })
}

fn static_rules(out: &mut String) {
    for dir in MOUNT_DIRS {
        out.push_str(&format!("- {dir}/*\n"));
    }
    for path in MACHINE_OWN.iter().chain(DAEMON_OWN) {
        out.push_str(&format!("- {path}\n"));
    }
}

fn skipped_rules(plan: &MountPlan, out: &mut String) {
    for point in &plan.skipped {
        if point != "/" && writable(point) && !covered(point) {
            out.push_str(&format!("- {}\n", pattern(point)));
        }
    }
}

/// The sender's rules (`rsync --filter="merge FILE"`), first match wins:
/// of /etc/serveros only what describes the apps, real filesystems right
/// inside /mnt and /media, then everything left out.
pub fn sender_rules(plan: &MountPlan) -> String {
    let mut out = String::from("# Written by serverosd for a machine copy.\n");
    for name in CONFIG_CARRIED {
        out.push_str(&format!("+ {CONFIG_DIR}/{name}\n"));
    }
    out.push_str(&format!("- {CONFIG_DIR}/*\n"));
    for point in &plan.copied {
        if in_mount_dir(point) && writable(point) {
            out.push_str(&format!("+ {}\n", pattern(point)));
        }
    }
    skipped_rules(plan, &mut out);
    static_rules(&mut out);
    out
}

/// What an apply leaves alone on the destination, first match wins: the
/// marker, the daemon's whole config folder (what of it comes along is
/// copied in after), the same lists as the sender's, and this machine's
/// own mounts that aren't real filesystems. `carried` are the folders
/// the copy brought right inside /mnt and /media (`/mnt/volume_x`).
pub fn apply_rules(local: &MountPlan, carried: &[String]) -> String {
    let mut out = String::from("# Written by serverosd to put a machine copy in place.\n");
    out.push_str(&format!("- /{MARKER}\n"));
    out.push_str(&format!("- {CONFIG_DIR}\n"));
    for point in carried {
        if in_mount_dir(point) && writable(point) {
            out.push_str(&format!("+ {}\n", pattern(point)));
        }
    }
    skipped_rules(local, &mut out);
    static_rules(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A VPS running Docker, with a data disk at /var/lib/postgresql, a
    /// volume at /mnt/volume_ams3_01, a bind mount of a folder already
    /// copied, a btrfs /home subvolume, an NFS share and LXD's lxcfs.
    const MOUNTINFO: &str = "\
22 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw
23 22 0:21 / /proc rw,nosuid shared:12 - proc proc rw
24 22 0:22 / /sys rw,nosuid shared:7 - sysfs sysfs rw
25 24 0:26 / /sys/fs/cgroup rw shared:9 - cgroup2 cgroup2 rw
26 22 0:5 / /dev rw,nosuid shared:2 - devtmpfs udev rw
27 22 0:25 / /run rw,nosuid shared:5 - tmpfs tmpfs rw
28 22 252:15 / /boot/efi rw,relatime shared:3 - vfat /dev/vda15 rw
29 22 252:16 / /var/lib/postgresql rw,relatime shared:30 - ext4 /dev/vdb1 rw
30 22 252:32 / /mnt/volume_ams3_01 rw,relatime shared:31 - ext4 /dev/sda rw
31 22 252:1 /srv/shared /var/www/shared rw,relatime shared:1 - ext4 /dev/vda1 rw
32 22 0:40 /@home /home rw,relatime shared:33 - btrfs /dev/vdc rw
33 22 0:41 / /srv/nfs rw,relatime shared:34 - nfs4 10.0.0.5:/export rw
34 22 0:42 / /var/lib/lxcfs rw,nosuid shared:35 - fuse.lxcfs lxcfs rw
35 22 0:43 / /var/lib/docker/overlay2/4f1c/merged rw,relatime shared:36 - overlay overlay rw,lowerdir=x
36 22 0:44 / /var/lib/docker/containers/4f1c/mounts/shm rw shared:37 - tmpfs shm rw
37 22 0:45 / /snap/core22/1612 ro shared:38 - squashfs /dev/loop0 ro
38 22 0:46 / /srv/my\\040files rw shared:39 - tmpfs tmpfs rw
39 22 0:47 / /media/cdrom ro shared:40 - iso9660 /dev/sr0 ro
40 22 252:48 / /mnt/a/b rw shared:41 - ext4 /dev/sdb rw
";

    #[test]
    fn real_filesystems_are_copied_and_nothing_else() {
        let mounts = parse_mountinfo(MOUNTINFO);
        assert_eq!(mounts.len(), 19);
        assert_eq!(mounts[16].point, "/srv/my files");
        let plan = plan(&mounts);
        assert_eq!(
            plan.copied,
            vec![
                "/",
                "/boot/efi",
                "/var/lib/postgresql",
                "/mnt/volume_ams3_01",
                "/home",
                "/mnt/a/b",
            ]
        );
        for skipped in [
            "/proc",
            "/sys/fs/cgroup",
            "/run",
            "/var/www/shared",
            "/srv/nfs",
            "/var/lib/lxcfs",
            "/var/lib/docker/overlay2/4f1c/merged",
            "/var/lib/docker/containers/4f1c/mounts/shm",
            "/snap/core22/1612",
            "/srv/my files",
            "/media/cdrom",
        ] {
            assert!(plan.skipped.iter().any(|p| p == skipped), "{skipped}");
        }
    }

    #[test]
    fn the_sender_leaves_out_the_machine_and_the_daemon_but_not_the_apps() {
        let rules = sender_rules(&plan(&parse_mountinfo(MOUNTINFO)));
        let lines: Vec<&str> = rules.lines().collect();
        let at = |line: &str| {
            lines
                .iter()
                .position(|l| *l == line)
                .unwrap_or_else(|| panic!("no {line:?} in\n{rules}"))
        };
        // Only the tunnel's token of the daemon's config folder.
        assert!(at("+ /etc/serveros/tunnel.env") < at("- /etc/serveros/*"));
        // A data volume right inside /mnt comes along; the rest of /mnt
        // and /media doesn't, nor a disk deeper inside it.
        assert!(at("+ /mnt/volume_ams3_01") < at("- /mnt/*"));
        assert!(!rules.contains("+ /mnt/a/b"));
        assert!(at("- /media/*") > 0);
        for skipped in [
            "- /var/www/shared",
            "- /srv/nfs",
            "- /var/lib/lxcfs",
            "- /var/lib/docker/containers/4f1c/mounts/shm",
            "- /srv/my files",
        ] {
            at(skipped);
        }
        // Already left out by a rule of its own.
        assert!(!rules.contains("- /sys/fs/cgroup"));
        assert!(!rules.contains("- /snap/core22"));
        for own in [
            "- /etc/hostname",
            "- /etc/ssh/ssh_host_*",
            "- /var/lib/docker/overlay2/*/merged",
            "- /usr/local/bin/serverosd",
            "- /var/lib/serveros/state.db*",
            "- /var/lib/serveros/clone",
            "- /etc/sudoers.d/serveros-clone",
        ] {
            at(own);
        }
        // The daemon's app state comes along.
        for kept in [
            "apps",
            "keys",
            "networks",
            "backups",
            "manifest.json",
            "clones",
        ] {
            assert!(
                !rules.contains(&format!("/var/lib/serveros/{kept}")),
                "{kept}"
            );
        }
        assert!(!rules.lines().any(|l| l == "- /" || l == "- /home"));
    }

    #[test]
    fn an_apply_leaves_this_machines_own_alone() {
        let local = plan(&parse_mountinfo(MOUNTINFO));
        let rules = apply_rules(&local, &["/mnt/volume_ams3_01".to_string()]);
        let lines: Vec<&str> = rules.lines().collect();
        assert_eq!(lines[1], "- /.serveros-clone-final");
        assert_eq!(lines[2], "- /etc/serveros");
        assert_eq!(lines[3], "+ /mnt/volume_ams3_01");
        assert!(rules.contains("\n- /var/lib/lxcfs\n"));
        assert!(rules.contains("\n- /mnt/*\n"));
        assert!(rules.contains("\n- /boot\n"));
        assert!(rules.contains("\n- /var/lib/serveros/clone\n"));
    }

    #[test]
    fn odd_mount_points_are_matched_as_they_are() {
        assert_eq!(pattern("/srv/a*b"), "/srv/a\\*b");
        assert_eq!(pattern("/srv/a\\b"), "/srv/a\\b");
        assert_eq!(pattern("/srv/[x]?"), "/srv/\\[x]\\?");
        assert!(within("/var/lib/docker/x", "/var/lib/docker"));
        assert!(!within("/var/lib/dockerd", "/var/lib/docker"));
        assert!(within("/anything", "/"));
        assert!(!writable("/srv/a\nb"));
        assert_eq!(unescape("/a\\134b\\011c"), "/a\\b\tc");
    }
}
