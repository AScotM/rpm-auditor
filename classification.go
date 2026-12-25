// SPDX-License-Identifier: GPL-3.0-or-later
package main

import "strings"

// Category rules retain every original category and its prefix matches.
// Names and hyphen-separated subpackages are matched, not arbitrary substrings.
// A package may belong to several categories.
type categoryRule struct {
	Name     string
	Prefixes []string
}

var categoryRules = []categoryRule{
	{Name: "kernel", Prefixes: []string{"kernel", "kernel-core", "kernel-modules", "kernel-devel", "kernel-tools", "kernel-headers"}},
	{Name: "bootloader", Prefixes: []string{"grub2", "shim", "efibootmgr"}},
	{Name: "init-system", Prefixes: []string{"systemd", "sysvinit", "openrc"}},
	{Name: "package-management", Prefixes: []string{"rpm", "dnf", "libdnf", "hawkey", "createrepo", "dnf5", "libdnf5", "python3-dnf", "python3-libdnf5", "dnf5daemon", "microdnf", "yum", "rpm-sequoia"}},
	{Name: "selinux", Prefixes: []string{"selinux", "policycoreutils", "setools", "setroubleshoot", "libselinux", "libsemanage", "libsepol"}},
	{Name: "firewall", Prefixes: []string{"firewalld", "nftables", "iptables"}},
	{Name: "ssh", Prefixes: []string{"openssh", "dropbear"}},
	{Name: "crypto", Prefixes: []string{"openssl", "gnutls", "nss", "libgcrypt", "libxcrypt"}},
	{Name: "certificates", Prefixes: []string{"ca-certificates", "p11-kit", "trust"}},
	{Name: "container-runtime", Prefixes: []string{"podman", "buildah", "skopeo", "crun", "runc", "conmon", "containerd"}},
	{Name: "container-network", Prefixes: []string{"netavark", "aardvark", "cni-plugins", "containernetworking", "aardvark-dns"}},
	{Name: "virtualization", Prefixes: []string{"qemu", "libvirt", "virt-manager", "edk2", "ovmf", "virtiofsd"}},
	{Name: "network-tools", Prefixes: []string{"iproute", "iputils", "net-tools", "ethtool", "tcpdump"}},
	{Name: "dns", Prefixes: []string{"bind", "unbound", "dnsmasq", "systemd-resolved"}},
	{Name: "web-server", Prefixes: []string{"httpd", "nginx", "lighttpd", "caddy"}},
	{Name: "reverse-proxy", Prefixes: []string{"haproxy", "envoy", "traefik"}},
	{Name: "php", Prefixes: []string{"php", "composer"}},
	{Name: "python", Prefixes: []string{"python3", "python", "pyproject"}},
	{Name: "go", Prefixes: []string{"golang", "go-toolset", "go"}},
	{Name: "rust", Prefixes: []string{"rust", "cargo"}},
	{Name: "compiler", Prefixes: []string{"gcc", "clang", "llvm", "binutils", "make", "cmake"}},
	{Name: "debugger", Prefixes: []string{"gdb", "lldb", "strace", "ltrace", "perf"}},
	{Name: "java", Prefixes: []string{"java", "openjdk", "maven", "gradle"}},
	{Name: "javascript", Prefixes: []string{"nodejs", "npm", "yarn"}},
	{Name: "perl", Prefixes: []string{"perl", "cpan"}},
	{Name: "ruby", Prefixes: []string{"ruby", "gem", "bundler"}},
	{Name: "postgresql", Prefixes: []string{"postgresql", "libpq"}},
	{Name: "mariadb", Prefixes: []string{"mariadb", "mysql"}},
	{Name: "sqlite", Prefixes: []string{"sqlite"}},
	{Name: "redis", Prefixes: []string{"redis", "valkey"}},
	{Name: "mongodb", Prefixes: []string{"mongodb", "mongosh"}},
	{Name: "monitoring", Prefixes: []string{"prometheus", "node-exporter", "grafana", "collectd", "telegraf"}},
	{Name: "logging", Prefixes: []string{"rsyslog", "syslog-ng", "journald", "logrotate"}},
	{Name: "scheduler", Prefixes: []string{"cronie", "at", "anacron"}},
	{Name: "backup", Prefixes: []string{"borg", "restic", "rsync", "bacula", "duplicity"}},
	{Name: "filesystem", Prefixes: []string{"xfsprogs", "e2fsprogs", "btrfs-progs", "zfs", "util-linux"}},
	{Name: "storage", Prefixes: []string{"lvm2", "mdadm", "multipath", "smartmontools", "nvme-cli"}},
	{Name: "nfs", Prefixes: []string{"nfs-utils", "libnfs"}},
	{Name: "samba", Prefixes: []string{"samba", "cifs-utils"}},
	{Name: "iscsi", Prefixes: []string{"iscsi", "open-iscsi", "targetcli"}},
	{Name: "printing", Prefixes: []string{"cups", "ghostscript"}},
	{Name: "mail", Prefixes: []string{"postfix", "dovecot", "sendmail", "exim"}},
	{Name: "time-sync", Prefixes: []string{"chrony", "ntp", "timesync"}},
	{Name: "authentication", Prefixes: []string{"sssd", "krb5", "openldap", "pam", "authselect"}},
	{Name: "audit", Prefixes: []string{"audit", "ausearch", "aureport"}},
	{Name: "integrity", Prefixes: []string{"aide", "ima-evm", "fsverity"}},
	{Name: "hardware", Prefixes: []string{"dmidecode", "hwdata", "fwupd", "lshw"}},
	{Name: "firmware", Prefixes: []string{"microcode", "linux-firmware", "fwupd"}},
	{Name: "compression", Prefixes: []string{"gzip", "bzip2", "xz", "zstd", "lz4"}},
	{Name: "archive", Prefixes: []string{"tar", "unzip", "zip", "cpio"}},
	{Name: "shell", Prefixes: []string{"bash", "zsh", "fish", "dash"}},
	{Name: "terminal", Prefixes: []string{"ncurses", "tmux", "screen", "readline"}},
	{Name: "editor", Prefixes: []string{"vim", "nano", "emacs", "neovim"}},
	{Name: "git", Prefixes: []string{"git", "git-lfs", "git-core"}},
	{Name: "http-client", Prefixes: []string{"curl", "wget", "libcurl"}},
	{Name: "xml", Prefixes: []string{"libxml", "xmlstarlet", "xslt"}},
	{Name: "json", Prefixes: []string{"jq", "json-c", "rapidjson"}},
	{Name: "yaml", Prefixes: []string{"libyaml", "yq", "python3-pyyaml"}},
	{Name: "text-tools", Prefixes: []string{"grep", "sed", "gawk", "coreutils", "diffutils"}},
	{Name: "localization", Prefixes: []string{"glibc-langpack", "langpacks", "icu"}},
	{Name: "font", Prefixes: []string{"fontconfig", "freetype", "dejavu-fonts"}},
	{Name: "graphics", Prefixes: []string{"mesa", "vulkan", "libdrm"}},
	{Name: "desktop", Prefixes: []string{"gnome", "kde", "plasma", "cinnamon", "xfce"}},
	{Name: "wayland", Prefixes: []string{"wayland", "weston", "wlroots"}},
	{Name: "xorg", Prefixes: []string{"xorg-x11", "xwayland", "libx11"}},
	{Name: "audio", Prefixes: []string{"pipewire", "pulseaudio", "alsa"}},
	{Name: "bluetooth", Prefixes: []string{"bluez", "bluetooth"}},
	{Name: "wifi", Prefixes: []string{"wpa_supplicant", "iwd", "wireless-regdb"}},
	{Name: "network-manager", Prefixes: []string{"networkmanager", "nmstate"}},
	{Name: "vpn", Prefixes: []string{"openvpn", "wireguard", "strongswan", "libreswan"}},
	{Name: "routing", Prefixes: []string{"frr", "bird", "quagga"}},
	{Name: "ldap", Prefixes: []string{"openldap", "389-ds"}},
	{Name: "kerberos", Prefixes: []string{"krb5", "heimdal"}},
	{Name: "sandbox", Prefixes: []string{"bubblewrap", "flatpak", "firejail"}},
	{Name: "flatpak", Prefixes: []string{"flatpak", "xdg-desktop-portal"}},
	{Name: "snap", Prefixes: []string{"snapd", "snap-confine"}},
	{Name: "cloud-init", Prefixes: []string{"cloud-init", "ignition", "afterburn"}},
	{Name: "orchestration", Prefixes: []string{"kubernetes", "kubelet", "kubectl", "cri-o"}},
	{Name: "ansible", Prefixes: []string{"ansible", "ansible-core"}},
	{Name: "terraform", Prefixes: []string{"terraform", "opentofu"}},
	{Name: "cockpit", Prefixes: []string{"cockpit"}},
	{Name: "http-library", Prefixes: []string{"libnghttp2", "libnghttp3", "nghttp2"}},
	{Name: "sql-client", Prefixes: []string{"unixodbc", "libpq", "mariadb-connector"}},
	{Name: "pcap", Prefixes: []string{"libpcap", "tcpdump", "wireshark"}},
	{Name: "tracing", Prefixes: []string{"bpftrace", "bcc", "libbpf", "trace-cmd"}},
	{Name: "benchmark", Prefixes: []string{"fio", "sysbench", "stress-ng", "iperf"}},
	{Name: "security-scan", Prefixes: []string{"lynis", "clamav", "rkhunter", "chkrootkit"}},
	{Name: "sandbox-policy", Prefixes: []string{"seccomp", "libseccomp"}},
	{Name: "capabilities", Prefixes: []string{"libcap", "libcap-ng"}},
	{Name: "keyring", Prefixes: []string{"keyutils", "gnome-keyring"}},
	{Name: "usb", Prefixes: []string{"usbutils", "libusb", "usbguard"}},
	{Name: "pci", Prefixes: []string{"pciutils", "libpci"}},
	{Name: "power", Prefixes: []string{"upower", "powertop", "tuned", "tlp"}},
	{Name: "boot", Prefixes: []string{"dracut", "plymouth", "kexec-tools"}},
	{Name: "journaling", Prefixes: []string{"systemd-journal-remote", "journalbeat"}},
	{Name: "metrics", Prefixes: []string{"pcp", "sysstat", "atop", "dstat"}},
	{Name: "memory", Prefixes: []string{"numactl", "memkind", "jemalloc", "tcmalloc"}},
	{Name: "resource-control", Prefixes: []string{"cgroup", "libcgroup", "systemd-oomd"}},
	{Name: "filesystem-encryption", Prefixes: []string{"cryptsetup", "clevis", "tang"}},
	{Name: "certificate-management", Prefixes: []string{"certbot", "acme.sh", "step-cli"}},
	{Name: "ntfs", Prefixes: []string{"ntfs-3g", "ntfsprogs"}},
	{Name: "exfat", Prefixes: []string{"exfatprogs", "exfat-utils"}},
	{Name: "fat", Prefixes: []string{"dosfstools", "mtools"}},
	{Name: "multipath", Prefixes: []string{"device-mapper-multipath", "multipath-tools"}},
	{Name: "raid", Prefixes: []string{"mdadm", "dmraid"}},
	{Name: "package-signing", Prefixes: []string{"gnupg", "gpgme", "rpm-sign"}},
	{Name: "build-system", Prefixes: []string{"meson", "ninja", "autoconf", "automake", "libtool"}},
	{Name: "profiling", Prefixes: []string{"valgrind", "heaptrack", "gperftools"}},
	{Name: "http-testing", Prefixes: []string{"httpie", "ab", "wrk", "hey"}},
	{Name: "sql-migration", Prefixes: []string{"flyway", "liquibase"}},
	{Name: "message-queue", Prefixes: []string{"rabbitmq", "activemq", "kafka"}},
	{Name: "search-engine", Prefixes: []string{"elasticsearch", "opensearch", "solr"}},
	{Name: "object-storage", Prefixes: []string{"minio", "ceph", "radosgw"}},
	{Name: "ceph", Prefixes: []string{"ceph", "librados", "librbd"}},
	{Name: "cluster", Prefixes: []string{"pacemaker", "corosync", "pcs"}},
	{Name: "load-balancer", Prefixes: []string{"keepalived", "ipvsadm"}},
	{Name: "filesystem-watch", Prefixes: []string{"inotify-tools", "fanotify"}},
	{Name: "hostname", Prefixes: []string{"hostname", "hostnamectl"}},
	{Name: "locale", Prefixes: []string{"glibc-common", "glibc-locale-source"}},
	{Name: "manual-pages", Prefixes: []string{"man-db", "man-pages", "info"}},
	{Name: "process-tools", Prefixes: []string{"procps-ng", "psmisc", "htop", "btop"}},
	{Name: "system-inspection", Prefixes: []string{"lsof", "util-linux", "lsblk", "lsusb"}},
}

func classify(p Package) []string {
	name := strings.ToLower(strings.TrimSpace(p.Name))
	result := make([]string, 0, 4)
	for _, rule := range categoryRules {
		for _, prefix := range rule.Prefixes {
			if name == prefix || strings.HasPrefix(name, prefix+"-") {
				result = append(result, rule.Name)
				break
			}
		}
	}
	if len(result) == 0 {
		return []string{"uncategorized"}
	}
	return result
}

func containsFold(value, needle string) bool {
	return needle == "" || strings.Contains(strings.ToLower(value), strings.ToLower(needle))
}

func matchesCategory(categories []string, filter string) bool {
	if filter == "" {
		return true
	}
	for _, category := range categories {
		if containsFold(category, filter) {
			return true
		}
	}
	return false
}
