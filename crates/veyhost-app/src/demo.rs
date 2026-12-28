//! Sample data for design evaluation.
//!
//! Everything in this module is invented. It is shown only while the
//! visible "Demo data" badge is on (one click in the title bar turns it
//! off and the shell falls back to true empty states). Real hosts and
//! metrics arrive with the vault/SSH/monitor issues; nothing here may be
//! presented as a real server.

pub struct DemoHost {
    pub name: &'static str,
    pub address: &'static str,
    pub group: &'static str,
    pub online: bool,
    pub cpu: f32,
    pub mem: f32,
    pub os: &'static str,
    /// Demo-only distro identity for the tile (issue #35), as a
    /// real detection would have recorded it. Sample data only —
    /// shown solely behind the Demo data badge.
    pub distro_id: &'static str,
    pub distro_like: &'static str,
    pub distro_version: &'static str,
    pub kernel: &'static str,
    pub uptime: &'static str,
    pub latency_ms: u32,
}

impl DemoHost {
    pub fn distro(&self) -> veyhost_core::DistroInfo {
        veyhost_core::DistroInfo {
            id: self.distro_id.into(),
            id_like: self
                .distro_like
                .split_whitespace()
                .map(str::to_string)
                .collect(),
            pretty_name: self.os.into(),
            version_id: if self.distro_version.is_empty() {
                None
            } else {
                Some(self.distro_version.into())
            },
        }
    }
}

pub const HOSTS: &[DemoHost] = &[
    DemoHost {
        name: "api-prod-01",
        address: "deploy@203.0.113.14",
        group: "Production",
        online: true,
        cpu: 0.42,
        mem: 0.63,
        os: "Debian 13 (trixie)",
        distro_id: "debian",
        distro_like: "",
        distro_version: "13",
        kernel: "6.12.41",
        uptime: "23d 7h",
        latency_ms: 38,
    },
    DemoHost {
        name: "db-prod-01",
        address: "postgres@203.0.113.15",
        group: "Production",
        online: true,
        cpu: 0.71,
        mem: 0.82,
        os: "Ubuntu 24.04 LTS",
        distro_id: "ubuntu",
        distro_like: "debian",
        distro_version: "24.04",
        kernel: "6.12.41",
        uptime: "61d 2h",
        latency_ms: 41,
    },
    DemoHost {
        name: "worker-02",
        address: "deploy@203.0.113.16",
        group: "Production",
        online: true,
        cpu: 0.18,
        mem: 0.35,
        os: "Fedora Linux 41",
        distro_id: "fedora",
        distro_like: "",
        distro_version: "41",
        kernel: "6.8.0-51",
        uptime: "9d 14h",
        latency_ms: 44,
    },
    DemoHost {
        name: "staging",
        address: "sooz@198.51.100.7",
        group: "Staging",
        online: true,
        cpu: 0.09,
        mem: 0.28,
        os: "Arch Linux",
        distro_id: "arch",
        distro_like: "",
        distro_version: "",
        kernel: "6.8.0-51",
        uptime: "3d 1h",
        latency_ms: 62,
    },
    DemoHost {
        name: "homelab",
        address: "sooz@192.168.1.13",
        group: "Home lab",
        online: true,
        cpu: 0.26,
        mem: 0.47,
        os: "Alpine Linux v3.21",
        distro_id: "alpine",
        distro_like: "",
        distro_version: "3.21",
        kernel: "6.1.0-28",
        uptime: "44d 19h",
        latency_ms: 3,
    },
    DemoHost {
        name: "backup-vps",
        address: "root@198.51.100.23",
        group: "Home lab",
        online: false,
        cpu: 0.0,
        mem: 0.0,
        os: "Rocky Linux 9.4",
        distro_id: "rocky",
        distro_like: "rhel centos fedora",
        distro_version: "9.4",
        kernel: "6.12.9",
        uptime: "—",
        latency_ms: 0,
    },
    DemoHost {
        name: "cache-01",
        address: "ops@203.0.113.21",
        group: "Production",
        online: true,
        cpu: 0.33,
        mem: 0.51,
        os: "CentOS Stream 9",
        distro_id: "centos",
        distro_like: "rhel fedora",
        distro_version: "9",
        kernel: "5.14.0",
        uptime: "12d 3h",
        latency_ms: 47,
    },
    DemoHost {
        name: "erp-01",
        address: "ops@203.0.113.22",
        group: "Production",
        online: true,
        cpu: 0.58,
        mem: 0.74,
        os: "Red Hat Enterprise Linux 9.4",
        distro_id: "rhel",
        distro_like: "fedora",
        distro_version: "9.4",
        kernel: "5.14.0",
        uptime: "30d 9h",
        latency_ms: 52,
    },
    DemoHost {
        name: "mail-01",
        address: "ops@198.51.100.31",
        group: "Staging",
        online: true,
        cpu: 0.14,
        mem: 0.39,
        os: "AlmaLinux 9.4",
        distro_id: "almalinux",
        distro_like: "rhel centos fedora",
        distro_version: "9.4",
        kernel: "5.14.0",
        uptime: "8d 1h",
        latency_ms: 68,
    },
    DemoHost {
        name: "build-01",
        address: "ci@198.51.100.32",
        group: "Staging",
        online: true,
        cpu: 0.81,
        mem: 0.66,
        os: "openSUSE Leap 15.6",
        distro_id: "opensuse-leap",
        distro_like: "suse",
        distro_version: "15.6",
        kernel: "6.4.0",
        uptime: "5d 6h",
        latency_ms: 71,
    },
    DemoHost {
        name: "win-app-01",
        address: "admin@192.168.1.40",
        group: "Home lab",
        online: true,
        cpu: 0.22,
        mem: 0.58,
        os: "Windows Server 2022",
        distro_id: "windows",
        distro_like: "",
        distro_version: "2022",
        kernel: "10.0.20348",
        uptime: "17d 4h",
        latency_ms: 2,
    },
    DemoHost {
        name: "mystery-box",
        address: "root@192.168.1.99",
        group: "Home lab",
        online: false,
        cpu: 0.0,
        mem: 0.0,
        os: "",
        distro_id: "",
        distro_like: "",
        distro_version: "",
        kernel: "—",
        uptime: "—",
        latency_ms: 0,
    },
];

pub struct DemoProcess {
    pub pid: u32,
    pub name: &'static str,
    pub user: &'static str,
    pub cpu: f32,
    pub mem_mb: u32,
    pub threads: u32,
    pub state: &'static str,
}

pub const PROCESSES: &[DemoProcess] = &[
    DemoProcess {
        pid: 1842,
        name: "postgres: checkpointer",
        user: "postgres",
        cpu: 18.4,
        mem_mb: 1240,
        threads: 6,
        state: "Running",
    },
    DemoProcess {
        pid: 2210,
        name: "node /srv/api/dist/main.js",
        user: "deploy",
        cpu: 14.1,
        mem_mb: 486,
        threads: 14,
        state: "Running",
    },
    DemoProcess {
        pid: 913,
        name: "dockerd",
        user: "root",
        cpu: 6.8,
        mem_mb: 312,
        threads: 38,
        state: "Running",
    },
    DemoProcess {
        pid: 1044,
        name: "redis-server *:6379",
        user: "redis",
        cpu: 4.2,
        mem_mb: 198,
        threads: 5,
        state: "Running",
    },
    DemoProcess {
        pid: 771,
        name: "nginx: worker process",
        user: "www-data",
        cpu: 2.9,
        mem_mb: 64,
        threads: 4,
        state: "Running",
    },
    DemoProcess {
        pid: 3305,
        name: "prometheus",
        user: "prometheus",
        cpu: 2.1,
        mem_mb: 540,
        threads: 22,
        state: "Sleeping",
    },
    DemoProcess {
        pid: 655,
        name: "systemd-journald",
        user: "root",
        cpu: 0.7,
        mem_mb: 88,
        threads: 1,
        state: "Sleeping",
    },
    DemoProcess {
        pid: 1201,
        name: "sshd: deploy [priv]",
        user: "root",
        cpu: 0.3,
        mem_mb: 12,
        threads: 1,
        state: "Sleeping",
    },
];

pub struct DemoContainer {
    pub name: &'static str,
    pub image: &'static str,
    pub state: &'static str,
    pub health: &'static str,
    pub cpu: f32,
    pub mem: f32,
    pub ports: &'static str,
    pub uptime: &'static str,
}

pub const CONTAINERS: &[DemoContainer] = &[
    DemoContainer {
        name: "api",
        image: "ghcr.io/example/api:1.4.2",
        state: "Running",
        health: "Healthy",
        cpu: 0.31,
        mem: 0.44,
        ports: "8080 → 8080",
        uptime: "6d",
    },
    DemoContainer {
        name: "postgres",
        image: "postgres:17-alpine",
        state: "Running",
        health: "Healthy",
        cpu: 0.52,
        mem: 0.71,
        ports: "5432 (internal)",
        uptime: "23d",
    },
    DemoContainer {
        name: "redis",
        image: "redis:7-alpine",
        state: "Running",
        health: "Healthy",
        cpu: 0.08,
        mem: 0.19,
        ports: "6379 (internal)",
        uptime: "23d",
    },
    DemoContainer {
        name: "worker",
        image: "ghcr.io/example/worker:1.4.2",
        state: "Running",
        health: "—",
        cpu: 0.16,
        mem: 0.27,
        ports: "—",
        uptime: "6d",
    },
    DemoContainer {
        name: "caddy",
        image: "caddy:2-alpine",
        state: "Running",
        health: "Healthy",
        cpu: 0.04,
        mem: 0.09,
        ports: "80, 443",
        uptime: "23d",
    },
    DemoContainer {
        name: "migrate",
        image: "ghcr.io/example/api:1.4.2",
        state: "Exited (0)",
        health: "—",
        cpu: 0.0,
        mem: 0.0,
        ports: "—",
        uptime: "6d ago",
    },
];

pub struct DemoFile {
    pub name: &'static str,
    pub kind: &'static str, // folder | file | code | image | archive
    pub size: &'static str,
    pub modified: &'static str,
}

pub const LOCAL_FILES: &[DemoFile] = &[
    DemoFile {
        name: "projects",
        kind: "folder",
        size: "—",
        modified: "Today 09:41",
    },
    DemoFile {
        name: "Documents",
        kind: "folder",
        size: "—",
        modified: "Yesterday",
    },
    DemoFile {
        name: "veyhost-design.md",
        kind: "file",
        size: "18 KB",
        modified: "Today 10:12",
    },
    DemoFile {
        name: "backup-2026-12-27.tar.gz",
        kind: "archive",
        size: "412 MB",
        modified: "Dec 27",
    },
    DemoFile {
        name: "screenshot-shell.png",
        kind: "image",
        size: "1.9 MB",
        modified: "Today 10:48",
    },
    DemoFile {
        name: "deploy-notes.txt",
        kind: "file",
        size: "4 KB",
        modified: "Dec 25",
    },
];

pub const REMOTE_FILES: &[DemoFile] = &[
    DemoFile {
        name: "srv",
        kind: "folder",
        size: "—",
        modified: "Dec 20",
    },
    DemoFile {
        name: "etc",
        kind: "folder",
        size: "—",
        modified: "Dec 18",
    },
    DemoFile {
        name: "var",
        kind: "folder",
        size: "—",
        modified: "Today 08:03",
    },
    DemoFile {
        name: "docker-compose.yml",
        kind: "code",
        size: "2.4 KB",
        modified: "Dec 22",
    },
    DemoFile {
        name: ".env",
        kind: "file",
        size: "612 B",
        modified: "Dec 22",
    },
    DemoFile {
        name: "release-1.4.2.tar.gz",
        kind: "archive",
        size: "96 MB",
        modified: "Dec 21",
    },
];

pub struct DemoService {
    pub unit: &'static str,
    pub description: &'static str,
    pub state: &'static str,
    pub enabled: bool,
    pub since: &'static str,
}

pub const SERVICES: &[DemoService] = &[
    DemoService {
        unit: "docker.service",
        description: "Docker Application Container Engine",
        state: "Active",
        enabled: true,
        since: "23d ago",
    },
    DemoService {
        unit: "nginx.service",
        description: "A high performance web server",
        state: "Active",
        enabled: true,
        since: "23d ago",
    },
    DemoService {
        unit: "postgresql.service",
        description: "PostgreSQL RDBMS",
        state: "Active",
        enabled: true,
        since: "23d ago",
    },
    DemoService {
        unit: "ssh.service",
        description: "OpenBSD Secure Shell server",
        state: "Active",
        enabled: true,
        since: "23d ago",
    },
    DemoService {
        unit: "fail2ban.service",
        description: "Ban hosts that cause multiple authentication errors",
        state: "Active",
        enabled: true,
        since: "22d ago",
    },
    DemoService {
        unit: "certbot.timer",
        description: "Run certbot twice daily",
        state: "Waiting",
        enabled: true,
        since: "next in 7h",
    },
    DemoService {
        unit: "unattended-upgrades.service",
        description: "Unattended Upgrades Shutdown",
        state: "Inactive",
        enabled: false,
        since: "—",
    },
];

pub struct DemoLog {
    pub time: &'static str,
    pub level: &'static str,
    pub unit: &'static str,
    pub message: &'static str,
}

pub const LOGS: &[DemoLog] = &[
    DemoLog {
        time: "10:47:52",
        level: "INFO",
        unit: "api",
        message: "GET /health 200 1.2ms",
    },
    DemoLog {
        time: "10:47:31",
        level: "INFO",
        unit: "caddy",
        message: "handled request method=GET uri=/api/v1/hosts status=200",
    },
    DemoLog {
        time: "10:46:58",
        level: "WARN",
        unit: "postgres",
        message: "checkpoint starting: time",
    },
    DemoLog {
        time: "10:45:12",
        level: "INFO",
        unit: "sshd",
        message: "Accepted publickey for deploy from 192.0.2.44 port 51234",
    },
    DemoLog {
        time: "10:44:03",
        level: "ERROR",
        unit: "worker",
        message: "job 8812 failed: upstream timeout after 30s (retry 2/3)",
    },
    DemoLog {
        time: "10:43:47",
        level: "INFO",
        unit: "systemd",
        message: "Started Daily apt download activities.",
    },
    DemoLog {
        time: "10:41:19",
        level: "WARN",
        unit: "fail2ban",
        message: "Ban 198.51.100.99 after 5 failed attempts (sshd)",
    },
    DemoLog {
        time: "10:39:55",
        level: "INFO",
        unit: "docker",
        message: "container api health check passed",
    },
];

pub struct DemoPort {
    pub proto: &'static str,
    pub address: &'static str,
    pub process: &'static str,
    pub exposure: &'static str,
}

pub const PORTS: &[DemoPort] = &[
    DemoPort {
        proto: "tcp",
        address: "0.0.0.0:443",
        process: "caddy",
        exposure: "Public",
    },
    DemoPort {
        proto: "tcp",
        address: "0.0.0.0:80",
        process: "caddy",
        exposure: "Public",
    },
    DemoPort {
        proto: "tcp",
        address: "0.0.0.0:22",
        process: "sshd",
        exposure: "Public",
    },
    DemoPort {
        proto: "tcp",
        address: "127.0.0.1:8080",
        process: "api (docker-proxy)",
        exposure: "Loopback",
    },
    DemoPort {
        proto: "tcp",
        address: "172.18.0.1:5432",
        process: "postgres (docker-proxy)",
        exposure: "Docker network",
    },
    DemoPort {
        proto: "tcp",
        address: "127.0.0.1:6379",
        process: "redis (docker-proxy)",
        exposure: "Loopback",
    },
    DemoPort {
        proto: "udp",
        address: "0.0.0.0:51820",
        process: "wg0 (wireguard)",
        exposure: "Public",
    },
];
