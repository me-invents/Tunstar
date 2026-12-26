# Repository Structure

The Tunstar repository is organized into logical directories: the Linux kernel module (`kernel/`), the management CLI utility (`cli/`), deployment files (`deploy/`), package building (`packaging/`), and documentation (`docs/`).

```text
.
├── cli/                        # Management CLI utility (C++/CMake)
│   ├── config/                 
│   ├── executors/              
│   └── tools/                  
├── deploy/                     # System integration and deployment files
│   ├── conf-form/              # Configuration file template
│   ├── dkms/                   # DKMS configuration for automatic kernel module rebuilds
│   └── systemd/                # systemd unit files (adapter service and DNS restoration)
├── docs/                       # Technical documentation and architecture diagrams
│   └── assets/                 
├── kernel/                     # Linux kernel module (C)
└── packaging/                  # Scripts and metadata for building deb packages
    └── deb/
        └── debian/
```

## Directory Descriptions

- **`kernel/`** - Linux kernel module (`tunstar.ko`) running all networking logic and cryptography: virtual L3 interface, RX/TX pipelines, handshakes, session and peer management, kernel UDP transport, compatibility layer for supported kernel versions, as well as RTNL and Generic Netlink interfaces.
- **`cli/`** - C++ management utility: command-line argument parsing, configuration reading and strict validation, X25519 key generation, route and DNS setup, and passing configuration to the kernel via Netlink.
- **`deploy/`** - everything needed for normal system operation: configuration template, `dkms.conf` for automatic module rebuilds upon kernel updates, and systemd units (including the service for clean DNS rollback after stopping the tunnel).
- **`packaging/`** - scripts and `debian/` configuration for building a ready-to-install `.deb` package.
- **`docs/`** - architectural notes on the internal design of the protocol and kernel module.

