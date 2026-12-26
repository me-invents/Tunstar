# Configuration and Usage

**Tunstar** is configured declaratively: a single configuration file fully describes the state of one virtual L3 adapter and its list of peers.

Since the protocol is **stateless**, there is no need to explicitly "connect" to peers. Once brought up, the adapter appears in the system with all configured routes and parameters: as soon as the first traffic is sent toward a peer's subnet, the kernel module automatically performs a handshake and maintains the session.

## Loading the Kernel Module

Before creating virtual adapters, the `tunstar` driver must be loaded in the system.

### When Installed via `.deb` Package

The kernel module is loaded automatically immediately after package installation (including across system reboots). On subsequent Linux kernel updates, DKMS automatically rebuilds and loads the module for the new kernel version.

### When Built Manually from Source

Linux only allows loading modules built strictly for the currently running kernel version, so the module must be rebuilt manually when updating the kernel.

1. To load via `Makefile` (which pulls in the required cryptographic and tunnel kernel modules and loads `tunstar.ko`), run from inside the `kernel/` directory:

```bash
make load
```

2. To unload:

```bash
make unload
```

Fully manual loading and unloading:

1. Loading dependencies and the module (the line with `libchacha` / `curve25519-x86_64` is required for kernels below 7.0.0):

```bash
sudo modprobe -a udp_tunnel libcurve25519
sudo modprobe -a -q libchacha chacha-x86_64 curve25519-x86_64
sudo insmod ./build/tunstar.ko
```

2. Unloading:

```bash
sudo rmmod tunstar
```

## Management CLI Utility `tunstar`

While an empty adapter of the `tunstar` family can technically be created using the standard `ip link add` command, system utilities cannot configure cryptographic keys, add peers, or set `fwmark`. For full management, use the `tunstar` CLI utility:

- When installed via `.deb` package, the binary is located at `/usr/bin/tunstar` and available from any directory.
- When built manually, the utility runs from the build directory (`cli/build/`).

### Available Commands

```text
Usage: tunstar <command> [arguments]

Commands:
  --keygen                             Generate X25519 security keys
  --health <config_file_path>          Check configuration file health
  --open <config_file_path>            Create and configure the adapter using the specified configuration file
  --close <config_file_path>           Remove the adapter specified by the configuration file
  --restoredns                         Restore pre-adapter DNS setting if a backup remains (e.g., after an unclean shutdown)
  --setfwmark <adapter_name> <fwmark>  Set the fwmark for the specified adapter
  --resetfwmark <adapter_name>         Reset the fwmark for the specified adapter
```

> **Permissions:** all commands except `--keygen` and `--health` require `root` (`sudo`) privileges.

### Key Generation and Configuration Validation

Generate an X25519 key pair (private and public):

```bash
tunstar --keygen
```

Check a configuration file for syntax and logical errors (key validity, non-overlapping subnets, etc.) before starting the adapter:

```bash
tunstar --health /etc/tunstar/tunstar0.conf
```

It is recommended to validate the configuration file after every edit - this ensures that automatic adapter setup at startup will not abort due to a typo or address conflict.

## Configuration File

### Configuration Storage Security

For automation convenience (e.g., setting up NAT / `nftables` rules when the tunnel starts), the configuration supports `post_up` and `post_down` hooks, whose commands **execute as `root`**.

> **Important:** carefully review any commands specified in `post_up` and `post_down`. To prevent unauthorized modification by third parties, store configuration files in a directory accessible only to `root` (when installing the `.deb` package, `/etc/tunstar/` is created automatically with appropriate permissions).

### Preparing a Configuration File

Neither manual builds nor `.deb` package installations create a ready-to-use working config - configurations are always created by the user for a specific network topology. A blank template is available in the repository (`deploy/conf-form/tunstar.conf.form`) or after package installation at `/usr/share/doc/tunstar/examples/tunstar.conf.form`.

Preparation steps:
1. Copy the template and name it after the intended adapter (e.g., `tunstar0.conf`).
2. Fill in the adapter and peer parameters for your network.
3. Place the file in a directory accessible only to `root` (e.g., `/etc/tunstar/tunstar0.conf`).
4. Restrict file permissions so only `root` can read and modify it:

```bash
sudo chmod 600 /etc/tunstar/tunstar0.conf
```

### File Structure and Parameters

A single file describes one adapter (the `[~]` section) and any number of peers (`[peer]` sections; currently up to **1000 peers** per adapter are supported).

### Adapter Section `[~]`

Only one `[~]` section is allowed per file. If you need to bring up multiple adapters, create a separate configuration file for each.

#### `private_key`
- Required: yes
- Format: Base64 string (44 characters)
- Description: X25519 private key of the local node.

#### `adapter_name`
- Required: yes
- Format: valid Linux network adapter name (e.g., `tunstar0`)
- Description: name of the adapter to be created in the system (shown in `ip a`). Must not conflict with existing adapters in the system.

#### `address`
- Required: yes (ignored when `create_only: true`)
- Format: IPv4 CIDR (e.g., `10.10.0.1/24`)
- Description: IPv4 address and subnet mask of the adapter inside the VPN network.

#### `listening_port`
- Required: yes
- Format: integer `1-65535` (`0` is forbidden)
- Description: local UDP port for incoming packets. Specify any free port on the OS (preferably from the upper range, e.g., `50555`).

#### `mtu`
- Required: no (ignored when `create_only: true`)
- Format and limits: integer `576-1380` bytes (default `1380`)
- Description: adapter MTU size. The upper bound is chosen to prevent packet fragmentation on networks with encapsulation overhead (such as PPPoE) without sacrificing throughput.

#### `dns`
- Required: no (ignored when `create_only: true`)
- Format: up to 3 comma-separated IPv4 addresses on a single line (e.g., `8.8.8.8, 1.1.1.1`)
- Description: DNS servers to configure in the system while the adapter is active. If omitted, system defaults are used. DNS queries follow the main routing table: if a DNS server falls within a peer's subnet (e.g., `8.8.8.8` when routing `0.0.0.0/0`), queries go through the tunnel; otherwise, they go directly.

#### `create_only`
- Required: no
- Format: `true` / `false` (default `false`)
- Description: creates the adapter without automatically configuring IP address, MTU, DNS, routing, or executing `post_up` and `post_down` commands (described in detail below).

#### `post_up`
- Required: no (ignored when `create_only: true`)
- Format: system command (multiple `post_up: ...` lines are allowed)
- Description: command executed as `root` immediately after the adapter is configured and brought up. To prevent shell injection, only direct invocations without control characters, quotes, pipes, or shell metacharacters (`|`, `;`, `&`, `>`, `<`, `$`, `` ` ``, etc.) are allowed.

#### `post_down`
- Required: no (ignored when `create_only: true`)
- Format: system command (multiple `post_down: ...` lines are allowed)
- Description: command executed as `root` when stopping the adapter (`--close`). Formatting rules and restrictions are identical to `post_up`.

### Peer Section `[peer]`

A single adapter can have multiple peers (currently up to **1000 peers** per adapter).

#### `public_key`
- Required: yes
- Format: Base64 string (44 characters)
- Description: X25519 public key of the remote peer.

#### `network`
- Required: yes
- Format: IPv4 CIDR (e.g., `10.10.0.2/32` or `10.10.10.0/24`), multiple `network: ...` lines are allowed
- Description: IPv4 subnet whose traffic will be routed to this peer. Subnets within a single adapter must not overlap; `/31` prefixes are not supported.

#### `endpoint`
- Required: no
- Format: `IP:PORT` (e.g., `203.0.113.10:51820`)
- Description: external IPv4 address and UDP port of the peer. If omitted, the adapter cannot initiate a connection to the peer first and will wait for an incoming handshake (suitable for clients behind NAT). If the peer changes its IP address or port during operation, the endpoint updates dynamically.

#### `keepalive_idle_delay`
- Required: no
- Format and limits: integer `10-60` seconds (`0` is forbidden; to disable sending keepalives, simply omit this parameter)
- Description: interval for sending keepalive packets during periods of inactivity to maintain NAT mappings.

## Automatic and Manual Configuration (`create_only`)

### `create_only: false` (Automatic Mode)

This mode is recommended for most users unless the system uses complex firewall setups, other VPN clients, or custom routing rules. The CLI utility not only creates the adapter, but also configures system routes, policy routing rules, and DNS so as not to conflict with other network services. When closing the adapter (`--close`), the utility cleanly restores the system's network settings to their original state.

In this mode, the utility automatically:
- creates system routing rules;
- adds a dedicated routing table and policy routing rules (`ip rule`) when needed;
- configures routes to peer subnets;
- sets DNS servers (if specified) and runs `post_up` / `post_down` hooks;
- removes all created rules and routes when stopping the adapter.

This mode is designed for the standard scenario:

```text
One VPN + One Tunstar adapter + Any number of peers (up to 1000) with non-overlapping subnets + Standard OS routing
```

### `create_only: true` (Manual Mode)

Tunstar does not interfere with existing rules and coexists cleanly with other VPNs and firewalls. However, in complex network setups, using `create_only: true` is recommended to avoid routing conflicts:
- running multiple VPN tunnels simultaneously;
- multiple Tunstar adapters;
- custom policy routing rules (`ip rule`);
- complex `nftables` / `iptables` configurations;
- routing managed by third-party daemons or scripts.

In such scenarios, you define Tunstar's priority in the overall routing hierarchy yourself. When `create_only: true`, the CLI utility **only creates the adapter and loads cryptographic keys and peers into it**, then exits. Bringing the adapter `UP`, assigning an IP address, configuring routes, and executing `post_up` and `post_down` commands are not performed in this mode.

For the adapter to start sending and receiving traffic, configure it manually (or via your own script / systemd unit):

1. Assign an IP address to the adapter and bring it `UP` (routes in Linux can only be added after the link is up):

```bash
sudo ip addr add 10.10.0.1/24 dev tunstar0
sudo ip link set up dev tunstar0
```

2. Add routes to peer subnets via the created adapter (in addition to the `network` parameter in the config):

```bash
sudo ip route add 10.10.0.2/32 dev tunstar0
```

### Routing All Traffic Through the Tunnel (`0.0.0.0/0`)

If a peer is assigned the `0.0.0.0/0` subnet (routing all outbound traffic through the tunnel), the CLI utility in automatic mode (`create_only: false`) uses the following loop-free routing scheme:

1. **Sets an `fwmark` on the adapter**: all encrypted UDP packets leaving the Tunstar kernel socket receive this mark.
2. **Creates a separate routing table** with a default route (`0.0.0.0/0`) via the Tunstar adapter.
3. **Adds two policy routing rules (`ip rule`)**:
   - **A rule with `suppress_prefixlength 0` for the `main` table**: allows all specific routes in the main table (local network, `/32` addresses, specific subnets) to work directly bypassing the tunnel, ignoring only the default `0.0.0.0/0` route.
   - **A rule for unmarked traffic (`not fwmark`)**: directs all other packets (those without the adapter's mark) into the created routing table - i.e., into the tunnel.

As a result, regular outbound traffic (without `fwmark`) enters the tunnel, gets encrypted and marked, and upon leaving the kernel UDP socket with `fwmark` already set, bypasses the tunnel rule and goes out to the internet via the physical gateway in the `main` table. Routing loops are completely prevented.

In manual mode (`create_only: true`), you can use the same scheme by setting the mark with:

```bash
sudo tunstar --setfwmark <adapter_name> <fwmark>
```

Or build your own routing logic.

## Common Configuration Scenarios

### Scenario A: Full Mesh (Every Node Reaches Every Other Node)

All nodes exchange traffic directly with each other without a central relay. Each node's configuration lists all other network participants (optimally with a `/32` prefix per peer), and specifying an external endpoint for each is recommended so any node can initiate a connection first.

Example configuration for **Node 1** (`10.10.10.1`):

```ini
[~]
private_key: <node_1_private_key>
adapter_name: tunstar0
address: 10.10.10.1/32
listening_port: 50555

[peer]
public_key: <node_2_public_key>
network: 10.10.10.2/32
endpoint: 203.0.113.20:50555

[peer]
public_key: <node_3_public_key>
network: 10.10.10.3/32
endpoint: 203.0.113.30:50555
```

### Scenario B: Hub-and-Spoke (Central Node as Router with Connected Clients)

Suitable for providing access to a corporate or home network. A single main node with a static external IP sits at the center (e.g., on a VPS or an office/home gateway), and all other nodes connect to it.

- **On the central node (Hub)**, the config lists all clients (usually with a `/32` prefix). The `endpoint` field can be omitted - clients (including those behind NAT) initiate the connection themselves. To allow clients to communicate not only with the server itself but also with each other (or with a local network behind it), IP forwarding must be enabled on the server (`net.ipv4.ip_forward = 1`, see below).
- **On each client (Spoke)**, the config specifies only the central node with its static endpoint, the entire VPN subnet (e.g., `10.10.10.0/24`), any internal subnets behind the server if needed, and `keepalive_idle_delay`.

Example configuration for the **central node (Hub)**:

```ini
[~]
private_key: <hub_private_key>
adapter_name: tunstar0
address: 10.10.10.1/24
listening_port: 50555

[peer]
public_key: <client_1_public_key>
network: 10.10.10.2/32

[peer]
public_key: <client_2_public_key>
network: 10.10.10.3/32
```

Example configuration for a **client (Spoke)**:

```ini
[~]
private_key: <client_1_private_key>
adapter_name: tunstar0
address: 10.10.10.2/32
listening_port: 50555
dns: 10.10.10.53  # optional: DNS server address in the corporate/home network or on the VPS

[peer]
public_key: <hub_public_key>
network: 10.10.10.0/24
endpoint: 203.0.113.10:50555
keepalive_idle_delay: 25
```

### Scenario C: Routing All Internet Traffic Through Your VPS (Full Tunnel)

All outbound client traffic is routed through a remote server (VPS) acting as an internet gateway.

- **On the server (VPS)**, the config lists clients with a `/32` prefix, and `post_up` / `post_down` hooks set up address translation rules (NAT / `MASQUERADE`) so client traffic exits to the internet via the VPS's external adapter (replace `eth0` in the example below with the server's actual external adapter name). For traffic to be routed further to the internet rather than stopping at the server itself, IP forwarding must also be enabled on the VPS (`net.ipv4.ip_forward = 1`, see below).
- **On the client**, a single peer (the VPS) is specified with `0.0.0.0/0`, its external endpoint, desired `dns`, and `keepalive_idle_delay`.

Example configuration for the **server (VPS)**:

```ini
[~]
private_key: <vps_private_key>
adapter_name: tunstar0
address: 10.10.10.1/24
listening_port: 50555

post_up: iptables -A FORWARD -i tunstar0 -j ACCEPT
post_up: iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
post_down: iptables -D FORWARD -i tunstar0 -j ACCEPT
post_down: iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE

[peer]
public_key: <client_public_key>
network: 10.10.10.2/32
```

Example configuration for the **client**:

```ini
[~]
private_key: <client_private_key>
adapter_name: tunstar0
address: 10.10.10.2/32
listening_port: 50555
dns: 8.8.8.8, 1.1.1.1

[peer]
public_key: <vps_public_key>
network: 0.0.0.0/0
endpoint: 203.0.113.10:50555
keepalive_idle_delay: 15
```

Combining scenarios within a single configuration is supported (for example, routing internet traffic through a VPS while simultaneously accessing local subnets of other peers).

### Enabling IP Forwarding (`net.ipv4.ip_forward = 1`)

In scenarios where a node acts as a router or internet gateway (Scenarios B and C), IPv4 packet forwarding between network adapters must be enabled in the Linux kernel. You can do this in one of three ways:

1. **Persistently via `sysctl` (recommended for servers and VPS)** - the setting persists across system reboots:

```bash
echo "net.ipv4.ip_forward = 1" | sudo tee /etc/sysctl.d/99-tunstar.conf
sudo sysctl --system
```

2. **Via the `post_up` hook in automatic mode (`create_only: false`)** - forwarding is enabled when the adapter starts and remains active until OS reboot:

```ini
post_up: sysctl -w net.ipv4.ip_forward=1
```

3. **In your own setup script (`create_only: true`)** - add `sysctl -w net.ipv4.ip_forward=1` to your network startup script alongside `ip route` and `iptables` rules.

### Preventing IPv6 Traffic Leaks

In the current implementation, **Tunstar supports IPv4 only**. When using the "all traffic through the tunnel" scenario (`0.0.0.0/0`), IPv6 leaks can occur: when a browser or application queries a domain, DNS may return both an A record (IPv4) and an AAAA record (IPv6). If the site is unreachable over IPv4 (or the system prefers IPv6 via the Happy Eyeballs algorithm), the client will send the request over IPv6 directly through the ISP, bypassing the tunnel.

To prevent IPv6 traffic from leaking outside while the tunnel is active, add global IPv6 route blocks to the client configuration:

1. **Block outbound IPv6 internet access without breaking the local network (recommended)** - `unreachable` routes block global address space (`2000::/3`) and the NAT64 prefix (`64:ff9b::/96`), while keeping link-local and unique local addresses (`fe80::/10`, `fc00::/7`) functional:

```ini
post_up: ip -6 route add unreachable 2000::/3
post_up: ip -6 route add unreachable 64:ff9b::/96
post_down: ip -6 route del unreachable 2000::/3
post_down: ip -6 route del unreachable 64:ff9b::/96
```

2. **Completely disable IPv6 in the kernel while the adapter is active**:

```ini
post_up: sysctl -w net.ipv6.conf.all.disable_ipv6=1
post_down: sysctl -w net.ipv6.conf.all.disable_ipv6=0
```

In manual mode (`create_only: true`), these same commands can be included in your network startup and teardown script.

> **Note:** these measures are only required if IPv6 access is active on your system or ISP connection. If IPv6 is disabled on the machine or unsupported by the network, these settings can be omitted.

### Multiple Adapters with Overlapping Subnets on a Single Server

Running two adapters with identical internal addressing (for example, both using `10.10.10.0/24`) on a single server to route clients to the internet is bad practice and should be avoided. It is much simpler and cleaner to assign each adapter its own dedicated subnet (e.g., `10.10.10.0/24` and `10.10.11.0/24`).

However, if for some reason two adapters on the server do share identical client subnets, return packets from the internet may be routed back through the wrong adapter (depending on route metrics), breaking connectivity. To return traffic strictly through the same adapter from which the request originated, use a combination of `iptables CONNMARK` and `ip rule` (configured in manual mode `create_only: true` via your script):

1. **Create separate routing tables** for each adapter (for example, table `101` for `tunstar0` and `102` for `tunstar1`):

```bash
sudo ip route add 10.10.10.0/24 dev tunstar0 table 101
sudo ip route add 10.10.10.0/24 dev tunstar1 table 102
```

2. **Add `ip rule` rules** directing return packets by connection mark to the corresponding routing table:

```bash
sudo ip rule add fwmark 101 table 101
sudo ip rule add fwmark 102 table 102
```

3. **Configure `CONNMARK` in `iptables`** to record the incoming adapter when a connection is established and restore the mark on return packets:

Save the connection mark when a packet enters from the adapter:

```bash
sudo iptables -t mangle -A PREROUTING -i tunstar0 -j CONNMARK --set-mark 101
sudo iptables -t mangle -A PREROUTING -i tunstar1 -j CONNMARK --set-mark 102
```

Restore the mark on return packets arriving from the internet (`eth0`):

```bash
sudo iptables -t mangle -A PREROUTING -i eth0 -j CONNMARK --restore-mark
```

## Working with systemd

systemd allows you to manage a Tunstar adapter as a standard system service: automatically bringing it up at OS boot, cleanly closing it on shutdown, and restarting it when the configuration changes. This is especially convenient for servers and persistent tunnels - once the service is enabled, the adapter starts automatically on every boot without manual intervention.

The repository includes a template unit file `deploy/systemd/tunstar@.service`. When installing the `.deb` package, it is automatically installed to `/usr/lib/systemd/system/tunstar@.service` in an inactive (disabled) state (when building from source, you can copy it there manually and run `sudo systemctl daemon-reload`).

To run an adapter via systemd, simply create a configuration file in `/etc/tunstar/` (e.g., `/etc/tunstar/tunstar0.conf`) and pass the filename without its extension as the service instance name:

1. Start the adapter now:
```bash
sudo systemctl start tunstar@tunstar0
```

2. Restart the adapter (e.g., after editing the config):
```bash
sudo systemctl restart tunstar@tunstar0
```

3. Stop the adapter:
```bash
sudo systemctl stop tunstar@tunstar0
```

4. Enable the adapter to start automatically at system boot:
```bash
sudo systemctl enable tunstar@tunstar0
```

5. Disable automatic startup for the adapter:
```bash
sudo systemctl disable tunstar@tunstar0
```

## Working with DNS

Automatic DNS configuration operates directly via `/etc/resolv.conf`: when bringing up the adapter (`--open`), the utility backs up the original `/etc/resolv.conf` and replaces it with a temporary file containing the DNS servers specified in the config. When stopping the adapter (`--close`), the backup is restored, cleanly reverting the system's previous DNS settings.

> **Note:** in the current version, Tunstar does not interact directly with system DNS managers (`systemd-resolved`, `NetworkManager`, etc.), instead modifying `/etc/resolv.conf` directly. This approach is simple and predictable, though future versions plan to add native D-Bus integration, falling back to direct file writes only as a last resort.

### Protecting Against DNS Corruption on Unclean Shutdown (`tunstar-dns-restore.service`)

If you bring up the adapter manually via the CLI (`sudo tunstar --open ...`) instead of using `tunstar@.service` and have `dns` configured, enabling the helper service `tunstar-dns-restore.service` is recommended. Like the main unit, it is included in the repository (`deploy/systemd/tunstar-dns-restore.service`) and installed with the `.deb` package in an inactive state.

This service does not run in the background or consume resources: it executes once at OS boot and checks whether an unrestored backup of `/etc/resolv.conf` remains after an unclean shutdown (such as a sudden power loss). If a backup is found, the service automatically restores the original DNS settings.

Managing service autostart:

1. Enable automatic DNS check and restoration at system boot:
```bash
sudo systemctl enable tunstar-dns-restore.service
```

2. Disable the service:
```bash
sudo systemctl disable tunstar-dns-restore.service
```

If you need to restore DNS from the backup manually without rebooting, run:

```bash
sudo tunstar --restoredns
```

