# Roadmap

Tunstar was created as a compact and transparent playground to design and test a custom VPN protocol in the Linux kernel from scratch without extra layers of abstraction. The project is developed in spare time and is open to evolving in any direction.

## Priority Tasks

These items address current functional limitations and form the foundation for upcoming releases:

- **IPv6 support** - routing and encapsulating IPv6 traffic inside the tunnel, as well as running the outer UDP transport over IPv6.
- **Per-peer monitoring and statistics** - adding a command to the CLI utility to inspect the state of an active adapter (`tunstar --show`): peer list, current endpoint addresses, last handshake timestamp, and received/transmitted traffic counters.
- **Handshake protection under high load** - implementing a Stateless Cookie Reply mechanism (or similar initiator address verification) so legitimate handshakes reliably succeed even under a distributed flood.
- **Native DNS integration** - interacting with `systemd-resolved`, `NetworkManager`, and other system services via D-Bus, falling back to direct writes to `/etc/resolv.conf` only as a last resort.
- **Traffic obfuscation** - masking packet headers and traffic patterns to operate in networks with Deep Packet Inspection (DPI).
- **Hybrid post-quantum handshake** - augmenting the X25519 key exchange with a post-quantum algorithm (ML-KEM / Kyber) to protect against *Harvest Now, Decrypt Later* attacks.
- **Graphical client (GUI)** - a desktop application for convenient management of configurations, keys, and adapter states.
- **Android support** - adapting the client side for mobile devices.

## Potential Directions (Based on Community Demand)

Building features in a vacuum without real-world use cases has little appeal - it is far more interesting to evolve the project around actual user needs. Depending on community requests, the following directions are possible:

- **Porting to other platforms** (Windows, macOS, BSD).
- **TCP fallback / HTTPS masquerading** - for networks where the ISP completely blocks or heavily throttles UDP traffic.
- **Dynamic peer management** - adding and removing peers on the fly without restarting the adapter, should a genuine need for this scenario arise.
- Other architectural and protocol improvements (several ideas are already being drafted and will be shared as they mature).

## Suggest an Idea

If you have tested Tunstar and are missing a specific feature or support for a particular scenario - **open an Issue** in the repository. Feedback and real-world tasks from the community and users will determine the future direction of the project.

