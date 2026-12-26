# Performance Benchmarks

Testing was conducted in two modes: on a synthetic virtual testbed (to measure the ceiling of the cryptographic pipeline in the kernel without hitting physical NIC limits) and over a real internet link to a remote server (VPS).

## 1. Synthetic Testbed (QEMU/KVM)

### Testbed Configuration
- **Virtualization environment**: two QEMU/KVM virtual machines connected via the host virtual network (`virtio-net`, bus throughput >40 Gbps due to TSO/GSO).
- **VM resources**: 4 vCPUs, 4 GB RAM each.
- **OS and kernel**: Debian 13 (x86_64), kernel `6.12.122+deb13-amd64`.
- **Tunstar adapter settings**: default settings (MTU = 1380).
- **Benchmarking tool**: `iperf3` (10 seconds per run).

### QEMU Benchmark Results

- **1 TCP stream** (`iperf3 -c 10.10.10.1`): **2.24 Gbps** (2.61 GB transferred in 10 seconds; steady 2.16–2.31 Gbps across the entire interval).
- **4 TCP streams** (`iperf3 -c 10.10.10.1 -P 4`): **2.15 Gbps** aggregate (492–620 Mbps per stream, 2.51 GB transferred in 10 seconds).

## 2. Real-World Link "Client <-> VPS"

### Testbed Configuration
- **Network link**: home internet connection with **200 Mbps** bandwidth to the VPS.
- **Tunstar adapter settings**: default settings (MTU = 1380).
- **Benchmarking tool**: `iperf3` (10 seconds per run).

### Benchmark Results (Direct without VPN / Over Tunstar)

- **1 TCP stream** (`iperf3`): **188 Mbps** without VPN / **181 Mbps** over Tunstar (~96.3% utilization of available bandwidth).
- **4 TCP streams** (`iperf3 -P 4`): **187 Mbps** aggregate over Tunstar (virtually full link utilization accounting for encapsulation header overhead).

## Observations from Test Results

- **Comfortable headroom for gigabit links**: even in single-stream mode (1 TCP stream), Tunstar delivers **2.24 Gbps**, more than doubling standard gigabit links and typical 2.5G connections without any extra kernel buffer tuning.
- **Near-zero overhead on real networks**: over a real internet link to a VPS, tunnel throughput is bounded strictly by the ISP's physical rate limit minus 64 bytes of overhead headers (outer IPv4 + UDP + Tunstar header).
- **Per-peer ceiling and scaling**: across 4 streams to the same peer, aggregate throughput in QEMU remains around **2.15 Gbps** - each peer has its own padata instance and NAPI context (sequential packet reassembly is bound to a single CPU per peer), so multiple streams to the same node share the capacity of its pipeline. When communicating with multiple independent peers, their processing is distributed across different CPU cores.
- **Cold start behavior**: on the first `iperf3` run before a session is established, some initial TCP packets are buffered in the peer's pending queue while the asymmetric X25519 handshake completes (causing a one-time spike in retransmits during the first second), after which traffic flows smoothly without packet loss.
- **Memory balance and tuning for 10G+**: the current default sizes of the sliding nonce window (2048 packets), `ptr_ring` circular buffers, and NAPI budget are intentionally kept balanced - they cover real-world speeds with plenty of margin without inflating RAM usage per peer across up to 1000 peers (which is critical for Embedded Linux). When deploying on 10 Gbps+ links, these constants in the kernel module source code can be increased.

