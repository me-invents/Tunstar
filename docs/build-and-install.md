# Build and Installation

The project can be built either as a single `.deb` package (with automatic registration of the kernel module in DKMS) or separately from source.

## Dependencies

For Debian / Ubuntu:

1. Basic build tools and kernel headers

```bash
sudo apt install build-essential cmake linux-headers-$(uname -r)
```

2. For the CLI utility (uses dynamic linking with OpenSSL)

```bash
sudo apt install openssl libssl-dev
```

3. Additionally, if you plan to build a `.deb` package

```bash
sudo apt install debhelper dh-dkms devscripts
```

### Option 1: Building and Installing a `.deb` Package (Recommended)

The script builds the kernel module and the CLI utility, and packages them together with the DKMS configuration and systemd units:

```bash
git clone <repository>
cd <repository>

./packaging/build-deb.sh
sudo apt install ./tunstar_*.deb
```

### Option 2: Manual Build from Source

#### 1. Kernel Module (`kernel/`)

The module builds into a separate `kernel/build/` directory and requires preloading cryptographic and tunnel kernel modules (`udp_tunnel`, `libcurve25519`, etc.). For convenience, the `Makefile` already provides `load` and `unload` targets:

```bash
cd kernel
make
make load    # loads kernel dependencies and runs insmod ./build/tunstar.ko
```

To unload the module:

```bash
make unload
```

*(When installed via a `.deb` package or DKMS, module dependencies are resolved automatically.)*

#### 2. Management CLI Utility (`cli/`)

```bash
cd cli
mkdir build && cd build
cmake -DCMAKE_BUILD_TYPE=Release ..
cmake --build .
```

The executable will appear in the build directory (`cli/build/`), while configuration templates and systemd unit files are located in `deploy/`.

