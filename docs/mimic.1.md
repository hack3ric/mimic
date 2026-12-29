# mimic - eBPF TCP -> UDP obfuscator

## SYNOPSIS

`mimic run` [OPTION...] <interface><br>
`mimic show` [OPTION...] <interface><br>

## OPTIONS

`-?, --help`
: Give this help list

`--usage`
: Give a short usage message

`-V, --version`
: Print program version

### mimic run

`-q, --quiet`
: Output less information

`-v, --verbose`
: Output more information

`-f, --filter=FILTER`
: Specify what packets to process. This may be specified for multiple times. (see [**CONFIGURATION/Filters**](#filters))

`-L, --link-type=TYPE`
: Override automatic link-layer detection. Use `eth` for Ethernet or loopback and `none` for interfaces without a link-layer header, such as PPP or TUN. If Mimic does not recognize the interface type, it exits before attaching any programs unless you specify `--link-type` or set `link_type` in the configuration file.

`-x, --xdp-mode`
: Force XDP attach mode, either 'skb' or 'native'. Defaults to 'native' if target interface supports it, or 'skb'.

`-X, --use-libxdp`
: Use libxdp instead of libbpf to load XDP program.
: libxdp supports chaining multiple XDP programs on one interface. Mimic loads libxdp dynamically using dlopen.
: Only available when built with USE_LIBXDP=1.

`-h, --handshake`
: Controls retry behaviour of initiating connection (see [**CONFIGURATION/Handshake and Keepalive Parameters**](#handshake-and-keepalive-parameters))

`-k, --keepalive`
: Controls keepalive mechanism (see [**CONFIGURATION/Handshake and Keepalive Parameters**](#handshake-and-keepalive-parameters))

`-p, --padding`
: Padding size appended to each packet. Pass 'random' to use random padding.

`-W, --max-window`
: Always use maximum window size in TCP packets.

`-u, --ingress-udp=ACTION`
: Controls how incoming UDP packets matching a filter are handled: `pass` forwards them to the kernel unchanged, `drop` (default) drops them silently, and `icmp` drops them and replies with an ICMP/ICMPv6 Port Unreachable message (rate-limited to 1/s).

`-F, --file=PATH`
: Load configuration from file. Send SIGHUP to reload this file.

`--check`
: Temporarily attach Mimic's programs to check deployment, then detach them and exit.

Both `run` and `run --check` require TC egress priority 1, handle 1 to be free.
The default XDP loader refuses to replace an existing program. Use `--use-libxdp`
to chain compatible XDP programs.

### mimic show

`-c, --connections`
: Show connections

`-p, --process`
: Show process information

## CONFIGURATION

Mimic allows configuration from both command line and configuration file.

### Filters

A filter is an entry of whitelist that looks like a key-value pair: `{origin}={ip}:{port}`. Origin is either **local** or **remote**, indicating which side's IP and port is matched. For example, `remote=192.0.2.1:6000` matches the server's IP (192.0.2.1) and its listening port (6000).

For IPv6, the IP field needs to be surrounded by square brackets: `local=[2001:db8::cafe]:7000`. This means packets originated from or sending to the local machine using that IP and port is processed.

Additionally, settings that overrides global ones can be appended to the back of a filter, such as `padding`, `max_window`, `ingress_udp`, as well as handshake and keepalive parameters (see [**Handshake and Keepalive Parameters**](#handshake-and-keepalive-parameters)):

    local=[fd42:d42:d42:d42::1]:20001,keepalive=60:1:3:1000
    remote=169.254.42.1:11451,handshake=3:3,keepalive=:1::
    local=192.0.2.1:4242,padding=8,ingress_udp=icmp

### Handshake and Keepalive Parameters

Handshake and keepalive parameters are both specified using unsigned numbers separated by colons (`:`). Duration fields are specified **in seconds**.

Handshake parameters `interval:retry` specifies:

* `interval`: Seconds between handshake (SYN) retries. Defaults to 2. Set this to 0 to make the filter passive. Mimic then accepts incoming connections without initiating them.

* `retry`: Maximum retry count before giving up. Defaults to 3. `retry` of 0 means connection resets after first handshake packet does not have response in `interval` seconds.

In passive mode, Mimic waits `(retry + 1) × 2` seconds for the final ACK, using the default interval of 2 seconds. With `handshake=0:3`, Mimic resets an incomplete handshake on the first timer sweep after 8 seconds of inactivity.

During a handshake, Mimic queues up to 256 outgoing UDP datagrams or 256 KiB per connection, whichever comes first. Across all connections, each Mimic process queues up to 16,384 datagrams or 16 MiB. Byte counts include UDP headers. Mimic drops new datagrams that would exceed any limit and keeps the queued datagrams in order.

Keepalive parameters `time:interval:retry:stale` specifies:

* `time`: Duration between last peer activity (i.e. receiving packets) and sending keepalive. Defaults to 180 (3 minutes). `time` of 0 turns off keepalive mechanism. If underlying UDP protocol implements keepalive (e.g. tunnel protocols like WireGuard), it is advised to set this value higher than the protocol's keepalive time.

* `interval`: Duration between keepalive attempt without peer acknowledgement. Defaults to 10. `interval` of 0 disables keepalive and resets immediately after `time` has passed.

* `retry`: Maximum retry count before giving up. Defaults to 3. `retry` of 0 means connection resets after first keepalive packet does not have response in `interval` seconds.

* `stale`: Seconds since the last peer activity before Mimic resets the connection. Defaults to 600 (10 minutes). A keepalive reply refreshes this timer only when it acknowledges new bytes, including window probe bytes. This lets one-way traffic stay active while idle connections expire.

Numbers can be left out to fall back to default or global respective values:

    handshake=:0     # give up immediately after default interval value and do not retry
    keepalive=60:::  # set keepalive time to 60s only, keeping default values of other fields

### Configuration File

Configuration file passed using the `--file` contains lines of key-value pair in the format of `{key}={value}`. There might be spaces between key, `=` and value. Each pair should be contained in one line:

    # Print more information because we can
    log.verbosity = trace

    # Keep it more alive!
    keepalive = 15:::

    # You only shake hands once
    filter = local=192.0.2.1:6789,handshake=5:0

See **/usr/share/doc/mimic/eth0.conf.example** for detailed examples.

### Reloading Configuration

Send `kill -HUP <pid>` to a running `mimic run` process to reread the path passed to `-F`. Without `-F`, Mimic logs a warning and continues running. For the systemd service, use `systemctl reload mimic@eth0` with the appropriate interface name.

Reloads run asynchronously. The systemd command confirms signal delivery. Check the journal for errors and use `mimic show eth0 -p` to inspect the active settings. If another SIGHUP arrives during a reload, Mimic queues one more read.

Each reload starts with the original command-line options. File settings override those values, and file filters are added to the command-line filters. Mimic resolves hostnames in the file again and replaces the entire filter set in one operation. Explicit local filters take precedence over addresses derived from wildcard filters.

* An empty file removes all file-defined settings and filters. A missing, unreadable or invalid file leaves the previous configuration in effect.
* A connection keeps its settings while it is established or handshaking and either endpoint still matches. Removing its last matching filter closes the connection.
* New handshakes use the updated `handshake`, `keepalive`, `padding` and `max_window` values. Changes to `log.verbosity` and `ingress_udp` take effect immediately.
* Mimic warns and ignores changes to `link_type`, `xdp_mode` and `use_libxdp` during reload. Restart Mimic to apply them.

### Available Configuration Keys

`log.verbosity`
: Controls how much information should be printed. Log level equal to or higher (in number) than log verbosity will be discarded. Both number and string matching log levels are accepted. Number must be greater than or equal to 0. Defaults to info (2). Available levels are: 0 - error (cannot be discarded), 1 - warn, 2 - info, 3 - debug, 4 - trace.

`link_type`, `xdp_mode`, `use_libxdp`, `handshake`, `keepalive`, `padding`, `max_window`, `ingress_udp`
: See [**OPTIONS**](#options).

`filter`
: See [**Filters**](#filters). This option may be specified more than once.

## LICENSE

The project is licensed under GNU General Public License version 2 only (GPL-2.0-only).
