# librenms-fast-ping-php (Pure-PHP 8.4/8.5+ Async + JIT 15s ICMP Daemon)

A zero-dependency, pure-PHP 8.4/8.5+ high-frequency ICMP ping daemon using a single non-blocking `SOCK_DGRAM` `IPPROTO_ICMP` socket (`ext-sockets`), Redis pipeline (`FastPingGate`), and gzipped VictoriaMetrics/InfluxDBv2 TSDB sink.

## Running
```bash
sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
php -d memory_limit=1G -d opcache.enable_cli=1 -d opcache.jit=tracing -d opcache.jit_buffer_size=32M \
  /opt/librenms/misc/fast-ping-php/librenms-fast-ping.php run --config /etc/librenms-fast-ping/config.toml
```

## Recommended: Native Laravel Artisan Command (`./lnms fast-ping:run`)
Instead of maintaining a separate TOML file, you can run the integrated Artisan command which loads targets via Eloquent (`Device::canPing()`) and publishes directly to Laravel's configured Redis connection:

```bash
# Persist unprivileged SOCK_DGRAM ICMP permission for the librenms user
echo "net.ipv4.ping_group_range = 0 2147483647" | sudo tee /etc/sysctl.d/99-librenms-fast-ping.conf
sudo sysctl -p /etc/sysctl.d/99-librenms-fast-ping.conf

# Enable FastPingGate in LibreNMS
./lnms config:set fast_ping.enable true
./lnms config:set fast_ping.skip_snmp_when_down true
./lnms config:set fast_ping.stale_seconds 45

# Test a single sweep
php -d opcache.enable_cli=1 -d opcache.jit=tracing /opt/librenms/lnms fast-ping:run --once

# Run continuously (15s interval)
php -d opcache.enable_cli=1 -d opcache.jit=tracing /opt/librenms/lnms fast-ping:run --interval=15
```

## Prerequisites & Required Packages
- **PHP 8.4 / 8.5+ CLI** with `ext-sockets` (`sockets`) and `ext-pcntl` (graceful `SIGTERM`/`SIGINT` shutdown).
- **Optional:** `php-redis` (`php8.5-redis`, recommended; `./lnms fast-ping:run` also works with LibreNMS's default Predis client), `php-curl` (if using standalone TSDB sink).
- **Linux kernel sysctl (required for unprivileged `librenms` user):**
  `net.ipv4.ping_group_range = 0 2147483647`
