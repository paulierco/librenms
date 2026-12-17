# librenms-fast-ping-php (Pure-PHP 8.4/8.5+ Async + JIT 15s ICMP Daemon)

A zero-dependency, pure-PHP 8.4/8.5+ high-frequency ICMP ping daemon using a single non-blocking `SOCK_DGRAM` `IPPROTO_ICMP` socket (`ext-sockets`), Redis pipeline (`FastPingGate`), and gzipped VictoriaMetrics/InfluxDBv2 TSDB sink.

## Running
```bash
sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
php -d memory_limit=1G -d opcache.enable_cli=1 -d opcache.jit=tracing -d opcache.jit_buffer_size=32M \
  /opt/librenms/misc/fast-ping-php/librenms-fast-ping.php run --config /etc/librenms-fast-ping/config.toml
```
