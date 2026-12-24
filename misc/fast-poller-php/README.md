# librenms-fast-poller-php (Pure-PHP 8.4/8.5+ Async + JIT Sidecar)

A zero-dependency, pure-PHP 8.4/8.5+ async high-frequency poller for LibreNMS (`ports`, `processors`, `mempools`) using only standard PHP extensions LibreNMS already requires (`ext-sockets`, `ext-openssl`, `ext-pdo_mysql`, `ext-redis`, `ext-curl`, `ext-zlib`) with CLI OPcache JIT.

## Features
- Single-socket multiplexed non-blocking UDP event loop (`socket_select()` — no `FD_SETSIZE` or `ulimit -n` limit even at 1,000+ concurrent devices)
- Pure numeric-OID ASN.1 BER SNMPv2c and SNMPv3 `authPriv` (MD5/SHA-1/SHA-256/SHA-512 + AES-128-CFB via native OpenSSL)
- Compatible with both LibreNMS 26.11 (`device_polling_methods` + `secrets` `APP_KEY` decryption) and legacy `devices` schemas
- Ghost-safe sorted batched SQL (`UPDATE ... INNER JOIN`) with `metadata_changes_only`
- Redis pipelined freshness keys (for `FastPoller` PHP offload), `rrdcached` `BATCH` Unix/TCP sink, and gzipped VictoriaMetrics/InfluxDBv2 TSDB sink

## Running
```bash
php -d memory_limit=2G -d opcache.enable_cli=1 -d opcache.jit=tracing -d opcache.jit_buffer_size=64M \
  /opt/librenms/misc/fast-poller-php/librenms-fast-poller.php run --config /etc/librenms-fast-poller/config.toml
```

## Deployment Notes
- **Redis client:** Uses `ext-redis` (`php8.5-redis`) when installed for maximum pipeline throughput, and automatically falls back to a built-in pure-PHP TCP RESP client when `ext-redis` is not present (e.g. Predis-only LibreNMS installs).
- **Heartbeat keys:** Publishes `HSET <key_prefix>:device:<device_id>:<module> ts <unix_ts>` (`ports`, `processors`, `mempools`) with TTL `ttl_secs`, matching `LibreNMS\Util\FastPoller`.

## Prerequisites & Required Packages
- **PHP 8.4 / 8.5+ CLI** with OPcache JIT (`-d opcache.enable_cli=1 -d opcache.jit=tracing`).
- **Required PHP extensions:** `pdo_mysql`, `sockets`, `openssl` (SNMPv3 & Laravel `APP_KEY` decryption), `curl` (VictoriaMetrics/InfluxDBv2 TSDB sink), `zlib` (gzip batching).
- **Recommended (optional):** `php-redis` (`ext-redis`, e.g. `php8.5-redis`) for fastest Redis heartbeat pipelining; falls back automatically to pure-PHP TCP RESP if not installed.
- **Ubuntu/Debian example:**
  ```bash
  sudo apt-get install -y php8.5-cli php8.5-mysql php8.5-curl php8.5-redis
  ```

## Recommended: Native Laravel Artisan Command (`./lnms fast-poller:run`)
No manual TOML file is needed. `./lnms fast-poller:run` reads database, `APP_KEY`, Redis, `rrdcached`, VictoriaMetrics, and `fast_poller.*` tuning directly from LibreNMS **Settings → Poller → Fast Poller** and `.env`:

```bash
# Inspect auto-generated config (secrets redacted)
./lnms fast-poller:run --show-config

# Run a single poll cycle
./lnms fast-poller:run --once

# Run continuously (used by misc/librenms-fast-poller-php.service)
./lnms fast-poller:run
```
