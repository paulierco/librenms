# Zero-MIB Numeric OID Polling

By default, every Net-SNMP CLI subprocess (`snmpget` / `snmpbulkwalk`) spawned by LibreNMS loads and parses text MIB files (`SNMPv2-TC`, `SNMPv2-MIB`, `IF-MIB`, `IP-MIB`, `TCP-MIB`, `UDP-MIB`, `NET-SNMP-VACM-MIB`, plus `EtherLike-MIB` / `Q-BRIDGE-MIB` in `ports`). Across thousands of devices per minute, repeatedly parsing those text MIBs accounts for a significant share of poller CPU time (~50% of per-invocation Net-SNMP CPU).

## How It Works

When `snmp.zero_mib_numeric` is enabled:

1. **`SnmpQuery::noMibs()` + `NetSnmpOptions::buildCli()` / `NetSnmp::translate()`:** Passes `-M "" -m ""` so Net-SNMP skips scanning MIB directories and loading text MIBs completely.
2. **Scalar numeric hot paths (`Processors`, `Mempools`, `Sensors`):** `Processors` and `OS::pollMempools()` call `NumericSnmp::optimizeQuery()` to attach `->noMibs()` whenever every OID in the batch is strictly numeric. `OS::pollSensors()` in `LibreNMS/OS.php` calls `NumericSnmp::shouldUseZeroMib()` directly and sets `noMibs = true` (with empty `mibs`/`mibDirs`) on its `SnmpQueryOptions`. `Storage` is not covered by zero-MIB polling.
3. **Ports hot path (`includes/polling/ports.inc.php`):** `NumericPortOids` walks and fetches `IF-MIB` (`ifXEntry`, `ifEntry`, individual `ifTable`/`ifXTable` columns), `EtherLike-MIB::dot3StatsDuplexStatus`, and `Q-BRIDGE-MIB::dot1qPvid` using pure numeric OIDs with `-M "" -m "" -OQUtexn`, then decodes column names and standard IANA/IF-MIB/EtherLike enums via static PHP lookup tables.

## Enabling

Disabled by default (`snmp.zero_mib_numeric = false`). Enable via CLI or **Settings → Poller → SNMP**:

```bash
./lnms config:set snmp.zero_mib_numeric true
```
