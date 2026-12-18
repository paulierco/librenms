<?php

declare(strict_types=1);

namespace LibreNMS\Tests\Unit;

use LibreNMS\Tests\TestCase;
use LibreNMS\Util\PortActivityTracker;

final class SwitchPortMapperTest extends TestCase
{
    public function test_query_classification_for_ip_mac_and_text(): void
    {
        $this->assertSame('empty', PortActivityTracker::classifySearchQuery('   '));
        $this->assertSame('ip', PortActivityTracker::classifySearchQuery('192.0.2.42'));
        $this->assertSame('ip', PortActivityTracker::classifySearchQuery('2001:db8::1'));
        $this->assertSame('mac', PortActivityTracker::classifySearchQuery('aa:bb:cc:dd:ee:ff'));
        $this->assertSame('mac', PortActivityTracker::classifySearchQuery('aabb.ccdd.eeff'));
        $this->assertSame('mac', PortActivityTracker::classifySearchQuery('AA-BB-CC-DD-EE-FF'));
        $this->assertSame('text', PortActivityTracker::classifySearchQuery('switch0-1'));
        $this->assertSame('text', PortActivityTracker::classifySearchQuery('Gi1/0/24'));
    }

    public function test_empty_search_returns_empty_structure(): void
    {
        $res = PortActivityTracker::searchSwitchPorts('');
        $this->assertSame('empty', $res['query_type']);
        $this->assertSame([], $res['ports']);
        $this->assertSame([], $res['mac_history']);
    }
}
