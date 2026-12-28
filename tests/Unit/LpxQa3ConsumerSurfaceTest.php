<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\ProxmoxAccess;
use Cycoslave\Proxmox\ProxmoxNode;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * QA round 3: pins the exact package surface that the intershells gateway
 * (app/Services/Proxmox/PluginProxmoxGateway.php) consumes: method -> HTTP verb + path
 * through the real ProxmoxAccess request pipeline, UPID passthrough, task-status path.
 */
class LpxQa3ConsumerSurfaceTest extends TestCase
{
    private const UPID = 'UPID:pve1:000A1B2C:0123ABCD:65F00000:qmstart:100:root@pam:';

    private function access(): ProxmoxAccess
    {
        return new class(['host' => '127.0.0.1', 'tokenId' => 'u@pve!t', 'tokenSecret' => 's']) extends ProxmoxAccess {
            public array $sent = [];

            public function __construct(array $a)
            {
                parent::__construct(
                    host: $a['host'],
                    tokenId: $a['tokenId'],
                    tokenSecret: $a['tokenSecret'],
                );
            }

            protected function sendRequest(string $method, string $url, array $params = [], array $headers = []): array
            {
                $this->sent[] = [$method, (string) parse_url($url, PHP_URL_PATH), $params];

                return ['data' => ProxmoxNodeUpid::VALUE];
            }
        };
    }

    public static function consumed(): array
    {
        return [
            ['qemuStart', 'POST', '/api2/json/nodes/n1/qemu/100/status/start'],
            ['qemuStop', 'POST', '/api2/json/nodes/n1/qemu/100/status/stop'],
            ['qemuShutdown', 'POST', '/api2/json/nodes/n1/qemu/100/status/shutdown'],
            ['qemuReboot', 'POST', '/api2/json/nodes/n1/qemu/100/status/reboot'],
            ['lxcStart', 'POST', '/api2/json/nodes/n1/lxc/100/status/start'],
            ['lxcStop', 'POST', '/api2/json/nodes/n1/lxc/100/status/stop'],
            ['lxcShutdown', 'POST', '/api2/json/nodes/n1/lxc/100/status/shutdown'],
            ['lxcReboot', 'POST', '/api2/json/nodes/n1/lxc/100/status/reboot'],
            ['qemuClone', 'POST', '/api2/json/nodes/n1/qemu/100/clone'],
            ['lxcClone', 'POST', '/api2/json/nodes/n1/lxc/100/clone'],
        ];
    }

    #[Test]
    #[DataProvider('consumed')]
    public function consumed_mutating_methods_hit_the_right_endpoint_and_return_the_upid(string $m, string $verb, string $path): void
    {
        $a = $this->access();
        $node = new ProxmoxNode($a);
        $r = $node->$m('n1', 100, ['newid' => 101]);

        $this->assertSame($verb, $a->sent[0][0]);
        $this->assertSame($path, $a->sent[0][1]);
        $this->assertTrue($r['success'] ?? $r['status'] ?? true);
        $this->assertSame(ProxmoxNodeUpid::VALUE, $r['data']);
    }

    #[Test]
    public function status_current_and_listing_use_get_paths(): void
    {
        $a = $this->access();
        $node = new ProxmoxNode($a);
        $node->qemuCurrent('n1', 100);
        $node->lxcCurrent('n1', 100);
        $node->qemu('n1');
        $node->lxc('n1');
        $this->assertSame(
            [
                ['GET', '/api2/json/nodes/n1/qemu/100/status/current'],
                ['GET', '/api2/json/nodes/n1/lxc/100/status/current'],
                ['GET', '/api2/json/nodes/n1/qemu'],
                ['GET', '/api2/json/nodes/n1/lxc'],
            ],
            array_map(fn ($s) => [$s[0], $s[1]], $a->sent)
        );
    }

    #[Test]
    public function raw_access_calls_used_for_task_status_config_resize_destroy(): void
    {
        $a = $this->access();
        $a->get('nodes/n1/tasks/'.rawurlencode(self::UPID).'/status');
        $a->put('nodes/n1/lxc/100/config', ['cores' => 2]);
        $a->post('nodes/n1/qemu/100/config', ['cores' => 2]);
        $a->put('nodes/n1/qemu/100/resize', ['disk' => 'scsi0', 'size' => '+1G']);
        $a->delete('nodes/n1/qemu/100', ['purge' => 1]);

        $this->assertSame('GET', $a->sent[0][0]);
        $this->assertStringContainsString('/tasks/UPID%3Apve1', $a->sent[0][1] . '');
        $this->assertSame(['PUT', 'POST', 'PUT', 'DELETE'], array_column(array_slice($a->sent, 1), 0));
    }
}

final class ProxmoxNodeUpid
{
    public const VALUE = 'UPID:pve1:000A1B2C:0123ABCD:65F00000:qmstart:100:root@pam:';
}
