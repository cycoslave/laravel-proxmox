<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\ProxmoxAccess;
use Cycoslave\Proxmox\ProxmoxNode;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Regression tests for opus QA round 1 endpoint findings.
 *
 *  LPX-QA1-002: storageRRD/storageRRDdata/storageStatus omitted {storage}.
 *  LPX-QA1-003: qemuAgent posted to the non-existent .../status/agent.
 *  LPX-QA1-004: disk() posted to nodes/{node}/disks instead of .../disks/initgpt.
 */
class LpxQa1EndpointTest extends TestCase
{
    /** @param array<int, array<string, mixed>> $calls */
    private function node(array &$calls, array $reply = ['data' => 'UPID:pve1:x']): ProxmoxNode
    {
        $access = new class($calls, $reply) extends ProxmoxAccess {
            public function __construct(private array &$calls, private array $reply)
            {
                parent::__construct(host: '127.0.0.1', tokenId: 'root@pam!tok', tokenSecret: 'uuid-secret');
            }

            private function record(string $method, string $path, array $data): array
            {
                $this->calls[] = ['method' => $method, 'path' => $path, 'data' => $data];
                return $this->reply;
            }

            public function get(string $path, array $params = []): array { return $this->record('GET', $path, $params); }
            public function post(string $path, array $data = []): array { return $this->record('POST', $path, $data); }
        };

        return new ProxmoxNode($access);
    }

    #[Test]
    public function storage_status_targets_the_named_storage(): void
    {
        $calls = [];
        $r = $this->node($calls, ['data' => ['active' => 1]])->storageStatus('pve1', 'local-lvm');

        $this->assertTrue($r['success']);
        $this->assertSame([['method' => 'GET', 'path' => 'nodes/pve1/storage/local-lvm/status', 'data' => []]], $calls);
    }

    #[Test]
    public function storage_rrd_targets_the_named_storage_and_forwards_params(): void
    {
        $calls = [];
        $params = ['ds' => 'total,used', 'timeframe' => 'hour'];
        $this->node($calls, ['data' => ['filename' => 'x.png']])->storageRRD('pve1', 'local', $params);

        $this->assertSame([['method' => 'GET', 'path' => 'nodes/pve1/storage/local/rrd', 'data' => $params]], $calls);
    }

    #[Test]
    public function storage_rrddata_targets_the_named_storage_and_forwards_params(): void
    {
        $calls = [];
        $this->node($calls, ['data' => []])->storageRRDdata('pve1', 'local', ['timeframe' => 'day']);

        $this->assertSame([['method' => 'GET', 'path' => 'nodes/pve1/storage/local/rrddata', 'data' => ['timeframe' => 'day']]], $calls);
    }

    #[Test]
    public function storage_methods_validate_the_storage_segment(): void
    {
        foreach (['storageStatus', 'storageRRD', 'storageRRDdata'] as $method) {
            $calls = [];
            try {
                $this->node($calls)->{$method}('pve1', '../access/users');
                $this->fail("{$method} accepted a traversal storage id");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
            $this->assertSame([], $calls, $method);
        }
    }

    #[Test]
    public function qemu_agent_posts_to_the_agent_endpoint(): void
    {
        $calls = [];
        $r = $this->node($calls, ['data' => ['result' => []]])->qemuAgent('pve1', 100, ['command' => 'ping']);

        $this->assertTrue($r['success']);
        $this->assertSame([['method' => 'POST', 'path' => 'nodes/pve1/qemu/100/agent', 'data' => ['command' => 'ping']]], $calls);
    }

    #[Test]
    public function disk_initialises_gpt_via_initgpt(): void
    {
        $calls = [];
        $r = $this->node($calls)->disk('pve1', ['disk' => '/dev/sdb']);

        $this->assertTrue($r['success']);
        $this->assertSame([['method' => 'POST', 'path' => 'nodes/pve1/disks/initgpt', 'data' => ['disk' => '/dev/sdb']]], $calls);
    }
}
