<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\ProxmoxAccess;
use Cycoslave\Proxmox\ProxmoxNode;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * F-07 (_reports/sast_sca_20261223.md, CWE-252): deleteMultipleVMs() must not
 * file a returned failure envelope under 'success'.
 */
class Sast20261223F07Test extends TestCase
{
    /** @param array<int, mixed> $outcomes keyed by VM id; a Closure is invoked */
    private function node(array $outcomes): ProxmoxNode
    {
        $access = new ProxmoxAccess(host: '127.0.0.1', tokenId: 'root@pam!tok', tokenSecret: 'uuid-secret');

        return new class($access, $outcomes) extends ProxmoxNode {
            /** @var int[] */
            public array $attempted = [];

            public function __construct(ProxmoxAccess $access, private array $outcomes)
            {
                parent::__construct($access);
            }

            public function deleteVM(string $node, int $vmid, bool $force = false, bool $purge = true)
            {
                $this->attempted[] = $vmid;
                $outcome = $this->outcomes[$vmid];

                return $outcome instanceof \Closure ? $outcome() : $outcome;
            }
        };
    }

    #[Test]
    public function every_failure_channel_lands_under_errors_in_one_batch(): void
    {
        $node = $this->node([
            101 => ['success' => true, 'message' => 'VM Deleted successfully'],
            102 => ['success' => false, 'message' => 'Failed to delete VM 102.'],
            103 => static function (): never {
                throw new \RuntimeException('boom');
            },
            104 => ['message' => 'no success flag'],
            105 => ['success' => 'yes', 'message' => 'truthy but not true'],
            106 => ['success' => false],
            107 => null,
            108 => 'ok',
            109 => ['success' => true, 'message' => 'VM Deleted successfully', 'data' => ['vmid' => 109]],
        ]);

        $r = $node->deleteMultipleVMs('pve1', range(101, 109));

        $this->assertSame(range(101, 109), $node->attempted, 'a failure never stops the batch');
        $this->assertSame([101, 109], array_keys($r['success']));
        $this->assertTrue($r['success'][101]['success']);
        $this->assertSame([102, 103, 104, 105, 106, 107, 108], array_keys($r['errors']));
        $this->assertSame('Failed to delete VM 102.', $r['errors'][102], 'returned failure keeps its message');
        $this->assertSame('Failed to delete VM 103.', $r['errors'][103], 'thrown channel: generic message');
        $this->assertSame('no success flag', $r['errors'][104], 'envelope without success flag is a failure');
        $this->assertSame('truthy but not true', $r['errors'][105], 'only === true is accepted');
        $this->assertSame('Failed to delete VM 106.', $r['errors'][106], 'failure without a message: generic message');
        $this->assertSame('Failed to delete VM 107.', $r['errors'][107], 'malformed envelope: generic message');
        $this->assertSame('Failed to delete VM 108.', $r['errors'][108], 'malformed envelope: generic message');
    }

    #[Test]
    public function a_returned_failure_from_the_real_deleteVM_is_an_error(): void
    {
        $access = new class(host: '127.0.0.1', tokenId: 'root@pam!tok', tokenSecret: 'uuid-secret') extends ProxmoxAccess {
            protected function sendRequest(string $method, string $url, array $params = [], array $headers = []): array
            {
                if ($method === 'GET') {
                    return ['data' => ['status' => 'stopped']];
                }

                return [];   // DELETE answered without a data key
            }
        };

        $r = (new ProxmoxNode($access))->deleteMultipleVMs('pve1', [100]);

        $this->assertSame([], $r['success']);
        $this->assertSame([100 => 'Failed to delete VM 100'], $r['errors']);
    }
}
