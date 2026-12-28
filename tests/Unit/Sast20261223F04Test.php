<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\ProxmoxAccess;
use Cycoslave\Proxmox\ProxmoxNode;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * F-04 (_reports/sast_sca_20261223.md, CWE-670): the legacy resizeVm()
 * helper must resize (PUT /resize), not send a general config mutation.
 */
class Sast20261223F04Test extends TestCase
{
    /**
     * @param array<int, array{method: string, path: string, data: array}> $calls
     */
    private function node(array &$calls, array $response = ['data' => null]): ProxmoxNode
    {
        $access = new class($calls, $response) extends ProxmoxAccess {
            public function __construct(private array &$calls, private array $response)
            {
                parent::__construct(host: '127.0.0.1', tokenId: 'root@pam!tok', tokenSecret: 'uuid-secret');
            }

            private function record(string $method, string $path, array $data): array
            {
                $this->calls[] = ['method' => $method, 'path' => $path, 'data' => $data];

                return $this->response;
            }

            public function get(string $path, array $params = []): array { return $this->record('GET', $path, $params); }
            public function post(string $path, array $data = []): array { return $this->record('POST', $path, $data); }
            public function put(string $path, array $data = []): array { return $this->record('PUT', $path, $data); }
            public function delete(string $path, array $params = []): array { return $this->record('DELETE', $path, $params); }
        };

        return new ProxmoxNode($access);
    }

    #[Test]
    public function it_sends_exactly_a_put_to_resize_with_the_resize_fields(): void
    {
        $calls  = [];
        $digest = str_repeat('c3', 20);

        $result = $this->node($calls)->resizeVm('pve1', 100, ['disk' => 'scsi0', 'size' => '+10G', 'digest' => $digest]);

        $this->assertSame([[
            'method' => 'PUT',
            'path'   => 'nodes/pve1/qemu/100/resize',
            'data'   => ['disk' => 'scsi0', 'size' => '+10G', 'digest' => $digest],
        ]], $calls);
        $this->assertSame(
            ['success' => true, 'message' => 'Config updated successfully', 'data' => ['node' => 'pve1', 'vmid' => 100]],
            $result,
        );
    }

    #[Test]
    public function an_absolute_size_and_skiplock_are_forwarded(): void
    {
        $calls = [];

        $this->node($calls)->resizeVm('pve1', 100, ['disk' => 'virtio1', 'size' => '20G', 'skiplock' => true]);

        $this->assertSame(['disk' => 'virtio1', 'size' => '20G', 'skiplock' => 1], $calls[0]['data']);
    }

    /** @return array<string, array{0: mixed}> */
    public static function rejectedParams(): array
    {
        return [
            'config key alongside resize' => [['disk' => 'scsi0', 'size' => '+1G', 'memory' => 1024]],
            'config only'                 => [['memory' => 1024, 'net0' => 'virtio,bridge=vmbr9']],
            'delete key'                  => [['disk' => 'scsi0', 'size' => '+1G', 'delete' => 'scsi1']],
            'missing size'                => [['disk' => 'scsi0']],
            'missing disk'                => [['size' => '+1G']],
            'disk option injection'       => [['disk' => 'scsi0,cache=none', 'size' => '+1G']],
            'size option injection'       => [['disk' => 'scsi0', 'size' => '+1G,iothread=1']],
            'negative size'               => [['disk' => 'scsi0', 'size' => '-1G']],
            'malformed digest'            => [['disk' => 'scsi0', 'size' => '+1G', 'digest' => 'abc']],
            'not an array'                => ['scsi0:+1G'],
        ];
    }

    #[Test]
    #[DataProvider('rejectedParams')]
    public function unsupported_or_malformed_params_are_rejected_before_any_request(mixed $params): void
    {
        $calls = [];

        try {
            $this->node($calls)->resizeVm('pve1', 100, $params);
            $this->fail('Expected InvalidArgumentException');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        $this->assertSame([], $calls);
    }

    #[Test]
    public function a_response_without_data_is_reported_as_failure(): void
    {
        $calls = [];

        $result = $this->node($calls, [])->resizeVm('pve1', 100, ['disk' => 'scsi0', 'size' => '+1G']);

        $this->assertFalse($result['success']);
        $this->assertSame('PUT', $calls[0]['method']);
    }
}
