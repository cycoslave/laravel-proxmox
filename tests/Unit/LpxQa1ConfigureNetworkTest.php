<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\ProxmoxAccess;
use Cycoslave\Proxmox\ProxmoxNode;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * LPX-QA1-005: configureNetwork() accepted IPv6 but always emitted `ip=`/`gw=`.
 * LPX-QA1-006: missing 'ip'/'gateway' raised "Undefined array key" warnings and
 *              validation failures were rewrapped as a generic \Exception.
 */
class LpxQa1ConfigureNetworkTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        // Laravel-style strict handler: any warning/notice fails the test.
        set_error_handler(static function (int $no, string $str, string $file, int $line): bool {
            throw new \ErrorException($str, 0, $no, $file, $line);
        });
    }

    protected function tearDown(): void
    {
        restore_error_handler();
        parent::tearDown();
    }

    /** @param array<int, array<string, mixed>> $calls */
    private function node(array &$calls): ProxmoxNode
    {
        $access = new class($calls) extends ProxmoxAccess {
            public function __construct(private array &$calls)
            {
                parent::__construct(host: '127.0.0.1', tokenId: 'root@pam!tok', tokenSecret: 'uuid-secret');
            }

            private function record(string $method, string $path, array $data): array
            {
                $this->calls[] = ['method' => $method, 'path' => $path, 'data' => $data];
                return ['data' => null];
            }

            public function post(string $path, array $data = []): array { return $this->record('POST', $path, $data); }
            public function put(string $path, array $data = []): array { return $this->record('PUT', $path, $data); }
        };

        return new ProxmoxNode($access);
    }

    #[Test]
    public function ipv6_uses_ip6_and_gw6_keys(): void
    {
        $calls = [];
        $r = $this->node($calls)->configureNetwork('pve1', 100, [
            'ip' => '2001:db8::10', 'subnet_mask' => '48', 'gateway' => '2001:db8::1',
        ]);

        $this->assertTrue($r['success']);
        $this->assertSame('ip6=2001:db8::10/48,gw6=2001:db8::1', $calls[0]['data']['ipconfig0']);
    }

    #[Test]
    public function ipv6_prefix_defaults_to_64(): void
    {
        $calls = [];
        $this->node($calls)->configureNetwork('pve1', 100, ['ip' => '2001:db8::10', 'gateway' => '2001:db8::1']);

        $this->assertSame('ip6=2001:db8::10/64,gw6=2001:db8::1', $calls[0]['data']['ipconfig0']);
    }

    #[Test]
    public function ipv4_output_is_unchanged(): void
    {
        $calls = [];
        $this->node($calls)->configureNetwork('pve1', 100, ['ip' => '10.0.0.5', 'gateway' => '10.0.0.1']);

        $this->assertSame('ip=10.0.0.5/24,gw=10.0.0.1', $calls[0]['data']['ipconfig0']);
    }

    /** @return array<string, array{array<string, mixed>, string}> */
    public static function invalidParams(): array
    {
        return [
            'missing ip'          => [['gateway' => '10.0.0.1'], 'Network parameter [ip] is required.'],
            'missing gateway'     => [['ip' => '10.0.0.5'], 'Network parameter [gateway] is required.'],
            'empty params'        => [[], 'Network parameter [ip] is required.'],
            'empty ip'            => [['ip' => '', 'gateway' => '10.0.0.1'], 'Network parameter [ip] is required.'],
            'non-ip ip'           => [['ip' => 'dhcp', 'gateway' => '10.0.0.1'], 'Network parameter [ip] must be a valid IP address.'],
            'array gateway'       => [['ip' => '10.0.0.5', 'gateway' => ['10.0.0.1']], 'Network parameter [gateway] must be a valid IP address.'],
            'cidr in ip'          => [['ip' => '10.0.0.5/24', 'gateway' => '10.0.0.1'], 'Network parameter [ip] must be a valid IP address.'],
            'v6 ip, v4 gateway'   => [['ip' => '2001:db8::10', 'gateway' => '10.0.0.1'], 'Network parameters [ip] and [gateway] must be the same address family.'],
            'v4 ip, v6 gateway'   => [['ip' => '10.0.0.5', 'gateway' => 'fe80::1'], 'Network parameters [ip] and [gateway] must be the same address family.'],
        ];
    }

    #[Test]
    #[DataProvider('invalidParams')]
    public function invalid_input_throws_a_clear_invalid_argument_exception(array $params, string $message): void
    {
        $calls = [];
        try {
            $this->node($calls)->configureNetwork('pve1', 100, $params);
            $this->fail('Expected InvalidArgumentException');
        } catch (\InvalidArgumentException $e) {
            $this->assertSame($message, $e->getMessage());
        }
        $this->assertSame([], $calls);
    }

    #[Test]
    public function configure_vm_cloud_init_network_uses_ip6_keys_for_ipv6(): void
    {
        $calls = [];
        $this->node($calls)->configureVMCloudInitNetwork('pve1', 100, '2001:db8::10', '2001:db8::1', 64);
        $this->assertSame('ip6=2001:db8::10/64,gw6=2001:db8::1', $calls[0]['data']['ipconfig0']);

        $calls = [];
        $this->node($calls)->configureVMCloudInitNetwork('pve1', 100, '10.0.0.5', '10.0.0.1', 24);
        $this->assertSame('ip=10.0.0.5/24,gw=10.0.0.1', $calls[0]['data']['ipconfig0']);
    }
}
