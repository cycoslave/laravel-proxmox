<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\Exceptions\ApiException;
use Cycoslave\Proxmox\ProxmoxAccess;
use Cycoslave\Proxmox\ProxmoxNode;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Regression tests for the mythos security QA round 2
 * (_reports/lp_qa_mythos_20261124.md), findings LPX-QA2-004, LPX-QA2-005, LPX-QA2-008,
 * and F-03 of _reports/sast_sca_20261223.md (attachDisk requires a digest).
 */
class LpxQa2NodeTest extends TestCase
{
    private const SECRET = 'S3CR3T-MARKER-7f1c';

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

    /**
     * A real ProxmoxAccess (request(), authHeaders(), path checks all run)
     * whose transport is replaced by a recorder.
     *
     * @param  array<string, mixed>  $args  ProxmoxAccess constructor arguments
     * @param  null|callable(string, string, array): array  $respond
     */
    private function access(array $args = [], ?callable $respond = null): ProxmoxAccess
    {
        return new class($args, $respond) extends ProxmoxAccess {
            /** @var array<int, array{method: string, path: string, params: array, headers: array}> */
            public array $sent = [];

            /** @var null|callable */
            private $respond;

            public function __construct(array $args, ?callable $respond)
            {
                $this->respond = $respond;
                parent::__construct(...($args + ['host' => '127.0.0.1']));
            }

            protected function sendRequest(string $method, string $url, array $params = [], array $headers = []): array
            {
                $path = (string) parse_url($url, PHP_URL_PATH);
                $this->sent[] = ['method' => $method, 'path' => $path, 'params' => $params, 'headers' => $headers];

                if (str_ends_with($path, '/access/ticket')) {
                    return ['data' => ['ticket' => 'PVE:t', 'CSRFPreventionToken' => 'c']];
                }

                return $this->respond !== null ? ($this->respond)($method, $path, $params) : ['data' => null];
            }

            public function decode(string $body): array
            {
                return $this->decodeJsonBody($body);
            }
        };
    }

    private function tokenAccess(?callable $respond = null): ProxmoxAccess
    {
        return $this->access(['tokenId' => 'root@pam!tok', 'tokenSecret' => self::SECRET], $respond);
    }

    // ---------------------------------------------------------------------
    // LPX-QA2-004: deleteMultipleVMs
    // ---------------------------------------------------------------------

    /** @return array<string, array{array<int, mixed>}> */
    public static function badBatches(): array
    {
        return [
            'non-numeric mid-batch' => [[100, '12abc', 101]],
            'exponent string'       => [['1e2']],
            'leading space'         => [[' 101']],
            'trailing newline'      => [["101\n"]],
            'bool'                  => [[true]],
            'float'                 => [[1.5]],
            'below range'           => [[99]],
            'above range'           => [[1000000000]],
            'negative'              => [[-100]],
            'leading zero'          => [['0101']],
            'null'                  => [[null]],
            'array'                 => [[[101]]],
        ];
    }

    #[Test]
    #[DataProvider('badBatches')]
    public function invalid_id_rejects_the_whole_batch_before_any_delete(array $vmids): void
    {
        $access = $this->tokenAccess(fn () => ['data' => ['status' => 'stopped']]);

        try {
            (new ProxmoxNode($access))->deleteMultipleVMs('pve1', $vmids);
            $this->fail('Expected InvalidArgumentException');
        } catch (\InvalidArgumentException $e) {
            $this->assertStringContainsString('No VM was deleted', $e->getMessage());
        }

        $this->assertSame([], $access->sent);
    }

    #[Test]
    public function batch_continues_after_an_error_and_reports_every_id(): void
    {
        $node = new class($this->tokenAccess()) extends ProxmoxNode {
            /** @var int[] */
            public array $attempted = [];

            public function deleteVM(string $node, int $vmid, bool $force = false, bool $purge = true)
            {
                $this->attempted[] = $vmid;
                if ($vmid === 100) {
                    throw new \TypeError('boom');
                }
                return ['success' => true];
            }
        };

        $r = $node->deleteMultipleVMs('pve1', ['100', 101, 101]);

        $this->assertSame([100, 101], $node->attempted, 'numeric strings normalised, duplicates deleted once');
        $this->assertSame([101 => ['success' => true]], $r['success']);
        $this->assertSame([100 => 'Failed to delete VM 100.'], $r['errors']);
    }

    // ---------------------------------------------------------------------
    // LPX-QA2-005: attachDisk digest
    // ---------------------------------------------------------------------

    private function attach(array $config): ProxmoxAccess
    {
        $access = $this->tokenAccess(fn (string $m) => $m === 'GET' ? ['data' => $config] : ['data' => 'UPID:x']);
        (new ProxmoxNode($access))->attachDisk('pve1', 100, ['storage' => 'local-lvm', 'size' => '5G']);

        return $access;
    }

    #[Test]
    public function attach_disk_sends_the_digest_of_the_config_it_read(): void
    {
        $digest = str_repeat('ab12', 10);
        $access = $this->attach(['scsi0' => 'local-lvm:vm-100-disk-0', 'digest' => $digest]);

        $this->assertSame('POST', $access->sent[1]['method']);
        $this->assertSame(['scsi1' => 'local-lvm:5', 'digest' => $digest], $access->sent[1]['params']);
    }

    #[Test]
    public function attach_disk_writes_nothing_without_a_valid_digest(): void
    {
        // F-03 (_reports/sast_sca_20261223.md): no unguarded write.
        foreach ([
            'missing digest'   => ['scsi0' => 'x'],
            'injected digest'  => ['scsi0' => 'x', 'digest' => 'abc,delete=scsi0'],
            'short digest'     => ['scsi0' => 'x', 'digest' => 'abc123'],
            'non-string'       => ['scsi0' => 'x', 'digest' => ['ab12']],
        ] as $case => $config) {
            $access = $this->tokenAccess(fn (string $m) => $m === 'GET' ? ['data' => $config] : ['data' => 'UPID:x']);
            $r = (new ProxmoxNode($access))->attachDisk('pve1', 100, ['storage' => 'local-lvm', 'size' => '5G']);

            $this->assertFalse($r['success'], $case);
            $this->assertSame(['GET'], array_column($access->sent, 'method'), $case);
        }
    }

    #[Test]
    public function attach_disk_reports_a_digest_conflict_without_retrying_on_the_stale_snapshot(): void
    {
        $digest = str_repeat('ab12', 10);
        $access = $this->tokenAccess(function (string $m) use ($digest) {
            if ($m === 'GET') {
                return ['data' => ['scsi0' => 'x', 'digest' => $digest]];
            }
            throw new ApiException('Proxmox API HTTP 500 for: /api2/json/nodes/pve1/qemu/100/config', 500);
        });

        $r = (new ProxmoxNode($access))->attachDisk('pve1', 100, ['storage' => 'local-lvm', 'size' => '5G']);

        $this->assertFalse($r['success']);
        $this->assertSame(['GET', 'POST'], array_column($access->sent, 'method'));
    }

    #[Test]
    public function attach_disk_writes_nothing_for_a_config_without_data(): void
    {
        foreach ([['data' => null], [], ['data' => 'garbage']] as $response) {
            $access = $this->tokenAccess(fn (string $m) => $m === 'GET' ? $response : ['data' => 'UPID:x']);
            $r = (new ProxmoxNode($access))->attachDisk('pve1', 100, ['storage' => 'local-lvm', 'size' => '5G']);

            $this->assertFalse($r['success']);
            $this->assertSame(['GET'], array_column($access->sent, 'method'));
        }
    }

    // ---------------------------------------------------------------------
    // LPX-QA2-008: cloud-init / network validation
    // ---------------------------------------------------------------------

    /** @return array<string, array{mixed, mixed, mixed}> */
    public static function badCloudInitNetwork(): array
    {
        return [
            'v6 ip, v4 gateway'  => ['2001:db8::5', '10.0.0.1', 64],
            'v4 ip, v6 gateway'  => ['10.0.0.5', '2001:db8::1', 24],
            'dhcp with junk'     => ['dhcp', 'x y', '24 foo'],
            'prefix with words'  => ['10.0.0.5', '10.0.0.1', '24 ip6 auto'],
            'v4 prefix too big'  => ['10.0.0.5', '10.0.0.1', 33],
            'v6 prefix too big'  => ['2001:db8::5', '2001:db8::1', 129],
            'zero prefix'        => ['10.0.0.5', '10.0.0.1', 0],
            'dotted netmask'     => ['10.0.0.5', '10.0.0.1', '255.255.255.0'],
            'leading-zero'       => ['10.0.0.5', '10.0.0.1', '024'],
        ];
    }

    #[Test]
    #[DataProvider('badCloudInitNetwork')]
    public function configure_vm_cloud_init_network_validates_like_configure_network(mixed $ip, mixed $gw, mixed $mask): void
    {
        $access = $this->tokenAccess();
        try {
            (new ProxmoxNode($access))->configureVMCloudInitNetwork('pve1', 100, $ip, $gw, $mask);
            $this->fail('Expected InvalidArgumentException');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        $this->assertSame([], $access->sent);
    }

    #[Test]
    public function valid_prefixes_still_pass(): void
    {
        $access = $this->tokenAccess();
        $node = new ProxmoxNode($access);
        $node->configureVMCloudInitNetwork('pve1', 100, '10.0.0.5', '10.0.0.1', '32');
        $node->configureVMCloudInitNetwork('pve1', 100, '2001:db8::5', '2001:db8::1', 128);
        $node->configureNetwork('pve1', 100, ['ip' => '10.0.0.5', 'gateway' => '10.0.0.1', 'subnet_mask' => 8]);

        $this->assertSame([
            'ip=10.0.0.5/32,gw=10.0.0.1',
            'ip6=2001:db8::5/128,gw6=2001:db8::1',
            'ip=10.0.0.5/8,gw=10.0.0.1',
        ], array_map(fn ($c) => $c['params']['ipconfig0'], $access->sent));
    }

    /** @return array<string, array{string, mixed}> */
    public static function badDnsOptions(): array
    {
        return [
            'nameserver with property'   => ['nameserver', '1.1.1.1,searchdomain=evil.test'],
            'nameserver hostname'        => ['nameserver', 'dns.example'],
            'nameserver empty'           => ['nameserver', ''],
            'nameserver separators only' => ['nameserver', ' , '],
            'nameserver array'           => ['nameserver', ['1.1.1.1']],
            'searchdomain with ='        => ['searchdomain', 'example.test nameserver=6.6.6.6'],
            'searchdomain underscore'    => ['searchdomain', 'bad_label.test'],
            'searchdomain empty label'   => ['searchdomain', 'a..test'],
        ];
    }

    #[Test]
    #[DataProvider('badDnsOptions')]
    public function configure_network_validates_dns_options(string $field, mixed $value): void
    {
        $access = $this->tokenAccess();
        try {
            (new ProxmoxNode($access))->configureNetwork('pve1', 100, [
                'ip' => '10.0.0.5', 'gateway' => '10.0.0.1', $field => $value,
            ]);
            $this->fail('Expected InvalidArgumentException');
        } catch (\InvalidArgumentException $e) {
            $this->assertSame("Invalid cloud-init value for [{$field}].", $e->getMessage());
        }
        $this->assertSame([], $access->sent);
    }

    #[Test]
    public function dns_option_lists_are_accepted(): void
    {
        $access = $this->tokenAccess();
        (new ProxmoxNode($access))->configureNetwork('pve1', 100, [
            'ip' => '10.0.0.5', 'gateway' => '10.0.0.1',
            'nameserver' => '1.1.1.1 2606:4700:4700::1111', 'searchdomain' => 'a.example b.example.',
        ]);

        $this->assertSame('1.1.1.1 2606:4700:4700::1111', $access->sent[0]['params']['nameserver']);
        $this->assertSame('a.example b.example.', $access->sent[0]['params']['searchdomain']);
    }
}
