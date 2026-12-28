<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\ProxmoxAccess;
use Cycoslave\Proxmox\ProxmoxNode;
use Cycoslave\Proxmox\Support\ResponseHelper;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * F-02 (_reports/sast_sca_20261223.md, CWE-235): createUbuntuVMWithSSH()
 * must send PVE the same SSH key it reports back to the caller.
 */
class Sast20261223F02Test extends TestCase
{
    private const SUPPLIED  = 'ssh-ed25519 AAAAC3NzaSUPPLIED caller@host';
    private const GENERATED = 'ssh-rsa AAAAB3NzaGENERATED generated@host';
    private const OTHER     = 'ssh-ed25519 AAAAC3NzaOTHER intruder@host';

    /**
     * @param array<int, array{method: string, path: string, data: array}> $calls
     */
    private function node(array &$calls, int &$generated): ProxmoxNode
    {
        $access = new class($calls) extends ProxmoxAccess {
            public function __construct(private array &$calls)
            {
                parent::__construct(host: '127.0.0.1', tokenId: 'root@pam!tok', tokenSecret: 'uuid-secret');
            }

            private function record(string $method, string $path, array $data): array
            {
                $this->calls[] = ['method' => $method, 'path' => $path, 'data' => $data];

                return ['data' => 'UPID:pve1:00000001:00000001:00000001:qmcreate:100:root@pam:'];
            }

            public function get(string $path, array $params = []): array { return $this->record('GET', $path, $params); }
            public function post(string $path, array $data = []): array { return $this->record('POST', $path, $data); }
            public function put(string $path, array $data = []): array { return $this->record('PUT', $path, $data); }
            public function delete(string $path, array $params = []): array { return $this->record('DELETE', $path, $params); }
        };

        return new class($access, $generated) extends ProxmoxNode {
            public function __construct(ProxmoxAccess $access, private int &$generated)
            {
                parent::__construct($access);
            }

            public function generateSSHKey(?string $name = null, #[\SensitiveParameter] ?string $passphrase = null): array
            {
                $this->generated++;

                return ResponseHelper::generate(true, 'SSH key generated successfully', [
                    'private_key_path'     => '/keys/vm',
                    'public_key_path'      => '/keys/vm.pub',
                    'public_key'           => Sast20261223F02Test::generatedKey(),
                    'passphrase_generated' => false,
                    'passphrase'           => null,
                ]);
            }
        };
    }

    public static function generatedKey(): string
    {
        return self::GENERATED;
    }

    /**
     * @param array<int, array{method: string, path: string, data: array}> $calls
     */
    private function createRequestKey(array $calls): string
    {
        $create = array_values(array_filter(
            $calls,
            static fn (array $call): bool => $call['method'] === 'POST' && $call['path'] === 'nodes/pve1/qemu',
        ));
        self::assertCount(1, $create);

        return rawurldecode($create[0]['data']['sshkeys']);
    }

    /** @return array<string, array{0: ?string, 1: string}> */
    public static function keySources(): array
    {
        return [
            'supplied key'  => [self::SUPPLIED, self::SUPPLIED],
            'generated key' => [null, self::GENERATED],
        ];
    }

    /** @return array<string, array{0: ?string, 1: string}> */
    public static function conflictingOptions(): array
    {
        return [
            'supplied key, lowercase option'   => [self::SUPPLIED, 'sshkeys'],
            'generated key, lowercase option'  => [null, 'sshkeys'],
            'supplied key, mixed-case option'  => [self::SUPPLIED, 'SSHKeys'],
            'generated key, uppercase option'  => [null, 'SSHKEYS'],
        ];
    }

    #[Test]
    #[DataProvider('conflictingOptions')]
    public function an_sshkeys_option_is_rejected_before_any_key_is_generated_or_sent(?string $sshKey, string $option): void
    {
        $calls     = [];
        $generated = 0;
        $node      = $this->node($calls, $generated);

        try {
            $node->createUbuntuVMWithSSH('pve1', ['vmid' => 100, 'name' => 'vm', $option => rawurlencode(self::OTHER)], $sshKey);
            $this->fail('Expected InvalidArgumentException');
        } catch (\InvalidArgumentException $exception) {
            $this->assertStringContainsString('$sshKey', $exception->getMessage());
            $this->assertStringNotContainsString('OTHER', $exception->getMessage());
        }

        $this->assertSame([], $calls, 'nothing may reach PVE');
        $this->assertSame(0, $generated, 'no key pair may be generated');
    }

    #[Test]
    #[DataProvider('keySources')]
    public function the_key_sent_to_pve_is_the_key_returned(?string $sshKey, string $expected): void
    {
        $calls     = [];
        $generated = 0;

        $result = $this->node($calls, $generated)->createUbuntuVMWithSSH('pve1', ['vmid' => 100, 'name' => 'vm'], $sshKey);

        $this->assertTrue($result['success']);
        $this->assertSame($expected, $result['ssh_key']);
        $this->assertSame($expected, $this->createRequestKey($calls));
    }
}
