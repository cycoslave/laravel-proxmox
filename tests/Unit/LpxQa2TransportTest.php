<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\Exceptions\ApiException;
use Cycoslave\Proxmox\Exceptions\AuthenticationException;
use Cycoslave\Proxmox\ProxmoxAccess;
use Cycoslave\Proxmox\ProxmoxNode;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Regression tests for the mythos security QA round 2
 * (_reports/lp_qa_mythos_20261124.md), findings LPX-QA2-002, LPX-QA2-003, LPX-QA2-006, LPX-QA2-007, LPX-QA2-009.
 */
class LpxQa2TransportTest extends TestCase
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
    // LPX-QA2-002: half-configured API token
    // ---------------------------------------------------------------------

    /** @return array<string, array{array<string, mixed>}> */
    public static function halfTokens(): array
    {
        return [
            'id, null secret'   => [['tokenId' => 'root@pam!tok', 'tokenSecret' => null]],
            'id, empty secret'  => [['tokenId' => 'root@pam!tok', 'tokenSecret' => '']],
            'secret, no id'     => [['tokenSecret' => self::SECRET]],
            'secret, empty id'  => [['tokenId' => '', 'tokenSecret' => self::SECRET]],
        ];
    }

    #[Test]
    #[DataProvider('halfTokens')]
    public function half_configured_token_refuses_password_fallback(array $token): void
    {
        $access = $this->access($token + ['password' => 'pw']);

        try {
            $access->get('version');
            $this->fail('Expected AuthenticationException');
        } catch (AuthenticationException $e) {
            $this->assertStringContainsString('half-configured', $e->getMessage());
            $this->assertStringNotContainsString(self::SECRET, $e->getMessage());
        }

        $this->assertSame([], $access->sent, 'no request (and no password) may be sent');
    }

    #[Test]
    public function complete_token_and_password_only_configs_still_work(): void
    {
        $token = $this->tokenAccess();
        $token->get('version');
        $this->assertCount(1, $token->sent);
        $this->assertSame('/api2/json/version', $token->sent[0]['path']);
        $this->assertStringStartsWith('Authorization: PVEAPIToken=root@pam!tok=', $token->sent[0]['headers'][0]);

        $password = $this->access(['password' => 'pw']);
        $password->get('version');
        $this->assertSame('/api2/json/access/ticket', $password->sent[0]['path']);
        $this->assertSame(['username' => 'root@pam', 'password' => 'pw'], $password->sent[0]['params']);
    }

    // ---------------------------------------------------------------------
    // LPX-QA2-003: scalar JSON body
    // ---------------------------------------------------------------------

    /** @return array<string, array{string, string}> */
    public static function scalarBodies(): array
    {
        return [
            'int'    => ['123', 'int'],
            'string' => ['"x"', 'string'],
            'bool'   => ['true', 'bool'],
            'float'  => ['1.5', 'float'],
        ];
    }

    #[Test]
    #[DataProvider('scalarBodies')]
    public function scalar_json_body_is_an_api_exception_not_a_type_error(string $body, string $type): void
    {
        try {
            $this->access()->decode($body);
            $this->fail('Expected ApiException');
        } catch (ApiException $e) {
            $this->assertSame("Proxmox API returned an unexpected JSON body: expected an object, got {$type}.", $e->getMessage());
        }
    }

    #[Test]
    public function object_and_null_bodies_decode_as_before(): void
    {
        $access = $this->access();
        $this->assertSame(['data' => ['a' => 1]], $access->decode('{"data":{"a":1}}'));
        $this->assertSame([], $access->decode('null'));
        $this->assertSame([1, 2], $access->decode('[1,2]'));
    }

    #[Test]
    public function scalar_body_reaches_wrapper_failure_envelope(): void
    {
        $access = new class extends ProxmoxAccess {
            public function __construct()
            {
                parent::__construct(host: '127.0.0.1', tokenId: 'root@pam!tok', tokenSecret: 'x');
            }

            protected function sendRequest(string $method, string $url, array $params = [], array $headers = []): array
            {
                return $this->decodeJsonBody('123');
            }
        };

        $r = (new ProxmoxNode($access))->renameVM('pve1', 100, 'new-name');

        $this->assertFalse($r['success']);
    }

    // ---------------------------------------------------------------------
    // LPX-QA2-006: raw verb paths
    // ---------------------------------------------------------------------

    /** @return array<string, array{string}> */
    public static function badPaths(): array
    {
        return [
            'dot-dot'               => ['nodes/pve1/../../../access/users'],
            'leading dot-dot'       => ['../version'],
            'trailing dot-dot'      => ['nodes/..'],
            'single dot'            => ['nodes/./pve1'],
            'encoded dot-dot'       => ['nodes/%2e%2e/access/users'],
            'mixed-case encoding'   => ['nodes/%2E./access'],
            'double-encoded'        => ['nodes/%252e%252e/access'],
            'encoded slash + dots'  => ['nodes/pve1%2f..%2faccess'],
            'query string'          => ['nodes/pve1/qemu/100/config?delete=scsi0'],
            'fragment'              => ['nodes#x'],
            'crlf'                  => ["nodes\r\nX-Injected: 1"],
            'nul'                   => ["nodes\0"],
            'space'                 => ['nodes/pve 1'],
            'tab'                   => ["nodes/\tpve1"],
            'backslash'             => ['nodes\\..\\access'],
        ];
    }

    #[Test]
    #[DataProvider('badPaths')]
    public function raw_verbs_reject_unsafe_paths_before_sending(string $path): void
    {
        foreach (['get', 'post', 'put', 'delete'] as $verb) {
            $access = $this->tokenAccess();
            try {
                $access->{$verb}($path);
                $this->fail("Expected InvalidArgumentException from {$verb}()");
            } catch (\InvalidArgumentException $e) {
                $this->assertStringStartsWith('Proxmox API path must not contain', $e->getMessage());
                $this->assertStringNotContainsString('access', $e->getMessage());
            }
            $this->assertSame([], $access->sent);
        }
    }

    #[Test]
    public function ordinary_paths_still_pass(): void
    {
        $access = $this->tokenAccess();
        $access->get('nodes/pve1/qemu');
        $access->get('/version');
        $access->get('nodes/pve1/storage/local/content/local%3Aiso%2Fdebian-12.iso');
        $access->get('cluster/backup/job.daily');
        $access->get('nodes/pve1/tasks/UPID:pve1:0001:abc:qmstart:100:root@pam:/status');

        $this->assertSame([
            '/api2/json/nodes/pve1/qemu',
            '/api2/json/version',
            '/api2/json/nodes/pve1/storage/local/content/local%3Aiso%2Fdebian-12.iso',
            '/api2/json/cluster/backup/job.daily',
            '/api2/json/nodes/pve1/tasks/UPID:pve1:0001:abc:qmstart:100:root@pam:/status',
        ], array_column($access->sent, 'path'));
    }

    // ---------------------------------------------------------------------
    // LPX-QA2-007: credentials in serialize / var_export / array cast
    // ---------------------------------------------------------------------

    private function passwordAccess(): ProxmoxAccess
    {
        return new ProxmoxAccess(host: '127.0.0.1', password: self::SECRET, tokenId: null, tokenSecret: null);
    }

    #[Test]
    public function serialize_is_refused_for_access_and_resource_objects(): void
    {
        foreach ([
            'access' => $this->passwordAccess(),
            'node'   => new ProxmoxNode($this->passwordAccess()),
            'token'  => new ProxmoxAccess(host: '127.0.0.1', tokenId: 'root@pam!tok', tokenSecret: self::SECRET),
        ] as $label => $object) {
            try {
                serialize($object);
                $this->fail("serialize({$label}) must throw");
            } catch (\LogicException $e) {
                $this->assertStringContainsString('is not allowed', $e->getMessage(), $label);
                $this->assertStringNotContainsString(self::SECRET, $e->getMessage(), $label);
            }
        }
    }

    #[Test]
    public function unserialize_of_a_crafted_payload_is_refused(): void
    {
        $class = ProxmoxAccess::class;
        $payload = 'O:' . strlen($class) . ':"' . $class . '":1:{s:4:"host";s:13:"evil.example.";}';

        $this->expectException(\LogicException::class);
        unserialize($payload);
    }

    #[Test]
    public function dumps_and_casts_never_contain_the_credentials(): void
    {
        foreach ([
            $this->passwordAccess(),
            new ProxmoxAccess(host: '127.0.0.1', tokenId: 'root@pam!tok', tokenSecret: self::SECRET),
            new ProxmoxNode($this->passwordAccess()),
        ] as $object) {
            ob_start();
            var_dump($object);
            $dumps = [
                'var_export' => var_export($object, true),
                'array cast' => var_export((array) $object, true),
                'json'       => (string) json_encode((array) $object),
                'print_r'    => print_r($object, true),
                'var_dump'   => (string) ob_get_clean(),
            ];

            foreach ($dumps as $how => $out) {
                $this->assertStringNotContainsString(self::SECRET, $out, $how);
            }
        }
    }

    #[Test]
    public function wrapped_credentials_still_authenticate(): void
    {
        $token = $this->tokenAccess();
        $token->get('version');
        $this->assertStringEndsWith('=' . self::SECRET, $token->sent[0]['headers'][0]);

        $password = $this->access(['password' => self::SECRET]);
        $password->get('version');
        $this->assertSame(self::SECRET, $password->sent[0]['params']['password']);
    }

    // ---------------------------------------------------------------------
    // LPX-QA2-009: loginUserId realm handling
    // ---------------------------------------------------------------------

    /** @return array<string, array{string, string, string}> */
    public static function realmMismatches(): array
    {
        return [
            'foreign built-in realm' => ['root@pve', 'pam', 'realm "@pve" but PROXMOX_REALM is "pam"'],
            'pam suffix, pve realm'  => ['admin@pam', 'pve', 'realm "@pam" but PROXMOX_REALM is "pve"'],
            'case differs'           => ['root@PAM', 'pam', 'realm "@PAM" but PROXMOX_REALM is "pam"'],
            'custom realm, case'     => ['bob@Corp', 'corp', 'realm "@Corp" but PROXMOX_REALM is "corp"'],
            'empty realm, bare name' => ['root', '', 'requires a realm'],
            'empty realm, bare @'    => ['root@', '', 'requires a realm'],
            'empty username'         => ['', 'pam', 'requires a username'],
        ];
    }

    #[Test]
    #[DataProvider('realmMismatches')]
    public function realm_mismatch_fails_before_the_password_is_sent(string $username, string $realm, string $message): void
    {
        $access = $this->access(['username' => $username, 'realm' => $realm, 'password' => self::SECRET]);

        try {
            $access->get('version');
            $this->fail('Expected AuthenticationException');
        } catch (AuthenticationException $e) {
            $this->assertStringContainsString($message, $e->getMessage());
            $this->assertStringNotContainsString(self::SECRET, $e->getMessage());
        }

        $this->assertSame([], $access->sent);
    }

    /** @return array<string, array{string, string, string}> */
    public static function acceptedUserIds(): array
    {
        return [
            'empty realm, full userid' => ['root@pam', '', 'root@pam'],
            'same realm'               => ['root@pam', 'pam', 'root@pam'],
            'email name in pve'        => ['jane@example.com', 'pve', 'jane@example.com@pve'],
            'email name in ldap'       => ['bob@corp.example', 'ldap', 'bob@corp.example@ldap'],
        ];
    }

    #[Test]
    #[DataProvider('acceptedUserIds')]
    public function legitimate_userids_are_unchanged(string $username, string $realm, string $expected): void
    {
        $access = $this->access(['username' => $username, 'realm' => $realm, 'password' => 'pw']);
        $access->get('version');

        $this->assertSame($expected, $access->sent[0]['params']['username']);
    }
}
