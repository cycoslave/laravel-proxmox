<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\Exceptions\ApiException;
use Cycoslave\Proxmox\Exceptions\AuthenticationException;
use Cycoslave\Proxmox\Exceptions\ConnectionException;
use Cycoslave\Proxmox\ProxmoxAccess;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * LPX-QA1-001: PROXMOX_USER=root@pam + PROXMOX_REALM=pam produced the login
 * userid "root@pam@pam", and the resulting 401 was reported as "unable to
 * reach the Proxmox API".
 */
class LpxQa1AuthUserIdTest extends TestCase
{
    private function access(string $username, string $realm, ?\Throwable $fail = null): ProxmoxAccess
    {
        return new class($username, $realm, $fail) extends ProxmoxAccess {
            /** @var array<int, array{string, string, array}> */
            public array $sent = [];

            public function __construct(string $username, string $realm, private ?\Throwable $fail)
            {
                parent::__construct(host: '127.0.0.1', username: $username, realm: $realm, password: 'pw');
            }

            protected function sendRequest(string $method, string $url, array $params = [], array $headers = []): array
            {
                $this->sent[] = [$method, (string) parse_url($url, PHP_URL_PATH), $params];
                if ($this->fail !== null) {
                    throw $this->fail;
                }
                if (str_ends_with($url, '/access/ticket')) {
                    return ['data' => ['ticket' => 'PVE:t', 'CSRFPreventionToken' => 'c']];
                }
                return ['data' => ['version' => '8.2']];
            }
        };
    }

    /** @return array<string, array{string, string, string}> */
    public static function userIds(): array
    {
        return [
            'bare name'              => ['root', 'pam', 'root@pam'],
            'name with same realm'   => ['root@pam', 'pam', 'root@pam'],
            'pve realm'              => ['admin@pve', 'pve', 'admin@pve'],
            'email-style pve name'   => ['jane@example.com', 'pve', 'jane@example.com@pve'],
            'email-style, qualified' => ['jane@example.com@pve', 'pve', 'jane@example.com@pve'],
            // LPX-QA2-009: a foreign built-in realm suffix ('bob@pve' with
            // realm pam) now throws; see LpxQa2TransportTest. Other '@' tails stay.
            'email-style ldap name'  => ['bob@corp.example', 'ldap', 'bob@corp.example@ldap'],
        ];
    }

    #[Test]
    #[DataProvider('userIds')]
    public function ticket_login_sends_a_single_realm_suffix(string $username, string $realm, string $expected): void
    {
        $access = $this->access($username, $realm);
        $access->get('version');

        $this->assertSame('POST', $access->sent[0][0]);
        $this->assertSame('/api2/json/access/ticket', $access->sent[0][1]);
        $this->assertSame($expected, $access->sent[0][2]['username']);
    }

    #[Test]
    public function rejected_credentials_are_not_reported_as_unreachable(): void
    {
        $access = $this->access('root', 'pam', new ApiException('Proxmox API HTTP 401 for: /api2/json/access/ticket', 401));

        try {
            $access->get('version');
            $this->fail('Expected AuthenticationException');
        } catch (AuthenticationException $e) {
            $this->assertStringContainsString('rejected the credentials', $e->getMessage());
            $this->assertStringNotContainsString('unable to reach', $e->getMessage());
            $this->assertInstanceOf(ApiException::class, $e->getPrevious());
        }
    }

    #[Test]
    public function transport_failures_still_report_unreachable(): void
    {
        $access = $this->access('root', 'pam', new ConnectionException('Proxmox cURL error (7): Couldn\'t connect to server', 7));

        try {
            $access->get('version');
            $this->fail('Expected AuthenticationException');
        } catch (AuthenticationException $e) {
            $this->assertSame('Proxmox ticket authentication failed: unable to reach the Proxmox API.', $e->getMessage());
        }
    }

    #[Test]
    public function published_config_example_uses_a_bare_user_name(): void
    {
        $config = (string) file_get_contents(dirname(__DIR__, 2) . '/config/proxmox.php');

        $this->assertDoesNotMatchRegularExpression('/PROXMOX_USER=[^\s#]*@/', $config);
    }
}
