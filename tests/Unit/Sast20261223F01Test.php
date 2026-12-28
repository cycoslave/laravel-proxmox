<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\ProxmoxAccess;
use Cycoslave\Proxmox\ProxmoxNode;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * F-01 (_reports/sast_sca_20261223.md, CWE-200): the cached ticket and CSRF
 * token of an authenticated client must not appear in object exports.
 */
class Sast20261223F01Test extends TestCase
{
    private const TICKET = 'PVE:root@pam:TICKET-SENTINEL-91ab';
    private const CSRF   = 'CSRF-SENTINEL-4d2e';

    /** @var array<int, array<int, string>> Kept off the client so the recorder cannot leak into its exports. */
    public static array $sentHeaders = [];

    protected function setUp(): void
    {
        parent::setUp();
        self::$sentHeaders = [];
    }

    private function authenticatedAccess(): ProxmoxAccess
    {
        $access = new class extends ProxmoxAccess {
            public function __construct()
            {
                parent::__construct(host: '127.0.0.1', password: 'pw');
            }

            protected function sendRequest(string $method, string $url, array $params = [], array $headers = []): array
            {
                if (str_ends_with((string) parse_url($url, PHP_URL_PATH), '/access/ticket')) {
                    return ['data' => [
                        'ticket'              => Sast20261223F01Test::ticket(),
                        'CSRFPreventionToken' => Sast20261223F01Test::csrf(),
                    ]];
                }

                Sast20261223F01Test::$sentHeaders[] = $headers;

                return ['data' => null];
            }
        };

        $access->get('version');

        return $access;
    }

    public static function ticket(): string
    {
        return self::TICKET;
    }

    public static function csrf(): string
    {
        return self::CSRF;
    }

    /**
     * @return array<string, string>
     */
    private function exports(object $object): array
    {
        ob_start();
        var_dump($object);
        $varDump = (string) ob_get_clean();

        return [
            'var_export' => var_export($object, true),
            'array cast' => var_export((array) $object, true),
            'json cast'  => (string) json_encode((array) $object),
            'print_r'    => print_r($object, true),
            'var_dump'   => $varDump,
        ];
    }

    #[Test]
    public function an_authenticated_client_does_not_export_its_ticket_or_csrf_token(): void
    {
        $access = $this->authenticatedAccess();

        foreach ([$access, new ProxmoxNode($access)] as $object) {
            foreach ($this->exports($object) as $how => $output) {
                $this->assertStringNotContainsString(self::TICKET, $output, $how);
                $this->assertStringNotContainsString(self::CSRF, $output, $how);
            }
        }
    }

    #[Test]
    public function the_wrapped_ticket_is_still_sent_on_requests(): void
    {
        $this->authenticatedAccess();

        $this->assertSame(
            ['Cookie: PVEAuthCookie=' . self::TICKET, 'CSRFPreventionToken: ' . self::CSRF],
            self::$sentHeaders[0],
        );
    }

    #[Test]
    public function the_redacted_state_reports_presence_only(): void
    {
        $state = $this->authenticatedAccess()->redactedAuthState();

        $this->assertSame('[REDACTED]', $state['ticket']);
        $this->assertSame('[REDACTED]', $state['csrf']);
    }
}
