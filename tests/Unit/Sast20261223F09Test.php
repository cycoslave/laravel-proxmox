<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\Exceptions\ApiException;
use Cycoslave\Proxmox\Exceptions\ConnectionException;
use Cycoslave\Proxmox\ProxmoxAccess;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * F-09 (_reports/sast_sca_20261223.md, CWE-252): when cURL rejects the option
 * set, the request must not be dispatched and the caller gets a redacted
 * ConnectionException.
 *
 * The production sendRequest() runs; curl_setopt_array() and curl_exec() are
 * replaced by the curlSetOptions()/curlPerform() seams.
 */
class Sast20261223F09Test extends TestCase
{
    private const HOST   = '10.9.8.7';
    private const SECRET = 'F09-TOKEN-SECRET';

    private function access(bool $setupAccepted): ProxmoxAccess
    {
        return new class($setupAccepted, self::HOST, self::SECRET) extends ProxmoxAccess {
            public int $setupCalls = 0;
            public int $dispatches = 0;
            /** @var array<int, mixed> */
            public array $options = [];

            public function __construct(private bool $accept, string $host, string $secret)
            {
                parent::__construct(host: $host, tokenId: 'root@pam!tok', tokenSecret: $secret);
            }

            protected function curlSetOptions(\CurlHandle $curl, array $options): bool
            {
                $this->setupCalls++;
                $this->options = $options;

                return $this->accept;
            }

            protected function curlPerform(\CurlHandle $curl): array
            {
                $this->dispatches++;

                return ['{"data":null}', 200, '', 0];
            }
        };
    }

    /** @return array<string, array{string, string}> */
    public static function verbs(): array
    {
        return ['GET' => ['get', 'version'], 'POST' => ['post', 'nodes/pve1/qemu/101/status/start'],
            'PUT' => ['put', 'nodes/pve1/qemu/101/config'], 'DELETE' => ['delete', 'nodes/pve1/qemu/101']];
    }

    #[Test]
    #[DataProvider('verbs')]
    public function rejected_option_setup_never_dispatches(string $verb, string $path): void
    {
        $access = $this->access(false);

        try {
            $access->{$verb}($path);
            $this->fail('Expected ConnectionException');
        } catch (ConnectionException $e) {
            $this->assertStringContainsString('setup failed', $e->getMessage());
            $this->assertStringContainsString('nothing was sent', $e->getMessage());
        }

        $this->assertSame(0, $access->dispatches, 'curl_exec must not run on a rejected option set');
        $this->assertSame(1, $access->setupCalls, 'no retry on a setup failure');
    }

    #[Test]
    public function the_setup_error_is_redacted_and_is_not_an_api_error(): void
    {
        $access = $this->access(false);

        try {
            $access->post('nodes/pve1/qemu/101/config', ['cipassword' => self::SECRET]);
            $this->fail('Expected ConnectionException');
        } catch (ApiException) {
            $this->fail('A setup failure is a transport error, not an API status error');
        } catch (ConnectionException $e) {
            $text = $e->getMessage() . "\n" . $e->getTraceAsString();
            foreach ([self::HOST, self::SECRET, 'cipassword', 'Authorization', 'PVEAPIToken'] as $leak) {
                $this->assertStringNotContainsString($leak, $text);
            }
        }

        $this->assertSame(0, $access->dispatches);
    }

    #[Test]
    public function the_full_option_set_is_what_gets_applied(): void
    {
        $access = $this->access(true);
        $access->get('version');

        $this->assertSame(1, $access->setupCalls);
        $this->assertArrayHasKey(CURLOPT_URL, $access->options);
        $this->assertArrayHasKey(CURLOPT_TIMEOUT, $access->options);
        $this->assertArrayHasKey(CURLOPT_HTTPHEADER, $access->options);
    }

    #[Test]
    public function accepted_setup_dispatches_exactly_once(): void
    {
        $access = $this->access(true);

        $this->assertSame(['data' => null], $access->get('version'));
        $this->assertSame(1, $access->dispatches);
    }
}
