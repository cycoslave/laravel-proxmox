<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\Exceptions\ApiException;
use Cycoslave\Proxmox\ProxmoxAccess;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * F-08 (_reports/sast_sca_20261223.md, CWE-393): only a 2xx status may be
 * treated as success; a redirect carrying a success-shaped body is an error.
 *
 * The production sendRequest() runs; only curl_exec() and friends are replaced
 * by the curlPerform() seam.
 */
class Sast20261223F08Test extends TestCase
{
    private const HOST   = '10.9.8.7';
    private const SECRET = 'F08-TOKEN-SECRET';

    private function access(int $httpCode, string $body): ProxmoxAccess
    {
        return new class($httpCode, $body, self::HOST, self::SECRET) extends ProxmoxAccess {
            public function __construct(private int $code, private string $body, string $host, string $secret)
            {
                parent::__construct(host: $host, tokenId: 'root@pam!tok', tokenSecret: $secret);
            }

            protected function curlPerform(\CurlHandle $curl): array
            {
                return [$this->body, $this->code, '', 0];
            }

            /** @return array<int, mixed> */
            public function options(): array
            {
                return $this->buildCurlOptions('POST', 'https://x/api2/json/nodes', ['a' => 1], ['H: v']);
            }
        };
    }

    /** @return array<string, array{int}> */
    public static function nonSuccessCodes(): array
    {
        return [
            '300' => [300], '301' => [301], '302' => [302], '303' => [303],
            '304' => [304], '307' => [307], '308' => [308],
            '199' => [199], '100' => [100], '0'   => [0],
            '400' => [400], '500' => [500],
        ];
    }

    #[Test]
    #[DataProvider('nonSuccessCodes')]
    public function a_non_2xx_status_with_a_success_shaped_body_is_an_error(int $code): void
    {
        $access = $this->access($code, json_encode(['data' => 'UPID:pve1:0001:task:101:root@pam:']));

        try {
            $access->post('nodes/pve1/qemu/101/status/start');
            $this->fail('Expected ApiException for HTTP ' . $code);
        } catch (ApiException $e) {
            $this->assertSame($code, $e->getStatusCode());
            $this->assertSame($code, $e->getCode());
            $this->assertStringContainsString("HTTP {$code}", $e->getMessage());
        }
    }

    #[Test]
    public function the_status_error_is_redacted_and_raised_before_the_body_is_parsed(): void
    {
        // An unparseable body must not change the error category: the status decides first.
        $access = $this->access(302, '<html>Moved: https://evil.example/' . self::SECRET . '</html>');

        try {
            $access->get('nodes/pve1/status', ['token' => self::SECRET]);
            $this->fail('Expected ApiException');
        } catch (ApiException $e) {
            $this->assertSame(302, $e->getStatusCode());
            $this->assertStringNotContainsString('JSON', $e->getMessage());
            foreach ([self::HOST, self::SECRET, 'evil.example', 'Moved', 'token='] as $leak) {
                $this->assertStringNotContainsString($leak, $e->getMessage());
            }
            $this->assertStringContainsString('/api2/json/nodes/pve1/status', $e->getMessage());
        }
    }

    #[Test]
    public function redirects_are_never_followed(): void
    {
        $options = $this->access(200, '{"data":null}')->options();

        $this->assertArrayHasKey(CURLOPT_FOLLOWLOCATION, $options);
        $this->assertFalse($options[CURLOPT_FOLLOWLOCATION]);
    }

    #[Test]
    public function an_ordinary_200_with_null_data_still_succeeds(): void
    {
        $this->assertSame(['data' => null], $this->access(200, '{"data":null}')->delete('nodes/pve1/qemu/101'));
    }

    #[Test]
    #[DataProvider('successCodes')]
    public function every_2xx_status_is_accepted(int $code): void
    {
        $this->assertSame(['data' => ['x' => 1]], $this->access($code, '{"data":{"x":1}}')->get('version'));
    }

    /** @return array<string, array{int}> */
    public static function successCodes(): array
    {
        return ['200' => [200], '201' => [201], '202' => [202], '299' => [299]];
    }
}
