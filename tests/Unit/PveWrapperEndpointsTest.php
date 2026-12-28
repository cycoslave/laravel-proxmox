<?php

declare(strict_types=1);

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\ProxmoxAccess;
use Cycoslave\Proxmox\ProxmoxNode;
use Generator;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PveWrapperEndpointsTest extends TestCase
{
    public static function endpoints(): Generator
    {
        foreach (require __DIR__.'/../Fixtures/pve-wrapper-endpoints.php' as $wrapper => $cases) {
            foreach ($cases as $index => $case) {
                yield "{$wrapper}::{$case[0]} #{$index}" => [$wrapper, ...$case];
            }
        }
    }

    #[DataProvider('endpoints')]
    public function test_wrapper_sends_the_documented_requests(
        string $wrapper,
        string $method,
        array $arguments,
        array $expectedRequests,
        ?array $expectedParams = null,
    ): void {
        $client = $this->client();

        (new $wrapper($client))->$method(...$arguments);

        self::assertSame(array_map(static function (string $request): string {
            [$verb, $path] = explode(' ', $request, 2);

            return $verb.' /api2/json'.$path;
        }, $expectedRequests), array_column($client->requests, 0));

        if ($expectedParams !== null) {
            self::assertSame($expectedParams, array_column($client->requests, 1));
        }
    }

    public static function cephCreationMethods(): array
    {
        return [
            'manager' => ['createCephMgr', ['id' => 'not/an-id']],
            'monitor' => ['createCephMon', ['monid' => 'not/an-id']],
        ];
    }

    #[DataProvider('cephCreationMethods')]
    public function test_ceph_creation_rejects_an_id_that_is_not_one_segment(string $method, array $params): void
    {
        $client = $this->client();

        $this->expectException(InvalidArgumentException::class);
        try {
            (new ProxmoxNode($client))->$method('pve1', $params);
        } finally {
            self::assertSame([], $client->requests);
        }
    }

    private function client(): PveEndpointRecordingClient
    {
        return new PveEndpointRecordingClient(host: 'pve.test', tokenId: 'qa@pve!offline', tokenSecret: 'fixture');
    }
}

final class PveEndpointRecordingClient extends ProxmoxAccess
{
    /** @var list<array{string, array<string, mixed>}> */
    public array $requests = [];

    protected function sendRequest(string $method, string $url, array $params = [], array $headers = []): array
    {
        $this->requests[] = [$method.' '.parse_url($url, PHP_URL_PATH), $params];

        return ['data' => []];
    }
}
