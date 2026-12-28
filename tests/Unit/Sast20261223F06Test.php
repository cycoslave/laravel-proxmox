<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\ProxmoxAccess;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * F-06 (_reports/sast_sca_20261223.md, CWE-209): a multipart payload that
 * fails to encode must not leave its fields in any exception trace frame.
 */
class Sast20261223F06Test extends TestCase
{
    private const FIELD_SECRET = 'MULTIPART-FIELD-SENTINEL-6a0f';
    private const FILE_SECRET  = 'MULTIPART-FILE-SENTINEL-c27b';

    private string|false $ignoreArgs = false;

    protected function setUp(): void
    {
        parent::setUp();
        // Trace argument capture on, as in the audited CLI, so the test fails if a frame keeps them.
        $this->ignoreArgs = ini_set('zend.exception_ignore_args', '0');
    }

    protected function tearDown(): void
    {
        if ($this->ignoreArgs !== false) {
            ini_set('zend.exception_ignore_args', $this->ignoreArgs);
        }
        parent::tearDown();
    }

    private function failedUpload(): \InvalidArgumentException
    {
        $access = new ProxmoxAccess(host: '127.0.0.1', tokenId: 'root@pam!tok', tokenSecret: 'uuid-secret');

        try {
            $access->post('nodes/pve1/storage/local/upload', [
                'content'  => 'iso',
                'filename' => new \CURLStringFile(self::FILE_SECRET, 'seed.iso'),
                'meta'     => [
                    'note'  => self::FIELD_SECRET,
                    'inner' => ['token' => self::FIELD_SECRET, 'bad' => new \stdClass()],
                ],
            ]);
        } catch (\InvalidArgumentException $exception) {
            return $exception;
        }

        $this->fail('Expected InvalidArgumentException from the multipart encoder');
    }

    #[Test]
    public function the_encoder_frames_are_in_the_trace_with_masked_arguments(): void
    {
        $this->assertSame('0', ini_get('zend.exception_ignore_args'));

        $frames = array_values(array_filter(
            $this->failedUpload()->getTrace(),
            static fn (array $frame): bool => ($frame['function'] ?? '') === 'multipartFields',
        ));

        $this->assertCount(3, $frames, 'one frame per nesting level');
        foreach ($frames as $frame) {
            $this->assertInstanceOf(\SensitiveParameterValue::class, $frame['args'][0]);
        }
    }

    #[Test]
    public function no_trace_frame_or_rendering_contains_the_payload(): void
    {
        $exception = $this->failedUpload();

        $renderings = [
            'trace args'   => var_export(array_map(static fn (array $frame): array => $frame['args'] ?? [], $exception->getTrace()), true),
            'trace string' => $exception->getTraceAsString(),
            'string cast'  => (string) $exception,
            'message'      => $exception->getMessage(),
        ];

        foreach ($renderings as $how => $output) {
            $this->assertStringNotContainsString(self::FIELD_SECRET, $output, $how);
            $this->assertStringNotContainsString(self::FILE_SECRET, $output, $how);
        }
    }
}
