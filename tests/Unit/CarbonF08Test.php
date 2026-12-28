<?php

namespace Cycoslave\Proxmox\Tests\Unit;

use Cycoslave\Proxmox\Exceptions\ApiException;
use Cycoslave\Proxmox\Exceptions\ConnectionException;
use Cycoslave\Proxmox\ProxmoxAccess;
use Cycoslave\Proxmox\ProxmoxNode;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Regression tests for carbon F-08 (CWE-400) in the guest-agent / delete helpers:
 *  - a hardcoded ostype=l26 overwrote the guest's real ostype (win11, BSD, ...);
 *  - an unconditional hard status/stop (no graceful shutdown, not even a running check);
 *  - fixed 30-35 s synchronous sleep() calls and a wall-clock sleep(2) loop in deleteVM().
 * Also F-05 of _reports/sast_sca_20261223.md (CWE-754): only a known graceful-shutdown failure on
 * a guest re-read as 'running' may escalate to a hard stop; unknown state never does.
 *
 * HTTP is mocked at the ProxmoxAccess layer and the clock is virtual: sleeping advances
 * the fake time and is recorded, nothing really waits.
 */
class CarbonF08Test extends TestCase
{
    private const UPID_SHUTDOWN = 'UPID:pve1:00001A2B:0003C4D5:6540F0A1:qmshutdown:100:root@pam:';
    private const UPID_STOP     = 'UPID:pve1:00001A2C:0003C4D6:6540F0A2:qmstop:100:root@pam:';
    private const UPID_START    = 'UPID:pve1:00001A2D:0003C4D7:6540F0A3:qmstart:100:root@pam:';

    /** @var array<int, array{method:string,path:string,data:array}> */
    private array $calls = [];

    /** @var int[] seconds passed to sleepSeconds() */
    private array $sleeps = [];

    protected function setUp(): void
    {
        parent::setUp();
        Log::swap(new class {
            public function warning($message, array $context = []) {}
            public function error($message, array $context = []) {}
        });
        $this->calls = [];
        $this->sleeps = [];
    }

    protected function tearDown(): void
    {
        Log::clearResolvedInstance();
        parent::tearDown();
    }

    // ------------------------------------------------------------------ helpers

    /**
     * Fake PVE. $vm['status'] is the guest state. $tasks maps UPID => list of task-status
     * answers (last one repeats). $shutdownThrows makes POST status/shutdown raise an ApiException.
     * $intercept(method, path) runs before the fake answers: it may throw, or return a response.
     *
     * @param array<string,mixed> $vm
     * @param array<string,array<int,array<string,mixed>>> $tasks
     * @param null|\Closure(string, string): ?array $intercept
     */
    private function access(array &$vm, array $tasks = [], bool $shutdownThrows = false, int $pingFailures = 0, ?\Closure $intercept = null): ProxmoxAccess
    {
        return new class($this->calls, $vm, $tasks, $shutdownThrows, $pingFailures, $intercept) extends ProxmoxAccess {
            private int $pingsLeftToFail;

            public function __construct(
                private array &$calls,
                private array &$vm,
                private array $tasks,
                private bool $shutdownThrows,
                int $pingFailures,
                private ?\Closure $intercept,
            ) {
                $this->pingsLeftToFail = $pingFailures;
                parent::__construct(host: '127.0.0.1', tokenId: 'root@pam!tok', tokenSecret: 'uuid-secret');
            }

            private function rec(string $m, string $p, array $d): ?array
            {
                $this->calls[] = ['method' => $m, 'path' => $p, 'data' => $d];

                return $this->intercept === null ? null : ($this->intercept)($m, $p);
            }

            public function get(string $path, array $params = []): array
            {
                if (($intercepted = $this->rec('GET', $path, $params)) !== null) {
                    return $intercepted;
                }
                if (str_ends_with($path, '/status/current')) {
                    return ['data' => $this->vm['current'] ?? ['status' => $this->vm['status']]];
                }
                if (preg_match('#/tasks/([^/]+)/status$#', $path, $m)) {
                    $this->tasks[$m[1]] ??= [['status' => 'stopped', 'exitstatus' => 'OK']];
                    $queue = &$this->tasks[$m[1]];
                    $answer = count($queue) > 1 ? array_shift($queue) : $queue[0];
                    if (($answer['status'] ?? null) === 'stopped' && ($answer['exitstatus'] ?? null) === 'OK') {
                        $this->vm['status'] = $this->vm['after'][$m[1]] ?? $this->vm['status'];
                    }
                    return ['data' => $answer];
                }
                return ['data' => null];
            }

            public function post(string $path, array $data = []): array
            {
                if (($intercepted = $this->rec('POST', $path, $data)) !== null) {
                    return $intercepted;
                }
                if (str_ends_with($path, '/agent/ping')) {
                    if ($this->pingsLeftToFail-- > 0) {
                        throw new ApiException('QEMU guest agent is not running');
                    }
                    return ['data' => []];
                }
                if (str_ends_with($path, '/status/shutdown')) {
                    if ($this->shutdownThrows) {
                        throw new ApiException('shutdown refused');
                    }
                    return ['data' => ProxmoxNode_F08_UPIDS::SHUTDOWN];
                }
                if (str_ends_with($path, '/status/stop')) {
                    return ['data' => ProxmoxNode_F08_UPIDS::STOP];
                }
                if (str_ends_with($path, '/status/start')) {
                    return ['data' => ProxmoxNode_F08_UPIDS::START];
                }
                return ['data' => null];
            }

            public function delete(string $path, array $params = []): array
            {
                if (($intercepted = $this->rec('DELETE', $path, $params)) !== null) {
                    return $intercepted;
                }
                return ['data' => 'UPID:pve1:0000DEAD:00000001:6540F0A9:qmdestroy:100:root@pam:'];
            }
        };
    }

    /** ProxmoxNode with a virtual clock; shrinks nothing, so the real default bounds are tested. */
    private function node(ProxmoxAccess $client): ProxmoxNode
    {
        return new class($client, $this->sleeps) extends ProxmoxNode {
            private float $now = 5000.0;

            public function __construct(ProxmoxAccess $client, private array &$sleeps)
            {
                parent::__construct($client);
            }

            public function virtualElapsed(): float { return $this->now - 5000.0; }

            protected function monotonicSeconds(): float { return $this->now; }

            protected function sleepSeconds(int $seconds): void
            {
                $this->sleeps[] = $seconds;
                $this->now += $seconds;
            }
        };
    }

    private static function ok(): array
    {
        return ['status' => 'stopped', 'exitstatus' => 'OK'];
    }

    private static function running(): array
    {
        return ['status' => 'running'];
    }

    /** @return string[] "METHOD path" of recorded calls */
    private function trace(): array
    {
        return array_map(fn ($c) => $c['method'] . ' ' . $c['path'], $this->calls);
    }

    private function callsTo(string $suffix, string $method = 'POST'): array
    {
        return array_values(array_filter(
            $this->calls,
            fn ($c) => $c['method'] === $method && str_ends_with($c['path'], $suffix)
        ));
    }

    // ------------------------------------------------------------------ ostype

    /** @return array<string, array{0:string}> */
    public static function ostypeMethods(): array
    {
        return [
            'fixGuestAgent'       => ['fixGuestAgent'],
            'enableGuestAgent'    => ['enableGuestAgent'],
            'configureGuestAgent' => ['configureGuestAgent'],
        ];
    }

    #[Test]
    #[DataProvider('ostypeMethods')]
    public function ostype_is_not_sent_unless_the_caller_passes_one(string $method): void
    {
        $vm = ['status' => 'stopped'];
        $node = $this->node($this->access($vm));

        $node->$method('pve1', 100);

        $configs = $this->callsTo('/config');
        $this->assertCount(1, $configs);
        $this->assertArrayNotHasKey('ostype', $configs[0]['data'], 'existing guest ostype must be preserved');
        $this->assertArrayHasKey('agent', $configs[0]['data']);
    }

    #[Test]
    #[DataProvider('ostypeMethods')]
    public function caller_supplied_ostype_is_sent(string $method): void
    {
        $vm = ['status' => 'stopped'];
        $node = $this->node($this->access($vm));

        $node->$method('pve1', 100, 'win11');

        $this->assertSame('win11', $this->callsTo('/config')[0]['data']['ostype']);
    }

    #[Test]
    #[DataProvider('ostypeMethods')]
    public function unknown_ostype_is_rejected_before_any_request(string $method): void
    {
        $vm = ['status' => 'stopped'];
        $node = $this->node($this->access($vm));

        $this->expectException(\InvalidArgumentException::class);
        try {
            $node->$method('pve1', 100, 'l26,ide0=evil');
        } finally {
            $this->assertSame([], $this->calls);
        }
    }

    #[Test]
    public function enable_guest_agent_success_shape_is_unchanged(): void
    {
        $vm = ['status' => 'stopped'];
        $result = $this->node($this->access($vm))->enableGuestAgent('pve1', 100);

        $this->assertTrue($result['success']);
        $this->assertSame(['agent' => 1], $result['config']);
        $this->assertArrayHasKey('response', $result);
    }

    // ------------------------------------------------------------------ graceful stop

    #[Test]
    public function fix_guest_agent_shuts_down_gracefully_and_never_hard_stops_when_that_works(): void
    {
        $vm = ['status' => 'running', 'after' => [self::UPID_SHUTDOWN => 'stopped']];
        $tasks = [
            self::UPID_SHUTDOWN => [self::ok()],
            self::UPID_START    => [self::ok()],
        ];
        $node = $this->node($this->access($vm, $tasks));

        $result = $node->fixGuestAgent('pve1', 100);

        $this->assertCount(1, $this->callsTo('/status/shutdown'));
        $this->assertSame([], $this->callsTo('/status/stop'), 'hard stop must not be used when shutdown succeeds');
        $this->assertCount(1, $this->callsTo('/status/start'));
        $this->assertGreaterThan(0, $this->callsTo('/status/shutdown')[0]['data']['timeout'], 'shutdown is bounded');
        $this->assertTrue($result['success']);
        $this->assertTrue($result['vm_restarted']);
        $this->assertTrue($result['agent_running']);
        $this->assertSame([], $this->sleeps, 'tasks finished on the first poll: nothing to wait for');
    }

    #[Test]
    public function failed_graceful_shutdown_falls_back_to_hard_stop(): void
    {
        $vm = ['status' => 'running'];
        $tasks = [
            self::UPID_SHUTDOWN => [['status' => 'stopped', 'exitstatus' => 'VM quit/powerdown failed - got timeout']],
            self::UPID_STOP     => [self::ok()],
            self::UPID_START    => [self::ok()],
        ];
        $node = $this->node($this->access($vm, $tasks));

        $result = $node->fixGuestAgent('pve1', 100);

        $order = array_values(array_filter($this->trace(), fn ($t) => str_contains($t, '/status/') && !str_contains($t, 'tasks')
            && str_starts_with($t, 'POST')));
        $this->assertSame([
            'POST nodes/pve1/qemu/100/status/shutdown',
            'POST nodes/pve1/qemu/100/status/stop',
            'POST nodes/pve1/qemu/100/status/start',
        ], $order);
        $this->assertTrue($result['vm_restarted']);
    }

    #[Test]
    public function rejected_shutdown_request_does_not_fall_back_to_hard_stop(): void
    {
        // F-05 (_reports/sast_sca_20261223.md): a refused request is not a guest failure.
        $vm = ['status' => 'running'];
        $tasks = [self::UPID_STOP => [self::ok()], self::UPID_START => [self::ok()]];
        $node = $this->node($this->access($vm, $tasks, shutdownThrows: true));

        try {
            $node->fixGuestAgent('pve1', 100);
            $this->fail('Expected exception');
        } catch (\Exception $e) {
            $this->assertSame('Failed to fix guest agent.', $e->getMessage());
            $this->assertInstanceOf(ApiException::class, $e->getPrevious());
        }

        $this->assertSame([], $this->callsTo('/status/stop'));
        $this->assertSame([], $this->callsTo('/status/start'));
    }

    /** @return array<string, array{0: \Closure(string, string): ?array}> */
    public static function lostObservations(): array
    {
        $taskPoll = '#/tasks/' . preg_quote(ProxmoxNode_F08_UPIDS::SHUTDOWN, '#') . '/status$#';

        return [
            'task poll transport outage' => [static function (string $m, string $p) use ($taskPoll): ?array {
                if ($m === 'GET' && preg_match($taskPoll, $p)) {
                    throw new ConnectionException('Proxmox cURL error (7): Could not connect to server', 7);
                }
                return null;
            }],
            'task poll permission error' => [static function (string $m, string $p) use ($taskPoll): ?array {
                if ($m === 'GET' && preg_match($taskPoll, $p)) {
                    throw new ApiException('Proxmox API HTTP 403 for: /api2/json/nodes/pve1/tasks', 403);
                }
                return null;
            }],
            'status poll outage without a UPID' => [static function (string $m, string $p): ?array {
                if ($m === 'POST' && str_ends_with($p, '/status/shutdown')) {
                    return ['data' => null];
                }
                if ($m === 'GET' && str_ends_with($p, '/status/current') && ProxmoxNode_F08_UPIDS::$statusReads++ > 0) {
                    throw new ConnectionException('Proxmox cURL error (28): Timeout was reached', 28);
                }
                return null;
            }],
        ];
    }

    #[Test]
    #[DataProvider('lostObservations')]
    public function a_polling_outage_after_an_accepted_shutdown_never_hard_stops(\Closure $intercept): void
    {
        ProxmoxNode_F08_UPIDS::$statusReads = 0;
        $vm = ['status' => 'running'];
        $node = $this->node($this->access($vm, intercept: $intercept));

        try {
            $node->fixGuestAgent('pve1', 100);
            $this->fail('Expected exception');
        } catch (\Exception $e) {
            $this->assertSame('Failed to fix guest agent.', $e->getMessage());
            $this->assertStringContainsString('no hard stop', $e->getPrevious()->getMessage());
        }

        $this->assertCount(1, $this->callsTo('/status/shutdown'));
        $this->assertSame([], $this->callsTo('/status/stop'), 'unknown state must not escalate');
        $this->assertSame([], $this->callsTo('/status/start'));
    }

    #[Test]
    public function delete_vm_force_does_not_hard_stop_or_delete_when_the_shutdown_task_cannot_be_observed(): void
    {
        $vm = ['status' => 'running'];
        $intercept = static function (string $m, string $p): ?array {
            if ($m === 'GET' && str_contains($p, '/tasks/')) {
                throw new ConnectionException('Proxmox cURL error (7): Could not connect to server', 7);
            }
            return null;
        };
        $node = $this->node($this->access($vm, intercept: $intercept));

        try {
            $node->deleteVM('pve1', 100, force: true);
            $this->fail('Expected exception');
        } catch (\Exception $e) {
            $this->assertSame('Failed to stop VM 100 within timeout period', $e->getMessage());
        }

        $this->assertSame([], $this->callsTo('/status/stop'));
        $this->assertSame([], $this->callsTo('nodes/pve1/qemu/100', 'DELETE'));
    }

    #[Test]
    public function a_failed_shutdown_whose_state_cannot_be_re_read_never_hard_stops(): void
    {
        $vm = ['status' => 'running'];
        $tasks = [self::UPID_SHUTDOWN => [['status' => 'stopped', 'exitstatus' => 'VM quit/powerdown failed']]];
        $intercept = static function (string $m, string $p): ?array {
            if ($m === 'GET' && str_ends_with($p, '/status/current') && ProxmoxNode_F08_UPIDS::$statusReads++ > 0) {
                throw new ApiException('Proxmox API HTTP 500 for: /api2/json/nodes/pve1/qemu/100/status/current', 500);
            }
            return null;
        };
        ProxmoxNode_F08_UPIDS::$statusReads = 0;
        $node = $this->node($this->access($vm, $tasks, intercept: $intercept));

        try {
            $node->fixGuestAgent('pve1', 100);
            $this->fail('Expected exception');
        } catch (\Exception) {
            $this->addToAssertionCount(1);
        }

        $this->assertSame([], $this->callsTo('/status/stop'));
    }

    #[Test]
    public function a_failed_shutdown_with_an_unrecognised_state_never_hard_stops(): void
    {
        $vm = ['status' => 'running'];
        $tasks = [self::UPID_SHUTDOWN => [['status' => 'stopped', 'exitstatus' => 'VM quit/powerdown failed']]];
        $intercept = static function (string $m, string $p): ?array {
            if ($m === 'GET' && str_ends_with($p, '/status/current') && ProxmoxNode_F08_UPIDS::$statusReads++ > 0) {
                return ['data' => ['name' => 'vm']];
            }
            return null;
        };
        ProxmoxNode_F08_UPIDS::$statusReads = 0;
        $node = $this->node($this->access($vm, $tasks, intercept: $intercept));

        try {
            $node->fixGuestAgent('pve1', 100);
            $this->fail('Expected exception');
        } catch (\Exception) {
            $this->addToAssertionCount(1);
        }

        $this->assertSame([], $this->callsTo('/status/stop'));
    }

    #[Test]
    public function a_failed_shutdown_task_whose_guest_is_already_stopped_is_treated_as_graceful(): void
    {
        $vm = ['status' => 'running'];
        $tasks = [
            self::UPID_SHUTDOWN => [['status' => 'stopped', 'exitstatus' => 'unexpected status']],
            self::UPID_START    => [self::ok()],
        ];
        $intercept = static function (string $m, string $p): ?array {
            if ($m === 'GET' && str_ends_with($p, '/status/current') && ProxmoxNode_F08_UPIDS::$statusReads++ > 0) {
                return ['data' => ['status' => 'stopped']];
            }
            return null;
        };
        ProxmoxNode_F08_UPIDS::$statusReads = 0;
        $node = $this->node($this->access($vm, $tasks, intercept: $intercept));

        $result = $node->fixGuestAgent('pve1', 100);

        $this->assertTrue($result['vm_restarted']);
        $this->assertSame([], $this->callsTo('/status/stop'));
        $this->assertCount(1, $this->callsTo('/status/start'));
    }

    #[Test]
    public function the_hard_stop_fallback_can_be_disabled(): void
    {
        $vm = ['status' => 'running'];
        $tasks = [self::UPID_SHUTDOWN => [['status' => 'stopped', 'exitstatus' => 'VM quit/powerdown failed']]];
        $node = $this->node($this->access($vm, $tasks));
        (new \ReflectionProperty(ProxmoxNode::class, 'guestHardStopFallback'))->setValue($node, false);

        try {
            $node->fixGuestAgent('pve1', 100);
            $this->fail('Expected exception');
        } catch (\Exception $e) {
            $this->assertStringContainsString('hard-stop fallback is disabled', $e->getPrevious()->getMessage());
        }

        $this->assertSame([], $this->callsTo('/status/stop'));
    }

    #[Test]
    public function hung_shutdown_is_bounded_then_falls_back_without_real_sleeping(): void
    {
        $vm = ['status' => 'running'];
        $tasks = [
            self::UPID_SHUTDOWN => [['status' => 'running']], // never finishes
            self::UPID_STOP     => [self::ok()],
            self::UPID_START    => [self::ok()],
        ];
        $node = $this->node($this->access($vm, $tasks));

        $realStart = microtime(true);
        $node->fixGuestAgent('pve1', 100);
        $realElapsed = microtime(true) - $realStart;

        $this->assertCount(1, $this->callsTo('/status/stop'), 'timed-out shutdown falls back to stop');
        $this->assertLessThan(1.0, $realElapsed, 'tests must not really sleep');
        $this->assertNotEmpty($this->sleeps);
        // shutdown timeout (60) + 10 s slack; the virtual clock never runs past the bound
        $this->assertLessThanOrEqual(70 + 2, $node->virtualElapsed());
        $this->assertLessThanOrEqual(2, max($this->sleeps));
    }

    #[Test]
    public function hard_stop_that_never_finishes_throws_instead_of_waiting_forever(): void
    {
        $vm = ['status' => 'running'];
        $tasks = [
            self::UPID_SHUTDOWN => [['status' => 'running']],
            self::UPID_STOP     => [['status' => 'running']],
        ];
        $node = $this->node($this->access($vm, $tasks));

        try {
            $node->configureGuestAgent('pve1', 100);
            $this->fail('Expected exception');
        } catch (\Exception $e) {
            $this->assertSame('Failed to configure guest agent.', $e->getMessage());
            $this->assertInstanceOf(\Cycoslave\Proxmox\Exceptions\TaskTimeoutException::class, $e->getPrevious());
        }
        $this->assertLessThanOrEqual(70 + 60 + 4, $node->virtualElapsed());
        $this->assertSame([], $this->callsTo('/status/start'), 'no start after a failed stop');
    }

    // ------------------------------------------------------------------ configureGuestAgent

    #[Test]
    public function configure_guest_agent_does_not_stop_a_guest_that_is_not_running(): void
    {
        $vm = ['status' => 'stopped'];
        $tasks = [self::UPID_START => [self::ok()]];
        $node = $this->node($this->access($vm, $tasks));

        $result = $node->configureGuestAgent('pve1', 100);

        $this->assertSame([], $this->callsTo('/status/stop'));
        $this->assertSame([], $this->callsTo('/status/shutdown'));
        $this->assertCount(1, $this->callsTo('/status/start'));
        $this->assertTrue($result['success']);
        $this->assertSame(['success', 'config_result', 'start_result', 'agent_status'], array_keys($result));
    }

    #[Test]
    public function configure_guest_agent_polls_the_agent_with_a_bound_instead_of_sleeping_20_seconds(): void
    {
        $vm = ['status' => 'stopped'];
        $tasks = [self::UPID_START => [self::ok()]];
        $node = $this->node($this->access($vm, $tasks, pingFailures: 3));

        $result = $node->configureGuestAgent('pve1', 100);

        $this->assertTrue($result['success']);
        $this->assertSame([2, 2, 2], $this->sleeps);
    }

    #[Test]
    public function configure_guest_agent_gives_up_after_the_agent_timeout(): void
    {
        $vm = ['status' => 'stopped'];
        $tasks = [self::UPID_START => [self::ok()]];
        $node = $this->node($this->access($vm, $tasks, pingFailures: PHP_INT_MAX));

        try {
            $node->configureGuestAgent('pve1', 100);
            $this->fail('Expected exception');
        } catch (\Exception $e) {
            $this->assertSame('Failed to configure guest agent.', $e->getMessage());
        }
        $this->assertSame(30.0, $node->virtualElapsed());
    }

    #[Test]
    public function fix_guest_agent_reports_agent_not_running_after_bounded_wait(): void
    {
        $vm = ['status' => 'running'];
        $tasks = [
            self::UPID_SHUTDOWN => [self::ok()],
            self::UPID_START    => [self::ok()],
        ];
        $node = $this->node($this->access($vm, $tasks, pingFailures: PHP_INT_MAX));

        $result = $node->fixGuestAgent('pve1', 100);

        $this->assertTrue($result['success']);
        $this->assertFalse($result['agent_running']);
        $this->assertNotEmpty($result['next_steps']);
        $this->assertLessThanOrEqual(35, $node->virtualElapsed());
    }

    #[Test]
    public function fix_guest_agent_on_a_stopped_guest_neither_stops_nor_starts_it(): void
    {
        $vm = ['status' => 'stopped'];
        $node = $this->node($this->access($vm));

        $result = $node->fixGuestAgent('pve1', 100);

        $this->assertSame([], $this->callsTo('/status/stop'));
        $this->assertSame([], $this->callsTo('/status/shutdown'));
        $this->assertSame([], $this->callsTo('/status/start'));
        $this->assertFalse($result['vm_restarted']);
        $this->assertSame([], $this->sleeps);
    }

    // ------------------------------------------------------------------ deleteVM

    #[Test]
    public function delete_vm_force_uses_graceful_shutdown_then_deletes(): void
    {
        $vm = ['status' => 'running', 'after' => [self::UPID_SHUTDOWN => 'stopped']];
        $tasks = [self::UPID_SHUTDOWN => [['status' => 'running'], self::ok()]];
        $node = $this->node($this->access($vm, $tasks));

        $result = $node->deleteVM('pve1', 100, force: true, purge: true);

        $this->assertTrue($result['success']);
        $this->assertSame([], $this->callsTo('/status/stop'), 'no hard stop when graceful shutdown works');
        $this->assertCount(1, $this->callsTo('/status/shutdown'));
        $this->assertCount(1, $this->callsTo('nodes/pve1/qemu/100', 'DELETE'));
        $this->assertSame([2], $this->sleeps, 'one bounded task poll interval, not a fixed sleep loop');
    }

    #[Test]
    public function delete_vm_force_falls_back_to_hard_stop(): void
    {
        $vm = ['status' => 'running', 'after' => [self::UPID_STOP => 'stopped']];
        $tasks = [
            self::UPID_SHUTDOWN => [['status' => 'stopped', 'exitstatus' => 'timeout']],
            self::UPID_STOP     => [self::ok()],
        ];
        $node = $this->node($this->access($vm, $tasks));

        $result = $node->deleteVM('pve1', 100, force: true);

        $this->assertTrue($result['success']);
        $this->assertCount(1, $this->callsTo('/status/stop'));
    }

    #[Test]
    public function delete_vm_gives_up_with_the_original_message_when_the_guest_never_stops(): void
    {
        $vm = ['status' => 'running']; // tasks "succeed" but the guest stays running
        $tasks = [self::UPID_SHUTDOWN => [self::ok()]];
        $node = $this->node($this->access($vm, $tasks));

        $realStart = microtime(true);
        try {
            $node->deleteVM('pve1', 100, force: true);
            $this->fail('Expected exception');
        } catch (\Exception $e) {
            $this->assertSame('Failed to stop VM 100 within timeout period', $e->getMessage());
        }
        $this->assertLessThan(1.0, microtime(true) - $realStart);
        $this->assertSame(60.0, $node->virtualElapsed(), 'bounded by guestTaskTimeout');
        $this->assertSame([], $this->callsTo('nodes/pve1/qemu/100', 'DELETE'), 'nothing deleted');
    }

    #[Test]
    public function delete_vm_without_force_still_refuses_a_running_guest(): void
    {
        $vm = ['status' => 'running'];
        $node = $this->node($this->access($vm));

        try {
            $node->deleteVM('pve1', 100);
            $this->fail('Expected exception');
        } catch (\Exception $e) {
            $this->assertSame('Cannot delete running VM. Either stop the VM first or use force option.', $e->getMessage());
        }
        $this->assertSame([], $this->callsTo('/status/shutdown'));
        $this->assertSame([], $this->callsTo('/status/stop'));
    }

    #[Test]
    public function delete_vm_tolerates_a_status_payload_without_status_key(): void
    {
        $vm = ['status' => 'stopped', 'current' => ['name' => 'x']]; // no 'status' key
        $node = $this->node($this->access($vm));

        $result = $node->deleteVM('pve1', 100);

        $this->assertTrue($result['success']);
        $this->assertSame([], $this->sleeps);
    }

    #[Test]
    public function delete_vm_on_a_stopped_guest_deletes_immediately(): void
    {
        $vm = ['status' => 'stopped'];
        $node = $this->node($this->access($vm));

        $result = $node->deleteVM('pve1', 100, purge: true);

        $this->assertTrue($result['success']);
        $this->assertSame([], $this->callsTo('/status/shutdown'));
        $this->assertSame([], $this->callsTo('/status/stop'));
        $this->assertSame([], $this->sleeps);
    }
}

/** Constant holder for the anonymous ProxmoxAccess stub (anonymous classes cannot see test consts). */
final class ProxmoxNode_F08_UPIDS
{
    public const SHUTDOWN = 'UPID:pve1:00001A2B:0003C4D5:6540F0A1:qmshutdown:100:root@pam:';
    public const STOP     = 'UPID:pve1:00001A2C:0003C4D6:6540F0A2:qmstop:100:root@pam:';
    public const START    = 'UPID:pve1:00001A2D:0003C4D7:6540F0A3:qmstart:100:root@pam:';

    /** Counts status/current reads in F-05 intercepts (the first read is the pre-stop check). */
    public static int $statusReads = 0;
}
