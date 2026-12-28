<?php

namespace Cycoslave\Proxmox\Traits;

use Cycoslave\Proxmox\Exceptions\ApiException;
use Cycoslave\Proxmox\Exceptions\AuthenticationException;
use Cycoslave\Proxmox\Exceptions\ProxmoxException;
use Cycoslave\Proxmox\Support\LogRedactor;
use Cycoslave\Proxmox\Support\SafeLog;

/**
 * Authenticator trait — ticket and API token auth for Proxmox.
 *
 * Auth strategy priority:
 *   1. API token  — if both tokenId and tokenSecret are set
 *   2. Ticket     — username + password, auto-refreshed on expiry
 */
trait Authenticator
{
    // SAST-008 (CWE-613): the ticket lifetime the server actually issues,
    // less a safety margin so we proactively re-auth slightly before Proxmox
    // would reject the ticket outright.
    private const TICKET_TTL_SECONDS        = 7200;
    private const TICKET_TTL_SAFETY_MARGIN  = 60;

    // TODO: These are per-process/per-worker. Under PHP-FPM or Octane,
    //       each worker authenticates independently, causing redundant
    //       POST /access/ticket calls under load.
    //       Future improvement: back this with a shared cache (Redis)
    //       keyed on connection name, with TTL = ticketExpiry.
    //
    // SAST-008 (CWE-613) mitigation: a locally-tracked TTL cannot detect a
    // ticket that the server invalidated early (password change, realm
    // sync, PVE restart, etc). ProxmoxAccess::request() now catches a 401
    // response, calls invalidateTicket() below, and retries once with a
    // freshly issued ticket — so a stale/revoked ticket self-heals on the
    // next call instead of wedging every subsequent request until the
    // local TTL happens to expire.
    //
    // F-01 (CWE-200): the live ticket and CSRF token are wrapped in
    // SensitiveParameterValue, like the configured credentials, so that
    // var_export(), (array) casts and json_encode() of an authenticated
    // client never contain them. They are unwrapped only to build headers.
    private ?\SensitiveParameterValue $ticket = null;
    private ?\SensitiveParameterValue $csrf   = null;
    private ?int $ticketExpiry                = null;

    // LPX-QA2-007: the using class stores credentials as SensitiveParameterValue
    // and exposes them only through these accessors ('' when unset).
    abstract private function passwordValue(): string;
    abstract private function tokenIdValue(): string;
    abstract private function tokenSecretValue(): string;

    protected function usingTokenAuth(): bool
    {
        return $this->tokenIdValue() !== '' && $this->tokenSecretValue() !== '';
    }

    /**
     * LPX-QA2-002 (CWE-636): exactly one of token id / token secret set is a
     * misconfiguration. It must not silently fall back to password (ticket)
     * login, which would run the integration as the password user (default
     * root@pam) instead of the intended least-privilege token.
     *
     * @throws AuthenticationException
     */
    protected function assertTokenConfigComplete(): void
    {
        if (($this->tokenIdValue() === '') !== ($this->tokenSecretValue() === '')) {
            throw new AuthenticationException(
                'Proxmox API token auth is half-configured: set both PROXMOX_TOKEN_ID and '
                . 'PROXMOX_TOKEN_SECRET, or neither. Refusing to fall back to password login.'
            );
        }
    }

    /**
     * Build auth headers for the current request.
     * API token takes precedence over ticket auth.
     *
     * @return string[]
     * @throws AuthenticationException
     */
    protected function authHeaders(): array
    {
        $this->assertTokenConfigComplete();

        if ($this->usingTokenAuth()) {
            $tokenId     = $this->tokenIdValue();
            $tokenSecret = $this->tokenSecretValue();

            // F-05 (CWE-113): CR/LF/NUL in a header value would let a caller
            // smuggle extra headers / a second request onto the wire.
            $this->assertSafeHeaderValue($tokenId, 'API token id');
            $this->assertSafeHeaderValue($tokenSecret, 'API token secret');

            return [
                "Authorization: PVEAPIToken={$tokenId}={$tokenSecret}",
            ];
        }

        if ($this->ticket === null || time() >= ($this->ticketExpiry ?? 0)) {
            $this->loginWithTicket();
        }

        $ticket = $this->ticket === null ? '' : (string) $this->ticket->getValue();
        $csrf   = $this->csrf === null ? '' : (string) $this->csrf->getValue();

        $this->assertSafeHeaderValue($ticket, 'ticket');
        $this->assertSafeHeaderValue($csrf, 'CSRF token');

        return [
            'Cookie: PVEAuthCookie=' . $ticket,
            'CSRFPreventionToken: '  . $csrf,
        ];
    }

    /**
     * F-05 (CWE-113): reject CR, LF and NUL bytes in a value destined for an
     * HTTP header. The message names the field only, never the value.
     *
     * @throws ProxmoxException
     */
    private function assertSafeHeaderValue(#[\SensitiveParameter] string $value, string $what): void
    {
        if (preg_match('/[\r\n\x00]/', $value) === 1) {
            throw new ProxmoxException(
                "Proxmox {$what} contains a forbidden control character (CR, LF or NUL)."
            );
        }
    }

    /**
     * Perform ticket auth (POST /access/ticket).
     * Calls sendRequest() with empty headers — bypasses authHeaders()
     * to prevent infinite recursion.
     *
     * @throws AuthenticationException
     */
    protected function loginWithTicket(): void
    {
        $password = $this->passwordValue();

        if ($password === '') {
            throw new AuthenticationException(
                'Proxmox ticket auth requires a password; none is configured. ' .
                'Set PROXMOX_PASSWORD or use API token auth instead.'
            );
        }

        $url  = $this->baseUrl() . '/access/ticket';
        $data = [
            'username' => $this->loginUserId(),
            'password' => $password,
        ];

        try {
            $response = $this->sendRequest('POST', $url, $data, []);
        } catch (\Throwable $e) {
            // SAST-006 (CWE-209): $e->getMessage() may embed curl diagnostics
            // (resolved IPs, hostnames, local paths); the caller-facing
            // exception message stays generic.
            // LPX-006 (CWE-532): the log entry carries a stable endpoint id
            // and a categorised error, never the host or raw message.
            // F-09: SafeLog is a no-op when no Log facade root is bound, so
            // standalone use still surfaces the AuthenticationException below.
            SafeLog::warning('Proxmox ticket authentication request failed.', [
                'endpoint' => LogRedactor::endpointId((string) $this->host, (int) $this->port),
                ...LogRedactor::exceptionContext($e),
            ]);

            // LPX-QA1-001: a 401/403 from /access/ticket means the API was
            // reached and refused the credentials; report that instead of a
            // reachability failure.
            if ($e instanceof ApiException && in_array($e->getCode(), [401, 403], true)) {
                throw new AuthenticationException(
                    'Proxmox ticket authentication failed: the Proxmox API rejected the credentials '
                    . '(check PROXMOX_USER, PROXMOX_REALM and PROXMOX_PASSWORD).',
                    previous: $e,
                );
            }

            throw new AuthenticationException(
                'Proxmox ticket authentication failed: unable to reach the Proxmox API.',
                previous: $e,
            );
        }

        if (empty($response['data']['ticket']) || ! is_string($response['data']['ticket'])) {
            throw new AuthenticationException(
                'Proxmox ticket authentication failed: no ticket in response.'
            );
        }

        // F-05: the CSRF token is mandatory for ticket auth; guard the read
        // instead of raising an "Undefined array key" warning.
        if (empty($response['data']['CSRFPreventionToken']) || ! is_string($response['data']['CSRFPreventionToken'])) {
            throw new AuthenticationException(
                'Proxmox ticket authentication failed: no CSRF prevention token in response.'
            );
        }

        // Validate before caching so a hostile value is never stored.
        $this->assertSafeHeaderValue($response['data']['ticket'], 'ticket');
        $this->assertSafeHeaderValue($response['data']['CSRFPreventionToken'], 'CSRF token');

        $this->ticket       = new \SensitiveParameterValue($response['data']['ticket']);
        $this->csrf         = new \SensitiveParameterValue($response['data']['CSRFPreventionToken']);
        $this->ticketExpiry = time() + self::TICKET_TTL_SECONDS - self::TICKET_TTL_SAFETY_MARGIN;
    }

    /**
     * The PVE userid (`<name>@<realm>`) sent to POST /access/ticket.
     *
     * LPX-QA1-001: the config docs once showed PROXMOX_USER=root@pam next to
     * PROXMOX_REALM=pam, which produced the userid "root@pam@pam" and a login
     * that could never succeed. A username that already ends in "@<realm>"
     * is used as is. Any other '@' is left alone: names in the pve realm may
     * themselves contain '@' (e.g. "jane@example.com@pve").
     *
     * LPX-QA2-009: a username whose suffix names a *different* realm used to
     * be sent as e.g. "root@pve@pam", and the failed login then blamed the
     * password. These cases now fail before anything is sent, with a message
     * that names the realm mismatch:
     *   - the suffix is the configured realm in another letter case
     *     ("root@PAM" with realm "pam");
     *   - the suffix is a built-in realm ("pam" or "pve") other than the
     *     configured one ("root@pve" with realm "pam"). Neither built-in
     *     realm is a plausible tail of a legitimate name containing '@'.
     * An empty realm is only accepted when the username already carries one.
     *
     * @throws AuthenticationException
     */
    protected function loginUserId(): string
    {
        $username = $this->username;
        $realm    = $this->realm;

        if ($username === '') {
            throw new AuthenticationException('Proxmox ticket auth requires a username (PROXMOX_USER is empty).');
        }

        $at   = strrpos($username, '@');
        $tail = $at === false ? null : substr($username, $at + 1);

        if ($realm === '') {
            if ($tail === null || $tail === '' || $at === 0) {
                throw new AuthenticationException(
                    'Proxmox ticket auth requires a realm: set PROXMOX_REALM, or give PROXMOX_USER as "<name>@<realm>".'
                );
            }

            return $username;
        }

        if ($tail === $realm && $at > 0) {
            return $username;
        }

        if ($tail !== null && $tail !== '' && $at > 0 && (
            strcasecmp($tail, $realm) === 0
            || in_array(strtolower($tail), ['pam', 'pve'], true)
        )) {
            throw new AuthenticationException(sprintf(
                'Proxmox ticket auth: PROXMOX_USER ends in realm "@%s" but PROXMOX_REALM is "%s". '
                . 'Give the bare user name, or make both realms match exactly.',
                $tail,
                $realm,
            ));
        }

        return $username . '@' . $realm;
    }

    /**
     * Discard the cached ticket/CSRF pair so the next authHeaders() call
     * re-authenticates from scratch.
     *
     * SAST-008 (CWE-613): called by ProxmoxAccess::request() when a request
     * comes back 401 despite a locally-unexpired ticket (e.g. the server
     * revoked it early), so the caller's single retry gets a fresh ticket
     * instead of repeating the same stale one.
     */
    protected function invalidateTicket(): void
    {
        $this->ticket       = null;
        $this->csrf         = null;
        $this->ticketExpiry = null;
    }

    /**
     * Returns redacted ticket state for __debugInfo().
     * Prevents live credentials from leaking into debug output.
     *
     * @return array<string, mixed>
     */
    public function redactedAuthState(): array
    {
        return [
            'ticket'       => $this->ticket       !== null ? '[REDACTED]' : null,
            'csrf'         => $this->csrf          !== null ? '[REDACTED]' : null,
            'ticketExpiry' => $this->ticketExpiry,
        ];
    }
}