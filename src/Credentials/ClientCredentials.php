<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Credentials;

use Clavia\AuthZen\Exception\InvalidValue;
use Clavia\AuthZen\Exception\TokenUnavailable;
use Clavia\AuthZen\Internal\Json;
use Clavia\AuthZen\Internal\MalformedJson;
use Clavia\AuthZen\Internal\SystemClock;
use Clavia\AuthZen\Internal\Transport;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Clock\ClockInterface;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\SimpleCache\CacheInterface;

use function base64_encode;
use function hash;
use function implode;
use function is_array;
use function is_int;
use function is_string;
use function parse_url;
use function preg_match;
use function sprintf;
use function strcasecmp;
use function strtolower;
use function substr;
use function urlencode;

/**
 * An access token for the decision point, obtained with the client credentials grant (RFC 6749 §4.4)
 * and kept until shortly before it expires: in this object, and in the PSR-16 cache when one is given,
 * so that the PHP processes of an API share one token instead of asking for one each.
 *
 * For Clavia, the audience is the Authorization API, `https://management.{domain}/access`, and the
 * scope `evaluate:access` (and `search:access` to search). Another authorization server may want a
 * resource indicator (RFC 8707) instead, or nothing beyond the scope.
 *
 * The cache holds the token itself, a secret: give a cache only this API's processes can read. A token
 * the decision point refuses (`401`) is forgotten, here and in the cache, and the next call obtains
 * another.
 */
final class ClientCredentials implements Credentials
{
    /** PSR-16 promises keys of up to 64 characters: this prefix and 40 digits of a digest. */
    private const string CACHE_PREFIX = 'authzen_token_';

    /** How long a token whose lifetime the server did not state (RFC 6749 §5.1) is kept. */
    private const int UNSTATED_LIFETIME = 60;

    private readonly string $tokenEndpoint;

    private readonly Transport $transport;

    private readonly ClockInterface $clock;

    private ?string $authorization = null;

    private int $expiresAt = 0;

    /**
     * @param string           $tokenEndpoint `https://auth.example.com/oauth2/token`
     * @param string|null      $audience      the `audience` parameter, as Clavia and Auth0 take it
     * @param string|null      $resource      a resource indicator (RFC 8707 §2)
     * @param string|null      $scope         space-separated (RFC 6749 §3.3); null for the server's default
     * @param int<0, max>      $leeway        seconds before its expiry a token is no longer used
     *
     * @throws InvalidValue for a token endpoint that is not an HTTPS URL, or an empty client identifier
     */
    public function __construct(
        string $tokenEndpoint,
        private readonly string $clientId,
        #[\SensitiveParameter] private readonly string $clientSecret,
        ClientInterface $client,
        RequestFactoryInterface $requests,
        StreamFactoryInterface $streams,
        private readonly ?CacheInterface $cache = null,
        private readonly ?string $audience = null,
        private readonly ?string $resource = null,
        private readonly ?string $scope = null,
        private readonly ClientAuthentication $authentication = ClientAuthentication::SecretBasic,
        private readonly int $leeway = 30,
        ?ClockInterface $clock = null,
    ) {
        $parts = parse_url($tokenEndpoint);
        if ($parts === false || strtolower($parts['scheme'] ?? '') !== 'https' || ($parts['host'] ?? '') === '') {
            throw new InvalidValue('The token endpoint must be an HTTPS URL (RFC 6749 §3.2).');
        }
        if ($clientId === '') {
            throw new InvalidValue('A client identifier must not be empty.');
        }
        $this->tokenEndpoint = $tokenEndpoint;
        $this->transport = new Transport($client, $requests, $streams);
        $this->clock = $clock ?? new SystemClock();
    }

    #[\Override]
    public function authorization(): string
    {
        if ($this->authorization !== null && $this->now() < $this->expiresAt) {
            return $this->authorization;
        }
        $cached = self::cachedToken($this->cache?->get($this->cacheKey()));
        if ($cached !== null && $this->now() < $cached['expires_at']) {
            return $this->keep($cached['authorization'], $cached['expires_at']);
        }

        return $this->obtain();
    }

    #[\Override]
    public function renew(): bool
    {
        $this->authorization = null;
        $this->expiresAt = 0;
        $this->cache?->delete($this->cacheKey());

        return true;
    }

    /** @throws TokenUnavailable */
    private function obtain(): string
    {
        $parameters = ['grant_type' => 'client_credentials'];
        $optional = ['scope' => $this->scope, 'audience' => $this->audience, 'resource' => $this->resource];
        foreach ($optional as $name => $value) {
            if ($value !== null) {
                $parameters[$name] = $value;
            }
        }
        $headers = [];
        if ($this->authentication === ClientAuthentication::SecretBasic) {
            // RFC 6749 §2.3.1: each form-encoded (Appendix B) before they are joined.
            $credentials = urlencode($this->clientId) . ':' . urlencode($this->clientSecret);
            $headers['Authorization'] = 'Basic ' . base64_encode($credentials);
        } else {
            $parameters['client_id'] = $this->clientId;
            $parameters['client_secret'] = $this->clientSecret;
        }

        try {
            $response = $this->transport->postForm($this->tokenEndpoint, $parameters, $headers);
            $body = Transport::body($response);
            if ($response->getStatusCode() !== StatusCodeInterface::STATUS_OK) {
                throw new TokenUnavailable(sprintf(
                    'The token endpoint refused the client with %d%s.',
                    $response->getStatusCode(),
                    self::errorCode($body),
                ));
            }
            $token = Json::decodeObject($body, 'The token response');
            $accessToken = Json::string($token, 'access_token', 'The token response');
            $tokenType = Json::string($token, 'token_type', 'The token response');
            $expiresIn = Json::optionalCount($token, 'expires_in', 'The token response');
        } catch (ClientExceptionInterface $e) {
            throw new TokenUnavailable('The token endpoint cannot be reached.', 0, $e);
        } catch (MalformedJson $e) {
            throw new TokenUnavailable($e->getMessage(), 0, $e);
        }
        // Only a bearer token (RFC 6750) can be sent as it is: a DPoP-bound one needs a proof per request.
        if (strcasecmp($tokenType, 'Bearer') !== 0) {
            throw new TokenUnavailable('The token endpoint issued a token that is not a bearer token.');
        }
        if (preg_match('/^[A-Za-z0-9\-._~+\/]+=*$/D', $accessToken) !== 1) {
            throw new TokenUnavailable('The token endpoint issued an access token a header cannot carry.');
        }

        $authorization = 'Bearer ' . $accessToken;
        $lifetime = $expiresIn === null ? self::UNSTATED_LIFETIME : $expiresIn - $this->leeway;
        $expiresAt = $this->now() + $lifetime;
        if ($lifetime > 0) {
            $this->cache?->set(
                $this->cacheKey(),
                ['authorization' => $authorization, 'expires_at' => $expiresAt],
                $lifetime,
            );
        }

        return $this->keep($authorization, $expiresAt);
    }

    /**
     * A token as `obtain()` caches it, or null for anything else the cache holds.
     *
     * @return array{authorization: string, expires_at: int}|null
     */
    private static function cachedToken(mixed $cached): ?array
    {
        if (
            !is_array($cached)
            || !isset($cached['authorization'], $cached['expires_at'])
            || !is_string($cached['authorization'])
            || !is_int($cached['expires_at'])
        ) {
            return null;
        }

        return ['authorization' => $cached['authorization'], 'expires_at' => $cached['expires_at']];
    }

    private function keep(string $authorization, int $expiresAt): string
    {
        $this->authorization = $authorization;
        $this->expiresAt = $expiresAt;

        return $authorization;
    }

    /** The RFC 6749 §5.2 error code, when the body carries a well-formed one, for the message. */
    private static function errorCode(string $body): string
    {
        try {
            $what = 'The error response';
            $error = Json::optionalString(Json::decodeObject($body, $what), 'error', $what);
        } catch (MalformedJson) {
            return '';
        }

        return $error !== null && preg_match('/^[\x20\x21\x23-\x5b\x5d-\x7e]{1,64}$/D', $error) === 1
            ? sprintf(' (%s)', $error)
            : '';
    }

    private function now(): int
    {
        return $this->clock->now()->getTimestamp();
    }

    private function cacheKey(): string
    {
        $identity = implode("\n", [
            $this->tokenEndpoint,
            $this->clientId,
            $this->audience ?? '',
            $this->resource ?? '',
            $this->scope ?? '',
        ]);

        return self::CACHE_PREFIX . substr(hash('sha256', $identity), 0, 40);
    }
}
