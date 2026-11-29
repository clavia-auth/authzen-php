<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Middleware;

use ArrayAccess;
use Clavia\AuthZen\Subject;
use Psr\Http\Message\ServerRequestInterface;

use function get_object_vars;
use function is_array;
use function is_object;
use function is_string;

/**
 * The subject of a request authenticated with an OAuth 2.0 access token, which the API's own
 * authentication validated and left in a request attribute: the person (`user`, the token's `sub`), or,
 * for a token issued to an application acting for itself, the application (`client`, its `client_id`).
 *
 * A token is an application's own when it has no `sub` (Clavia's machine tokens have none), or when
 * its `sub` is its `client_id`, as RFC 9068 §2.2 has a client credentials token say. The types are
 * Clavia's, `user` and `client`; another decision point may name them otherwise.
 *
 * This class reads claims; it does not validate a token. Put it after the middleware that does.
 */
final readonly class TokenSubject implements SubjectResolver
{
    private function __construct(
        private ?string $claimsAttribute,
        private ?string $subAttribute,
        private ?string $clientIdAttribute,
        private string $userType,
        private string $clientType,
    ) {
    }

    /**
     * The claims of a validated token, as one request attribute: an array, an object (`stdClass`, as
     * `firebase/php-jwt` decodes them), or an `ArrayAccess`.
     */
    public static function fromClaims(
        string $attribute = 'token_claims',
        string $userType = 'user',
        string $clientType = 'client',
    ): self {
        return new self($attribute, null, null, $userType, $clientType);
    }

    /**
     * The subject and the client identifier as two request attributes, as `league/oauth2-server`'s
     * resource server leaves them (`oauth_user_id`, empty for a machine, and `oauth_client_id`).
     */
    public static function fromAttributes(
        string $subAttribute = 'oauth_user_id',
        string $clientIdAttribute = 'oauth_client_id',
        string $userType = 'user',
        string $clientType = 'client',
    ): self {
        return new self(null, $subAttribute, $clientIdAttribute, $userType, $clientType);
    }

    #[\Override]
    public function subject(ServerRequestInterface $request): Subject
    {
        if ($this->claimsAttribute !== null) {
            $sub = self::claim($request->getAttribute($this->claimsAttribute), 'sub');
            $clientId = self::claim($request->getAttribute($this->claimsAttribute), 'client_id');
        } else {
            $sub = self::text($request->getAttribute((string) $this->subAttribute));
            $clientId = self::text($request->getAttribute((string) $this->clientIdAttribute));
        }

        if ($sub !== null && $sub !== $clientId) {
            return Subject::of($this->userType, $sub);
        }
        if ($clientId !== null) {
            return Subject::of($this->clientType, $clientId);
        }

        throw new Unresolvable('The request carries no authenticated subject.');
    }

    private static function claim(mixed $claims, string $name): ?string
    {
        if (is_array($claims)) {
            return self::text($claims[$name] ?? null);
        }
        if ($claims instanceof ArrayAccess) {
            return self::text($claims->offsetExists($name) ? $claims->offsetGet($name) : null);
        }
        if (is_object($claims)) {
            return self::text(get_object_vars($claims)[$name] ?? null);
        }

        return null;
    }

    private static function text(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }
}
