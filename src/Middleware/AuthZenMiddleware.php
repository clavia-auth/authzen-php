<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Middleware;

use Clavia\AuthZen\Action;
use Clavia\AuthZen\AuthZenClient;
use Clavia\AuthZen\Decision;
use Clavia\AuthZen\Evaluation;
use Clavia\AuthZen\Exception\AuthZenException;
use Clavia\AuthZen\Exception\InvalidValue;
use Clavia\AuthZen\Exception\RequestRejected;
use Clavia\AuthZen\Resource;
use Clavia\AuthZen\Subject;
use Closure;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

use function bin2hex;
use function chr;
use function ord;
use function preg_match;
use function random_bytes;
use function str_split;
use function strlen;
use function vsprintf;

/**
 * A policy enforcement point (AuthZEN 1.0 §1): before the handler runs, the decision point is asked
 * whether the request's subject may take its action on its resource, and only `true` lets it through.
 *
 * - `{"decision": true}`: the handler runs, the decision in the request attribute `Decision::class`
 *   (its context may carry obligations the handler should honour).
 * - `{"decision": false}`: `403`, the handler never runs.
 * - No question can be asked (a resolver throws `Unresolvable`): `403`, the decision point not called.
 * - No decision (the decision point unreachable, too slow for the PSR-18 client's timeout, failing,
 *   refusing the request, answering nonsense): `503`. Never a pass-through.
 *
 * The incoming `X-Request-ID` is sent on to the decision point (§10.1.3), or a fresh one when the
 * request has none, so that both logs can be matched. Failures are logged by kind and status; no token,
 * no body of the request, and no context is.
 */
final readonly class AuthZenMiddleware implements MiddlewareInterface
{
    /** The longest incoming `X-Request-ID` passed on; a longer one is replaced. */
    private const int REQUEST_ID_LENGTH = 200;

    private SubjectResolver $subject;

    private ActionResolver $action;

    private ResourceResolver $resource;

    private ?ContextResolver $context;

    /**
     * @param SubjectResolver|(Closure(ServerRequestInterface): Subject)                     $subject
     * @param ActionResolver|Action|(Closure(ServerRequestInterface): Action)                $action
     * @param ResourceResolver|(Closure(ServerRequestInterface): Resource)                   $resource
     * @param ContextResolver|(Closure(ServerRequestInterface): array<string, mixed>)|null   $context
     */
    public function __construct(
        private AuthZenClient $client,
        private Responder $responder,
        SubjectResolver|Closure $subject,
        ActionResolver|Action|Closure $action,
        ResourceResolver|Closure $resource,
        ContextResolver|Closure|null $context = null,
        private LoggerInterface $logger = new NullLogger(),
    ) {
        $this->subject = $subject instanceof SubjectResolver ? $subject : new Internal\ClosureSubject($subject);
        if ($action instanceof ActionResolver) {
            $this->action = $action;
        } elseif ($action instanceof Action) {
            $this->action = new Internal\FixedAction($action);
        } else {
            $this->action = new Internal\ClosureAction($action);
        }
        $this->resource = $resource instanceof ResourceResolver ? $resource : new Internal\ClosureResource($resource);
        $this->context = $context === null || $context instanceof ContextResolver
            ? $context
            : new Internal\ClosureContext($context);
    }

    #[\Override]
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        try {
            $evaluation = Evaluation::of(
                $this->subject->subject($request),
                $this->action->action($request),
                $this->resource->resource($request),
                $this->context?->context($request) ?? [],
            );
        } catch (Unresolvable | InvalidValue $e) {
            $this->logger->notice(
                'Refused without asking the decision point: {reason}',
                ['reason' => $e->getMessage()],
            );

            return $this->responder->forbidden($request, null);
        }

        try {
            $decision = $this->client->evaluate($evaluation, self::requestId($request));
        } catch (AuthZenException $e) {
            $this->logger->error('No decision, the request refused: {reason}', [
                'reason' => $e->getMessage(),
                'failure' => $e::class,
                'status' => $e instanceof RequestRejected ? $e->status() : null,
                'detail' => $e instanceof RequestRejected ? $e->detail() : null,
            ]);

            return $this->responder->unavailable($request, $e);
        }

        if (!$decision->decision) {
            return $this->responder->forbidden($request, $decision);
        }

        return $handler->handle($request->withAttribute(Decision::class, $decision));
    }

    private static function requestId(ServerRequestInterface $request): string
    {
        $incoming = $request->getHeaderLine('X-Request-ID');
        if (
            $incoming !== ''
            && strlen($incoming) <= self::REQUEST_ID_LENGTH
            && preg_match('/^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$/D', $incoming) === 1
        ) {
            return $incoming;
        }
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);

        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
    }
}
