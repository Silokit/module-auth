<?php

declare(strict_types=1);

namespace SiloKit\Auth;

use SiloKit\Contracts\Error\SiloKitException;

/**
 * A refusal whose trace must commit first (a used attempt, a revoked session family, a lock): the unit of
 * work returns it, commits, and PhoneAuth throws its error afterwards.
 */
final readonly class Refusal
{
    /** @param list<array{string, string, string}> $notices channel, recipient, text: sent after the commit */
    public function __construct(public SiloKitException $error, public array $notices = [])
    {
    }
}
