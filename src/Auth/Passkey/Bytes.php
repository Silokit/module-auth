<?php

declare(strict_types=1);

namespace SiloKit\Auth\Passkey;

/** A CBOR byte string, kept apart from text. */
final readonly class Bytes
{
    public function __construct(public string $value)
    {
    }
}
