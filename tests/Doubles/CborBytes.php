<?php

declare(strict_types=1);

namespace SiloKit\Auth\Tests\Doubles;

/** A CBOR byte string, as opposed to text. */
final readonly class CborBytes
{
    public function __construct(public string $bytes)
    {
    }
}
