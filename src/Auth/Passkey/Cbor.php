<?php

declare(strict_types=1);

namespace SiloKit\Auth\Passkey;

use CBOR\ByteStringObject;
use CBOR\CBORObject;
use CBOR\Decoder;
use CBOR\ListObject;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\OtherObject\FalseObject;
use CBOR\OtherObject\NullObject;
use CBOR\OtherObject\TrueObject;
use CBOR\Stream;
use CBOR\TextStringObject;
use CBOR\UnsignedIntegerObject;

/**
 * The CBOR WebAuthn needs, decoded by spomky-labs/cbor-php (D65 Q8) and then held to the reference's subset
 * (`cbor_decode`): integers, byte and text strings, arrays, maps with integer or text keys, false, true and null,
 * definite lengths only. Tags, floats, indefinite lengths and anything else fail, as does a map key twice. Byte
 * strings come back as Bytes, so they are never mistaken for text.
 */
final class Cbor
{
    /** The value and how many bytes it took, so authenticator data can continue after an embedded COSE key. */
    public static function decodePrefix(string $data): array
    {
        $stream = new class ($data) implements Stream {
            public int $used = 0;

            public function __construct(private readonly string $data)
            {
            }

            public function read(int $length): string
            {
                if ($length < 0 || $this->used + $length > \strlen($this->data)) {
                    throw new \InvalidArgumentException('Out of data.');
                }
                $out = substr($this->data, $this->used, $length);
                $this->used += $length;

                return $out;
            }
        };
        try {
            $object = Decoder::create()->decode($stream);
        } catch (\Throwable) {
            throw Ceremony::refused();
        }

        return [self::value($object, 0), $stream->used];
    }

    /** One CBOR item and nothing after it. */
    public static function decode(string $data): mixed
    {
        [$value, $used] = self::decodePrefix($data);
        if ($used !== \strlen($data)) {
            throw Ceremony::refused();
        }

        return $value;
    }

    private static function value(CBORObject $o, int $depth): mixed
    {
        if ($depth > 16) {
            throw Ceremony::refused();
        }
        if ($o instanceof UnsignedIntegerObject || $o instanceof NegativeIntegerObject) {
            $v = $o->normalize();
            if (filter_var($v, FILTER_VALIDATE_INT) === false) {
                throw Ceremony::refused(); // beyond PHP's integers: nothing WebAuthn uses
            }

            return (int) $v;
        }
        if ($o instanceof ByteStringObject) {
            return new Bytes($o->normalize());
        }
        if ($o instanceof TextStringObject) {
            $v = $o->normalize();
            if (!mb_check_encoding($v, 'UTF-8')) {
                throw Ceremony::refused();
            }

            return $v;
        }
        if ($o instanceof ListObject) {
            $out = [];
            foreach ($o as $item) {
                $out[] = self::value($item, $depth + 1);
            }

            return $out;
        }
        if ($o instanceof MapObject) {
            $out = [];
            $count = 0;
            foreach ($o as $item) {
                ++$count;
                $key = self::value($item->getKey(), $depth + 1);
                if ((!\is_int($key) && !\is_string($key)) || \array_key_exists($key, $out)) {
                    throw Ceremony::refused();
                }
                $out[$key] = self::value($item->getValue(), $depth + 1);
            }
            if ($count !== $o->count()) {
                throw Ceremony::refused();
            }

            return $out;
        }
        if ($o instanceof FalseObject) {
            return false;
        }
        if ($o instanceof TrueObject) {
            return true;
        }
        if ($o instanceof NullObject) {
            return null;
        }
        throw Ceremony::refused(); // tags, floats, undefined, indefinite lengths
    }
}
