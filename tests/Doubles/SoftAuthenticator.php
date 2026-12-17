<?php

declare(strict_types=1);

namespace SiloKit\Auth\Tests\Doubles;

/**
 * A software passkey (ES256, openssl P-256) acting as a browser plus authenticator: it answers the options
 * module-auth hands out with the PublicKeyCredential JSON a browser would post back. Knobs let a test break one
 * thing at a time (origin, user verification, counter).
 */
final class SoftAuthenticator
{
    public string $credentialId;
    public int $counter = 0;
    public string $origin;
    public bool $userVerified = true;
    private \OpenSSLAsymmetricKey $key;
    private ?string $userHandle = null;

    public function __construct(string $origin)
    {
        $this->origin = $origin;
        $this->credentialId = random_bytes(16);
        $this->key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']) ?: throw new \RuntimeException('openssl');
    }

    /** @param array<string, mixed> $publicKey navigator.credentials.create() options @return array<string, mixed> */
    public function create(array $publicKey): array
    {
        $this->userHandle = self::unb64($publicKey['user']['id']);
        $ec = openssl_pkey_get_details($this->key)['ec'];
        $cose = self::cbor([1 => 2, 3 => -7, -1 => 1, -2 => new CborBytes(str_pad($ec['x'], 32, "\0", STR_PAD_LEFT)),
            -3 => new CborBytes(str_pad($ec['y'], 32, "\0", STR_PAD_LEFT))]);
        $auth = $this->authData($publicKey['rp']['id'], 0x40, $this->counter)
            . str_repeat("\0", 16) . pack('n', \strlen($this->credentialId)) . $this->credentialId . $cose;
        $client = $this->clientData('webauthn.create', $publicKey['challenge']);
        $id = self::b64($this->credentialId);

        return ['id' => $id, 'rawId' => $id, 'type' => 'public-key', 'response' => [
            'clientDataJSON' => self::b64($client),
            'attestationObject' => self::b64(self::cbor(['fmt' => 'none', 'attStmt' => [], 'authData' => new CborBytes($auth)])),
            'transports' => ['internal', 'hybrid'],
        ]];
    }

    /** @param array<string, mixed> $publicKey navigator.credentials.get() options @return array<string, mixed> */
    public function get(array $publicKey): array
    {
        $auth = $this->authData($publicKey['rpId'], 0, ++$this->counter);
        $client = $this->clientData('webauthn.get', $publicKey['challenge']);
        openssl_sign($auth . hash('sha256', $client, true), $signature, $this->key, OPENSSL_ALGO_SHA256);
        $id = self::b64($this->credentialId);

        return ['id' => $id, 'rawId' => $id, 'type' => 'public-key', 'response' => [
            'clientDataJSON' => self::b64($client), 'authenticatorData' => self::b64($auth), 'signature' => self::b64($signature),
            'userHandle' => self::b64((string) $this->userHandle),
        ]];
    }

    private function authData(string $rpId, int $extra, int $counter): string
    {
        $flags = 0x01 | ($this->userVerified ? 0x04 : 0) | $extra; // UP, UV, AT

        return hash('sha256', $rpId, true) . \chr($flags) . pack('N', $counter);
    }

    private function clientData(string $type, string $challenge): string
    {
        return json_encode(['type' => $type, 'challenge' => $challenge, 'origin' => $this->origin, 'crossOrigin' => false], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    public static function b64(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    private static function unb64(string $s): string
    {
        return base64_decode(strtr($s, '-_', '+/'), true) ?: '';
    }

    /** The CBOR subset WebAuthn needs: ints, text, byte strings, maps. */
    private static function cbor(mixed $v): string
    {
        return match (true) {
            \is_int($v) => $v >= 0 ? self::head(0, $v) : self::head(1, -1 - $v),
            $v instanceof CborBytes => self::head(2, \strlen($v->bytes)) . $v->bytes,
            \is_string($v) => self::head(3, \strlen($v)) . $v,
            \is_array($v) => self::head(5, \count($v)) . implode('', array_map(static fn ($k, $x): string => self::cbor($k) . self::cbor($x), array_keys($v), $v)),
        };
    }

    private static function head(int $major, int $n): string
    {
        return match (true) {
            $n < 24 => \chr($major << 5 | $n),
            $n < 256 => \chr($major << 5 | 24) . \chr($n),
            $n < 65536 => \chr($major << 5 | 25) . pack('n', $n),
            default => \chr($major << 5 | 26) . pack('N', $n),
        };
    }
}

