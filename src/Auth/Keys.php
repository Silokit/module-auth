<?php

declare(strict_types=1);

namespace SiloKit\Auth;

use SiloKit\Contracts\Authentication\AuthenticationRules as Rules;

/**
 * module-auth's Hub keys (rule authentication.keys), derived once from the master secret, and sealing of
 * phones and emails with XChaCha20-Poly1305 bound to the record that holds them.
 */
final class Keys
{
    public readonly string $fingerprint;
    public readonly string $code;
    public readonly string $token;
    public readonly string $access;
    private readonly string $seal;

    public function __construct(#[\SensitiveParameter] string $master)
    {
        if (\strlen($master) < 32) {
            throw new \InvalidArgumentException('The auth master secret has at least 32 bytes.');
        }
        $this->fingerprint = Rules::key($master, 'fingerprint');
        $this->code = Rules::key($master, 'code');
        $this->token = Rules::key($master, 'token');
        $this->access = Rules::key($master, 'access');
        $this->seal = Rules::key($master, 'seal');
    }

    public function seal(#[\SensitiveParameter] string $plain, string $boundTo): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);

        return $nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plain, "silokit.auth:{$boundTo}", $nonce, $this->seal);
    }

    public function open(string $sealed, string $boundTo): string
    {
        $n = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($sealed, $n), "silokit.auth:{$boundTo}", substr($sealed, 0, $n), $this->seal);
        if ($plain === false) {
            throw new \RuntimeException('A sealed value did not open: wrong key or moved between records.');
        }

        return $plain;
    }

    /** A new random token with its prefix: 32 bytes, base64url. */
    public static function token(string $prefix): string
    {
        return $prefix . rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    public function __debugInfo(): array
    {
        return [];
    }
}
