<?php

declare(strict_types=1);

namespace SiloKit\Auth\Passkey;

use Cose\Algorithm\Signature\ECDSA\ECSignature;
use Cose\Algorithm\Signature\ECDSA\ES256;
use Cose\Algorithm\Signature\EdDSA\Ed25519;
use Cose\Algorithm\Signature\RSA\RS256;
use Cose\Key\Ec2Key;
use Cose\Key\OkpKey;
use Cose\Key\RsaKey;
use SiloKit\Contracts\Authentication\AuthenticationRules as Rules;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;

/**
 * The WebAuthn Level 3 checks of rules authentication.passkey-registration (§7.1) and authentication.passkey-assertion
 * (§7.2), step for step as the contracts' reference (`passkey_registration`, `passkey_assertion`), attestation `none`.
 * Parsing goes through cbor-php, keys and signatures through cose-lib (D65 Q8). Every failure is the same
 * UNAUTHENTICATED, so a caller learns nothing about which check failed.
 */
final class Ceremony
{
    private const TRANSPORTS = ['ble', 'hybrid', 'internal', 'nfc', 'smart-card', 'usb'];

    public static function refused(): SiloKitException
    {
        return new SiloKitException(ErrorCode::Unauthenticated, 'The passkey could not be verified.');
    }

    /**
     * @param array<string, mixed> $response RegistrationResponseJSON
     * @param array{challenge: string, rp_id: string, origins: list<string>, known_credential_ids: list<string>} $expected base64url
     * @return array{credential_id: string, public_key: string, algorithm: int, sign_count: int, backup_eligible: bool, backed_up: bool, transports: list<string>}
     */
    public static function registration(array $response, array $expected): array
    {
        if (($response['type'] ?? null) !== 'public-key' || !\is_string($response['id'] ?? null) || ($response['rawId'] ?? null) !== $response['id']) {
            throw self::refused();
        }
        $r = \is_array($response['response'] ?? null) ? $response['response'] : [];
        self::clientData(self::unb64($r['clientDataJSON'] ?? null), 'webauthn.create', self::unb64($expected['challenge']), $expected['origins']);
        $attestation = Cbor::decode(self::unb64($r['attestationObject'] ?? null));
        if (!\is_array($attestation) || !\is_string($attestation['fmt'] ?? null) || !\is_array($attestation['attStmt'] ?? null)
            || !($attestation['authData'] ?? null) instanceof Bytes) {
            throw self::refused();
        }
        $data = self::authenticatorData($attestation['authData']->value); // attestation `none`: the statement is not evaluated
        if (!hash_equals(hash('sha256', $expected['rp_id'], true), $data['rp_id_hash'])) {
            throw self::refused();
        }
        if (!$data['up'] || !$data['uv'] || !$data['at'] || ($data['bs'] && !$data['be'])) {
            throw self::refused();
        }
        $credential = $data['credential'];
        if (self::b64($credential['credential_id']) !== $response['id']) {
            throw self::refused();
        }
        $algorithm = $credential['key'][3] ?? null;
        self::coseKey($credential['key'], \is_int($algorithm) ? $algorithm : 0);
        if (\in_array($response['id'], $expected['known_credential_ids'], true)) {
            throw self::refused();
        }
        $transports = \is_array($r['transports'] ?? null) ? array_values(array_intersect(self::TRANSPORTS, $r['transports'])) : [];

        return ['credential_id' => $response['id'], 'public_key' => self::b64($credential['public_key']), 'algorithm' => $algorithm,
            'sign_count' => $data['sign_count'], 'backup_eligible' => $data['be'], 'backed_up' => $data['bs'], 'transports' => $transports];
    }

    /**
     * @param array<string, mixed> $response AuthenticationResponseJSON
     * @param array{challenge: string, rp_id: string, origins: list<string>, user_handle: ?string,
     *     credential: array{credential_id: string, public_key: string, algorithm: int, sign_count: int}} $expected base64url
     * @return array{sign_count: int, counter: string, backed_up: bool}
     */
    public static function assertion(array $response, array $expected): array
    {
        $credential = $expected['credential'];
        if (($response['type'] ?? null) !== 'public-key' || !\is_string($response['id'] ?? null) || ($response['rawId'] ?? null) !== $response['id']
            || $response['id'] !== $credential['credential_id']) {
            throw self::refused();
        }
        $r = \is_array($response['response'] ?? null) ? $response['response'] : [];
        $clientDataJson = self::unb64($r['clientDataJSON'] ?? null);
        self::clientData($clientDataJson, 'webauthn.get', self::unb64($expected['challenge']), $expected['origins']);
        $handle = $r['userHandle'] ?? null;
        if ($handle !== null && ($expected['user_handle'] ?? null) !== null && $handle !== $expected['user_handle']) {
            throw self::refused();
        }
        $raw = self::unb64($r['authenticatorData'] ?? null);
        $data = self::authenticatorData($raw);
        if (!hash_equals(hash('sha256', $expected['rp_id'], true), $data['rp_id_hash'])) {
            throw self::refused();
        }
        if (!$data['up'] || !$data['uv'] || ($data['bs'] && !$data['be'])) {
            throw self::refused();
        }
        $key = Cbor::decode(self::unb64($credential['public_key']));
        if (!\is_array($key)) {
            throw self::refused();
        }
        self::verify(self::coseKey($key, $credential['algorithm']), $credential['algorithm'], self::unb64($r['signature'] ?? null),
            $raw . hash('sha256', $clientDataJson, true));

        return ['sign_count' => $data['sign_count'], 'counter' => Rules::passkeyCounter($credential['sign_count'], $data['sign_count']), 'backed_up' => $data['bs']];
    }

    /** @param list<string> $origins */
    private static function clientData(string $json, string $ceremony, string $challenge, array $origins): void
    {
        try {
            $c = json_decode($json, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw self::refused();
        }
        if (!\is_array($c) || ($c['type'] ?? null) !== $ceremony || !hash_equals($challenge, self::unb64($c['challenge'] ?? null))) {
            throw self::refused();
        }
        if (!\in_array($c['origin'] ?? null, $origins, true) || ($c['crossOrigin'] ?? false) !== false) {
            throw self::refused();
        }
    }

    /**
     * WebAuthn §6.1, as the reference's `parse_authenticator_data`.
     *
     * @return array{rp_id_hash: string, up: bool, uv: bool, be: bool, bs: bool, at: bool, sign_count: int,
     *     credential: ?array{credential_id: string, public_key: string, key: array<int|string, mixed>}}
     */
    private static function authenticatorData(string $data): array
    {
        if (\strlen($data) < 37) {
            throw self::refused();
        }
        $flags = \ord($data[32]);
        $out = ['rp_id_hash' => substr($data, 0, 32), 'up' => ($flags & 0x01) !== 0, 'uv' => ($flags & 0x04) !== 0, 'be' => ($flags & 0x08) !== 0,
            'bs' => ($flags & 0x10) !== 0, 'at' => ($flags & 0x40) !== 0, 'sign_count' => unpack('N', substr($data, 33, 4))[1], 'credential' => null];
        $pos = 37;
        if ($out['at']) {
            if (\strlen($data) < $pos + 18) {
                throw self::refused();
            }
            $length = unpack('n', substr($data, $pos + 16, 2))[1];
            if ($length === 0 || $length > 1023 || \strlen($data) < $pos + 18 + $length) {
                throw self::refused();
            }
            $credentialId = substr($data, $pos + 18, $length);
            $pos += 18 + $length;
            [$key, $used] = Cbor::decodePrefix(substr($data, $pos));
            if (!\is_array($key)) {
                throw self::refused();
            }
            $out['credential'] = ['credential_id' => $credentialId, 'public_key' => substr($data, $pos, $used), 'key' => $key];
            $pos += $used;
        }
        if (($flags & 0x80) !== 0) { // extensions: a map, skipped over
            [$extensions, $used] = Cbor::decodePrefix(substr($data, $pos));
            if (!\is_array($extensions)) {
                throw self::refused();
            }
            $pos += $used;
        }
        if ($pos !== \strlen($data)) {
            throw self::refused();
        }

        return $out;
    }

    /**
     * The COSE key must match its algorithm (RFC 9053): OKP Ed25519 for -8, EC2 P-256 for -7, RSA ≥ 2048 bits for -257.
     *
     * @param array<int|string, mixed> $key
     */
    private static function coseKey(array $key, int $algorithm): Ec2Key|OkpKey|RsaKey
    {
        $b = static fn (int $label): ?string => ($key[$label] ?? null) instanceof Bytes ? $key[$label]->value : null;
        if (($key[3] ?? null) !== $algorithm || !\in_array($algorithm, Rules::PASSKEY_ALGORITHMS, true)) {
            throw self::refused();
        }
        try {
            if ($algorithm === -8) {
                if (($key[1] ?? null) !== 1 || ($key[-1] ?? null) !== 6 || \strlen((string) $b(-2)) !== 32) {
                    throw self::refused();
                }

                return OkpKey::create([1 => 1, 3 => -8, -1 => 6, -2 => $b(-2)]);
            }
            if ($algorithm === -7) {
                if (($key[1] ?? null) !== 2 || ($key[-1] ?? null) !== 1 || \strlen((string) $b(-2)) !== 32 || \strlen((string) $b(-3)) !== 32) {
                    throw self::refused();
                }

                return Ec2Key::create([1 => 2, 3 => -7, -1 => 1, -2 => $b(-2), -3 => $b(-3)]);
            }
            $n = $b(-1);
            $e = $b(-2);
            $modulus = ltrim((string) $n, "\0");
            $bits = $modulus === '' ? 0 : (\strlen($modulus) - 1) * 8 + \strlen(decbin(\ord($modulus[0])));
            if (($key[1] ?? null) !== 3 || $n === null || $e === null || $bits < 2048) {
                throw self::refused(); // at least 2048 bits
            }

            return RsaKey::create([1 => 3, 3 => -257, -1 => $n, -2 => $e]);
        } catch (SiloKitException $e) {
            throw $e;
        } catch (\Throwable) {
            throw self::refused();
        }
    }

    private static function verify(Ec2Key|OkpKey|RsaKey $key, int $algorithm, string $signature, string $message): void
    {
        try {
            $ok = match ($algorithm) {
                -8 => Ed25519::create()->verify($message, $key, $signature),
                -7 => ES256::create()->verify($message, $key, ECSignature::fromAsn1($signature, 64)), // WebAuthn sends ASN.1 DER
                -257 => RS256::create()->verify($message, $key, $signature),
            };
        } catch (\Throwable) {
            throw self::refused();
        }
        if (!$ok) {
            throw self::refused();
        }
    }

    private static function unb64(mixed $text): string
    {
        if (!\is_string($text) || preg_match('/^[A-Za-z0-9_-]*$/D', $text) !== 1 || \strlen($text) % 4 === 1) {
            throw self::refused();
        }
        $out = base64_decode(strtr($text, '-_', '+/') . str_repeat('=', (4 - \strlen($text) % 4) % 4), true);

        return $out === false ? throw self::refused() : $out;
    }

    public static function b64(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    public static function fromB64(string $text): string
    {
        return self::unb64($text);
    }
}
