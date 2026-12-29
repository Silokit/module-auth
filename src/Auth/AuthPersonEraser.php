<?php

declare(strict_types=1);

namespace SiloKit\Auth;

use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Identity\ErasureReport;
use SiloKit\Contracts\Identity\ErasureSubject;
use SiloKit\Contracts\Identity\PersonEraser;

/**
 * Rule authentication.erasure (D68), the Hub step: with the PERSON go their open recoveries, devices, sessions with
 * their refresh tokens, passkeys with their user handle, passkey ceremonies, grants and enrollments, and the
 * phone-match rows they asked. Their phone bindings are retired, not deleted, and kept with the recovery email
 * (reported as retained) until AuthFinalEraser runs once every Silo is erased (phones erased last). Challenges and
 * code grants carry no PERSON and go when they expire. Deletes children before parents; safe to run again.
 */
final class AuthPersonEraser implements PersonEraser
{
    /** [kind, SQL]: in foreign-key order. :p is the person id. */
    private const STEPS = [
        // D73 AG7: an erased PERSON's delegations go, with their codes and refresh tokens.
        ['agent_code', 'DELETE FROM auth_agent_codes WHERE delegation_id IN (SELECT delegation_id FROM auth_delegations WHERE person_id = :p)'],
        ['agent_refresh_token', 'DELETE FROM auth_agent_refresh_tokens WHERE delegation_id IN (SELECT delegation_id FROM auth_delegations WHERE person_id = :p)'],
        ['delegation', 'DELETE FROM auth_delegations WHERE person_id = :p'],
        ['passkey_grant', 'DELETE FROM auth_passkey_grants WHERE person_id = :p'],
        ['passkey_challenge', 'DELETE FROM auth_passkey_challenges WHERE person_id = :p'],
        ['passkey_session', 'DELETE FROM auth_passkey_sessions WHERE session_id IN (SELECT session_id FROM auth_sessions WHERE person_id = :p)
            OR passkey_id IN (SELECT passkey_id FROM auth_passkeys WHERE person_id = :p)'],
        ['refresh_token', 'DELETE FROM auth_refresh_tokens WHERE session_id IN (SELECT session_id FROM auth_sessions WHERE person_id = :p)'],
        ['session', 'DELETE FROM auth_sessions WHERE person_id = :p'],
        ['passkey', 'DELETE FROM auth_passkeys WHERE person_id = :p'],
        ['passkey_handle', 'DELETE FROM auth_passkey_handles WHERE person_id = :p'],
        ['passkey_enrollment', 'DELETE FROM auth_passkey_enrollments WHERE person_id = :p'],
        ['device', 'DELETE FROM auth_devices WHERE person_id = :p'],
        ['recovery', 'DELETE FROM auth_recoveries WHERE person_id = :p'],
        ['phone_match', 'DELETE FROM auth_phone_matches WHERE asker_person_id = :p'],
    ];

    public function name(): string
    {
        return 'module:auth';
    }

    public function scope(): string
    {
        return self::HUB;
    }

    public function erase(WorkTransaction $tx, ErasureSubject $subject): ErasureReport
    {
        $report = new ErasureReport($this->name());
        foreach (self::STEPS as [$kind, $sql]) {
            $q = $tx->connection()->prepare($sql);
            $q->execute(['p' => $subject->personId->value]);
            $report->erased($kind, $q->rowCount());
        }
        // Phones erased last (D68): retired now, so they no longer sign in or receive and the phone may be bound again,
        // but kept with the recovery email for ErasureAddresses until AuthFinalEraser.
        $retire = $tx->connection()->prepare("UPDATE auth_phone_bindings SET status = 'retired', retired_at = now(), blocked_until = NULL
            WHERE person_id = :p AND status IN ('pending', 'active')");
        $retire->execute(['p' => $subject->personId->value]);
        $kept = $tx->connection()->prepare('SELECT (SELECT count(*) FROM auth_phone_bindings WHERE person_id = :p)
            , (SELECT count(*) FROM auth_recovery_emails WHERE person_id = :p2)');
        $kept->execute(['p' => $subject->personId->value, 'p2' => $subject->personId->value]);
        [$phones, $emails] = array_map('intval', $kept->fetch(\PDO::FETCH_NUM));

        return $report->retained('phone_binding', $phones)->retained('recovery_email', $emails);
    }
}
