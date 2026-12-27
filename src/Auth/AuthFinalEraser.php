<?php

declare(strict_types=1);

namespace SiloKit\Auth;

use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Identity\ErasureReport;
use SiloKit\Contracts\Identity\ErasureSubject;
use SiloKit\Contracts\Identity\PersonEraser;

/**
 * Rule authentication.erasure (D68), the final Hub step: once every tombstone of the erasure is applied, the
 * PERSON's phone bindings (all, with their sealed phones) and recovery email are deleted. Until then
 * ErasureAddresses gave them to the Silo erasers (phones erased last). Safe to run again.
 */
final class AuthFinalEraser implements PersonEraser
{
    public function name(): string
    {
        return 'module:auth';
    }

    public function scope(): string
    {
        return self::HUB_FINAL;
    }

    public function erase(WorkTransaction $tx, ErasureSubject $subject): ErasureReport
    {
        $report = new ErasureReport($this->name());
        foreach ([['phone_binding', 'DELETE FROM auth_phone_bindings WHERE person_id = :p'], ['recovery_email', 'DELETE FROM auth_recovery_emails WHERE person_id = :p']] as [$kind, $sql]) {
            $q = $tx->connection()->prepare($sql);
            $q->execute(['p' => $subject->personId->value]);
            $report->erased($kind, $q->rowCount());
        }

        return $report;
    }
}
