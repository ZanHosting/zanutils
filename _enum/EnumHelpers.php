<?php

declare(strict_types=1);

namespace ZanHosting\ZanUtils\_enum;

use RuntimeException;
use function array_find;
use function is_string;
use function strcasecmp;

trait EnumHelpers
{
    public static function tryFromName(mixed $name): ?self
    {
        if (!is_string($name)) {
            return null;
        }

        return array_find(
            self::cases(),
            fn($case) => (
                strcasecmp(
                    $case->name,
                    $name,
                ) === 0
            ),
        );
    }

    public static function fromName(string $name): self
    {
        $enum = self::tryFromName($name);
        if ($enum === null) {
            throw new RuntimeException('Invalid enum name');
        }

        return $enum;
    }
}
