<?php

declare(strict_types=1);

namespace ZanHosting\ZanUtils\_interface;

use BackedEnum;

/**
 * Enum whose case labels are identical in every language—such as standard
 * tokens (SHA-256, EC P-384, ML-DSA-87), product names (Let's Encrypt), or
 * endonyms (Deutsch). Schema-driven forms render cases via label() instead of
 * passing value-keyed arrays (which PHP coerces for numeric-string keys). Do
 * not use this for translatable UI labels such as "Static key"; those belong
 * in localized strings.
 */
interface SameInEveryLanguage extends BackedEnum
{
    public function label(): string;
}
