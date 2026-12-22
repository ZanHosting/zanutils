<?php

declare(strict_types=1);

namespace ZanHosting\ZanUtils\_interface;

use BackedEnum;

/**
 * An enum whose cases are named the same in every language: a standard's
 * token (SHA-256, EC P-384, ML-DSA-87), a brand (Let's Encrypt) or a
 * language's own name (Deutsch). A form drawn from a schema offers its
 * cases by label(), so a closed set never travels as an array keyed by
 * its values (PHP turns digit-string keys into ints, which no array type
 * can describe). A case named in words a reader's language changes, such
 * as "Static key", is never a label: that enum is a localized text of
 * its own, or the application that shows it names its cases with texts
 * of its own.
 */
interface SameInEveryLanguage extends BackedEnum
{
    public function label(): string;
}
