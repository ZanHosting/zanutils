<?php

declare(strict_types=1);

namespace ZanHosting\ZanUtils\_interface;

use BackedEnum;

/**
 * A DTO's field vocabulary: one string-backed enum per DTO whose case
 * values are exactly the properties the DTO declares itself, in
 * declaration order. Anything that names one property of a DTO (a
 * schema declaration, a page, a pointer into an answer) names it
 * through these cases, so each name is written once. A table's Column
 * enum is its Row's.
 */
interface Field extends BackedEnum {}
