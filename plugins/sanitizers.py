# -*- coding: UTF-8 -*-
"""净化函数表：调用结果不再携带外部污点。

第一版只收「结果必为受限标量」的强净化——intval 之后的变量不可能是
PHP 代码或命令，对所有 sink 都安全。escapeshellarg/htmlspecialchars
这类只对特定 sink 有效的转义先不收，避免误降造成漏报。
"""
STRONG_SANITIZERS = frozenset({
    'intval', 'floatval', 'doubleval', 'boolval', 'abs',
})


def is_strong_sanitizer(name: str) -> bool:
    return isinstance(name, str) and name.lower() in STRONG_SANITIZERS
