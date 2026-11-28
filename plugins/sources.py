# -*- coding: UTF-8 -*-
"""函数型污点源：返回值本身携带外部输入，不需要 superglobal 变量。

现有 is_source() 只认变量名（$_GET / $GLOBALS / $argv ...），但 webshell
常从 php://input、环境变量或反序列化入口取数据。这里补一层「调用即源」，
与分析阶段的变量标记、净化、传播共用同一套 facts。

只把「返回值必然来自外部」的调用算源：
  - getenv() / unserialize()：无条件算源；
  - file_get_contents / fopen / readfile / file / stream_get_contents：
    仅当第一个参数是 php:// 流（典型 php://input）才算，读普通文件不算。
"""
SOURCE_FUNCS = frozenset({
    'getenv', 'unserialize',
})

STREAM_INPUT_FUNCS = frozenset({
    'file_get_contents', 'file', 'fopen', 'readfile', 'stream_get_contents',
})

PHP_INPUT_PREFIX = 'php://'


def source_of(call: object) -> str:
    """返回调用节点的污点源头标签；不是源返回空串。

    参数只看字面量常量，不执行 PHP、不解析变量。动态参数（如
    file_get_contents($path)）不猜，避免把普通文件读误判成外部输入。
    """
    name = getattr(call, 'name', None)
    if not isinstance(name, str) or not name:
        return ''
    lowered = name.lower()
    if lowered in SOURCE_FUNCS:
        return lowered
    if lowered not in STREAM_INPUT_FUNCS:
        return ''
    for param in getattr(call, 'params', None) or []:
        expr = getattr(param, 'node', param)
        if isinstance(expr, str) and expr.lower().startswith(PHP_INPUT_PREFIX):
            return expr.lower()
    return ''
