# -*- coding: UTF-8 -*-
"""回调型调用规格表。

回调名经常是字符串字面量（call_user_func('system', $x)），此时“回调名脏”
判据完全失效，但目标函数本身是危险 sink。这里声明每个回调型函数里
“回调名在第几个参数”“传给回调的实参从第几个参数开始”，分析阶段据此
把回调名解析成真实函数，再按该函数的 sink 参数语义检查数据参数。
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class CallbackSpec:
    name: str
    callback_index: int      # 回调名所在参数下标（PHP 从 0 计）
    data_from: int           # 传给回调的第一个实参下标
    unpack: bool = False     # 数据是否包在数组里（call_user_func_array）


# eval 在 AST 里是 Eval 节点而非 FunctionCall，因此不在 SINKS 表中；
# 但通过回调间接调用时仍要按危险 sink 处理。
EXTRA_TARGETS = {
    'eval': (0,),
}


CALLBACKS = {
    'call_user_func': CallbackSpec('call_user_func', 0, 1),
    'call_user_func_array': CallbackSpec('call_user_func_array', 0, 1, True),
    'array_map': CallbackSpec('array_map', 0, 1),
    'array_walk': CallbackSpec('array_walk', 1, 0),
    'array_walk_recursive': CallbackSpec('array_walk_recursive', 1, 0),
    'array_filter': CallbackSpec('array_filter', 1, 0),
    'usort': CallbackSpec('usort', 1, 0),
    'uasort': CallbackSpec('uasort', 1, 0),
    'uksort': CallbackSpec('uksort', 1, 0),
    'register_shutdown_function': CallbackSpec(
        'register_shutdown_function', 0, 1),
    'preg_replace_callback': CallbackSpec('preg_replace_callback', 1, 0),
}
