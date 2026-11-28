# -*- coding: UTF-8 -*-
"""容器槽名：数组元素与对象属性的稳定键。

污点事实表原本只按变量名字符串记账，写入 $a['cmd'] 或 $o->prop 时
无处可记，只能整块标脏基变量，造成 eval($a['safe']) 假报。
这里把「槽」解析成规范字符串，让元素级精度成为可能。

动态下标统一折叠成 *：$a[$k] → $a[*]，读取时按「同基变量的任意槽」
匹配，宁可粗一点也不漏。
"""
from phpar.phpast import Node, Variable

DYNAMIC_KEY = '*'


def slot_name(node) -> str:
    """返回节点对应的槽名；非容器/非变量节点返回空串。"""
    if isinstance(node, Variable):
        return str(node.name)
    if not isinstance(node, Node):
        return ''
    if node.type == 'ArrayOffset':
        base = slot_name(getattr(node, 'node', None))
        if not base:
            return ''
        dim = getattr(node, 'expr', None)
        key = dim if isinstance(dim, str) and dim else DYNAMIC_KEY
        return '%s[%s]' % (base, key)
    if node.type == 'ObjectProperty':
        base = slot_name(getattr(node, 'node', None))
        if not base:
            return ''
        prop = getattr(node, 'name', None)
        return '%s->%s' % (base, prop if isinstance(prop, str) and prop else DYNAMIC_KEY)
    return ''


def base_of(slot: str) -> str:
    """槽的基变量名：$a['x'] → $a，$o->prop → $o。"""
    if not slot:
        return ''
    for mark in ('[', '->'):
        index = slot.find(mark)
        if index >= 0:
            return slot[:index]
    return slot


def is_container_slot(node) -> bool:
    return isinstance(node, Node) and node.type in ('ArrayOffset', 'ObjectProperty')
