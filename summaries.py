# -*- coding: UTF-8 -*-
"""函数摘要的载体与声明收集（纯 AST 操作，不含污点计算）。

摘要回答两个问题：
1. 哪些形参会流进函数体内的 sink（危险调用 / eval）；
2. 哪些形参会流到 return（决定调用返回值是否带污点）。

摘要按「形参全脏」的局部假设计算一次，与调用点无关，因此递归函数自然收敛；
代价是上下文不敏感——同名局部变量会被所有调用点共享。
"""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple


@dataclass
class FunctionSummary:
    name: str
    params: Tuple[str, ...] = ()
    param_vars: Dict[int, List[Any]] = field(default_factory=dict)
    sink_params: Dict[int, str] = field(default_factory=dict)
    return_params: Tuple[int, ...] = ()
    # 方法体里 $this->prop = $formal：形参 index → 属性名集合。
    # 调用点据此把脏实参写到「调用对象实例」的属性槽，而不是共享的
    # $this 槽——后者分不清 $a 与 $b。
    property_writes: Dict[int, Tuple[str, ...]] = field(default_factory=dict)
    # 方法体里 sink($this->prop)：属性名 → sink 标签。
    # 报告落在调用点，因为脏的是该调用者对象的属性状态。
    sink_this_slots: Dict[str, str] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            'name': self.name,
            'params': list(self.params),
            'sink_params': {str(k): v for k, v in sorted(self.sink_params.items())},
            'return_params': list(self.return_params),
            'property_writes': {
                str(k): list(v) for k, v in sorted(self.property_writes.items())
            },
            'sink_this_slots': dict(sorted(self.sink_this_slots.items())),
        }


def collect_functions(items: Any) -> Dict[str, Any]:
    """收集函数与方法声明。

    普通函数按名字登记（PHP 不允许同名函数，重复定义取最后一个）。
    方法登记两次：裸方法名供 $obj->m() 这类无法在静态分析期确定类的调用使用，
    Class::method 供静态调用精确匹配；同名方法后者覆盖前者是上下文不敏感
    的已知近似，但至少静态调用不会串到别的类。
    """
    found: Dict[str, Any] = {}
    for item in items:
        if not hasattr(item, 'query'):
            continue
        for func in item.query('**>Function'):
            name = getattr(func, 'name', None)
            if isinstance(name, str) and name:
                found[name.lower()] = func
        # Class 节点自带的 type 字段为 None，覆盖了节点类型标签，
        # query('**>Class') 永远匹配不到；只能用 '*' 全量遍历后按类名筛。
        for cls in item.query('*'):
            if type(cls).__name__ != 'Class':
                continue
            class_name = getattr(cls, 'name', None)
            if not isinstance(class_name, str) or not class_name:
                continue
            for method in cls.query('**>Method'):
                name = getattr(method, 'name', None)
                if not isinstance(name, str) or not name:
                    continue
                found[name.lower()] = method
                found['%s::%s' % (class_name.lower(), name.lower())] = method
    return found


def formal_names(func: Any) -> List[str]:
    return [str(getattr(param, 'name', ''))
            for param in (getattr(func, 'params', None) or [])]


def param_variables(func: Any) -> Dict[int, List[Any]]:
    """形参名 → 函数体内所有同名 Variable 节点（调用点传播的目标）。"""
    names = formal_names(func)
    result: Dict[int, List[Any]] = {i: [] for i in range(len(names))}
    if not hasattr(func, 'query'):
        return result
    for var in func.query('**>Variable'):
        name = str(getattr(var, 'name', ''))
        for index, formal in enumerate(names):
            if name == formal:
                result[index].append(var)
    return result
