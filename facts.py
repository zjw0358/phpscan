# -*- coding: UTF-8 -*-
"""污点事实表：分析阶段的唯一输出。

规则只读这里，不再往 AST 节点上藏 safe 状态。节点属性只是兼容投影。
除了污点级别，还保留「源头 → 传播步骤」的可读链，供告警解释使用。
"""
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Dict, List, Optional, Tuple


class TaintLevel(IntEnum):
    CLEAN = 0
    UNKNOWN = 1
    TAINTED = 2


@dataclass
class TaintFact:
    level: TaintLevel = TaintLevel.CLEAN
    origin: str = ''
    trace: Tuple[str, ...] = ()


@dataclass
class SinkSpec:
    """危险函数规格。danger_params=None 保留旧语义：任意参数带污点即算。

    note 记录真实语义，供下一步收窄参数下标与触发条件时逐项落实。
    """
    name: str
    danger_params: Optional[Tuple[int, ...]] = None
    condition: str = ''
    note: str = ''


class Facts:
    def __init__(self) -> None:
        self.nodes: Dict[int, TaintFact] = {}
        self.node_by_id: Dict[int, Any] = {}
        self.tainted_names: set = set()
        # 容器槽（$a['x'] / $o->prop）独立记账，避免一个元素脏就整块基变量脏。
        self.tainted_slots: set = set()
        # 引用别名并查集：$b = &$a 后两侧共享污点状态。
        self.aliases: Dict[str, str] = {}
        # 对象实例绑定：变量名 → 实例 ID。PHP 的 $b = $a 是句柄共享，
        # 属性读写落在同一实例；$a = new X() 各占一个实例。引用别名只管
        # 变量本身，对象句柄要单独记账，否则 $b->prop 读不到 $a->prop。
        self.object_instances: Dict[str, str] = {}
        self.sinks: Dict[int, SinkSpec] = {}
        # 回调型调用节点 → 解析出的真实目标函数名（如 system）。
        self.callback_targets: Dict[int, str] = {}
        # 方法调用节点 → (sink 标签, 污点源)，如 ('eval', '$_GET')。
        # 方法体内 sink 是共享 AST，报告只能落在具体调用点。证据单独存，
        # 不把调用节点标脏——否则 $r = $obj->run() 会把返回值也误判带毒。
        self.property_sinks: Dict[int, tuple] = {}
        # 二阶存储槽：写进文件/数据库再读出来的污点。键为 'file:/tmp/x'
        # 或 'db:*'（SQL 表/列无法静态关联，保守按整库记账）。
        self.storage_slots: Dict[str, str] = {}
        # fopen() 句柄变量 → 文件路径，供 fwrite($fh, ...) 定位存储槽。
        self.handle_paths: Dict[str, str] = {}
        # 变量名 → 初始污点源 / 传播步骤。只用于解释，不参与判定。
        self.name_origins: Dict[str, str] = {}
        self.name_paths: Dict[str, Tuple[str, ...]] = {}

    def mark(self, node: Any, level: TaintLevel = TaintLevel.TAINTED,
             origin: str = '', via: str = '') -> TaintFact:
        """记录节点污点；同一节点取最高级别，传播链按发生顺序追加。"""
        key = id(node)
        previous = self.nodes.get(key)
        if previous is not None and previous.level >= level:
            if via and via not in previous.trace:
                previous.trace = previous.trace + (via,)
            return previous
        if via and previous:
            trace = previous.trace + (via,)
        elif via:
            trace = (via,)
        else:
            trace = previous.trace if previous else ()
        fact = TaintFact(level, origin or (previous.origin if previous else ''), trace)
        self.nodes[key] = fact
        self.node_by_id[key] = node
        return fact

    def demote(self, node: Any, level: TaintLevel) -> None:
        """显式降级（净化用）。只降不升，避免误把未知变成干净。"""
        fact = self.nodes.get(id(node))
        if fact is not None and level < fact.level:
            fact.level = level

    def level_of(self, node: Any) -> TaintLevel:
        fact = self.nodes.get(id(node))
        return fact.level if fact else TaintLevel.CLEAN

    def is_tainted(self, node: Any) -> bool:
        return self.level_of(node) == TaintLevel.TAINTED

    def find(self, name: str) -> str:
        """并查集查找；路径压缩。名字统一按规范名记账。"""
        name = str(name)
        self.aliases.setdefault(name, name)
        root = name
        while self.aliases[root] != root:
            root = self.aliases[root]
        while self.aliases[name] != name:
            parent = self.aliases[name]
            self.aliases[name] = root
            name = parent
        return root

    def union(self, left: str, right: str) -> None:
        """引用别名合并；根按字典序取小，保证证据链可读且稳定。"""
        a, b = self.find(left), self.find(right)
        if a == b:
            return
        if a < b:
            self.aliases[b] = a
        else:
            self.aliases[a] = b

    def is_name_tainted(self, name: str) -> bool:
        return self.find(name) in self.tainted_names

    def origin_of_name(self, name: str, fallback: str = '') -> str:
        return self.name_origins.get(self.find(name), fallback)

    def add_tainted_name(self, name: str, origin: str = '', via: str = '') -> None:
        name = self.find(name)
        self.tainted_names.add(name)
        if name not in self.name_origins:
            self.name_origins[name] = origin or name
        # 继承源变量的路径，再追加本步，得到「源 → 传播 → 当前」的链。
        base = self.name_paths.get(origin, ()) if origin else ()
        path = self.name_paths.get(name, ()) or base
        if via:
            step = '%s:%s' % (via, name) if via == 'assignment' else via
            if step not in path:
                path = path + (step,)
        if path:
            self.name_paths[name] = path

    def bind_instance(self, variable: str, instance: str) -> None:
        """把变量绑定到对象实例；句柄赋值后多个变量可指向同一实例。"""
        variable = str(variable)
        instance = str(instance)
        if not variable or not instance:
            return
        self.object_instances[variable] = instance

    def instance_of(self, variable: str) -> str:
        """变量对应的实例 ID；未绑定返回空串。引用别名共享同一实例。"""
        return self.object_instances.get(self.find(str(variable)), '')

    def canonical_slot(self, slot: str) -> str:
        """把槽的基变量换成别名规范名：$b['x'] 与 $a['x'] 同槽。

        对象属性额外按实例 ID 规范化：$b = $a 后 $a->prop 与 $b->prop
        是同一实例上的同一个槽；两个 new 出来的对象即使属性同名也不共享。
        """
        slot = str(slot)
        cut = len(slot)
        for mark in ('[', '->'):
            pos = slot.find(mark)
            if 0 <= pos < cut:
                cut = pos
        base, rest = slot[:cut], slot[cut:]
        instance = self.instance_of(base)
        if rest.startswith('->') and instance:
            base = instance
        return self.find(base) + rest

    def add_tainted_slot(self, slot: str, origin: str = '', via: str = '') -> None:
        """登记容器槽污点；路径表复用 name_paths，键为槽名。"""
        slot = self.canonical_slot(slot)
        self.tainted_slots.add(slot)
        if slot not in self.name_origins:
            self.name_origins[slot] = origin or slot
        base = self.name_paths.get(origin, ()) if origin else ()
        path = self.name_paths.get(slot, ()) or base
        if via:
            step = '%s:%s' % (via, slot) if via == 'assignment' else via
            if step not in path:
                path = path + (step,)
        if path:
            self.name_paths[slot] = path

    def _slot_candidates(self, slot: str) -> List[str]:
        """精确槽 + 动态下标通配候选，按优先级排列。"""
        slot = self.canonical_slot(slot)
        result = [slot]
        index = slot.find('[')
        if index >= 0:
            result.append(slot[:index] + '[*]')
        index = slot.find('->')
        if index >= 0:
            result.append(slot[:index] + '->*')
        return result

    def is_slot_tainted(self, slot: str) -> bool:
        return any(c in self.tainted_slots for c in self._slot_candidates(slot))

    def slot_origin(self, slot: str) -> str:
        """命中的槽（含通配）的初始污点源，供证据链使用。"""
        for candidate in self._slot_candidates(slot):
            if candidate in self.tainted_slots:
                return self.name_origins.get(candidate, candidate)
        return ''

    def explain_slot(self, slot: str, base: str = '') -> List[str]:
        """槽的证据链；基变量整体脏时也要能解释。"""
        chain: List[str] = []
        source = self.name_origins.get(slot, '')
        if source:
            chain.append(source)
            for step in self.name_paths.get(slot, ()):
                if step not in chain:
                    chain.append(step)
        if base and self.is_name_tainted(base):
            base_origin = self.origin_of_name(base, base)
            if not chain:
                chain.append(base_origin)
            for step in self.name_paths.get(base, ()):
                if step not in chain:
                    chain.append(step)
        return chain

    def sink(self, node: Any, spec: SinkSpec) -> None:
        self.sinks[id(node)] = spec

    def sink_of(self, node: Any) -> Optional[SinkSpec]:
        return self.sinks.get(id(node))

    def callback_sink(self, node: Any, target: str) -> None:
        """记录回调调用解析出的真实危险函数名。"""
        self.callback_targets[id(node)] = target

    def callback_target_of(self, node: Any) -> str:
        return self.callback_targets.get(id(node), '')

    def property_sink(self, node: Any, label: str, origin: str = '') -> None:
        """方法调用的 sink 来自调用对象属性（方法体里的 $this->prop）。"""
        self.property_sinks[id(node)] = (label, origin)

    def property_sink_of(self, node: Any) -> str:
        record = self.property_sinks.get(id(node))
        return record[0] if record else ''

    def property_sink_origin(self, node: Any) -> str:
        record = self.property_sinks.get(id(node))
        return record[1] if record else ''

    def bind_handle(self, variable: str, path: str) -> None:
        """fopen() 的句柄变量绑定到路径；重复打开按最后一次记账。"""
        if variable and path:
            self.handle_paths[str(variable)] = str(path)

    def handle_path(self, variable: str) -> str:
        return self.handle_paths.get(str(variable), '')

    def add_storage_slot(self, key: str, origin: str = '') -> None:
        """登记存储键的污点源；同一键保留首次出现的源，便于解释。"""
        if not key:
            return
        self.storage_slots.setdefault(key, origin or key)

    def storage_origin(self, key: str) -> str:
        return self.storage_slots.get(key, '')

    def explain(self, node: Any, name: str = '') -> List[str]:
        """节点为何被判脏：源 → 传播步骤 → 当前节点；不参与判定。"""
        fact = self.nodes.get(id(node))
        if fact is None or fact.level != TaintLevel.TAINTED or not fact.origin:
            return []
        path = list(self.name_paths.get(fact.origin, ()))
        if name:
            for step in self.name_paths.get(name, ()):
                if step not in path:
                    path.append(step)
        if not path:
            path = list(fact.trace)
        chain = [fact.origin]
        for step in path:
            if step not in chain:
                chain.append(step)
        # name_paths 覆盖名字级传播；节点级步骤（如 call:sink）从 trace 补。
        for step in fact.trace:
            if step != 'propagated' and step not in chain:
                chain.append(step)
        return chain

    def project_to_ast(self) -> None:
        """兼容投影：旧插件和旧调用方读 node.safe，这里按事实写回。"""
        for key, fact in self.nodes.items():
            if fact.level == TaintLevel.TAINTED:
                node = self.node_by_id.get(key)
                if node is not None:
                    try:
                        node.safe = False
                    except (AttributeError, TypeError):
                        pass

    def as_dict(self) -> Dict[str, Any]:
        return {
            'tainted_nodes': sum(f.level == TaintLevel.TAINTED
                                 for f in self.nodes.values()),
            'tainted_names': sorted(self.tainted_names),
            'tainted_slots': sorted(self.tainted_slots),
            'alias_groups': sorted({self.find(n) for n in self.aliases}),
            'object_instances': dict(sorted(self.object_instances.items())),
            'property_sinks': len(self.property_sinks),
            'storage_slots': dict(sorted(self.storage_slots.items())),
            'sinks': len(self.sinks),
        }
