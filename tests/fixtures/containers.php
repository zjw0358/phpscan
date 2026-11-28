<?php
// 数组元素级精度：只写脏 cmd，safe 不应被牵连
$a['safe'] = 'ok';
$a['cmd'] = $_GET['x'];
eval($a['cmd']);
eval($a['safe']);

// 对象属性同理
$o->safe = 'ok';
$o->cmd = $_GET['x'];
eval($o->cmd);
eval($o->safe);

// 动态下标：$d[$k] 写成 $d[*]，读具体元素也要命中
$d[$k] = $_GET['x'];
eval($d['cmd']);

// 引用别名：给别名赋值要传染另一侧
$b = &$c;
$c = $_GET['y'];
eval($b);

$e = &$f;
$e = $_GET['z'];
eval($f);

// 槽级别名：$g 与 $h 同体，$h['cmd'] 脏即 $g['cmd'] 脏
$g = &$h;
$h['cmd'] = $_GET['w'];
eval($g['cmd']);
eval($g['safe']);
