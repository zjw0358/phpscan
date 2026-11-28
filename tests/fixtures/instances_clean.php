<?php
class Shell {
    var $cmd;
    function run() { eval($this->cmd); }
    function exec() { system($this->cmd); }
    function set($c) { $this->cmd = $c; }
}

// 两个独立 new 的对象，同名属性不共享污点
$a = new Shell();
$b = new Shell();
$a->cmd = $_GET['x'];
eval($b->cmd);

// 干净实参经 setter 写入，run() 不应报
$c = new Shell();
$c->set('whoami');
$c->run();

// $a 的属性脏，但 $b 上 run() 读不到
$b->run();
